(*
  B2R2 - the Next-Generation Reversing Platform

  Copyright (c) SoftSec Lab. @ KAIST, since 2016

  Permission is hereby granted, free of charge, to any person obtaining a copy
  of this software and associated documentation files (the "Software"), to deal
  in the Software without restriction, including without limitation the rights
  to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
  copies of the Software, and to permit persons to whom the Software is
  furnished to do so, subject to the following conditions:

  The above copyright notice and this permission notice shall be included in all
  copies or substantial portions of the Software.

  THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
  IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
  FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
  AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
  LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
  OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
  SOFTWARE.
*)

module B2R2.RearEnd.BinExplore.GUI.UserPreferences

open System
open System.Collections.Generic
open System.IO
open System.Text.Json
open System.Text.Json.Nodes
open System.Text.Json.Serialization
open System.Threading

let [<Literal>] private RecentBinariesKey = "recentBinaries"

[<CLIMutable>]
type Preferences =
  { [<JsonPropertyName(RecentBinariesKey)>]
    RecentBinaries: string array
    [<JsonExtensionData>]
    Extra: Dictionary<string, JsonElement> }

let [<Literal>] private MaxRecentBinaries = 10

let private empty =
  { RecentBinaries = [||]; Extra = null }

let private deserialize (json: string) =
  try
    let preferences = JsonSerializer.Deserialize<Preferences> json
    if isNull (box preferences) then empty else preferences
  with :? JsonException ->
    match JsonNode.Parse json with
    | :? JsonObject as preferences ->
      preferences.Remove RecentBinariesKey |> ignore
      preferences.Deserialize<Preferences>()
    | _ ->
      empty

let private readFile path =
  try
    File.ReadAllText path |> deserialize
  with
  | :? FileNotFoundException
  | :? DirectoryNotFoundException
  | :? JsonException -> empty

let private addRecent path recent =
  recent
  |> List.filter (BinaryLoad.samePath path >> not)
  |> List.insertAt 0 path
  |> List.truncate MaxRecentBinaries

let private readRecent preferences =
  match preferences.RecentBinaries with
  | null ->
    []
  | recent ->
    let paths =
      recent
      |> Array.toList
      |> List.filter (fun path ->
        not <| String.IsNullOrWhiteSpace path && Path.IsPathFullyQualified path)
    List.foldBack addRecent paths []

let internal load path =
  try
    readFile path |> readRecent
  with
  | :? IOException
  | :? UnauthorizedAccessException -> []

let private writeFile (path: string) (preferences: Preferences) =
  let tempPath = $"{path}.{Guid.NewGuid():N}.tmp"
  Directory.CreateDirectory(Path.GetDirectoryName path) |> ignore
  try
    File.WriteAllText(tempPath, JsonSerializer.Serialize preferences)
    File.Move(tempPath, path, true)
  finally
    File.Delete tempPath

let private tryAcquire (mutex: Mutex) =
  try mutex.WaitOne(250)
  with :? AbandonedMutexException -> true

/// Write the user preferences to a file. If the file is locked by another
/// process, it waits until acquiring the lock. If it fails, it will call the
/// onTimeout.
let private withPreferencesLock onAcquired onTimeout =
  use mutex = new Mutex(false, "B2R2.BinExplore.UserPreferences")
  if tryAcquire mutex then
    try onAcquired ()
    finally mutex.ReleaseMutex()
  else
    onTimeout ()

let private updateFile path opened recent =
  let preferences = readFile path
  let stored = readRecent preferences
  let updated = List.foldBack addRecent (opened @ stored) recent
  if updated = stored then
    stored
  else
    writeFile path { preferences with RecentBinaries = List.toArray updated }
    updated

let internal record path opened recent =
  if List.isEmpty opened then
    recent
  else
    let defaultCase = List.foldBack addRecent opened recent
    try
      withPreferencesLock (fun () -> updateFile path opened recent)
                          (fun () -> defaultCase)
    with
    | :? IOException
    | :? UnauthorizedAccessException -> defaultCase
