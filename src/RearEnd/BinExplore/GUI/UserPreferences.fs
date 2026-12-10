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
open B2R2.RearEnd.BinExplore

let [<Literal>] private RecentBinariesKey = "recentBinaries"

let [<Literal>] private ThemeKey = "theme"

[<CLIMutable>]
type Preferences =
  { [<JsonPropertyName(RecentBinariesKey)>]
    RecentBinaries: RecentBinary array
    [<JsonPropertyName(ThemeKey)>]
    [<JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)>]
    Theme: BuiltinTheme option
    [<JsonExtensionData>]
    Extra: Dictionary<string, JsonElement> }

let [<Literal>] private MaxRecentBinaries = 10

let private empty =
  { RecentBinaries = [||]; Theme = None; Extra = null }

let private jsonOptions =
  JsonSerializerOptions(PropertyNamingPolicy = JsonNamingPolicy.CamelCase)

let private discardInvalid<'T> (preferences: JsonObject) (key: string) =
  try
    preferences[key].Deserialize<'T>(jsonOptions) |> ignore
  with :? JsonException ->
    preferences.Remove key |> ignore

let private deserialize (json: string) =
  try
    let preferences = JsonSerializer.Deserialize<Preferences>(json, jsonOptions)
    if isNull (box preferences) then empty else preferences
  with :? JsonException ->
    match JsonNode.Parse json with
    | :? JsonObject as preferences ->
      discardInvalid<RecentBinary array> preferences RecentBinariesKey
      discardInvalid<BuiltinTheme option> preferences ThemeKey
      preferences.Deserialize<Preferences>(jsonOptions)
    | _ ->
      empty

let private readFile path =
  try
    File.ReadAllText path |> deserialize
  with
  | :? FileNotFoundException
  | :? DirectoryNotFoundException
  | :? JsonException -> empty

let private isSameRecent (a: RecentBinary) (b: RecentBinary) =
  BinaryLoad.samePath a.FilePath b.FilePath && a.SliceName = b.SliceName

let private addRecent opened recent =
  recent
  |> List.filter (isSameRecent opened >> not)
  |> List.insertAt 0 opened
  |> List.truncate MaxRecentBinaries

let private isRemembered (recent: RecentBinary) =
  not (isNull (box recent))
  && not (String.IsNullOrWhiteSpace recent.FilePath)
  && Path.IsPathFullyQualified recent.FilePath

let internal recentBinaries preferences =
  match preferences.RecentBinaries with
  | null ->
    []
  | recent ->
    let remembered = recent |> Array.toList |> List.filter isRemembered
    List.foldBack addRecent remembered []

let internal load path =
  try
    readFile path
  with
  | :? IOException
  | :? UnauthorizedAccessException -> empty

let private writeFile (path: string) (preferences: Preferences) =
  let tempPath = $"{path}.{Guid.NewGuid():N}.tmp"
  Directory.CreateDirectory(Path.GetDirectoryName path) |> ignore
  try
    let json = JsonSerializer.Serialize(preferences, jsonOptions)
    File.WriteAllText(tempPath, json)
    File.Move(tempPath, path, true)
  finally
    File.Delete tempPath

let private tryAcquire (mutex: Mutex) =
  try mutex.WaitOne(250)
  with :? AbandonedMutexException -> true

/// Waits up to 250 ms for the named mutex and runs the corresponding callback.
let private withPreferencesLock onAcquired onTimeout =
  use mutex = new Mutex(false, "B2R2.BinExplore.UserPreferences")
  if tryAcquire mutex then
    try onAcquired ()
    finally mutex.ReleaseMutex()
  else
    onTimeout ()

let private updatePreferences path update fallback =
  try
    withPreferencesLock (fun () -> update (readFile path)) fallback
  with
  | :? IOException
  | :? UnauthorizedAccessException -> fallback ()

let private updateRecent path opened recent preferences =
  let stored = recentBinaries preferences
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
    let update = updateRecent path opened recent
    let fallback () = List.foldBack addRecent opened recent
    updatePreferences path update fallback

let internal saveTheme path mode =
  match mode with
  | Builtin theme ->
    let update preferences =
      if preferences.Theme = Some theme then
        ()
      else
        writeFile path { preferences with Theme = Some theme }
    updatePreferences path update ignore
  | Custom _ ->
    ()
