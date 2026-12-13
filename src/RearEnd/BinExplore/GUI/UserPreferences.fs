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
open System.IO
open System.Text.Json
open System.Threading
open B2R2.RearEnd.BinExplore

let [<Literal>] private RecentBinariesKey = "recentBinaries"

let [<Literal>] private ThemeKey = "theme"

/// Represents what the preferences file holds.
type Preferences =
  { RecentBinaries: RecentBinary array
    Theme: BuiltinTheme option
    /// The entries of the file that this version does not read, kept as they
    /// are so that a write leaves what another version wrote in place.
    Others: (string * JsonElement) array }

let [<Literal>] private MaxRecentBinaries = 10

let private empty =
  { RecentBinaries = [||]; Theme = None; Others = [||] }

/// Reads the remembered binaries. One that cannot be read spoils the list,
/// which is then forgotten as a whole, while a null in it is skipped.
let private readRecent (element: JsonElement) =
  if element.ValueKind <> JsonValueKind.Array then
    [||]
  else
    try
      element.EnumerateArray()
      |> Seq.filter (fun e -> e.ValueKind <> JsonValueKind.Null)
      |> Seq.map RecentBinary.read
      |> Seq.toArray
    with :? JsonException ->
      [||]

let private readTheme (element: JsonElement) =
  if element.ValueKind <> JsonValueKind.String then None
  elif element.ValueEquals "dark" then Some Dark
  elif element.ValueEquals "light" then Some Light
  else None

let private isRead (property: JsonProperty) =
  property.Name = RecentBinariesKey || property.Name = ThemeKey

/// Reads the entries of the given object, of which the last one counts where
/// a name repeats.
let private ofObject (root: JsonElement) =
  let properties = root.EnumerateObject() |> Seq.toArray
  let tryFind name = properties |> Array.tryFindBack (fun p -> p.Name = name)
  { RecentBinaries =
      tryFind RecentBinariesKey
      |> Option.map (fun p -> readRecent p.Value)
      |> Option.defaultValue [||]
    Theme = tryFind ThemeKey |> Option.bind (fun p -> readTheme p.Value)
    Others =
      properties
      |> Array.filter (isRead >> not)
      |> Array.map (fun p -> p.Name, p.Value.Clone()) }

let private deserialize (json: string) =
  use doc = JsonDocument.Parse json
  if doc.RootElement.ValueKind = JsonValueKind.Object then
    ofObject doc.RootElement
  else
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
  not (String.IsNullOrWhiteSpace recent.FilePath)
  && Path.IsPathFullyQualified recent.FilePath

let internal recentBinaries preferences =
  let remembered =
    preferences.RecentBinaries |> Array.toList |> List.filter isRemembered
  List.foldBack addRecent remembered []

let internal load path =
  try
    readFile path
  with
  | :? IOException
  | :? UnauthorizedAccessException -> empty

let private themeName theme =
  match theme with
  | Dark -> "dark"
  | Light -> "light"

/// Writes the entries this version reads first, and then the others as they
/// were read.
let private writePreferences (writer: Utf8JsonWriter) preferences =
  writer.WriteStartObject()
  writer.WriteStartArray RecentBinariesKey
  for recent in preferences.RecentBinaries do RecentBinary.write writer recent
  writer.WriteEndArray()
  match preferences.Theme with
  | Some theme -> writer.WriteString(ThemeKey, themeName theme)
  | None -> ()
  for name, value in preferences.Others do
    writer.WritePropertyName(name: string)
    value.WriteTo writer
  writer.WriteEndObject()

let private writeFile (path: string) (preferences: Preferences) =
  let tempPath = $"{path}.{Guid.NewGuid():N}.tmp"
  Directory.CreateDirectory(Path.GetDirectoryName path) |> ignore
  try
    let json = JsonText.ofWriter (fun w -> writePreferences w preferences)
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
