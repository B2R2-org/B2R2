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


namespace B2R2.RearEnd.BinExplore

open System.Text.Json
open System.Text.Json.Serialization

/// Represents a binary opened lately as it is remembered across sessions: a
/// file, and the slice of it by the name of its architecture when the file is
/// a universal binary. A name rather than an index is kept, since a name still
/// finds the slice once the file has been built again.
[<JsonConverter(typeof<RecentBinaryConverter>)>]
type RecentBinary =
  { /// The full path of the file.
    FilePath: string
    /// The architecture name of the slice, or None for a file opened whole.
    SliceName: string option }

/// Converts a recent binary to JSON and back. A file opened whole is written
/// as its path alone, which is all an older BinExplore wrote of any file, and
/// a slice as an object of its path and its name.
and RecentBinaryConverter() =
  inherit JsonConverter<RecentBinary>()

  static member private TryGetString(element: JsonElement, name: string) =
    match element.TryGetProperty name with
    | true, value when value.ValueKind = JsonValueKind.String ->
      Some(value.GetString())
    | _ ->
      None

  static member private OfSlice(element: JsonElement) =
    let get name = RecentBinaryConverter.TryGetString(element, name)
    match get "path", get "slice" with
    | Some path, Some slice ->
      { FilePath = path; SliceName = Some slice }
    | _ ->
      raise (JsonException "A slice is remembered by its path and its name.")

  override _.Read(reader, _, _) =
    match reader.TokenType with
    | JsonTokenType.String ->
      { FilePath = reader.GetString(); SliceName = None }
    | JsonTokenType.StartObject ->
      JsonElement.ParseValue(&reader) |> RecentBinaryConverter.OfSlice
    | _ ->
      raise (JsonException "A recent binary is a path or a slice of one.")

  override _.Write(writer, recent, _) =
    match recent.SliceName with
    | None ->
      writer.WriteStringValue recent.FilePath
    | Some slice ->
      writer.WriteStartObject()
      writer.WriteString("path", recent.FilePath)
      writer.WriteString("slice", slice)
      writer.WriteEndObject()

/// Provides functions to remember binaries.
[<RequireQualifiedAccess>]
module RecentBinary =
  /// Returns how the given binary is remembered.
  let ofTarget (target: BinaryTarget) =
    { FilePath = target.Path
      SliceName = target.Slice |> Option.map (fun slice -> slice.ArchName) }

  /// Returns the path of the given binary, followed by the name of its slice
  /// when it has one.
  let toString recent =
    match recent.SliceName with
    | Some slice -> $"{recent.FilePath} [{slice}]"
    | None -> recent.FilePath
