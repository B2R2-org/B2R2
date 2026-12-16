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

namespace B2R2.RearEnd.BinExplore.GUI

open System

/// Represents what the views mark of the search in the toolbar, all the places
/// it finds among those they show, so that what it looks for stands out as
/// one steps through it.
type SearchHighlight =
  { /// The text that the search looks for, which the views mark wherever the
    /// search reads text.
    Term: string
    /// The hex digits that an address holds to match, if the text reads as
    /// hex.
    HexDigits: string option
    /// The bytes found among those that a view draws, each as its file offset
    /// and length.
    FoundBytes: (int64 * int64) list
    /// Where the last step or pick went, which the views mark apart from the
    /// other matches.
    CurrentMatch: SearchTarget option }

[<RequireQualifiedAccess>]
module SearchHighlight =
  /// Returns what the views mark of the given search, if it has text, short of
  /// the bytes, which depend on what a view draws.
  let tryOfSearch (search: SearchState) =
    let text = search.Query.Trim()
    if text.Length = 0 then
      None
    else
      Some
        { Term = text
          HexDigits = SearchResult.tryGetAddressDigits text
          FoundBytes = []
          CurrentMatch = search.LastMatch }

  /// Adds the bytes found in the given bytes that reach into the given range
  /// of offsets, from the first to the last.
  let withBytesIn bytes range highlight =
    let found = SearchResult.findBytesWithin bytes highlight.Term range
    { highlight with FoundBytes = found }

  let private findAll (needle: string) (text: string) =
    let rec loop from acc =
      match text.IndexOf(needle, from, StringComparison.OrdinalIgnoreCase) with
      | -1 -> List.rev acc
      | index -> loop (index + needle.Length) ((index, needle.Length) :: acc)
    if needle.Length = 0 then [] else loop 0 []

  /// Returns where the text of the search occurs in the given text, case
  /// aside, each as its start and length.
  let findText highlight text = findAll highlight.Term text

  /// Returns where the digits that an address holds to match occur in the
  /// given text past its 0x, each as its start and length.
  let findDigits highlight (text: string) =
    let prefix = if text.StartsWith "0x" then 2 else 0
    match highlight.HexDigits with
    | Some digits ->
      findAll digits (text.Substring prefix)
      |> List.map (fun (start, length) -> start + prefix, length)
    | None ->
      []

  /// Returns the bytes found among those of the given range, from its offset on
  /// for its length, each as its index in the range, its count, and whether
  /// it is the current match.
  let bytesIn highlight (offset: int64, length: int64) =
    highlight.FoundBytes
    |> List.choose (fun (start, count) ->
      let first = max start offset
      let until = min (start + count) (offset + length)
      if first < until then
        let isCurrent = highlight.CurrentMatch = Some(FileRange(start, count))
        Some(int (first - offset), int (until - first), isCurrent)
      else
        None)

  /// Tells whether the given target is where the last step or pick went.
  let isCurrent highlight target = highlight.CurrentMatch = Some target
