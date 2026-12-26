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
open System.Globalization
open B2R2.FrontEnd.BinLifter
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.RearEnd.Visualization

/// Represents a result of the search in the toolbar.
type SearchResult =
  { /// The text that the list of results shows for it.
    Label: string
    /// Where the view goes once the result is picked.
    Target: SearchTarget }

/// Represents where the view goes once a search result is picked.
and SearchTarget =
  /// The point of the graph, in its own coordinates, that a CFG tab centers.
  | CFGPoint of gx: float * gy: float
  /// The bytes of the file, from the byte index on, that the hexdump selects
  /// and the linear view scrolls to.
  | FileRange of byteIndex: int64 * length: int64

/// Finds what the text typed in the search box names in the data of a view:
/// all of it from the start, for the list of results, or one result after or
/// before a place, for a step. The search runs once for each text or step, not
/// each time the view is drawn, and it reads no further than it needs to.
[<RequireQualifiedAccess>]
module SearchResult =
  /// The most results that a search for the list gives.
  let [<Literal>] MaxCount = 50

  /// Represents the file offsets that a search goes through: those after the
  /// origin, nearest first, or those before it.
  type private Scan =
    | After of origin: int64
    | Before of origin: int64

  let private asmLineToString (asmLine: AsmWord[]) =
    asmLine
    |> Array.fold (fun acc word -> acc + word.AsmWordValue) ""

  let private containsText (text: string) (input: string) =
    text.Contains(input, StringComparison.OrdinalIgnoreCase)

  let private layoutOrder (g: VisGraph) =
    g.Vertices
    |> Seq.map (fun v -> v.VData)
    |> Seq.sortBy (fun block -> block.Coordinate.Y, block.Coordinate.X)

  /// Returns where a result in the given block of a CFG takes the view: the
  /// center of the block.
  let targetOf (block: VisBBlock) =
    let x = block.Coordinate.X + block.Width / 2.0
    let y = block.Coordinate.Y + block.Height / 2.0
    CFGPoint(x, y)

  let private linesHolding input (block: VisBBlock) =
    (block :> IVisualizable).Visualize()
    |> Seq.map asmLineToString
    |> Seq.filter (fun line -> containsText line input)

  /// Returns the lines of the blocks of the given graph that hold the input,
  /// from the top of the layout down, each with the center of its block.
  let findInGraph (g: VisGraph) (input: string) =
    let input = input.Trim()
    layoutOrder g
    |> Seq.collect (fun block ->
      let target = targetOf block
      linesHolding input block
      |> Seq.map (fun line -> { Label = line; Target = target }))
    |> Seq.truncate MaxCount
    |> Array.ofSeq

  let private tryStopAt input block =
    linesHolding input block
    |> Seq.tryHead
    |> Option.map (fun line -> { Label = line; Target = targetOf block })

  let private stepIndex count forward current =
    match current with
    | Some index when forward && index < count - 1 -> index + 1, false
    | Some _ when forward -> 0, true
    | Some index when index > 0 -> index - 1, false
    | Some _ -> count - 1, true
    | None when forward -> 0, false
    | None -> count - 1, false

  /// Returns the block of the given graph, in the order of the layout from the
  /// top down, that comes after the one where the last match is, or unless
  /// forward the one before it, among those with lines that hold the input,
  /// along with whether the step wrapped around the end. With no last match,
  /// it is the first such block, or the last one.
  let tryStepInGraph (g: VisGraph) (input: string) forward lastMatch =
    let input = input.Trim()
    let stops = layoutOrder g |> Seq.choose (tryStopAt input) |> Array.ofSeq
    let current =
      lastMatch
      |> Option.bind (fun target ->
        Array.tryFindIndex (fun stop -> stop.Target = target) stops)
    if stops.Length = 0 then
      None
    else
      let index, wrapped = stepIndex stops.Length forward current
      Some(stops[index], wrapped)

  /// Returns the hex digits that the address of a result holds, if the input
  /// reads as hex, with or without 0x.
  let tryGetAddressDigits (input: string) =
    let digits =
      if input.StartsWith("0x", StringComparison.OrdinalIgnoreCase) then
        input.Substring 2
      else
        input
    if digits.Length > 0 && Seq.forall Uri.IsHexDigit digits then Some digits
    else None

  /// Returns the address that the input spells in hex, with or without 0x, if
  /// it does.
  let tryParseHexAddress input =
    match tryGetAddressDigits input with
    | Some digits ->
      let style = NumberStyles.HexNumber
      match UInt64.TryParse(digits, style, CultureInfo.InvariantCulture) with
      | true, addr -> Some addr
      | _ -> None
    | None ->
      None

  let private formatAddressLabel addr = $"[addr] 0x{addr:X}"

  let private isAhead scan offset =
    match scan with
    | After origin -> offset > origin
    | Before origin -> offset < origin

  let private findAddressInHexdump (doc: HexDocument) input scan =
    match tryParseHexAddress input with
    | Some addr when doc.Length > 0L
                     && addr >= doc.BaseAddress
                     && addr < doc.BaseAddress + uint64 doc.Length ->
      let byteIndex = int64 (addr - doc.BaseAddress)
      let result =
        { Label = formatAddressLabel addr
          Target = FileRange(byteIndex, 1L) }
      Seq.singleton (byteIndex, result)
      |> Seq.filter (fst >> isAhead scan)
    | _ ->
      Seq.empty

  let private tryParseHexBytes (input: string) =
    let digits = input |> String.filter (fun ch -> not (Char.IsWhiteSpace ch))
    if digits.Length = 0 || digits.Length % 2 <> 0 then
      None
    elif Seq.forall Uri.IsHexDigit digits then
      Some(Convert.FromHexString digits)
    else
      None

  let private formatHexLabel addr (matched: byte[]) =
    let hexText =
      matched
      |> Array.map (fun b -> $"{b:X2}")
      |> String.concat " "
    $"[hex] 0x{addr:X}: {hexText}"

  let private clampOffset (bytes: ReadOnlyMemory<byte>) (offset: int64) =
    int (max 0L (min offset (int64 bytes.Length)))

  (* IndexOf and LastIndexOf compare many bytes at once, which a loop of our
     own would not. *)
  let private tryFindAfter (haystack: ReadOnlyMemory<byte>) needle start =
    let rest = haystack.Span.Slice(start)
    match rest.IndexOf(ReadOnlySpan<byte>(needle: byte[])) with
    | -1 -> None
    | idx -> Some(int64 (start + idx), start + idx + 1)

  (* A match before the bound starts before it, but may end past it. *)
  let private tryFindBefore (haystack: ReadOnlyMemory<byte>) needle bound =
    let needle: byte[] = needle
    let length = min haystack.Length (bound - 1 + needle.Length)
    if length < needle.Length then
      None
    else
      let span = haystack.Span.Slice(0, length)
      match span.LastIndexOf(ReadOnlySpan<byte> needle) with
      | -1 -> None
      | idx -> Some(int64 idx, idx)

  /// Returns the offsets where the needle occurs in the haystack, in the order
  /// of the scan, each found only once it is asked for.
  let private findBytes haystack (needle: byte[]) scan =
    match scan with
    | _ when needle.Length = 0 ->
      Seq.empty
    | After origin ->
      let start = clampOffset haystack (origin + 1L)
      Seq.unfold (tryFindAfter haystack needle) start
    | Before origin ->
      let bound = clampOffset haystack origin
      Seq.unfold (tryFindBefore haystack needle) bound

  let private findPattern label addressOf bytes (needle: byte[]) scan =
    findBytes bytes needle scan
    |> Seq.map (fun offset ->
      let result =
        { Label = label (addressOf offset)
          Target = FileRange(offset, int64 needle.Length) }
      offset, result)

  let private tryGetAsciiBytes (input: string) =
    if input |> Seq.forall (fun ch -> int ch <= 0x7F) then
      Some(input |> Seq.map byte |> Array.ofSeq)
    else
      None

  /// Returns where the bytes that the input spells in hex or in ASCII occur in
  /// the given bytes, reaching into the given range of offsets, each as its
  /// offset and length.
  let findBytesWithin bytes (input: string) (first, last) =
    let input = input.Trim()
    [ tryParseHexBytes input; tryGetAsciiBytes input ]
    |> List.choose id
    |> List.collect (fun needle ->
      let length = int64 needle.Length
      findBytes bytes needle (After(first - length))
      |> Seq.takeWhile (fun offset -> offset <= last)
      |> Seq.map (fun offset -> offset, length)
      |> List.ofSeq)

  let private findHex addressOf bytes input scan =
    match tryParseHexBytes input with
    | Some needle ->
      let label addr = formatHexLabel addr needle
      findPattern label addressOf bytes needle scan
    | None ->
      Seq.empty

  let private formatAsciiLabel addr (matched: string) =
    $"[ascii] 0x{addr:X}: {matched}"

  let private findAscii addressOf bytes input scan =
    match tryGetAsciiBytes input with
    | Some needle ->
      let label addr = formatAsciiLabel addr input
      findPattern label addressOf bytes needle scan
    | None ->
      Seq.empty

  (* Each kind of match comes in the order of the scan, and the kinds that go
     first win at an offset that several share. *)
  let private findInHexdumpBy (doc: HexDocument) input scan =
    let addressOf offset = doc.BaseAddress + uint64 offset
    [ findAddressInHexdump doc input scan
      findHex addressOf doc.Bytes input scan
      findAscii addressOf doc.Bytes input scan ]

  let private fromStart = After -1L

  /// Returns the results for the input in the given hexdump: the address it
  /// names first, then the bytes it spells in hex, then those it spells in
  /// ASCII.
  let findInHexdump doc (input: string) =
    findInHexdumpBy doc (input.Trim()) fromStart
    |> Seq.concat
    |> Seq.truncate MaxCount
    |> Seq.map snd
    |> Array.ofSeq

  let private tryFirst scan (matches: seq<int64 * SearchResult> list) =
    let heads = List.choose Seq.tryHead matches
    match scan, heads with
    | _, [] -> None
    | After _, _ -> Some(snd (List.minBy fst heads))
    | Before _, _ -> Some(snd (List.maxBy fst heads))

  let private wrapAround = function
    | After _ -> fromStart
    | Before _ -> Before Int64.MaxValue

  (* Past the end, the step goes around from the other end, which brings it
     back to where it started when that is the only match. *)
  let private step findBy scan =
    match tryFirst scan (findBy scan) with
    | Some result ->
      Some(result, false)
    | None ->
      let scan = wrapAround scan
      tryFirst scan (findBy scan) |> Option.map (fun result -> result, true)

  let private scanOf forward origin =
    if forward then After origin else Before origin

  /// Returns the first result in the given hexdump after the given byte index,
  /// or unless forward the last one before it, along with whether the step
  /// wrapped around the end for want of one.
  let tryStepInHexdump doc (input: string) forward origin =
    step (findInHexdumpBy doc (input.Trim())) (scanOf forward origin)

  let private formatSectionLabel addr (matched: string) =
    $"[section] 0x{addr:X}: {matched}"

  let private holdsAddress digits (addr: uint64) =
    match digits with
    | Some(digits: string) -> containsText $"{addr:x}" digits
    | None -> false

  let private formatDisasmLabel addr (matched: string) =
    $"[disasm] 0x{addr:X}: {matched}"

  let private formatExternalLabel addr (matched: string) =
    $"[ext] 0x{addr:X}: {matched}"

  let private findInItem digits readText input item =
    match item with
    | SectionHeader(loc, name, _, false) when containsText name input ->
      [ { Label = formatSectionLabel loc.Address name
          Target = FileRange(int64 loc.Offset, 1L) } ]
    | Disassembly(loc, disasm) ->
      let target = FileRange(int64 loc.Offset, int64 loc.ItemLength)
      let text = readText loc.Address disasm
      [ if holdsAddress digits loc.Address then
          { Label = formatAddressLabel loc.Address; Target = target }
        else
          ()
        if containsText text input then
          { Label = formatDisasmLabel loc.Address text; Target = target }
        else
          () ]
    | LinkageTableHeader(loc, name) when containsText name input ->
      [ { Label = formatExternalLabel loc.Address name
          Target = FileRange(int64 loc.Offset, 1L) } ]
    | _ ->
      []

  let private itemIndices doc scan =
    let clamp (offset: int64) = int (max 0L (min offset doc.LinearTotalLength))
    let firstAtOrAfter offset =
      LinearDocument.findFirstIndexAtOrAfterOffset doc (clamp offset)
    match scan with
    | After origin ->
      seq { firstAtOrAfter (origin + 1L) .. doc.LinearItems.Count - 1 }
    | Before origin ->
      seq { firstAtOrAfter origin - 1 .. -1 .. 0 }

  (* Only the text of an input that reads as hex can be part of an address, so
     no other input spells out the address of each instruction. *)
  let private findInItems doc readText input scan =
    let digits = tryGetAddressDigits input
    itemIndices doc scan
    |> Seq.collect (fun index ->
      let item = doc.LinearItems[index]
      let offset = int64 (LinearItem.location item).Offset
      findInItem digits readText input item
      |> List.map (fun result -> offset, result))

  let private findInLinearViewBy doc readText input scan =
    let bytes = doc.BinHandle.File.RawBytes
    let addressOf = LinearDocument.getAddressOfOffset doc
    [ findInItems doc readText input scan
      findHex addressOf bytes input scan
      findAscii addressOf bytes input scan ]

  /// Returns the results for the input in the given linear view, in the order
  /// of their file offsets: the addresses, the instructions and the names that
  /// hold it, and the bytes it spells in hex or in ASCII. The given function
  /// reads an instruction, at its address with its disassembly, as the view
  /// shows it.
  let findInLinearView (doc: LinearDocument) readText (input: string) =
    findInLinearViewBy doc readText (input.Trim()) fromStart
    |> Seq.collect (Seq.truncate MaxCount)
    |> Seq.sortBy fst
    |> Seq.truncate MaxCount
    |> Seq.map snd
    |> Array.ofSeq

  /// Returns the first result in the given linear view after the given file
  /// offset, or unless forward the last one before it, along with whether the
  /// step wrapped around the end for want of one. The given function reads an
  /// instruction as the view shows it.
  let tryStepInLinearView doc readText (input: string) forward origin =
    let findBy = findInLinearViewBy doc readText (input.Trim())
    step findBy (scanOf forward origin)
