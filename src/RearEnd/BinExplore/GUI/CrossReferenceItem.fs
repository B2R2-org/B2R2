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
open System.Collections.Generic
open System.Globalization
open B2R2
open B2R2.FrontEnd.BinLifter
open B2R2.MiddleEnd

/// Provides the ways that the UI tells of a cross reference and goes to either
/// end of it.
[<RequireQualifiedAccess>]
module CrossReferenceItem =
  /// Returns where the instruction of the given reference is, as the name of
  /// its function, which the given function looks up by entry, and its offset
  /// from the entry.
  let labelWith (nameOf: Addr -> string option) xref =
    match nameOf xref.FunctionEntry with
    | Some name when xref.Source = xref.FunctionEntry -> name
    | Some name -> $"{name}+0x{xref.Source - xref.FunctionEntry:X}"
    | None -> $"0x{xref.Source:X}"

  /// Returns what the given reference refers to, as its address and the name
  /// of the function there, which the given function looks up, if any.
  let targetLabelWith (nameOf: Addr -> string option) xref =
    match nameOf xref.Target with
    | Some name -> $"0x{xref.Target:X} <{name}>"
    | None -> $"0x{xref.Target:X}"

  let private isControl xref =
    match xref.Kind with
    | CrossReferenceKind.Call | CrossReferenceKind.Jump -> true
    | CrossReferenceKind.Read | CrossReferenceKind.Write -> false

  /// Returns the mark of how the given data references, which share both of
  /// their ends, access the memory: (r), (w), or (rw).
  let private accessMark (xrefs: CrossReference[]) =
    let does kind = xrefs |> Array.exists (fun xref -> xref.Kind = kind)
    match does CrossReferenceKind.Read, does CrossReferenceKind.Write with
    | true, true -> "(rw)"
    | true, false -> "(r)"
    | false, _ -> "(w)"

  /// Merges the data references among the given ones whose ends, which the
  /// given function returns, are the same, each with the mark of how they
  /// access the memory. A call or a jump stays on its own, without a mark,
  /// before them. One that goes through a slot, as that of an import does,
  /// reads the slot to do so, and the read is left out as a part of it.
  let private merge endOf (xrefs: CrossReference[]) =
    let controls = Array.filter isControl xrefs
    let controlEnds = controls |> Array.map endOf |> HashSet
    let accesses =
      xrefs
      |> Array.filter (fun xref -> not (controlEnds.Contains(endOf xref)))
      |> Array.groupBy endOf
      |> Array.map (fun (_, group) -> group[0], Some(accessMark group))
    Array.append (controls |> Array.map (fun xref -> xref, None)) accesses

  let private sourceOf (xref: CrossReference) = xref.Source

  let private targetOf (xref: CrossReference) = xref.Target

  /// Tells of the given merged reference as its target sees it: where it
  /// comes from, and how it refers.
  let private tellSource nameOf (xref: CrossReference, mark) =
    match mark with
    | Some mark -> $"{labelWith nameOf xref} {mark}"
    | None -> $"{xref.Kind} from {labelWith nameOf xref}"

  /// Tells of the given merged reference beside the instruction that makes
  /// it, whose mnemonic already tells a call or a jump.
  let private tellTargetBeside nameOf (xref: CrossReference, mark) =
    match mark with
    | Some mark -> $"{targetLabelWith nameOf xref} {mark}"
    | None -> targetLabelWith nameOf xref

  /// Returns the message that goes to the instruction of the given reference,
  /// which going back returns from.
  let goToSource (functions: Map<Addr, FunctionItem>) xref =
    match Map.tryFind xref.FunctionEntry functions with
    | Some fn -> Navigate(OpenCFGTabAt(fn, xref.Source))
    | None -> Navigate(OpenLinearViewAt xref.Source)

  /// Returns the message that goes to what the given reference refers to: the
  /// CFG of a function that it calls or jumps to, or else the bytes there.
  /// Going back returns from there.
  let goToTarget (functions: Map<Addr, FunctionItem>) xref =
    match xref.Kind, Map.tryFind xref.Target functions with
    | CrossReferenceKind.Call, Some fn
    | CrossReferenceKind.Jump, Some fn -> Navigate(OpenCFGTab fn)
    | _ -> Navigate(OpenLinearViewAt xref.Target)

  /// Tells how far the collection of cross references has gone, unless it has
  /// come to its end.
  let progressNote = function
    | CrossReferenceState.NotStarted
    | CrossReferenceState.Started ->
      Some "Collecting cross references..."
    | CrossReferenceState.CallsReady(_, finished, total) ->
      Some $"Collecting data references ({finished}/{total})..."
    | CrossReferenceState.Failed reason ->
      Some $"Failed to collect cross references: {reason}"
    | CrossReferenceState.Ready _ ->
      None

  /// Lists the references to the given address that have come so far, up to
  /// the given number, each as the text that tells of it along with the
  /// reference itself, and the number of those that the list leaves out.
  let listTo (functions: Map<Addr, FunctionItem>) state limit (addr: Addr) =
    let nameOf addr = Map.tryFind addr functions |> Option.map (fun f -> f.Name)
    match CrossReferenceState.tryGetCrossReferences state with
    | Some xrefs ->
      let all = merge sourceOf (xrefs.To(addr))
      let shown = Array.truncate limit all
      let entries =
        shown
        |> Array.map (fun (xref, mark) -> tellSource nameOf (xref, mark), xref)
        |> List.ofArray
      entries, all.Length - shown.Length
    | None ->
      [], 0

  /// Lists all the references to any of the given addresses, all of which
  /// stand for the same thing, that have come so far, each as where its
  /// instruction is, along with how it accesses the memory if it reads or
  /// writes, and the reference itself.
  let listAllToAny (functions: Map<Addr, FunctionItem>) state addrs =
    let nameOf addr = Map.tryFind addr functions |> Option.map (fun f -> f.Name)
    let locate (xref, mark) =
      match mark with
      | Some mark -> $"{labelWith nameOf xref} {mark}", xref
      | None -> labelWith nameOf xref, xref
    match CrossReferenceState.tryGetCrossReferences state with
    | Some xrefs ->
      addrs |> Array.collect xrefs.To |> merge sourceOf |> Array.map locate
    | None ->
      [||]

  /// Lists all the references to the given address that have come so far, as
  /// listAllToAny does.
  let listAllTo functions state (addr: Addr) =
    listAllToAny functions state [| addr |]

  let [<Literal>] private MaxCommentReferences = 3

  /// The length that a comment of a listing is cut to.
  let [<Literal>] MaxCommentLength = 120

  /// Cuts the given pieces of a comment so that their texts take no more than
  /// the length that a comment is cut to.
  let private cut pieces =
    let rec loop room acc = function
      | [] ->
        List.rev acc
      | (piece: CommentPiece) :: rest when piece.Phrase.Length <= room ->
        loop (room - piece.Phrase.Length) (piece :: acc) rest
      | piece :: _ ->
        let text = piece.Phrase.Substring(0, max 0 (room - 3)) + "..."
        List.rev ({ piece with Phrase = text } :: acc)
    loop MaxCommentLength [] pieces

  let private plain text = [ CommentPiece.plain text ]

  /// Names a few of the given merged references, each of which the given
  /// function tells of as a piece of a comment, and counts the rest.
  let private nameFew tell (entries: (CrossReference * string option)[]) =
    let named =
      entries
      |> Array.truncate MaxCommentReferences
      |> Array.map (tell >> List.singleton)
      |> List.ofArray
      |> List.reduce (fun named next -> named @ plain ", " @ next)
    let hidden = entries.Length - MaxCommentReferences
    if hidden > 0 then named @ plain $", +{hidden}" else named

  /// Tells of the given merged reference beside its instruction as a piece of
  /// a comment that goes to its target, dimmed along with the place that the
  /// given function names when the listing has no bytes to show there.
  let private tellTargetPiece nameOf unshownIn (xref, mark) =
    let text = tellTargetBeside nameOf (xref, mark)
    let target = (xref: CrossReference).Target
    match unshownIn target with
    | Some place ->
      { CommentPiece.plain $"{text} [{place}]" with
          IsDim = true
          Destination = Some target }
    | None ->
      { CommentPiece.plain text with Destination = Some target }

  /// Tells of the references that the instruction at the given address makes,
  /// as pieces of a comment beside it, if it makes any. The given function
  /// names the place of a target that the listing cannot show.
  let tellFrom nameOf unshownIn (xrefs: CrossReferences) addr =
    match xrefs.From(addr) with
    | [||] ->
      None
    | refs ->
      merge targetOf refs
      |> nameFew (tellTargetPiece nameOf unshownIn)
      |> Some

  /// Tells how many references refer to the given address, as a piece of a
  /// comment of a listing that stands for them, if any refers there. It
  /// counts the data references of one instruction as one, as the list of the
  /// references does.
  let tellTo (xrefs: CrossReferences) addr =
    match (merge sourceOf (xrefs.To(addr))).Length with
    | 0 ->
      None
    | n ->
      let noun = if n = 1 then "XREF" else "XREFs"
      Some [ { CommentPiece.plain $"{n} {noun}" with ListsReferences = true } ]

  /// Returns the instruction that refers to the given address, if it is the
  /// only one that does.
  let trySoleSource (xrefs: CrossReferences) addr =
    match merge sourceOf (xrefs.To(addr)) with
    | [| xref, _ |] -> Some xref.Source
    | _ -> None

  /// Joins the given parts of the text of a comment of a listing, each a list
  /// of pieces, into one, unless it has none of them. The delimiter that opens
  /// the comment is left to the listing.
  let joinCommentPieces parts =
    match List.choose id parts with
    | [] ->
      None
    | parts ->
      let joined =
        parts |> List.reduce (fun acc next -> acc @ plain " | " @ next)
      Some(cut joined)

  /// Returns the reference from the instruction at the given address that a
  /// double click follows: a call or a jump before any data reference.
  let tryPrimaryReference (xrefs: CrossReferences) addr =
    let from = xrefs.From(addr)
    match Array.tryFind isControl from with
    | Some xref -> Some xref
    | None -> Array.tryHead from

  /// Returns the address that the references to the given word are to, in the
  /// line of the given address: where the word leads, if anywhere, or the
  /// address of the line if the word is that, or the value that it spells if
  /// something refers there, or else what the instruction refers to. Without
  /// any of them, it is the value, or else the address of the line.
  let referredAddress state (word: AsmWord) link addr =
    let xrefs = CrossReferenceState.tryGetCrossReferences state
    let isReferred target =
      xrefs |> Option.exists (fun xrefs -> xrefs.To(target).Length > 0)
    let primary =
      xrefs
      |> Option.bind (fun xrefs -> tryPrimaryReference xrefs addr)
      |> Option.map (fun xref -> xref.Target)
    match link, word.AsmWordKind with
    | Some target, _ ->
      target
    | None, AsmWordKind.Address ->
      addr
    | None, AsmWordKind.Value ->
      let value = SearchResult.tryParseHexAddress word.AsmWordValue
      Option.filter isReferred value
      |> Option.orElse primary
      |> Option.orElse value
      |> Option.defaultValue addr
    | None, _ ->
      Option.defaultValue addr primary

  /// Returns where a double click on the given address goes: where its
  /// instruction refers, or else back to the one reference to it, if that is
  /// the only one.
  let tryDefaultDestination (xrefs: CrossReferences) addr =
    match tryPrimaryReference xrefs addr with
    | Some xref -> Some xref.Target
    | None -> trySoleSource xrefs addr

  let private tryParseHex (text: string) =
    let style = NumberStyles.HexNumber
    if text.StartsWith("0x", StringComparison.OrdinalIgnoreCase) then
      match UInt64.TryParse(text[2..], style, CultureInfo.InvariantCulture) with
      | true, addr -> Some addr
      | false, _ -> None
    else
      None

  /// Returns the address that the comment of the given words of a disassembly
  /// names, if any, as that of an instruction that computes an address does.
  /// A double click goes there, though no cross reference proves that the
  /// instruction refers there.
  let tryCommentAddress (words: AsmWord[]) =
    words
    |> Array.tryPick (fun word ->
      match word.AsmWordKind with
      | AsmWordKind.Comment -> tryParseHex word.AsmWordValue
      | _ -> None)
