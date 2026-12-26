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

/// Tells the comment that the linear view shows beside an instruction, which
/// the search reads as well, so that it finds what the view shows: what the
/// instruction refers to, in place of what its disassembly says, or else what
/// its disassembly says, either followed by how many refer to it.
[<RequireQualifiedAccess>]
module B2R2.RearEnd.BinExplore.GUI.InstructionComment

open System
open B2R2
open B2R2.FrontEnd.BinFile
open B2R2.FrontEnd.BinLifter

/// The delimiter that a comment opens with when the disassembly has none.
let [<Literal>] private DefaultDelimiter = " ; "

let private nameOf (doc: LinearDocument) addr =
  match doc.FunctionNames.TryGetValue addr with
  | true, name -> Some name
  | false, _ -> None

/// Names the place of the given address, if the file of the given document
/// has no bytes there for the view to show: its section, if any.
let private unshownIn (doc: LinearDocument) addr =
  let file = doc.BinHandle.File
  if file.IsAddrMappedToFile addr then
    None
  else
    match BinFileOps.tryFindSectionNameByAddr file addr with
    | Ok name -> Some name
    | Error _ -> Some "no file bytes"

/// Tells what the instruction at the given address refers to, and how many
/// refer to it unless it starts a function, whose header tells of that.
let private tellReferences doc xrefs addr =
  match xrefs with
  | Some xrefs ->
    let tellFrom = CrossReferenceItem.tellFrom (nameOf doc) (unshownIn doc)
    let isEntry = (doc: LinearDocument).FunctionNames.ContainsKey addr
    let refsTo = if isEntry then None else CrossReferenceItem.tellTo xrefs addr
    tellFrom xrefs addr, refsTo
  | None ->
    None, None

/// Makes the piece of the given word of the comment that the disassembly has,
/// which goes to the address that it names, if any, though no cross reference
/// proves that the instruction refers there. An address that the file of the
/// given document has no bytes for is dimmed along with its place.
let private nativePiece doc (word: AsmWord) =
  let text = word.AsmWordValue
  match CrossReferenceItem.tryCommentAddress [| word |] with
  | Some addr ->
    match unshownIn doc addr with
    | Some place ->
      { CommentPiece.plain $"{text} [{place}]" with
          IsDim = true
          Destination = Some addr }
    | None ->
      { CommentPiece.plain text with Destination = Some addr }
  | None ->
    CommentPiece.plain text

/// Makes the given piece of the given word go where the last piece that goes
/// somewhere does, if the word is the name of the symbol that follows its
/// address, along with the last such piece.
let private followAddress last (word: AsmWord) (piece: CommentPiece) =
  let isName = not (String.IsNullOrWhiteSpace word.AsmWordValue)
  match last, piece with
  | _, { Destination = Some _ } ->
    piece, Some piece
  | Some(last: CommentPiece), _ when isName ->
    { piece with Destination = last.Destination; IsDim = last.IsDim }, Some last
  | _ ->
    piece, last

let private nativePieces doc (comment: AsmWord[]) =
  let isComment word = word.AsmWordKind = AsmWordKind.Comment
  let pieceOf last word = followAddress last word (nativePiece doc word)
  match Array.filter isComment comment with
  | [||] -> None
  | words -> Array.mapFold pieceOf None words |> fst |> List.ofArray |> Some

/// Returns the delimiter that opens the given words of a comment, or the one
/// that a comment of a listing opens with if they have none.
let private delimiterOf (comment: AsmWord[]) =
  comment
  |> Array.tryFind (fun word -> word.AsmWordKind = AsmWordKind.CommentDelimiter)
  |> Option.map (fun word -> word.AsmWordValue)
  |> Option.defaultValue DefaultDelimiter

/// Returns the comment that the linear view of the given document shows beside
/// the instruction at the given address, given the cross references that have
/// come, if any, and the words of the comment that its disassembly has: the
/// delimiter that it opens with, and its pieces, if it has any.
let tryTell doc xrefs addr comment =
  let refsFrom, refsTo = tellReferences doc xrefs addr
  let first = refsFrom |> Option.orElse (nativePieces doc comment)
  CrossReferenceItem.joinCommentPieces [ first; refsTo ]
  |> Option.map (fun pieces -> delimiterOf comment, pieces)

let private commentLength (comment: AsmWord[]) =
  comment |> Array.sumBy (fun word -> word.AsmWordValue.Length)

let private textOf (delimiter: string, pieces: CommentPiece list) =
  let phrases = pieces |> List.map (fun piece -> piece.Phrase)
  delimiter + String.concat "" phrases

/// Returns a function that reads an instruction of the given document as its
/// linear view shows it, given the cross references that have come, if any:
/// the given disassembly of the instruction at the given address, which ends
/// with the comment that the disassembler gives, with the comment that the
/// view shows in its place.
let readerOf (doc: LinearDocument) xrefs =
  fun addr (disasm: string) ->
    let comment = LinearDocument.commentOf doc addr
    let bodyLength = max 0 (disasm.Length - commentLength comment)
    let body = disasm.Substring(0, bodyLength)
    match tryTell doc xrefs addr comment with
    | Some told -> body + textOf told
    | None -> body
