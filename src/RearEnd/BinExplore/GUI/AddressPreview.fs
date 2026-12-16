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

/// Provides the previews of what is at an address, as the views show them on
/// a right click: the disassembly of its code, or else its bytes.
[<RequireQualifiedAccess>]
module B2R2.RearEnd.BinExplore.GUI.AddressPreview

open B2R2
open B2R2.FrontEnd.BinFile

let [<Literal>] private MaxInstructions = 8

let [<Literal>] private MaxBytes = 48

let [<Literal>] private BytesPerLine = 16

/// Returns the file offset of the given address, if the file of the given
/// document has bytes there.
let tryOffsetOf (doc: LinearDocument) addr =
  let file = doc.BinHandle.File
  if file.IsAddrMappedToFile addr then Some (file.GetBoundedPointer addr).Offset
  else None

/// Returns the index of the instruction at the given address in the given
/// document, if it has one there.
let private tryInstructionIndexAt doc addr =
  tryOffsetOf doc addr
  |> Option.bind (LinearProjection.tryFindRowIndexAtOffset doc)
  |> Option.filter (fun index ->
    match doc.LinearItems[index] with
    | Disassembly _ | LinkageTableEntry _ -> true
    | _ -> false)

/// Returns the lines of the instructions from the item at the given index of
/// the given document on: those of its code up to the next header or the next
/// bytes, as many as a preview takes.
let private instructionLines doc index =
  let rec loop index acc =
    match LinearDocument.tryGetItem doc index with
    | Some(Disassembly(loc, disasm))
    | Some(LinkageTableEntry(loc, disasm))
      when List.length acc < MaxInstructions ->
      loop (index + 1) ($"0x{loc.Address:X}  {disasm}" :: acc)
    | _ ->
      List.rev acc
  loop index []

let private asciiOf value =
  if value >= 0x20uy && value <= 0x7Euy then string (char value) else "."

/// Returns the lines of the bytes from the given file offset of the given
/// address on, in hex and in ASCII.
let private byteLines (doc: LinearDocument) (addr: Addr) offset =
  let bytes = doc.BinHandle.File.RawBytes
  let length = min MaxBytes (bytes.Length - offset)
  let hexWidth = BytesPerLine * 3 - 1
  bytes.Slice(offset, length).ToArray()
  |> Array.chunkBySize BytesPerLine
  |> Array.mapi (fun line chunk ->
    let lineAddr = addr + uint64 (line * BytesPerLine)
    let hex = chunk |> Array.map (fun b -> $"{b:X2}") |> String.concat " "
    let ascii = chunk |> Array.map asciiOf |> String.concat ""
    $"0x{lineAddr:X}  {hex.PadRight hexWidth}  {ascii}")
  |> List.ofArray

/// Returns the lines that preview what is at the given address of the given
/// document: the disassembly of its code, or else its bytes, if the file has
/// them.
let lines doc addr =
  match tryInstructionIndexAt doc addr, tryOffsetOf doc addr with
  | Some index, _ -> instructionLines doc index
  | None, Some offset -> byteLines doc addr offset
  | None, None -> [ "No bytes in the file" ]

/// Returns the disassembly of the instruction at the given address of the
/// given document, if it has one there.
let tryInstructionLine doc addr =
  tryInstructionIndexAt doc addr
  |> Option.bind (fun index -> instructionLines doc index |> List.tryHead)

/// Returns the title of a preview of the given address: the address, along
/// with the name of the function there and the section it is in, if any.
let title (doc: LinearDocument) addr =
  let name =
    match doc.FunctionNames.TryGetValue addr with
    | true, name -> $" <{name}>"
    | false, _ -> ""
  match BinFileOps.tryFindSectionNameByAddr doc.BinHandle.File addr with
  | Ok section -> $"0x{addr:X}{name} ({section})"
  | Error _ -> $"0x{addr:X}{name}"
