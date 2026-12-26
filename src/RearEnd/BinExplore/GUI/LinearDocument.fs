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

open System.Collections.Generic
open B2R2
open B2R2.FrontEnd
open B2R2.FrontEnd.BinFile
open B2R2.FrontEnd.BinLifter
open B2R2.MiddleEnd
open B2R2.RearEnd.BinExplore

/// Represents the shared linear-view document data.
type LinearDocument =
  { LinearBaseAddress: Addr
    LinearTotalLength: int64
    LinearItems: ResizeArray<LinearItem>
    Metrics: LinearDocumentMetrics
    BinHandle: BinHandle
    LiftingUnit: LiftingUnit
    /// Builds the disassembly of an instruction as the view shows it, with
    /// the address of a symbol beside its name.
    Disassembler: IDisasmBuilder
    FunctionNames: IDictionary<Addr, string>
    /// The words of the comment that the disassembler gives each instruction
    /// of the functions that has one, by its address. The view shows another
    /// comment in its place once cross references tell more.
    NativeComments: IDictionary<Addr, AsmWord[]> }

/// Stores layout-oriented metrics computed once when the linear document is
/// built.
and LinearDocumentMetrics =
  { AddressDigits: int
    MaxTextChars: int }

/// Describes the location of a linear-view item within the loaded binary.
/// Different item kinds can share this contract while keeping their payloads
/// separate.
and ILinearItemLocation =
  /// Runtime address where this item begins.
  abstract Address: Addr
  /// Zero-based file offset where this item begins.
  abstract Offset: int
  /// Length of the represented binary region in bytes.
  abstract ItemLength: int

/// Represents the concrete location of a linear-view item. This is the default
/// implementation used by the initial byte-only linear view.
and LinearItemLocation =
  { Address: Addr
    Offset: int
    ItemLength: int }
  interface ILinearItemLocation with
    member this.Address = this.Address
    member this.Offset = this.Offset
    member this.ItemLength = this.ItemLength

/// Represents a renderable item in the linear view.
and LinearItem =
  /// Represents a single raw byte that has not yet been lifted to a richer
  /// semantic form.
  | RawByte of ILinearItemLocation * byte
  /// Represents a synthetic listing row marking the start of a section.
  | SectionHeader of ILinearItemLocation * string * linkage: bool * nobit: bool
  /// Represents a disassembled instruction.
  | Disassembly of ILinearItemLocation * disasm: string
  /// Represents a function header, which is a synthetic listing row marking the
  /// start of a function.
  | FunctionHeader of ILinearItemLocation * name: string
  /// Represents a linkage table entry header.
  | LinkageTableHeader of ILinearItemLocation * name: string
  /// Represents an entry in the PLT or other linkage table.
  | LinkageTableEntry of ILinearItemLocation * disasm: string

[<RequireQualifiedAccess>]
module LinearDocument =
  let private isCommentWord word =
    match word.AsmWordKind with
    | AsmWordKind.CommentDelimiter | AsmWordKind.Comment -> true
    | _ -> false

  /// Splits the given words of a disassembly into those of the instruction and
  /// those of its comment, which come last.
  let splitComment (words: AsmWord[]) =
    Array.partition (isCommentWord >> not) words

  let private joinWords (words: AsmWord[]) =
    words |> Array.map (fun word -> word.AsmWordValue) |> String.concat ""

  (* The disassembly of an instruction is the text of its words, of which those
     of its comment are kept apart for the view to replace. *)
  let private buildInstructionInfo brew (builder: IDisasmBuilder) =
    let disasms = Dictionary<Addr, string * uint32>()
    let comments = Dictionary<Addr, AsmWord[]>()
    for fn in (brew: BinaryBrew<_, _>).Functions.Sequence do
      for v in fn.CFG.Vertices do
        for ins in v.VData.Internals.Instructions do
          let words = ins.Decompose builder
          disasms[ins.Address] <- joinWords words, ins.Length
          match splitComment words with
          | _, [||] -> ()
          | _, comment -> comments[ins.Address] <- comment
    disasms, comments

  /// Returns the end of the bytes of the section that comes last among those
  /// before the given address, if any has bytes.
  let private tryEndOfBytesBefore (addr: Addr) (sections: SectionItem list) =
    sections
    |> List.choose (fun section ->
      match section.Section.Offset with
      | Some offset when section.Section.FileSize > 0UL
                         && section.Address < addr ->
        Some(section.Address, offset + section.Section.FileSize)
      | _ ->
        None)
    |> List.sortBy fst
    |> List.tryLast
    |> Option.map snd

  /// Returns the file offset that the header of the given one of the sections
  /// goes to, if any. A section without bytes, such as .bss, may have no offset
  /// of its own. Its header then follows the bytes of the section before it,
  /// which is where an ELF file says that it is.
  let tryHeaderOffset sections (section: SectionItem) =
    section.Section.Offset
    |> Option.orElseWith (fun () ->
      tryEndOfBytesBefore section.Address sections)
    |> Option.map int

  let private tryGetSectionInfo sections (section: SectionItem) =
    let sec = section.Section
    let isLinkage = sec.Kind = DynamicLinkageSection
    let isNoBit = sec.Kind = UninitializedDataSection || sec.Offset.IsNone
    tryHeaderOffset sections section
    |> Option.map (fun offset ->
      let location =
        { Address = section.Address
          Offset = offset
          ItemLength = 0 } (* header itself in LinearView has no length *)
      location, isLinkage, isNoBit)

  let private buildSectionHeadersByOffset sections =
    sections
    |> List.choose (fun section ->
      tryGetSectionInfo sections section
      |> Option.map (fun (loc, isLinkage, isNoBit) ->
        let iloc = loc :> ILinearItemLocation
        loc.Offset, SectionHeader(iloc, section.Name, isLinkage, isNoBit))
    )
    |> List.groupBy fst
    |> List.map (fun (offset, items) -> offset, items |> List.map snd)
    |> dict

  let private buildFunctionNameMap (brew: BinaryBrew<_, _>) =
    brew.Functions.Sequence
    |> Seq.map (fun fn -> fn.EntryPoint, fn.Name)
    |> dict

  let private appendFunctionHeaderIfExists items funcNames addr offset =
    match (funcNames: IDictionary<_, _>).TryGetValue addr with
    | true, name ->
      let location =
        { Address = addr
          Offset = offset
          ItemLength = 0 } (* header itself has no length in LinearView *)
      (items: ResizeArray<_>).Add(FunctionHeader(location, name))
    | false, _ ->
      ()

  let private buildItems brew bytes sections funcNames builder =
    let bytes: byte[] = bytes
    let lifter = (brew: BinaryBrew<_, _>).BinHandle.NewLiftingUnit()
    let disasms, comments = buildInstructionInfo brew builder
    let secHeaders = buildSectionHeadersByOffset sections
    let items = ResizeArray<LinearItem>(bytes.Length + secHeaders.Count)
    let mutable baseAddress = 0UL
    let mutable baseOffset = 0
    let mutable nextInsAddr = 0UL
    let mutable isLinkageSection = false
    for i = 0 to bytes.Length - 1 do
      match secHeaders.TryGetValue i with
      | true, sectionHeaders ->
        for header in sectionHeaders do
          items.Add header
          match header with
          | SectionHeader(loc, _, isLinkage, false) ->
            baseAddress <- loc.Address
            baseOffset <- loc.Offset
            nextInsAddr <- 0UL
            isLinkageSection <- isLinkage
          | _ ->
            ()
      | _ ->
        ()
      let addr = baseAddress + uint64 (i - baseOffset)
      appendFunctionHeaderIfExists items funcNames addr i
      match disasms.TryGetValue addr with
      | true, (disasm, insLen) ->
        let location =
          { Address = addr
            Offset = i
            ItemLength = int insLen }
        items.Add(Disassembly(location, disasm))
        nextInsAddr <- addr + uint64 insLen
      | false, _ ->
        if isLinkageSection && addr >= nextInsAddr then
          match lifter.TryParseInstruction addr with
          | Ok ins ->
            let location =
              { Address = addr
                Offset = i
                ItemLength = int ins.Length }
            match BinFileOps.tryResolveName brew.BinHandle.File addr with
            | Ok name -> items.Add(LinkageTableHeader(location, name))
            | _ -> ()
            let disasm = joinWords (ins.Decompose builder)
            items.Add(LinkageTableEntry(location, disasm))
            nextInsAddr <- addr + uint64 ins.Length
          | Error _ ->
            let location = { Address = addr; Offset = i; ItemLength = 1 }
            items.Add(RawByte(location, bytes[i]))
        elif addr >= nextInsAddr then
          let location = { Address = addr; Offset = i; ItemLength = 1 }
          items.Add(RawByte(location, bytes[i]))
        else
          ()
    items, comments

  let private addressDigits baseAddress (items: ResizeArray<LinearItem>) =
    let mutable maxAddr = baseAddress
    for item in items do
      let loc =
        match item with
        | RawByte(loc, _)
        | SectionHeader(loc, _, _, _)
        | Disassembly(loc, _)
        | FunctionHeader(loc, _)
        | LinkageTableHeader(loc, _)
        | LinkageTableEntry(loc, _) -> loc
      let lastAddr =
        if loc.ItemLength <= 0 then loc.Address
        else loc.Address + uint64 (loc.ItemLength - 1)
      if lastAddr > maxAddr then maxAddr <- lastAddr else ()
    max 1 (maxAddr.ToString("X").Length)

  let private renderedTextChars = function
    | Disassembly(_, disasm)
    | LinkageTableEntry(_, disasm) -> disasm.Length
    | LinkageTableHeader(_, name) -> name.Length
    | _ -> 1 (* other cases will be short anyways *)

  let private computeMetrics baseAddress (items: ResizeArray<LinearItem>) =
    { AddressDigits = addressDigits baseAddress items
      MaxTextChars =
        items
        |> Seq.map renderedTextChars
        |> Seq.fold max 1 }

  let load (brew: BinaryBrew<_, _>) sections =
    let hdl = brew.BinHandle
    let bytes = hdl.File.RawBytes.ToArray()
    let lifter = hdl.NewLiftingUnit()
    lifter.ConfigureDisassembly(showAddr = false)
    let funcNames = buildFunctionNameMap brew
    let file = hdl.File
    let builder =
      AddressedDisasmBuilder(false, file.NameResolver, file.ISA.WordSize)
      :> IDisasmBuilder
    let items, comments = buildItems brew bytes sections funcNames builder
    { LinearBaseAddress = hdl.File.BaseAddress
      LinearTotalLength = bytes.LongLength
      LinearItems = items
      Metrics = computeMetrics hdl.File.BaseAddress items
      BinHandle = hdl
      LiftingUnit = lifter
      Disassembler = builder
      FunctionNames = funcNames
      NativeComments = comments }

  /// Returns the words of the disassembly of the instruction at the given
  /// address as the view shows it, or none if no instruction is there.
  let tryDecompose doc (addr: Addr) =
    match doc.LiftingUnit.TryParseInstruction addr with
    | Ok ins -> ins.Decompose doc.Disassembler
    | Error _ -> [||]

  /// Returns the words of the comment that the disassembler gives the
  /// instruction at the given address, which are none if it gives none.
  let commentOf doc (addr: Addr) =
    match doc.NativeComments.TryGetValue addr with
    | true, words -> words
    | false, _ -> [||]

  let tryGetItem doc index =
    if index < 0 || index >= doc.LinearItems.Count then None
    else Some doc.LinearItems[index]

  let private tryGetLocation doc index =
    match tryGetItem doc index with
    | Some(RawByte(loc, _))
    | Some(SectionHeader(loc, _, _, _))
    | Some(Disassembly(loc, _))
    | Some(FunctionHeader(loc, _))
    | Some(LinkageTableHeader(loc, _))
    | Some(LinkageTableEntry(loc, _)) -> Some loc
    | None -> None

  let itemOffset doc index =
    tryGetLocation doc index |> Option.map (fun loc -> loc.Offset)

  /// Returns the index of the first item that starts at or after the given
  /// file offset.
  let findFirstIndexAtOrAfterOffset doc targetOffset =
    let rec loop low high =
      if low >= high then
        low
      else
        let mid = low + (high - low) / 2
        match itemOffset doc mid with
        | Some offset when offset < targetOffset -> loop (mid + 1) high
        | _ -> loop low mid
    loop 0 doc.LinearItems.Count

  /// Returns the index of the header of the given section, which starts at the
  /// given file offset, if the document has it. Sections may share an offset,
  /// as one without bytes does with the one after it.
  let tryFindSectionHeader doc (section: SectionItem) offset =
    let rec loop index =
      match tryGetItem doc index with
      | Some(SectionHeader(loc, name, _, _)) when loc.Offset = offset ->
        if name = section.Name && loc.Address = section.Address then Some index
        else loop (index + 1)
      | _ ->
        None
    loop (findFirstIndexAtOrAfterOffset doc offset)

  let private covers (loc: ILinearItemLocation) offset =
    loc.Offset <= offset && offset < loc.Offset + loc.ItemLength

  /// Returns the index of the first item that starts at the given file offset,
  /// or else of the row of bytes or the instruction that covers it, or else of
  /// the first item after it.
  let findIndexAtOffset doc offset =
    let index = findFirstIndexAtOrAfterOffset doc offset
    match tryGetLocation doc (index - 1) with
    | Some loc when covers loc offset -> index - 1
    | _ -> index

  (* Headers take no bytes, so those that start at the offset are passed over
     on the way to the row that holds it. *)
  let rec private tryFindCoveringFrom doc offset index =
    match tryGetLocation doc index with
    | Some loc when covers loc offset ->
      Some loc
    | Some loc when loc.Offset = offset ->
      tryFindCoveringFrom doc offset (index + 1)
    | _ ->
      None

  /// Returns the address of the byte at the given file offset, as the row of
  /// bytes or the instruction that holds it shows it, or as the start of the
  /// document places it when no item holds it.
  let getAddressOfOffset doc (offset: int64) =
    let offset = int offset
    match tryFindCoveringFrom doc offset (findIndexAtOffset doc offset) with
    | Some loc -> loc.Address + uint64 (offset - loc.Offset)
    | None -> doc.LinearBaseAddress + uint64 offset

[<RequireQualifiedAccess>]
module LinearItem =
  let location = function
    | RawByte(loc, _)
    | SectionHeader(loc, _, _, _)
    | Disassembly(loc, _)
    | FunctionHeader(loc, _)
    | LinkageTableHeader(loc, _)
    | LinkageTableEntry(loc, _) -> loc
