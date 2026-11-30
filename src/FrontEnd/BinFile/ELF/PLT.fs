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

module internal B2R2.FrontEnd.BinFile.ELF.PLT

open System
open B2R2
open B2R2.Collections
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.BinFile

type CodeKind =
  | PIC
  | NonPIC
  | DontCare

type PLTLinkMethod =
  | LazyBinding
  | EagerBinding
  | AnyBinding

type PLTEntryInfo =
  { /// This is the address where a relocation operation is performed on.
    EntryRelocAddr: Addr
    /// Next PLT entry address.
    NextEntryAddr: Addr }

/// General descriptor of a PLT section.
type PLTDescriptor =
  { /// PIC or non-PIC.
    CodeKind: CodeKind
    /// Lazy vs. Non-lazy (eager) binding.
    LinkMethod: PLTLinkMethod
    /// Has secondary PLT?
    HasSecondary: bool
    /// Entry size of the PLT.
    EntrySize: uint64
    /// Offset from a start of a PLT entry to the relocatable expression.
    /// This can be an offset to a GOT entry or a GOT index, depending on
    /// whether the binary is PIC or non-PIC. For example, in an x86 PIE,
    /// a PLT entry may include `jmp [ebx+0xc]`. In such a case,
    /// we get the GOT index by getting the displacement `0xc`.
    RelocOffset: Addr
    /// Extra offset field. This is used for different purposes for different
    /// architectures.
    ExtraOffset: Addr }

type PLTSectionType =
  /// The regular PLT.
  | PLT of desc: PLTDescriptor
  /// The PLT pattern is unknown.
  | UnknownPLT

type IPLTParsable =
  /// Parse PLT entries. This function returns a mapping from a PLT entry
  /// address range to BinImport.
  abstract Parse: Toolbox -> NoOverlapIntervalMap<BinImport>

  /// Parse the given PLT section.
  abstract ParseSection:
    Toolbox * SectionHeader * NoOverlapIntervalMap<BinImport>
    -> NoOverlapIntervalMap<BinImport>

  /// Parse the given PLT section.
  abstract ParseEntry:
      addr: Addr
    * idx: int
    * SectionHeader
    * PLTDescriptor
    * IBinReader
    * ByteSpan
    -> PLTEntryInfo

let [<Literal>] private SecPLTSnd = ".plt.sec"

let [<Literal>] private SecPLTGOT = ".plt.got"

let [<Literal>] private SecPLTBnd = ".plt.bnd"

/// The section an ifunc takes its PLT entry in where no dynamic linker fills
/// a lazy .plt, which is how a statically linked image reaches its resolvers.
let [<Literal>] private SecIPLT = ".iplt"

let [<Literal>] private SecGOTPLT = ".got.plt"

let [<Literal>] private SecMIPSStubs = ".MIPS.stubs"

/// How far past DT_PPC64_GLINK the first glink stub sits, which both PowerPC64
/// ABIs fix at eight instructions.
let [<Literal>] private GLinkStubOffset = 32UL

let inline private newDesc kind lm hasSecondary entSize relocOff extra =
  { CodeKind = kind
    LinkMethod = lm
    HasSecondary = hasSecondary
    EntrySize = entSize
    RelocOffset = relocOff
    ExtraOffset = extra }

let private newPLT kind lm hasSecondary entSize relocOff extra =
  newDesc kind lm hasSecondary entSize relocOff extra |> PLT

let private tryFindGOTAddr shdrs =
  match Array.tryFind (fun s -> s.SecName = SecGOTPLT) shdrs with
  | Some s ->
    Some s.SecAddr
  | None ->
    match Array.tryFind (fun s -> s.SecName = Section.GOT) shdrs with
    | Some s -> Some s.SecAddr
    | None -> None

/// Returns the lowest address among the relocation entries the given predicate
/// picks, which is where the table those entries relocate begins, or none
/// where it picks none at all. The fold starts at the top of the address
/// space, so one that met no entry ends where it began and names no address.
let private tryFindFirstEntryAddr (reloc: RelocationInfo) pick =
  let folder minval (r: RelocationEntry) =
    if pick r && r.RelOffset < minval then r.RelOffset else minval
  let addr = Seq.fold folder UInt64.MaxValue reloc.Entries
  if addr = UInt64.MaxValue then None else Some addr

let private tryFindFirstEntryAddrWithRelPLT reloc shdrs =
  match Array.tryFind (fun s -> s.SecName = Section.RelPLT) shdrs with
  | Some s -> tryFindFirstEntryAddr reloc (fun r -> r.RelSecNumber = s.SecNum)
  | None -> None

let private isAArch64JumpSlot (r: RelocationEntry) =
  match r.RelKind with
  | RelocationKindARMv8 RelocationARMv8.R_AARCH64_JUMP_SLOT -> true
  | _ -> false

let private tryFindFirstEntryAddrWithRelocation reloc =
  tryFindFirstEntryAddr reloc isAArch64JumpSlot

let isPLTSectionName name =
  name = Section.PLT || name = SecPLTSnd || name = SecPLTGOT
  || name = SecPLTBnd || name = SecIPLT

let private findPLTSections shdrs =
  shdrs
  |> Array.fold (fun acc s ->
    if isPLTSectionName s.SecName then s :: acc else acc) []
  |> List.rev (* .plt, .plt.got, .plt.sec *)

let private makePLTEntry symbs addr relocAddr (r: RelocationEntry) =
  match r.RelSymbol with
  | Some symb ->
    (symbs: SymbolStore).AddSymbol(addr, symb) (* Update the symbol table. *)
    { Name = symb.SymName
      LibraryName = symb.LibName
      TrampolineAddress = Some addr
      TableAddress = r.RelOffset }
  | None ->
    { Name = ""
      LibraryName = ""
      TrampolineAddress = Some addr
      TableAddress = relocAddr }

let rec parseEntryLoop p sec rdr span desc symbs rel map idx eAddr addr =
  if addr >= eAddr then
    map
  else
    let entry = (p: IPLTParsable).ParseEntry(addr, idx, sec, desc, rdr, span)
    let nextAddr = entry.NextEntryAddr
    match (rel: RelocationInfo).TryFind entry.EntryRelocAddr with
    | Ok r ->
      let ar = AddrRange.create addr (nextAddr - 1UL)
      let entry = makePLTEntry symbs addr entry.EntryRelocAddr r
      let map = NoOverlapIntervalMap.add ar entry map
      parseEntryLoop p sec rdr span desc symbs rel map (idx + 1) eAddr nextAddr
    | Error _ ->
      parseEntryLoop p sec rdr span desc symbs rel map (idx + 1) eAddr nextAddr

let private parseEntries p sec span reader desc symbs rel map eAddr addr =
  parseEntryLoop p sec reader span desc symbs rel map 0 eAddr addr

let rec private parseSections p toolBox map = function
  | sec :: rest ->
    let map = (p: IPLTParsable).ParseSection(toolBox, sec, map)
    parseSections p toolBox map rest
  | [] ->
    map

/// This uses relocation information to parse PLT entries. This can be a general
/// parser, but it is rather slow compared to platform-specific parsers. RISCV
/// relies on this.
type GeneralParser(shdrs, relocInfo, symbs, pltHdrSize, relKind) =
  let relPLTSection =
    match Array.tryFind (fun s -> s.SecName = Section.RelPLT) shdrs with
    | Some _ as sec -> sec
    | None -> Array.tryFind (fun s -> s.SecName = Section.RelaPLT) shdrs

  (* One PLT entry stands for one entry of the PLT relocation section, whatever
     kind that entry is: an ifunc slot sits among the jump slots and takes an
     entry of its own. Only a file without such a section leaves the kind as
     the sole thing to go on. The n-th entry of the section is read as the one
     belonging to the n-th stub, so the entries are put in the order of the
     slots they relocate rather than left in whatever order they are held in. *)
  let relocs =
    let entries = (relocInfo: RelocationInfo).Entries
    let belongsToPLT (r: RelocationEntry) =
      match relPLTSection with
      | Some rsec -> r.RelSecNumber = rsec.SecNum
      | None -> r.RelKind = relKind
    entries
    |> Seq.filter belongsToPLT
    |> Seq.sortBy _.RelOffset
    |> Seq.toArray

  (* Where a target gives an imported function the address of its own PLT stub,
     the gap between two such symbols is the entry size. That is worth having,
     because a .plt padded with dummy data does not divide evenly. A target
     that leaves those symbols undefined, and so at zero, says nothing. *)
  let entrySizeFromSymbols =
    match relocs |> Array.truncate 2 |> Array.choose _.RelSymbol with
    | [| first; second |] when first.Addr > 0UL && second.Addr > first.Addr ->
      Some(second.Addr - first.Addr)
    | _ ->
      None

  let createGeneralPLTDescriptor rsec sec =
    let count = rsec.SecSize / rsec.SecEntrySize (* number of PLT entries *)
    let pltEntrySize =
      match entrySizeFromSymbols with
      | Some size -> size
      | None -> (sec.SecSize - pltHdrSize) / count
    let addr = sec.SecAddr + pltHdrSize
    assert (relocs.Length = int count)
    newPLT DontCare AnyBinding false pltEntrySize 0UL addr

  let findGeneralPLTType sec =
    match relPLTSection with
    | Some rsec -> createGeneralPLTDescriptor rsec sec
    | None -> UnknownPLT

  (* The entries end where the last of them does, whatever padding the section
     holds past it, so that the last entry covers no more than its own stub. *)
  let findEntriesEnd sec desc =
    let entriesEnd = desc.ExtraOffset + uint64 relocs.Length * desc.EntrySize
    min (sec.SecAddr + sec.SecSize) entriesEnd

  interface IPLTParsable with
    member _.ParseEntry(addr, idx, _sec, desc, _rdr, _span) =
      { EntryRelocAddr = relocs[idx].RelOffset
        NextEntryAddr = addr + desc.EntrySize }

    member this.ParseSection(toolBox, sec, map) =
      match findGeneralPLTType sec with
      | PLT desc ->
        let sAddr, eAddr = desc.ExtraOffset, findEntriesEnd sec desc
        let bytes = toolBox.Bytes
        let reader = toolBox.Reader
        let span = ReadOnlySpan(bytes, int sec.SecOffset, int sec.SecSize)
        parseEntries this sec span reader desc symbs relocInfo map eAddr sAddr
      | UnknownPLT ->
        map

    member this.Parse toolBox =
      let pltSections = findPLTSections shdrs
      parseSections this toolBox NoOverlapIntervalMap.empty pltSections

/// Intel x86 PLT parser.
type X86Parser(shdrs, relocInfo, symbs) =
  let gotAddrOpt = tryFindGOTAddr shdrs

  let picLazyZeroEntry = (* push indirect addr; jmp; *)
    [| OneByte 0xffuy
       OneByte 0xb3uy
       OneByte 0x04uy
       AnyByte
       AnyByte
       AnyByte
       OneByte 0xffuy
       OneByte 0xa3uy
       OneByte 0x08uy
       AnyByte
       AnyByte
       AnyByte |]

  let picLazyIbtEntry = (* (Ind-Branch-Tracking) endbr32; push; jmp rel; *)
    [| OneByte 0xf3uy
       OneByte 0x0fuy
       OneByte 0x1euy
       OneByte 0xfbuy
       OneByte 0x68uy
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       OneByte 0xe9uy
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       AnyByte |]

  let nonPicZeroEntry = (* push absolute addr; jmp; *)
    [| OneByte 0xffuy
       OneByte 0x35uy
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       OneByte 0xffuy
       OneByte 0x25uy
       AnyByte
       AnyByte
       AnyByte
       AnyByte |]

  let nonPicIbtEntry = (* (Ind-Branch-Tracking) endbr32; jmp got; *)
    [| OneByte 0xf3uy
       OneByte 0x0fuy
       OneByte 0x1euy
       OneByte 0xfbuy
       OneByte 0x68uy
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       OneByte 0xe9uy
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       AnyByte |]

  let picNonLazyEntry = (* jmp indirect addr; nop *)
    [| OneByte 0xffuy
       OneByte 0xa3uy
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       AnyByte |]

  let picNonLazyIbtEntry = (* endbr32; jmp got; *)
    [| OneByte 0xf3uy
       OneByte 0x0fuy
       OneByte 0x1euy
       OneByte 0xfbuy
       OneByte 0xffuy
       OneByte 0xa3uy
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       AnyByte |]

  let nonPicNonLazyEntry = (* jmp indirect addr; nop *)
    [| OneByte 0xffuy
       OneByte 0x25uy
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       AnyByte |]

  let nonPicNonLazyIbtEntry = (* endbr32; jmp got; *)
    [| OneByte 0xf3uy
       OneByte 0x0fuy
       OneByte 0x1euy
       OneByte 0xfbuy
       OneByte 0xffuy
       OneByte 0x25uy
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       AnyByte |]

  let findX86PLTType (plt: ByteSpan) =
    if BytePattern.isMatchSpan picLazyZeroEntry plt then
      let isIBT = BytePattern.isMatchSpan picLazyIbtEntry (plt.Slice 16)
      let gotoff = if isIBT then 6UL else 2UL
      newPLT PIC LazyBinding isIBT 16UL gotoff 0UL
    elif BytePattern.isMatchSpan nonPicZeroEntry plt then
      let isIBT = BytePattern.isMatchSpan nonPicIbtEntry (plt.Slice 16)
      let gotoff = if isIBT then 6UL else 2UL
      newPLT NonPIC LazyBinding isIBT 16UL gotoff 0UL
    elif BytePattern.isMatchSpan picNonLazyEntry plt then
      newPLT PIC EagerBinding false 8UL 2UL 0UL
    elif BytePattern.isMatchSpan picNonLazyIbtEntry plt then
      newPLT PIC EagerBinding true 16UL 6UL 0UL
    elif BytePattern.isMatchSpan nonPicNonLazyEntry plt then
      newPLT NonPIC EagerBinding false 8UL 2UL 0UL
    elif BytePattern.isMatchSpan nonPicNonLazyIbtEntry plt then
      newPLT NonPIC EagerBinding true 16UL 6UL 0UL
    else
      UnknownPLT

  let computeRelocAddr codeKind baseAddr relocV =
    match codeKind with
    | PIC -> baseAddr + relocV
    | NonPIC -> relocV
    | DontCare -> Terminator.impossible ()

  interface IPLTParsable with
    member _.ParseEntry(addr, _, sec, desc, reader, span) =
      let baseAddr = Option.get gotAddrOpt
      let addrDiff = int (addr - sec.SecAddr)
      let o = addrDiff + int desc.RelocOffset
      let relocV = reader.ReadInt32(span, o) |> uint64
      let relocAddr = computeRelocAddr desc.CodeKind baseAddr relocV
      { EntryRelocAddr = relocAddr; NextEntryAddr = addr + desc.EntrySize }

    member this.ParseSection(toolBox, sec, map) =
      let bytes = toolBox.Bytes
      let span = ReadOnlySpan(bytes, int sec.SecOffset, int sec.SecSize)
      match findX86PLTType span with
      | PLT desc ->
        (* This section is an IBT PLT section and it uses lazy binding. This
          means we can safely ignore this section because the secondary PLT is
          the actual jump table. *)
        if desc.LinkMethod = LazyBinding && desc.HasSecondary then
          map
        else
          let sAddr, eAddr = sec.SecAddr, sec.SecAddr + sec.SecSize
          let r = toolBox.Reader
          parseEntries this sec span r desc symbs relocInfo map eAddr sAddr
      | UnknownPLT ->
        map

    member this.Parse toolBox =
      let pltSections = findPLTSections shdrs
      if Option.isSome gotAddrOpt then
        parseSections this toolBox NoOverlapIntervalMap.empty pltSections
      else
        NoOverlapIntervalMap.empty

/// Intel x86-64 PLT parser.
type X64Parser(shdrs, relocInfo, symbs) =
  let gotAddrOpt = tryFindGOTAddr shdrs

  let lazyZeroEntry = (* push [got+8]; jmp [got+16]; *)
    [| OneByte 0xffuy
       OneByte 0x35uy
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       OneByte 0xffuy
       OneByte 0x25uy
       AnyByte
       AnyByte
       AnyByte
       AnyByte |]

  let lazyIbtZeroEntry = (* (Ind-Br-Tracking) push [got+8]; bnd jmp [got+16]; *)
    [| OneByte 0xffuy
       OneByte 0x35uy
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       OneByte 0xf2uy
       OneByte 0xffuy
       OneByte 0x25uy
       AnyByte
       AnyByte
       AnyByte
       AnyByte |]

  let lazyIbtEntry = (* endbr64; push imm; bnd jmp rel; *)
    [| OneByte 0xf3uy
       OneByte 0x0fuy
       OneByte 0x1euy
       OneByte 0xfauy
       OneByte 0x68uy
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       OneByte 0xf2uy
       OneByte 0xe9uy
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       AnyByte |]

  let lazyEntry = (* jmp [got+n]; push imm; jmp rel; *)
    [| OneByte 0xffuy
       OneByte 0x25uy
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       OneByte 0x68uy
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       OneByte 0xe9uy
       AnyByte
       AnyByte
       AnyByte
       AnyByte |]

  let nonLazyEntry = (* jmp [got+16]; *)
    [| OneByte 0xffuy
       OneByte 0x25uy
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       AnyByte |]

  let nonLazyX32IbtEntry = (* endbr64; jmp [got+x]; nop [rax+rax*1+0] *)
    [| OneByte 0xf3uy
       OneByte 0x0fuy
       OneByte 0x1euy
       OneByte 0xfauy
       OneByte 0xffuy
       OneByte 0x25uy
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       OneByte 0x66uy
       OneByte 0x0fuy
       OneByte 0x1fuy
       OneByte 0x44uy
       OneByte 0x00uy
       OneByte 0x00uy |]

  let eagerBndEntry = (* bnd jmp [got+n]] *)
    [| OneByte 0xf2uy
       OneByte 0xffuy
       OneByte 0x25uy
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       AnyByte |]

  let eagerIbtEntry = (* endbr64; bnd jmp [got+n]] *)
    [| OneByte 0xf3uy
       OneByte 0x0fuy
       OneByte 0x1euy
       OneByte 0xfauy
       OneByte 0xf2uy
       OneByte 0xffuy
       OneByte 0x25uy
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       AnyByte
       AnyByte |]

  let findX64PLTType (plt: ByteSpan) =
    if BytePattern.isMatchSpan lazyZeroEntry plt then
      newPLT DontCare LazyBinding false 16UL 2UL 6UL
    elif BytePattern.isMatchSpan lazyIbtZeroEntry plt then
      let off, inssz =
        if BytePattern.isMatchSpan lazyIbtEntry (plt.Slice 16) then 7UL, 11UL
        else 3UL, 7UL (* bnd *)
      newPLT DontCare LazyBinding true 16UL off inssz
    (* A lazy PLT with no PLT0 in front of it, which is what .iplt is: the
       jump alone would pass for the eager form, so this comes first. *)
    elif BytePattern.isMatchSpan lazyEntry plt then
      newPLT DontCare LazyBinding false 16UL 2UL 6UL
    elif BytePattern.isMatchSpan nonLazyEntry plt then
      newPLT DontCare EagerBinding false 8UL 2UL 6UL
    elif BytePattern.isMatchSpan eagerBndEntry plt then
      newPLT DontCare EagerBinding true 16UL 3UL 7UL
    elif BytePattern.isMatchSpan eagerIbtEntry plt then
      newPLT DontCare EagerBinding true 16UL 7UL 11UL
    elif BytePattern.isMatchSpan nonLazyX32IbtEntry plt then
      newPLT DontCare EagerBinding false 16UL 6UL 10UL
    else
      UnknownPLT

  interface IPLTParsable with
    member _.ParseEntry(addr, _, sec, desc, reader, span) =
      let addrDiff = int (addr - sec.SecAddr)
      let o = addrDiff + int desc.RelocOffset
      let displ = reader.ReadInt32(span, o) |> uint64
      { EntryRelocAddr = addr + desc.ExtraOffset + displ
        NextEntryAddr = addr + desc.EntrySize }

    member this.ParseSection(toolBox, sec, map) =
      let bytes = toolBox.Bytes
      let span = ReadOnlySpan(bytes, int sec.SecOffset, int sec.SecSize)
      match findX64PLTType span with
      | PLT desc ->
        (* This section is an IBT PLT section and it uses lazy binding. This
          means we can safely ignore this section because the secondary PLT is
          the actual jump table. *)
        if desc.LinkMethod = LazyBinding && desc.HasSecondary then
          map
        else
          let sAddr, eAddr = sec.SecAddr, sec.SecAddr + sec.SecSize
          let r = toolBox.Reader
          parseEntries this sec span r desc symbs relocInfo map eAddr sAddr
      | UnknownPLT ->
        map

    member this.Parse toolBox =
      let pltSections = findPLTSections shdrs
      if Option.isSome gotAddrOpt then
        parseSections this toolBox NoOverlapIntervalMap.empty pltSections
      else
        NoOverlapIntervalMap.empty

/// ARMv7 PLT parser.
type ARMv7Parser(shdrs, relocInfo, symbs) =
  let baseAddrOpt = tryFindFirstEntryAddrWithRelPLT relocInfo shdrs

  /// Get the size of the header of PLT (PLT Zero)
  let computeARMPLTHeaderSize reader (span: ByteSpan) =
    let v = (reader: IBinReader).ReadInt32(span, 0)
    if v = 0xe52de004 then (* str lr, [sp, #-4] *)
      let v = reader.ReadInt32(span, 16)
      if v = 0xe28fc600 then (* add ip, pc, #0, 12 *) Some 16UL
      else Some 20UL
    elif v = 0xf8dfb500 then
      (* push {lr} *) Some 16UL
    else
      None

  let computeARMPLTEntrySize reader (span: ByteSpan) hdrSize delta =
    if (reader: IBinReader).ReadInt32(span, 0) = 0xf8dfb500 then
      Ok 16UL (* THUMB-only *)
    else
      let offset = int hdrSize + delta
      let size = if reader.ReadInt16(span, offset) = 0x4778s then 4 else 0
      let offset = offset + size
      let ins = reader.ReadInt32(span, offset) &&& 0xffffff00 (* strip imm *)
      if (hdrSize = 16UL && ins = 0xe28fc600) || ins = 0xe28fc200 then
        Ok(uint64 (size + 16))
      elif ins = 0xe28fc600 then
        Ok(uint64 (size + 12))
      else
        Error ErrorCase.InvalidFormat

  let findARMv7PLTType (span: ByteSpan) reader sec =
    match computeARMPLTHeaderSize reader span with
    | Some headerSize ->
      let startAddr = sec.SecAddr + headerSize
      if reader.ReadInt32(span, 0) = 0xf8dfb500 then
        (* push {lr} *)
        newPLT DontCare AnyBinding false 16UL 0UL startAddr
      else
        match computeARMPLTEntrySize reader span headerSize 0 with
        | Ok sz -> newPLT DontCare AnyBinding false sz 0UL startAddr
        | Error _ -> UnknownPLT
    | None ->
      UnknownPLT

  interface IPLTParsable with
    member _.ParseEntry(addr, idx, sec, desc, reader, span) =
      let addrDiff = int (addr - desc.ExtraOffset)
      (* The header is whatever sits between the section and the first entry,
         which is what findARMv7PLTType already put in ExtraOffset. *)
      let hdrSize = desc.ExtraOffset - sec.SecAddr
      let baseAddr = Option.get baseAddrOpt
      match computeARMPLTEntrySize reader span hdrSize addrDiff with
      | Ok entSize ->
        { EntryRelocAddr = baseAddr + uint64 (idx * 4)
          NextEntryAddr = addr + uint64 entSize }
      | Error _ -> (* Just ignore this entry using the default entry size 16. *)
        { EntryRelocAddr = 0UL; NextEntryAddr = addr + 16UL }

    member this.ParseSection(toolBox, sec, map) =
      let bytes = toolBox.Bytes
      let span = ReadOnlySpan(bytes, int sec.SecOffset, int sec.SecSize)
      match findARMv7PLTType span toolBox.Reader sec with
      | PLT desc ->
        let sAddr, eAddr = desc.ExtraOffset, sec.SecAddr + sec.SecSize
        let r = toolBox.Reader
        parseEntries this sec span r desc symbs relocInfo map eAddr sAddr
      | UnknownPLT ->
        map

    member this.Parse toolBox =
      let pltSections = findPLTSections shdrs
      if Option.isSome baseAddrOpt then
        parseSections this toolBox NoOverlapIntervalMap.empty pltSections
      else
        NoOverlapIntervalMap.empty

/// AARCH64 PLT parser. Both GNU ld and lld lay out a 32-byte header followed
/// by a stub per import, which is 16 bytes in its plain form and 24 once a
/// BTI landing pad or a PAC authentication joins it. The size is read off the
/// first stub rather than off DT_AARCH64_BTI_PLT: GNU ld gives a shared
/// library that tag yet plain stubs, while lld pads every stub to 24 bytes.
type AARCH64Parser(shdrs, relocInfo, symbs) =
  let baseAddrOpt = tryFindFirstEntryAddrWithRelocation relocInfo

  let headerSize = 32

  /// Matches the given instruction word, which AArch64 stores little-endian.
  let word (w: uint32) = Array.init 4 (fun i -> OneByte(byte (w >>> (i * 8))))

  let stpX16X30 = word 0xa9bf7bf0u (* stp x16, x30, [sp, #-16]! *)

  (* The page offset of an adrp fills a part of every byte, so adrp x16 has no
     byte to pin down. The ldr and the add below keep their registers in the
     low byte and their opcodes in the high one, with the offset in between. *)
  let adrpX16 = Array.create 4 AnyByte

  let ldrX17 = [| OneByte 0x11uy; AnyByte; AnyByte; OneByte 0xf9uy |]

  let addX16 = [| OneByte 0x10uy; AnyByte; AnyByte; OneByte 0x91uy |]

  let loadSlot = Array.concat [ adrpX16; ldrX17; addX16 ]

  let brX17 = word 0xd61f0220u

  let nop = word 0xd503201fu

  let btiC = word 0xd503245fu

  let autia1716 = word 0xd503219fu

  (* elfNN_aarch64_small_plt0_entry, which lld writes as well. *)
  let header = Array.concat [ stpX16X30; loadSlot; brX17; nop; nop; nop ]

  (* elfNN_aarch64_small_plt0_bti_entry. *)
  let btiHeader = Array.concat [ btiC; stpX16X30; loadSlot; brX17; nop; nop ]

  (* elfNN_aarch64_small_plt_bti_pac_entry. *)
  let btiPacStub = Array.concat [ btiC; loadSlot; autia1716; brX17 ]

  (* elfNN_aarch64_small_plt_bti_entry. *)
  let btiStub = Array.concat [ btiC; loadSlot; brX17; nop ]

  (* elfNN_aarch64_small_plt_pac_entry, which GNU ld also gives a shared
     library under BTI and PAC, as nothing takes the address of its stubs. *)
  let pacStub = Array.concat [ loadSlot; autia1716; brX17; nop ]

  (* lld pads a stub to 24 bytes under BTI even where it leaves the landing pad
     out, which makes the plain stub a prefix of this one. *)
  let paddedStub = Array.concat [ loadSlot; brX17; nop; nop ]

  (* elfNN_aarch64_small_plt_entry, which GNU ld also gives a shared library
     under BTI alone. *)
  let plainStub = Array.concat [ loadSlot; brX17 ]

  let isHeader (plt: ByteSpan) =
    BytePattern.isMatchSpan header plt || BytePattern.isMatchSpan btiHeader plt

  (* The plain stub is a prefix of the padded one, so it is tried last. *)
  let tryFindStubSize (first: ByteSpan) =
    if BytePattern.isMatchSpan btiPacStub first then Some 24UL
    elif BytePattern.isMatchSpan btiStub first then Some 24UL
    elif BytePattern.isMatchSpan pacStub first then Some 24UL
    elif BytePattern.isMatchSpan paddedStub first then Some 24UL
    elif BytePattern.isMatchSpan plainStub first then Some 16UL
    else None

  let findAArch64PLTType (plt: ByteSpan) sec =
    if isHeader plt then
      let startAddr = sec.SecAddr + uint64 headerSize
      match tryFindStubSize (plt.Slice headerSize) with
      | Some size -> newPLT DontCare AnyBinding false size 0UL startAddr
      | None -> UnknownPLT
    else
      UnknownPLT

  interface IPLTParsable with
    member _.ParseEntry(addr, idx, _sec, desc, _rdr, _span) =
      let baseAddr = Option.get baseAddrOpt
      { EntryRelocAddr = baseAddr + uint64 (idx * 8)
        NextEntryAddr = addr + desc.EntrySize }

    member this.ParseSection(toolBox, sec, map) =
      let bytes, r = toolBox.Bytes, toolBox.Reader
      let span = ReadOnlySpan(bytes, int sec.SecOffset, int sec.SecSize)
      match findAArch64PLTType span sec with
      | PLT desc ->
        let sAddr, eAddr = desc.ExtraOffset, sec.SecAddr + sec.SecSize
        parseEntries this sec span r desc symbs relocInfo map eAddr sAddr
      | UnknownPLT ->
        map

    member this.Parse toolBox =
      let pltSections = findPLTSections shdrs
      if Option.isSome baseAddrOpt then
        parseSections this toolBox NoOverlapIntervalMap.empty pltSections
      else
        NoOverlapIntervalMap.empty

/// MIPS PLT parser.
type MIPSParser(shdrs, relocInfo, symbs: SymbolStore) =
  let isMIPSGOTSym t = t.DTag = DTag.DT_MIPS_GOTSYM

  let readMicroMIPSOpcode (span: ByteSpan) (reader: IBinReader) offset =
    let v1 = reader.ReadUInt16(span, offset) |> uint32
    let v2 = reader.ReadUInt16(span, offset + 2) |> uint32
    int (v1 <<< 16 ||| v2)

  let computeMIPSPLTHeaderSize span reader =
    let opcode = readMicroMIPSOpcode span reader 12
    if opcode = 0x3302fffe then 24UL else 32UL

  let rec parseMIPSStubEntries map offset maxOffset tbl reader span =
    if offset >= maxOffset then
      map
    else
      let fst = (reader: IBinReader).ReadInt32(span = span, offset = offset)
      let snd = reader.ReadInt32(span, offset = offset + 4)
      let thr = reader.ReadInt32(span, offset = offset + 8)
      (* lw t9, -32752(gp) || ld t9, -32752(gp) *)
      if (fst = 0x8f998010 || fst = 0xdf998010)
        && snd = 0x03e07825 (* move t7, ra *)
        && thr = 0x0320f809 (* jalr t9 *)
      then
        let insBytes = reader.ReadUInt32(span, offset + 12)
        (* FIXME: we could just get the index from .dynamic DT_MIPS_GOTSYM *)
        let index = int (insBytes &&& 0xffffu)
        let symbol = (tbl: Symbol[])[index]
        let entry =
          { Name = symbol.SymName
            LibraryName = symbol.LibName
            TrampolineAddress = Some symbol.Addr
            TableAddress = 0UL }
        let ar = AddrRange.create symbol.Addr (symbol.Addr + 15UL)
        let map = NoOverlapIntervalMap.add ar entry map
        parseMIPSStubEntries map (offset + 16) maxOffset tbl reader span
      else
        map

  let parseMIPSStubs toolBox =
    match Array.tryFind (fun s -> s.SecName = SecMIPSStubs) shdrs with
    | Some sec ->
      let bytes, reader = toolBox.Bytes, toolBox.Reader
      (* Reaching here already took the section headers, so the PT_DYNAMIC
         fallback would have nothing left to add. *)
      let entries = DynamicArray.parse toolBox shdrs Array.empty
      let offset = 0
      let maxOffset = int sec.SecSize
      let span = ReadOnlySpan(bytes, int sec.SecOffset, int sec.SecSize)
      match Array.tryFind isMIPSGOTSym entries with
      | Some tag ->
        let tbl = symbs.DynamicSymbols
        assert (tbl.Length > int tag.DVal)
        let map = NoOverlapIntervalMap.empty
        parseMIPSStubEntries map offset maxOffset tbl reader span
      | None ->
        NoOverlapIntervalMap.empty
    | None ->
      NoOverlapIntervalMap.empty

  interface IPLTParsable with
    member _.ParseEntry(addr, _idx, sec, _desc, reader, span) =
      let offset = int (addr - sec.SecAddr)
      let opcode = readMicroMIPSOpcode span reader (offset + 4)
      match opcode with
      | 0x651aeb00 -> (* MIPS16 *)
        let entryAddr = reader.ReadUInt32(span, offset + 12) |> uint64
        { EntryRelocAddr = entryAddr; NextEntryAddr = addr + 16UL }
      | 0xff220000 -> (* microMIPS no 32 *)
        let hi = uint32 (reader.ReadUInt16(span, offset)) &&& 0x7fu
        let lo = reader.ReadUInt16(span, offset + 2) |> uint32
        let entryAddr = ((hi ^^^ 0x40u - 0x40u) <<< 18) + (lo <<< 2)
        { EntryRelocAddr = uint64 entryAddr; NextEntryAddr = addr + 12UL }
      | opcode when opcode &&& 0xffff0000 = 0xff2f0000 -> (* microMIPS 32 *)
        let hi = reader.ReadUInt16(span, offset + 2) |> uint32
        let lo = reader.ReadUInt16(span, offset + 6) |> uint32
        let entryAddr =
          (((hi ^^^ 0x8000u) - 0x8000u) <<< 16) + ((lo ^^^ 0x8000u) - 0x8000u)
        { EntryRelocAddr = uint64 entryAddr; NextEntryAddr = addr + 16UL }
      | _ -> (* Regular cases: the low halves of lui and lw name the slot. *)
        let hi = reader.ReadUInt32(span, offset) &&& 0xffffu |> uint64
        let lo = reader.ReadUInt32(span, offset + 4) |> int16 |> uint64
        let entryAddr = (hi <<< 16) + lo
        { EntryRelocAddr = uint64 entryAddr; NextEntryAddr = addr + 16UL }

    member this.ParseSection(toolBox, sec, map) =
      let bytes, reader = toolBox.Bytes, toolBox.Reader
      let span = ReadOnlySpan(bytes, int sec.SecOffset, int sec.SecSize)
      let headerSize = computeMIPSPLTHeaderSize span reader
      let startAddr = sec.SecAddr + headerSize
      let desc = newDesc DontCare AnyBinding false 16UL 0UL startAddr
      let sAddr, eAddr = desc.ExtraOffset, sec.SecAddr + sec.SecSize
      parseEntries this sec span reader desc symbs relocInfo map eAddr sAddr

    (* A file whose jal calls go through .plt may still make PIC calls, as crt1
       does, which go through .MIPS.stubs. *)
    member this.Parse toolBox =
      let pltSections = findPLTSections shdrs
      parseSections this toolBox (parseMIPSStubs toolBox) pltSections

/// PPC PLT parser.
type PPCParser(shdrs, relocInfo: RelocationInfo, symbs) =
  let computeGLinkAddrWithGOT toolBox =
    let tags = DynamicArray.parse toolBox shdrs Array.empty
    match Array.tryFind (fun t -> t.DTag = DTag.DT_PPC_GOT) tags with
    | Some tag ->
      let gotAddr = tag.DVal
      match Array.tryFind (fun s -> s.SecName = Section.GOT) shdrs with
      | Some gotSection ->
        let bytes, reader = toolBox.Bytes, toolBox.Reader
        let gotElemOneOffset = (* The second elem of GOT, i.e., GOT[1] *)
          gotAddr - gotSection.SecAddr + 4UL + gotSection.SecOffset
        let gotElemOne = reader.ReadUInt32(bytes, int gotElemOneOffset)
        if gotElemOne = 0u then None else Some(uint64 gotElemOne)
      | None ->
        None
    | None ->
      None

  let computeGLinkAddrWithPLT toolBox =
    match Array.tryFind (fun s -> s.SecName = Section.PLT) shdrs with
    | Some sec -> (* Get the glink address from the first entry of PLT *)
      let bytes, reader = toolBox.Bytes, toolBox.Reader
      let glinkVMA = reader.ReadUInt32(bytes, int sec.SecOffset)
      if glinkVMA = 0u then None else Some(uint64 glinkVMA)
    | None ->
      None

  let rec computePLTEntryDelta span reader stubOff delta =
    let lastPLTEntryOffset = stubOff - delta
    let ins1 = (reader: IBinReader).ReadUInt32(span = span,
                                              offset = lastPLTEntryOffset)
    let ins2 = reader.ReadUInt32(span, lastPLTEntryOffset + 4)
    let ins3 = reader.ReadUInt32(span, lastPLTEntryOffset + 8)
    let ins4 = reader.ReadUInt32(span, lastPLTEntryOffset + 12)
    let isNonPICGlinkStub =
      ((ins1 &&& 0xffff0000u) = 0x3d600000u) (* lis r11, ... *)
      && ((ins2 &&& 0xffff0000u) = 0x816b0000u) (* lwz r11, ... *)
      && (ins3 = 0x7d6903a6u) (* mtctr r11 *)
      && (ins4 = 0x4e800420u) (* bctr *)
    if isNonPICGlinkStub then Some delta
    elif delta < 32 then computePLTEntryDelta span reader stubOff (delta + 8)
    else None

  let rec readEntryLoop relocs delta idx map addr =
    if idx >= 0 then
      let reloc = (relocs: RelocationEntry[])[idx]
      let ar = AddrRange.create addr (addr + delta - 1UL)
      let entry = makePLTEntry symbs addr addr reloc
      let map = NoOverlapIntervalMap.add ar entry map
      readEntryLoop relocs delta (idx - 1) map (addr - delta)
    else
      map

  /// Read from the last PLT entry to the first. This is possible because we
  /// have computed the delta between the last entry to the glink stub.
  let readPLTEntriesBackwards glinkAddr delta count =
    let rKind = RelocationKind.Create RelocationPPC32.R_PPC_JMP_SLOT
    let relocs =
      relocInfo.Entries
      |> Seq.filter (fun r -> r.RelKind = rKind)
      |> Seq.toArray
    assert (relocs.Length = count)
    let addr = glinkAddr - delta
    let map = NoOverlapIntervalMap.empty
    readEntryLoop relocs (uint64 delta) (count - 1) map addr

  let readPLTWithGLink toolBox glinkAddr =
    let relaPltSecOpt =
      Array.tryFind (fun s -> s.SecName = Section.RelaPLT) shdrs
    let glinkSecOpt =
      Array.tryFind (fun s -> s.SecAddr <= glinkAddr
                              && glinkAddr < s.SecAddr + s.SecSize) shdrs
    match glinkSecOpt, relaPltSecOpt with
    | Some glinkSec, Some relaSec ->
      let bytes, reader = toolBox.Bytes, toolBox.Reader
      let glinkSecAddr = glinkSec.SecAddr
      let glinkOffset, glinkSize = int glinkSec.SecOffset, int glinkSec.SecSize
      let glinkSec = ReadOnlySpan(bytes, glinkOffset, glinkSize)
      let stubOff = glinkAddr - glinkSecAddr |> int
      let count = relaSec.SecSize / 12UL |> int (* Each entry has 12 bytes. *)
      match computePLTEntryDelta glinkSec reader stubOff 16 with
      | Some delta -> readPLTEntriesBackwards glinkAddr (uint64 delta) count
      | None -> NoOverlapIntervalMap.empty
    | _ ->
      NoOverlapIntervalMap.empty

  let parseWithGLink toolBox =
    match computeGLinkAddrWithGOT toolBox with
    | Some glinkAddr ->
      readPLTWithGLink toolBox glinkAddr
    | None ->
      match computeGLinkAddrWithPLT toolBox with
      | Some glinkAddr -> readPLTWithGLink toolBox glinkAddr
      | None -> NoOverlapIntervalMap.empty

  let addBSSEntry map (reloc: RelocationEntry) =
    let addr = reloc.RelOffset
    let entry = makePLTEntry symbs addr addr reloc
    NoOverlapIntervalMap.add (AddrRange.create addr (addr + 7UL)) entry map

  /// Reads the PLT of the classic format, which code calls into. The file has
  /// no bytes of it, as the dynamic linker writes each entry, two words that
  /// branch to the function, past the 72 bytes it keeps for itself, and a
  /// table of a word per entry follows the entries. The relocation that
  /// fills an entry names it.
  let parseBSSPLT () =
    let rKind = RelocationKind.Create RelocationPPC32.R_PPC_JMP_SLOT
    relocInfo.Entries
    |> Seq.filter (fun r -> r.RelKind = rKind)
    |> Seq.fold addBSSEntry NoOverlapIntervalMap.empty

  interface IPLTParsable with
    member _.ParseEntry(_, _, _, _, _, _) = Terminator.impossible ()

    member _.ParseSection(_, _, _) = Terminator.impossible ()

    member _.Parse toolBox =
      match Array.tryFind (fun s -> s.SecName = Section.PLT) shdrs with
      | Some sec when sec.SecFlags.HasFlag SectionFlags.SHF_EXECINSTR ->
        parseBSSPLT ()
      | _ ->
        parseWithGLink toolBox

/// PowerPC64 PLT parser. Its .plt holds no code at all, being NOBITS under
/// both ABIs; what a call site reaches is a glink stub the linker lays down
/// one per PLT entry, and DT_PPC64_GLINK names the address 32 bytes ahead of
/// the first of them.
type PPC64Parser(shdrs, relocInfo: RelocationInfo, symbs) =
  let relocs =
    let rKind = RelocationKind.Create RelocationPPC64.R_PPC64_JMP_SLOT
    relocInfo.Entries
    |> Seq.filter (fun r -> r.RelKind = rKind)
    |> Seq.toArray

  (* DT_PPC64_GLINK shares its value with DT_PPC_GOT, the two being the first
     processor-specific tag of one architecture each, so reading it is only
     right because this parser is reached for EM_PPC64 alone. *)
  let tryFindFirstStubAddr toolBox =
    DynamicArray.parse toolBox shdrs Array.empty
    |> Array.tryFind (fun t -> t.DTag = DTag.DT_PPC64_GLINK)
    |> Option.map (fun t -> t.DVal + GLinkStubOffset)

  (* An ELFv1 stub loads the PLT index into r0 and then branches; an ELFv2 one
     is the branch alone, its resolver working the index out from the address
     it was reached by. Reading the stub rather than the ABI version of the
     header keeps the two apart, and stops on anything else: a PLT of more than
     0x8000 entries, whose stubs build the index with a pair of instructions,
     is left unparsed rather than misread. *)
  let tryReadStub (span: ByteSpan) (reader: IBinReader) offset idx =
    let isBranch word = word >>> 26 = 18u && word &&& 3u = 0u
    let len = span.Length
    if offset < 0 || offset + 4 > len then
      None
    else
      let word = reader.ReadUInt32(span, offset)
      if isBranch word then
        Some(idx, 4UL)
      elif word &&& 0xffff0000u = 0x38000000u (* li r0, idx *)
           && offset + 8 <= len
           && isBranch (reader.ReadUInt32(span, offset + 4)) then
        Some(int (word &&& 0xffffu), 8UL)
      else
        None

  let rec readStubLoop span reader secAddr map idx addr =
    if idx >= relocs.Length then
      map
    else
      match tryReadStub span reader (int (addr - secAddr)) idx with
      | Some(relocIdx, size) when relocIdx < relocs.Length ->
        let reloc = relocs[relocIdx]
        let ar = AddrRange.create addr (addr + size - 1UL)
        let entry = makePLTEntry symbs addr reloc.RelOffset reloc
        let map = NoOverlapIntervalMap.add ar entry map
        readStubLoop span reader secAddr map (idx + 1) (addr + size)
      | _ ->
        map

  let readStubs toolBox stubAddr =
    let containsStub s =
      s.SecAddr <= stubAddr && stubAddr < s.SecAddr + s.SecSize
    match Array.tryFind containsStub shdrs with
    | Some sec ->
      let bytes, reader = toolBox.Bytes, toolBox.Reader
      let span = ReadOnlySpan(bytes, int sec.SecOffset, int sec.SecSize)
      readStubLoop span reader sec.SecAddr NoOverlapIntervalMap.empty 0 stubAddr
    | None ->
      NoOverlapIntervalMap.empty

  interface IPLTParsable with
    member _.ParseEntry(_, _, _, _, _, _) = Terminator.impossible ()

    member _.ParseSection(_, _, _) = Terminator.impossible ()

    member _.Parse toolBox =
      match tryFindFirstStubAddr toolBox with
      | Some stubAddr -> readStubs toolBox stubAddr
      | None -> NoOverlapIntervalMap.empty

/// PA-RISC PLT parser. Its .plt holds eight-byte function descriptors rather
/// than code, so what a call site reaches is a 20-byte import stub the linker
/// leaves among the executable sections. Each stub names the descriptor it
/// goes through as an offset from the GP, which DT_PLTGOT gives.
type PARISCParser(shdrs, relocInfo: RelocationInfo, symbs) =
  let ipltKind = RelocationKind.Create RelocationPARISC.R_PARISC_IPLT

  (* The last three words of a stub take nothing from the symbol it stands for,
     so every stub spells them the same: load the descriptor's entry point,
     branch to it, and take its GP in the delay slot. *)
  let stubLdwEntry, stubBranch, stubLdwGP =
    0x0ec01095u, 0xeaa0c000u, 0x0ec81093u

  let stubSize = 20

  /// Sign-extends the given value from the given width.
  let signExtend bits (v: uint32) =
    let m = 1u <<< (bits - 1)
    int ((v ^^^ m) - m)

  /// Reads the 21-bit immediate of an addil, which PA-RISC scatters across the
  /// word in five pieces, and returns it shifted into place.
  let decodeAddilImm (word: uint32) =
    let f = word &&& 0x1fffffu
    let v = f &&& 1u
    let v = (v <<< 11) ||| ((f >>> 1) &&& 0x7ffu)
    let v = (v <<< 2) ||| ((f >>> 14) &&& 3u)
    let v = (v <<< 5) ||| ((f >>> 16) &&& 0x1fu)
    let v = (v <<< 2) ||| ((f >>> 12) &&& 3u)
    signExtend 21 v <<< 11

  /// Reads the 14-bit displacement of an ldo, whose sign bit PA-RISC keeps in
  /// the low bit of the field rather than the high one.
  let decodeLdoImm (word: uint32) =
    let f = word &&& 0x3fffu
    signExtend 14 (((f >>> 1) ||| ((f &&& 1u) <<< 13)) &&& 0x3fffu)

  /// Checks that the two words compute a GP-relative address into r22, r27
  /// being the GP of a plain image and r19 that of a position-independent one.
  let isStubHead (addil: uint32) (ldo: uint32) =
    let gpReg = (addil >>> 21) &&& 0x1fu
    addil >>> 26 = 10u
    && (gpReg = 19u || gpReg = 27u)
    && ldo >>> 26 = 13u
    && (ldo >>> 21) &&& 0x1fu = 1u
    && (ldo >>> 16) &&& 0x1fu = 22u

  let tryReadStub (span: ByteSpan) (reader: IBinReader) offset gp =
    if reader.ReadUInt32(span, offset + 8) = stubLdwEntry
       && reader.ReadUInt32(span, offset + 12) = stubBranch
       && reader.ReadUInt32(span, offset + 16) = stubLdwGP then
      let addil = reader.ReadUInt32(span, offset)
      let ldo = reader.ReadUInt32(span, offset + 4)
      if isStubHead addil ldo then
        let delta = decodeAddilImm addil + decodeLdoImm ldo
        Some(gp + uint64 (int64 delta))
      else
        None
    else
      None

  let tryMakeEntry span reader secAddr gp offset =
    match tryReadStub span reader offset gp with
    | Some descAddr ->
      match relocInfo.TryFind descAddr with
      | Ok reloc when reloc.RelKind = ipltKind ->
        let addr = secAddr + uint64 offset
        let ar = AddrRange.create addr (addr + uint64 stubSize - 1UL)
        Some(ar, makePLTEntry symbs addr reloc.RelOffset reloc)
      | _ ->
        None
    | None ->
      None

  (* A stub can sit anywhere a call to it can reach, so the whole of every
     executable section is walked a word at a time. The loop is written out
     rather than recursive because how far it runs is the size of the section,
     not the number of entries. *)
  let scanForStubs toolBox gp map sec =
    let span = ReadOnlySpan(toolBox.Bytes, int sec.SecOffset, int sec.SecSize)
    let reader = toolBox.Reader
    let mutable map = map
    let mutable offset = 0
    while offset + stubSize <= span.Length do
      match tryMakeEntry span reader sec.SecAddr gp offset with
      | Some(ar, entry) -> map <- NoOverlapIntervalMap.add ar entry map
      | None -> ()
      offset <- offset + 4
    map

  let tryFindGP toolBox =
    DynamicArray.parse toolBox shdrs Array.empty
    |> Array.tryFind (fun t -> t.DTag = DTag.DT_PLTGOT)
    |> Option.map _.DVal

  let holdsCode s =
    s.SecType = SectionType.SHT_PROGBITS
    && s.SecFlags.HasFlag SectionFlags.SHF_EXECINSTR

  interface IPLTParsable with
    member _.ParseEntry(_, _, _, _, _, _) = Terminator.impossible ()

    member _.ParseSection(_, _, _) = Terminator.impossible ()

    member _.Parse toolBox =
      match tryFindGP toolBox with
      | Some gp ->
        shdrs
        |> Array.filter holdsCode
        |> Array.fold (scanForStubs toolBox gp) NoOverlapIntervalMap.empty
      | None ->
        NoOverlapIntervalMap.empty

/// SPARC PLT parser. A SPARC PLT entry is patched where it stands rather than
/// through a slot of its own, so the offset each JMP_SLOT relocates is the
/// entry itself and the table needs no walking to find them.
type SPARCParser(relocInfo: RelocationInfo, symbs, entrySize) =
  let relocs =
    let rKind = RelocationKind.Create RelocationSPARC.R_SPARC_JMP_SLOT
    relocInfo.Entries
    |> Seq.filter (fun r -> r.RelKind = rKind)
    |> Seq.toArray

  let addEntry map (r: RelocationEntry) =
    let addr = r.RelOffset
    let ar = AddrRange.create addr (addr + entrySize - 1UL)
    NoOverlapIntervalMap.add ar (makePLTEntry symbs addr addr r) map

  interface IPLTParsable with
    member _.ParseEntry(_, _, _, _, _, _) = Terminator.impossible ()

    member _.ParseSection(_, _, _) = Terminator.impossible ()

    member _.Parse _ =
      Array.fold addEntry NoOverlapIntervalMap.empty relocs

/// This will simply return an empty map.
type NullParser() =
  interface IPLTParsable with
    member _.ParseEntry(_, _, _, _, _, _) = Terminator.impossible ()
    member _.ParseSection(_, _, _) = Terminator.impossible ()
    member _.Parse _ = NoOverlapIntervalMap.empty

let private initIPLTParsable hdr shdrs relocInfo symbs =
  match hdr.MachineType with
  | MachineType.EM_386 ->
    X86Parser(shdrs, relocInfo, symbs) :> IPLTParsable
  | MachineType.EM_X86_64 ->
    X64Parser(shdrs, relocInfo, symbs) :> IPLTParsable
  | MachineType.EM_ARM ->
    ARMv7Parser(shdrs, relocInfo, symbs) :> IPLTParsable
  | MachineType.EM_AARCH64 ->
    AARCH64Parser(shdrs, relocInfo, symbs) :> IPLTParsable
  | MachineType.EM_MIPS
  | MachineType.EM_MIPS_RS3_LE ->
    MIPSParser(shdrs, relocInfo, symbs) :> IPLTParsable
  | MachineType.EM_PPC ->
    PPCParser(shdrs, relocInfo, symbs) :> IPLTParsable
  | MachineType.EM_PPC64 ->
    PPC64Parser(shdrs, relocInfo, symbs) :> IPLTParsable
  | MachineType.EM_PARISC ->
    PARISCParser(shdrs, relocInfo, symbs) :> IPLTParsable
  (* A 32-bit SPARC PLT entry is three instructions, where the 64-bit one is
     eight, the extra room being what a far entry needs to reach its target. *)
  | MachineType.EM_SPARC
  | MachineType.EM_SPARC32PLUS ->
    SPARCParser(relocInfo, symbs, 12UL) :> IPLTParsable
  | MachineType.EM_SPARCV9 ->
    SPARCParser(relocInfo, symbs, 32UL) :> IPLTParsable
  | MachineType.EM_RISCV ->
    let rKind = RelocationKind.Create RelocationRISCV.R_RISCV_JUMP_SLOT
    GeneralParser(shdrs, relocInfo, symbs, 32UL, rKind) :> IPLTParsable
  | MachineType.EM_SH ->
    let rKind = RelocationKind.Create RelocationSH4.R_SH_JMP_SLOT
    GeneralParser(shdrs, relocInfo, symbs, 28UL, rKind) :> IPLTParsable
  | MachineType.EM_S390 ->
    let rKind = RelocationKind.Create RelocationS390.R_390_JMP_SLOT
    GeneralParser(shdrs, relocInfo, symbs, 32UL, rKind) :> IPLTParsable
  | MachineType.EM_68K ->
    let rKind = RelocationKind.Create RelocationM68K.R_68K_JMP_SLOT
    GeneralParser(shdrs, relocInfo, symbs, 20UL, rKind) :> IPLTParsable
  (* The PLT of Alpha that GNU ld lays out in read-only memory (DT_ALPHA_PLTRO)
     is a 36-byte header and then a br to the header for each entry. *)
  | MachineType.EM_ALPHA
  | MachineType.EM_OLD_ALPHA ->
    let rKind = RelocationKind.Create RelocationAlpha.R_ALPHA_JMP_SLOT
    GeneralParser(shdrs, relocInfo, symbs, 36UL, rKind) :> IPLTParsable
  | _ ->
    NullParser() :> IPLTParsable

let parse toolBox shdrs symbs relocInfo =
  let parser = initIPLTParsable toolBox.Header shdrs relocInfo symbs
  parser.Parse toolBox
