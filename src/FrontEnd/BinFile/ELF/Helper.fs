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

module internal B2R2.FrontEnd.BinFile.ELF.Helper

open System
open System.Collections.Generic
open B2R2
open B2R2.Collections
open B2R2.FrontEnd.BinFile
open B2R2.FrontEnd.BinFile.FileHelper

/// Returns the file offset of the text section, which is where an object file
/// puts every address it assigns. Its sections are each laid out from zero, so
/// what tells one from another is how far into the file the section begins,
/// counted from where the text does.
let getTextOffset shdrs =
  match Array.tryFind (fun s -> s.SecName = Section.Text) shdrs with
  | Some text -> text.SecOffset
  | None -> 0UL

/// Returns the regions the sections of an object file map, which is where it
/// puts everything it assigns an address to. Only sections that carry file
/// content (SHT_PROGBITS) are addressable, so NOBITS sections such as .bss are
/// left out. A section is laid out from zero, so what tells one from another
/// is how far into the file it begins, counted from where the text does.
let private regionsOfSections (shdrs: SectionHeader[]) txtOffset =
  shdrs
  |> Array.filter (fun s -> s.SecType = SectionType.SHT_PROGBITS)
  |> Array.map (fun s ->
    { Address = s.SecOffset - txtOffset + s.SecAddr
      VMSize = s.SecSize
      Offset = s.SecOffset
      FileSize = s.SecSize })

/// Returns the regions the segments of an executable file map. What a segment
/// gives room to past what it keeps in the file is zero at run time and
/// nowhere on disk, which is why the two sizes are told apart.
let private regionsOfSegments (phdrs: ProgramHeader[]) =
  phdrs
  |> Array.map (fun ph ->
    { Address = ph.PHAddr
      VMSize = ph.PHMemSize
      Offset = ph.PHOffset
      FileSize = ph.PHFileSize })

/// Returns the table that turns an address into a bounded pointer, built from
/// the segments the file loads, or from its sections where it loads none, as
/// an object file (ET_REL) does. The text offset the sections need is asked of
/// the caller, which knows it for as long as the file is open, rather than
/// looked for on every read.
let makeRegionTable shdrs txtOffset phdrs loadables =
  let regions =
    if Array.isEmpty loadables then regionsOfSections shdrs txtOffset
    else regionsOfSegments phdrs
  BinRegionTable regions

let computeRelocationValue toolBox (relocInfo: RelocationInfo) relocAddr =
  match relocInfo.TryFind relocAddr with
  | Ok rel ->
    match RelocationKind.GetSemantics rel.RelKind, rel.RelSymbol with
    | ValueSome SymbolPlusAddend, Some sym ->
      Ok(sym.Addr + rel.RelAddend)
    | ValueSome SymbolOnly, Some sym ->
      Ok sym.Addr
    | ValueSome BasePlusAddend, _
    | ValueSome IFuncResolver, _
    | ValueSome SymbolPlusAddend, None ->
      (* The addend is a link-time address, so it shifts with the load base. *)
      Ok(toolBox.BaseAddress + rel.RelAddend)
    | _ ->
      Error ErrorCase.ItemNotFound
  | _ ->
    Error ErrorCase.ItemNotFound

let tryGetInternalFuncAddr toolBox (reloc: RelocationEntry) =
  match reloc.RelSymbol with
  | Some relSym ->
    if relSym.SymType = SymbolType.STT_FUNC then
      match relSym.ParentSection with
      | Some parent ->
        if parent.SecName = Section.Text then Ok relSym.Addr
        else Error ErrorCase.SymbolNotFound
      | _ ->
        Error ErrorCase.SymbolNotFound
    else
      Error ErrorCase.SymbolNotFound
  | None ->
    (* An ifunc slot names no symbol: what it holds is a resolver defined in
       this very file, so the address it computes is an internal one. *)
    match RelocationKind.GetSemantics reloc.RelKind with
    | ValueSome IFuncResolver ->
      Ok(toolBox.BaseAddress + reloc.RelAddend)
    | _ ->
      Error ErrorCase.SymbolNotFound

/// Checks if the loader, rather than the linker, applies the relocations of
/// the section at the given index. The dynamic array names no index for its
/// own, all of which the loader applies.
let private isAppliedByLoader shdrs secNum =
  match Array.tryItem secNum shdrs with
  | Some sec -> sec.SecFlags.HasFlag SectionFlags.SHF_ALLOC
  | None -> true

/// Returns the symbol that the given relocation imports, if any: one that the
/// file does not define, whose address the loader writes into the slot.
let private tryGetImportedSymbol shdrs (reloc: RelocationEntry) =
  match RelocationKind.GetSemantics reloc.RelKind, reloc.RelSymbol with
  | ValueSome SymbolPlusAddend, Some sym
  | ValueSome SymbolOnly, Some sym
    when not (Symbol.IsDefined sym)
      && sym.SymName <> ""
      && isAppliedByLoader shdrs reloc.RelSecNumber -> Some sym
  | _ -> None

/// Returns the imports that no entry of the given PLT stands for, sorted by
/// slot. Code reaches each through its slot alone, as it does data, and as it
/// does a function when it is built not to use the PLT.
let getImportsWithoutPLT shdrs (relocInfo: RelocationInfo) pltEntries =
  let pltSlots = pltEntries |> Seq.map _.TableAddress |> HashSet
  relocInfo.Entries
  |> Seq.filter (fun reloc -> not (pltSlots.Contains reloc.RelOffset))
  |> Seq.choose (fun reloc ->
    tryGetImportedSymbol shdrs reloc
    |> Option.map (fun sym ->
      { Name = sym.SymName
        LibraryName = sym.LibName
        TrampolineAddress = None
        TableAddress = reloc.RelOffset }))
  |> Seq.sortBy _.TableAddress
  |> Seq.toArray

/// Reads the pointers that the given array section holds. A slot holds its
/// pointer as linked, which the loader shifts by the load base, or zero where
/// only its relocation computes the pointer.
let getFuncAddrsFromLibcArr span toolBox relocInfo section =
  let readType = toolBox.Header.Class
  let entrySize = WordSize.toByteWidth readType
  let secSize = int section.SecSize
  let lst = List<Addr>()
  let addr = section.SecAddr
  for ofs in 0 .. entrySize .. secSize - entrySize do
    let fnAddr = readUIntByWordSize span toolBox.Reader readType ofs
    if fnAddr = 0UL then
      match computeRelocationValue toolBox relocInfo (addr + uint64 ofs) with
      | Ok value -> lst.Add value
      | Error _ -> ()
    else
      lst.Add(fnAddr + toolBox.BaseAddress)
  lst.ToArray()

/// Reads the address of the code of the function whose PA-RISC descriptor
/// lies at the given address in .plt. The descriptor is two words, the address
/// of the code and the GP, and the file holds the first there, or the IPLT
/// relocation of the descriptor computes it where the file holds zero, as in
/// a position-independent image.
let private tryReadPLTDescriptor toolBox shdrs relocInfo addr =
  let holds (s: SectionHeader) =
    s.SecName = Section.PLT
    && s.SecAddr <= addr && addr + 4UL <= s.SecAddr + s.SecSize
  match Array.tryFind holds shdrs with
  | Some plt ->
    let ofs = int (plt.SecOffset + addr - plt.SecAddr)
    match toolBox.Reader.ReadUInt32(toolBox.Bytes, ofs) with
    | 0u -> computeRelocationValue toolBox relocInfo addr |> Result.toOption
    | code -> Some(uint64 code + toolBox.BaseAddress)
  | None ->
    None

/// Returns the address of the code that the given PA-RISC function pointer
/// names. A pointer with bit 1 set is a plabel, the address of a function
/// descriptor plus two. Any other pointer names the code itself.
let private tryResolvePlabel toolBox shdrs relocInfo (ptr: Addr) =
  if ptr &&& 2UL = 0UL then
    Some ptr
  else
    tryReadPLTDescriptor toolBox shdrs relocInfo (ptr &&& ~~~3UL)

/// Returns the function addresses the named array section holds. The three
/// libc constructor tables are laid out alike, each an array of pointers,
/// which on PA-RISC may be plabels rather than addresses of code.
let private getAddrsFromFuncArray toolBox shdrs relocInfo secName =
  match Array.tryFind (fun s -> s.SecName = secName) shdrs with
  | Some s ->
    let span = ReadOnlySpan(toolBox.Bytes, int s.SecOffset, int s.SecSize)
    let ptrs = getFuncAddrsFromLibcArr span toolBox relocInfo s
    if toolBox.Header.MachineType = MachineType.EM_PARISC then
      Array.choose (tryResolvePlabel toolBox shdrs relocInfo) ptrs
    else
      ptrs
  | None ->
    [||]

let private getAddrsFromSpecialSections shdrs =
  [| Section.Init; Section.Fini |]
  |> Array.choose (fun secName ->
    match Array.tryFind (fun s -> s.SecName = secName) shdrs with
    | Some sec -> Some sec.SecAddr
    | None -> None)

/// Checks if the given file keeps MIPS procedure descriptor records whose
/// addresses the linker has resolved, as an executable or a shared object
/// does, unlike an object file.
let private hasLinkedPDR (hdr: Header) =
  hdr.MachineType = MachineType.EM_MIPS && hdr.ELFType <> ELFType.ET_REL

/// Reads the first word of each 32-byte record in the given .pdr section,
/// which holds the low 32 bits of the address of a function.
let private readPDRAddrs toolBox (pdr: SectionHeader) =
  let bytes = toolBox.Bytes
  if pdr.SecOffset + pdr.SecSize > uint64 bytes.Length then
    [||]
  else
    let start = int pdr.SecOffset
    [| for ofs in start .. 32 .. start + int pdr.SecSize - 32 do
         toolBox.Reader.ReadUInt32(bytes, ofs) |]

/// Returns the address in the given code section whose low 32 bits are the
/// given ones, if any. A 64-bit record keeps only the low 32 bits of the
/// address, and the code it lies in tells the rest.
let private tryRestorePDRAddr baseAddr (low: uint32) (sec: SectionHeader) =
  let start = sec.SecAddr - baseAddr
  let addr = (start &&& 0xffffffff00000000UL) ||| uint64 low
  if start <= addr && addr < start + sec.SecSize then Some(addr + baseAddr)
  else None

/// Returns the function addresses that the MIPS procedure descriptor records
/// in .pdr hold. The assembler writes a record for each function it
/// assembles, which starts with the address of the function, and strip keeps
/// the section, so it tells where the functions of a stripped binary start.
let private getAddrsFromPDR toolBox shdrs =
  match Array.tryFind (fun s -> s.SecName = Section.PDR) shdrs with
  | Some pdr when hasLinkedPDR toolBox.Header ->
    let codeSecs =
      shdrs
      |> Array.filter (fun s -> s.SecFlags.HasFlag SectionFlags.SHF_EXECINSTR)
    readPDRAddrs toolBox pdr
    |> Array.choose (fun low ->
      Array.tryPick (tryRestorePDRAddr toolBox.BaseAddress low) codeSecs)
  | _ ->
    [||]

/// Returns the address of the segment that the given section lies in, which
/// the PA-RISC unwind table counts the addresses of its entries from.
let private tryFindSegmentBase phdrs (sec: SectionHeader) =
  phdrs
  |> Array.tryFind (fun ph ->
    ph.PHType = ProgramHeaderType.PT_LOAD
    && ph.PHAddr <= sec.SecAddr
    && sec.SecAddr + sec.SecSize <= ph.PHAddr + ph.PHMemSize)
  |> Option.map _.PHAddr

/// Reads the first word of each 16-byte entry of the given unwind table, which
/// holds the start of a region of code, as an offset from the given base.
let private readUnwindStarts toolBox (sec: SectionHeader) (segBase: Addr) =
  let bytes = toolBox.Bytes
  if sec.SecOffset + sec.SecSize > uint64 bytes.Length then
    [||]
  else
    let start = int sec.SecOffset
    [| for ofs in start .. 16 .. start + int sec.SecSize - 16 do
         segBase + uint64 (toolBox.Reader.ReadUInt32(bytes, ofs)) |]

/// Returns the function addresses that the PA-RISC unwind table holds. GCC
/// emits an entry for each function, as the stack unwinds by the table
/// rather than by call frame information, and so does the assembler for
/// millicode, such as $$dyncall, and strip keeps the section, so it tells
/// where the functions of a stripped binary start.
let private getAddrsFromPARISCUnwind toolBox shdrs phdrs =
  let isCode addr =
    shdrs
    |> Array.exists (fun s ->
      s.SecFlags.HasFlag SectionFlags.SHF_EXECINSTR
      && s.SecAddr <= addr && addr < s.SecAddr + s.SecSize)
  match Array.tryFind (fun s -> s.SecName = Section.PARISCUnwind) shdrs with
  | Some sec when toolBox.Header.MachineType = MachineType.EM_PARISC ->
    match tryFindSegmentBase phdrs sec with
    | Some segAt -> readUnwindStarts toolBox sec segAt |> Array.filter isCode
    | None -> [||]
  | _ ->
    [||]

/// Returns the .opd section of the given file, if it calls its functions
/// through the descriptors there, as 64-bit PowerPC code under ELFv1 does.
let tryFindOPD (hdr: Header) shdrs =
  if hdr.MachineType = MachineType.EM_PPC64 then
    Array.tryFind (fun s -> s.SecName = Section.OPD) shdrs
  else
    None

/// Reads the address of the code of the function whose descriptor lies at the
/// given address of the given .opd section: the first doubleword of the
/// descriptor holds it, or its relocation computes it where the file holds
/// zero there.
let tryReadOPDEntry toolBox relocInfo (opd: SectionHeader) addr =
  if addr < opd.SecAddr || addr + 8UL > opd.SecAddr + opd.SecSize then
    None
  else
    let ofs = int (opd.SecOffset + addr - opd.SecAddr)
    match toolBox.Reader.ReadUInt64(toolBox.Bytes, ofs) with
    | 0UL -> computeRelocationValue toolBox relocInfo addr |> Result.toOption
    | entry -> Some(entry + toolBox.BaseAddress)

/// Returns the function addresses that the descriptors in .opd hold, three
/// doublewords each, the first of which is the address of the code.
let private getAddrsFromOPD toolBox shdrs relocInfo =
  match tryFindOPD toolBox.Header shdrs with
  | Some opd ->
    let isCode addr =
      shdrs
      |> Array.exists (fun s ->
        s.SecFlags.HasFlag SectionFlags.SHF_EXECINSTR
        && s.SecAddr <= addr && addr < s.SecAddr + s.SecSize)
    [| for addr in opd.SecAddr .. 24UL .. opd.SecAddr + opd.SecSize - 1UL do
         match tryReadOPDEntry toolBox relocInfo opd addr with
         | Some entry when isCode entry -> entry
         | _ -> () |]
  | None ->
    [||]

let findExtraFnAddrs toolBox shdrs phdrs relocInfo =
  let fromArray = getAddrsFromFuncArray toolBox shdrs relocInfo
  [ fromArray Section.PreinitArray
    fromArray Section.InitArray
    fromArray Section.FiniArray
    getAddrsFromSpecialSections shdrs
    getAddrsFromPDR toolBox shdrs
    getAddrsFromPARISCUnwind toolBox shdrs phdrs
    getAddrsFromOPD toolBox shdrs relocInfo ]
  |> Array.concat

let private computeInvalidRanges wordSize phdrs getNextStartAddr =
  phdrs
  |> Array.sortBy (fun seg -> seg.PHAddr)
  |> Array.fold (fun (set, saddr) seg ->
    let n = getNextStartAddr seg
    addInvalidRange set saddr seg.PHAddr, n) (IntervalSet.empty, 0UL)
  |> addLastInvalidRange wordSize

let invalidRangesByVM hdr phdrs =
  computeInvalidRanges hdr.Class phdrs (fun s -> s.PHAddr + s.PHMemSize)

let invalidRangesByFileBounds hdr phdrs =
  computeInvalidRanges hdr.Class phdrs (fun s -> s.PHAddr + s.PHFileSize)

let private computeExecutableRangesFromSections shdrs =
  let txtOffset = getTextOffset shdrs
  shdrs
  |> Array.fold (fun set sec ->
    if sec.SecType = SectionType.SHT_PROGBITS
      && sec.SecFlags.HasFlag SectionFlags.SHF_EXECINSTR
    then
      let offset = sec.SecOffset - txtOffset
      let addr = sec.SecAddr + offset
      let range = AddrRange.create addr (addr + sec.SecSize - 1UL)
      IntervalSet.add range set
    else
      set
  ) IntervalSet.empty

let private addIntervalWithoutSection secS secE s e set =
  let set =
    if s < secS && secS < e then
      IntervalSet.add (AddrRange.create s (secS - 1UL)) set
    else
      set
  let set =
    if secE < e then IntervalSet.add (AddrRange.create (secE + 1UL) e) set
    else set
  set

let private addIntervalWithoutROSection rodata seg set =
  let roS = rodata.SecAddr
  let roE = roS + rodata.SecSize - 1UL
  let segS = seg.PHAddr
  let segE = segS + seg.PHMemSize - 1UL
  if roE < segS || segE < roS then
    IntervalSet.add (AddrRange.create segS segE) set
  else
    addIntervalWithoutSection roS roE segS segE set

let private addExecutableInterval excludingSection s set =
  match excludingSection with
  | Some sec ->
    addIntervalWithoutROSection sec s set
  | None ->
    let endAddr = s.PHAddr + s.PHMemSize - 1UL
    IntervalSet.add (AddrRange.create s.PHAddr endAddr) set

let executableRanges shdrs loadables =
  (* Exclude .rodata even though it is included within an executable segment. *)
  let rodata =
    match Array.tryFind (fun s -> s.SecName = Section.ROData) shdrs with
    | Some rodata when rodata.SecAddr <> 0UL -> Some rodata
    | _ -> None
  if Array.isEmpty loadables then
    computeExecutableRangesFromSections shdrs
  else
    loadables
    |> Array.filter (fun seg ->
      let perm = ProgramHeader.FlagsToPerm seg.PHFlags
      perm.HasFlag Permission.Executable)
    |> Array.fold (fun set seg ->
      addExecutableInterval rodata seg set) IntervalSet.empty
