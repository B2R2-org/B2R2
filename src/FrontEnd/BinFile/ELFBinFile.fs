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

namespace B2R2.FrontEnd.BinFile

open System.Collections.Generic
open System.Collections.Immutable
open B2R2
open B2R2.Collections
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.BinFile.FileHelper
open B2R2.FrontEnd.BinFile.DWARF
open B2R2.FrontEnd.BinFile.ELF
open B2R2.FrontEnd.BinFile.ELF.Helper

/// Represents an ELF binary file.
type ELFBinFile(path, bytes: byte[], baseAddrOpt, rfOpt) =
  let rawBytes = System.ReadOnlyMemory bytes

  let toolBox = Toolbox.Init(bytes, Header.parse baseAddrOpt bytes)

  let hdr = toolBox.Header

  let phdrs = lazy ProgramHeaders.parse toolBox

  let shdrs = lazy SectionHeaders.parse toolBox

  let loadables = lazy ProgramHeaders.filterLoadables phdrs.Value

  let txtOffset = lazy getTextOffset shdrs.Value

  let regionTable =
    lazy
      makeRegionTable shdrs.Value txtOffset.Value phdrs.Value loadables.Value

  let notes = lazy Notes.parse toolBox shdrs.Value phdrs.Value

  let buildId = lazy (Notes.findBuildId notes.Value |> ImmutableArray.ofArray)

  let gnuProperties = lazy GNUProperties.parse toolBox notes.Value

  let coreMappings = lazy CoreNotes.parseMappings toolBox notes.Value

  let processStatuses = lazy CoreNotes.parseStatuses toolBox notes.Value

  let dynamicArray = lazy DynamicArray.parse toolBox shdrs.Value phdrs.Value

  let dynTables =
    lazy
      DynamicTables.reconstruct
        toolBox shdrs.Value phdrs.Value dynamicArray.Value

  let symbs = lazy SymbolStore(toolBox, shdrs.Value, dynTables.Value)

  let relocs =
    lazy
      RelocationInfo(
        toolBox, shdrs.Value, phdrs.Value, dynTables.Value, symbs.Value
      )

  let plt = lazy PLT.parse toolBox shdrs.Value symbs.Value relocs.Value

  let exn = lazy ExceptionData.parse toolBox shdrs.Value rfOpt relocs.Value

  /// Holds the FDEs, each with its CIE, sorted by the address they begin at,
  /// so that the FDE covering a given address can be found by binary search.
  let sortedFDEs = lazy ExceptionData.getFDEs exn.Value.ExceptionFrame

  /// Counts the given FDEs, sorted by where they begin, that begin at or
  /// before the given address.
  let countFDEsUpTo (fdes: (CIE * FDE)[]) addr =
    let mutable lo = 0
    let mutable hi = fdes.Length
    while lo < hi do
      let mid = lo + (hi - lo) / 2
      if (snd fdes[mid]).PCBegin <= addr then lo <- mid + 1 else hi <- mid
    lo

  /// Finds the FDE covering the given address, along with its CIE, which is
  /// the last FDE beginning at or before the address, provided that the
  /// address is before its end.
  let findCoveringFDE fdes addr =
    match countFDEsUpTo fdes addr with
    | 0 -> None
    | n -> if addr < (snd fdes[n - 1]).PCEnd then Some fdes[n - 1] else None

  /// Finds the last of the given rows, which are in the order of the addresses
  /// that they start at, to start at or before the given address.
  let rec tryFindRow (rows: UnwindingEntry list) addr =
    match rows with
    | _ :: (next :: _ as rest) when next.Location <= addr ->
      tryFindRow rest addr
    | row :: _ when row.Location <= addr ->
      Some row
    | _ ->
      None

  /// Finds the canonical frame address that the given FDE gives the code at
  /// addr. An FDE without rows keeps the initial state of its CIE throughout.
  let findCFA (cie: CIE, fde: FDE) addr =
    match fde.UnwindingInfo.Value with
    | [] ->
      Some cie.InitialUnwinding.Value.CFA
    | rows ->
      tryFindRow rows addr
      |> Option.map (fun row -> row.CanonicalFrameAddress)

  /// Holds where each FDE begins, in the order of .eh_frame, which is that in
  /// which the compiler emitted them.
  let fdeStarts =
    lazy
      [| for cfi in exn.Value.ExceptionFrame do
           for fde in cfi.FDEs do fde.PCBegin |]

  /// Maps the address that each FDE begins at to the position of the FDE in
  /// .eh_frame.
  let fdePositions =
    lazy
      let positions = Dictionary<Addr, int>()
      fdeStarts.Value
      |> Array.iteri (fun i addr -> positions.TryAdd(addr, i) |> ignore)
      positions

  /// Holds where the first FDE after each CIE begins. Which FDE comes before it
  /// tells nothing, as a linker may gather the FDEs of each CIE.
  let firstFDEStarts =
    lazy
      let starts = HashSet<Addr>()
      for cfi in exn.Value.ExceptionFrame do
        match Seq.tryHead cfi.FDEs with
        | Some fde -> starts.Add fde.PCBegin |> ignore
        | None -> ()
      starts

  /// Checks if the FDE that begins at the given address comes right after one
  /// that begins above it, as that of a part comes right after that of the
  /// function that the compiler split it off.
  let followsFunction addr =
    let position = fdePositions.Value[addr]
    position > 0 && addr < fdeStarts.Value[position - 1]

  let notInMemRanges = lazy invalidRangesByVM hdr loadables.Value

  let notInFileRanges = lazy invalidRangesByFileBounds hdr loadables.Value

  let executableRanges = lazy executableRanges shdrs.Value loadables.Value

  let dbginfo = lazy DebugInformation.parse toolBox rfOpt shdrs.Value

  let symKindOf (s: Symbol) =
    match s.SymType with
    | SymbolType.STT_FUNC
    | SymbolType.STT_GNU_IFUNC -> FunctionSymbol
    | SymbolType.STT_OBJECT
    | SymbolType.STT_COMMON
    | SymbolType.STT_TLS -> DataSymbol
    | SymbolType.STT_SECTION -> SectionSymbol
    | SymbolType.STT_FILE -> FileSymbol
    | _ -> OtherSymbol

  let symBindingOf (s: Symbol) =
    match s.Bind with
    | SymbolBind.STB_LOCAL -> LocalBinding
    | SymbolBind.STB_GLOBAL -> GlobalBinding
    | SymbolBind.STB_WEAK -> WeakBinding
    | _ -> UnknownBinding

  let isBindNow dynArr =
    dynArr
    |> Array.exists (fun e ->
      match e.DTag with
      | DTag.DT_BIND_NOW -> true
      | DTag.DT_FLAGS -> e.DVal &&& 0x8UL <> 0UL (* DF_BIND_NOW *)
      | DTag.DT_FLAGS_1 -> e.DVal &&& 0x1UL <> 0UL (* DF_1_NOW *)
      | _ -> false)

  let toBinSymbol (s: Symbol) =
    { Name = s.SymName
      Address = s.Addr
      Kind = symKindOf s
      Binding = symBindingOf s
      IsDefined = Symbol.IsDefined s
      Size = Some s.Size
      LibraryName = s.VerInfo |> Option.map (fun v -> v.VerName) }

  let codeModeMarkers =
    lazy
      symbs.Value.StaticSymbols
      |> Array.choose (fun s ->
        match s.MappingSymbol with
        | MappingSymbol.ARM -> Some { Address = s.Addr; Mode = ArmMode }
        | MappingSymbol.Thumb -> Some { Address = s.Addr; Mode = ThumbMode }
        | MappingSymbol.A64 -> Some { Address = s.Addr; Mode = A64Mode }
        | MappingSymbol.Data -> Some { Address = s.Addr; Mode = DataMode }
        | _ -> None)
      |> ImmutableArray.ofArray

  let binSymbols =
    lazy
      Array.append symbs.Value.StaticSymbols symbs.Value.DynamicSymbols
      |> Array.map toBinSymbol
      |> ImmutableArray.ofArray

  let symbolTableObj =
    { new ISymbolTable with
        member _.IsStripped with get() =
          shdrs.Value
          |> Array.exists (fun s -> s.SecType = SectionType.SHT_SYMTAB)
          |> not

        member _.Symbols with get() = binSymbols.Value

        member _.TryFindSymbolByAddr addr =
          symbs.Value.TryFindSymbol addr |> Result.map toBinSymbol

        member _.CodeModeMarkers = codeModeMarkers.Value }

  let symbolTable = Some symbolTableObj

  let nameResolver =
    Some { new INameResolvable with
      member _.TryResolveName addr =
        match symbs.Value.TryFindSymbol addr with
        | Ok sym ->
          Ok sym.SymName
        | Error e ->
          match NoOverlapIntervalMap.tryFindByAddr addr plt.Value with
          | Some entry when entry.TrampolineAddress = Some addr -> Ok entry.Name
          | _ -> Error e }

  let opd = lazy tryFindOPD hdr shdrs.Value

  /// Turns the address of the descriptor of a function, which a symbol of a
  /// function and the entry point name under ELFv1 of 64-bit PowerPC, into
  /// the address of its code.
  let toCodeAddr addr =
    match opd.Value with
    | Some sec when sec.SecAddr <= addr && addr < sec.SecAddr + sec.SecSize ->
      tryReadOPDEntry toolBox relocs.Value sec addr
      |> Option.defaultValue addr
    | _ ->
      addr

  let functionAddrs =
    lazy
      let staticFuncs =
        [| for s in symbs.Value.StaticSymbols do
              if Symbol.IsFunction s && Symbol.IsDefined s then s.Addr
              else () |]
      let dynamicFuncs =
        [| for s in symbs.Value.DynamicSymbols do
              if Symbol.IsFunction s && Symbol.IsDefined s then s.Addr
              else () |]
      let extraFuncs =
        findExtraFnAddrs toolBox shdrs.Value phdrs.Value relocs.Value
      Array.concat [| staticFuncs; dynamicFuncs; extraFuncs |]
      |> Array.map toCodeAddr
      |> Array.distinct
      |> Array.sort
      |> ImmutableArray.ofArray

  let secFileSize (sec: SectionHeader) =
    if sec.SecType = SectionType.SHT_NOBITS then 0UL else sec.SecSize

  let isDebugSection (sec: SectionHeader) =
    sec.SecName.StartsWith Section.Debug
    || sec.SecName.StartsWith Section.ZDebug

  let secKind (sec: SectionHeader) =
    if PLT.isPLTSectionName sec.SecName then
      DynamicLinkageSection
    elif sec.SecFlags.HasFlag SectionFlags.SHF_EXECINSTR then
      CodeSection
    elif sec.SecType = SectionType.SHT_NOBITS then
      UninitializedDataSection
    elif sec.SecFlags.HasFlag SectionFlags.SHF_TLS then
      ThreadLocalStorageSection
    elif isDebugSection sec then
      DebugSection
    else
      match sec.SecType with
      | SectionType.SHT_PROGBITS
      | SectionType.SHT_INIT_ARRAY
      | SectionType.SHT_FINI_ARRAY
      | SectionType.SHT_PREINIT_ARRAY -> DataSection
      | SectionType.SHT_SYMTAB
      | SectionType.SHT_STRTAB
      | SectionType.SHT_RELA
      | SectionType.SHT_REL
      | SectionType.SHT_HASH
      | SectionType.SHT_DYNAMIC
      | SectionType.SHT_DYNSYM
      | SectionType.SHT_GROUP
      | SectionType.SHT_SYMTAB_SHNDX
      | SectionType.SHT_GNU_ATTRIBUTES
      | SectionType.SHT_GNU_HASH
      | SectionType.SHT_GNU_LIBLIST
      | SectionType.SHT_GNU_verdef
      | SectionType.SHT_GNU_verneed
      | SectionType.SHT_GNU_versym -> MetadataSection
      | _ -> UnknownSection

  let secPermission (sec: SectionHeader) =
    let r = if sec.SecFlags.HasFlag SectionFlags.SHF_ALLOC then 4 else 0
    let w = if sec.SecFlags.HasFlag SectionFlags.SHF_WRITE then 2 else 0
    let x = if sec.SecFlags.HasFlag SectionFlags.SHF_EXECINSTR then 1 else 0
    r ||| w ||| x |> LanguagePrimitives.EnumOfValue

  let toBinSection (sec: SectionHeader) =
    { Name = sec.SecName
      Address = sec.SecAddr
      Size = sec.SecSize
      (* ELF records a nominal file offset even for SHT_NOBITS sections, so we
         keep it; FileSize = 0 indicates the section has no file-backed data. *)
      Offset = Some sec.SecOffset
      FileSize = secFileSize sec
      Permission = secPermission sec
      Kind = secKind sec }

  let tryFindSectionByAddr addr =
    shdrs.Value
    |> Array.tryFind (fun sec ->
      addr >= sec.SecAddr && addr < sec.SecAddr + sec.SecSize)

  /// How the parts lie in the code that a compiler split off functions. GCC
  /// splits functions of x86 and x64 alone, unless it is told to, so the FDEs
  /// of other architectures tell of none.
  let splitOffLayout =
    lazy
      match toolBox.ISA with
      | Intel ->
        SplitOffParts.findLayout exn.Value.ExceptionFrame (fun addr ->
          tryFindSectionByAddr addr |> Option.map _.SecNum)
      | _ ->
        SplitOffParts.Unknown [||]

  let tryFindSectionByOffset (offset: uint32) =
    shdrs.Value
    |> Array.tryFind (fun sec ->
      let fileSize = secFileSize sec
      fileSize > 0UL && uint64 offset >= sec.SecOffset
      && uint64 offset < sec.SecOffset + fileSize)

  let binSections =
    lazy (shdrs.Value |> Array.map toBinSection |> ImmutableArray.ofArray)

  /// Returns a pointer to the file bytes of the given section, or a null
  /// pointer when the section has none to point at. An SHT_NOBITS section is
  /// given a nominal file offset, but the bytes there belong to whatever else
  /// the file keeps at that offset.
  let toSectionPointer (sec: SectionHeader) =
    let size = secFileSize sec
    if size = 0UL then
      BinFilePointer.Null
    else
      BinFilePointer.CreateFileBacked(
        sec.SecAddr,
        sec.SecAddr + size - 1UL,
        int sec.SecOffset,
        int sec.SecOffset + int size - 1
      )

  let structure =
    Some { new IBinStructure with
      member _.Sections with get() = binSections.Value

      member _.CodeSectionPointer =
        shdrs.Value
        |> Array.tryFind (fun sec -> sec.SecName = Section.Text)
        |> function
          | Some sec -> toSectionPointer sec
          | None -> BinFilePointer.Null

      member _.GetSectionPointer name =
        shdrs.Value
        |> Array.tryFind (fun sec -> sec.SecName = name)
        |> function
          | Some sec -> toSectionPointer sec
          | None -> BinFilePointer.Null

      member _.TryFindSectionByName name =
        shdrs.Value
        |> Array.tryFind (fun sec -> sec.SecName = name)
        |> function
          | Some sec -> Ok(toBinSection sec)
          | None -> Error ErrorCase.ItemNotFound

      member _.TryFindSectionByAddr addr =
        match tryFindSectionByAddr addr with
        | Some sec -> Ok(toBinSection sec)
        | None -> Error ErrorCase.ItemNotFound

      member _.TryFindSectionByOffset offset =
        match tryFindSectionByOffset offset with
        | Some sec -> Ok(toBinSection sec)
        | None -> Error ErrorCase.ItemNotFound

      member _.TryFindSectionNameByAddr addr =
        tryFindSectionByAddr addr
        |> function
          | Some sec -> Ok sec.SecName
          | None -> Error ErrorCase.ItemNotFound

      member _.TryFindSectionNameByOffset offset =
        tryFindSectionByOffset offset
        |> function
          | Some sec -> Ok sec.SecName
          | None -> Error ErrorCase.ItemNotFound

      member _.FunctionAddresses = functionAddrs.Value
    }

  let binRelocations =
    lazy
      relocs.Value.Entries
      |> Seq.map (fun r ->
        { Address = r.RelOffset
          SymbolName = r.RelSymbol |> Option.map (fun s -> s.SymName)
          Addend = Some(int64 r.RelAddend) })
      |> Seq.toArray
      |> ImmutableArray.ofArray

  /// The width of a word of the binary, which an entry of a GOT is.
  let wordWidth = uint64 (WordSize.toByteWidth hdr.Class)

  /// The address of the MIPS GOT as loaded, which DT_PLTGOT gives as linked,
  /// along with the number of its local entries, which come first.
  let mipsGOT =
    lazy
      let tryFindTag = DynamicArray.tryFindValue dynamicArray.Value
      let got = tryFindTag DTag.DT_PLTGOT
      let count = tryFindTag DTag.DT_MIPS_LOCAL_GOTNO
      match hdr.MachineType, got, count with
      | MachineType.EM_MIPS, Some got, Some count ->
        Some(got + toolBox.BaseAddress, count)
      | _ ->
        None

  /// The local entries of the MIPS GOT, the first DT_MIPS_LOCAL_GOTNO words
  /// from DT_PLTGOT. The loader relocates them, and nothing else writes them;
  /// PIC code reads from them the addresses of the data it reaches.
  let mipsLocalGOT =
    lazy
      match mipsGOT.Value with
      | Some(got, count) when count > 0UL ->
        Some(AddrRange.create got (got + count * wordWidth - 1UL))
      | _ ->
        None

  /// Finds the import that the global entry of the MIPS GOT at the given
  /// address stands for. The global entries follow the local ones, one for
  /// each dynamic symbol from DT_MIPS_GOTSYM on, in order. No relocation names
  /// them, but the loader writes into each the address of its symbol, whether
  /// the entry holds zero or the address of a stub that binds it lazily.
  let tryFindMIPSGOTImport addr =
    let tryFindTag = DynamicArray.tryFindValue dynamicArray.Value
    match mipsGOT.Value, tryFindTag DTag.DT_MIPS_GOTSYM with
    | Some(got, count), Some gotSym when addr >= got + count * wordWidth ->
      let ofs = addr - got - count * wordWidth
      let idx = gotSym + ofs / wordWidth
      let syms = symbs.Value.DynamicSymbols
      if ofs % wordWidth = 0UL && idx < uint64 syms.Length then
        let sym = syms[int idx]
        if Symbol.IsDefined sym then None else Some sym.SymName
      else
        None
    | _ ->
      None

  /// The GOT of m68k, which holds the slots of the PLT too.
  let m68kGOT =
    lazy
      match hdr.MachineType with
      | MachineType.EM_68K ->
        shdrs.Value
        |> Array.tryFind (fun sec -> sec.SecName = ".got" && sec.SecSize > 0UL)
        |> Option.map (fun sec ->
          AddrRange.create sec.SecAddr (sec.SecAddr + sec.SecSize - 1UL))
      | _ ->
        None

  /// Checks if the given address is a slot of the m68k GOT that lazy binding
  /// leaves alone, i.e., one that no JMP_SLOT relocation names.
  let isM68KLoaderOnlyGOTSlot addr =
    match m68kGOT.Value with
    | Some got when got.IsIncluding addr ->
      match relocs.Value.TryFind addr with
      | Ok({ RelKind = RelocationKind(_, kind) }) ->
        kind <> uint64 RelocationM68K.R_68K_JMP_SLOT
      | Error _ ->
        true
    | _ ->
      false

  /// Tells whether a slot keeps the value that the loader writes into it. This
  /// is the case only if the loader leaves the slot read-only: it is either in
  /// a segment that is not writable, or in the range that GNU_RELRO makes
  /// read-only once the relocation is done. Any other slot, e.g., a variable
  /// in .data, can be overwritten by the program later. The local entries of
  /// a MIPS GOT are the exception: their segment stays writable, as lazy
  /// binding writes the global entries after them, but only the loader writes
  /// the local ones. The same goes for an m68k GOT, which holds the slots of
  /// the PLT that lazy binding writes, so GNU_RELRO stops short of it, while
  /// only the loader writes its other slots.
  let isReadOnlyAfterLoading addr =
    let contains (ph: ProgramHeader) =
      ph.PHAddr <= addr && addr < ph.PHAddr + ph.PHMemSize
    let isRelro (ph: ProgramHeader) =
      ph.PHType = ProgramHeaderType.PT_GNU_RELRO && contains ph
    let isReadOnlySegment (ph: ProgramHeader) =
      let perm = ProgramHeader.FlagsToPerm ph.PHFlags
      contains ph && not (perm.HasFlag Permission.Writable)
    Array.exists isRelro phdrs.Value
    || Array.exists isReadOnlySegment loadables.Value
    || mipsLocalGOT.Value |> Option.exists (fun got -> got.IsIncluding addr)
    || isM68KLoaderOnlyGOTSlot addr

  let tryResolveRelocationValue relocAddr =
    match relocs.Value.TryFind relocAddr with
    | Ok _ when not (isReadOnlyAfterLoading relocAddr) ->
      Error ErrorCase.ItemNotFound
    (* GLOB_DATA makes the loader write the address selected for `name` into
       this GOT slot. The selected definition may belong to this ELF image or
       another shared object because normal symbol interposition applies. *)
    | Ok({ RelKind = RelocationKind(MachineType.EM_X86_64, kind)
           RelSymbol = Some({ SymName = name }) })
      when kind = uint64 RelocationX64.R_X86_64_GLOB_DATA ->
      Ok(BinRelocationValue.Bound name)
    (* PC32 has the operand of a call or jump reach `name`: the loader writes
       how far the symbol lies from the end of the operand, four bytes past its
       start. If the linker has resolved the operand, and left its relocation
       only for other tools to read, the operand holds another addend. *)
    | Ok({ RelKind = RelocationKind(MachineType.EM_386, kind)
           RelSymbol = Some({ SymName = name })
           RelAddend = 0xfffffffcUL })
      when kind = uint64 RelocationX86.R_386_PC32 && name <> "" ->
      Ok(BinRelocationValue.Bound name)
    (* RELATIVE writes loadBase + addend without symbol lookup. IRELATIVE is
       intentionally excluded because its addend names a resolver, not the
       address ultimately written into the slot. *)
    | Ok({ RelKind = RelocationKind(MachineType.EM_386, kind)
           RelAddend = target })
      when kind = uint64 RelocationX86.R_386_RELATIVE && target <> 0UL ->
      Ok(BinRelocationValue.Rebased(toolBox.BaseAddress + target))
    | Ok({ RelKind = RelocationKind(MachineType.EM_X86_64, kind)
           RelAddend = target })
      when kind = uint64 RelocationX64.R_X86_64_RELATIVE && target <> 0UL ->
      Ok(BinRelocationValue.Rebased(toolBox.BaseAddress + target))
    | Ok({ RelKind = RelocationKind(MachineType.EM_PPC, kind)
           RelAddend = target })
      when kind = uint64 RelocationPPC32.R_PPC_RELATIVE && target <> 0UL ->
      Ok(BinRelocationValue.Rebased(toolBox.BaseAddress + target))
    | Ok({ RelKind = RelocationKind(MachineType.EM_PPC64, kind)
           RelAddend = target })
      when kind = uint64 RelocationPPC64.R_PPC64_RELATIVE && target <> 0UL ->
      Ok(BinRelocationValue.Rebased(toolBox.BaseAddress + target))
    | Ok({ RelKind = RelocationKind(MachineType.EM_68K, kind)
           RelAddend = target })
      when kind = uint64 RelocationM68K.R_68K_RELATIVE && target <> 0UL ->
      Ok(BinRelocationValue.Rebased(toolBox.BaseAddress + target))
    | _ ->
      Error ErrorCase.ItemNotFound

  /// Resolves the value that the loader writes into the given slot: what the
  /// relocation of the slot writes, or the import that a global entry of the
  /// MIPS GOT stands for, which the loader binds with no relocation.
  let tryResolveSlotValue addr =
    match tryFindMIPSGOTImport addr with
    | Some name -> Ok(BinRelocationValue.Bound name)
    | None -> tryResolveRelocationValue addr

  let relocations =
    Some { new IRelocationTable with
      member _.Relocations = binRelocations.Value

      member _.IsRelocationAddr addr = relocs.Value.Contains addr

      member _.TryComputeRelocationValue relocAddr =
        computeRelocationValue toolBox relocs.Value relocAddr

      member _.TryResolveRelocationValue relocAddr =
        tryResolveSlotValue relocAddr

      member _.TryGetInternalFunctionAddr relocAddr =
        match relocs.Value.TryFind relocAddr with
        | Ok reloc -> tryGetInternalFuncAddr toolBox reloc
        | Error e -> Error e
    }

  let toExceptionHandlers (fde: FDE) =
    match fde.LSDAPointer with
    | None ->
      [||]
    | Some p ->
      match Map.tryFind p exn.Value.LSDATable with
      | None ->
        [||]
      | Some lsda ->
        lsda.CallSiteTable
        |> List.map (fun cs ->
          { BlockStart = fde.PCBegin + cs.Position
            BlockEnd = fde.PCBegin + cs.Position + cs.Length - 1UL
            Handler =
              if cs.LandingPad = 0UL then None
              else Some(fde.PCBegin + cs.LandingPad) })
        |> List.toArray

  let exceptionFrames =
    lazy
      [| for cfi in exn.Value.ExceptionFrame do
           let personality = CIE.personalityRoutine cfi.CIE
           for fde in cfi.FDEs do
             { FunctionStart = fde.PCBegin
               FunctionEnd = fde.PCEnd - 1UL
               IsFragment = fde.StartsMidFrame
               PersonalityRoutine = personality
               Handlers = toExceptionHandlers fde } |]
      |> ImmutableArray.ofArray

  let exceptionTable =
    Some { new IExceptionTable with
      member _.Frames = exceptionFrames.Value
    }

  let pltImports =
    lazy
      plt.Value
      |> NoOverlapIntervalMap.fold (fun acc _ entry -> entry :: acc) []
      |> List.sortBy (fun entry -> entry.TrampolineAddress)
      |> List.toArray

  let slotImports =
    lazy getImportsWithoutPLT shdrs.Value relocs.Value pltImports.Value

  (* The entries of the PLT come first, so that who looks a name up finds the
     stub that code calls before a slot that only holds the address. *)
  let importEntries =
    lazy
      Array.append pltImports.Value slotImports.Value |> ImmutableArray.ofArray

  let slotImportAddrs =
    lazy (slotImports.Value |> Seq.map _.TableAddress |> HashSet)

  let importTable =
    Some { new IImportTable with
      member _.Imports = importEntries.Value

      member _.IsInImportTable addr =
        NoOverlapIntervalMap.containsAddr addr plt.Value
        || slotImportAddrs.Value.Contains addr
    }

  let segments =
    lazy
      phdrs.Value
      |> Array.filter (fun ph ->
        ph.PHType = ProgramHeaderType.PT_LOAD && ph.PHMemSize > 0UL)
      |> Array.map (fun ph ->
        { Name = None
          Address = ph.PHAddr
          PhysAddr = ph.PHPhyAddr
          Size = ph.PHMemSize
          Offset = ph.PHOffset
          FileSize = ph.PHFileSize
          Permission = ProgramHeader.FlagsToPerm ph.PHFlags })
      |> ImmutableArray.ofArray

  let memoryLayout =
    Some { new IMemoryLayout with
      member _.Segments = segments.Value }

  let interpreterPath =
    lazy
      phdrs.Value
      |> Array.tryFind (fun ph -> ph.PHType = ProgramHeaderType.PT_INTERP)
      |> Option.map (fun ph ->
        readCString (System.ReadOnlySpan bytes) (int ph.PHOffset))

  /// Returns where in the dynamic string table every entry of the given tag
  /// points. That table is the one DT_STRTAB names, which a file whose
  /// section headers are gone still says the whereabouts of.
  let dynamicStrOffsets tag =
    match dynTables.Value.Strings with
    | None ->
      [||]
    | Some sec ->
      let strOff = int sec.SecOffset
      dynamicArray.Value
      |> Array.choose (fun e ->
        if e.DTag = tag then Some(strOff + int e.DVal) else None)

  /// Returns the strings the given dynamic tag names.
  let dynamicStrings tag =
    let offsets = dynamicStrOffsets tag
    let span = System.ReadOnlySpan bytes
    let strs = Array.zeroCreate offsets.Length
    for i = 0 to offsets.Length - 1 do
      strs[i] <- readCString span offsets[i]
    strs

  /// Returns the search paths the given dynamic tag names. One entry holds a
  /// whole list of them, colon separated the way a shell path is.
  let dynamicPaths tag =
    let acc = ResizeArray()
    for str in dynamicStrings tag do
      acc.AddRange(str.Split ':')
    acc.ToArray() |> Array.filter (fun s -> s <> "")

  (* Kept apart so that asking for one search path does not decode the other. *)
  let rpath = lazy (dynamicPaths DTag.DT_RPATH |> ImmutableArray.ofArray)

  let runpath = lazy (dynamicPaths DTag.DT_RUNPATH |> ImmutableArray.ofArray)

  let dependencies =
    lazy (dynamicStrings DTag.DT_NEEDED |> ImmutableArray.ofArray)

  let soname = lazy (dynamicStrings DTag.DT_SONAME |> Array.tryHead)

  let programHeaderTableAddr =
    lazy
      let phs = phdrs.Value
      let isPhdr p = p.PHType = ProgramHeaderType.PT_PHDR
      match Array.tryFind isPhdr phs with
      | Some p ->
        Some p.PHAddr
      | None ->
        let phoff = hdr.PHdrTblOffset
        let phsize = uint64 hdr.PHdrEntrySize * uint64 hdr.PHdrNum
        let phend = phoff + phsize
        let covers p =
          p.PHType = ProgramHeaderType.PT_LOAD
          && phoff >= p.PHOffset && phend <= p.PHOffset + p.PHFileSize
        Array.tryFind covers phs
        |> Option.map (fun p -> p.PHAddr + (phoff - p.PHOffset))

  let programHeaderTable =
    lazy
      if hdr.PHdrNum = 0 then
        None
      else
        programHeaderTableAddr.Value
        |> Option.map (fun addr ->
          { Address = addr
            EntrySize = int hdr.PHdrEntrySize
            Count = hdr.PHdrNum })

  /// The bytes this file was parsed from.
  member internal _.Bytes with get() = bytes

  /// ELF Header information.
  member internal _.Header with get() = hdr

  /// List of dynamic section entries.
  member internal _.DynamicArrayEntries with get() = dynamicArray.Value

  /// The address that DT_PLTGOT gives, as loaded, if the file has the tag. What
  /// lies there is up to the ABI of the architecture, e.g., $global$ on
  /// PA-RISC, which the code reaches its data from.
  member _.PLTGOTAddress with get(): Addr option =
    DynamicArray.tryFindValue dynamicArray.Value DTag.DT_PLTGOT
    |> Option.map (fun addr -> addr + toolBox.BaseAddress)

  /// ELF program headers.
  member internal _.ProgramHeaders with get() = phdrs.Value

  /// ELF section headers.
  member internal _.SectionHeaders with get() = shdrs.Value

  /// Exception information.
  member internal _.ExceptionFrame with get() = exn.Value.ExceptionFrame

  /// LSDA table.
  member internal _.LSDATable with get() = exn.Value.LSDATable

  /// ELF symbol information.
  member internal _.Symbols with get() = symbs.Value

  /// Relocation information.
  member internal _.RelocationInfo with get() = relocs.Value

  /// Debug information.
  member internal _.DebugInfo with get() = dbginfo.Value

  /// ELF notes, in the order the file lays them out.
  member internal _.Notes with get() = notes.Value

  /// GNU program properties, which the NT_GNU_PROPERTY_TYPE_0 note carries.
  member internal _.GNUProperties with get() = gnuProperties.Value

  /// File-backed memory mappings that a core dump records in its NT_FILE
  /// note. Empty for every file that is not a core dump.
  member internal _.CoreMappings with get() = coreMappings.Value

  /// Thread states that a core dump records in its NT_PRSTATUS notes, one per
  /// thread. Empty for every file that is not a core dump.
  member internal _.ProcessStatuses with get() = processStatuses.Value

  /// Returns Global Pointer (GP) value when it is known. This is only available
  /// in MIPS binaries.
  member internal _.GlobalPointer with get() =
    match hdr.MachineType with
    | MachineType.EM_MIPS ->
      shdrs.Value
      |> Array.tryFind (fun s -> s.SecName = Section.GOT)
      |> Option.map (fun s -> s.SecAddr + 0x7ff0UL)
    | _ ->
      None

  /// Try to find a section by its name.
  member internal _.TryFindSection(name: string) =
    shdrs.Value |> Array.tryFind (fun s -> s.SecName = name)

  /// Find a section by its index.
  member internal _.FindSection(idx: int) = shdrs.Value[idx]

  /// Returns the canonical frame address in effect at the given address as a
  /// (register, offset) pair. The answer is the last unwinding row of the FDE
  /// covering the address that starts at or before the address, or the
  /// initial state of its CIE when the FDE has no rows; None when no FDE
  /// covers the address or the CFA is not of the register-plus-offset form.
  member _.TryFindCFARegOffset(addr: Addr) =
    findCoveringFDE sortedFDEs.Value addr
    |> Option.bind (fun fde -> findCFA fde addr)
    |> Option.bind (fun cfa ->
      match cfa with
      | RegPlusOffset(rid, off) -> Some(rid, off)
      | _ -> None)

  /// Returns the range of code that the FDE covering the given address
  /// describes; None when no FDE covers the address.
  member _.TryFindFDERange(addr: Addr) =
    findCoveringFDE sortedFDEs.Value addr
    |> Option.map (fun (_, fde) ->
      AddrRange.create fde.PCBegin (fde.PCEnd - 1UL))

  /// Returns where the last FDE that begins at or before the given address
  /// begins, along with where the next one does; None unless there are both.
  member _.TryFindFDEStartsAround(addr: Addr) =
    let fdes = sortedFDEs.Value
    let next = countFDEsUpTo fdes addr
    if next = 0 || next = fdes.Length then None
    else Some(struct ((snd fdes[next - 1]).PCBegin, (snd fdes[next]).PCBegin))

  /// Checks if the FDE covering the given address starts mid-frame, which makes
  /// the code it covers a fragment of a function that starts elsewhere, such as
  /// the cold part that a compiler splits off a function.
  member _.IsWithinFragment(addr: Addr) =
    match findCoveringFDE sortedFDEs.Value addr with
    | Some(_, fde) -> fde.StartsMidFrame
    | None -> false

  /// Checks if the given target lies within a fragment, as IsWithinFragment
  /// tells, that a compiler may have split off the function running at the
  /// given address. GCC emits the FDE of a fragment right after that of its
  /// function, so a fragment whose FDE comes after that of another function
  /// belongs to that one. lld gathers the FDEs that share a CIE instead, such
  /// as those of fragments, which then tell nothing of their functions.
  member _.MayBeWithinFragmentOf(addr: Addr, target: Addr) =
    let fdes = sortedFDEs.Value
    let isFragmentOfAnother fnStart partStart =
      let before = fdeStarts.Value[fdePositions.Value[partStart] - 1]
      before <> fnStart
      && match findCoveringFDE fdes before with
         | Some(_, other) -> not other.StartsMidFrame
         | None -> false
    match findCoveringFDE fdes addr, findCoveringFDE fdes target with
    | Some(_, fde), Some(_, part) when part.StartsMidFrame ->
      firstFDEStarts.Value.Contains part.PCBegin
      || not (isFragmentOfAnother fde.PCBegin part.PCBegin)
    | _ ->
      false

  /// Checks if the given target lies in a part that a compiler split off the
  /// function running at the given address, such as a GCC cold part, telling it
  /// by where their FDEs lie rather than by how the FDE of the part starts,
  /// which is no different from that of a function when the function runs
  /// without a frame. GCC emits the FDE of the part right after that of the
  /// function, and GNU ld gathers the parts below the functions, as
  /// SplitOffParts tells, whereas a function that merely comes after another
  /// lies above it, or below it but among the functions, where the linker has
  /// moved the other one, as it lays the sections of inline functions of C++
  /// past the rest of the code. Where the linker gathers no parts, as lld does
  /// not, any code below the function counts.
  member _.IsWithinSplitOffPart(addr: Addr, target: Addr) =
    let fdes = sortedFDEs.Value
    match findCoveringFDE fdes addr, findCoveringFDE fdes target with
    | Some(_, fde), Some(_, part) when part.PCBegin < fde.PCBegin ->
      let positions = fdePositions.Value
      positions[part.PCBegin] = positions[fde.PCBegin] + 1
      && match splitOffLayout.Value with
         | SplitOffParts.Scattered ->
           true
         | SplitOffParts.Gathered regions
         | SplitOffParts.Unknown regions ->
           SplitOffParts.isInAny regions part.PCBegin
    | _ ->
      false

  /// Checks if the given target is where GCC would have split a part off the
  /// function running at the given address, had the part held any code: a part
  /// split off another function starts there, or the last of the parts that
  /// GNU ld gathers, as SplitOffParts tells, ends there. GCC sends a jump that
  /// never comes there, and points the entries of a jump table there that no
  /// value selects. A function that GCC takes for cold as a whole lies among
  /// the parts as well, so a jump may still call one as its tail. A part whose
  /// function the FDEs do not tell may be of any, and so may the code past the
  /// FDE that covers the given address.
  member this.IsAtEmptyPart(addr: Addr, target: Addr) =
    let fdes = sortedFDEs.Value
    let isAmongParts addr =
      match splitOffLayout.Value with
      | SplitOffParts.Scattered ->
        false
      | SplitOffParts.Gathered regions
      | SplitOffParts.Unknown regions ->
        SplitOffParts.isInAny regions addr
    match findCoveringFDE fdes addr, countFDEsUpTo fdes target with
    | Some(_, fde), n when n > 0 && target <> fde.PCEnd ->
      let last = snd fdes[n - 1]
      isAmongParts last.PCBegin
      && if last.PCBegin <> target then
           last.PCEnd = target
         else
           fde.PCBegin <> target
           && followsFunction target
           && not (this.IsWithinSplitOffPart(addr, target))
    | _ ->
      false

  /// Checks if a part that a compiler split off a function may start at the
  /// given address, as far as the layout of the parts tells: anywhere, unless
  /// the linker has gathered them elsewhere, as SplitOffParts tells.
  member _.MayHoldSplitOffPart(addr: Addr) =
    match splitOffLayout.Value with
    | SplitOffParts.Gathered regions -> SplitOffParts.isInAny regions addr
    | SplitOffParts.Scattered | SplitOffParts.Unknown _ -> true

  /// Checks if the given address keeps what the loader writes there: it lies
  /// in a segment that is not writable, or in the range that GNU_RELRO makes
  /// read-only once relocation is done. The program can overwrite any other
  /// address, e.g., a variable in .data.
  member _.IsReadOnlyAfterLoading(addr: Addr) = isReadOnlyAfterLoading addr

  /// Returns the trampoline of the PLT entry that covers the given address,
  /// which is where the import table lists the entry; None when no PLT entry
  /// covers it. A call may enter an entry past its trampoline: GNU ld starts
  /// the ARM entry of an import that Thumb code tail-calls with a Thumb stub,
  /// which a call that switches to ARM skips.
  member _.TryFindTrampoline(addr: Addr) =
    NoOverlapIntervalMap.tryFindByAddr addr plt.Value
    |> Option.bind _.TrampolineAddress

  interface IBinFile with
    member _.Reader with get() = toolBox.Reader

    member _.RawBytes with get() = rawBytes

    member _.RawBytesOffset with get() = 0UL

    member _.Length with get() = bytes.Length

    member _.Path with get() = path

    member _.Format with get() = FileFormat.ELFBinary

    member _.Kind with get() =
      match hdr.ELFType with
      | ELFType.ET_REL ->
        Object
      | ELFType.ET_EXEC ->
        Executable
      | ELFType.ET_CORE ->
        Core
      | ELFType.ET_DYN ->
        let pred e = e.DTag = DTag.DT_DEBUG
        if Array.exists pred dynamicArray.Value then Executable
        else SharedLibrary
      | _ ->
        Unknown

    member _.ISA with get() = toolBox.ISA

    member _.OS with get() = OSABI.toOS toolBox.Header.OSABI

    member _.EntryPoint with get() = Some(toCodeAddr hdr.EntryPoint)

    member _.BaseAddress with get() = toolBox.BaseAddress

    member _.InterpreterPath with get() = interpreterPath.Value

    member _.RPath with get() = rpath.Value

    member _.RunPath with get() = runpath.Value

    member _.DependencyNames with get() = dependencies.Value

    member _.SharedObjectName with get() = soname.Value

    member _.BuildId with get() = buildId.Value

    member _.ProgramHeaderTable with get() = programHeaderTable.Value

    member _.IsNXEnabled with get() =
      let predicate e = e.PHType = ProgramHeaderType.PT_GNU_STACK
      match Array.tryFind predicate phdrs.Value with
      | Some s ->
        let perm = ProgramHeader.FlagsToPerm s.PHFlags
        perm.HasFlag Permission.Executable |> not
      | _ ->
        false

    member _.IsPIE with get() =
      let pred e = e.DTag = DTag.DT_DEBUG
      toolBox.Header.ELFType = ELFType.ET_DYN
      && dynamicArray.Value |> Array.exists pred

    member _.IsBaseRelative with get() =
      let ty = toolBox.Header.ELFType
      ty = ELFType.ET_DYN || ty = ELFType.ET_REL

    member _.Relro with get() =
      let pred e = e.PHType = ProgramHeaderType.PT_GNU_RELRO
      if phdrs.Value |> Array.exists pred then
        if isBindNow dynamicArray.Value then Some FullRelro
        else Some PartialRelro
      else
        Some NoRelro

    member _.EncryptedRanges with get() = ImmutableArray.Empty

    member _.NameResolver with get() = nameResolver

    member _.SymbolTable with get() = symbolTable

    member _.Structure with get() = structure

    member _.Relocations with get() = relocations

    member _.ExceptionTable with get() = exceptionTable

    member _.ImportTable with get() = importTable

    member _.MemoryLayout with get() = memoryLayout

    member this.Slice(addr, len) =
      let ptr = (this :> IAddressSpace).GetBoundedPointer addr
      sliceByPointer bytes ptr len

    member _.IsValidAddr addr =
      IntervalSet.containsAddr addr notInMemRanges.Value |> not

    member _.IsValidRange range =
      IntervalSet.overlapsRange range notInMemRanges.Value |> not

    member _.IsAddrMappedToFile addr =
      IntervalSet.containsAddr addr notInFileRanges.Value |> not

    member _.IsRangeMappedToFile range =
      IntervalSet.overlapsRange range notInFileRanges.Value |> not

    member _.IsExecutableAddr addr =
      IntervalSet.containsAddr addr executableRanges.Value

    member _.GetBoundedPointer addr = regionTable.Value.GetBoundedPointer addr
