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

namespace B2R2.MiddleEnd.ControlFlowAnalysis.Strategies

open System.Collections.Generic
open System.Runtime.CompilerServices
open System.Threading
open B2R2
open B2R2.FrontEnd
open B2R2.FrontEnd.BinFile
open B2R2.FrontEnd.BinLifter
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies.FunctionIdentificationCommon

/// Represents the function identification for SH4. It takes what the binary
/// tells, as FunctionIdentification does, and then finds the functions that
/// the data of the binary points to, as GCC emits no call frame information
/// for C code of SH4 that would tell every function up front, and nothing
/// calls a function that only a pointer leads to, such as one in a table of
/// callbacks. A word of data may name code that starts no function, so it
/// starts one only where the code starts cleanly, as SH4Code tells, which the
/// code alone tells, so that the recovery knows every such function before it
/// starts. A binary that the loader relocates has its pointers wherever a
/// relocation writes one, and one that stays where it is linked has them in
/// its sections of pointers and variables, and in its read-only data among
/// other pointers, as a table of callbacks holds them, while a number or text
/// that looks like a code address there sits among numbers. The same goes for
/// an address that recovered code of a binary that stays where it is linked
/// loads from a literal pool, as main loads one that it passes to
/// __libc_start_main, along with the callbacks that code passes, where the
/// code has to show a function starting, as SH4Code tells, since GCC loads the
/// address of a block of its own function to jump there from afar. Code of a
/// binary that the loader may place anywhere loads offsets from a literal
/// pool, rather than addresses.
type SH4FunctionIdentification(hdl: BinHandle, exnInfo: ExceptionInfo) =
  let metadata = FunctionIdentification(hdl, exnInfo) :> IFunctionIdentifiable

  let file = hdl.File

  /// The address ranges of the code that a function may start in.
  let codeRanges = findCodeRanges file

  /// Tells whether the value names code of this binary that a function may
  /// start at: an even address, as every instruction of SH4 starts at one, in
  /// a section of such code, where no entry of the import table lies.
  let isCodePointer (v: uint64) =
    v % 2UL = 0UL
    && codeRanges |> Array.exists (fun r -> r.IsIncluding v)
    && not (BinFileOps.isInImportTable file v)

  /// Names the sections that hold nothing but pointers and variables, whose
  /// every word that names code is a pointer.
  let pointerSectionNames =
    set [ ".data"
          ".data.rel.ro"
          ".fini_array"
          ".got"
          ".init_array"
          ".preinit_array" ]

  /// Returns the code addresses that the words of the section hold, reading
  /// one at every long word, to which SH4 aligns a pointer.
  let readCodeWords (section: BinSection) =
    if section.Size < 4UL then
      [||]
    else
      [| section.Address .. 4UL .. section.Address + section.Size - 4UL |]
      |> Array.choose (fun addr ->
        match hdl.TryReadUInt(addr, 4) with
        | Ok v when isCodePointer v -> Some v
        | _ -> None)

  /// The address ranges of the sections that the loader maps.
  let mappedRanges =
    BinFileOps.getSections file
    |> Seq.filter (fun s -> s.Address <> 0UL && s.Size > 0UL)
    |> Seq.map (fun s -> AddrRange.create s.Address (s.Address + s.Size - 1UL))
    |> Seq.toArray

  /// Tells whether the value is zero, as a null pointer is, or an address of
  /// the binary, as a pointer is.
  let isPointerOrNull (v: uint64) =
    v = 0UL || mappedRanges |> Array.exists (fun r -> r.IsIncluding v)

  /// Returns the code addresses that the words of the given section of
  /// read-only data hold among pointers, each with whether only null pointers
  /// surround it: the words right before and after it, within the section,
  /// hold zero or an address of the binary, as in a table of callbacks or a
  /// structure that holds one, while a number that happens to look like a code
  /// address sits among numbers, such as the opcodes of a table, or text.
  let readCallbacks (section: BinSection) =
    let lo, hi = section.Address, section.Address + section.Size
    let tryRead addr =
      if lo <= addr && addr + 4UL <= hi then
        hdl.TryReadUInt(addr, 4) |> Result.toOption
      else
        None
    let isNeighbor addr = tryRead addr |> Option.exists isPointerOrNull
    [| lo .. 4UL .. hi - 4UL |]
    |> Array.choose (fun addr ->
      match tryRead addr with
      | Some v when isCodePointer v
                    && isNeighbor (addr - 4UL)
                    && isNeighbor (addr + 4UL) ->
        let amidNulls = tryRead (addr - 4UL) = Some 0UL
                        && tryRead (addr + 4UL) = Some 0UL
        Some(v, amidNulls)
      | _ ->
        None)

  /// Lists the code addresses that the data of the binary holds. A binary that
  /// the loader relocates has one wherever a relocation writes one, and
  /// nowhere else, while one that stays where it is linked has its pointers in
  /// its sections of pointers and variables as they are.
  let dataPointers () =
    if file.IsBaseRelative then
      relocatedValues file
      |> Seq.map (fun v -> v &&& 0xFFFFFFFFUL)
      |> Seq.filter isCodePointer
      |> Seq.toArray
    else
      BinFileOps.getSections file
      |> Seq.filter (fun s -> pointerSectionNames.Contains s.Name)
      |> Seq.collect readCodeWords
      |> Seq.toArray

  /// Where the executable sections start, which no code runs into from above.
  let sectionStarts = findSectionStarts file

  /// The lifting unit of each thread, as the recovery has each function read
  /// on the thread that builds it.
  let lu = new ThreadLocal<LiftingUnit>(fun () -> hdl.NewLiftingUnit())

  /// Whether the code at each address starts cleanly, as telling it takes
  /// lifting, while rounds of identification ask again.
  let cleanStarts = Dictionary<Addr, bool>()

  /// Tells whether the code at the address starts cleanly.
  let startsCleanly addr =
    match cleanStarts.TryGetValue addr with
    | true, clean ->
      clean
    | false, _ ->
      let clean = SH4Code.startsCleanly lu.Value addr
      cleanStarts[addr] <- clean
      clean

  /// Whether the code at each address shows a function starting there.
  let entryEvidence = Dictionary<Addr, bool>()

  /// Tells whether the code at the address shows a function starting there.
  let showsEntry addr =
    match entryEvidence.TryGetValue addr with
    | true, shows ->
      shows
    | false, _ ->
      let isSectionStart = sectionStarts.Contains addr
      let shows = SH4Code.showsEntry lu.Value isSectionStart addr
      entryEvidence[addr] <- shows
      shows

  /// Returns the code addresses in data at which the code starts cleanly.
  let findLikelyEntries () =
    dataPointers () |> Array.distinct |> Array.filter startsCleanly

  /// Returns the code addresses that the read-only data of a binary that
  /// stays where it is linked holds among pointers, where the code starts
  /// cleanly, and, where only null pointers surround one, shows a function
  /// starting as well. A binary that the loader relocates has its pointers
  /// where relocations write them, which dataPointers finds.
  let findCallbacks () =
    if file.IsBaseRelative then
      [||]
    else
      BinFileOps.getSections file
      |> Seq.filter (fun s -> s.Name = ".rodata" && s.Size >= 4UL)
      |> Seq.collect readCallbacks
      |> Seq.distinct
      |> Seq.filter (fun (v, amidNulls) ->
        if amidNulls then showsEntry v else startsCleanly v)
      |> Seq.map fst
      |> Seq.toArray

  /// Returns the code addresses that the code that the recovery has built for
  /// the function loads from literal pools.
  let readLoadedAddresses (fn: Function) =
    fn.CFG.Vertices
    |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)
    |> Array.collect (fun v -> v.VData.Internals.LiftedInstructions)
    |> Array.choose (SH4Code.tryLoadedLiteral hdl)
    |> Array.filter isCodePointer
    |> Array.distinct

  /// The code addresses that each recovered function loads, by its CFG, with
  /// the counts of its vertices and edges, as reading them takes every block
  /// of the function, while most functions stay the same from round to round
  /// of identification.
  let loadedByCFG = ConditionalWeakTable<LowUIRCFG, _>()

  /// Returns the code addresses that the given recovered functions load from
  /// literal pools, where the code shows a function starting, if the binary
  /// stays where it is linked.
  let findLoadedEntries internals =
    if file.IsBaseRelative then
      [||]
    else
      internals
      |> Array.collect (readOnce loadedByCFG readLoadedAddresses)
      |> Array.distinct
      |> Array.filter showsEntry

  /// Returns the blocks that the recovery has built for the given function
  /// from its entry up to the given next entry.
  let findOwnBlocks (fn: Function) next =
    fn.CFG.Vertices
    |> Array.map (fun v -> v.VData.Internals)
    |> Array.filter (fun blk ->
      not blk.IsAbstract
      && fn.EntryPoint <= blk.Range.Min
      && blk.Range.Min < next)

  /// Returns where the code of the given blocks ends, which lies past the
  /// delay slot of a branch that ends the last of them, as the range of a
  /// block leaves out the slot of its branch.
  let findCodeEnd (blocks: ILowUIRBasicBlock[]) =
    blocks
    |> Array.map (fun blk ->
      let ins = blk.LastInstruction
      ins.Address + uint64 ins.Extent)
    |> Array.max

  /// Reads the data that the code of the given function reads where the PC
  /// gives, as SH4Code tells: the address and the size of each read, with
  /// where the block that reads it starts.
  let readPCRelativeData (fn: Function) =
    fn.CFG.Vertices
    |> Array.map (fun v -> v.VData.Internals)
    |> Array.filter (fun blk -> not blk.IsAbstract)
    |> Array.collect (fun blk ->
      blk.Instructions
      |> Array.choose (fun ins ->
        SH4Code.tryReadData lu.Value (ins :?> SH4.Instruction))
      |> Array.map (fun (addr, size) -> struct (blk.Range.Min, addr, size)))

  /// The data that the code of each recovered function reads where the PC
  /// gives, by its CFG, with the counts of its vertices and edges, as reading
  /// it takes every instruction of the function.
  let pcRelativeDataByCFG = ConditionalWeakTable<LowUIRCFG, _>()

  /// Returns the data that the code of the given function reads where the PC
  /// gives, reading it anew only once the function has changed.
  let pcRelativeDataOf fn = readOnce pcRelativeDataByCFG readPCRelativeData fn

  /// Returns the data that the code of the given function reads where the PC
  /// gives, from its entry up to the given next entry, by its address, with
  /// the most that any of the code reads there.
  let collectReadData (fn: Function) next =
    let reads = Dictionary<Addr, uint64>()
    for struct (start, addr, size) in pcRelativeDataOf fn do
      if fn.EntryPoint <= start && start < next then
        match reads.TryGetValue addr with
        | true, known when known >= size -> ()
        | _ -> reads[addr] <- size
      else
        ()
    reads

  /// Skips the nops and the data of the given reads from the given address
  /// on, up to the given next entry, returning where code resumes, as the
  /// literal pool of a function lies right past its code, padded up to a long
  /// word.
  let rec skipPool (reads: Dictionary<Addr, uint64>) next (addr: Addr) =
    if addr >= next then
      addr
    else
      match hdl.TryReadUInt(addr, 2) with
      | Ok 0x0009UL ->
        skipPool reads next (addr + 2UL)
      | _ ->
        match reads.TryGetValue addr with
        | true, size -> skipPool reads next (addr + size)
        | false, _ -> addr

  /// Reads what the code that the given function has built from its entry up
  /// to the given next entry tells: what its blocks cover, merged, and, if it
  /// has built any there, where its code ends, the data that it reads where
  /// the PC gives, and where code resumes past both.
  let readOwnCode (fn: Function, next) =
    match findOwnBlocks fn next with
    | [||] ->
      [||], None
    | own ->
      let covered = own |> Array.map _.Range |> AddrRangeUnion.ofArray
      let codeEnd = findCodeEnd own
      let reads = collectReadData fn next
      covered.Ranges, Some(codeEnd, reads, skipPool reads next codeEnd)

  /// What the code of each recovered function tells up to the next entry, by
  /// its CFG, with the counts of its vertices and edges and the next entry, as
  /// reading it takes every block of the function, while most functions stay
  /// the same from round to round of identification.
  let ownCodeByCFG = ConditionalWeakTable<LowUIRCFG, _>()

  /// Returns what the code that the given function has built up to the given
  /// next entry tells, reading it anew only once the function or the next
  /// entry has changed.
  let readOwnCodeOnce withNext = readOnceUpTo ownCodeByCFG readOwnCode withNext

  /// Returns what the given functions, each with the entry that follows its
  /// own, cover with their blocks from their entries up to the next ones, as
  /// GCC lays out each function in one piece from its entry on, while one that
  /// jumps to another that the recovery gives up as its tail holds its code.
  let coverOwn withNext =
    withNext |> Array.collect (readOwnCodeOnce >> fst) |> AddrRangeUnion.ofArray

  /// Tells whether the code at the given start, past the given code end,
  /// returns right away as an accessor does: it sets what it returns in the
  /// delay slot of its return, unlike a word of a literal pool that only code
  /// yet to be built reads, which may read as a return, and it lies past data
  /// of the given reads, as GCC places a literal pool past the code of a
  /// function, unlike the code of a case that a table yet to be built reaches,
  /// which often returns a constant right away.
  let returnsAsAccessor (reads: Dictionary<Addr, uint64>) codeEnd start =
    SH4Code.returnsValueAt lu.Value start
    && reads.Keys |> Seq.exists (fun addr -> codeEnd <= addr && addr < start)

  /// Finds where the function that follows the given one starts, if one does
  /// right past the code that the given one has built and the literal pool,
  /// if any, that it reads, before the next entry, in code that no function
  /// covers as its own: the code there has to start cleanly, returning right
  /// away only as an accessor does, and no code of the given one, apart from
  /// the data that it reads, may jump there or past it, as the recovery may
  /// have yet to build what jumps there.
  let tryFindStartPast covered (struct (fn: Function, next)) =
    match readOwnCodeOnce (struct (fn, next)) with
    | _, None ->
      None
    | _, Some(codeEnd, reads, start) ->
      let lu = lu.Value
      let isStart =
        start < next
        && isCodePointer start
        && not (AddrRangeUnion.containsAddr start covered)
        && startsCleanly start
        && (not (SH4Code.returnsAt lu start)
            || returnsAsAccessor reads codeEnd start)
        && not (SH4Code.jumpsInto lu reads fn.EntryPoint codeEnd start next)
      if isStart then Some start else None

  /// Finds where the functions that follow the given ones start, which covers
  /// functions that nothing calls or points to, such as dead code that a
  /// linker keeps.
  let findNextStarts internals =
    let withNext = withNextProvenEntries internals
    let covered = coverOwn withNext
    withNext |> Array.choose (tryFindStartPast covered)

  interface IIncrementalFunctionIdentifiable with
    member _.Identify() =
      [| yield! metadata.Identify()
         yield! findLikelyEntries ()
         yield! findCallbacks () |]
      |> Array.distinct

    member _.IdentifyMore recovered =
      let internals = recovered |> Array.filter (fun fn -> not fn.IsExternal)
      Array.concat
        [ findLoadedEntries internals
          findNextStarts internals
          (PointedCalls.findFunctions hdl internals).Entries
          |> Array.filter isCodePointer ]
      |> Array.distinct

  /// Reads the literals that the code of a function loads and the data that it
  /// reads where the PC gives, which a round reads of every function, while
  /// its blocks still hold their instructions and statements.
  interface IEagerFunctionIdentifiable with
    member _.ReadBuilt built =
      pcRelativeDataOf built |> ignore
      if file.IsBaseRelative then ()
      else readOnce loadedByCFG readLoadedAddresses built |> ignore
