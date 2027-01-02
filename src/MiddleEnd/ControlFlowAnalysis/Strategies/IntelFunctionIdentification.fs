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
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.BinFile
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies.FunctionIdentificationCommon

/// Represents the function identification for Intel code that call frame
/// information leaves uncovered: the 32-bit code of a PE image, which carries
/// none, the leaf functions of a 64-bit one, whose .pdata names only the
/// functions that touch the stack, and an ELF image built without unwind
/// tables. It takes what the binary tells, as FunctionIdentification does,
/// and then the code that pointers lead to, the code that follows the
/// functions that the recovery has built past the padding that compilers lay
/// between functions, int3 for MSVC and nops for GCC and Clang, past the jump
/// tables that MSVC lays at their end, or past code that nothing reaches, and
/// the code where a code section of a PE image starts, where a function starts
/// even if nothing reaches it, as one that the linker keeps does. A function
/// starts there only where its code starts cleanly, as IntelCode tells, and no
/// frame that the binary tells of covers it. The pointers are those that the
/// relocations of the binary write in its data, but those in the scope tables
/// of SEH, whose code runs within the frame of a function, and the code
/// addresses that recovered code takes, never those that a sweep of the code
/// reads, as a word of a jump table reads as one too.
type IntelFunctionIdentification(hdl: BinHandle, exnInfo: ExceptionInfo) =
  let metadata = FunctionIdentification(hdl, exnInfo) :> IFunctionIdentifiable

  let file = hdl.File

  /// The address ranges of the code that a function may start in.
  let codeRanges = findCodeRanges file

  /// The ranges of the frames that the binary tells of, each the whole of a
  /// function or of a part of one.
  let frames =
    BinFileOps.getExceptionFrames file
    |> Seq.filter (fun f -> f.FunctionStart <= f.FunctionEnd)
    |> Seq.map (fun f -> AddrRange.create f.FunctionStart f.FunctionEnd)
    |> Seq.toArray
    |> AddrRangeUnion.ofArray

  /// Where the frames start.
  let frameStarts =
    BinFileOps.getExceptionFrames file
    |> Seq.map (fun f -> f.FunctionStart)
    |> HashSet

  /// Where the frames end, right past their last bytes, and no other frame
  /// starts, as one of a part that MSVC splits off a function does right
  /// where the frame of the rest of it ends.
  let frameEnds =
    BinFileOps.getExceptionFrames file
    |> Seq.map (fun f -> f.FunctionEnd + 1UL)
    |> Seq.filter (frameStarts.Contains >> not)
    |> HashSet

  /// Tells whether the value names code of this binary that a function may
  /// start at: no frame covers it, unless it starts one.
  let isCodePointer (v: uint64) =
    codeRanges |> Array.exists (fun r -> r.IsIncluding v)
    && not (BinFileOps.isInImportTable file v)
    && (frameStarts.Contains v || not (AddrRangeUnion.containsAddr v frames))

  /// The lifting unit of each thread, as identification reads the recovered
  /// functions in parallel.
  let lu = new ThreadLocal<LiftingUnit>(fun () -> hdl.NewLiftingUnit())

  /// Tells whether the code at the address starts cleanly.
  let startsCleanly addr = IntelCode.startsCleanly hdl lu.Value addr

  /// Tells whether the relocation that the given address holds lies in data,
  /// rather than in code, where it is part of an instruction or of a jump
  /// table that sits among the code, as MSVC lays those of 32-bit code.
  let isInData (addr: Addr) =
    codeRanges |> Array.exists (fun r -> r.IsIncluding addr) |> not

  /// Returns the code that the scope tables of the SEH of x86 code in a PE
  /// image name, which runs as code of the function that pushes the table.
  let findSEHCode () =
    match file with
    | :? PEBinFile as pe -> HashSet(IntelSEH.findNamedCode hdl pe)
    | _ -> HashSet()

  /// Tells whether the compiler of the binary aligns functions with nops, as
  /// GCC and Clang do, while MSVC pads them with int3 alone.
  let padsWithNops = file.Format <> FileFormat.PEBinary

  /// Returns the given code addresses, which pointers next to each other hold,
  /// but for the labels among them, given those that start cleanly: a computed
  /// goto, of the GNU dialect of C, goes to labels that a table in data holds,
  /// as interpreters dispatch by one. Most labels name code that does not start
  /// cleanly, as it goes on with what its function has set up, so where those
  /// outnumber the others from the first to the last of them, the others there
  /// are labels as well.
  let dropLabels (clean: HashSet<Addr>) (addrs: List<Addr>) =
    let isLabel addr = not (clean.Contains addr)
    let first, last = addrs.FindIndex isLabel, addrs.FindLastIndex isLabel
    if first >= 0 && 2 * addrs.FindAll(isLabel).Count > last - first + 1 then
      addrs.RemoveRange(first, last - first + 1)
    else
      ()
    addrs

  /// The size of a pointer.
  let pointerSize = WordSize.toByteWidth hdl.ISA.WordSize |> uint64

  /// Returns the code addresses that the relocations of the binary write in
  /// its data, where the code starts cleanly, but the code that the scope
  /// tables of SEH name, which no function starts at, and the labels of GCC
  /// and Clang, as dropLabels tells.
  let findDataPointers () =
    match file.Relocations with
    | Some relocs ->
      let sehCode = findSEHCode ()
      let pointers =
        relocs.Relocations
        |> Seq.filter (fun reloc -> isInData reloc.Address)
        |> Seq.choose (fun reloc ->
          match relocs.TryComputeRelocationValue reloc.Address with
          | Ok addr when isCodePointer addr -> Some(reloc.Address, addr)
          | _ -> None)
        |> Seq.sortBy fst
        |> Seq.toArray
      let clean =
        pointers
        |> Array.map snd
        |> Array.distinct
        |> ParallelArray.filter startsCleanly
        |> HashSet
      pointers
      |> splitIntoRuns pointerSize
      |> Seq.collect (if padsWithNops then dropLabels clean else id)
      |> Seq.distinct
      |> Seq.filter (fun a -> clean.Contains a && not (sehCode.Contains a))
      |> Seq.toArray
    | None ->
      [||]

  /// Skips the int3, and the nops if the compiler pads functions with them,
  /// that pad code from the given address on, up to the given next entry,
  /// along with the jumps over such nops, returning where the padding ends and
  /// how long it runs.
  let rec skipPadding next (addr: Addr) count =
    if addr >= next then
      addr, count
    else
      match hdl.TryReadUInt(addr, 1) with
      | Ok 0xccUL ->
        skipPadding next (addr + 1UL) (count + 1)
      | Ok _ when padsWithNops ->
        match lu.Value.TryParseInstruction addr with
        | Ok ins when IntelCode.isAligningNop hdl ins ->
          skipPadding next (addr + uint64 ins.Length) (count + int ins.Length)
        | Ok ins ->
          match IntelCode.tryFindPaddingEnd hdl lu.Value ins with
          | Some past when past <= next ->
            skipPadding next past (count + int (past - addr))
          | _ ->
            addr, count
        | Error _ ->
          addr, count
      | _ ->
        addr, count

  /// Returns where the code sections of a PE image start, past the int3 that
  /// may pad them, where the code starts cleanly: the linker of MSVC lays a
  /// function right at the start of a section, where no code runs into it from
  /// above, even one that nothing calls, as a function that the linker keeps.
  let findSectionEntries () =
    if file.Format <> FileFormat.PEBinary then
      [||]
    else
      codeRanges
      |> Array.map (fun r -> fst (skipPadding (r.Max + 1UL) r.Min 0))
      |> Array.filter (fun addr -> isCodePointer addr && startsCleanly addr)

  /// Returns the code addresses that the code that the recovery has built for
  /// the function takes.
  let readTakenAddresses (fn: Function) =
    fn.CFG.Vertices
    |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)
    |> Array.collect (fun v -> v.VData.Internals.Instructions)
    |> Array.choose (IntelCode.tryTakenAddress file)
    |> Array.filter isCodePointer
    |> Array.distinct

  /// The code addresses that each recovered function takes, by its CFG.
  let takenByCFG = ConditionalWeakTable<LowUIRCFG, _>()

  /// Returns the code addresses that the given recovered functions take, where
  /// the code starts cleanly and no recovered function covers it, as the given
  /// predicate tells, reading the functions in parallel. The covered addresses
  /// go first, as they are most of what the functions take, so that few
  /// remain to deduplicate.
  let findTakenEntries internals isCovered =
    internals
    |> ParallelArray.collect (readOnce takenByCFG readTakenAddresses)
    |> ParallelArray.filter (fun addr -> not (isCovered addr))
    |> Array.distinct
    |> Array.filter startsCleanly

  /// Returns the vertices of the blocks that the recovery has built for the
  /// given function from its entry up to the given next entry.
  let findOwnBlocks (fn: Function) next =
    fn.CFG.Vertices
    |> Array.filter (fun v ->
      let blk = v.VData.Internals
      not blk.IsAbstract
      && fn.EntryPoint <= blk.Range.Min
      && blk.Range.Min < next)

  /// Finds where the jump tables of the given function start from the given
  /// end of its code on, before the given next entry: at the first of them,
  /// as MSVC lays them past all of the code of the function, even past the
  /// code that the recovery leaves out, such as that past a call that never
  /// returns. Returns the given end if no table lies there.
  let findTablesStart (fn: Function) codeEnd next =
    let starts =
      fn.JumpTables
      |> Array.filter (fun t ->
        t.NumEntries > 0 && codeEnd <= t.TableAddress && t.TableAddress < next)
      |> Array.map _.TableAddress
    if Array.isEmpty starts then codeEnd else Array.min starts

  /// Finds the jump table of the given function that lies at the given
  /// address, or past the padding there that aligns it. The first entry of a
  /// table may read as padding too, so a table where the padding would start
  /// goes first.
  let rec tryFindTable (fn: Function) (addr: Addr) =
    let isAt (t: JmpTableInfo) = t.TableAddress = addr && t.NumEntries > 0
    match Array.tryFind isAt fn.JumpTables with
    | Some _ as table ->
      table
    | None ->
      match lu.Value.TryParseInstruction addr with
      | Ok ins when IntelCode.isPadding ins ->
        tryFindTable fn (addr + uint64 ins.Length)
      | _ ->
        None

  /// Tells whether the given function picks the entry of the given jump table
  /// by a byte that it reads by a displacement, which MSVC lays right past
  /// the table. The displacement need not hold the address of the byte, as
  /// MSVC takes the least case out of it when the cases start past zero.
  let isIndexed (fn: Function) (table: JmpTableInfo) =
    fn.CFG.Vertices
    |> Array.exists (fun v ->
      let blk = v.VData.Internals
      not blk.IsAbstract
      && blk.LastInstruction.Address = table.InsAddr
      && blk.Instructions |> Array.exists IntelCode.readsByteByDisplacement)

  /// Tells whether a jump table of the given function starts at the given
  /// address, or past the padding there that aligns it with the size of its
  /// entries, which is shorter than an entry.
  let startsTableAt (fn: Function) (addr: Addr) =
    fn.JumpTables
    |> Array.exists (fun t ->
      addr <= t.TableAddress && t.TableAddress < addr + uint64 t.EntrySize)
    && Option.isSome (tryFindTable fn addr)

  /// Skips the bytes from the given address on that each pick one of the
  /// entries of the given jump table, up to where another table of the given
  /// function starts, or the padding that aligns it, whose first byte may
  /// pick one too, as 0x0f of a nop does.
  let rec skipIndices (fn: Function) (table: JmpTableInfo) (addr: Addr) =
    let startsTable = startsTableAt fn addr
    match hdl.TryReadUInt(addr, 1) with
    | Ok idx when idx < uint64 table.NumEntries && not startsTable ->
      skipIndices fn table (addr + 1UL)
    | _ ->
      addr

  /// Skips the jump tables of the given function that lie at the given
  /// address, past the padding that aligns each, as MSVC lays those of 32-bit
  /// code right past the code, and the bytes that the function reads to pick
  /// an entry of one, which MSVC lays right past it.
  let rec skipTables (fn: Function) (addr: Addr) =
    if Array.isEmpty fn.JumpTables then
      addr
    else
      match tryFindTable fn addr with
      | Some t ->
        let tableEnd = t.TableAddress + uint64 (t.NumEntries * t.EntrySize)
        if isIndexed fn t then skipTables fn (skipIndices fn t tableEnd)
        else skipTables fn tableEnd
      | None ->
        addr

  /// Returns where the crash with which the given blocks end their code at the
  /// given address ends, past the ud2 that follows the int3 that ends the
  /// code, as IntelCode.tryFindCrashEnd tells, which the recovery leaves out,
  /// as nothing runs on past int3, or the given end if the code ends
  /// otherwise.
  let skipCrashEnd (own: IVertex<LowUIRBasicBlock>[]) codeEnd =
    own
    |> Array.tryPick (fun v ->
      let ins = v.VData.Internals.LastInstruction
      if ins.Address + uint64 ins.Length = codeEnd then
        IntelCode.tryFindCrashEnd lu.Value ins codeEnd
      else
        None)
    |> Option.defaultValue codeEnd

  /// The most instructions of the code past a call that never returns that
  /// the search for the padding past the code goes through.
  let maxDeadCodeLength = 16

  /// Finds the int3 that pads the code from the given address on, past no
  /// more than the given number of instructions.
  let rec tryFindPaddingPast (addr: Addr) n =
    match hdl.TryReadUInt(addr, 1) with
    | Ok 0xccUL ->
      Some addr
    | _ ->
      match lu.Value.TryParseInstruction addr with
      | Ok ins when n > 0 ->
        tryFindPaddingPast (addr + uint64 ins.Length) (n - 1)
      | _ ->
        None

  /// Skips the code of a PE image from the given end of the code of the given
  /// blocks on, which a call that ends the blocks there leaves past it and
  /// never returns to, as MSVC leaves code past a call to a function that only
  /// GCC declares to return never, such as _bfd_abort of BFD, up to the int3
  /// that pads it. Returns the given end unless such code leads to padding
  /// within a few instructions.
  let skipDeadCode (own: IVertex<LowUIRBasicBlock>[]) codeEnd =
    let callsAtEnd =
      own
      |> Array.exists (fun v ->
        let ins = v.VData.Internals.LastInstruction
        ins.IsCall && ins.Address + uint64 ins.Length = codeEnd)
    if file.Format = FileFormat.PEBinary && callsAtEnd then
      tryFindPaddingPast codeEnd maxDeadCodeLength
      |> Option.defaultValue codeEnd
    else
      codeEnd

  /// Tells whether the given blocks end their code at the given address with
  /// a ret, as MSVC lays the next function right there, with no padding, when
  /// the code of a function ends aligned with sixteen bytes, or when it aligns
  /// nothing, as it does when it builds for size, and in the CRT, or with an
  /// instruction that runs on to nothing, such as the ud2 that Clang lays
  /// last in a function for its failed checks, as no code runs on past it
  /// either.
  let endsFlowAt (own: IVertex<LowUIRBasicBlock>[]) codeEnd =
    own
    |> Array.exists (fun v ->
      let ins = v.VData.Internals.LastInstruction
      (ins.IsRET || ins.IsExit) && ins.Address + uint64 ins.Length = codeEnd)

  /// Tells whether the given blocks end their code at the given address with a
  /// jump on no condition, or with a call, which the recovery has found never
  /// to return there, as it would have gone on past the call otherwise.
  let goesElsewhereAt (own: IVertex<LowUIRBasicBlock>[]) codeEnd =
    own
    |> Array.exists (fun v ->
      let ins = v.VData.Internals.LastInstruction
      ins.IsBranch && not ins.IsCondBranch
      && ins.Address + uint64 ins.Length = codeEnd)

  /// Tells whether the given registers hold, as the code of the given vertex
  /// of the given function ends, a pointer that the code reads, as IntelCode
  /// tells: the last instruction of the vertex that writes one of them reads
  /// one, or none writes one, and each vertex that leads to the vertex holds
  /// one, up to the given number of vertices back.
  let rec holdsPointer (fn: Function) rids depth v =
    let blk = (v: IVertex<LowUIRBasicBlock>).VData.Internals
    if blk.IsAbstract then
      false
    else
      let writer =
        blk.LiftedInstructions |> Array.tryFindBack (IntelCode.writesAny rids)
      match writer with
      | Some ins ->
        IntelCode.readsPointer ins.Original
      | None ->
        let preds = fn.CFG.GetPreds v
        depth > 0
        && not (Array.isEmpty preds)
        && Array.forall (holdsPointer fn rids (depth - 1)) preds

  /// Tells whether the indirect jump that ends the given vertex of the given
  /// function goes through a pointer to a function, which no jump through a
  /// table does that code reads by a scaled index, as the code of GCC and Clang
  /// and the 32-bit code of MSVC do: it reads the pointer itself, or it goes to
  /// where a register holds one that the code reads, up to two vertices back,
  /// as code checks the pointer for null first, or reads it before a loop and
  /// pops the registers that it saved past it.
  let jumpsThroughPointer (fn: Function) (v: IVertex<LowUIRBasicBlock>) =
    let ins = v.VData.Internals.LastInstruction
    match IntelCode.tryGetJumpRegisters hdl ins with
    | Some rids -> holdsPointer fn rids 2 v
    | None -> IntelCode.readsPointerToJump ins

  /// Tells whether the indirect jump that ends the given vertex of the given
  /// function calls a function as its tail: a REX.W marks it, as MSVC marks
  /// one of x64 code, or it goes through a pointer to a function in the code
  /// of another compiler or in the 32-bit code of a PE image, or its block
  /// ends the frame of the function first, as IntelCode tells.
  let isTailJump fn (v: IVertex<LowUIRBasicBlock>) =
    let blk = v.VData.Internals
    IntelCode.isMarkedTailJump blk.LastInstruction
    || (padsWithNops || hdl.ISA.IsX86) && jumpsThroughPointer fn v
    || IntelCode.endsFrameBeforeJump hdl blk.Instructions

  /// Checks if the instruction jumps through a register or memory.
  let isIndirectJump (ins: IInstruction) =
    ins.IsIndirectBranch && not ins.IsCall && not ins.IsRET

  /// Tells whether the given blocks of the given function branch to the given
  /// address or past it, before the given next entry, or end with an indirect
  /// jump that the recovery has resolved neither to a jump table nor to a
  /// function that it calls as its tail, and that calls no function as its
  /// tail by its form, which may go anywhere: then the code there may yet turn
  /// out to be their own.
  let mayReach (fn: Function) (own: IVertex<LowUIRBasicBlock>[]) start next =
    own
    |> Array.exists (fun v ->
      let ins = v.VData.Internals.LastInstruction
      match ins.DirectBranchTarget() with
      | true, target ->
        start <= target && target < next
      | false, _ ->
        isIndirectJump ins
        && Array.isEmpty (fn.CFG.GetSuccs v)
        && not (isTailJump fn v))

  /// Tells whether the given function has a jump table past the given address,
  /// before the given next entry, as MSVC lays the tables of a function past
  /// all of its code, so that the code there is its own even if none of its
  /// code reaches it yet: gap analysis, which takes in the cases that entries
  /// of a table not yet read lead to, waits for the identification to end.
  let laysTablePast (fn: Function) start next =
    fn.JumpTables
    |> Array.exists (fun t -> start < t.TableAddress && t.TableAddress < next)

  /// Returns the addresses that the code that the recovery has built for the
  /// function may reach memory at by displacements.
  let readDisplacedAddresses (fn: Function) =
    fn.CFG.Vertices
    |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)
    |> Array.collect (fun v -> v.VData.Internals.Instructions)
    |> Array.collect (IntelCode.addrsByDisplacement file.BaseAddress)
    |> HashSet

  /// The addresses that each recovered function reaches by displacements, by
  /// its CFG.
  let displacedByCFG = ConditionalWeakTable<LowUIRCFG, _>()

  /// Tells whether the code of the given function reads memory at the given
  /// address, as code reads data that it keeps right past it.
  let readsAt fn addr =
    (readOnce displacedByCFG readDisplacedAddresses fn).Contains addr

  /// Tells whether the code at the given address, past the given blocks of
  /// the given function and before the given next entry, may start the
  /// function that follows: it holds no relocation, which marks data among
  /// the code, lies where no code of the given function may reach or reads
  /// as data, and before none of its jump tables, which MSVC lays past all of
  /// its code, and starts cleanly.
  let startsNextAt (fn: Function) own start next =
    let isRelocated =
      match file.Relocations with
      | Some relocs -> relocs.IsRelocationAddr start
      | None -> false
    not isRelocated
    && not (mayReach fn own start next)
    && not (laysTablePast fn start next)
    && startsCleanly start
    && not (readsAt fn start)

  /// What the address of a function past padding is a multiple of. MSVC pads
  /// up to a word boundary at least, while GCC and Clang align either every
  /// function of a translation unit with sixteen bytes or, as when they build
  /// for size, none, in which case they pad none either.
  let paddedAlignment = if padsWithNops then 16UL else 4UL

  /// Tells whether the code at the given address lies where GCC and Clang may
  /// start a function past code that goes elsewhere, with the given length of
  /// padding between: it is aligned, or nothing is padded, as when they build
  /// for size, and the code readies a frame, which code that nothing reaches
  /// does only where a function starts.
  let liesAsFunction start padding =
    start % paddedAlignment = 0UL
    || padding = 0 && IntelCode.readiesFrame hdl lu.Value start

  /// Tells whether the code at the given address lies as a function does, as
  /// liesAsFunction tells, past code that goes elsewhere, by a ret or not, as
  /// the given flag tells, which the given function ends with or which nothing
  /// reaches. Past a fragment, a function lies aligned only with padding or a
  /// ret before it: GCC lays the parts that it splits off functions one after
  /// another and aligns none, so one of them lies aligned by chance, and most
  /// go back to their functions or call one that never returns at their end.
  let liesAsFunctionPast (fn: Function) endsInRet start padding =
    liesAsFunction start padding
    && (padding > 0
        || endsInRet
        || not fn.IsFragment
        || IntelCode.readiesFrame hdl lu.Value start)

  /// Tells whether the compiler aligns the function at the given entry, as
  /// padding that ends right there shows, which most aligned functions have.
  let isPaddedEntry (addr: Addr) =
    addr % paddedAlignment = 0UL
    && [ 1u .. 15u ]
       |> List.exists (fun length ->
         match lu.Value.TryParseInstruction(addr - uint64 length) with
         | Ok ins -> ins.Length = length && IntelCode.isPadding ins
         | Error _ -> false)

  /// Tells whether the code at the given address, right past the code of the
  /// given function and before the given next entry, starts no function: GCC
  /// and Clang align the functions around it, but it does not lie as one, as
  /// neither does the case of a jump table that the recovery has not found.
  let isLeftUnaligned (fn: Function) next start =
    padsWithNops
    && not (liesAsFunction start 0)
    && isPaddedEntry fn.EntryPoint
    && isPaddedEntry next

  /// Tells whether the code of the given function may end at the given address,
  /// where its given blocks end and no padding follows, so that the next
  /// function may start right there. A frame ends there and no other starts,
  /// as code that MSVC does not align may start right where the frame of the
  /// code before it ends. Or a ret ends the code, past which MSVC pads nothing
  /// when the code ends aligned or when it aligns nothing, or a ud2, past which
  /// Clang pads nothing when the code ends aligned, as endsFlowAt tells, unless
  /// isLeftUnaligned holds. Or the code goes elsewhere there, as
  /// goesElsewhereAt tells, and the code past it lies as a function of GCC or
  /// Clang does, as liesAsFunctionPast tells.
  let endsUnpadded fn own next codeEnd =
    frameEnds.Contains codeEnd
    || endsFlowAt own codeEnd && not (isLeftUnaligned fn next codeEnd)
    || padsWithNops
       && goesElsewhereAt own codeEnd
       && liesAsFunctionPast fn false codeEnd 0

  /// The entries of the recovered functions that the rounds of identification
  /// have gone through, in order, which a round that goes through only the
  /// functions recovered since adds to.
  let roundEntries = List<Addr>()

  /// The functions at the entries of roundEntries, in the same order.
  let roundFunctions = List<Function>()

  /// The external functions that never return, by the addresses that code calls
  /// them at.
  let neverReturningExternals = HashSet<Addr>()

  /// Tells whether the given instruction calls a function that never returns:
  /// an external one that the recovery knows of, one that the rounds have gone
  /// through, or one that does nothing but calling one, as IntelCode tells of
  /// those that only code calls that nothing reaches.
  let callsNeverReturning (ins: IInstruction) =
    let neverReturns addr =
      neverReturningExternals.Contains addr
      || match roundEntries.BinarySearch addr with
         | idx when idx >= 0 -> roundFunctions[idx].NoRet = NoRet
         | _ -> false
    match ins.DirectBranchTarget() with
    | true, callee ->
      neverReturns callee || IntelCode.endsInCall lu.Value neverReturns callee
    | _ ->
      false

  /// Checks if no code runs on past the given instruction.
  let endsFlow (ins: IInstruction) =
    if ins.IsCall then callsNeverReturning ins
    else ins.IsExit || ins.IsBranch && not ins.IsCondBranch

  /// Checks if the given length of padding aligns the head of a loop at the
  /// given address, rather than a function: GCC and Clang lay more of it than
  /// a function takes only for a loop, even where a function starts with one.
  let alignsLoop start padding =
    padsWithNops
    && uint64 padding >= paddedAlignment
    && IntelCode.startsLoop lu.Value start

  /// Tells whether it is firm that a function of GCC or Clang starts at the
  /// given address, past the given length of padding, as far as the code there
  /// may start one: padding shows that the code before it ends, and only a
  /// function saves a register for its caller first. Any other code that
  /// nothing leads to yet may be a part that they split off a function which
  /// has not come to light, as such a part runs once its function has saved
  /// what it has to.
  let isFirmStart start padding =
    padding > 0 || IntelCode.savesRegister hdl lu.Value start

  /// The most instructions of code that nothing reaches that the search for
  /// the function past it goes through.
  let maxUnreached = 4096

  /// Finds the furthest address before the given next entry that the given
  /// instruction or one before it jumps to, those before it to the given one.
  let findFurthest next furthest (ins: IInstruction) =
    match ins.DirectBranchTarget() with
    | true, target when target < next && not ins.IsCall -> max furthest target
    | _ -> furthest

  /// Finds where the function starts, as the given predicates tell, that
  /// follows the code at the given address, which starts none itself and which
  /// nothing reaches: the code that catches an exception, if no frame tells of
  /// it, the code past a call that its compiler did not know never to return,
  /// or the cases of a jump table that the recovery has not found. The function
  /// lies as the first predicate tells, where that code goes elsewhere, and
  /// past the furthest address before the next entry that it jumps to, and
  /// its code is as the second one tells. The search ends at an indirect jump,
  /// which may go anywhere. Returns the start with whether it is firm, as
  /// isFirmStart tells.
  let rec tryFindStartPastUnreached lies startsNext next furthest n addr =
    match lu.Value.TryParseInstruction(addr: Addr) with
    | Ok ins when n > 0 && addr < next && not (isIndirectJump ins) ->
      let codeEnd = addr + uint64 ins.Length
      let furthest = findFurthest next furthest ins
      let start, padding = skipPadding next codeEnd 0
      let isCandidate =
        start < next && start > furthest && lies ins.IsRET start padding
      if isCandidate && endsFlow ins && startsNext start then
        ValueSome(struct (start, isFirmStart start padding))
      else
        tryFindStartPastUnreached lies startsNext next furthest (n - 1) start
    | _ ->
      ValueNone

  /// Returns where the code of the given block ends.
  let endOf (v: IVertex<LowUIRBasicBlock>) = v.VData.Internals.Range.Max + 1UL

  /// Checks if a branch of the given blocks of the given function, but for an
  /// indirect jump, leads over the given address, one way or the other.
  let branchesOver (fn: Function) (own: IVertex<LowUIRBasicBlock>[]) addr =
    let isBefore (v: IVertex<LowUIRBasicBlock>) =
      v.VData.Internals.Range.Min < addr
    own
    |> Array.exists (fun v ->
      fn.CFG.GetSuccEdges v
      |> Array.exists (fun e ->
        e.Label <> IndirectJmpEdge
        && not e.Second.VData.Internals.IsAbstract
        && isBefore v <> isBefore e.Second))

  /// Returns those of the given blocks of the given function that lie before
  /// where the next function starts, if it starts among them, or else all of
  /// them. GCC and Clang lay the jump tables of functions one after another,
  /// so the recovery reads on past the end of a table into the next one, and
  /// thus into the middle of the function that the next one is of, until it
  /// knows of that function. The code between the blocks starts one if it
  /// lies aligned past padding and starts cleanly, and if only indirect jumps
  /// lead over it, as the code of one function branches to and fro.
  let dropBlocksPastNext fn (own: IVertex<LowUIRBasicBlock>[]) =
    let sorted = own |> Array.sortBy _.VData.Internals.Range.Min
    let startsNextBetween codeEnd blockStart =
      let start, padding = skipPadding blockStart codeEnd 0
      padding > 0
      && start < blockStart
      && start % paddedAlignment = 0UL
      && startsCleanly start
      && not (branchesOver fn own start)
    let rec countOwn idx codeEnd =
      if idx = sorted.Length
         || startsNextBetween codeEnd sorted[idx].VData.Internals.Range.Min
      then idx
      else countOwn (idx + 1) (max codeEnd (endOf sorted[idx]))
    if not padsWithNops || Array.isEmpty own then own
    else Array.truncate (countOwn 1 (endOf sorted[0])) sorted

  /// Finds where the function that follows the given one may start, past the
  /// padding that a compiler lays there, right past the code that the given
  /// one has built and its jump tables, which may lie past code that it
  /// leaves out, or the code that a call that ends its code leaves past it
  /// and never returns to, before the next entry: the code there has to lie
  /// aligned, as paddedAlignment tells, and where a function may start. The
  /// padding may run past the boundary that the alignment asks for, as MSVC
  /// pads x64 code with up to six bytes more, and code that ends aligned with
  /// sixteen bytes, but not where it aligns a loop, as alignsLoop tells. Jump
  /// tables end the code of their function as well as padding does, as MSVC
  /// lays them past all of it, so none is needed past them, nor any
  /// alignment, as MSVC aligns nothing when it builds for size. So does a ud2
  /// that follows the int3 that ends the code, as skipCrashEnd tells, and
  /// code past which no padding is due, as endsUnpadded tells. The code of
  /// the given one ends where the next function starts among it, as
  /// dropBlocksPastNext tells. Returns the address with where the function
  /// starts, there if startsNextAt holds, or else past the code there, as
  /// tryFindStartPastUnreached tells of the code of GCC and Clang, which
  /// takes more and so waits to be asked, as code that another function
  /// covers needs no answer. The start comes with whether it is firm, as
  /// isFirmStart tells of the code of GCC and Clang, or as the end of a frame
  /// does.
  let findCandidatePast (fn: Function, next) =
    match dropBlocksPastNext fn (findOwnBlocks fn next) with
    | [||] ->
      None
    | own ->
      let codeEnd = own |> Array.map endOf |> Array.max
      let tablesEnd = skipTables fn (findTablesStart fn codeEnd next)
      let crashEnd = skipCrashEnd own codeEnd
      let padStart =
        if tablesEnd > codeEnd then tablesEnd
        elif crashEnd > codeEnd then crashEnd
        else skipDeadCode own codeEnd
      let start, padding = skipPadding next padStart 0
      let endsCode =
        if padding > 0 then start % paddedAlignment = 0UL
        else padStart > codeEnd || endsUnpadded fn own next codeEnd
      let startsNext addr =
        isCodePointer addr && startsNextAt fn own addr next
      let findStart () =
        if endsCode && startsNext start && not (alignsLoop start padding) then
          let isFirm =
            not padsWithNops
            || frameEnds.Contains codeEnd
            || isFirmStart start padding
          ValueSome(struct (start, isFirm))
        elif padsWithNops then
          let lies endsInRet start padding =
            liesAsFunctionPast fn endsInRet start padding
            && not (alignsLoop start padding)
          start
          |> tryFindStartPastUnreached lies startsNext next start maxUnreached
        else
          ValueNone
      if start < next && isCodePointer start then Some(start, lazy findStart ())
      else None

  /// Where a function may start past each recovered one, by its CFG, with the
  /// counts of its vertices and edges and the next entry, as finding it takes
  /// every block of the function, while most functions stay the same from
  /// round to round of identification.
  let candidatesByCFG = ConditionalWeakTable<LowUIRCFG, _>()

  /// Where a function may start past each fragment, as candidatesByCFG tells
  /// of functions, as one that turns out a function counts as one from then on.
  let candidatesPastFragments = ConditionalWeakTable<LowUIRCFG, _>()

  /// Finds where the function that follows the given one starts, if one does,
  /// where findCandidatePast finds, firmly unless the given flag takes any,
  /// and no function covers the code, as the given predicate tells, which the
  /// recovery of any function may change from round to round.
  let tryFindStartPast takesAny isCovered fnAndNext =
    let struct (fn: Function, _) = fnAndNext
    let candidates =
      if fn.IsFragment then candidatesPastFragments else candidatesByCFG
    match readOnceUpTo candidates findCandidatePast fnAndNext with
    | Some(codeEnd, start: Lazy<_>) when not (isCovered codeEnd) ->
      match start.Value with
      | ValueSome(struct (addr, isFirm))
        when (isFirm || takesAny) && not (isCovered addr) -> ValueSome addr
      | _ -> ValueNone
    | _ ->
      ValueNone

  /// Finds where the functions that follow the given ones, each paired with
  /// the next entry, start, as tryFindStartPast tells with the given flag,
  /// which covers functions that nothing calls or points to, such as dead code
  /// that a linker keeps, reading the functions in parallel, as reading one
  /// reads only its own CFG and the binary.
  let findNextStarts takesAny pairs isCovered =
    pairs |> ParallelArray.choose (tryFindStartPast takesAny isCovered)

  /// What the code of the functions covers that the last round to go through
  /// every function went through.
  let mutable baseCover = AddrRangeUnion.ofArray [||]

  /// What the code of the functions covers that the rounds since went through.
  let mutable laterCover = AddrRangeUnion.ofArray [||]

  /// The most ranges that laterCover holds before they join baseCover, few
  /// enough that the array of them, which a round makes anew, stays out of
  /// the heap of large objects, where it would stay until a full collection.
  let maxLaterRanges = 4096

  /// The most functions that a round adds to roundFunctions one by one, past
  /// which it merges them with the others in one go.
  let maxInsertions = 64

  /// Tells whether the code of a function that the rounds have gone through
  /// covers the given address.
  let isCovered addr =
    AddrRangeUnion.containsAddr addr baseCover
    || AddrRangeUnion.containsAddr addr laterCover

  /// Checks if the code at the given address jumps through memory first, as
  /// the thunk of an import that a linker makes does.
  let jumpsThroughMemoryAt addr =
    match lu.Value.TryParseInstruction(addr: Addr) with
    | Ok ins -> isIndirectJump ins
    | Error _ -> false

  /// Checks if a fragment that the rounds have gone through starts at the
  /// given address of a PE image, code that a jump leaves its function for
  /// where no function is known to start, which the recovery builds on its
  /// own, where a function may start: MSVC keeps each function in one piece,
  /// so code that a jump reaches past the int3 that pads a function is
  /// another function, unless a jump through memory comes first, as in the
  /// thunk of an import, which stays a fragment.
  let mayStartAtFragment addr =
    if file.Format <> FileFormat.PEBinary then
      false
    else
      match roundEntries.BinarySearch addr with
      | idx when idx >= 0 ->
        roundFunctions[idx].IsFragment && not (jumpsThroughMemoryAt addr)
      | _ ->
        false

  /// Tells whether the code of a function that the rounds have gone through
  /// covers the given address as more than where it starts, as isCovered
  /// tells, but where a function may start at a fragment, as
  /// mayStartAtFragment tells, which the code before it tells as it tells of
  /// any other code.
  let isCoveredAsStart addr = isCovered addr && not (mayStartAtFragment addr)

  /// What the last search for the functions that global variables point to has
  /// found, if it went through every function.
  let mutable lastPointed: PointedCalls.PointedFunctions option = None

  /// The functions that the rounds have added since that search.
  let addedSincePointed = List<Function>()

  /// Keeps the given recovered functions, each paired with the next entry, in
  /// the order of their entries, along with what they cover, for the rounds
  /// that go through only the functions recovered since.
  let remember (pairs: struct (Function * Addr)[]) covered =
    roundEntries.Clear()
    roundFunctions.Clear()
    for struct (fn, _) in pairs do
      roundEntries.Add fn.EntryPoint
      roundFunctions.Add fn
    done
    baseCover <- covered
    laterCover <- AddrRangeUnion.ofArray [||]
    lastPointed <- None
    addedSincePointed.Clear()

  /// Inserts the given function among those that the rounds have gone
  /// through, returning where it lies.
  let insert (fn: Function) =
    let idx = ~~~(roundEntries.BinarySearch fn.EntryPoint)
    roundEntries.Insert(idx, fn.EntryPoint)
    roundFunctions.Insert(idx, fn)
    idx

  /// Merges the given functions, in the order of their entries, with those
  /// that the rounds have gone through, in one go, returning where each lies.
  let merge (fresh: Function[]) =
    let merged =
      Array.append (roundFunctions.ToArray()) fresh
      |> Array.sortBy (fun fn -> fn.EntryPoint)
    roundFunctions.Clear()
    roundFunctions.AddRange merged
    roundEntries.Clear()
    roundEntries.AddRange(merged |> Array.map (fun fn -> fn.EntryPoint))
    fresh |> Array.map (fun fn -> roundEntries.BinarySearch fn.EntryPoint)

  /// Adds the given functions, in the order of their entries, to those that
  /// the rounds have gone through, returning where each lies. Inserting them
  /// one by one moves every function past each, so many merge in one go.
  let addToRound (fresh: Function[]) =
    addedSincePointed.AddRange fresh
    if fresh.Length <= maxInsertions then Array.map insert fresh
    else merge fresh

  /// Adds what the code of the given functions covers to what the rounds have
  /// gone through covers, merging the ranges of later rounds into those of
  /// the last round to go through every function once they grow many.
  let extendCover (fresh: Function[]) =
    let ranges = fresh |> Array.collect coverRangesOf
    laterCover <- AddrRangeUnion.ofArray (Array.append laterCover.Ranges ranges)
    if laterCover.Ranges.Length > maxLaterRanges then
      let all = Array.append baseCover.Ranges laterCover.Ranges
      baseCover <- AddrRangeUnion.ofArray all
      laterCover <- AddrRangeUnion.ofArray [||]
    else
      ()

  /// Returns the entry of the first function past the given index among those
  /// that the rounds have gone through that is no fragment, as no function
  /// starts at a fragment.
  let rec findNextFunctionEntry idx =
    if idx + 1 >= roundEntries.Count then System.UInt64.MaxValue
    elif roundFunctions[idx + 1].IsFragment then findNextFunctionEntry (idx + 1)
    else roundEntries[idx + 1]

  /// Pairs the function that the rounds have gone through at the given index
  /// with its next entry.
  let pairAt idx = struct (roundFunctions[idx], findNextFunctionEntry idx)

  /// Pairs the functions that the rounds have gone through at the given
  /// indices, and those right before them, whose next entries they are, with
  /// their next entries, in the order of their entries.
  let pairAround (indices: int[]) =
    indices
    |> Array.collect (fun idx ->
      if idx > 0 then [| idx - 1; idx |] else [| idx |])
    |> Array.distinct
    |> Array.sort
    |> Array.map pairAt

  /// Where the code itself has told of functions so far, whether or not the
  /// recovery went on to build each.
  let handedOut = HashSet<Addr>()

  /// Finds the functions that those that the rounds have gone through call
  /// through global variables, and that the recovery has yet to build. The code
  /// of another function may cover one, as a function runs on into the next one
  /// past a call that the recovery has yet to find never to return. What the
  /// last search has found stays unless a function added since may change it.
  let findPointed () =
    let pointed =
      match lastPointed with
      | Some last when not (PointedCalls.mayFindMore last addedSincePointed) ->
        last
      | _ ->
        PointedCalls.findFunctions hdl (roundFunctions.ToArray())
    lastPointed <- Some pointed
    addedSincePointed.Clear()
    pointed.Entries
    |> Array.filter (fun addr ->
      isCodePointer addr && roundEntries.BinarySearch addr < 0)

  /// Returns the given entries that code takes, along with where functions
  /// start past the given ones, each paired with its next entry. What global
  /// variables point to counts only once those tell of nothing new, as finding
  /// it goes through every function. What is not firm counts only once nothing
  /// else is left to find, past any function that the rounds have gone through,
  /// as every function that comes to light until then may cover the code there.
  let findMore taken pairs =
    let found = Array.append taken (findNextStarts false pairs isCoveredAsStart)
    let isNew = found |> Array.filter handedOut.Add |> Array.isEmpty |> not
    match (if isNew then found else Array.append found (findPointed ())) with
    | [||] when padsWithNops ->
      let all = Array.init roundFunctions.Count pairAt
      findNextStarts true all isCoveredAsStart |> Array.distinct
    | found ->
      Array.distinct found

  /// Checks if the Intel code of the given binary needs this identification:
  /// that of a PE image, whose frames, if any, leave leaf functions out, and
  /// that of an ELF image whose frames leave code uncovered, as one built
  /// without unwind tables does. Every other binary keeps the identification
  /// that its frames and symbols give.
  static member IsNeededFor(hdl: BinHandle) =
    match hdl.File.Format with
    | FileFormat.PEBinary -> true
    | FileFormat.ELFBinary -> not (FrameCoverage.coversCode hdl)
    | _ -> false

  interface IIncrementalFunctionIdentifiable with
    member _.Identify() =
      [| yield! metadata.Identify()
         yield! findDataPointers ()
         yield! findSectionEntries () |]
      |> Array.distinct

    member _.IdentifyMore recovered =
      let internals =
        recovered |> ParallelArray.filter (fun fn -> not fn.IsExternal)
      let pairs = withNextEntries internals
      for fn in recovered do
        if fn.IsExternal && fn.NoRet = NoRet then
          neverReturningExternals.Add fn.EntryPoint |> ignore
        else
          ()
      done
      remember pairs (coverOf internals)
      findMore (findTakenEntries internals isCovered) pairs

  /// Goes through the functions recovered since the last round alone: their
  /// code may take addresses that nothing covers, or a function may start
  /// right past it, or right past the function before each, whose next entry
  /// each is now. What the other functions take, or where a function may
  /// start past each, stays as the last round found, but where the new code
  /// covers it, as the recovery has given up no function since: what nothing
  /// covered then, a builder starts at now, unless it is not firm, as findMore
  /// tells.
  interface ICumulativeFunctionIdentifiable with
    member _.IdentifyMoreSince added =
      let fresh = added |> Array.filter (fun fn -> not fn.IsExternal)
      let indices = addToRound fresh
      extendCover fresh
      findMore (findTakenEntries fresh isCovered) (pairAround indices)
