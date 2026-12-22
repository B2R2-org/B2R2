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

namespace B2R2.MiddleEnd.ControlFlowAnalysis

open System.Collections.Generic
open System.Collections.Immutable
open B2R2
open B2R2.BinIR
open B2R2.BinIR.LowUIR
open B2R2.FrontEnd
open B2R2.FrontEnd.BinLifter
open B2R2.MiddleEnd.ControlFlowGraph

/// Represents a per-function factory for basic blocks. Each BBL is memoized so
/// that we do not create multiple BBLs for the same address. As this is a
/// per-function structure, each different function has its own BBLFactory.
///
/// This type is not thread-safe. Callers must not invoke ScanBBLs concurrently
/// with any other member; concurrent reads alone are fine. The CFG recovery
/// satisfies this as each builder is owned by one thread at a time and handed
/// over through the scheduler's message channels.
type BBLFactory internal(hdl: BinHandle,
                         parse: Addr -> Result<IInstruction, ErrorCase>,
                         blkOptimizer: IIRBlockOptimizable | null) =
  let irBuilder = ArchSupport.createBuilder hdl.ISA hdl.RegisterFactory

  (* Intel instructions can be parsed independently. Cache only the most
     recent instruction per slot, and keep the full map on other ISAs. *)
  let cacheSize = 32

  let mutable recent = Array.empty<IInstruction | null>

  let mutable parsed: Dictionary<Addr, IInstruction> | null =
    match hdl.ISA with
    | Intel -> null
    | _ -> Dictionary()

  /// Inter-instruction (i.e., disassembly level) leaders.
  let mutable interLeaders = SortedSet<Addr>()

  /// Leaders added since the last commit, which are the only ones that can
  /// cut a BBL.
  let newLeaders = List<Addr>()

  let mutable bbls = Dictionary<ProgramPoint, LowUIRBasicBlock>()

  /// Upper bound on the byte length of every BBL. If a BBL contains an address
  /// A, the BBL must start within this many bytes before A, so commit only
  /// needs to look that far back from each new leader.
  let mutable maxBBLLen = 1UL

  let blkOptimizer =
    if isNull blkOptimizer then
      { new IIRBlockOptimizable with
          member _.Optimize stmts = stmts }
    else
      blkOptimizer

  /// Lifts instructions again as liftAndFill first lifted them, each from the
  /// counters that it recorded, so that a BBL can release its statements.
  let replayer =
    { new ILiftingReplayable with
        member _.Replay(instrs, counters) =
          let builder = ArchSupport.createBuilder hdl.ISA hdl.RegisterFactory
          instrs
          |> Array.mapi (fun i ins ->
            let c = counters[i]
            builder.BeginRegion()
            builder.Stream.RewindCounters(c.TempVars, c.Labels)
            builder.Stream.InstructionAddress <- ins.Address
            ins.Translate builder |> blkOptimizer.Optimize)

        (* A Thumb instruction may lie in an IT block, which the parser learns
           of only by parsing the IT instruction first, so a block of 32-bit
           ARM code keeps its instructions. *)
        member _.CanReparse =
          match hdl.ISA with
          | ARM32 -> false
          | _ -> true

        member _.Reparse(addr, count) =
          let instrs = Array.zeroCreate count
          let mutable addr = addr
          for i in 0 .. count - 1 do
            match parse addr with
            | Ok ins ->
              instrs[i] <- ins
              addr <- addr + uint64 ins.Length
            | Error _ ->
              Terminator.impossible ()
          instrs }

  let cacheIndex addr = int (addr &&& uint64 (cacheSize - 1))

  let lookup addr =
    match parsed with
    | null ->
      let slots = recent
      if slots.Length = 0 then
        ValueNone
      else
        match slots[cacheIndex addr] with
        | null -> ValueNone
        | ins when ins.Address = addr -> ValueSome ins
        | _ -> ValueNone
    | table ->
      match table.TryGetValue addr with
      | true, ins -> ValueSome ins
      | _ -> ValueNone

  let remember addr ins =
    match parsed with
    | null ->
      if recent.Length = 0 then
        recent <- Array.zeroCreate cacheSize
      else
        ()
      recent[cacheIndex addr] <- ins
    | table ->
      table[addr] <- ins

  let findInstruction addr =
    match lookup addr with
    | ValueSome ins ->
      Ok ins
    | ValueNone ->
      match parse addr with
      | Ok ins ->
        remember addr ins
        Ok ins
      | Error e ->
        Error e

  let peekInstruction addr =
    match lookup addr with
    | ValueSome ins -> Ok ins
    | ValueNone -> parse addr

  let rec parseBlock (blocks: List<_>) acc insCount addr leader prev =
    match findInstruction addr with
    | Ok ins ->
      let nextAddr = addr + uint64 ins.Length
      if ins.IsTerminator prev || interLeaders.Contains nextAddr then
        blocks.Add(leader, ins :: acc, insCount + 1)
        if ins.IsCall then
          Ok [||]
        else
          ins.GetNextInstrAddrs() (* TODO: ARM mode switch *)
          |> Ok
      else
        parseBlock blocks (ins :: acc) (insCount + 1) nextAddr leader ins
    | Error e ->
#if CFGDEBUG
      dbglog ManagerTid (nameof BBLFactory)
      <| $"Failed to parse instruction at {addr:x}"
#endif
      Error e

  /// Checks if the given address is an entry of the linkage table that the
  /// file holds no bytes of, as the PLT of 32-bit PowerPC, which the dynamic
  /// linker writes. A jump there calls the import as its tail, and the CFG
  /// recovery needs no block there to tell so.
  let isUnbackedImport addr =
    match hdl.File.ImportTable with
    | Some imports when imports.IsInImportTable addr ->
      not (hdl.File.IsAddrMappedToFile addr)
    | _ ->
      false

  /// Parses from the given address and returns reachable addresses. If there
  /// exists a BBL at the given address, then this simply returns an empty
  /// array. When parsing fails, this function can return an error result.
  let tryParse blocks addr =
    if interLeaders.Contains addr || isUnbackedImport addr then Ok [||]
    else parseBlock blocks [] 0 addr addr null

  /// Collects every block reachable from the given addresses, and answers
  /// whether all of them parsed.
  let parseBlocks blocks addrs =
    (* Only the addresses of this scan are skipped. An earlier scan leaves a
       leader for each block it lifted, which tryParse skips, but none where
       it failed, and skipping such an address would let this scan succeed
       with no block there. *)
    let visited = HashSet<Addr>()
    let queue = Queue<Addr>(collection = addrs)
    let mutable parsed = true
    while queue.Count <> 0 do
      let addr = queue.Dequeue()
      if visited.Add addr then
        match tryParse blocks addr with
        | Ok nextAddrs ->
          nextAddrs |> Array.iter queue.Enqueue
        | Error _ ->
          queue.Clear()
          parsed <- false
      else
        ()
    parsed

  /// Ends each of the given blocks right before the first instruction past its
  /// leader where another of them starts, so that the scan lifts every
  /// instruction once. Lifting one twice numbers its temporaries twice, and an
  /// instruction that splits into blocks of its own, as a jump that may switch
  /// instruction sets does, would end up with blocks of both liftings once
  /// commit cuts the longer block, reading a temporary that none defines.
  let endBeforeOtherLeaders (blocks: List<Addr * IInstruction list * int>) =
    let leaders = HashSet(Seq.map (fun (leader, _, _) -> leader) blocks)
    let isOtherLeader (ins: IInstruction) = leaders.Contains ins.Address
    blocks
    |> Seq.map (fun (leader, instrs, _) ->
      match List.rev instrs with
      | first :: rest ->
        let kept = first :: List.takeWhile (not << isOtherLeader) rest
        leader, List.rev kept, kept.Length
      | [] ->
        leader, instrs, 0)
    |> Seq.toArray

#if DEBUG
  let hasProperISMark (stmts: Stmt[]) =
    match stmts[0] with
    | ISMark _ -> true
    | _ -> false

  let hasProperTerminator addr (stmts: Stmt[]) =
    match stmts[stmts.Length - 1] with
    | Jmp _ | CJmp _ | InterJmp _ | InterCJmp _ ->
      true
    | IEMark _ ->
      match stmts[stmts.Length - 2] with
      | Jmp _ | CJmp _ | InterJmp _ | InterCJmp _ ->
        eprintsn $"Need to fix the terminator @ {addr:x}"
        false
      | _ ->
        true
    | _ ->
      false
#endif

  /// Lifts the given instructions and fills the array in reverse order, as the
  /// given list is reversed, noting the counters from which each is lifted.
  let rec liftAndFill bblAddr (arr: LiftedInstruction[]) counters instrs ndx =
    match instrs with
    | ins :: tl ->
      let stream = irBuilder.Stream
      (counters: LiftingCounters[])[ndx] <-
        { TempVars = stream.TempVarCount; Labels = stream.LabelCount }
      (* A lifter may make labels before it marks the start of the instruction,
         which then carry the address of the instruction lifted before, and a
         replay lifts no instruction before. *)
      stream.InstructionAddress <- (ins: IInstruction).Address
      let stmts =
        ins.Translate irBuilder
        |> blkOptimizer.Optimize
#if DEBUG
      assert (hasProperISMark stmts)
      assert (hasProperTerminator ins.Address stmts)
#endif
      let liftedIns = { Original = ins; Stmts = stmts; BBLAddr = bblAddr }
      arr[ndx] <- liftedIns
      liftAndFill bblAddr arr counters tl (ndx - 1)
    | [] ->
      arr

  let rec addLeaderHead (intraLeaders: LinkedList<_>) lastLeader idx =
    if isNull (lastLeader: LinkedListNode<_>) then
      intraLeaders.AddFirst((idx, 0)) |> ignore
    elif lastLeader.Value = (idx, 0) then
      () (* due to `hasIntraFlow` *)
    elif fst lastLeader.Value < idx then
      intraLeaders.AddAfter(lastLeader, (idx, 0)) |> ignore
    else
      addLeaderHead intraLeaders lastLeader.Previous idx

  let scanIntraLeaders (liftedInss: LiftedInstruction[]) =
    let lblMap = Dictionary<Label, ProgramPoint>()
    let intraLeaders = LinkedList<int * int>() (* instruction ndx, stmt ndx *)
    let mutable hasIntraFlow = false (* has intra control flow(s)? *)
    for i = 0 to liftedInss.Length - 1 do
      let liftedIns = liftedInss[i]
      if hasIntraFlow then intraLeaders.AddLast((i, 0)) |> ignore else ()
      hasIntraFlow <- false
      for j = 0 to liftedIns.Stmts.Length - 1 do
        match liftedIns.Stmts[j] with
        | LMark(Label = label) ->
          let insAddr = liftedIns.Original.Address
          lblMap[label] <- ProgramPoint(insAddr, j)
          intraLeaders.AddLast((i, j)) |> ignore
          hasIntraFlow <- true
        | InterJmp(Target = PCVar _; Kind = InterJmpKind.Base)
        | InterCJmp(TrueTarget = PCVar _)
        | InterCJmp(FalseTarget = PCVar _) ->
          (* JMP PC means that the instruction jumps to itself. *)
          if i = 0 then () (* Ignore if it is the first lifted instruction. *)
          else addLeaderHead intraLeaders intraLeaders.Last i
        | _ ->
          ()
    struct (lblMap, intraLeaders)

  let extractInstrs (liftedInss: LiftedInstruction[]) startNdxs endNdxs =
    match startNdxs, endNdxs with
    | (insStartNdx, stmStartNdx), Some(insEndNdx, 0) ->
      assert (insStartNdx <> insEndNdx)
      let r = liftedInss[insStartNdx..insEndNdx-1]
      r[0] <- { r[0] with Stmts = r[0].Stmts[stmStartNdx..] }
      r
    | (insStartNdx, stmStartNdx), Some(insEndNdx, stmEndNdx) ->
      let r = liftedInss[insStartNdx..insEndNdx]
      let last = r.Length - 1
      if last = 0 then
        r[0] <- { r[0] with Stmts = r[0].Stmts[stmStartNdx..(stmEndNdx-1)] }
      else
        r[0] <- { r[0] with Stmts = r[0].Stmts[stmStartNdx..] }
        r[last] <- { r[last] with Stmts = r[last].Stmts[..(stmEndNdx-1)] }
      r
    | (insStartNdx, stmStartNdx), None ->
      let r = liftedInss[insStartNdx..]
      r[0] <- { r[0] with Stmts = r[0].Stmts[stmStartNdx..] }
      r

  /// Takes the counters of the instructions that extractInstrs takes.
  let extractCounters (counters: LiftingCounters[]) startNdxs endNdxs =
    let insStartNdx = fst startNdxs
    match endNdxs with
    | Some(insEndNdx, 0) -> counters[insStartNdx..insEndNdx-1]
    | Some(insEndNdx, _) -> counters[insStartNdx..insEndNdx]
    | None -> counters[insStartNdx..]

  let rec extractLabelInfo (lblMap: Dictionary<_, _>) liftedIns insAddr ndx =
    match liftedIns.Stmts[ndx] with
    | IEMark _ ->
      extractLabelInfo lblMap liftedIns insAddr (ndx - 1)
    | Jmp(Target = JmpDest(Target = label)) ->
      [ KeyValuePair(label, lblMap[label]) ]
    | CJmp(TrueTarget = JmpDest(Target = label1)
           FalseTarget = JmpDest(Target = label2)) ->
      [ KeyValuePair(label1, lblMap[label1])
        KeyValuePair(label2, lblMap[label2]) ]
    | CJmp(TrueTarget = JmpDest(Target = label))
    | CJmp(FalseTarget = JmpDest(Target = label)) ->
      [ KeyValuePair(label, lblMap[label]) ]
    | _ ->
      []

  let buildLabelMap lblMap liftedIns =
    let insAddr = liftedIns.Original.Address
    extractLabelInfo lblMap liftedIns insAddr (liftedIns.Stmts.Length - 1)
    |> ImmutableDictionary.CreateRange

  let addInterInstructionLeader addr =
    if interLeaders.Add addr then newLeaders.Add addr else ()

  let addBBL ppoint (bbl: LowUIRBasicBlock) =
    if bbls.TryAdd(ppoint, bbl) then
      maxBBLLen <- max maxBBLLen (bbl :> IAddressable).Range.Count
    else
      ()

  let addIRBBL liftedInss counters lblMap prevInsNdx prevStmtNdx endNdx =
    let startNdxs = prevInsNdx, prevStmtNdx
    let instrs = extractInstrs liftedInss startNdxs endNdx
    let counters = extractCounters counters startNdxs endNdx
    let ppoint = ProgramPoint(instrs[0].Original.Address, prevStmtNdx)
    let lastIns = instrs[instrs.Length - 1]
    let lblMap = buildLabelMap lblMap lastIns
    let bbl =
      LowUIRBasicBlock.CreateRegular(instrs, ppoint, lblMap, replayer, counters)
    if prevStmtNdx = 0 then addInterInstructionLeader ppoint.Address else ()
    addBBL ppoint bbl

  /// Adds the BBLs that the given intra-instruction leaders end, each through
  /// the given function, which adds the one between two leaders.
  let rec gatherIntraBBLs addIRBBLBetween prevInsNdx prevStmtNdx idxs =
    match idxs with
    | (insNdx, stmtNdx) as endNdx :: tl ->
      addIRBBLBetween prevInsNdx prevStmtNdx (Some endNdx)
      gatherIntraBBLs addIRBBLBetween insNdx stmtNdx tl
    | [] ->
      addIRBBLBetween prevInsNdx prevStmtNdx None

  /// Lifts the block at the given leader, which becomes a leader only once it
  /// is lifted, as a scan skips a leader for the block that it stands for.
  let liftBlock leaderAddr instrs insCount =
    assert (insCount <> 0)
    let arr = Array.zeroCreate insCount
    let counters = Array.zeroCreate insCount
    let arr = liftAndFill leaderAddr arr counters instrs (insCount - 1)
    addInterInstructionLeader leaderAddr
    let struct (lblMap, intraLeaders) = scanIntraLeaders arr
    if intraLeaders.Count = 0 then
      let ppoint = ProgramPoint(leaderAddr, 0)
      let empty = ImmutableDictionary.Empty
      let bbl =
        LowUIRBasicBlock.CreateRegular(arr, ppoint, empty, replayer, counters)
      addBBL ppoint bbl
    else
      let addIRBBLBetween = addIRBBL arr counters lblMap
      gatherIntraBBLs addIRBBLBetween 0 0 (Seq.toList intraLeaders)

  let tryLiftBlock (leaderAddr, instrs, insCount) =
    try
      liftBlock leaderAddr instrs insCount
      true
    with e ->
#if CFGDEBUG
      dbglog ManagerTid (nameof BBLFactory)
      <| $"Failed to lift instruction at {leaderAddr:x} {e}"
#endif
      false

  /// Lifts the collected blocks in order, stopping at the first one the lifter
  /// cannot take, and answers whether all of them were lifted.
  let liftBlocks blocks =
    irBuilder.BeginRegion()
    Seq.forall tryLiftBlock blocks

  /// Collects the leaders whose BBLs may have to be cut: the new leaders and
  /// every leader close enough before one of them for its BBL to cover it. The
  /// leader right before a new one is not enough, as a misaligned leader (see
  /// findOverlappingLeader) can sit between a BBL and the leader cutting it.
  let collectCommitCandidates () =
    let candidates = SortedSet<Addr>()
    for addr in newLeaders do
      let lo = addr - min addr (maxBBLLen - 1UL)
      candidates.UnionWith(interLeaders.GetViewBetween(lo, addr))
    newLeaders.Clear()
    candidates

  let isInstructionAddress (currentBBL: LowUIRBasicBlock) addr =
    currentBBL.Internals.Instructions
    |> Array.exists (fun ins -> ins.Address = addr)

  /// Finds a subsequent leader that lies on an instruction boundary within the
  /// current BBL.
  ///
  /// We do *not* split BBLs when there is an instruction-level overlap. One may
  /// still split such BBLs by finding a merging instruction, but it is not
  /// desirable as it can introduce more bogus edges. For example, let BBL_1 and
  /// BBL_2 be two BBLs that are located at address 1 and 2, respectively. BBL_1
  /// has three instructions (i_1, i_3, i_5) where i_n is the instruction at
  /// address n. BBL_2 has three instructions (i_2, i_3, i_5). And let i_5 be an
  /// indirect jump instruction (jmp rcx), representing a switch-case statement.
  /// One may split both BBLs at address 3, but it will introduce a bogus edge
  /// reaching the jmp instruction, which makes our dataflow analysis fails to
  /// detect the jump table for the jmp instruction. However, by *not* splitting
  /// the BBLs and having the two independent BBLs untouched, we can still
  /// detect the jump table for the jmp instruction (although the two BBLs have
  /// an overlapping jmp instruction), and this allows us to perform a more
  /// precise jump table analysis in the end.
  ///
  /// Nonetheless, we have to check if there is any subsequent leaders that have
  /// a BBL-level overlap because when there is an instruction-level overlap,
  /// our pairwise check will miss the overlapping BBLs.
  let findOverlappingLeader currentBBL leader =
    let range = (currentBBL :> IAddressable).Range
    if leader < range.Max then
      interLeaders.GetViewBetween(leader + 1UL, range.Max)
      |> Seq.tryFind (isInstructionAddress currentBBL)
    else
      None

  /// Splits every BBL that contains a leader added since the last commit. A BBL
  /// is split at the leader into two, and the one starting at the leader is
  /// checked again, as it may contain yet another leader.
  let commit () =
    let candidates = collectCommitCandidates ()
    let dividedEdges = List()
    while candidates.Count <> 0 do
      let leader = candidates.Min
      candidates.Remove leader |> ignore
      let currPPoint = ProgramPoint(leader, 0)
      let currentBBL = bbls[currPPoint]
      match findOverlappingLeader currentBBL leader with
      | Some nextAddr ->
        let nextPPoint = ProgramPoint(nextAddr, 0)
        let fst, snd = currentBBL.Cut nextAddr
        bbls[currPPoint] <- fst
        bbls[nextPPoint] <- snd
        candidates.Add nextAddr |> ignore
        dividedEdges.Add((currPPoint, nextPPoint))
      | None ->
        ()
    Ok dividedEdges

  /// Creates a factory that takes the instructions from the given collection.
  new(hdl, instrs: InstructionCollection, blkOptimizer) =
    BBLFactory(hdl, instrs.TryFind, blkOptimizer)

  /// Creates a factory that lifts basic blocks without optimizing their IR.
  new(hdl: BinHandle, instrs: InstructionCollection) =
    BBLFactory(hdl, instrs, null)

  /// Returns the number of BBLs in the factory.
  member _.Count with get() = bbls.Count

  /// Gets how many of the instructions that the scans parsed the factory
  /// keeps.
  member internal _.ParsedInstructionCount
    with get() =
      match parsed with
      | null -> recent |> Array.sumBy (fun ins -> if isNull ins then 0 else 1)
      | table -> table.Count

  /// Releases the statements of every BBL in the factory, which lifting their
  /// instructions again gives back once they are asked for.
  member _.ReleaseStatements() =
    for bbl in bbls.Values do bbl.ReleaseStatements()

  /// Forgets the instructions that the scans parsed, along with the room that
  /// lifting them took. The BBLs keep their own instructions, and a scan
  /// parses again those it needs.
  member internal _.ReleaseInstructions() =
    match parsed with
    | null -> recent <- Array.empty
    | _ -> parsed <- Dictionary()
    irBuilder.Stream.TrimExcess()

  /// Forgets every BBL and every leader, so that the scans that follow cut no
  /// BBL where a walk that the function has abandoned found a leader, as when
  /// it starts over. A swap for empty collections leaves them intact for any
  /// reader still looking them up. The parsed instructions stay, as the same
  /// address parses to the same instruction however the BBLs are cut.
  member internal _.Reset() =
    interLeaders <- SortedSet()
    newLeaders.Clear()
    bbls <- Dictionary()
    maxBBLLen <- 1UL

  /// Scans all directly reachable intra-procedural BBLs from the given
  /// addresses. This function does not handle indirect branches nor call
  /// instructions. It always assumes that a call instruction will never return
  /// in order to avoid parsing incorrect BBLs. Fall-through BBLs should be
  /// considered only after we know that the target function can return (after a
  /// no-return analysis), which is not the scope of BBLFactory. In the end,
  /// this function returns a list of divided edges, which are pairs of BBL
  /// addresses that have been created from a single BBL by splitting it. A BBL
  /// can be divided if there is a new control flow target within the BBL.
  member _.ScanBBLs(addrs) =
    (* The two passes cannot be interleaved, let alone run at once: parsing
       decides where a block ends by asking interLeaders, and lifting is what
       writes interLeaders. So every block is collected before any is lifted. *)
    let blocks = List<Addr * IInstruction list * int>()
    let parsed = parseBlocks blocks addrs
    let lifted = liftBlocks (endBeforeOtherLeaders blocks)
    if parsed && lifted then commit () else Error ErrorCase.ParsingFailure

  /// Peeks at the BBL at the given address without caching it. This function is
  /// useful when we want to check if an arbitrary address contains a meaningful
  /// BBL without affecting the BBLFactory state.
  member _.PeekBBL(addr) =
    let rec peek acc addr prevIns =
      match peekInstruction addr with
      | Ok ins ->
        let nextAddr = addr + uint64 ins.Length
        if ins.IsTerminator prevIns then Ok(List.rev (ins :: acc))
        else peek (ins :: acc) nextAddr ins
      | Error _ ->
#if CFGDEBUG
        dbglog ManagerTid (nameof BBLFactory)
        <| $"Failed to parse instruction at {addr:x}"
#endif
        Error(List.rev acc)
    peek [] addr null

  /// Peeks at the instruction at the given address without making a BBL of it,
  /// parsing it on a cache miss.
  member _.PeekInstruction(addr) = peekInstruction addr

  /// Checks if there is a BBL at the given program point.
  member _.Contains(ppoint: ProgramPoint) = bbls.ContainsKey ppoint

  /// Finds an existing BBL that is located at the given program point. If there
  /// is no such BBL, then this function will return an error.
  member _.TryFind(ppoint: ProgramPoint) =
    match bbls.TryGetValue ppoint with
    | true, bbl -> Ok bbl
    | false, _ -> Error ErrorCase.ItemNotFound

  /// Finds an existing BBL that is located at the given program point.
  member _.Find(ppoint: ProgramPoint) = bbls[ppoint]

  /// Finds an existing BBL that holds the instruction at the given address,
  /// which starts no farther before the address than the longest BBL is long.
  /// If there is no such BBL, then this function will return an error.
  member _.TryFindHolder(addr: Addr) =
    let lo = addr - min addr (maxBBLLen - 1UL)
    interLeaders.GetViewBetween(lo, addr).Reverse()
    |> Seq.tryPick (fun leader ->
      match bbls.TryGetValue(ProgramPoint(leader, 0)) with
      | true, bbl when isInstructionAddress bbl addr -> Some bbl
      | _ -> None)
    |> function
      | Some bbl -> Ok bbl
      | None -> Error ErrorCase.ItemNotFound

#if DEBUG
  /// Dumps all BBLs in the factory for debugging purposes.
  member _.DumpBBLs() =
    bbls
    |> Seq.iter (fun kv ->
      printsn $"# {kv.Key}"
      kv.Value.Internals.LiftedInstructions
      |> Array.iter (fun lifted ->
        lifted.Stmts
        |> Array.iter (fun stmt ->
          printsn $"  -> {PrettyPrinter.ToString stmt}")
      )
    )
#endif
