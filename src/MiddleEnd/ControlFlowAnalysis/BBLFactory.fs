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

[<AutoOpen>]
module private BBLFactory =
  /// How many of the last instructions that the scans parsed a factory keeps
  /// for an architecture whose instructions parse on their own.
  [<Literal>]
  let RecentCacheSize = 32

/// Represents how the functions of a binary have their instructions parsed and
/// lifted, which their factories share. It lifts instructions again as a
/// factory first lifted them, each from the counters that it recorded, so that
/// a BBL can release its statements.
type internal BlockSource(hdl: BinHandle,
                          parse: Addr -> Result<IInstruction, ErrorCase>,
                          blkOptimizer: IIRBlockOptimizable | null) =
  /// Gets the binary.
  member _.BinHandle with get() = hdl

  /// Tells whether a factory may lift instructions right into its stream, as
  /// nothing optimizes the statements of each.
  member _.LiftsIntoStream
    with get() =
#if EMULATION || HASHCONS
      false
#else
      isNull blkOptimizer
#endif

  /// Tells whether the instruction at an address parses to the same one
  /// wherever the parsing starts. A Thumb instruction may lie in an IT block,
  /// which the parser learns of only by parsing the IT instruction first, so a
  /// block of 32-bit ARM code keeps its instructions.
  member _.CanReparse
    with get() =
      match hdl.ISA with
      | ARM32 -> false
      | _ -> true

  /// Parses the instruction at the given address.
  member _.Parse(addr: Addr) = parse addr

  /// Optimizes the given statements of an instruction.
  member _.Optimize(stmts: Stmt[]) =
    match blkOptimizer with
    | null -> stmts
    | optimizer -> optimizer.Optimize stmts

  interface ILiftingReplayable with
    member this.CanReparse = this.CanReparse

    member this.Replay(instrs, counters) =
      let builder = ArchSupport.createBuilder hdl.ISA hdl.RegisterFactory
      instrs
      |> Array.mapi (fun i ins ->
        let c = counters[i]
        builder.BeginRegion()
        builder.Stream.RewindCounters(c.TempVars, c.Labels)
        builder.Stream.InstructionAddress <- ins.Address
        ins.Translate builder |> this.Optimize)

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
      instrs

/// Represents a per-function factory for basic blocks. Each BBL is memoized so
/// that we do not create multiple BBLs for the same address. As this is a
/// per-function structure, each different function has its own BBLFactory,
/// given where the function starts, which tells the parts split off it.
///
/// This type is not thread-safe. Callers must not invoke ScanBBLs concurrently
/// with any other member; concurrent reads alone are fine. The CFG recovery
/// satisfies this as each builder is owned by one thread at a time and handed
/// over through the scheduler's message channels.
type BBLFactory internal(source: BlockSource, entryPoint: Addr) =
  /// Lifts the instructions, or null while the factory lifts none, as it packs
  /// once its function is done.
  let mutable irBuilder: ILowUIRBuilder | null = null

  /// Where the counters of temporaries and labels stood as the factory let go
  /// of the builder, from which the next one goes on, so that no two liftings
  /// name a temporary alike.
  let mutable counters = { TempVars = 0; Labels = 0 }

  (* Intel instructions can be parsed independently. Cache only the most
     recent instruction per slot, and keep the full map on other ISAs. *)
  let cachesRecent =
    match source.BinHandle.ISA with
    | Intel -> true
    | _ -> false

  let mutable recent = Array.empty<IInstruction | null>

  let mutable parsed: Dictionary<Addr, IInstruction> | null = null

  /// The BBLs, or null while the factory is packed.
  let mutable bblIndex: CompactBlockIndex | null = CompactBlockIndex()

  /// Inter-instruction (i.e., disassembly level) leaders, or null while the
  /// factory is packed, as its BBLs tell where they are.
  let mutable leaderSet: LeaderSet | null = LeaderSet()

  /// The CFG that holds the BBLs of the function while the factory is packed.
  /// It stays once the factory is not, so that two threads that ask for the
  /// BBLs at once both find them.
  let mutable packedCFG: LowUIRCFG | null = null

  /// The BBLs that the CFG has no vertex for, but that the factory keeps while
  /// it is packed.
  let mutable packedOthers: LowUIRBasicBlock[] = [||]

  /// Leaders added since the last commit, which are the only ones that can
  /// cut a BBL.
  let mutable newLeaders: List<Addr> | null = null

  /// Upper bound on the byte length of every BBL. If a BBL contains an address
  /// A, the BBL must start within this many bytes before A, so commit only
  /// needs to look that far back from each new leader.
  let mutable maxBBLLen = 1UL

  let getIRBuilder () =
    match irBuilder with
    | null ->
      let hdl = source.BinHandle
      let builder = ArchSupport.createBuilder hdl.ISA hdl.RegisterFactory
      builder.Stream.RewindCounters(counters.TempVars, counters.Labels)
      irBuilder <- builder
      builder
    | builder ->
      builder

  let getBBLs () =
    match bblIndex with
    | null ->
      let index = CompactBlockIndex()
      (* The CFG may hold a BBL whole that a scan has cut, whose parts come
         first, as they are what the factory held. *)
      for bbl in packedOthers do
        index.TryAdd(bbl.Internals.PPoint, bbl) |> ignore
      match packedCFG with
      | null ->
        ()
      | cfg ->
        for v in cfg.Vertices do
          let bbl = v.VData.Internals
          if bbl.IsAbstract then ()
          else index.TryAdd(bbl.PPoint, v.VData) |> ignore
      bblIndex <- index
      index
    | index ->
      index

  /// Returns the leaders. Every leader starts a BBL at the first statement of
  /// its instruction, and every such BBL starts at a leader.
  let getLeaders () =
    match leaderSet with
    | null ->
      let leaders =
        (getBBLs ()).Values
        |> Seq.map _.Internals.PPoint
        |> Seq.filter (fun pp -> pp.Position = 0)
        |> Seq.map _.Address
        |> Seq.toArray
        |> LeaderSet
      leaderSet <- leaders
      leaders
    | leaders ->
      leaders

  let cacheIndex addr = int (addr &&& uint64 (RecentCacheSize - 1))

  let lookup addr =
    let slots = recent
    if cachesRecent then
      if slots.Length = 0 then
        ValueNone
      else
        match slots[cacheIndex addr] with
        | null -> ValueNone
        | ins when ins.Address = addr -> ValueSome ins
        | _ -> ValueNone
    else
      match parsed with
      | null ->
        ValueNone
      | table ->
        match table.TryGetValue addr with
        | true, ins -> ValueSome ins
        | _ -> ValueNone

  let remember addr ins =
    if cachesRecent then
      if recent.Length = 0 then recent <- Array.zeroCreate RecentCacheSize
      else ()
      recent[cacheIndex addr] <- ins
    else
      match parsed with
      | null ->
        let table = Dictionary<Addr, IInstruction>()
        table[addr] <- ins
        parsed <- table
      | table ->
        table[addr] <- ins

  let findInstruction addr =
    match lookup addr with
    | ValueSome ins ->
      Ok ins
    | ValueNone ->
      match source.Parse addr with
      | Ok ins ->
        remember addr ins
        Ok ins
      | Error e ->
        Error e

  let peekInstruction addr =
    match lookup addr with
    | ValueSome ins -> Ok ins
    | ValueNone -> source.Parse addr

  /// Parses the block at the given leader from the given address on, up to the
  /// given limit, if any, where the code of the part that the block lies in
  /// has to end, as FrameEvidence tells, returning where the block goes on.
  let rec parseBlock (blocks: List<_>) acc insCount addr leader limit prev =
    match findInstruction addr with
    | Ok ins ->
      let nextAddr = addr + uint64 ins.Length
      if Option.contains nextAddr limit && not (ins.IsTerminator prev) then
        blocks.Add(leader, ins :: acc, insCount + 1)
        Ok [||]
      elif ins.IsTerminator prev || (getLeaders ()).Contains nextAddr then
        blocks.Add(leader, ins :: acc, insCount + 1)
        if ins.IsCall then
          Ok [||]
        else
          ins.GetNextInstrAddrs() (* TODO: ARM mode switch *)
          |> Ok
      else
        parseBlock blocks (ins :: acc) (insCount + 1) nextAddr leader limit ins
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
    let file = source.BinHandle.File
    match file.ImportTable with
    | Some imports when imports.IsInImportTable addr ->
      not (file.IsAddrMappedToFile addr)
    | _ ->
      false

  /// Checks if a jump leads to the given address only as the file holds no
  /// target for it, as RelocatedTarget tells. The CFG recovery finds where the
  /// jump goes, and needs no block there.
  let isRelocatedOperand addr =
    RelocatedTarget.isOperand source.BinHandle addr

  /// Parses from the given address and returns reachable addresses. If there
  /// exists a BBL at the given address, then this simply returns an empty
  /// array. When parsing fails, this function can return an error result.
  let tryParse blocks addr =
    if (getLeaders ()).Contains addr
       || isUnbackedImport addr
       || isRelocatedOperand addr then
      Ok [||]
    else
      let limit =
        FrameEvidence.tryFindPartLimit source.BinHandle entryPoint addr
      parseBlock blocks [] 0 addr addr limit null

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

  let rec addLeaderHead (intraLeaders: LinkedList<_>) lastLeader idx =
    if isNull (lastLeader: LinkedListNode<_>) then
      intraLeaders.AddFirst((idx, 0)) |> ignore
    elif lastLeader.Value = (idx, 0) then
      () (* due to `hasIntraFlow` *)
    elif fst lastLeader.Value < idx then
      intraLeaders.AddAfter(lastLeader, (idx, 0)) |> ignore
    else
      addLeaderHead intraLeaders lastLeader.Previous idx

  let scanIntraLeaders (ins: IInstruction[]) (ir: CompactIR) =
    let lblMap = Dictionary<Label, ProgramPoint>()
    let intraLeaders = LinkedList<int * int>() (* instruction ndx, stmt ndx *)
    let mutable hasIntraFlow = false (* has intra control flow(s)? *)
    for i = 0 to ins.Length - 1 do
      let stmts = ir.GetStatements(i)
      if hasIntraFlow then intraLeaders.AddLast((i, 0)) |> ignore else ()
      hasIntraFlow <- false
      for j = 0 to stmts.Length - 1 do
        match stmts[j] with
        | LMark(Label = label) ->
          let insAddr = ins[i].Address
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

  let rec extractLabelInfo (lblMap: Dictionary<_, _>) (ir: CompactIR) i j =
    match ir.GetStatement(i, j) with
    | IEMark _ ->
      extractLabelInfo lblMap ir i (j - 1)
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

  let addInterInstructionLeader addr =
    if (getLeaders ()).Add addr then
      match newLeaders with
      | null -> newLeaders <- List [ addr ]
      | leaders -> leaders.Add addr
    else
      ()

  let addBBL ppoint (bbl: LowUIRBasicBlock) =
    if (getBBLs ()).TryAdd(ppoint, bbl) then
      maxBBLLen <- max maxBBLLen (bbl :> IAddressable).Range.Count
    else
      ()

  let finishLift leader
                 (ins: IInstruction[])
                 (ir: CompactIR)
                 (counters: LiftingCounters[]) =
    let struct (labels, leaders) = scanIntraLeaders ins ir
    let add pp originals body map counts =
      let block =
        LowUIRBasicBlock.FromIR(pp,
                                originals,
                                body,
                                map,
                                leader,
                                source,
                                counts)
      addBBL pp block
    addInterInstructionLeader leader
    if leaders.Count = 0 then
      add (ProgramPoint(leader, 0)) ins ir ImmutableDictionary.Empty counters
    else
      let mutable first = 0
      let mutable skip = 0
      let emit last take =
        let pp = ProgramPoint(ins[first].Address, skip)
        let body = ir.Slice(first, skip, last, take)
        let map =
          let tail = last - first
          let pos = body.GetStatements(tail).Length - 1
          extractLabelInfo labels body tail pos
          |> ImmutableDictionary.CreateRange
        if skip = 0 then addInterInstructionLeader pp.Address else ()
        add pp ins[first..last] body map counters[first..last]
      for i, j in leaders do
        if j = 0 then emit (i - 1) (ir.GetStatements(i - 1).Length)
        else emit i j
        first <- i
        skip <- j
      let last = ins.Length - 1
      emit last (ir.GetStatements(last).Length)

  (* The parser prepends instructions. Record their boundaries in reverse
     order and preserve statement order within each instruction. *)
  let liftBlock leaderAddr (instrs: IInstruction list) insCount =
    let irBuilder = getIRBuilder ()
    let stream = irBuilder.Stream
    let intoStream = source.LiftsIntoStream
    let buffer =
      if intoStream then stream :> ResizeArray<Stmt>
      else ResizeArray<Stmt>()
    let originals = Array.zeroCreate insCount
    let offsets = Array.zeroCreate (insCount + 1)
    let counters = Array.zeroCreate insCount
    let mutable i = insCount - 1
    try
      for ins in instrs do
        originals[i] <- ins
        counters[i] <-
          { TempVars = stream.TempVarCount; Labels = stream.LabelCount }
        stream.InstructionAddress <- ins.Address
        if intoStream then
          let output = ins.TranslateToList irBuilder
          if not (obj.ReferenceEquals(output, buffer)) then
            buffer.AddRange output
          else
            ()
        else
          buffer.AddRange(source.Optimize(ins.Translate irBuilder))
        offsets[i] <- buffer.Count
#if DEBUG
        let start = offsets[i + 1]
        let stmts = buffer.GetRange(start, buffer.Count - start).ToArray()
        assert (hasProperISMark stmts)
        assert (hasProperTerminator ins.Address stmts)
#endif
        i <- i - 1
      let ir = CompactIRBuilder.FromReverseStream(buffer, offsets)
      finishLift leaderAddr originals ir counters
    finally
      stream.Clear()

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
    (getIRBuilder ()).BeginRegion()
    Seq.forall tryLiftBlock blocks

  /// Collects the leaders whose BBLs may have to be cut: the new leaders and
  /// every leader close enough before one of them for its BBL to cover it. The
  /// leader right before a new one is not enough, as a misaligned leader (see
  /// findOverlappingLeader) can sit between a BBL and the leader cutting it.
  let collectCommitCandidates () =
    let candidates = SortedSet<Addr>()
    match newLeaders with
    | null ->
      ()
    | added ->
      let leaders = getLeaders ()
      for addr in added do
        let lo = addr - min addr (maxBBLLen - 1UL)
        leaders.CopyRangeTo(lo, addr, candidates)
      added.Clear()
    candidates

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
  let findOverlappingLeader (currentBBL: LowUIRBasicBlock) leader =
    let range = (currentBBL :> IAddressable).Range
    if leader < range.Max then
      (getLeaders ()).TryPick(leader + 1UL, range.Max, false, fun addr ->
        if currentBBL.ContainsInstructionAddress addr then Some addr
        else None)
    else
      None

  /// Splits every BBL that contains a leader added since the last commit. A BBL
  /// is split at the leader into two, and the one starting at the leader is
  /// checked again, as it may contain yet another leader.
  let commit () =
    let candidates = collectCommitCandidates ()
    let bbls = getBBLs ()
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
        bbls.Replace(currPPoint, fst)
        bbls.Replace(nextPPoint, snd)
        candidates.Add nextAddr |> ignore
        dividedEdges.Add((currPPoint, nextPPoint))
      | None ->
        ()
    Ok dividedEdges

  /// Creates a factory that has the instructions parsed with the given
  /// function, sharing nothing with any other factory.
  internal new(hdl, parse: Addr -> Result<IInstruction, _>, blkOptimizer) =
    BBLFactory(BlockSource(hdl, parse, blkOptimizer), 0UL)

  /// Creates a factory that takes the instructions from the given collection.
  new(hdl, instrs: InstructionCollection, blkOptimizer) =
    BBLFactory(BlockSource(hdl, instrs.TryFind, blkOptimizer), 0UL)

  /// Creates a factory that lifts basic blocks without optimizing their IR.
  new(hdl: BinHandle, instrs: InstructionCollection) =
    BBLFactory(hdl, instrs, null)

  /// Returns the number of BBLs in the factory.
  member _.Count with get() = (getBBLs ()).Count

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
    for bbl in (getBBLs ()).Values do bbl.ReleaseStatements()

  /// Forgets the instructions that the scans parsed, along with the builder
  /// that lifted them. The BBLs keep their own instructions, and a scan parses
  /// again those it needs.
  member internal _.ReleaseInstructions() =
    recent <- Array.empty
    parsed <- null
    match irBuilder with
    | null ->
      ()
    | builder ->
      let stream = builder.Stream
      counters <- { TempVars = stream.TempVarCount; Labels = stream.LabelCount }
      irBuilder <- null

  /// A suspended scan may still need the parser state behind a cached
  /// instruction, for example when resuming inside a Thumb IT block.
  member internal this.ReleaseWhileWaiting() =
    let scratch = HashSet<RegisterID>()
    for bbl in (getBBLs ()).Values do bbl.ReleaseWhileWaiting scratch
    if source.CanReparse then this.ReleaseInstructions() else ()

  /// Finds the BBLs that the given CFG has no vertex for, which most functions
  /// have none of, as counting tells: a scan that cuts a BBL of the CFG makes
  /// two in its place.
  member private _.FindOthers(cfg: LowUIRCFG) =
    let bbls = getBBLs ()
    let vertices = cfg.Vertices
    let mutable count = 0
    for v in vertices do
      if v.VData.Internals.IsAbstract then () else count <- count + 1
    if count = bbls.Count then
      [||]
    else
      let held = HashSet<LowUIRBasicBlock>(HashIdentity.Reference)
      for v in vertices do held.Add v.VData |> ignore
      bbls.Values |> Seq.filter (held.Contains >> not) |> Seq.toArray

  /// Packs the factory as its function, whose CFG is the given one, reports: a
  /// scan or a lookup makes again what it needs, taking the BBLs back from the
  /// CFG. The function may yet go on, so the factory keeps what would not come
  /// back the same: the instructions that do not parse again, and the BBLs that
  /// the CFG has no vertex for, such as those that a scan found past a jump
  /// which calls a function as its tail, as the scans to come cut the code
  /// where they start.
  member internal this.Pack(cfg: LowUIRCFG) =
    if source.CanReparse then this.ReleaseInstructions() else ()
    packedOthers <- this.FindOthers cfg
    for bbl in packedOthers do bbl.ReleaseStatements()
    packedCFG <- cfg
    bblIndex <- null
    leaderSet <- null
    newLeaders <- null

  /// Lets go of what the factory still keeps since it packed, as its function
  /// is done, but for the BBLs that the CFG has no vertex for if the given flag
  /// tells so: gap analysis reads the code of a gap as the scans before it have
  /// cut it.
  member internal this.PackRest(keepsOthers) =
    this.ReleaseInstructions()
    if keepsOthers then
      ()
    else
      packedOthers <- [||]
      bblIndex <- null
      leaderSet <- null

  /// Takes the BBLs back from the CFG if the factory is packed, before the
  /// building of the function goes on and changes the CFG.
  member internal _.Unpack() = getBBLs () |> ignore

  /// Forgets every BBL and every leader, so that the scans that follow cut no
  /// BBL where a walk that the function has abandoned found a leader, as when
  /// it starts over. A swap for empty collections leaves them intact for any
  /// reader still looking them up. The parsed instructions stay, as the same
  /// address parses to the same instruction however the BBLs are cut.
  member internal _.Reset() =
    leaderSet <- LeaderSet()
    newLeaders <- null
    packedCFG <- null
    packedOthers <- [||]
    bblIndex <- CompactBlockIndex()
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
  member _.Contains(ppoint: ProgramPoint) = (getBBLs ()).ContainsKey ppoint

  /// Finds an existing BBL that is located at the given program point. If there
  /// is no such BBL, then this function will return an error.
  member _.TryFind(ppoint: ProgramPoint) =
    match (getBBLs ()).TryGetValue ppoint with
    | true, bbl -> Ok bbl
    | false, _ -> Error ErrorCase.ItemNotFound

  /// Finds an existing BBL that is located at the given program point.
  member _.Find(ppoint: ProgramPoint) = (getBBLs ())[ppoint]

  /// Finds an existing BBL that holds the instruction at the given address,
  /// which starts no farther before the address than the longest BBL is long.
  /// If there is no such BBL, then this function will return an error.
  member _.TryFindHolder(addr: Addr) =
    let lo = addr - min addr (maxBBLLen - 1UL)
    let bbls = getBBLs ()
    (getLeaders ()).TryPick(lo, addr, true, fun leader ->
      match bbls.TryGetValue(ProgramPoint(leader, 0)) with
      | true, bbl when bbl.ContainsInstructionAddress addr -> Some bbl
      | _ -> None)
    |> function
      | Some bbl -> Ok bbl
      | None -> Error ErrorCase.ItemNotFound

#if DEBUG
  /// Dumps all BBLs in the factory for debugging purposes.
  member _.DumpBBLs() =
    (getBBLs ()).Values
    |> Seq.iter (fun b ->
      printsn $"# {b.Internals.PPoint}"
      b.Internals.LiftedInstructions
      |> Array.iter (fun lifted ->
        lifted.Stmts
        |> Array.iter (fun stmt ->
          printsn $"  -> {PrettyPrinter.ToString stmt}")
      )
    )
#endif
