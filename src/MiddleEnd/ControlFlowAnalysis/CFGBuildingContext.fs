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
open B2R2
open B2R2.FrontEnd
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.DataFlow

/// Represents how the code of a function goes on into a fragment: by a jump
/// that names its entry, directly or as the rules resolve it, by a
/// conditional jump that names it, by running on into its entry, as code
/// without a branch and the false way of a conditional jump do, or by an
/// entry of a jump table.
type internal FragmentWayKind =
  /// A jump that always goes to the entry of the fragment.
  | Jump = 0
  /// A conditional jump that goes to the entry of the fragment if it jumps.
  | CondJump = 1
  /// Code that runs on into the entry of the fragment.
  | RunOn = 2
  /// An entry of a jump table that leads to the entry of the fragment.
  | TableCase = 3
  /// A conditional jump that goes to the entry of the fragment if it jumps,
  /// which the rules of the architecture tell may call a function there as
  /// its tail on the condition.
  | CondTailCall = 4

/// Represents the ways that the code of a function, or of a fragment, goes on
/// into fragments, as it leaves its range for code where no function is known
/// to start, which the recovery builds on its own, while the code goes there
/// as it would to a tail.
type internal FragmentWays() =
  let ways = HashSet<struct (Addr * Addr * FragmentWayKind)>()

  let keepingEntryStack = HashSet<Addr>()

  let leavingWithinRange = HashSet<Addr>()

  let shownFunctions = HashSet<Addr>()

  /// The ways, each as the address of the instruction that goes there, the
  /// entry of the fragment, and how the instruction goes there.
  member _.Ways with get() = ways

  /// Checks if a way goes on into the fragment at the given entry.
  member _.LeadTo(entry: Addr) =
    ways |> Seq.exists (fun struct (_, target, _) -> target = entry)

  /// Notes that the instruction at the given address leaves the stack pointer
  /// where the code was entered, as the data flow of the code tells once it is
  /// built through: a function goes there with its frame torn down.
  member _.NoteKeepingEntryStack(src: Addr) =
    keepingEntryStack.Add src |> ignore

  /// Checks if the instruction at the given address has been noted to leave
  /// the stack pointer where the code was entered.
  member _.KeepsEntryStack(src: Addr) = keepingEntryStack.Contains src

  /// Notes that the jump at the given address leaves the code for a target
  /// within its range, as the rules of the architecture tell that a function
  /// starts there.
  member _.NoteLeavingWithinRange(src: Addr) =
    leavingWithinRange.Add src |> ignore

  /// Checks if the jump at the given address has been noted to leave the code
  /// for a target within its range.
  member _.LeavesWithinRange(src: Addr) = leavingWithinRange.Contains src

  /// Checks if a jump noted to leave the code for a target within its range
  /// goes to the fragment at the given entry.
  member _.LeaveWithinRangeFor(entry: Addr) =
    ways
    |> Seq.exists (fun struct (src, target, _) ->
      target = entry && leavingWithinRange.Contains src)

  /// Notes that a jump to the fragment at the given entry shows that a
  /// function starts there, as TailCallEvidence tells.
  member _.NoteShowingFunction(entry: Addr) =
    shownFunctions.Add entry |> ignore

  /// Checks if a jump to the fragment at the given entry has been noted to
  /// show that a function starts there.
  member _.ShowFunctionAt(entry: Addr) = shownFunctions.Contains entry

/// Represents the jumps of a function that call no function as their tail, each
/// as its address and where a function would start that it goes to, along with
/// how many vertices, edges, and blocks left out the function had as the
/// recovery found them, by which the recovery tells whether they still hold:
/// finding them takes walking the whole CFG, while most functions stay the
/// same from round to round.
[<AllowNullLiteral>]
type internal UncalledJumps(vertexCount, edgeCount, pastCount, jumps) =
  /// Gets the jumps.
  member _.Jumps with get(): struct (Addr * Addr)[] = jumps

  /// Tells whether a function with the given numbers of vertices, edges, and
  /// blocks left out still has the jumps.
  member _.HoldFor(vertices: int, edges: int, past: int) =
    vertices = vertexCount && edges = edgeCount && past = pastCount

[<AutoOpen>]
module private CFGBuildingContext =
  let unknownPointerWrites = lazy UnknownPointerWrites

  let noCallActions = Dictionary<Addr, List<CFGAction>>()

/// Represents the context for building a control flow graph of a function. This
/// exists per function, and it can include a user-defined context, too. A
/// strategy sees only what it may use to analyze the function; the rest is the
/// bookkeeping of the CFG recovery itself, which stays internal.
type CFGBuildingContext<'FnCtx, 'GlCtx>
  internal(hdl,
           exnInfo,
           entryPoint,
           name: string | null,
           bblFactory,
           userCtx,
           prioritizer) =

  (* What a function that is done leaves null here, it makes again once it is
     asked for, as the recovery of a big binary holds the context of every
     function at once, while it seldom comes back to one. *)
  let mutable vertices: Dictionary<_, IVertex<LowUIRBasicBlock>> | null = null

  let mutable cfg = LowUIRCFG.create Mutable

  (* An inactive analysis has no facts to invalidate. Seed each one from
     the current graph on first access, including after a release. Keep
     existing instances for strategies holding references to them. *)
  let mutable cp: ConstantPropagation option = None
  let mutable uva: UntouchedValueAnalysis option = None
  let mutable cpActive = false
  let mutable uvaActive = false
  let mutable tracksCalls = true

  let activate (state: LowUIRSparseDataFlow.State<_>) =
    for v in cfg.Vertices do state.MarkVertexAsPending v

  let mutable noretStatus = UnknownNoRet

  let mutable jumpTableEntries: (Addr * int) list = []

  let mutable gapToAnalyze: Addr option = None

  let mutable notes: RecoveryNotes | null = null

  let mutable fragmentWays: FragmentWays | null = null

  let mutable breaksCallingConvention = false

  let mutable isTrampoline = false

  let mutable fragmentStops: Addr[] = [||]

  let mutable isFragmentUnit = false

  let mutable isPresumed = false

  let mutable fragments: AddrRange[] = [||]

  let mutable nextFunctionAtStart: Addr option = None

  let mutable knowsAllEntries = false

  let intraCallTable = IntraCallTable()

  let mutable callers: HashSet<Addr> | null = null

  let mutable actionQueue: CFGActionQueue | null = null

  let mutable pendingCallActions: Dictionary<Addr, List<CFGAction>> | null =
    null

  let callerVertices =
    PackableMap<CallSite, IVertex<LowUIRBasicBlock>, List<IVertex<_>>>()

  let mutable uncalledJumps: UncalledJumps | null = null

  let mutable dataReads: DataReads | null = null

  let mutable gapSearch: GapSearch | null = null

  let mutable unwindingBytes = 0

  let mutable exitDefs: (BinIR.LowUIR.Expr * BinIR.LowUIR.Expr)[] = [||]

  let mutable clobberedRegs = ClobberedRegisters.ofCallingConvention hdl

  let mutable pointerWrites = unknownPointerWrites

  let mutable tracksPointerWrites = false

  let mutable foldsIndexOffsetIntoLoad = false

  let mutable tracksGlobalPointers = false

  let mutable managerChannel: IManagerAccessible<'FnCtx, 'GlCtx> | null = null

  let mutable jumpTableChannel: IJumpTableChannel | null = null

  let mutable threadID = -1

  let mutable entryMode = ARM32Mode.ARM

  let mutable scanningUnit: LiftingUnit | null = null

  (* Whether the context has let go of everything that the recovery can make
     again since anything made it. *)
  let mutable isReleased = false

  (* Whether the context has let go of what its builder does not need while it
     waits, since the builder last went on. *)
  let mutable isReleasedToWait = false

  let indexVertices () =
    let index = Dictionary<ProgramPoint, IVertex<LowUIRBasicBlock>>()
    for v in cfg.Vertices do index[v.VData.Internals.PPoint] <- v
    vertices <- index
    index

  let notesSoFar () =
    match notes with
    | null -> RecoveryNotes.Nothing
    | notes -> notes

  let releaseRecoveryState () =
    cp |> Option.iter (fun a -> a.State.Release())
    uva |> Option.iter (fun a -> a.State.Release())
    cpActive <- false
    uvaActive <- false
    (bblFactory: BBLFactory).Pack cfg
    vertices <- null
    scanningUnit <- null
    dataReads <- null
    gapSearch <- null
    match actionQueue with
    | null -> ()
    | queue -> if queue.IsEmpty() then actionQueue <- null else ()
    match pendingCallActions with
    | null -> ()
    | pending -> if pending.Count = 0 then pendingCallActions <- null else ()
    intraCallTable.Pack()
    callerVertices.Pack()
    for v in cfg.Vertices do v.VData.ReleaseStatements()
    LowUIRCFG.trimExcess cfg
    isReleased <- true

  /// The address of the function that is being built.
  member _.FunctionAddress with get(): Addr = entryPoint

  /// The instruction set that the function starts in and keeps, as it can only
  /// switch to the other one by calling or jumping out of itself. Only 32-bit
  /// ARM has a choice, and every other ISA reads its one instruction set under
  /// the name of ARM.
  member _.EntryMode
    with get(): ARM32Mode = entryMode
     and internal set v = entryMode <- v

  /// Function name.
  member _.FunctionName
    with get(): string =
      match name with
      | null -> Addr.toFuncName entryPoint
      | name -> name

  /// Gets the name that the binary gives the function, or null if it gives
  /// none, as for nearly every function of a stripped binary.
  member internal _.KnownName with get() = name

  /// The lifting unit with which the function reads code on its own, apart
  /// from the instructions that all functions share. A read there may start
  /// anywhere, so it must leave no state, such as that of an IT block, that a
  /// shared read would pick up.
  member internal _.ScanningUnit
    with get() =
      match scanningUnit with
      | null ->
        let lu = (hdl: BinHandle).NewLiftingUnit()
        scanningUnit <- lu
        lu
      | lu ->
        lu

  /// The binary handle.
  member _.BinHandle with get() = hdl

  /// The exception information of the binary.
  member _.ExnInfo with get(): ExceptionInfo = exnInfo

  /// Mapping from a program point to a vertex in the LowUIRCFG.
  member _.Vertices
    with get() =
      match vertices with
      | null -> indexVertices ()
      | index -> index

  /// The control flow graph in LowUIR.
  member _.CFG with get() = cfg and internal set v = cfg <- v

  /// Constant propagation analyzer that is used to incrementally update
  /// the dataflow state of the CFG as we recover it.
  member _.CP
    with get() =
      isReleased <- false
      match cp with
      | Some analysis ->
        if not cpActive then activate analysis.State else ()
        cpActive <- true
        analysis
      | None ->
        let provider =
          RegisterInitialValueProvider.createForFunction hdl entryPoint
        let analysis =
          ConstantPropagation(hdl, cfg.Vertices, provider, entryPoint)
        analysis.State.TracksCallClobbers <- tracksCalls
        cp <- Some analysis
        cpActive <- true
        analysis

  /// Untouched value analysis used by the non-returning analysis.
  member internal _.UVA
    with get() =
      isReleased <- false
      match uva with
      | Some analysis ->
        if not uvaActive then activate analysis.State else ()
        uvaActive <- true
        analysis
      | None ->
        let analysis = UntouchedValueAnalysis(hdl, cfg.Vertices, entryPoint)
        analysis.State.TracksCallClobbers <- tracksCalls
        uva <- Some analysis
        uvaActive <- true
        analysis

  /// The basic block factory.
  member _.BBLFactory with get(): BBLFactory = bblFactory

  /// Is this function a no-return function? Analyses of the function set this.
  member _.NonReturningStatus
    with get() = noretStatus
     and set v = noretStatus <- v

  /// Gets the jump table entries that are currently being recovered, each as
  /// the address of its table and its index, from the innermost one.
  member internal _.JumpTableRecoveryStatus with get() = jumpTableEntries

  /// Gap to be processed.
  member internal _.GapToAnalyze
    with get() = gapToAnalyze
     and set v = gapToAnalyze <- v

  /// Vertices created during gap analysis. These will be added as a
  /// unreachable code segment by default. The only exception is when we find
  /// a non-returning call instruction and a gap starts right after it, as
  /// this indicates that the gap has been considered reachable by the
  /// compiler when generating the binary although our non-returning analysis
  /// is more conservative (and precise), so we regard this gap as
  /// non-reachable.
  member _.GapAnalysisVertices
    with get(): IReadOnlySet<ProgramPoint> = (notesSoFar ()).GapAnalysisVertices

  /// Gets the notes on this function to add to, which the context makes for the
  /// first one, as most functions never have any. The properties next to this
  /// one tell what each of them is about.
  member internal _.NotesToUpdate
    with get() =
      match notes with
      | null ->
        let made = RecoveryNotes()
        notes <- made
        made
      | notes ->
        notes

  /// Addresses of the indirect calls right before a literal that the function
  /// loads, which never return. Finding one rebuilds the function, which
  /// keeps them, as the load that tells may again come after the call.
  member internal _.CallsBeforeLiterals
    with get(): IReadOnlySet<Addr> = (notesSoFar ()).CallsBeforeLiterals

  /// Addresses of the indirect calls through global variables that only ever
  /// point to functions that never return, as every function that stores in the
  /// variables tells. Finding one rebuilds the function, which keeps them.
  member internal _.NeverReturningCalls
    with get(): IReadOnlySet<Addr> = (notesSoFar ()).NeverReturningCalls

  /// Addresses of the indirect jumps that return to the caller, as they go
  /// back to the address that the caller left in its link register, which no
  /// instruction tells by itself on an architecture such as S390.
  member internal _.LinkReturns
    with get(): IReadOnlySet<Addr> = (notesSoFar ()).LinkReturns

  /// Maps each indirect jump that calls a function to the address that the
  /// call returns to, which the code leaves in the link register itself
  /// before it jumps, rather than the jump that its instruction would leave.
  member internal _.JumpReturns
    with get(): IReadOnlyDictionary<Addr, Addr> = (notesSoFar ()).JumpReturns

  /// Ranges of the blocks that the function reaches but leaves out, as they
  /// run past where the next function starts.
  member internal _.BlocksPastBoundary
    with get(): IReadOnlyList<AddrRange> = (notesSoFar ()).BlocksPastBoundary

  /// The ways that the function goes on into fragments, or null while it goes
  /// on into none, as most functions never do.
  member internal _.FragmentWays with get() = fragmentWays

  /// Whether the code that this context builds, as a fragment, breaks the
  /// calling convention as no function does, as the data flow tells once the
  /// fragment is built through: it reads what a register that the callers of
  /// a function keep held on entry other than to save it, which is what the
  /// code that goes on into it left there, or it returns with such a register
  /// holding a constant that it put there. No function starts at the entry of
  /// such a fragment.
  member internal _.BreaksCallingConvention
    with get() = breaksCallingConvention
     and set v = breaksCallingConvention <- v

  /// Whether the code that this context builds, as a fragment, is a
  /// trampoline, as its statements tell once the fragment is built through:
  /// one block that builds no more than the target of the indirect jump that
  /// ends it, as a stub that a linker lays between a jump and a function out
  /// of its reach does, or the thunk of an import. A jump to it calls the
  /// function where the trampoline goes as its tail, so no function starts
  /// at the entry of the trampoline.
  member internal _.IsTrampoline
    with get() = isTrampoline
     and set v = isTrampoline <- v

  /// Where the other fragments start within the range of the fragment that
  /// this context builds, as the fragment started to be built from scratch:
  /// the fragment goes on into each where it reaches its entry, rather than
  /// takes in its code.
  member internal _.FragmentStops
    with get() = fragmentStops
     and set v = fragmentStops <- v

  /// Whether the code that this context builds is a fragment, which the
  /// recovery builds on its own as functions leave their ranges for it, and
  /// joins to them in the end, rather than a function. Starting over keeps it,
  /// as the table of builders decides it.
  member internal _.IsFragmentUnit
    with get() = isFragmentUnit
     and set v = isFragmentUnit <- v

  /// Whether the function that this context builds is a presumed one, which a
  /// jump shows to be a function, though nothing has proved it yet, so that
  /// the promotion of fragments reads of it what it reads of a fragment.
  /// Starting over keeps it, as the table of builders decides it.
  member internal _.IsPresumed
    with get() = isPresumed
     and set v = isPresumed <- v

  /// Addresses of the indirect branches that the function reached past where
  /// the next function starts, as it took in their code before that function
  /// was known. Finding one builds the function again without the code, which
  /// keeps them, as code may yet run into a branch there.
  member internal _.BranchesPastBoundary
    with get(): IReadOnlySet<Addr> = (notesSoFar ()).BranchesPastBoundary

  /// Entries of jump tables, as the address of the table and the index, that
  /// sent the jump past where the next function starts, as the function took
  /// in the code there before that function was known. Finding one builds the
  /// function again without the code, which keeps them, so that it does so
  /// once for each entry.
  member internal _.EntriesPastBoundary
    with get(): IReadOnlySet<Addr * int> = (notesSoFar ()).EntriesPastBoundary

  /// Entries of the functions that a block of the function ran on into, as the
  /// function scanned the block before those functions were known. Finding
  /// one builds the function again with the block cut there, which keeps
  /// them, as a scan from within the function parses past each anew once the
  /// function starts over.
  member internal _.EntriesCutAt
    with get(): IReadOnlySet<Addr> = (notesSoFar ()).EntriesCutAt

  /// The ranges of the code of the function that lies apart from the piece
  /// that starts at its entry, as it was last built through: the pieces of
  /// its code within its range past a hole, code that it does not reach, which
  /// may hold another function, and the code out of its range that it jumps
  /// to where no function starts. Empty while the function is yet to be
  /// built through.
  member internal _.Fragments
    with get() = fragments
     and set v = fragments <- v

  /// Where the next function started, if any did, as the function started to
  /// be built from scratch, which bounds the blocks that it built since, while
  /// a function that comes to light in between bounds them closer.
  member internal _.NextFunctionAtStart
    with get() = nextFunctionAtStart
     and set v = nextFunctionAtStart <- v

  /// Whether the recovery knows every function up front, as a symbol table
  /// that names every function tells them, so that no code starts a function
  /// but where one is known to start. Resetting the context keeps it.
  member internal _.KnowsAllEntries
    with get() = knowsAllEntries
     and set v = knowsAllEntries <- v

  /// Jump tables associated with this function, keyed by table address.
  /// Recovery records a table once per entry it expands, so keying on the
  /// address keeps one slot per table.
  member _.JumpTables
    with get(): IReadOnlyDictionary<Addr, JmpTableInfo> =
      (notesSoFar ()).JumpTables

  /// Table for maintaining intra-function call information of this function.
  member _.IntraCallTable with get() = intraCallTable

  /// Set of callers of this function.
  member _.Callers
    with get() =
      match callers with
      | null ->
        let made = HashSet<Addr>()
        callers <- made
        made
      | callers ->
        callers

  /// The action queue for the CFG building process.
  member internal _.ActionQueue
    with get() =
      match actionQueue with
      | null ->
        let queue = CFGActionQueue prioritizer
        actionQueue <- queue
        queue
      | queue ->
        queue

  /// Pending call-edge connection actions (e.g., MakeCall, MakeTlCall, etc)
  /// for each callee address. This is to remember the actions that are
  /// waiting for the callee to be built.
  member internal _.PendingCallActions
    with get(): IReadOnlyDictionary<Addr, List<CFGAction>> =
      match pendingCallActions with
      | null -> noCallActions
      | actions -> actions

  /// From a call site to the vertices that end with its call. A call ends one
  /// vertex, unless it switches instruction sets, which leaves one vertex for
  /// each instruction set that it may go to.
  member internal _.CallerVertices with get() = callerVertices.Table

  /// Gets or sets the jumps of the function that call no function as their
  /// tail, as the recovery last found them, or null if it has not looked for
  /// them.
  member internal _.UncalledJumps
    with get() = uncalledJumps
     and set v = uncalledJumps <- v

  /// The number of unwinding bytes of the stack when this function returns.
  member _.UnwindingBytes
    with get() = unwindingBytes
     and internal set v = unwindingBytes <- v

  /// What this function leaves in the stack pointer and in the registers that
  /// its callers keep, where the convention and its return instructions do
  /// not tell, each defined by what it read as it was entered.
  member _.ExitDefs
    with get() = exitDefs
     and internal set v = exitDefs <- v

  /// The caller-saved registers that this function may modify. It starts
  /// with every register that the calling convention lets a callee modify,
  /// which is the safe assumption, and the analysis at the end of the
  /// recovery narrows it down.
  member _.ClobberedRegs
    with get() = clobberedRegs
     and internal set v = clobberedRegs <- v

  /// What this function writes through the pointers it gets. It starts with
  /// anything, which is the safe assumption, and the analysis at the end of
  /// the recovery narrows it down.
  member _.PointerWrites with get(): PointerWrites = pointerWrites.Value

  /// Tells whether the data flow of this function lets each call write the
  /// stack slots that its callee may write through the pointers that it gets,
  /// as the summary of the callee tells. The rules of the architecture decide.
  member internal _.ForgetsWrittenSlots
    with get() = tracksCalls
     and set v =
       tracksCalls <- v
       cp |> Option.iter (fun a -> a.State.TracksCallClobbers <- v)
       uva |> Option.iter (fun a -> a.State.TracksCallClobbers <- v)

  /// Tells whether the recovery summarizes what this function writes through
  /// the pointers that it gets, for the callers that forget the stack slots
  /// that it writes. The summary lets it write anything otherwise. The rules
  /// of the architecture decide.
  member internal _.TracksPointerWrites
    with get() = tracksPointerWrites
     and set v = tracksPointerWrites <- v

  /// The constant addresses that the instructions of this function read or
  /// write, sorted by the address of the instruction, which a constant
  /// propagation that computes the CFG afresh collects when they are first
  /// asked for. The recovery has no use for them, and most functions never
  /// need the constant propagation during the recovery.
  member internal _.References with get(): Lazy<AddressReference[]> =
    (* The closure takes copies, so that it holds on to no part of this
       context, such as its constant propagation, once the recovery ends. *)
    let hdl, entryPoint, cfg = hdl, entryPoint, cfg
    let tracks = tracksCalls
    lazy (AddressReference.collect hdl entryPoint tracks cfg)

  /// Tells whether the load of a jump table entry in this function may fold a
  /// negative offset of the index into its displacement, so that the table
  /// starts at the base that the load adds the displacement to. The rules of
  /// the architecture decide.
  member internal _.FoldsIndexOffsetIntoLoad
    with get() = foldsIndexOffsetIntoLoad
     and set v = foldsIndexOffsetIntoLoad <- v

  /// Tells whether the recovery notes what this function does to the global
  /// variables that may hold pointers to code, once it is built. The rules of
  /// the architecture decide.
  member internal _.TracksGlobalPointers
    with get() = tracksGlobalPointers
     and set v = tracksGlobalPointers <- v

  /// The indirect calls of this function, if the recovery tracks global
  /// pointers.
  member internal _.IndirectCalls
    with get(): IReadOnlySet<CallSite> = (notesSoFar ()).IndirectCalls

  /// What this function does to the global variables that may hold pointers to
  /// code, if the recovery tracks that.
  member internal _.GlobalPointerUses
    with get(): GlobalPointerUse[] = (notesSoFar ()).GlobalPointerUses

  /// The user-defined per-function context.
  member _.UserContext with get(): 'FnCtx = userCtx

  /// The channel for accessing the state of the TaskManager.
  member internal _.ManagerChannel
    with get() = managerChannel
     and set v = managerChannel <- v

  /// The channel for coordinating jump table recovery with the TaskManager.
  member internal _.JumpTableChannel
    with get() = jumpTableChannel
     and set v = jumpTableChannel <- v

  /// Thread ID that is currently building this function.
  member internal _.ThreadID
    with get() = threadID
     and set v = threadID <- v

  /// Reads the global context, which is shared by all the functions, through
  /// the given accessor. The task manager runs the accessor, so it is safe.
  member _.GetGlobalContext(accessor: 'GlCtx -> 'Res): 'Res =
    managerChannel.GetGlobalContext accessor

  /// Updates the global context, which is shared by all the functions, with
  /// the given updater. The task manager runs the updater later, in order.
  member _.UpdateGlobalContext(updater: 'GlCtx -> 'GlCtx) =
    managerChannel.UpdateGlobalContext updater

  /// Checks if the given block returns to the caller of the function: it ends
  /// with a return instruction, or with an indirect jump that goes back to the
  /// address that the caller left in its link register.
  member internal _.Returns(blk: ILowUIRBasicBlock) =
    let ins = blk.LastInstruction
    ins.IsRET || (notesSoFar ()).LinkReturns.Contains ins.Address

  /// Checks if the given block runs on into the code at the given address: it
  /// ends right before the address, with no jump that goes nowhere else, as
  /// code that jumps there goes to what starts at the address on purpose.
  member internal _.RunsOnInto(blk: LowUIRBasicBlock, addr) =
    not blk.Internals.IsAbstract
    && blk.Internals.Range.Max + 1UL = addr
    && (match blk.Exit with
        | RunsOn | JumpsOnCondition -> true
        | JumpsTo _ | JumpsSomewhere | Leaves -> false)

  /// Returns the addresses of the data that the code of the function reads, as
  /// the given function adds what a block reads to a set, which has to be the
  /// same one every time, as DataReads remembers what each block reads.
  member internal _.CollectDataReads(addReads) =
    let reads =
      match dataReads with
      | null ->
        let made = DataReads addReads
        for v in cfg.Vertices do
          if v.VData.Internals.IsAbstract then () else made.Add v.VData
        dataReads <- made
        made
      | reads ->
        reads
    reads.Addresses

  /// Notes that the CFG has taken in the given vertex of a block, for what
  /// follows the code of the function as it grows.
  member internal _.NoteBlock(v: IVertex<LowUIRBasicBlock>) =
    match dataReads with
    | null -> ()
    | reads -> reads.Add v.VData
    match gapSearch with
    | null -> ()
    | search -> search.Add v

  /// Notes that the CFG drops the given vertex of a block.
  member internal _.NoteBlockRemoval(v: IVertex<LowUIRBasicBlock>) =
    match dataReads with
    | null -> ()
    | reads -> reads.Remove v.VData
    match gapSearch with
    | null -> ()
    | search -> search.Remove v

  /// Has the given action on a call wait for the callee at the given address,
  /// telling whether it is the first one to wait for it.
  member internal _.PostponeCallAction(calleeAddr, action) =
    let pending =
      match pendingCallActions with
      | null ->
        let made = Dictionary<Addr, List<CFGAction>>()
        pendingCallActions <- made
        made
      | pending ->
        pending
    match pending.TryGetValue calleeAddr with
    | true, actions ->
      actions.Add action
      false
    | false, _ ->
      pending[calleeAddr] <- List [ action ]
      true

  /// Takes the actions that wait for the callee at the given address, which
  /// wait no more, if any do.
  member internal _.TakePendingCallActions(calleeAddr: Addr) =
    let mutable actions = Unchecked.defaultof<List<CFGAction>>
    match pendingCallActions with
    | null -> None
    | pending when pending.Remove(calleeAddr, &actions) -> Some actions
    | _ -> None

  /// Returns the ways that the function goes on into fragments, making them
  /// for the first one to be noted.
  member internal _.GetOrCreateFragmentWays() =
    match fragmentWays with
    | null ->
      let ways = FragmentWays()
      fragmentWays <- ways
      ways
    | ways ->
      ways

  /// Checks if the function goes on into the fragment at the given entry.
  member internal _.EntersFragmentAt entry =
    match fragmentWays with
    | null -> false
    | ways -> ways.LeadTo entry

  /// Checks if a jump leaves the function for the fragment at the given entry,
  /// though it lies within the range of the function.
  member internal _.LeavesWithinRangeFor entry =
    match fragmentWays with
    | null -> false
    | ways -> ways.LeaveWithinRangeFor entry

  /// Checks if a jump of the function shows that a function starts where the
  /// fragment at the given entry does.
  member internal _.ShowsFunctionAt entry =
    match fragmentWays with
    | null -> false
    | ways -> ways.ShowFunctionAt entry

  /// Sets how to find what this function writes through the pointers it gets,
  /// which runs only once its callers need to know, as a function often ends
  /// many times before it is done.
  member internal _.SetPointerWrites v = pointerWrites <- v

  /// Takes a snapshot of what the callers of this function need to know about
  /// it, which stays valid even after this context changes. Of a fragment,
  /// the functions that enter it need to know only whether it returns, as
  /// they jump there for good.
  member internal this.ToCalleeInfo() =
    if isFragmentUnit then
      { CalleeInfo.Unknown with Status = this.NonReturningStatus }
    else
      { Status = this.NonReturningStatus
        Unwinding = this.UnwindingBytes
        Clobbered = this.ClobberedRegs
        ExitDefs = this.ExitDefs
        IsExternal = false
        PointerWrites = this.PointerWrites }

  member internal _.MarkAnalysisPending v =
    if cpActive then cp.Value.State.MarkVertexAsPending v else ()
    if uvaActive then uva.Value.State.MarkVertexAsPending v else ()

  member internal this.MarkAnalysisRemoval v =
    if cpActive then cp.Value.State.MarkVertexAsRemoval v else ()
    if uvaActive then uva.Value.State.MarkVertexAsRemoval v else ()
    if cpActive || uvaActive then
      for succ in cfg.GetSuccs v do this.MarkAnalysisPending succ
    else
      ()

  /// Resets the context to its initial state.
  member internal this.Reset() =
    vertices <- null
    this.CFG <- LowUIRCFG.create this.CFG.ImplementationType
    bblFactory.Reset()
    cp |> Option.iter (fun a -> a.State.Reset())
    uva |> Option.iter (fun a -> a.State.Reset())
    cpActive <- false
    uvaActive <- false
    (* N.B. We should keep the value of `NonReturningStatus` (i.e., leave the
       below line commented out) because we should be able to compare the
       difference before/after rebuilding the CFG. *)
    (* this.NonReturningStatus <- UnknownNoRet *)
    (* N.B. For the same reason, `ClobberedRegs` is not reset either. *)
    jumpTableEntries <- []
    this.GapToAnalyze <- None
    match notes with
    | null -> ()
    | notes -> notes.Reset()
    this.IntraCallTable.Reset()
    callers <- null
    actionQueue <- null
    pendingCallActions <- null
    callerVertices.Clear()
    uncalledJumps <- null
    dataReads <- null
    gapSearch <- null
    fragmentWays <- null
    this.BreaksCallingConvention <- false
    this.IsTrampoline <- false
    this.FragmentStops <- [||]
    this.Fragments <- [||]
    this.UnwindingBytes <- 0
    this.ExitDefs <- [||]

  /// Releases what the recovery of this function needs only while it is in
  /// progress, the statements of its BBLs, the instructions that its scans
  /// parsed, the states of its analyses, and its indices, which come back once
  /// they are asked for, and packs what it has to keep. A recovery of a big
  /// binary otherwise holds those of every function at once. This has little
  /// left to do if the context has done so before its builder reported.
  member internal _.ReleaseRecoveryState() =
    if isReleased then () else releaseRecoveryState ()
    bblFactory.PackRest((notesSoFar ()).JumpTables.Count > 0)

  /// Releases what a builder that waits for a callee does not need until it
  /// goes on, the statements of its BBLs and the instructions that its scans
  /// parsed, unless it has done so already.
  member internal _.ReleaseWhileWaiting() =
    if isReleasedToWait then () else bblFactory.ReleaseWhileWaiting()

  /// Notes that the recovery of the entry of the table at the given address
  /// starts.
  member internal _.EnterJumpTableEntry(tblAddr, idx) =
    jumpTableEntries <- (tblAddr, idx) :: jumpTableEntries

  /// Notes that the recovery of the innermost jump table entry ends.
  member internal _.LeaveJumpTableEntry() =
    jumpTableEntries <- List.tail jumpTableEntries

  /// Records the given jump table of the function, in place of the one that it
  /// had at the same address, if any.
  member internal this.SetJumpTable(jmptbl: JmpTableInfo) =
    let notes = this.NotesToUpdate
    notes.JumpTables[jmptbl.TableAddress] <- jmptbl
    notes.HasHadJumpTable <- true

  /// Releases what nothing needs until the manager has handled the given result
  /// of building the function, as long as it comes back the same should the
  /// function go on from there. The worker that built it does this before it
  /// reports the result, as the manager may take long to get to it, while a
  /// function holds many times as much while it is built as once it is done. A
  /// function that has ever had a jump table reports right away, with all that
  /// it holds: the manager may find a gap in it to go on with, and has it start
  /// over if a callee that it waits for is done before it reports, which the
  /// time that the release takes would make all the more likely.
  member internal _.ReleaseBefore(result) =
    match result with
    | Wait | MoveOn | MoveOnButReloadCallers _
      when (notesSoFar ()).HasHadJumpTable ->
      ()
    | Wait ->
      bblFactory.ReleaseWhileWaiting()
      isReleasedToWait <- true
    | MoveOn | MoveOnButReloadCallers _ ->
      if tracksPointerWrites then pointerWrites.Force() |> ignore else ()
      releaseRecoveryState ()
    | StopAndReload | FailStop _ ->
      releaseRecoveryState ()

  /// Takes back what the building of the function changes as it goes on, as a
  /// worker is about to build it.
  member internal _.PrepareToBuild() =
    isReleased <- false
    isReleasedToWait <- false
    bblFactory.Unpack()

  /// Scans basic blocks starting from the given entry points. By discovering
  /// new basic blocks, existing blocks can be divided into multiple blocks, in
  /// which case this will return a sequence of divided edges created by
  /// discovering new basic blocks.
  member internal this.ScanBBLs entryPoints =
    isReleased <- false
    this.BBLFactory.ScanBBLs entryPoints

  member private _.UpdateDictionary(dict: Dictionary<_, _>, k, v, delta) =
    match dict.TryGetValue k with
    | true, (sum, _) -> dict[k] <- (sum + delta, v)
    | false, _ -> dict[k] <- (delta, v)

  /// Checks if the given address, past where the next function starts, lies in
  /// a part that a compiler split off a function, as its frame starts amid
  /// that of the function: a part may lie past its function, as lld leaves the
  /// parts of an object file right after the functions of the file, and the
  /// function holds it all the same.
  member internal _.IsInPartPast(nextFnAddr: Addr, addr) =
    match hdl.File with
    | :? BinFile.ELFBinFile as elf ->
      addr >= nextFnAddr && elf.IsWithinFragment addr
    | _ ->
      false

  /// Searches for the first overlapping vertex in the CFG by reverse traversing
  /// the vertices. Since there can be many vertices beyond the range of the
  /// current function, we should return the first one (with the smallest
  /// address).
  member private this.FindFunctionOverlap(lst, nextFnAddr, idx, res) =
    let isPast (range: AddrRange) =
      range.Max >= nextFnAddr && not (this.IsInPartPast(nextFnAddr, range.Min))
    if idx = 0 then
#if DEBUG
      (* This is a fatal error when our function identification or noreturn
         analysis failed. *)
      let fnAddr = this.FunctionAddress
      $"{fnAddr:x} overlapped with {nextFnAddr:x}"
      |> System.InvalidOperationException
      |> raise
#else
      None (* Ignore this error in release mode. *)
#endif
    else
      let _, v = (lst: SortedList<_, _ * IVertex<LowUIRBasicBlock>>).Values[idx]
      if isPast v.VData.Internals.Range then
        this.FindFunctionOverlap(lst, nextFnAddr, idx - 1, Some v)
      elif v.VData.Internals.Range.Max >= nextFnAddr then
        this.FindFunctionOverlap(lst, nextFnAddr, idx - 1, res)
      elif Option.isNone res then
        None
      else
        res

  /// Finds the first overlapping vertex in the CFG. We consider two cases: (1)
  /// two vertices share the same address, or (2) a vertex is beyond the range
  /// of the current function. If there's no such overlap, this returns None.
  ///
  /// This function will check for the first case by traversing the vertices in
  /// the ascending order of addresses. This is crucial for the correctness of
  /// the rollback mechanism as we need to figure out which vertex is causing
  /// the overlap. Since we run this function after fully over-approximating the
  /// CFG, we can assume that the first overlapping vertex is the problematic
  /// one.
  ///
  /// We then check the second case by assuming that the current function's
  /// boundary is determined by the next function's address. If there's a vertex
  /// that is located beyond the boundary, we consider it as an overlap.
  ///
  /// This function will return only the first overlapping vertex even though
  /// there may be multiple overlapping vertices.
  member internal this.FindOverlap(nextFnAddrOpt) =
    let vertices = this.CFG.Vertices
    let dict = Dictionary(vertices.Length * 2)
    for v in vertices do
      let vData = v.VData.Internals
      if not vData.IsAbstract && vData.PPoint.Position = 0 then
        let range = v.VData.Internals.Range
        this.UpdateDictionary(dict, range.Min, v, 1)
        this.UpdateDictionary(dict, range.Max + 1UL, v, -1)
      else
        ()
    let lst = SortedList dict
    let enumerator = lst.GetEnumerator()
    let mutable hasOverlap = false
    let mutable overlapVertex = null
    let mutable sum = 0
    while not hasOverlap && enumerator.MoveNext() do
      let (delta, v) = enumerator.Current.Value
      sum <- sum + delta
      if sum > 1 then
        hasOverlap <- true
        overlapVertex <- v
      else
        ()
    if hasOverlap then
      Some overlapVertex
    else
      match nextFnAddrOpt with
      | Some nextFnAddr ->
        this.FindFunctionOverlap(lst, nextFnAddr, lst.Count - 1, None)
      | None ->
        None

  /// Finds the gaps of the function, as GapSearch does, up to where the next
  /// function starts, if any does. The context keeps the search, as gap
  /// analysis goes from one gap to the next.
  member internal this.AnalyzeGap(nextFnAddrOpt) =
    match nextFnAddrOpt with
    | Some nextFnAddr ->
      let search =
        match gapSearch with
        | null -> GapSearch(hdl, entryPoint, bblFactory)
        | search -> search
      let scan addr = Result.isOk (this.ScanBBLs [ addr ])
      let isFragment = this.IsFragmentUnit
      gapSearch <- search
      search.FindGaps(cfg, this.JumpTables, nextFnAddr, isFragment, scan)
    | None ->
      [||]

  /// Finds where the first gap of the function starts that is worth analyzing,
  /// if any, among those that AnalyzeGap finds up to the given end. Only a
  /// function with a jump table has one, as its table may reach code that
  /// nothing else leads to.
  member internal this.TryFindGap(gapEnd) =
    if this.JumpTables.Count = 0 then
      None
    else
      let notes = notesSoFar ()
      let isWorthy (gap: AddrRange) =
        not (notes.GapBlacklist.Contains gap.Min)
        && not (notes.GapsWithoutCode.Contains gap.Min)
      match this.AnalyzeGap gapEnd |> Array.tryFind isWorthy with
      | Some gap ->
        Some gap.Min
      | None ->
        gapSearch <- null
        None

  /// Finds the block that the gap at the given address starts right past, if
  /// a block rather than a jump table does, as GapSearch counts what a block
  /// takes up.
  member internal _.TryFindBlockBeforeGap(gapAddr) =
    let search =
      match gapSearch with
      | null -> GapSearch(hdl, entryPoint, bblFactory)
      | search -> search
    search.TryFindBlockBefore(cfg, gapAddr)

/// Represents a call edge from its callsite address to the callee's address.
/// This is to uniquely identify call edges for abstracted vertices. We create
/// an abstract vertex for each call instruction even though multiple call
/// instructions may target the same callee. The callee address can be None for
/// an indirect call.
and AbsCallEdge = Addr * Addr option

/// Describes the binary location used to refer to an external function.
/// This is a reference location, not necessarily the entry address of code in
/// the external library.
and ExternalFunctionReference =
  /// An executable import trampoline. For ELF binaries this is a PLT entry,
  /// whose address can be the direct target of a call instruction.
  | PLTTrampoline of trampolineAddress: Addr
  /// A non-executable relocation slot. The loader fills this slot with the
  /// external function's address, and an indirect call reads it from the slot.
  | RelocationSlot of slotAddress: Addr
  /// The operand of a direct call or jump, which lies amid code. The loader
  /// has the operand reach the external function, which the binary refers to by
  /// no trampoline.
  | RelocatedOperand of operandAddress: Addr
with
  /// Address in this binary at which the external function is referenced.
  member this.ReferenceAddress =
    match this with
    | PLTTrampoline addr
    | RelocationSlot addr
    | RelocatedOperand addr -> addr

/// Represents the interface for accessing the state of the TaskManager.
and IManagerAccessible<'FnCtx, 'GlCtx> =
  /// Starts building a function at the given address if it is not (being)
  /// built.
  abstract StartBuilding:
       addr: Addr
    -> unit

  /// Notes the instruction set that the function at the given address starts
  /// in, which a call switching instruction sets says. A builder already made
  /// for the function, or an earlier note, wins.
  abstract NoteEntryMode:
       addr: Addr
     * mode: ARM32Mode
    -> unit

  /// Updates the dependency between two functions and returns the current
  /// status of the callee.
  abstract AddDependency:
       caller: Addr
     * callee: Addr
    -> CalleeStatus

  /// Updates the dependency between two functions, of which the caller calls
  /// the callee as its tail, and returns the current status of the callee.
  abstract AddTailCallDependency:
       caller: Addr
     * callee: Addr
    -> CalleeStatus

  /// Updates the dependency of the caller on the fragment at the given entry,
  /// which the caller enters as it leaves its range for code where no
  /// function is known to start, building the fragment on its own if nothing
  /// is built there yet, and returns the current status of what is built
  /// there. The fragment is presumed a function if a jump of the caller shows
  /// that one starts there.
  abstract AddFragmentDependency:
       caller: Addr
     * entry: Addr
     * showsFunction: bool
    -> CalleeStatus

  /// Proves that a function starts where the fragment at the given address
  /// starts, as the fragment calls its own entry, which makes it a function
  /// that builds again as one.
  abstract ProveEntry: addr: Addr -> unit

  /// Gets the status of the function located at `addr`, which tells whether it
  /// has been built, and if so, what its callers need to know about it.
  abstract GetCalleeStatus:
       addr: Addr
    -> CalleeStatus

  /// Checks if a function starts at the given address, as a builder builds
  /// one there: a builder of a fragment builds no function, and one that
  /// failed starts none.
  abstract IsFunctionEntry: addr: Addr -> bool

  /// Checks if a function is known to start at the given address, rather than
  /// presumed to as a jump there shows.
  abstract IsKnownFunctionEntry: addr: Addr -> bool

  /// Checks if a function is known to start at the callee, which a function
  /// other than itself and the one at the caller calls.
  abstract IsCalledByOther: callee: Addr * caller: Addr -> bool

  /// Returns where the fragments start, but those that have retired, within
  /// the range of the builder at the given address, past the address, in
  /// order.
  abstract GetFragmentEntriesWithin: addr: Addr -> Addr[]

  /// Gets the status of an external function, creating its builder if needed.
  abstract GetExternalCalleeStatus:
       reference: ExternalFunctionReference
     * name: string
    -> CalleeStatus

  /// Gets where the closest function past the given address starts, which is
  /// the next function of a function that starts at the address. If there's
  /// no next function, this returns None.
  abstract GetNextFunctionAddress: addr: Addr -> Addr option

  /// Gets where the closest function below the given address starts, which is
  /// the function that code at the address lies amid, as far as the recovery
  /// knows. If there's no function below, this returns None.
  abstract GetPreviousFunctionAddress: addr: Addr -> Addr option

  /// Gets the current user-defined global state of the TaskManager.
  abstract GetGlobalContext: accessor: ('GlCtx -> 'Res) -> 'Res

  /// Updates the user-defined global state of the TaskManager.
  abstract UpdateGlobalContext: updater: ('GlCtx -> 'GlCtx) -> unit

/// Represents what the manager knows about a function that another function
/// refers to. It never hands out the context of the function, which only the
/// thread building that function may touch.
and CalleeStatus =
  /// The function has been built, and this is what its callers need to know.
  | Built of CalleeInfo
  /// The function is still being built.
  | Building
  /// The function failed to be built, or it is not a function at all.
  | Failed
