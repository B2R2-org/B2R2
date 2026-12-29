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

namespace B2R2.MiddleEnd.ControlFlowGraph

open System
open System.Collections.Generic
open System.Collections.Immutable
open System.Runtime.CompilerServices
open System.Threading
open B2R2
open B2R2.FrontEnd.BinLifter
open B2R2.BinIR
open B2R2.BinIR.LowUIR

[<assembly: InternalsVisibleTo("B2R2.MiddleEnd.ControlFlowAnalysis")>]
[<assembly: InternalsVisibleTo("B2R2.MiddleEnd.API.Tests")>]
do ()

/// Packs into a word the counters from which the instructions of a block were
/// first lifted, but the lowest counter of temporaries, which the block keeps
/// apart, so that remembering how to lift a block again costs little.
[<RequireQualifiedAccess>]
module internal PackedCounters =
  /// Packs the given counters, or returns zero if they do not fit: four bits
  /// for how many there are, sixteen for the counter of labels that they
  /// share, and up to eleven increments of the counter of temporaries, of four
  /// bits each, from the last instruction, which the lifter visits first, back
  /// to the first one.
  let pack (counters: LiftingCounters[]) =
    let n = counters.Length
    let labels = counters[0].Labels
    if n > 12 || uint32 labels > 65535u then
      0UL
    else
      let mutable bits = uint64 n ||| (uint64 labels <<< 4)
      let mutable i = n - 1
      while i > 0 && bits <> 0UL do
        let delta = int64 counters[i - 1].TempVars - int64 counters[i].TempVars
        if counters[i].Labels <> labels || delta < 0L || delta > 15L then
          bits <- 0UL
        else
          let shift = 20 + 4 * (n - 1 - i)
          bits <- bits ||| (uint64 delta <<< shift)
        i <- i - 1
      bits

  /// Returns how many counters the given word packs.
  let count (packed: uint64) = int (packed &&& 15UL)

  /// Returns the counters that the given word packs, of which the last one has
  /// the given counter of temporaries.
  let unpack packed baseTemp =
    let n = count packed
    let counters = Array.zeroCreate n
    let labels = int ((packed >>> 4) &&& 0xFFFFUL)
    let mutable temp = baseTemp
    let mutable deltas = packed >>> 20
    for i = n - 1 downto 0 do
      counters[i] <- { TempVars = temp; Labels = labels }
      temp <- temp + int (deltas &&& 15UL)
      deltas <- deltas >>> 4
    counters

  let private appendNumber (bytes: List<byte>) (number: int) =
    let mutable rest = uint32 ((number <<< 1) ^^^ (number >>> 31))
    while rest >= 0x80u do
      bytes.Add(byte (rest ||| 0x80u))
      rest <- rest >>> 7
    bytes.Add(byte rest)

  /// Encodes the given counters, which do not pack into a word, as bytes: how
  /// many there are, and how far each lies past the one of the instruction
  /// after it, from the last one back to the first one, in as many bytes as
  /// each number takes.
  let encode (counters: LiftingCounters[]) =
    let bytes = List<byte>()
    let mutable prev = { TempVars = 0; Labels = 0 }
    appendNumber bytes counters.Length
    for i = counters.Length - 1 downto 0 do
      appendNumber bytes (counters[i].TempVars - prev.TempVars)
      appendNumber bytes (counters[i].Labels - prev.Labels)
      prev <- counters[i]
    bytes.ToArray()

  let private readNumber (bytes: byte[]) (pos: byref<int>) =
    let mutable number = 0u
    let mutable shift = 0
    while bytes[pos] >= 0x80uy do
      number <- number ||| (uint32 (bytes[pos] &&& 0x7Fuy) <<< shift)
      shift <- shift + 7
      pos <- pos + 1
    number <- number ||| (uint32 bytes[pos] <<< shift)
    pos <- pos + 1
    int (number >>> 1) ^^^ -(int (number &&& 1u))

  /// Returns the counters that the given bytes encode.
  let decode (bytes: byte[]) =
    let mutable pos = 0
    let counters = Array.zeroCreate (readNumber bytes &pos)
    let mutable prev = { TempVars = 0; Labels = 0 }
    for i = counters.Length - 1 downto 0 do
      let temps = prev.TempVars + readNumber bytes &pos
      let labels = prev.Labels + readNumber bytes &pos
      prev <- { TempVars = temps; Labels = labels }
      counters[i] <- prev
    counters

/// Tells how a basic block ends, as far as the recovery asks of a block that
/// has released its statements.
[<Struct>]
type internal BlockExit =
  /// The block runs on into what follows it, or ends with a statement that
  /// is no jump to another instruction.
  | RunsOn
  /// The block always jumps to the given address, and neither calls a function
  /// nor returns by the jump.
  | JumpsTo of target: Addr
  /// The block jumps to where no number tells, and neither calls a function
  /// nor returns by the jump.
  | JumpsSomewhere
  /// The block jumps on a condition.
  | JumpsOnCondition
  /// The block ends with any other jump, such as a call or a return.
  | Leaves

  override this.ToString() =
    match this with
    | RunsOn -> nameof RunsOn
    | JumpsTo target -> $"{nameof JumpsTo}({target:x})"
    | JumpsSomewhere -> nameof JumpsSomewhere
    | JumpsOnCondition -> nameof JumpsOnCondition
    | Leaves -> nameof Leaves

/// Represents the kinds of block exits as a block remembers them once it has
/// released its statements, telling apart the jumps to targets near enough to
/// tell by an offset.
type private ExitKind =
  | Unknown = 0uy
  | RunsOn = 1uy
  | JumpsNear = 2uy
  | JumpsFar = 3uy
  | JumpsSomewhere = 4uy
  | JumpsOnCondition = 5uy
  | Leaves = 6uy

/// Represents what a regular basic block holds of its code for now.
type private BlockBody =
  /// Its statements, its instructions, and where it starts, which the building
  /// of a function asks for all the time.
  | Held of CompactIR * IInstruction[] * ProgramPoint
  /// The registers that its statements write, and its terminator, as its
  /// builder waits.
  | Waiting of RegisterID[] * Stmt
  /// The same along with its instructions, which do not parse again.
  | WaitingWith of RegisterID[] * Stmt * IInstruction[]
  /// Its instructions alone, which do not parse again.
  | Kept of IInstruction[]
  /// Nothing, as its instructions parse and lift again.
  | Released

/// Maps each label that a basic block jumps to within an instruction to where
/// it is.
type private LabelMap = ImmutableDictionary<Label, ProgramPoint>

/// Represents what only few regular basic blocks have to remember.
type private BlockExtra =
  { /// Program points of the labels that the block jumps to.
    Labels: LabelMap
    /// The jump table entry that dominates the block.
    JumpTableEntry: (Addr * int) option
    /// The counters from which the instructions were first lifted, encoded, if
    /// they do not pack.
    Counters: byte[] | null
    /// Where the block jumps, if it lies too far to tell by an offset.
    FarTarget: Addr
    /// How far the block starts past the address that its lifted instructions
    /// record as that of their block, as a part of an instruction does.
    LeaderOffset: int }

[<AutoOpen>]
module private LowUIRBasicBlock =
  let noExtra =
    { Labels = ImmutableDictionary.Empty
      JumpTableEntry = None
      Counters = null
      FarTarget = 0UL
      LeaderOffset = 0 }

  let offsetOfLast (pp: ProgramPoint) (instrs: IInstruction[]) =
    if instrs.Length = 0 then 0u
    else uint32 (instrs[instrs.Length - 1].Address - pp.Address)

  let lengthOfLast (instrs: IInstruction[]) =
    if instrs.Length = 0 then 0u else instrs[instrs.Length - 1].Length

  let isTerminatingStmt stmt =
    match stmt with
    | Jmp _ | CJmp _ | InterJmp _ | InterCJmp _
    | SideEffect(Effect = SysCall)
    | SideEffect(Effect = Terminate)
    | SideEffect(Effect = UndefinedInstruction)
    | SideEffect(Effect = Breakpoint)
    | SideEffect(Effect = Interrupt _) -> true
    | _ -> false

  let pickTerminator (stmts: ReadOnlySpan<Stmt>) =
    let mutable found = -1
    let mutable i = 0
    while i < stmts.Length && found <> -2 do
      if isTerminatingStmt stmts[i] then
        found <- if found < 0 then i else -2
      else
        ()
      i <- i + 1
    if found >= 0 then stmts[found] else stmts[stmts.Length - 1]

  let findTerminator (ir: CompactIR) =
    let stmts = ir.GetStatements(ir.InstructionCount - 1)
    pickTerminator (stmts.Slice(max 0 (stmts.Length - 2)))

  let toExit terminator =
    match terminator with
    | InterJmp(Target = Num(Value = n); Kind = InterJmpKind.Base)
      when n.Length <= 64<rt> -> JumpsTo(n.ToUInt64())
    | InterJmp(Kind = InterJmpKind.Base) -> JumpsSomewhere
    | InterJmp _ -> Leaves
    | InterCJmp _ -> JumpsOnCondition
    | _ -> RunsOn

  let isSemanticallyNop (stmts: ReadOnlySpan<Stmt>) =
    let mutable nop = true
    let mutable i = 0
    while nop && i < stmts.Length do
      match stmts[i] with
      | ISMark _ | IEMark _ -> ()
      | Put(Dst = d; Src = s) when d = s -> ()
      | _ -> nop <- false
      i <- i + 1
    nop

  let collectWrites (written: HashSet<RegisterID>) stmt =
    match stmt with
    | Put(Dst = Var(RegisterID = rid)) -> written.Add rid |> ignore
    | _ -> ()

  let visualizeStmt (stmt: Stmt) =
    [| { AsmWordKind = AsmWordKind.String
         AsmWordValue = PrettyPrinter.ToString stmt } |]

/// Represents a basic block of an IR-level CFG.
[<AbstractClass>]
type LowUIRBasicBlock internal() =
  /// Whether the recovery has gone on from the block since the CFG took it in.
  let mutable isVisited = false

  /// Returns the compact snapshot, restoring released statements if needed.
  member this.IR =
    match this with
    | :? RegularBlock as block -> block.GetIR()
    | _ -> CompactIR.Empty

  /// Returns the `ILowUIRBasicBlock` interface to access the internal
  /// representation of the basic block.
  member inline this.Internals with get() = this :> ILowUIRBasicBlock

  /// Gets the intra-instruction label information, which is a mapping from a
  /// label to the corresponding program point.
  member this.LabelMap
    with get(): ImmutableDictionary<Label, ProgramPoint> =
      match this with
      | :? RegularBlock as block -> block.Extra.Labels
      | _ -> ImmutableDictionary.Empty

  /// Tells whether the block holds the statements of its instructions now. A
  /// block that has released them lifts its instructions again once they are
  /// asked for.
  member this.HoldsStatements =
    match this with
    | :? RegularBlock as block -> block.HoldsBody
    | _ -> true

  /// Tells whether the recovery has gone on from the block since the CFG took
  /// it in, so that it does so once for each vertex.
  member internal _.IsVisited with get() = isVisited and set v = isVisited <- v

  /// Tells how the block ends, which a block remembers once it has released
  /// its statements, as the recovery asks every block of every function.
  member internal this.Exit =
    match this with
    | :? RegularBlock as block -> block.GetExit()
    | _ -> toExit this.Internals.Terminator

  /// Gets or sets the dominating jump table entry (tbl address and index),
  /// which is a jump table entry that dominates this basic block. In other
  /// words, this basic block is dominated by the indirect jump instruction
  /// that uses this jump table entry. This property is None if there's no
  /// such dominating jump table entry.
  abstract DominatingJumpTableEntry: (Addr * int) option with get, set

  static member internal FromIR(pp: ProgramPoint,
                                originals,
                                ir: CompactIR,
                                labels,
                                addr,
                                replayer,
                                counters): LowUIRBasicBlock =
    RegularBlock(pp, originals, ir, labels, addr, replayer, counters)

  /// Creates a regular basic block out of the given lifted instructions.
  static member CreateRegular(liftedInss, pp) =
    LowUIRBasicBlock.CreateRegular(liftedInss,
                                   pp,
                                   ImmutableDictionary.Empty)

  /// Creates a regular basic block out of the given lifted instructions
  /// and intra-instruction label map.
  static member CreateRegular(liftedInss, pp, lblMap): LowUIRBasicBlock =
    let arr: LiftedInstruction[] = liftedInss
    let ir = CompactIR.OfArrays(Array.map _.Stmts arr)
    let originals = arr |> Array.map _.Original
    let addr = (pp: ProgramPoint).Address
    RegularBlock(pp, originals, ir, lblMap, addr, null, [||])

  /// Creates a regular basic block out of the given lifted instructions and
  /// intra-instruction label map, which can release their statements, as the
  /// given replayer lifts them again from the given counters, from which each
  /// instruction was first lifted.
  static member CreateRegular(liftedInss, pp, lblMap, replayer, counters) =
    let arr: LiftedInstruction[] = liftedInss
    LowUIRBasicBlock.FromIR(pp,
                            arr |> Array.map _.Original,
                            CompactIR.OfArrays(Array.map _.Stmts arr),
                            lblMap,
                            arr[0].BBLAddr,
                            replayer,
                            counters)

  /// Creates an abstract basic block located at the given program point.
  static member CreateAbstract(pp, summary): LowUIRBasicBlock =
    AbstractBlock(pp, summary)

  /// Tests instruction boundaries without reparsing an entire block for
  /// addresses outside it or for the two known instruction starts.
  member this.ContainsInstructionAddress addr =
    match this with
    | :? RegularBlock as block ->
      let lastAddress = block.LastAddress
      let start = block.StartAddress
      if addr < start || addr > lastAddress then false
      elif addr = start || addr = lastAddress then true
      else block.GetInstructions() |> Array.exists (_.Address >> (=) addr)
    | _ ->
      false

  member this.IterStatements(action) = this.IR.Iter action

  /// Pairs statements with their program points without expanding the IR.
  member this.GetStatementRows() =
    match this with
    | :? RegularBlock as block -> block.GetStatementRows()
    | _ -> [||]

  /// Collects the explicit register destinations, including those of
  /// an abstract block's summary. Alias handling belongs to the caller.
  member internal this.CollectWrittenRegisters(written: HashSet<RegisterID>) =
    match this with
    | :? RegularBlock as block ->
      block.CollectWrittenRegisters written
    | _ ->
      this.Internals.AbstractContent.HeldStatements
      |> Array.iter (collectWrites written)

  member internal this.ReleaseWhileWaiting(scratch: HashSet<RegisterID>) =
    match this with
    | :? RegularBlock as block -> block.Release scratch
    | _ -> ()

  /// Drops the body and any temporary write summary, keeping how it ends.
  member this.ReleaseStatements() =
    match this with
    | :? RegularBlock as block -> block.Release null
    | _ -> ()

  /// Cuts the basic block at the given address and returns the two new basic
  /// blocks. This function does not modify the original basic block. We
  /// assume that the given address is within the range of the basic block.
  /// Otherwise, this function will raise an exception.
  member this.Cut(cutPoint: Addr): LowUIRBasicBlock * LowUIRBasicBlock =
    match this with
    | :? RegularBlock as block ->
      assert ((this :> IAddressable).Range.IsIncluding cutPoint)
      block.CutAt cutPoint
    | _ ->
      raise AbstractBlockAccessException

  override this.ToString() =
    $"{nameof LowUIRBasicBlock}({this.Internals.PPoint})"

  interface ILowUIRBasicBlock with
    member this.PPoint with get() =
      match this with
      | :? RegularBlock as block -> block.GetPoint()
      | _ -> (this :?> AbstractBlock).Point

    member this.Range with get() =
      match this with
      | :? RegularBlock as block -> block.Range
      | _ -> AddrRange.singleton this.Internals.PPoint.Address

    member this.IsAbstract with get() =
      match this with
      | :? AbstractBlock -> true
      | _ -> false

    member this.AbstractContent with get() =
      match this with
      | :? AbstractBlock as block -> block.Summary
      | _ -> raise AbstractBlockAccessException

    member this.LiftedInstructions with get() =
      match this with
      | :? RegularBlock as block -> block.GetLiftedInstructions()
      | _ -> [||]

    member this.StartsWithNop with get() =
      isSemanticallyNop (this.IR.GetStatements(0))

    member this.Terminator with get() =
      match this with
      | :? AbstractBlock as block ->
        let rundown = block.Summary.Rundown
        assert (not (Array.isEmpty rundown))
        pickTerminator (ReadOnlySpan(rundown))
      | _ ->
        (this :?> RegularBlock).GetTerminator()

    member this.Instructions with get() =
      match this with
      | :? RegularBlock as block -> Array.copy (block.GetInstructions())
      | _ -> [||]

    member this.LastInstruction with get() =
      match this with
      | :? RegularBlock as block -> block.GetLastInstruction()
      | _ -> raise AbstractBlockAccessException

    member this.Disassemblies with get() =
      this.Internals.Instructions |> Array.map _.Disasm()

    member this.BlockAddress with get() =
      match this with
      | :? RegularBlock as block -> block.StartAddress
      | _ -> this.Internals.PPoint.Address

    member this.LineAddrRanges with get() =
      this.Internals.Instructions
      |> Array.map (fun ins ->
        AddrRange.create ins.Address (ins.Address + uint64 ins.Length - 1UL))

    member this.Visualize() =
      this.IR.Statements.ToArray() |> Array.map visualizeStmt

/// Represents a basic block containing a sequence of lifted LowUIR
/// statements.
and ILowUIRBasicBlock =
  inherit IAddressable
  inherit IAbstractable<LowUIR.Stmt>
  inherit ILowUIRAccessible
  inherit IInstructionAccessible
  inherit IVisualizable

/// Represents a basic block that stands for a function in a CFG. A big binary
/// has one for every call, so it holds nothing that only a block with code
/// needs.
and [<Sealed>] private AbstractBlock(pp: ProgramPoint,
                                     summary: FunctionSummary<Stmt>) =
  inherit LowUIRBasicBlock()

  let mutable jumpTableEntry: (Addr * int) option = None

  member _.Point with get() = pp

  member _.Summary with get(): FunctionSummary<Stmt> = summary

  override _.DominatingJumpTableEntry
    with get() = jumpTableEntry
     and set v = jumpTableEntry <- v

/// Represents a basic block with code. Nearly all of the blocks of a big
/// binary belong to functions that are done, so the block packs what it takes
/// to parse and to lift its instructions again, and remembers no more of them
/// than how it ends once it has released them, making even its program point
/// anew for whoever asks.
and [<Sealed>] private RegularBlock(pp: ProgramPoint,
                                    originals: IInstruction[],
                                    ir: CompactIR,
                                    labels: LabelMap,
                                    leader: Addr,
                                    replayer: ILiftingReplayable | null,
                                    counters: LiftingCounters[]) =
  inherit LowUIRBasicBlock()

  let start = pp.Address

  let position = pp.Position

  (* Where the last instruction lies tells the range of the block without its
     instructions. *)
  let lastOffset = offsetOfLast pp originals

  let lastLength = lengthOfLast originals

  /// Number of statements of the last instruction that the block holds.
  let tailLength =
    if ir.InstructionCount = 0 then 0
    else ir.GetStatements(ir.InstructionCount - 1).Length

  (* A block whose last instruction has more statements than fit in the number
     that it remembers holds them for good. *)
  let replayer = if tailLength > int UInt16.MaxValue then null else replayer

  let tailLength = uint16 tailLength

  /// The counters from which the instructions were first lifted, packed but
  /// the lowest counter of temporaries, or zero if they do not pack.
  let packedCounters =
    if isNull replayer then 0UL else PackedCounters.pack counters

  let baseTemp =
    if isNull replayer then 0 else counters[counters.Length - 1].TempVars

  let mutable extra =
    let isPacked = isNull replayer || packedCounters <> 0UL
    if isPacked && labels.IsEmpty && leader = pp.Address then
      noExtra
    else
      { noExtra with
          Labels = labels
          LeaderOffset = Checked.int32 (int64 (pp.Address - leader))
          Counters = if isPacked then null else PackedCounters.encode counters }

  let mutable body = Held(ir, originals, pp)

  /// How the block ends, once it has released its statements.
  let mutable exitKind = ExitKind.Unknown

  /// Where the block jumps to, from where it starts, if exitKind tells so.
  let mutable jumpOffset = 0

  let getCounters () =
    match extra.Counters with
    | null -> PackedCounters.unpack packedCounters baseTemp
    | bytes -> PackedCounters.decode bytes

  /// Notes how the block ends, given its terminator.
  let noteExit terminator =
    match toExit terminator with
    | JumpsTo target ->
      let offset = int64 (target - start)
      jumpOffset <- int32 offset
      if int64 jumpOffset = offset then
        exitKind <- ExitKind.JumpsNear
      else
        extra <- { extra with FarTarget = target }
        exitKind <- ExitKind.JumpsFar
    | RunsOn ->
      exitKind <- ExitKind.RunsOn
    | JumpsSomewhere ->
      exitKind <- ExitKind.JumpsSomewhere
    | JumpsOnCondition ->
      exitKind <- ExitKind.JumpsOnCondition
    | Leaves ->
      exitKind <- ExitKind.Leaves

  (* Only a suspended builder needs the summary. Reuse the same scratch
     set across its blocks and drop the summary when recovery finishes. *)
  let summarize (scratch: HashSet<RegisterID> | null) (ir: CompactIR) instrs =
    let canReparse = (nonNull replayer).CanReparse
    match scratch with
    | null when canReparse ->
      Released
    | null ->
      Kept instrs
    | written ->
      written.Clear()
      ir.Iter(collectWrites written)
      let regs = Seq.toArray written
      if canReparse then Waiting(regs, findTerminator ir)
      else WaitingWith(regs, findTerminator ir, instrs)

  /// Gets the address where the block starts.
  member _.StartAddress with get(): Addr = start

  /// Gets the address of the last instruction.
  member _.LastAddress with get(): Addr = start + uint64 lastOffset

  /// Gets the address that the lifted instructions record as that of their
  /// block.
  member _.LeaderAddress
    with get(): Addr = start - uint64 (int64 extra.LeaderOffset)

  /// Gets the range of the addresses that the instructions take up.
  member this.Range
    with get(): AddrRange =
      if lastLength = 0u then AddrRange.singleton start
      else AddrRange.create start (this.LastAddress + uint64 lastLength - 1UL)

  /// Gets what only few blocks have to remember.
  member _.Extra with get(): BlockExtra = extra

  /// Tells whether the block holds its statements now.
  member _.HoldsBody with get(): bool = (Volatile.Read &body).IsHeld

  override _.DominatingJumpTableEntry
    with get() = extra.JumpTableEntry
     and set v =
       if extra.JumpTableEntry = v then ()
       else extra <- { extra with JumpTableEntry = v }

  /// Returns where the block starts.
  member _.GetPoint(): ProgramPoint =
    match Volatile.Read &body with
    | Held(_, _, pp) -> pp
    | _ -> ProgramPoint(start, position)

  /// Returns the instructions, parsing them again if the block let them go.
  member _.GetInstructions(): IInstruction[] =
    match Volatile.Read &body with
    | Held(_, instrs, _) | WaitingWith(_, _, instrs) | Kept instrs ->
      instrs
    | Waiting _ | Released ->
      let count = (getCounters ()).Length
      (nonNull replayer).Reparse(start, count)

  /// Returns the last instruction, parsing it again if the block let it go.
  member this.GetLastInstruction(): IInstruction =
    match Volatile.Read &body with
    | Held(_, instrs, _) | WaitingWith(_, _, instrs) | Kept instrs ->
      instrs[instrs.Length - 1]
    | Waiting _ | Released ->
      (nonNull replayer).Reparse(this.LastAddress, 1)[0]

  /// Lifts the given instructions of the block again.
  member _.Replay(instrs: IInstruction[]): CompactIR =
    let rows = (nonNull replayer).Replay(instrs, getCounters ())
    let last = rows.Length - 1
    rows
    |> Array.mapi (fun i stmts ->
      let lo = if i = 0 then position else 0
      let count = if i = last then int tailLength else stmts.Length - lo
      if lo = 0 && count = stmts.Length then stmts
      else Array.sub stmts lo count)
    |> CompactIR.OfArrays

  /// Returns the statements along with the instructions, which the block holds
  /// from then on.
  member this.GetHeld(): struct (CompactIR * IInstruction[]) =
    match Volatile.Read &body with
    | Held(ir, instrs, _) ->
      struct (ir, instrs)
    | _ ->
      let instrs = this.GetInstructions()
      let ir = this.Replay instrs
      Volatile.Write(&body, Held(ir, instrs, ProgramPoint(start, position)))
      struct (ir, instrs)

  /// Returns the statements, which the block holds from then on.
  member this.GetIR(): CompactIR =
    let struct (ir, _) = this.GetHeld()
    ir

  /// Returns the terminator of the block. A block that has released its
  /// statements lifts them again for it, but holds none of them.
  member this.GetTerminator(): Stmt =
    match Volatile.Read &body with
    | Held(ir, _, _) -> findTerminator ir
    | Waiting(_, terminator) | WaitingWith(_, terminator, _) -> terminator
    | Kept _ | Released -> findTerminator (this.Replay(this.GetInstructions()))

  /// Tells how the block ends.
  member _.GetExit(): BlockExit =
    match Volatile.Read &body with
    | Held(ir, _, _) ->
      toExit (findTerminator ir)
    | Waiting(_, terminator) | WaitingWith(_, terminator, _) ->
      toExit terminator
    | Kept _ | Released ->
      match exitKind with
      | ExitKind.JumpsNear -> JumpsTo(start + uint64 (int64 jumpOffset))
      | ExitKind.JumpsFar -> JumpsTo extra.FarTarget
      | ExitKind.JumpsSomewhere -> JumpsSomewhere
      | ExitKind.JumpsOnCondition -> JumpsOnCondition
      | ExitKind.Leaves -> Leaves
      | _ -> RunsOn

  /// Pairs the statements with their program points.
  member this.GetStatementRows(): (Stmt * ProgramPoint)[] =
    let struct (ir, instrs) = this.GetHeld()
    let rows = Array.zeroCreate ir.StatementCount
    let mutable pos = 0
    for i = 0 to ir.InstructionCount - 1 do
      let addr = instrs[i].Address
      let stmts = ir.GetStatements(i)
      for j = 0 to stmts.Length - 1 do
        rows[pos] <- stmts[j], ProgramPoint(addr, position + j)
        pos <- pos + 1
    rows

  /// Returns the instructions, each with its statements.
  member this.GetLiftedInstructions(): LiftedInstruction[] =
    let struct (ir, instrs) = this.GetHeld()
    instrs
    |> Array.mapi (fun i ins ->
      { Original = ins
        Stmts = ir.GetStatements(i).ToArray()
        BBLAddr = this.LeaderAddress })

  /// Collects the registers that the statements write.
  member this.CollectWrittenRegisters(written: HashSet<RegisterID>) =
    match Volatile.Read &body with
    | Waiting(regs, _) | WaitingWith(regs, _, _) -> written.UnionWith regs
    | _ -> this.GetIR().Iter(collectWrites written)

  /// Releases the statements, along with the instructions if they parse again,
  /// but for a summary of them if a set to collect one in is given.
  member this.Release(scratch: HashSet<RegisterID> | null) =
    match Volatile.Read &body with
    | Held _ when isNull replayer ->
      ()
    | Held(ir, instrs, _) ->
#if DEBUG
      this.AssertReplayable(ir, instrs)
#endif
      noteExit (findTerminator ir)
      Volatile.Write(&body, summarize scratch ir instrs)
    | WaitingWith(_, _, instrs) when isNull scratch ->
      Volatile.Write(&body, Kept instrs)
    | Waiting _ when isNull scratch ->
      Volatile.Write(&body, Released)
    | _ ->
      ()

#if DEBUG
  /// Checks that parsing and lifting the instructions of the block again gives
  /// what it holds, which releasing them counts on.
  member this.AssertReplayable(ir: CompactIR, instrs) =
    let describe (ins: IInstruction) = ins.Address, ins.Length, ins.Disasm()
    let replayer = nonNull replayer
    let parsed =
      if not replayer.CanReparse then instrs
      else replayer.Reparse(start, instrs.Length)
    let again = this.Replay parsed
    assert (Array.map describe instrs = Array.map describe parsed)
    assert (ir.InstructionCount = again.InstructionCount)
    for i = 0 to ir.InstructionCount - 1 do
      assert (ir.GetStatements(i).ToArray() = again.GetStatements(i).ToArray())
#endif

  /// Makes the part of the block from the first to the last of the given
  /// instructions, which starts at the given program point.
  member this.CutPart(point: ProgramPoint, first, last, labels) =
    let struct (ir, instrs) = this.GetHeld()
    let body = ir.Slice(first, 0, last, ir.GetStatements(last).Length)
    let leader = if first = 0 then this.LeaderAddress else point.Address
    let counters =
      if isNull replayer then [||] else (getCounters ())[first..last]
    RegularBlock(point,
                 instrs[first..last],
                 body,
                 labels,
                 leader,
                 replayer,
                 counters)

  /// Cuts the block at the given address into two.
  member this.CutAt(cutPoint: Addr): LowUIRBasicBlock * LowUIRBasicBlock =
    let instrs = this.GetInstructions()
    let split = instrs |> Array.findIndex (fun ins -> ins.Address >= cutPoint)
    let last = instrs.Length - 1
    (* Only the latter block contains the original terminator. *)
    let empty = ImmutableDictionary.Empty
    let former = this.CutPart(this.GetPoint(), 0, split - 1, empty)
    let point = ProgramPoint(cutPoint, 0)
    former, this.CutPart(point, split, last, extra.Labels)
