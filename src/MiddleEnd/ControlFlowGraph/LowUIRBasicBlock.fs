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

/// Keeps the initial lifting counters and the last instruction's slice.
/// The first instruction starts at the block's program point position.
type internal Replay =
  { /// Lifter that lifts the instructions again.
    Replayer: ILiftingReplayable
    /// The lifter visits instructions in reverse order. Store the first
    /// counter it sees and the increments to reach the remaining counters.
    BaseTemp: int
    Packed: uint64
    Wide: LiftingCounters[] | null
    /// Number of statements of the last instruction that the block holds.
    TailLength: int
    /// Address that the lifted instructions record as that of their block.
    BBLAddr: Addr }

  member this.Count =
    match this.Wide with
    | null -> int (this.Packed &&& 15UL)
    | counters -> counters.Length

  member this.Counters =
    match this.Wide with
    | null ->
      let n = this.Count
      let counters = Array.zeroCreate n
      let labels = int ((this.Packed >>> 4) &&& 0xFFFFUL)
      let mutable temp = this.BaseTemp
      let mutable deltas = this.Packed >>> 20
      for i = n - 1 downto 0 do
        counters[i] <- { TempVars = temp; Labels = labels }
        temp <- temp + int (deltas &&& 15UL)
        deltas <- deltas >>> 4
      counters
    | counters ->
      counters

  /// Four bits for count, sixteen for a common label counter, and up to
  /// eleven four-bit increments. Keep the full array on any mismatch.
  static member private Pack(counters: LiftingCounters[]) =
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

  /// Creates the replay of the block at the given program point that holds
  /// the given lifted instructions, first lifted from the given counters.
  static member Create(addr, tailLength, replayer, counters) =
    let bits = Replay.Pack counters
    { Replayer = replayer
      BaseTemp = counters[counters.Length - 1].TempVars
      Packed = bits
      Wide = if bits = 0UL then counters else null
      TailLength = tailLength
      BBLAddr = addr }

type private BlockIR =
  | Held of CompactIR
  | Waiting of RegisterID[]
  | Released

/// Represents a basic block of an IR-level CFG.
type LowUIRBasicBlock
  private(pp: ProgramPoint,
          summary: FunctionSummary<Stmt> option,
          originals: IInstruction[],
          body,
          lblMap,
          replay: Replay voption) =
  /// Dominating jump table.
  let mutable domJT = None

  /// Instructions of the block, or null once it releases them along with
  /// their statements, which it does when its replayer parses them again.
  let mutable instrs: IInstruction[] | null = originals

  (* Range queries need only the last instruction's address and length.
     Neither field keeps the decoded instruction alive after release. *)
  let lastAddress =
    if Array.isEmpty originals then 0UL
    else originals[originals.Length - 1].Address

  let lastLength =
    if Array.isEmpty originals then 0u
    else originals[originals.Length - 1].Length

  let mutable lifted = Held body

  /// Terminator of the block, which it keeps once it releases the statements,
  /// as the recovery asks every block of every function for it.
  let mutable terminator: Stmt | null = null

  let getInstrs () =
    match Volatile.Read &instrs with
    | null ->
      let r = ValueOption.get replay
      r.Replayer.Reparse(pp.Address, r.Count)
    | arr ->
      arr

  let replayStatements (r: Replay) instructions =
    let rows = r.Replayer.Replay(instructions, r.Counters)
    let last = rows.Length - 1
    let sliced =
      rows
      |> Array.mapi (fun i stmts ->
        let lo = if i = 0 then pp.Position else 0
        let count = if i = last then r.TailLength else stmts.Length - lo
        if lo = 0 && count = stmts.Length then stmts
        else Array.sub stmts lo count)
    CompactIR.OfArrays sliced

  let getIR () =
    match Volatile.Read &lifted with
    | Waiting _ | Released ->
      let instructions = getInstrs ()
      let ir = replayStatements (ValueOption.get replay) instructions
      Volatile.Write(&instrs, instructions)
      Volatile.Write(&lifted, Held ir)
      ir
    | Held ir ->
      ir

#if DEBUG
  let assertReplayable (ir: CompactIR) =
    let again = replayStatements (ValueOption.get replay) (getInstrs ())
    assert (ir.InstructionCount = again.InstructionCount)
    for i = 0 to ir.InstructionCount - 1 do
      assert (ir.GetStatements(i).ToArray() = again.GetStatements(i).ToArray())

  /// Checks that parsing the given instructions of the block again gives the
  /// same instructions, which releasing them counts on.
  let assertReparsable (r: Replay) (arr: IInstruction[]) =
    let describe (ins: IInstruction) = ins.Address, ins.Length, ins.Disasm()
    let again = r.Replayer.Reparse(pp.Address, arr.Length)
    assert (Array.map describe arr = Array.map describe again)
#endif

  /// Releases the instructions when the replayer can parse them again.
  let releaseInstructions (r: Replay) =
    match Volatile.Read &instrs with
    | null ->
      ()
    | arr when r.Replayer.CanReparse ->
#if DEBUG
      assertReparsable r arr
#endif
      Volatile.Write(&instrs, null)
    | _ ->
      ()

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

  let tailTerminator (stmts: ReadOnlySpan<Stmt>) =
    pickTerminator (stmts.Slice(max 0 (stmts.Length - 2)))

  let terminatorOf ir =
    match ir with
    | Waiting _ | Released -> nonNull terminator
    | Held ir -> tailTerminator (ir.GetStatements(ir.InstructionCount - 1))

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

  (* Only a suspended builder needs the summary. Reuse the same scratch
     set across its blocks and drop the summary when recovery finishes. *)
  let release (scratch: HashSet<RegisterID> | null) =
    match replay with
    | ValueNone ->
      ()
    | ValueSome r ->
      match Volatile.Read &lifted with
      | Held ir as snapshot ->
#if DEBUG
        assertReplayable ir
#endif
        terminator <- terminatorOf snapshot
        let next =
          match scratch with
          | null ->
            Released
          | written ->
            written.Clear()
            ir.Iter(collectWrites written)
            Waiting(Seq.toArray written)
        Volatile.Write(&lifted, next)
      | Waiting _ when isNull scratch ->
        Volatile.Write(&lifted, Released)
      | _ ->
        ()
      releaseInstructions r

  internal new(pp, summary, arr: LiftedInstruction[], lblMap, replay) =
    let originals = arr |> Array.map _.Original
    let ir = CompactIR.OfArrays(Array.map _.Stmts arr)
    LowUIRBasicBlock(pp, summary, originals, ir, lblMap, replay)

  /// Returns the compact snapshot, restoring released statements if needed.
  member _.IR = getIR ()

  /// Returns the `ILowUIRBasicBlock` interface to access the internal
  /// representation of the basic block.
  member inline this.Internals with get() = this :> ILowUIRBasicBlock

  /// Gets the intra-instruction label information, which is a mapping from a
  /// label to the corresponding program point.
  member _.LabelMap
    with get(): ImmutableDictionary<Label, ProgramPoint> = lblMap

  /// Gets or sets the dominating jump table entry (tbl address and index),
  /// which is a jump table entry that dominates this basic block. In other
  /// words, this basic block is dominated by the indirect jump instruction
  /// that uses this jump table entry. This property is None if there's no
  /// such dominating jump table entry.
  member _.DominatingJumpTableEntry
    with get(): (Addr * int) option = domJT
     and set(v) = domJT <- v

  /// Tells whether the block holds the statements of its instructions now. A
  /// block that has released them lifts its instructions again once they are
  /// asked for.
  member _.HoldsStatements =
    match Volatile.Read &lifted with
    | Held _ -> true
    | Waiting _ | Released -> false

  static member internal FromIR(pp: ProgramPoint,
                                originals,
                                ir: CompactIR,
                                labels,
                                addr,
                                replayer,
                                counters) =
    let tail = ir.GetStatements(ir.InstructionCount - 1).Length
    let replay = Replay.Create(addr, tail, replayer, counters)
    LowUIRBasicBlock(pp, None, originals, ir, labels, ValueSome replay)

  /// Creates a regular basic block out of the given lifted instructions.
  static member CreateRegular(liftedInss, pp) =
    LowUIRBasicBlock(pp, None, liftedInss, ImmutableDictionary.Empty, ValueNone)

  /// Creates a regular basic block out of the given lifted instructions
  /// and intra-instruction label map.
  static member CreateRegular(liftedInss, pp, lblMap) =
    LowUIRBasicBlock(pp, None, liftedInss, lblMap, ValueNone)

  /// Creates a regular basic block out of the given lifted instructions and
  /// intra-instruction label map, which can release their statements, as the
  /// given replayer lifts them again from the given counters, from which each
  /// instruction was first lifted.
  static member CreateRegular(liftedInss, pp, lblMap, replayer, counters) =
    let arr: LiftedInstruction[] = liftedInss
    let tail = arr[arr.Length - 1].Stmts.Length
    let replay =
      Replay.Create(arr[0].BBLAddr,
                    tail,
                    replayer,
                    counters)
    LowUIRBasicBlock(pp, None, liftedInss, lblMap, ValueSome replay)

  /// Creates an abstract basic block located at the given program point.
  static member CreateAbstract(pp, summary) =
    let empty = ImmutableDictionary.Empty
    LowUIRBasicBlock(pp, Some summary, [||], empty, ValueNone)

  /// Tests instruction boundaries without reparsing an entire block for
  /// addresses outside it or for the two known instruction starts.
  member _.ContainsInstructionAddress addr =
    if Option.isSome summary || addr < pp.Address || addr > lastAddress then
      false
    elif addr = pp.Address || addr = lastAddress then
      true
    else
      getInstrs () |> Array.exists (fun ins -> ins.Address = addr)

  member _.IterStatements(action) = (getIR ()).Iter action

  /// Pairs statements with their program points without expanding the IR.
  member _.GetStatementRows() =
    let ir = getIR ()
    let instructions = getInstrs ()
    let rows = Array.zeroCreate ir.StatementCount
    let mutable pos = 0
    for i = 0 to ir.InstructionCount - 1 do
      let addr = instructions[i].Address
      let stmts = ir.GetStatements(i)
      for j = 0 to stmts.Length - 1 do
        rows[pos] <- stmts[j], ProgramPoint(addr, pp.Position + j)
        pos <- pos + 1
    rows

  /// Collects the explicit register destinations, including those of
  /// an abstract block's summary. Alias handling belongs to the caller.
  member internal _.CollectWrittenRegisters(written: HashSet<RegisterID>) =
    match summary with
    | Some contents ->
      Array.iter (collectWrites written) contents.Rundown
    | None ->
      match Volatile.Read &lifted with
      | Waiting regs -> written.UnionWith regs
      | _ -> (getIR ()).Iter(collectWrites written)

  member internal _.ReleaseWhileWaiting(scratch: HashSet<RegisterID>) =
    release scratch

  /// Drops the body and any temporary write summary, keeping the terminator.
  member _.ReleaseStatements() = release null

  /// Cuts the basic block at the given address and returns the two new basic
  /// blocks. This function does not modify the original basic block. We
  /// assume that the given address is within the range of the basic block.
  /// Otherwise, this function will raise an exception.
  member this.Cut(cutPoint: Addr) =
    if Option.isNone summary then
      assert ((this :> IAddressable).Range.IsIncluding cutPoint)
      let ir = getIR ()
      let ins = getInstrs ()
      let split = Array.findIndex (fun (i: IInstruction) ->
        i.Address >= cutPoint) ins
      let counters =
        match replay with
        | ValueSome r -> r.Counters
        | ValueNone -> Array.empty
      let part (point: ProgramPoint) first last labels =
        let take = ir.GetStatements(last).Length
        let slice = ir.Slice(first, 0, last, take)
        let originals = ins[first..last]
        match replay with
        | ValueSome r ->
          let addr = if first = 0 then r.BBLAddr else cutPoint
          LowUIRBasicBlock.FromIR(point,
                                  originals,
                                  slice,
                                  labels,
                                  addr,
                                  r.Replayer,
                                  counters[first..last])
        | ValueNone ->
          LowUIRBasicBlock(point, None, originals, slice, labels, ValueNone)
      (* Only the latter block contains the original terminator. *)
      let left = part pp 0 (split - 1) ImmutableDictionary.Empty
      let right = part (ProgramPoint(cutPoint, 0)) split (ins.Length - 1) lblMap
      left, right
    else
      raise AbstractBlockAccessException

  override _.ToString() = $"{nameof LowUIRBasicBlock}({pp})"

  interface ILowUIRBasicBlock with
    member _.PPoint with get() = pp

    member _.Range with get() =
      if Option.isNone summary then
        let lastAddr = lastAddress + uint64 lastLength
        AddrRange.create pp.Address (lastAddr - 1UL)
      else
        AddrRange.singleton pp.Address

    member _.IsAbstract with get() = Option.isSome summary

    member _.AbstractContent with get() =
      if Option.isNone summary then raise AbstractBlockAccessException
      else summary.Value

    member _.LiftedInstructions with get() =
      let ir = getIR ()
      let addr =
        match replay with
        | ValueSome r -> r.BBLAddr
        | ValueNone -> pp.Address
      getInstrs ()
      |> Array.mapi (fun i ins ->
        { Original = ins
          Stmts = ir.GetStatements(i).ToArray()
          BBLAddr = addr })

    member _.StartsWithNop with get() =
      isSemanticallyNop ((getIR ()).GetStatements(0))

    member _.Terminator with get() =
      assert ((Option.isNone summary && lastLength > 0u)
           || (Option.isSome summary &&
               not <| Array.isEmpty summary.Value.Rundown))
      if Option.isSome summary then
        pickTerminator (ReadOnlySpan(summary.Value.Rundown))
      else
        terminatorOf (Volatile.Read &lifted)

    member _.Instructions with get() = Array.copy (getInstrs ())

    member _.LastInstruction with get() =
      match Volatile.Read &instrs with
      | null ->
        let r = ValueOption.get replay
        (r.Replayer.Reparse(lastAddress, 1))[0]
      | arr ->
        arr[arr.Length - 1]

    member _.Disassemblies with get() =
      getInstrs () |> Array.map (fun ins -> ins.Disasm())

    member _.BlockAddress with get() = pp.Address

    member _.LineAddrRanges with get() =
      getInstrs ()
      |> Array.map (fun ins ->
        let insAddr = ins.Address
        let insEndAddr = insAddr + uint64 ins.Length - 1UL
        AddrRange.create insAddr insEndAddr)

    member _.Visualize() =
      if Option.isNone summary then
        (getIR ()).Statements.ToArray()
        |> Array.map (fun stmt ->
          [| { AsmWordKind = AsmWordKind.String
               AsmWordValue = PrettyPrinter.ToString stmt } |])
      else
        [||]

/// Represents a basic block containing a sequence of lifted LowUIR
/// statements.
and ILowUIRBasicBlock =
  inherit IAddressable
  inherit IAbstractable<LowUIR.Stmt>
  inherit ILowUIRAccessible
  inherit IInstructionAccessible
  inherit IVisualizable
