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

open System.Collections.Immutable
open System.Threading
open B2R2
open B2R2.FrontEnd.BinLifter
open B2R2.BinIR
open B2R2.BinIR.LowUIR

/// Represents what lifting the instructions of a basic block again takes, and
/// which statements of its first and last instructions the block holds.
type internal Replay =
  { /// Lifter that lifts the instructions again.
    Replayer: ILiftingReplayable
    /// Counters from which each instruction was first lifted.
    Counters: LiftingCounters[]
    /// Index of the first statement of the first instruction that the block
    /// holds, as a block that starts within an instruction holds the rest.
    HeadStart: int
    /// Number of statements of the last instruction that the block holds.
    TailLength: int
    /// Address that the lifted instructions record as that of their block.
    BBLAddr: Addr }

  /// Creates the replay of the block at the given program point that holds
  /// the given lifted instructions, first lifted from the given counters.
  static member Of(liftedInss: LiftedInstruction[], pp, replayer, counters) =
    assert (liftedInss.Length = Array.length counters)
    { Replayer = replayer
      Counters = counters
      HeadStart = (pp: ProgramPoint).Position
      TailLength = liftedInss[liftedInss.Length - 1].Stmts.Length
      BBLAddr = liftedInss[0].BBLAddr }

/// Represents a basic block of an IR-level CFG.
type LowUIRBasicBlock internal(pp, summary, liftedInss, lblMap, replay) =
  /// Dominating jump table.
  let mutable domJT = None

  /// Instructions of the block, or null once it releases them along with
  /// their statements, which it does when its replayer parses them again.
  let mutable instrs: IInstruction[] | null =
    (liftedInss: LiftedInstruction[]) |> Array.map _.Original

  (* Range queries need only the last instruction's address and length.
     Neither field keeps the decoded instruction alive after release. *)
  let lastAddress =
    if Array.isEmpty liftedInss then 0UL
    else liftedInss[liftedInss.Length - 1].Original.Address

  let lastLength =
    if Array.isEmpty liftedInss then 0u
    else liftedInss[liftedInss.Length - 1].Original.Length

  /// Lifted instructions of the block, or null once it releases them.
  let mutable lifted: LiftedInstruction[] | null = liftedInss

  /// Terminator of the block, which it keeps once it releases the statements,
  /// as the recovery asks every block of every function for it.
  let mutable terminator: Stmt | null = null

  /// Gets the instructions of the block: those that it holds, or else those of
  /// its lifted instructions, or else those that parsing them again gives,
  /// which it does not keep, as a block that has released its instructions
  /// holds them again only along with their statements.
  let getInstrs () =
    match Volatile.Read &instrs with
    | null ->
      match Volatile.Read &lifted with
      | null ->
        let r = ValueOption.get replay
        let count = r.Counters.Length
        r.Replayer.Reparse((pp: ProgramPoint).Address, count)
      | liftedInss ->
        liftedInss |> Array.map _.Original
    | arr ->
      arr

  /// Lifts the instructions of the block again and takes the statements that
  /// the block holds of each.
  let replayStatements (r: Replay) =
    let instrs = getInstrs ()
    let stmts = r.Replayer.Replay(instrs, r.Counters)
    let last = stmts.Length - 1
    stmts
    |> Array.mapi (fun i (s: Stmt[]) ->
      let lo = if i = 0 then r.HeadStart else 0
      let count = if i = last then r.TailLength else s.Length - lo
      let s = if lo = 0 && count = s.Length then s else Array.sub s lo count
      { Original = instrs[i]; Stmts = s; BBLAddr = r.BBLAddr })

  /// Gets the lifted instructions of the block, lifting them again if the
  /// block has released them.
  let materialize () =
    match Volatile.Read &lifted with
    | null ->
      let arr = replayStatements (ValueOption.get replay)
      Volatile.Write(&lifted, arr)
      arr
    | arr ->
      arr

#if DEBUG
  /// Checks that lifting the instructions again gives the statements that the
  /// block holds, which releasing them counts on.
  let assertReplayable () =
    match Volatile.Read &lifted with
    | null ->
      ()
    | arr ->
      let again = replayStatements (ValueOption.get replay)
      assert (Array.map _.Stmts arr = Array.map _.Stmts again)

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

  /// Splits the counters of the instructions of the block as the given
  /// predicate splits its lifted instructions.
  let partitionCounters isBefore liftedInss =
    match replay with
    | ValueSome r ->
      let fstPairs, sndPairs =
        Array.zip liftedInss r.Counters |> Array.partition (fst >> isBefore)
      Array.map snd fstPairs, Array.map snd sndPairs
    | ValueNone ->
      [||], [||]

  /// Creates a block of the given lifted instructions, which can release
  /// their statements as this block can, from the given counters.
  let createLike liftedInss pp lblMap counters =
    let replayOf (r: Replay) = Replay.Of(liftedInss, pp, r.Replayer, counters)
    let newReplay = ValueOption.map replayOf replay
    LowUIRBasicBlock(pp, None, liftedInss, lblMap, newReplay)

  let isTerminatingStmt stmt =
    match stmt with
    | Jmp _ | CJmp _ | InterJmp _ | InterCJmp _
    | SideEffect(Effect = SysCall)
    | SideEffect(Effect = Terminate)
    | SideEffect(Effect = UndefinedInstruction)
    | SideEffect(Effect = Breakpoint)
    | SideEffect(Effect = Interrupt _) -> true
    | _ -> false

  /// Picks the terminator out of the given last statements of a block: the
  /// one that ends its flow, or the last one if none or several do.
  let pickTerminator (stmts: Stmt[]) =
    stmts
    |> Array.filter isTerminatingStmt
    |> Array.tryExactlyOne
    |> Option.defaultValue stmts[stmts.Length - 1]

  /// Finds the terminator among the statements of the last of the given
  /// lifted instructions.
  let terminatorOf (liftedInss: LiftedInstruction[]) =
    let stmts = liftedInss[liftedInss.Length - 1].Stmts
    pickTerminator stmts[stmts.Length - 2..]

  let rec isSemanticallyNop (stmts: Stmt[]) len idx =
    if idx < len then
      match stmts[idx] with
      | ISMark _ | IEMark _ ->
        isSemanticallyNop stmts len (idx + 1)
      | Put(Dst = d; Src = s) when d = s ->
        isSemanticallyNop stmts len (idx + 1)
      | _ ->
        false
    else
      true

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
  member _.HoldsStatements with get() = not (isNull (Volatile.Read &lifted))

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
    let replay = Replay.Of(liftedInss, pp, replayer, counters)
    LowUIRBasicBlock(pp, None, liftedInss, lblMap, ValueSome replay)

  /// Creates an abstract basic block located at the given program point.
  static member CreateAbstract(pp, summary) =
    let empty = ImmutableDictionary.Empty
    LowUIRBasicBlock(pp, Some summary, [||], empty, ValueNone)

  /// Releases the statements of the instructions of the block, which lifting
  /// the instructions again gives back once they are asked for, all but the
  /// terminator, which the block keeps. A block that cannot lift them again,
  /// such as an abstract one, keeps them.
  member _.ReleaseStatements() =
    match replay with
    | ValueSome r ->
      match Volatile.Read &lifted with
      | null ->
        ()
      | arr ->
#if DEBUG
        assertReplayable ()
#endif
        terminator <- terminatorOf arr
        Volatile.Write(&lifted, null)
      releaseInstructions r
    | ValueNone ->
      ()

  /// Cuts the basic block at the given address and returns the two new basic
  /// blocks. This function does not modify the original basic block. We
  /// assume that the given address is within the range of the basic block.
  /// Otherwise, this function will raise an exception.
  member this.Cut(cutPoint: Addr) =
    if Option.isNone summary then
      assert ((this :> IAddressable).Range.IsIncluding cutPoint)
      let isBefore (ins: LiftedInstruction) = ins.Original.Address < cutPoint
      let liftedInss = materialize ()
      let fstInstrs, sndInstrs = Array.partition isBefore liftedInss
      let sndInstrs =
        sndInstrs |> Array.map (fun ins -> { ins with BBLAddr = cutPoint })
      let cutPPoint = ProgramPoint(cutPoint, 0)
      (* Labels always come from the terminator of the last instruction, and
         that instruction always lands in the latter block, so the whole map
         belongs to the latter block and the former one needs no label. *)
      assert (lblMap.Values |> Seq.forall (fun p -> p.Address >= cutPoint))
      let fstCounters, sndCounters = partitionCounters isBefore liftedInss
      let empty = ImmutableDictionary.Empty
      let fstBBL = createLike fstInstrs pp empty fstCounters
      let sndBBL = createLike sndInstrs cutPPoint lblMap sndCounters
      fstBBL, sndBBL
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

    member _.LiftedInstructions with get() = materialize ()

    member _.StartsWithNop with get() =
      let liftedInss = materialize ()
      let stmts = liftedInss[0].Stmts
      isSemanticallyNop stmts stmts.Length 0

    member _.Terminator with get() =
      assert ((Option.isNone summary && lastLength > 0u)
           || (Option.isSome summary &&
               not <| Array.isEmpty summary.Value.Rundown))
      if Option.isSome summary then
        pickTerminator summary.Value.Rundown
      else
        match Volatile.Read &lifted with
        | null -> nonNull terminator
        | liftedInss -> terminatorOf liftedInss

    member _.Instructions with get() = Array.copy (getInstrs ())

    member _.LastInstruction with get() =
      match Volatile.Read &instrs with
      | null ->
        match Volatile.Read &lifted with
        | null ->
          let r = ValueOption.get replay
          (r.Replayer.Reparse(lastAddress, 1))[0]
        | arr ->
          arr[arr.Length - 1].Original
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
        materialize ()
        |> Array.collect (fun liftedIns -> liftedIns.Stmts)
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
