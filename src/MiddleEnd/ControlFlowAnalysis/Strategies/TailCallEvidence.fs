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
open B2R2
open B2R2.ABI
open B2R2.BinIR.LowUIR
open B2R2.FrontEnd
open B2R2.FrontEnd.BinFile
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.DataFlow

/// Provides the evidence that a jump which leaves its function for code where
/// no function is known to start calls a function there as its tail. It takes
/// no more than the way to the jump and the first few instructions of the code
/// there, so that the recovery tells as it builds the jump, rather than once
/// it has built everything that goes there: the function has torn its frame
/// down, and the code there builds one of its own, saving a register for its
/// caller before anything else. Code of the function itself has no use for
/// that, unless the compiler has split it off, which the call frame
/// information tells.
module internal TailCallEvidence =
  /// Returns the registers that the callers of a function keep, as the
  /// calling convention tells, whose values on entry the code of the given
  /// context knows nothing of: all but the stack pointer and any register
  /// whose value on entry the data flow assumes, such as a global pointer,
  /// which may hold a constant as the code gets it. None counts where the
  /// data flow tracks no stack pointer.
  let findUnknownKeptRegisters (ctx: CFGBuildingContext<_, _>) =
    let hdl = ctx.BinHandle
    let entryValues =
      RegisterInitialValueProvider.createForFunction hdl ctx.FunctionAddress
    match LowUIRAddress.initialValue hdl with
    | Some(Regular sp, _) ->
      hdl.Conventions.Calling.CalleeSavedRegisters
      |> Set.filter (fun rid ->
        rid <> sp && (entryValues.TryGetInitialValue rid).IsNone)
    | _ ->
      Set.empty

  /// Represents the registers that a function saves before it changes them,
  /// for its caller to find what they held.
  type private RegistersToSave =
    { /// Those that findUnknownKeptRegisters returns, of which a function
      /// knows nothing, so that it does nothing with them but save them.
      Kept: Set<RegisterID>
      /// Those, and the one that the return address comes in, if any.
      All: Set<RegisterID> }

  let private findRegistersToSave (ctx: CFGBuildingContext<_, _>) =
    let kept = findUnknownKeptRegisters ctx
    match ctx.BinHandle.Conventions.Calling.ReturnAddressLocation with
    | InRegister link -> { Kept = kept; All = Set.add link kept }
    | OnStack -> { Kept = kept; All = kept }

  /// The most instructions that code runs before it saves a register for its
  /// caller, for it to look like the start of a function.
  let [<Literal>] private MaxLeadLength = 16

  /// Checks if the given expression holds what one of the given registers held
  /// as the code was entered, as the given tracker tells, anywhere in it.
  let rec private holdsAny (tracker: EntryValueTracker) rids e =
    match e with
    | Var _ | TempVar _ ->
      match tracker.Evaluate e with
      | ValueSome value -> Set.contains value.Register rids
      | ValueNone -> false
    | BinOp(Left = l; Right = r)
    | RelOp(Left = l; Right = r) ->
      holdsAny tracker rids l || holdsAny tracker rids r
    | UnOp(Operand = e)
    | Cast(Operand = e)
    | Extract(Operand = e)
    | Load(Addr = e) ->
      holdsAny tracker rids e
    | Ite(Cond = c; TrueExpr = t; FalseExpr = f) ->
      holdsAny tracker rids c
      || holdsAny tracker rids t
      || holdsAny tracker rids f
    | _ ->
      false

  /// Checks if the given expression computes with what one of the given
  /// registers held as the code was entered, rather than takes it as it is.
  let private computesWithAny tracker rids e =
    match e with
    | Var _ | TempVar _ | Extract(Operand = Var _ | TempVar _; StartPos = 0) ->
      false
    | _ ->
      holdsAny tracker rids e

  /// Represents what a statement at the start of code tells of whether a
  /// function starts there.
  type private LeadStatement =
    /// It saves a register for the caller, as a function does first.
    | Saves
    /// It changes or makes use of a register that a function would have
    /// saved before.
    | Breaks
    /// It tells nothing.
    | Neutral

  /// Checks if the given expression is what one of the given registers held as
  /// the code was entered, as it was.
  let private isAnyAsItWas (tracker: EntryValueTracker) rids e =
    match tracker.Evaluate e with
    | ValueSome value ->
      value.Offset = 0L && Set.contains value.Register rids
    | ValueNone ->
      false

  /// Judges the given statement of code that has saved none of the given
  /// registers so far. Code may copy the return address on its way to the
  /// stack, as that of PowerPC does.
  let private judgeStatement (tracker: EntryValueTracker) toSave stmt =
    let rids = toSave.All
    match stmt with
    | Store(Addr = addr; Value = value)
      when tracker.IsOnStack addr && isAnyAsItWas tracker rids value ->
      Saves
    | Store(Addr = addr; Value = value)
      when holdsAny tracker rids addr || holdsAny tracker rids value ->
      Breaks
    | Put(Dst = Var(RegisterID = rid); Src = src) when Set.contains rid rids ->
      let kept = ValueSome { Register = rid; Offset = 0L }
      if tracker.Evaluate src = kept then Neutral else Breaks
    | Put(Dst = Var _; Src = src) when isAnyAsItWas tracker toSave.Kept src ->
      Breaks
    | Put(Src = src) when computesWithAny tracker rids src ->
      Breaks
    | Jmp _ | CJmp _ | InterJmp _ | InterCJmp _ | ExternalCall _
    | SideEffect _ ->
      Breaks
    | _ ->
      Neutral

  /// Judges the first of the given statements that tells anything, as
  /// judgeStatement tells, following them with the given tracker up to there.
  let private judgeStatements (tracker: EntryValueTracker) toSave stmts =
    let mutable judgment = Neutral
    let mutable i = 0
    while judgment = Neutral && i < Array.length stmts do
      judgment <- judgeStatement tracker toSave stmts[i]
      tracker.Follow stmts[i]
      i <- i + 1
    judgment

  /// Checks if the code at the given address saves a register for its caller
  /// on the stack first, as a function does that builds a frame: within
  /// MaxLeadLength instructions, before it changes such a register or makes
  /// use of what one holds, and before it branches.
  let savesRegisterFirst (ctx: CFGBuildingContext<_, _>) addr =
    let lu = ctx.ScanningUnit
    let toSave = findRegistersToSave ctx
    let tracker = EntryValueTracker ctx.BinHandle
    let rec savesFrom addr count =
      match lu.TryParseInstruction(addr: Addr) with
      | Ok ins when count < MaxLeadLength ->
        match judgeStatements tracker toSave (lu.LiftInstruction ins) with
        | Saves -> true
        | Breaks -> false
        | Neutral -> savesFrom (addr + uint64 ins.Length) (count + 1)
      | _ ->
        false
    lu.IsThumb <- ctx.EntryMode = ARM32Mode.Thumb
    lu.ITState <- 0uy
    not (Set.isEmpty toSave.All) && savesFrom addr 0

  /// Finds a shortest way from the entry of the code of the given context to
  /// the given vertex, as the vertices on it in order, if any leads there.
  let private tryFindWayTo (ctx: CFGBuildingContext<_, _>) v =
    let entry = ProgramPoint(ctx.FunctionAddress, 0)
    let nexts = Dictionary<IVertex<LowUIRBasicBlock>, IVertex<_> voption>()
    let queue = Queue<IVertex<LowUIRBasicBlock>>()
    let rec collect v way =
      match nexts[v] with
      | ValueSome next -> collect next (v :: way)
      | ValueNone -> v :: way
    let rec search () =
      if queue.Count = 0 then
        None
      else
        let v = queue.Dequeue()
        if v.VData.Internals.PPoint = entry then
          Some(List.rev (collect v []))
        else
          for pred in ctx.CFG.GetPreds v do
            if nexts.TryAdd(pred, ValueSome v) then queue.Enqueue pred else ()
          search ()
    nexts[v] <- ValueNone
    queue.Enqueue v
    search ()

  /// Follows the given vertex with the given tracker, a callee through what
  /// its summary tells, running the given action on each statement of the code
  /// first.
  let private follow (tracker: EntryValueTracker) onStmt (v: IVertex<_>) =
    let bbl = (v.VData: LowUIRBasicBlock).Internals
    if bbl.IsAbstract then
      Array.iter tracker.Follow bbl.AbstractContent.Rundown
    else
      v.VData.IR.Iter(fun stmt ->
        onStmt stmt
        tracker.Follow stmt)

  /// Follows a way from the entry of the code of the given context through the
  /// given vertex, and through the summaries of the callees on it, if any way
  /// leads there.
  let private tryFollowThrough (ctx: CFGBuildingContext<_, _>) v =
    let tracker = EntryValueTracker ctx.BinHandle
    tryFindWayTo ctx v
    |> Option.map (fun way ->
      List.iter (follow tracker ignore) way
      tracker)

  /// Checks if the stack pointer points where it pointed as the code of the
  /// given context was entered, on exit from the given vertex, along a way
  /// there, as tryFollowThrough follows one. Every way to a place in compiled
  /// code leaves the stack pointer the same.
  let leavesStackAsEntered ctx v =
    tryFollowThrough ctx v
    |> Option.exists _.KeepsStackPointer

  /// Checks if the code of the given context holds a frame of its own on exit
  /// from the given vertex, along a way there, as tryFollowThrough follows one:
  /// the stack pointer is known to point below where it pointed as the code was
  /// entered. Code frees its frame before it calls a function as its tail, so
  /// a jump that ends the vertex is no such call. That the way does not tell
  /// where the stack pointer points, as past an alignment, tells nothing.
  let holdsFrame ctx v =
    tryFollowThrough ctx v
    |> Option.exists (fun tracker ->
      tracker.StackPointerOffset |> ValueOption.exists (fun n -> n < 0L))

  /// Checks if the code of the given context has readied a frame and freed it
  /// by the end of the given vertex, along a way there as leavesStackAsEntered
  /// follows one: it has saved a register for its caller in a frame of its own,
  /// and the stack pointer points where it pointed as the code was entered.
  /// What code pushes for the functions it calls is no frame, nor is where a
  /// fragment amid a function keeps what that has in a register.
  let hasFreedFrame (ctx: CFGBuildingContext<_, _>) v =
    let tracker = EntryValueTracker ctx.BinHandle
    let kept = findUnknownKeptRegisters ctx
    let hasSaved = ref false
    let noteSave stmt =
      match stmt with
      | Store(Addr = addr; Value = value)
        when tracker.IsInOwnFrame addr && isAnyAsItWas tracker kept value ->
        hasSaved.Value <- true
      | _ ->
        ()
    match tryFindWayTo ctx v with
    | Some way ->
      List.iter (follow tracker noteSave) way
      hasSaved.Value && tracker.KeepsStackPointer
    | None ->
      false

  /// Checks if the call frame information of the binary tells that no function
  /// starts at the given address, or that it would have named one there: the
  /// address lies amid the code that a frame of an ELF image covers, as
  /// FrameEvidence tells, or that of a frame that starts amid that of a
  /// function, or in a PE image whose ABI makes the function table cover every
  /// function that builds a frame, as only x86 code goes without one.
  let private isRuledOutByFrames (hdl: BinHandle) addr =
    match hdl.File with
    | :? PEBinFile ->
      not hdl.ISA.IsX86
    | :? ELFBinFile as elf ->
      elf.IsWithinFragment addr
      || (FrameEvidence.tryFindFrameAround hdl addr).IsSome
    | _ ->
      false

  /// Checks if the code at the given address looks like the start of a
  /// function: it saves a register for its caller first, and no call frame
  /// information rules out that a function starts there.
  let looksLikeFunction (ctx: CFGBuildingContext<_, _>) addr =
    not (isRuledOutByFrames ctx.BinHandle addr) && savesRegisterFirst ctx addr

  /// Checks if the jump that ends the given vertex of the code of the given
  /// context calls a function at the given target as its tail, as the way to
  /// the jump and the code there tell: the stack pointer points where it did
  /// as the code was entered, and the code at the target looks like the start
  /// of a function.
  let callsFunction (ctx: CFGBuildingContext<_, _>) v target =
    looksLikeFunction ctx target && leavesStackAsEntered ctx v
