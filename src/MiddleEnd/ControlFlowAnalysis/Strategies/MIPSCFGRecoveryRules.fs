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

open B2R2.BinIR
open B2R2.FrontEnd
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies.CFGRecoveryCommon
open B2R2.MiddleEnd.DataFlow

[<AutoOpen>]
module private MIPSCFGRecoveryRules =
  /// Finds the function that the call through t9 ending the given vertex
  /// reaches when the vertex loads nothing into t9: what every block that
  /// leads to the vertex loads there. A call that returns into the vertex
  /// tells nothing of t9.
  let tryFindSharedCallee (ctx: CFGBuildingContext<_, _>) caller =
    let preds = ctx.CFG.GetPreds(caller: IVertex<LowUIRBasicBlock>)
    if preds |> Array.exists _.VData.Internals.IsAbstract then
      None
    else
      let predInstrs = preds |> Array.map _.VData.Internals.Instructions
      let instrs = caller.VData.Internals.Instructions
      MIPSCode.tryFindSharedT9Callee ctx.BinHandle predInstrs instrs

  /// Evaluates the given expression to the constant that it computes, where
  /// the data flow finds each variable in it constant.
  let rec tryEvalConst (state: LowUIRSparseDataFlow.State<_>) e =
    match e with
    | SSA.Num bv ->
      Some bv
    | SSA.Var v ->
      match state.TryGetAbsValueOfSSAVar v with
      | Some(ConstantDomain.Const bv) -> Some bv
      | _ -> None
    | SSA.BinOp(BinOpType.ADD, _, lhs, rhs) ->
      Option.map2 (+) (tryEvalConst state lhs) (tryEvalConst state rhs)
    | _ ->
      None

  /// Finds the address that the given variable is loaded from, past the
  /// copies of what is loaded, if the data flow finds the address constant.
  let rec tryFindLoadAddr state v =
    match (state: LowUIRSparseDataFlow.State<_>).TryGetSSADef v with
    | Some(SSA.Def(_, SSA.Var src)) ->
      tryFindLoadAddr state src
    | Some(SSA.Def(_, SSA.Load(_, _, addr))) ->
      tryEvalConst state addr |> Option.map _.ToUInt64()
    | _ ->
      None

  /// Finds the slot that the indirect call ending the given vertex loads its
  /// target from, if the data flow finds the address of the load constant. It
  /// runs only if a vertex has changed since it last ran.
  let tryFindSlotByDataFlow (ctx: CFGBuildingContext<_, _>) caller =
    let cp = ctx.CP
    let state = cp.State
    if Seq.isEmpty state.PendingVertices then ()
    else (cp :> IDataFlowComputable<_, _, _>).Compute ctx.CFG |> ignore
    match state.GetTerminatorInSSA(caller: IVertex<LowUIRBasicBlock>) with
    | SSA.Jmp(SSA.InterJmp(SSA.Var v)) -> tryFindLoadAddr state v
    | _ -> None

  /// Finds the slot that the indirect call ending the given vertex loads its
  /// target from: an entry of the GOT that the code reads through gp, or
  /// through another register that holds gp, as code that clang builds
  /// without optimization reloads from the stack into at for each call,
  /// rather than keep it in gp. As the data flow runs over the whole function,
  /// it tells only where the code reads t9 through another register from an
  /// offset that would reach into the GOT from gp.
  let tryFindCalleeSlot (ctx: CFGBuildingContext<_, _>) caller =
    let hdl = ctx.BinHandle
    let blk = (caller: IVertex<LowUIRBasicBlock>).VData.Internals
    if MIPSCode.mayCallThroughGOT hdl blk.Instructions then
      tryFindSlotByDataFlow ctx caller
    else
      MIPSCode.tryFindT9Slot hdl blk.Instructions

  /// Finds the function that the indirect call ending the given vertex reaches
  /// through the GOT entry that the data flow finds it loads its target from,
  /// if the entry holds the address of code, as one that holds the stub of an
  /// import does, like a call that loads the entry through gp.
  let tryFindSlotCallee (ctx: CFGBuildingContext<_, _>) caller =
    tryFindCalleeSlot ctx caller
    |> Option.bind (MIPSCode.tryReadGOTCallee ctx.BinHandle)

  /// Judges an indirect call that returns to the entry of another function
  /// never to return, as no code runs into a function from the code before
  /// it. Returns None when the call returns elsewhere.
  let tryJudgeReturnByNextEntry (ctx: CFGBuildingContext<_, _>) caller =
    let blk = (caller: IVertex<LowUIRBasicBlock>).VData.Internals
    let retAddr = ReturnAddress.ofCall blk.LastInstruction
    if retAddr <> ctx.FunctionAddress && isFuncEntryPoint ctx retAddr then
      Some(NoRet, 0)
    else
      None

  /// Judges an indirect call never to return if the code past it reads gp
  /// before it writes it, where a callee may change gp: the code sets gp again
  /// past each call that returns before it reads the GOT through it, so code
  /// that reads gp first runs only on other ways, as the code past a call
  /// through a pointer to a function that never returns does. Returns None
  /// when the code past the call sets gp first.
  let tryJudgeReturnByGP (ctx: CFGBuildingContext<_, _>) caller =
    let hdl = ctx.BinHandle
    let gp = MIPS.Register.toRegID MIPS.Register.R28
    let blk = (caller: IVertex<LowUIRBasicBlock>).VData.Internals
    let retAddr = ReturnAddress.ofCall blk.LastInstruction
    let mayChangeGP = hdl.Conventions.Calling.IsCallerSaved gp
    if mayChangeGP && MIPSCode.readsGPFirst hdl retAddr then Some(NoRet, 0)
    else None

  /// Checks if the call that ends the given block reads the PC, as it calls
  /// the code right past it, which adds to the address that the call leaves in
  /// ra: startup code computes gp from it, and clang computes from it where a
  /// jump goes that no branch reaches, as in the parser of PostgreSQL. A
  /// function that never returns may lie right past a call to it, too.
  let readsPC (ctx: CFGBuildingContext<_, _>) (bbl: ILowUIRBasicBlock) callee =
    callee = ReturnAddress.ofCall bbl.LastInstruction
    && MIPSCode.addsToRAFirst ctx.BinHandle callee

  /// Finds where the indirect jump ending the given vertex goes, if the code
  /// computes the address from the PC, which the call right before the vertex
  /// reads, as readsPC tells.
  let tryFindFarTarget (ctx: CFGBuildingContext<_, _>) v =
    match ctx.CFG.GetPreds(v: IVertex<LowUIRBasicBlock>) with
    | [| pred |] when not pred.VData.Internals.IsAbstract
                      && pred.VData.Internals.LastInstruction.IsCall ->
      v.VData.Internals.Instructions
      |> Array.append pred.VData.Internals.Instructions
      |> MIPSCode.tryFindFarTarget ctx.BinHandle
    | _ ->
      None

/// Represents the rules of the CFG recovery for MIPS: the rules of every
/// architecture, except that a jump table ends where the range check right
/// before its indirect branch says, or where a mask on its index does. PIC
/// code builds the address of a table from a page that it loads from the GOT
/// far from the table, often once for several tables of a function, so
/// neither the entries nor the data the code addresses end a table before
/// the next one, whose offsets from gp read as entries too. A call through t9
/// reaches what the GOT entry that the code loads into t9 holds, or the
/// address that the code builds in t9 from two halves, also where each way to
/// a call that the ways share loads t9 itself, or where the data flow finds
/// the entry, as the code reads it through another register that holds gp,
/// which clang reloads from the stack for each call without optimization. A
/// call through a global entry that holds no address, as no stub binds it
/// lazily, reaches the import that the entry stands for. Any other indirect
/// call right before another function never returns, nor does one past which
/// the code reads gp before it sets it, where a callee may change gp, as GCC
/// sets gp again past each call that returns. As a range check ends a table,
/// a call forgets the stack slots that its callee writes through the pointers
/// that it gets, lest the check read what a slot held before. A call to the
/// code right past it calls no function where that code computes with ra, as
/// the function reads the PC that way, and a jump from there goes where the
/// code computes from the PC.
type internal MIPSCFGRecoveryRules<'FnCtx, 'GlCtx>() =
  inherit CFGRecoveryRules<'FnCtx, 'GlCtx>()

  override _.JudgeCallee(ctx, bbl, callee) =
    if readsPC ctx bbl callee then StaysWithin else EntersFunction

  override _.TryResolveIndirectCallee(ctx, caller) =
    MIPSCode.tryFindT9Callee ctx.BinHandle caller.VData.Internals.Instructions
    |> Option.orElseWith (fun () -> tryFindSharedCallee ctx caller)
    |> Option.orElseWith (fun () -> tryFindSlotCallee ctx caller)

  override _.TryFindCalleeSlot(ctx, caller) = tryFindCalleeSlot ctx caller

  override _.TryResolveIndirectJump(ctx, v) = tryFindFarTarget ctx v

  override _.TryJudgeIndirectReturn(ctx, caller) =
    base.TryJudgeIndirectReturn(ctx, caller)
    |> Option.orElseWith (fun () -> tryJudgeReturnByNextEntry ctx caller)
    |> Option.orElseWith (fun () -> tryJudgeReturnByGP ctx caller)

  override _.EndsJumpTableBefore(_, jmptbl, idx) =
    let isPast = Option.exists (fun n -> idx >= n)
    isPast jmptbl.AdmittedEntryCount || isPast jmptbl.MaskedEntries

  override _.TracksPointerWrites _ = true
