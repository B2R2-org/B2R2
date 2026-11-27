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

open B2R2.FrontEnd
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies.CFGRecoveryCommon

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

/// Represents the rules of the CFG recovery for MIPS: the rules of every
/// architecture, except that a jump table ends where the range check right
/// before its indirect branch says, or where a mask on its index does. PIC
/// code builds the address of a table from a page that it loads from the GOT
/// far from the table, often once for several tables of a function, so
/// neither the entries nor the data the code addresses end a table before
/// the next one, whose offsets from gp read as entries too. A call through t9
/// reaches what the GOT entry that the code loads into t9 holds, or the
/// address that the code builds in t9 from two halves, also where each way to
/// a call that the ways share loads t9 itself, and any other indirect call
/// right before another function never returns, nor does one past which the
/// code reads gp before it sets it, where a callee may change gp, as GCC sets
/// gp again past each call that returns. As a range check ends a
/// table, a call forgets the stack slots that its callee writes through the
/// pointers that it gets, lest the check read what a slot held before.
type internal MIPSCFGRecoveryRules<'FnCtx, 'GlCtx>() =
  inherit CFGRecoveryRules<'FnCtx, 'GlCtx>()

  override _.TryResolveIndirectCallee(ctx, caller) =
    MIPSCode.tryFindT9Callee ctx.BinHandle caller.VData.Internals.Instructions
    |> Option.orElseWith (fun () -> tryFindSharedCallee ctx caller)

  override _.TryJudgeIndirectReturn(ctx, caller) =
    base.TryJudgeIndirectReturn(ctx, caller)
    |> Option.orElseWith (fun () -> tryJudgeReturnByNextEntry ctx caller)
    |> Option.orElseWith (fun () -> tryJudgeReturnByGP ctx caller)

  override _.EndsJumpTableBefore(_, jmptbl, idx) =
    let isPast = Option.exists (fun n -> idx >= n)
    isPast jmptbl.OwnRangeEntries || isPast jmptbl.MaskedEntries

  override _.TracksPointerWrites _ = true
