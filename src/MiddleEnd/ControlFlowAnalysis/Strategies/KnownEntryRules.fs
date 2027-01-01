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

open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies.CFGRecoveryCommon

[<AutoOpen>]
module private KnownEntryRules =
  /// Checks if the given address is the entry of a function other than the
  /// current one. A jump to the entry of the current function loops rather
  /// than calls it.
  let isOtherEntry (ctx: CFGBuildingContext<_, _>) target =
    target <> ctx.FunctionAddress && isFuncEntryPoint ctx target

  /// Checks if the given address lies in the code of the current function,
  /// from its entry up to where the next function starts.
  let isOwnCode (ctx: CFGBuildingContext<_, _>) addr =
    ctx.FunctionAddress <= addr && isWithinFunction ctx ctx.FunctionAddress addr

/// Represents the rules of the CFG recovery for a binary whose symbols name
/// every function: the given rules of its architecture, except that where
/// functions start follows from the symbols alone. A jump, on a condition or
/// not, calls a function as its tail exactly where it leaves for the entry of
/// another, as no other code starts one, and no function comes to light only
/// later. Any other jump goes on within its function, or into a part that a
/// compiler split off the function, or else enters a fragment, such as the
/// middle of another function, whose code it shares, as hand-written code
/// shares the rest of its code with the next function. Likewise,
/// a call enters a function only where one starts: a call into the code of
/// its own function reads the PC and goes on there, as 32-bit x86 code does
/// that calls the instruction right past the call, and a call anywhere else
/// reaches an unknown function, which the recovery builds nothing for.
type internal KnownEntryRules<'FnCtx, 'GlCtx>(archRules) =
  let rules: ICFGRecoveryRules<'FnCtx, 'GlCtx> = archRules

  interface ICFGRecoveryRules<'FnCtx, 'GlCtx> with
    member _.ToCalleeAddr(ctx, target) = rules.ToCalleeAddr(ctx, target)

    member _.JudgeTailCall(ctx, jmpAddr, target) =
      if isOtherEntry ctx target then TailCall
      else judgeWithin ctx jmpAddr target

    member _.RefutesCallee(ctx, callee) = rules.RefutesCallee(ctx, callee)

    member _.JudgeCondTailCall(ctx, jmpAddr, target) =
      if isOtherEntry ctx target then TailCall
      else judgeWithin ctx jmpAddr target

    member _.JudgeCallee(ctx, _, callee) =
      if isFuncEntryPoint ctx callee then EntersFunction
      elif isOwnCode ctx callee then StaysWithin
      else CallsUnknown

    member _.FindExceptionHandlers(ctx, callsite) =
      rules.FindExceptionHandlers(ctx, callsite)

    member _.FindFaultHandlers(ctx, v) =
      rules.FindFaultHandlers(ctx, v)

    member _.TryResolveIndirectCallee(ctx, caller) =
      rules.TryResolveIndirectCallee(ctx, caller)

    member _.TryFindCalleeSlot(ctx, caller) =
      rules.TryFindCalleeSlot(ctx, caller)

    member _.TryResolveIndirectJump(ctx, v) =
      rules.TryResolveIndirectJump(ctx, v)

    member _.TryJudgeIndirectReturn(ctx, caller) =
      rules.TryJudgeIndirectReturn(ctx, caller)

    member _.ReturnsThroughLink(ctx, v) = rules.ReturnsThroughLink(ctx, v)

    member _.TryFindReturnOfJump(ctx, v) = rules.TryFindReturnOfJump(ctx, v)

    member _.RefutesReturn(ctx, v) = rules.RefutesReturn(ctx, v)

    member _.NeverReturns ctx = rules.NeverReturns ctx

    member _.IsJumpTableHole(ctx, target) = rules.IsJumpTableHole(ctx, target)

    member _.RefutesGap(ctx, gapAddr) = rules.RefutesGap(ctx, gapAddr)

    member _.IsPadding ins = rules.IsPadding ins

    member _.FindReadData ctx = rules.FindReadData ctx

    member _.EndsJumpTableBefore(ctx, jmptbl, idx) =
      rules.EndsJumpTableBefore(ctx, jmptbl, idx)

    member _.IsEmptyJumpTableEntry(ctx, jmptbl, target) =
      rules.IsEmptyJumpTableEntry(ctx, jmptbl, target)

    member _.ForgetsWrittenSlots ctx = rules.ForgetsWrittenSlots ctx

    member _.TracksPointerWrites ctx = rules.TracksPointerWrites ctx

    member _.FoldsIndexOffsetIntoLoad ctx = rules.FoldsIndexOffsetIntoLoad ctx

    member _.TracksGlobalPointers _ = false

    member _.RequiresRebuild ctx = rules.RequiresRebuild ctx

    member _.FindFunctionsMissingTailCalls _ = [||]

    (* The rules of an architecture may read every function as they find
       those that share code, and the recovery of known functions revises
       them all at once anyway, as it ends after a round or two. *)
    member _.TryFindRevisionInputs _ = None
