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
open B2R2.FrontEnd.BinFile
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.DataFlow

[<AutoOpen>]
module private SH4CFGRecoveryRules =
  /// Finds the function that the indirect call ending the given vertex
  /// reaches, if the data flow knows the address that the call goes to: SH4
  /// loads the offset or the address of a callee from a literal pool, which
  /// only the loader writes, and BSRF adds the offset to where it is.
  let tryFindConstCallee (ctx: CFGBuildingContext<_, _>) caller =
    let cp = ctx.CP
    (cp :> IDataFlowComputable<_, _, _>).Compute ctx.CFG |> ignore
    let state = cp.State
    match state.GetTerminatorInSSA(caller: IVertex<LowUIRBasicBlock>) with
    | SSA.Jmp(SSA.InterJmp(SSA.Var v)) ->
      match state.TryGetAbsValueOfSSAVar v with
      | Some(ConstantDomain.Const bv) ->
        let target = bv.ToUInt64()
        if ctx.BinHandle.File.IsExecutableAddr target then Some target
        else None
      | _ ->
        None
    | _ ->
      None

  /// Checks if the given variable holds what the code computes from numbers
  /// and from what literal pools hold alone: memory at a constant address as
  /// it is on entry, where only the loader writes and no relocation does.
  let rec computesFromLiterals hdl state (v: SSA.Variable) =
    match v.Kind with
    | SSA.GlobalVar(_, addr) when v.Identifier = 0 ->
      let file = (hdl: B2R2.FrontEnd.BinHandle).File
      LoaderOnlyMemory.contains file addr
      && not (BinFileOps.isRelocationAddr file addr)
    | _ ->
      match (state: LowUIRSparseDataFlow.State<_>).TryGetSSADef v with
      | Some(SSA.Def(_, e)) -> isFromLiterals hdl state e
      | _ -> false

  and isFromLiterals hdl state = function
    | SSA.Num _ ->
      true
    | SSA.Var v ->
      computesFromLiterals hdl state v
    | SSA.BinOp(BinOpType.ADD, _, e1, e2) ->
      isFromLiterals hdl state e1 && isFromLiterals hdl state e2
    | SSA.Cast(_, _, e) ->
      isFromLiterals hdl state e
    | _ ->
      false

  /// Finds where the indirect jump ending the given vertex goes, if the code
  /// computes its target from numbers and literal pools alone: GCC jumps
  /// farther than BRA reaches with BRAF by an offset that it loads from a
  /// literal pool, and calls a function as its tail that way, too.
  let tryFindLiteralJumpTarget (ctx: CFGBuildingContext<_, _>) jmpV =
    let cp = ctx.CP
    (cp :> IDataFlowComputable<_, _, _>).Compute ctx.CFG |> ignore
    let state = cp.State
    match state.GetTerminatorInSSA(jmpV: IVertex<LowUIRBasicBlock>) with
    | SSA.Jmp(SSA.InterJmp(SSA.Var v))
      when computesFromLiterals ctx.BinHandle state v ->
      match state.TryGetAbsValueOfSSAVar v with
      | Some(ConstantDomain.Const bv) when bv.ToUInt64() % 2UL = 0UL ->
        Some(bv.ToUInt64())
      | _ ->
        None
    | _ ->
      None

/// Represents the rules of the CFG recovery for SH4: the rules of every
/// architecture, except that an indirect call reaches the function whose
/// address the data flow knows, that no call reaches an odd address, that an
/// indirect jump goes where the code computes from numbers and literal pools
/// alone, and that a jump table ends where the range check right before its
/// indirect branch says, or where a mask on its index does. SH4 has neither a
/// call nor a branch with a displacement that reaches far, so GCC calls with
/// BSRF by an offset, or with JSR to an address, that it loads from a literal
/// pool, and jumps far with BRAF by an offset that it loads from there. No
/// instruction starts at an odd address, where the words of a literal pool,
/// read as code, often call. GCC places a table in the code right past the
/// literal pool that follows its BRAF, with the code of another case or
/// another literal pool right after it, so neither the entries nor the data
/// the code addresses end a table: the bytes past it read as offsets from the
/// same base.
type internal SH4CFGRecoveryRules<'FnCtx, 'GlCtx>() =
  inherit CFGRecoveryRules<'FnCtx, 'GlCtx>()

  override _.RefutesCallee(_, callee) = callee % 2UL <> 0UL

  override _.TryResolveIndirectCallee(ctx, caller) =
    tryFindConstCallee ctx caller

  override _.TryResolveIndirectJump(ctx, jmpV) =
    tryFindLiteralJumpTarget ctx jmpV

  override _.EndsJumpTableBefore(_, jmptbl, idx) =
    let isPast = Option.exists (fun n -> idx >= n)
    isPast jmptbl.OwnRangeEntries || isPast jmptbl.MaskedEntries
