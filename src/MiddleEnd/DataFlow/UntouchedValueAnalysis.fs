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

namespace B2R2.MiddleEnd.DataFlow

open B2R2
open B2R2.BinIR
open B2R2.BinIR.LowUIR
open B2R2.FrontEnd
open B2R2.MiddleEnd.DataFlow
open B2R2.MiddleEnd.ControlFlowGraph

/// Performs sparse data-flow analysis to identify untouched values in a
/// function, over the given chains of the function, which it may share with
/// constant propagation.
type UntouchedValueAnalysis(chains: LowUIRSparseDataFlow.Chains, vs) =
  let hdl = chains.BinHandle

  let isStackPointer rid =
    match hdl.RegisterFactory.StackPointer with
    | Some spRid -> rid = spRid
    | None -> false

  let mkUntouched varKind =
    UntouchedValueDomain.RegisterTag varKind
    |> UntouchedValueDomain.Untouched

  (* A stack slot at or above the stack pointer on entry holds what the caller
     left there, such as an argument, whereas one below it holds nothing yet. *)
  let getBaseCase varKind =
    match varKind with
    | Regular rid when isStackPointer rid -> UntouchedValueDomain.Touched
    | Regular _ -> mkUntouched varKind
    | StackLocal offset when offset >= 0 -> mkUntouched varKind
    | _ -> UntouchedValueDomain.Undef

  (* The data flow knows a register that holds zero, such as the zero register
     of MIPS, which the lifter reads like any other register. *)
  let isZero (state: LowUIRSparseDataFlow.State<_>) pp e =
    match state.EvaluateAddressExpr(pp, e) with
    | AddressDomain.Const bv -> bv.IsZero
    | _ -> false

  let rec evaluateExpr (state: LowUIRSparseDataFlow.State<_>) pp e =
    match e with
    | Var _ | TempVar _ ->
      state.GetAbsValueOfUse(pp, VarKind.ofIRExpr e)
    | Load(Addr = addr) ->
      let addrValue = state.EvaluateAddressExpr(pp, addr)
      match LowUIRAddress.tryGetMemoryVarKind addrValue with
      | Some vk -> state.GetAbsValueOfUse(pp, vk)
      | None -> UntouchedValueDomain.Touched
    | Extract(Operand = e)
    | Cast(Kind = CastKind.ZeroExt; Operand = e)
    | Cast(Kind = CastKind.SignExt; Operand = e) ->
      evaluateExpr state pp e
    (* An operation with zero that leaves the other operand as it is passes
       the value on, as MIPS copies a register by oring it with zero, and
       SPARC widens an int by shifting it by zero. *)
    | BinOp(Op = (BinOpType.ADD | BinOpType.OR | BinOpType.XOR)
            Left = z
            Right = e) when isZero state pp z ->
      evaluateExpr state pp e
    | BinOp(Op = (BinOpType.ADD | BinOpType.OR | BinOpType.XOR | BinOpType.SUB)
            Left = e
            Right = z)
    | BinOp(Op = (BinOpType.SHL | BinOpType.SHR | BinOpType.SAR)
            Left = e
            Right = z) when isZero state pp z ->
      evaluateExpr state pp e
    | _ ->
      UntouchedValueDomain.Touched

  let lattice = UntouchedValueDomain.createLattice ()

  let rec scheme =
    { new LowUIRSparseDataFlow.IScheme<UntouchedValueDomain.Lattice> with
        member _.GetBaseCase varKind = getBaseCase varKind
        member _.EvalExpr(pp, expr) = evaluateExpr state pp expr }

  and state =
    LowUIRSparseDataFlow.State(chains, lattice, scheme, refineWithPi = false)
    |> fun state ->
      for v in vs do state.MarkVertexAsPending v done
      state

  /// Performs the analysis over chains of its own. The given initial value
  /// provider and entry point tell the address domain what the function gets
  /// on entry and where its stack pointer lies, as they tell constant
  /// propagation, so that both name the same memory.
  new(hdl, vs, ?initialValueProvider, ?entryPoint) =
    let chains =
      LowUIRSparseDataFlow.Chains(hdl,
                                  ?initialValueProvider = initialValueProvider,
                                  ?entryPoint = entryPoint)
    UntouchedValueAnalysis(chains, vs)

  /// Returns the underlying state of this analysis.
  member _.State with get() = state

  interface IDataFlowComputable<VarPoint,
                                UntouchedValueDomain.Lattice,
                                LowUIRBasicBlock> with
    member _.Compute cfg = LowUIRSparseDataFlow.compute cfg state
