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
open B2R2.BinIR.SSA
open B2R2.FrontEnd
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.DataFlow.SSASparseDataFlow

/// Performs sparse conditional constant propagation over an SSA CFG.
/// The stack pointer holds a made-up constant on entry, which may lie amid the
/// image, unless the last argument says that it is unknown.
type SSAConstantPropagation(hdl: BinHandle,
                            ?initialValueProvider,
                            ?seedsStackPointer) =
  let initialValueProvider =
    defaultArg initialValueProvider (RegisterInitialValueProvider.create hdl)

  /// Reads what the binary holds at the given address, if only the loader
  /// writes there.
  let readLoaderOnly rt addr =
    LoaderOnlyMemory.tryReadGOT hdl addr rt
    |> Option.orElseWith (fun () -> LoaderOnlyMemory.tryRead hdl addr rt)
    |> Option.map ConstantDomain.Const
    |> Option.defaultValue ConstantDomain.NotAConst

  let evalLoad (state: State<_>) m rt addr =
    match addr with
    | ConstantDomain.Const addr ->
      let addr = addr.ToUInt64()
      state.GetMemValue(m, rt, addr)
    | _ ->
      ConstantDomain.NotAConst

  let rec evalExpr (state: State<_>) = function
    | Num bv ->
      ConstantDomain.Const bv
    | Var v ->
      state.GetRegValue v
    | Load(m, rt, addr) ->
      evalExpr state addr |> evalLoad state m rt
    | UnOp(op, _, e) ->
      evalExpr state e |> ConstantDomain.evalUnOp op
    | BinOp(op, _, e1, e2) ->
      let c1 = evalExpr state e1
      let c2 = evalExpr state e2
      ConstantDomain.evalBinOp op c1 c2
    | RelOp(op, _, e1, e2) ->
      let c1 = evalExpr state e1
      let c2 = evalExpr state e2
      ConstantDomain.evalRelOp op c1 c2
    | Ite(e1, _, e2, e3) ->
      let c1 = evalExpr state e1
      let c2 = evalExpr state e2
      let c3 = evalExpr state e3
      ConstantDomain.ite c1 c2 c3
    | Cast(op, rt, e) ->
      let c = evalExpr state e
      ConstantDomain.evalCast op rt c
    | Extract(e, rt, pos) ->
      let c = evalExpr state e
      ConstantDomain.extract c rt pos
    | RoundCtrl(_, _, body) ->
      evalExpr state body
    | FuncName _ | ExprList _ | Undefined _ ->
      ConstantDomain.NotAConst
    | _ ->
      Terminator.impossible ()

  let evalDef (state: State<_>) var e =
    match var.Kind with
    | MemVar -> ()
    | _ -> state.SetRegValue(var, evalExpr state e)

  let isPhiTarget (var: Variable) =
    match var.Kind with
    | MemVar -> false
    | _ -> true

  let lattice = ConstantDomain.createLattice ()

  let rec scheme =
    { new IScheme<ConstantDomain.Lattice> with
        member _.EvalDef(var, e) = evalDef state var e
        member _.IsPhiTarget var = isPhiTarget var
        member _.ReadMemFromBinaryFile(rt, addr) = readLoaderOnly rt addr
        member _.GetBaseCase var =
          match var.Kind with
          | RegVar(_, rid, _) ->
            match initialValueProvider.TryGetInitialValue rid with
            | Some bv -> ConstantDomain.Const bv
            | None -> ConstantDomain.NotAConst
          | GlobalVar(rt, addr) ->
            readLoaderOnly rt addr
          | _ ->
            ConstantDomain.NotAConst
        member _.EvalExpr e = evalExpr state e }

  and state =
    let state = State(hdl, lattice, scheme, refineWithPi = true)
    if defaultArg seedsStackPointer true then
      state.SeedStackPointer(ConstantDomain.Const)
    else
      ()
    state

  /// Returns the underlying state of this analysis.
  member _.State with get() = state

  interface IDataFlowComputable<SSAVarPoint,
                                ConstantDomain.Lattice,
                                SSABasicBlock> with
    member _.Compute cfg = compute cfg state
