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

/// Finds the memory that code loads an address from, such as a slot of the GOT
/// or a global variable that holds a pointer to a function.
[<RequireQualifiedAccess>]
module internal B2R2.MiddleEnd.ControlFlowAnalysis.Strategies.LoadedSlot

open B2R2
open B2R2.BinIR
open B2R2.MiddleEnd.DataFlow

/// Evaluates the given expression to a constant as the data flow finds it.
let rec private tryEvalConst (state: LowUIRSparseDataFlow.State<_>) e =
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

/// The most definitions that the search for a load goes through, as a copy of a
/// copy seldom goes on for long.
[<Literal>]
let private MaxCopies = 16

/// Finds the address that the given value is loaded from, past the copies of
/// what is loaded and the masks that clear its low bits, if the data flow finds
/// the address constant.
let tryFind (state: LowUIRSparseDataFlow.State<_>) value =
  let rec find count e =
    match e with
    | SSA.Load(_, _, addr) ->
      tryEvalConst state addr |> Option.map _.ToUInt64()
    | SSA.Var { SSA.Kind = SSA.GlobalVar(_, addr) } ->
      Some addr
    | SSA.Var v when count > 0 ->
      match state.TryGetSSADef v with
      | Some(SSA.Def(_, e)) -> find (count - 1) e
      | _ -> None
    | SSA.BinOp(BinOpType.AND, _, e, SSA.Num _) ->
      find count e
    | _ ->
      None
  find MaxCopies value
