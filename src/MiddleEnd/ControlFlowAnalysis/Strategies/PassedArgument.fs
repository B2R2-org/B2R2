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

/// Finds what a caller passes to the callee of a call.
[<RequireQualifiedAccess>]
module internal B2R2.MiddleEnd.ControlFlowAnalysis.Strategies.PassedArgument

open System.Collections.Generic
open B2R2
open B2R2.BinIR
open B2R2.BinIR.LowUIR
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.DataFlow

/// Reads the given constant as a signed integer.
let private toSigned (n: BitVector) =
  BitVector.SExt(n, max n.Length 64<rt>).ToInt64()

/// Gets the stack pointer on entry to the callee of the given abstract vertex,
/// as the offset from where that of the caller points on entry, which the
/// summary of the callee reads to adjust it.
let tryGetEntrySP (state: LowUIRSparseDataFlow.State<_>) absV =
  let factory = state.BinHandle.RegisterFactory
  state.GetStmtInfos absV
  |> Array.tryPick (fun (stmt, pp) ->
    match stmt with
    | Put(Dst = Var(RegisterID = rid) as dst)
      when factory.IsStackPointer rid ->
      match state.EvaluateAddressExpr(pp, dst) with
      | AddressDomain.StackAddr sp -> Some(LowUIRAddress.toFrameOffset sp)
      | _ -> None
    | _ ->
      None)

/// Evaluates the given address to its offset from where the stack pointer
/// points as its block starts, given those of the variables that hold one.
let rec private tryEvalOffset (offsets: Dictionary<VarKind, int64>) e =
  match e with
  | Var _ | TempVar _ ->
    match offsets.TryGetValue(VarKind.ofIRExpr e) with
    | true, offset -> Some offset
    | _ -> None
  | BinOp(Op = BinOpType.ADD; Left = e; Right = Num(Value = n)) ->
    tryEvalOffset offsets e
    |> Option.map (fun offset -> offset + toSigned n)
  | BinOp(Op = BinOpType.SUB; Left = e; Right = Num(Value = n)) ->
    tryEvalOffset offsets e
    |> Option.map (fun offset -> offset - toSigned n)
  | _ ->
    None

/// Finds what the given block last stores on the stack at the given offset from
/// where the stack pointer points as the block ends, along with where it does,
/// whatever the stack pointer points to as the block starts.
let private tryFindStored (state: LowUIRSparseDataFlow.State<_>) block offset =
  match state.BinHandle.RegisterFactory.StackPointer with
  | None ->
    None
  | Some sp ->
    let offsets = Dictionary([ KeyValuePair(Regular sp, 0L) ])
    let stored = Dictionary<int64, Expr * ProgramPoint>()
    for stmt, pp in state.GetStmtInfos block do
      match stmt with
      | Put(Dst = dst; Src = src) ->
        match tryEvalOffset offsets src with
        | Some offset -> offsets[VarKind.ofIRExpr dst] <- offset
        | None -> offsets.Remove(VarKind.ofIRExpr dst) |> ignore
      | Store(Addr = addr; Value = value) ->
        match tryEvalOffset offsets addr with
        | Some offset -> stored[offset] <- (value, pp)
        | None -> ()
      | _ ->
        ()
    match offsets.TryGetValue(Regular sp) with
    | true, atEnd ->
      match stored.TryGetValue(atEnd + int64 offset) with
      | true, found -> Some found
      | _ -> None
    | _ ->
      None

/// Finds the value that the caller of the given abstract vertex stores on the
/// stack right before the call, at the given offset from the stack pointer on
/// entry to the callee. It tells an argument even where the paths to the call
/// bring the stack pointer at different places, as one past a call does that
/// turns out never to return.
let private tryFindPushed state (cfg: LowUIRCFG) absV offset =
  match cfg.GetPreds(absV: IVertex<LowUIRBasicBlock>) with
  | [| block |] ->
    tryFindStored state block offset
    |> Option.map (fun (value, pp) -> state.Scheme.EvalExpr(pp, value))
  | _ ->
    None

/// Finds the value that the caller of the given abstract vertex passes in the
/// variable that the callee gets its argument in: a register, or a stack slot
/// at an offset from the stack pointer on entry to the callee.
let tryFind (state: LowUIRSparseDataFlow.State<_>) cfg absV kind =
  let read kind =
    state.TryGetIncomingDef(absV, kind) |> Option.map state.GetAbsValue
  match kind with
  | Regular _ ->
    read kind
  | StackLocal offset ->
    match tryGetEntrySP state absV with
    | Some sp -> read (StackLocal(sp + offset))
    | None -> tryFindPushed state cfg absV offset
  | _ ->
    None
