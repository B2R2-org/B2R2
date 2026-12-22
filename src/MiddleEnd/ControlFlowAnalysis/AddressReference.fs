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

namespace B2R2.MiddleEnd.ControlFlowAnalysis

open System.Collections.Generic
open B2R2
open B2R2.BinIR.LowUIR
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.DataFlow

/// Represents a constant address that an instruction of a function reads or
/// writes, as the constant propagation of the function finds it. An address on
/// the stack is never a constant to it, so the address is that of a global,
/// whether or not the binary maps it.
type AddressReference =
  { /// The address of the instruction.
    Instruction: Addr
    /// The address that the instruction reads or writes.
    Target: Addr
    /// Whether the instruction reads or writes the target.
    Kind: ReferenceKind }

/// Represents whether an instruction reads or writes the memory at an address.
and [<RequireQualifiedAccess>] ReferenceKind =
  /// Reads the memory at the address.
  | Read
  /// Writes the memory at the address.
  | Write

/// Provides a way to collect the references of a function.
[<RequireQualifiedAccess>]
module internal AddressReference =
  let private note (acc: HashSet<_>) state (pp: ProgramPoint) kind addr =
    match (state: LowUIRSparseDataFlow.State<_>).Scheme.EvalExpr(pp, addr) with
    | ConstantDomain.Const bv ->
      let target = bv.ToUInt64()
      acc.Add { Instruction = pp.Address; Target = target; Kind = kind }
      |> ignore
    | _ ->
      ()

  let rec private noteLoads acc state pp e =
    match e with
    | Load(Addr = addr) ->
      note acc state pp ReferenceKind.Read addr
      noteLoads acc state pp addr
    | UnOp(Operand = e) | Cast(Operand = e) | Extract(Operand = e)
    | RoundCtrl(Body = e) ->
      noteLoads acc state pp e
    | BinOp(Left = e1; Right = e2) | RelOp(Left = e1; Right = e2) ->
      noteLoads acc state pp e1
      noteLoads acc state pp e2
    | Ite(Cond = cond; TrueExpr = e1; FalseExpr = e2) ->
      noteLoads acc state pp cond
      noteLoads acc state pp e1
      noteLoads acc state pp e2
    | ExprList(Elements = es) ->
      es |> List.iter (noteLoads acc state pp)
    | _ ->
      ()

  let private noteStmt acc state stmt pp =
    match stmt with
    | Put(Src = e) | Jmp(Target = e) | InterJmp(Target = e)
    | ExternalCall(Call = e) ->
      noteLoads acc state pp e
    | Store(Addr = addr; Value = value) ->
      note acc state pp ReferenceKind.Write addr
      noteLoads acc state pp addr
      noteLoads acc state pp value
    | CJmp(Cond = cond; TrueTarget = e1; FalseTarget = e2)
    | InterCJmp(Cond = cond; TrueTarget = e1; FalseTarget = e2) ->
      noteLoads acc state pp cond
      noteLoads acc state pp e1
      noteLoads acc state pp e2
    | _ ->
      ()

  /// Collects the constant addresses that the instructions of the given CFG
  /// of the function at the given entry point read or write, sorted by the
  /// address of the instruction, along a constant propagation that computes
  /// the whole CFG afresh. The propagation lifts the statements that the BBLs
  /// of a done function released, which they release again afterwards.
  let collect hdl entryPoint tracksCallClobbers (cfg: LowUIRCFG) =
    let provider = RegisterInitialValueProvider.createForFunction hdl entryPoint
    let cp = ConstantPropagation(hdl, cfg.Vertices, provider, entryPoint)
    let state = cp.State
    state.TracksCallClobbers <- tracksCallClobbers
    (cp :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
    let acc = HashSet()
    for v in cfg.Vertices do
      if v.VData.Internals.IsAbstract then
        ()
      else
        for stmt, pp in state.GetStmtInfos v do noteStmt acc state stmt pp
    for v in cfg.Vertices do v.VData.ReleaseStatements()
    Seq.toArray acc |> Array.sort

// vim: set tw=80 sts=2 sw=2:
