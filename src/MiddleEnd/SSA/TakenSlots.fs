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

namespace B2R2.MiddleEnd.SSA

open System.Collections.Generic
open B2R2
open B2R2.BinIR
open B2R2.BinIR.SSA
open B2R2.FrontEnd
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.DataFlow

/// Tells which stack slots of a function others may reach, as the function
/// takes an address in its frame: it holds the address in a register or stores
/// it, to hand it on or to walk the frame with it, or adds an index to it.
/// Nothing tells how far the object at the address goes, so it may go up to
/// the first slot above it that saves a register, or else to the end of the
/// frame.
type internal TakenSlots(hdl: BinHandle,
                         state: SSASparseDataFlow.State<AddressDomain.Lattice>,
                         ssaCFG: SSACFG) =
  /// The offsets from where the stack pointer points on entry whose addresses
  /// the function takes.
  let taken = SortedSet<int>()

  /// The offsets at which the function saves what a register holds on entry.
  let saves = SortedSet<int>()

  let isStackRelated rid =
    hdl.RegisterFactory.IsStackPointer rid
    || hdl.RegisterFactory.IsFramePointer rid

  let tryGetOffset e =
    match state.EvalExpr e with
    | AddressDomain.OnStack off -> Some(LowUIRAddress.toFrameOffset off)
    | _ -> None

  /// Notes each address in the frame that the given value is or adds to. A
  /// flag that an instruction computes from the stack pointer is none.
  let rec noteValue e =
    match tryGetOffset e, e with
    | Some off, _ ->
      taken.Add off |> ignore
    | None, BinOp((BinOpType.ADD | BinOpType.SUB), _, e1, e2) ->
      noteValue e1
      noteValue e2
    | None, Ite(_, _, e1, e2) ->
      noteValue e1
      noteValue e2
    | None, Load(_, _, addr) ->
      noteAddress addr
    | None, Cast(_, _, e) ->
      noteValue e
    | None, Extract(e, rt, 0) when rt >= 32<rt> ->
      noteValue e
    | _ ->
      ()

  /// Notes each address in the frame that the given address adds to. One that
  /// is known names its slot, which takes nothing.
  and noteAddress addr =
    if Option.isNone (tryGetOffset addr) then noteValue addr else ()

  let noteStore addr src =
    match src, tryGetOffset addr with
    | Var { Kind = RegVar(_, rid, _); Identifier = 0 }, Some off
      when not (isStackRelated rid) || tryGetOffset src = None ->
      saves.Add off |> ignore
    | _ ->
      noteAddress addr
      noteValue src

  let noteStmt = function
    | Def({ Kind = MemVar }, Store(_, _, addr, src)) -> noteStore addr src
    | Def({ Kind = RegVar(_, rid, _) }, _) when isStackRelated rid -> ()
    | Def({ Kind = RegVar _ }, e) -> noteValue e
    | Def(_, e) -> noteAddress e
    | _ -> ()

  do
    for v in (ssaCFG :> IDiGraph<SSABasicBlock, _>).Vertices do
      for _, stmt in v.VData.Internals.Statements do noteStmt stmt

  /// Checks if others may reach any of the bytes at the given offset from
  /// where the stack pointer points on entry, as many as given.
  member _.MayReach(offset, size) =
    let last = offset + size - 1
    let below = taken.GetViewBetween(System.Int32.MinValue, last)
    if below.Count = 0 then
      false
    else
      let start = below.Max
      (start >= 0 || offset < 0)
      && (start >= last || saves.GetViewBetween(start + 1, last).Count = 0)
