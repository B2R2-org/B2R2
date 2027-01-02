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

/// Finds the addresses of code and of global variables that a function takes:
/// it hands them on to another function or keeps them, so that others than the
/// instructions that name what lies there may reach it.
[<RequireQualifiedAccess>]
module internal B2R2.MiddleEnd.ControlFlowAnalysis.Strategies.TakenAddresses

open System
open System.Collections.Generic
open System.Runtime.CompilerServices
open B2R2
open B2R2.ABI
open B2R2.BinIR.LowUIR
open B2R2.FrontEnd
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies.FunctionIdentificationCommon
open B2R2.MiddleEnd.DataFlow

/// Notes the given value if it is the address of code or of a global variable
/// that may change.
let private note (hdl: BinHandle) (taken: HashSet<Addr>) value =
  match value with
  | ConstantDomain.Const bv ->
    let target = bv.ToUInt64()
    let isTaken =
      hdl.File.IsValidAddr target
      && (hdl.File.IsExecutableAddr target
          || LoaderOnlyMemory.mayChange hdl.File target)
    if isTaken then taken.Add target |> ignore else ()
  | _ ->
    ()

/// Notes the addresses that the call at the given abstract vertex hands to its
/// callee in registers. Those that it hands on the stack, it stores.
let private noteHandedOn hdl state cfg taken absV =
  for arg in (hdl: BinHandle).Conventions.Calling.IntArgs do
    match arg with
    | ArgLocation.Reg rid ->
      PassedArgument.tryFind state cfg absV (Regular rid)
      |> Option.iter (note hdl taken)
    | _ ->
      ()

/// Notes the address that the given expression gives, as the data flow tells,
/// or as it is if the code counts from the GOT where the data flow does not.
let private noteHeld hdl (state: LowUIRSparseDataFlow.State<_>) taken pp value =
  match state.Scheme.EvalExpr(pp, value) with
  | ConstantDomain.Const _ as value ->
    note hdl taken value
  | _ ->
    match GlobalPointers.tryCountFromGOT hdl value with
    | Some addr when LoaderOnlyMemory.mayChange hdl.File addr ->
      taken.Add addr |> ignore
    | _ ->
      ()

/// Notes the addresses that the given block stores. Instructions of Intel code
/// name the variable that they access, so an address that the block holds in a
/// register there is taken as well.
let private noteKept hdl (state: LowUIRSparseDataFlow.State<_>) taken v =
  let wordType = WordSize.toRegType (hdl: BinHandle).ISA.WordSize
  let isIntel = hdl.ISA.Arch = Architecture.Intel
  for stmt, pp in state.GetStmtInfos v do
    match stmt with
    | Store(Value = value) when Expr.typeOf value = wordType ->
      state.Scheme.EvalExpr(pp, value) |> note hdl taken
    | Put(Dst = Var _; Src = value)
      when isIntel && Expr.typeOf value = wordType ->
      noteHeld hdl state taken pp value
    | _ ->
      ()

let private read hdl entry (cfg: LowUIRCFG) =
  let provider = RegisterInitialValueProvider.createForFunction hdl entry
  let cp = ConstantPropagation(hdl, cfg.Vertices, provider, entry)
  (cp :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
  let taken = HashSet<Addr>()
  for v in cfg.Vertices do
    if v.VData.Internals.IsAbstract then noteHandedOn hdl cp.State cfg taken v
    else noteKept hdl cp.State taken v
  for v in cfg.Vertices do v.VData.ReleaseStatements()
  Seq.toArray taken

/// The addresses that each function takes, by its CFG, with the counts of its
/// vertices and edges, as reading them takes a constant propagation over the
/// whole function, while most functions stay the same from round to round.
let private takenByCFG =
  ConditionalWeakTable<LowUIRCFG, int * int * Addr[]>()

/// Checks if any of the given functions, each given by its entry and its CFG,
/// takes an address from lo up to hi, reading each anew only once it has
/// changed. Only those that may name such an address are worth reading, where
/// the bytes of the code tell.
let isAnyWithin hdl (fns: struct (Addr * LowUIRCFG)[]) lo hi =
  let fns =
    match AddressMentions.tryFindWithin hdl lo hi with
    | Some places ->
      fns |> Array.filter (fun struct (_, cfg) -> holdsAnyOf places cfg)
    | None ->
      fns
  let isWithin addr = lo <= addr && addr <= hi
  fns
  |> ParallelArray.map (fun struct (entry, cfg) ->
    readCFGOnce takenByCFG (read hdl entry) cfg |> Array.exists isWithin)
  |> Array.exists id
