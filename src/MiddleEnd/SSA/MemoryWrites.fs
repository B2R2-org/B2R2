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
open B2R2.Collections
open B2R2.BinIR.SSA
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph

/// Defines the variables in memory, i.e., the stack slots and the global
/// variables, where the code may write them without naming them: at a call and
/// at a store whose address is not known, both of which may write whatever
/// others may reach, and at a store for another variable that overlaps them.
/// It adds the definitions to a graph whose loads and stores at known
/// addresses are variables already, and only those that a read may see, as a
/// function has far more calls and stores than reads of one variable.
module internal MemoryWrites =
  /// Represents the variables that are live at a point: those that the code
  /// may read past it before anything else writes them.
  type LiveVariables = HashSet<VariableKind>

  /// Gets where the given variable lies: whether on the stack, its address
  /// there, and its size in bytes.
  let tryGetRange = function
    | StackVar(rt, offset) ->
      ValueSome struct (true, -(int64 offset), RegType.toByteWidth rt)
    | GlobalVar(rt, addr) ->
      ValueSome struct (false, int64 addr, RegType.toByteWidth rt)
    | _ ->
      ValueNone

  /// Checks if the given variables share any byte.
  let overlaps kind1 kind2 =
    match tryGetRange kind1, tryGetRange kind2 with
    | ValueSome(onStack1, start1, size1), ValueSome(onStack2, start2, size2) ->
      onStack1 = onStack2
      && start1 < start2 + int64 size2
      && start2 < start1 + int64 size1
    | _ ->
      false

  let clobbered kind =
    match kind with
    | StackVar(rt, _) | GlobalVar(rt, _) -> Undefined(rt, "clobbered")
    | _ -> Terminator.impossible ()

  /// Gives what a store that defines one variable leaves in another one that
  /// it overlaps: a part of the former if the store writes every byte of the
  /// latter, or else nothing that the former alone tells.
  let partOf endian stored kind =
    match tryGetRange stored, tryGetRange kind with
    | ValueSome(_, start, size), ValueSome(_, addr, width)
      when start <= addr && addr + int64 width <= start + int64 size ->
      let skipped = int (addr - start)
      let low =
        if endian = Endian.Little then skipped else size - width - skipped
      let rt = RegType.fromByteWidth width
      Extract(Var { Kind = stored; Identifier = -1 }, rt, low * 8)
    | _ ->
      clobbered kind

  /// Adds the variables in memory that the given statement reads to the live
  /// ones, but those that never change.
  let addReads neverChanges (live: LiveVariables) stmt =
    let reads = HashSet()
    match stmt with
    | Def(_, e) -> SSAForm.updateGlobals reads (HashSet()) e
    | Jmp jmp -> SSAForm.updateGlobalsOfJmp reads (HashSet()) jmp
    | _ -> ()
    for kind in reads do
      match kind with
      | StackVar _ | GlobalVar _ when not (neverChanges kind) ->
        live.Add kind |> ignore
      | _ ->
        ()

  /// Steps back over a store for the given variable, which writes each live
  /// one that it overlaps.
  let stepBackOverStore endian define (live: LiveVariables) stored =
    live.Remove stored |> ignore
    for kind in live do
      if overlaps stored kind then define kind (partOf endian stored kind)
      else ()
    live.RemoveWhere(overlaps stored) |> ignore

  /// Steps back over a write to anywhere that others may reach.
  let stepBackOverWrite isReachable define (live: LiveVariables) =
    for kind in live do
      if isReachable kind then define kind (clobbered kind) else ()
    live.RemoveWhere(fun kind -> isReachable kind) |> ignore

  /// Steps back over the given statement, from the variables live past it to
  /// those live before it, handing each live one that the statement may write
  /// without naming it to `define`, along with what it then holds.
  let stepBack endian neverChanges isReachable define live stmt =
    match stmt with
    | Def({ Kind = MemVar }, Store _) ->
      stepBackOverWrite isReachable define live
    | Def({ Kind = (StackVar _ | GlobalVar _) as stored }, _) ->
      stepBackOverStore endian define live stored
    | _ ->
      ()
    addReads neverChanges live stmt

  /// Gathers the variables live at the end of the given vertex.
  let liveAtEnd (liveIns: Dictionary<_, LiveVariables>) (g: IDiGraph<_, _>) v =
    let live = LiveVariables()
    for succ in g.GetSuccs v do
      match liveIns.TryGetValue succ with
      | true, kinds -> live.UnionWith kinds
      | _ -> ()
    live

  /// Finds the variables live at the start of each vertex.
  let findLiveIns step isReachable (g: IDiGraph<SSABasicBlock, _>) =
    let liveIns = Dictionary<IVertex<SSABasicBlock>, LiveVariables>()
    let ignoreDef _ _ = ()
    let work = UniqueQueue<_>()
    for v in g.Vertices do work.Enqueue v
    while work.Count > 0 do
      let v = work.Dequeue()
      let live = liveAtEnd liveIns g v
      for _, stmt in Array.rev v.VData.Internals.Statements do
        step ignoreDef live stmt
      if v.VData.Internals.IsAbstract then
        stepBackOverWrite isReachable ignoreDef live
      else
        ()
      let count =
        match liveIns.TryGetValue v with
        | true, kinds -> kinds.Count
        | _ -> 0
      if live.Count > count then
        liveIns[v] <- live
        for pred in g.GetPreds v do work.Enqueue pred
      else
        ()
    liveIns

  let makeDef kind e =
    ProgramPoint.Fake, Def({ Kind = kind; Identifier = -1 }, e)

  /// Rewrites the statements of the given vertex so that they define each
  /// variable live past a write that does not name it, given those live at the
  /// end of the vertex. A call defines them as it starts.
  let addDefs step isReachable live (blk: ISSABasicBlock) =
    let reversed = ResizeArray()
    for pp, stmt in Array.rev blk.Statements do
      let defs = ResizeArray()
      step (fun kind e -> defs.Add(makeDef kind e)) live stmt
      reversed.AddRange defs
      reversed.Add(pp, stmt)
    if blk.IsAbstract then
      let define kind e = reversed.Add(makeDef kind e)
      stepBackOverWrite isReachable define live
    else
      ()
    if reversed.Count > blk.Statements.Length then
      Seq.rev reversed |> Seq.toArray |> blk.UpdateStatements
    else
      ()

  /// Defines each variable in memory of the given graph wherever the code may
  /// write it without naming it, but those that never change. A call and a
  /// store whose address is not known may write those that others may reach.
  let define endian neverChanges isReachable (ssaCFG: SSACFG) =
    let g = ssaCFG :> IDiGraph<SSABasicBlock, _>
    let step define live stmt =
      stepBack endian neverChanges isReachable define live stmt
    let liveIns = findLiveIns step isReachable g
    for v in g.Vertices do
      addDefs step isReachable (liveAtEnd liveIns g v) v.VData.Internals
