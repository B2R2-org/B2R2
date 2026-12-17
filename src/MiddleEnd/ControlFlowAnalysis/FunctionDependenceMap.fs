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
open B2R2.MiddleEnd.BinGraph

/// Represents a call graph that keeps the callers and the callees of each
/// function in the order that their calls were added, and drops a call in
/// constant time however many callers its callee has. A function that reports
/// a failure may have hundreds of thousands, each of which drops its call
/// whenever it is built again.
type private OrderedCallGraph() =
  let callers = Dictionary<Addr, LinkedList<Addr>>()

  let callees = Dictionary<Addr, LinkedList<Addr>>()

  /// The nodes of each call in the list of the callees of its caller and in
  /// the list of the callers of its callee.
  let calls =
    Dictionary<struct (Addr * Addr),
               struct (LinkedListNode<Addr> * LinkedListNode<Addr>)>()

  let listOf (lists: Dictionary<Addr, LinkedList<Addr>>) addr =
    match lists.TryGetValue addr with
    | true, list ->
      list
    | false, _ ->
      let list = LinkedList<Addr>()
      lists[addr] <- list
      list

  let toArray (lists: Dictionary<Addr, LinkedList<Addr>>) addr =
    match lists.TryGetValue addr with
    | true, list -> Seq.toArray list
    | false, _ -> [||]

  /// Adds the call from the given caller to the given callee, unless there is
  /// one already.
  member _.AddCall(caller, callee) =
    let key = struct (caller, callee)
    if calls.ContainsKey key then
      ()
    else
      let calleeNode = (listOf callees caller).AddLast(callee: Addr)
      let callerNode = (listOf callers callee).AddLast(caller: Addr)
      calls[key] <- struct (calleeNode, callerNode)

  /// Removes the call from the given caller to the given callee, if any.
  member _.RemoveCall(caller, callee) =
    let key = struct (caller, callee)
    match calls.TryGetValue key with
    | true, struct (calleeNode, callerNode) ->
      callees[caller].Remove calleeNode
      callers[callee].Remove callerNode
      calls.Remove key |> ignore
    | false, _ ->
      ()

  /// Gets the callers of the given function in the order of their calls.
  member _.GetCallers callee = toArray callers callee

  /// Gets the callees of the given function in the order of its calls.
  member _.GetCallees caller = toArray callees caller

  /// Removes the given function along with its calls in both directions.
  member this.RemoveFunction addr =
    for caller in this.GetCallers addr do this.RemoveCall(caller, addr)
    for callee in this.GetCallees addr do this.RemoveCall(addr, callee)
    callers.Remove addr |> ignore
    callees.Remove addr |> ignore

/// Represents a map from a function (callee) to its caller functions. This is
/// not thread-safe, and thus should be used only by TaskManager.
type internal FunctionDependenceMap() =
  /// A temporary call graph that only contains unconfirmed edges.
  let tg = MutableDiGraph<Addr, unit>() :> IMutableDiGraph<Addr, unit>

  /// Vertices in the temporary graph.
  let tgVertices = Dictionary<Addr, IVertex<Addr>>()

  /// A regular inter-procedural call graph.
  let cg = OrderedCallGraph()

  let getTGVertex addr =
    match tgVertices.TryGetValue addr with
    | true, v ->
      v
    | false, _ ->
      let v = tg.AddVertex addr
      tgVertices[addr] <- v
      v

  let addTGDependency (caller: IVertex<Addr>) (callee: IVertex<Addr>) =
    if caller = callee then
      () (* skip recursive call *)
    else
#if CFGDEBUG
      dbglog ManagerTid "AddTGDependency"
      <| $"{caller.VData:x} -> {callee.VData:x}"
#endif
      tg.AddEdge(caller, callee)

  let addCGDependency (caller: Addr) callee =
    if caller = callee then
      () (* skip recursive call *)
    else
#if CFGDEBUG
      dbglog ManagerTid "AddCGDependency" $"{caller:x} -> {callee:x}"
#endif
      cg.AddCall(caller, callee)

  let removeTGVertex (v: IVertex<Addr>) =
#if CFGDEBUG
    dbglog ManagerTid "RemoveTGVertex" $"{v.VData:x}"
#endif
    tgVertices.Remove v.VData |> ignore
    tg.RemoveVertex v

  let removeCGVertex (addr: Addr) =
#if CFGDEBUG
    dbglog ManagerTid "RemoveCGVertex" $"{addr:x}"
#endif
    cg.RemoveFunction addr

  let filterOutNonRecursiveCallers calleeAddr callers =
    callers
    |> Array.choose (fun (v: IVertex<Addr>) ->
      if v.VData <> calleeAddr then Some v.VData else None)

  /// Adds a dependency between two functions. When the third parameter is true,
  /// we only update the temporary graph, and when it is false, we update the
  /// call graph.
  member _.AddDependency(caller, callee, isTemp) =
    if isTemp then addTGDependency (getTGVertex caller) (getTGVertex callee)
    else addCGDependency caller callee

  /// Removes a function from the temporary graph and returns the immediate
  /// callers' addresses of the function excluding the recursive calls.
  member _.RemoveTemporary callee =
    let calleeV = getTGVertex callee
    let preds = tg.GetPreds calleeV
    removeTGVertex calleeV
    preds |> filterOutNonRecursiveCallers callee

  /// Removes a function from the call graph and returns the immediate callers'
  /// addresses of the function excluding the recursive calls.
  member _.RemoveConfirmed callee =
    let callers = cg.GetCallers callee
    removeCGVertex callee
    callers |> Array.filter (fun caller -> caller <> callee)

  /// Confirms the temporary dependencies by shifting the dependencies to the
  /// call graph. This function returns the confirmed callers.
  member this.Confirm callee =
    let callers = this.RemoveTemporary callee
    callers |> Array.iter (fun caller -> addCGDependency caller callee)
    callers

  /// Gets the immediate **confirmed** caller functions of the given callee from
  /// the call graph, but excluding the recursive calls.
  member _.GetConfirmedCallers(callee: Addr) =
    cg.GetCallers callee |> Array.filter (fun caller -> caller <> callee)

  /// Returns an array of sets of mutually recursive nodes in the temporary
  /// dependence graph.
  member _.GetCyclicDependencies() =
    SCC.Tarjan.compute tg
    |> Seq.choose (fun scc ->
      if scc.Count > 1 then
        let arr = Array.zeroCreate scc.Count
        let mutable i = 0
        for v in scc do arr[i] <- v.VData; i <- i + 1 done
        Some arr
      else
        None)

  /// Removes call edges (successors) from the given function from both the
  /// temporary and regular call graphs.
  member _.RemoveCallEdgesFrom entryAddr =
    let tgV = getTGVertex entryAddr
    tg.GetSuccs tgV
    |> Array.iter (fun succV -> tg.RemoveEdge(tgV, succV))
    cg.GetCallees entryAddr
    |> Array.iter (fun callee -> cg.RemoveCall(entryAddr, callee))
