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

/// Represents a call as it sits in its slot of a call graph, which names the
/// calls next to it among those of its caller and among those to its callee by
/// their slots, or -1 where there is none.
[<Struct; NoEquality; NoComparison>]
type private CallSlot =
  val mutable Caller: Addr

  val mutable Callee: Addr

  /// The next call of the caller, or the next free slot if this is one.
  val mutable NextOfCaller: int

  val mutable PrevOfCaller: int

  val mutable NextToCallee: int

  val mutable PrevToCallee: int

/// Represents a call graph that keeps the callers and the callees of each
/// function in the order that their calls were added, and drops a call in
/// constant time however many callers its callee has. A function that reports
/// a failure may have hundreds of thousands, each of which drops its call
/// whenever it is built again. The calls lie in one array rather than in lists
/// of their own, as a big binary has millions of them.
type private OrderedCallGraph() =
  let mutable slots = Array.zeroCreate<CallSlot> 16

  let mutable used = 0

  /// The first of the free slots, or -1.
  let mutable free = -1

  /// The slot of each call by its caller and its callee.
  let calls = Dictionary<struct (Addr * Addr), int>()

  /// The first and the last of the calls to each function.
  let callsTo = Dictionary<Addr, struct (int * int)>()

  /// The first and the last of the calls of each function.
  let callsOf = Dictionary<Addr, struct (int * int)>()

  let firstOf (ends: Dictionary<Addr, struct (int * int)>) addr =
    match ends.TryGetValue addr with
    | true, struct (first, _) -> first
    | false, _ -> -1

  let takeSlot () =
    if free >= 0 then
      let slot = free
      free <- slots[slot].NextOfCaller
      slot
    else
      if used = slots.Length then System.Array.Resize(&slots, 2 * used) else ()
      used <- used + 1
      used - 1

  let appendToCaller caller slot =
    match callsOf.TryGetValue caller with
    | true, struct (first, last) ->
      slots[last].NextOfCaller <- slot
      slots[slot].PrevOfCaller <- last
      callsOf[caller] <- struct (first, slot)
    | false, _ ->
      slots[slot].PrevOfCaller <- -1
      callsOf[caller] <- struct (slot, slot)
    slots[slot].NextOfCaller <- -1

  let appendToCallee callee slot =
    match callsTo.TryGetValue callee with
    | true, struct (first, last) ->
      slots[last].NextToCallee <- slot
      slots[slot].PrevToCallee <- last
      callsTo[callee] <- struct (first, slot)
    | false, _ ->
      slots[slot].PrevToCallee <- -1
      callsTo[callee] <- struct (slot, slot)
    slots[slot].NextToCallee <- -1

  /// Notes that the calls of the function at the given address start and end
  /// with the given ones from now on, or that there are none left.
  let setEnds (ends: Dictionary<Addr, struct (int * int)>) addr first last =
    if first < 0 then ends.Remove addr |> ignore
    else ends[addr] <- struct (first, last)

  let unlinkFromCaller slot =
    let caller = slots[slot].Caller
    let prev, next = slots[slot].PrevOfCaller, slots[slot].NextOfCaller
    let struct (first, last) = callsOf[caller]
    if prev >= 0 then slots[prev].NextOfCaller <- next else ()
    if next >= 0 then slots[next].PrevOfCaller <- prev else ()
    if prev < 0 then setEnds callsOf caller next last
    elif next < 0 then setEnds callsOf caller first prev
    else ()

  let unlinkFromCallee slot =
    let callee = slots[slot].Callee
    let prev, next = slots[slot].PrevToCallee, slots[slot].NextToCallee
    let struct (first, last) = callsTo[callee]
    if prev >= 0 then slots[prev].NextToCallee <- next else ()
    if next >= 0 then slots[next].PrevToCallee <- prev else ()
    if prev < 0 then setEnds callsTo callee next last
    elif next < 0 then setEnds callsTo callee first prev
    else ()

  /// Adds the call from the given caller to the given callee, unless there is
  /// one already.
  member _.AddCall(caller, callee) =
    let key = struct (caller, callee)
    if calls.ContainsKey key then
      ()
    else
      let slot = takeSlot ()
      slots[slot].Caller <- caller
      slots[slot].Callee <- callee
      appendToCaller caller slot
      appendToCallee callee slot
      calls[key] <- slot

  /// Removes the call from the given caller to the given callee, if any.
  member _.RemoveCall(caller, callee) =
    let mutable slot = 0
    if calls.Remove(struct (caller, callee), &slot) then
      unlinkFromCaller slot
      unlinkFromCallee slot
      slots[slot].NextOfCaller <- free
      free <- slot
    else
      ()

  /// Gets the callers of the given function in the order of their calls.
  member _.GetCallers callee =
    let callers = List<Addr>()
    let mutable slot = firstOf callsTo callee
    while slot >= 0 do
      callers.Add slots[slot].Caller
      slot <- slots[slot].NextToCallee
    if callers.Count = 0 then [||] else callers.ToArray()

  /// Checks if a caller of the given function satisfies the given predicate,
  /// going through the callers without copying them.
  member _.ExistsCaller(callee, pred: Addr -> bool) =
    let mutable slot = firstOf callsTo callee
    let mutable found = false
    while not found && slot >= 0 do
      found <- pred slots[slot].Caller
      slot <- slots[slot].NextToCallee
    found

  /// Applies the given action to each callee of the given function, going
  /// through the callees without copying them, which the action leaves as
  /// they are.
  member _.IterCallees(caller, action: Addr -> unit) =
    let mutable slot = firstOf callsOf caller
    while slot >= 0 do
      action slots[slot].Callee
      slot <- slots[slot].NextOfCaller

  /// Gets the callees of the given function in the order of its calls.
  member this.GetCallees caller =
    let callees = List<Addr>()
    this.IterCallees(caller, callees.Add)
    if callees.Count = 0 then [||] else callees.ToArray()

  /// Removes the given function along with its calls in both directions.
  member this.RemoveFunction addr =
    for caller in this.GetCallers addr do this.RemoveCall(caller, addr)
    for callee in this.GetCallees addr do this.RemoveCall(addr, callee)

/// Represents a map from a function (callee) to its caller functions. This is
/// not thread-safe, and thus should be used only by TaskManager.
type internal FunctionDependenceMap() =
  /// A temporary call graph that only contains unconfirmed edges.
  let tg: IMutableDiGraph<Addr, unit> = GraphFactory.create Mutable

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

  /// Checks if an immediate **confirmed** caller function of the given callee,
  /// other than the callee itself, satisfies the given predicate.
  member _.ExistsConfirmedCaller(callee: Addr, pred) =
    cg.ExistsCaller(callee, fun caller -> caller <> callee && pred caller)

  /// Checks if a function other than the given callee itself waits for it to
  /// be done, as the temporary graph holds its call.
  member _.IsAwaited(callee: Addr) =
    match tgVertices.TryGetValue callee with
    | true, v -> not (Array.isEmpty (tg.GetPreds v))
    | false, _ -> false

  /// Checks if the given callee has an immediate caller function other than
  /// itself, whether the temporary graph or the call graph holds its call.
  member _.HasCaller(callee: Addr) =
    let hasTemp =
      match tgVertices.TryGetValue callee with
      | true, v -> tg.GetPreds v |> Array.exists (fun p -> p.VData <> callee)
      | false, _ -> false
    hasTemp || cg.ExistsCaller(callee, fun caller -> caller <> callee)

  /// Checks if every immediate caller function of the given callee other than
  /// itself satisfies the given predicate, whether the temporary graph or the
  /// call graph holds its call.
  member _.AllCallersSatisfy(callee: Addr, pred) =
    let violates caller = caller <> callee && not (pred caller)
    let tempsSatisfy =
      match tgVertices.TryGetValue callee with
      | true, v -> tg.GetPreds v |> Array.exists (_.VData >> violates) |> not
      | false, _ -> true
    tempsSatisfy && not (cg.ExistsCaller(callee, violates))

  /// Applies the given action to each immediate **confirmed** callee function
  /// of the given caller from the call graph, other than the caller itself.
  member _.IterConfirmedCallees(caller: Addr, action) =
    cg.IterCallees(caller, fun callee ->
      if callee <> caller then action callee else ())

  /// Applies the given action to each immediate callee function of the given
  /// caller other than the caller itself, whether the temporary graph or the
  /// call graph holds the call. The action leaves the graphs as they are.
  member this.IterCallees(caller: Addr, action) =
    match tgVertices.TryGetValue caller with
    | true, v ->
      for succ in tg.GetSuccs v do
        if succ.VData <> caller then action succ.VData else ()
    | false, _ ->
      ()
    this.IterConfirmedCallees(caller, action)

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
