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

namespace B2R2.MiddleEnd.BinGraph.Dominance

open System.Collections.Generic
open B2R2.MiddleEnd.BinGraph

/// Represents the Cooper et al.'s dominance frontier algorithm presented in
/// their paper "A Simple, Fast Dominance Algorithm", SPE 2001.
type CooperDominanceFrontier<'V, 'E when 'V: equality and 'E: equality>() =
  (* Collects the immediate dominator of every vertex once, as the runners ask
     for them over and over. *)
  let collectIDoms (vertices: IVertex<_>[]) (dom: IForwardDominance<_>) =
    let idoms = Dictionary<IVertex<_>, IVertex<_> | null>(vertices.Length)
    for v in vertices do idoms[v] <- dom.ImmediateDominator v
    idoms

  (* Counts the given predecessors that the roots reach. *)
  let countReachables (reachables: HashSet<_>) (preds: IVertex<_>[]) =
    let mutable n = 0
    for p in preds do if reachables.Contains p then n <- n + 1 else ()
    n

  (* Adds the given join to the frontier of the given runner. A join reaches a
     runner once from each of its predecessors whose way up passes there, and
     it does so before any other join does, so comparing it with the last one
     that the frontier holds keeps it there once. *)
  let addToFrontier (frontiers: Dictionary<_, List<_>>) runner v =
    match frontiers.TryGetValue runner with
    | true, frontier ->
      if obj.ReferenceEquals(frontier[frontier.Count - 1], v) then ()
      else frontier.Add v
    | false, _ ->
      frontiers[runner] <- List [ v ]

  (* Puts the given join in the frontier of every vertex on the way up the
     dominator tree from the given predecessor of the join, short of the
     immediate dominator of the join. *)
  let walkUp frontiers (idoms: Dictionary<_, _>) pred idomV v =
    let mutable runner = pred
    while not (obj.ReferenceEquals(runner, idomV)) do
      addToFrontier frontiers runner v
      runner <- idoms[runner]

  (* Only a vertex that a join lies past gets a frontier of its own, which
     leaves most vertices of a graph without one. A vertex unreachable from
     the roots has no dominance information, so the edges leaving it are not
     real control flow and thus are ignored. *)
  let computeDF (g: IDiGraph<_, _>) dom =
    let vertices = g.Vertices
    let idoms = collectIDoms vertices dom
    let frontiers = Dictionary<IVertex<_>, List<IVertex<_>>>()
    let roots = g.Roots
    let reachables = GraphUtils.computeReachables g
    for v in vertices do
      let preds = g.GetPreds v
      let n = countReachables reachables preds
      let isJoin = if Array.contains v roots then n > 0 else n > 1
      if isJoin then
        let idomV = idoms[v]
        for p in preds do
          if reachables.Contains p then walkUp frontiers idoms p idomV v
          else ()
      else
        ()
    frontiers

  interface IDominanceFrontierProvider<'V, 'E> with
    member _.CreateIDominanceFrontier(g, dom) =
      let frontiers = computeDF g dom
      { new IDominanceFrontier<'V> with
          member _.DominanceFrontier(v) =
            GraphUtils.checkVertexInGraph g v
            match frontiers.TryGetValue v with
            | true, frontier -> frontier
            | false, _ -> Seq.empty }
