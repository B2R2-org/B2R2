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

namespace B2R2.MiddleEnd.ControlFlowGraph

open System.Collections.Generic
open B2R2.MiddleEnd.BinGraph

/// Represents a CFG where each node is an IR-level basic block. This is the
/// main data structure that we use to represent the control flow graph of a
/// function. This is the graph interface itself, so that a CFG is a mutable
/// graph or a persistent one without a caller having to know which.
type LowUIRCFG = IMutableDiGraph<LowUIRBasicBlock, CFGEdgeKind>

/// <summary>
/// Provides a way to create a
/// <see cref="T:B2R2.MiddleEnd.ControlFlowGraph.LowUIRCFG"/>.
/// </summary>
[<RequireQualifiedAccess>]
module LowUIRCFG =
  /// Creates an empty CFG of the given implementation type.
  let create t: LowUIRCFG = GraphFactory.create t

  /// Gives back the room that the given CFG has taken to grow, once it is done
  /// growing.
  let internal trimExcess (g: LowUIRCFG) =
    match g with
    | :? CompactDiGraph<LowUIRBasicBlock, CFGEdgeKind> as g -> g.TrimExcess()
    | _ -> ()

  /// Collects the vertices that the given CFG reaches from the given ones
  /// through the edges whose kinds the given predicate admits.
  let private collectReached (g: LowUIRCFG) admits starts =
    let reached = HashSet<IVertex<LowUIRBasicBlock>>()
    let work = Stack<IVertex<LowUIRBasicBlock>>(starts: IVertex<_>[])
    while work.Count > 0 do
      let v = work.Pop()
      if reached.Add v then
        for e in g.GetSuccEdges v do
          if admits e.Label then work.Push e.Second else ()
      else
        ()
    reached

  /// Checks if the given CFG has an edge to code that the runtime calls, which
  /// hardly any has.
  let private hasCallbackEdge (g: LowUIRCFG) =
    match g with
    | :? CompactDiGraph<LowUIRBasicBlock, CFGEdgeKind> as g ->
      g.ExistsLabel CFGEdgeKind.isRuntimeCallback
    | _ ->
      g.Edges |> Array.exists (fun e -> CFGEdgeKind.isRuntimeCallback e.Label)

  /// Collects the vertices of the given CFG that only an edge to code that
  /// the runtime calls leads to, as CFGEdgeKind.isRuntimeCallback tells,
  /// rather than the code that the function runs from its roots.
  let private collectCallbackCode (g: LowUIRCFG) =
    if not (hasCallbackEdge g) then
      HashSet()
    else
      let callees =
        g.Edges
        |> Array.filter (fun e -> CFGEdgeKind.isRuntimeCallback e.Label)
        |> Array.map (fun e -> e.Second)
      let isOwnFlow = CFGEdgeKind.isRuntimeCallback >> not
      let called = collectReached g (fun _ -> true) callees
      called.ExceptWith(collectReached g isOwnFlow g.Roots)
      called

  /// Returns the vertices of the code that the function of the given CFG runs
  /// itself: all but those of the code that the runtime calls, which returns
  /// to the runtime rather than to the caller of the function.
  let findOwnVertices (g: LowUIRCFG) =
    let callbackCode = collectCallbackCode g
    g.Vertices |> Array.filter (callbackCode.Contains >> not)

  /// Returns the exits of the code that the function of the given CFG runs
  /// itself, as findOwnVertices tells, which are those it may leave through.
  let findOwnExits (g: LowUIRCFG) =
    let callbackCode = collectCallbackCode g
    g.Exits |> Array.filter (callbackCode.Contains >> not)
