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

namespace B2R2.MiddleEnd.BinGraph

open System
open System.Collections.Generic

/// Represents a vertex of a mutable graph, which holds the edges into and out
/// of it, in the order that the graph added them, so that the graph needs no
/// table of them by vertex. A CFG of a big binary has millions of vertices,
/// most with an edge or two either way, for which such a table and the lists
/// that it holds would cost several times the edges themselves.
type internal AdjacentVertex<'V, 'E when 'V: equality and 'E: equality>
  (id, data: VertexData<'V> | null) =
  inherit Vertex<'V>(id, data)

  let mutable preds = Array.Empty<Edge<'V, 'E>>()

  let mutable predCount = 0

  let mutable succs = Array.Empty<Edge<'V, 'E>>()

  let mutable succCount = 0

  /// Appends the edge to the given edges, of which the first count are in
  /// use, growing them by one up to two edges, and twofold past.
  static let append (edges: Edge<'V, 'E>[]) count edge =
    let edges =
      if count < edges.Length then
        edges
      else
        let size = if count < 2 then count + 1 else count * 2
        let grown = Array.zeroCreate size
        Array.blit edges 0 grown 0 count
        grown
    edges[count] <- edge
    edges

  /// Removes the edges that the predicate answers true for from the given
  /// edges, of which the first count are in use, keeping the order of the
  /// rest, and returns how many remain.
  static let removeWhere (edges: Edge<'V, 'E>[]) count pred =
    let mutable kept = 0
    for i in 0 .. count - 1 do
      let e = edges[i]
      if pred e then
        ()
      else
        edges[kept] <- e
        kept <- kept + 1
    Array.fill edges kept (count - kept) Unchecked.defaultof<_>
    kept

  /// Gets the edges into this vertex, of which the first PredCount are in use.
  member _.Preds with get() = preds

  /// Gets how many edges come into this vertex.
  member _.PredCount with get() = predCount

  /// Gets the edges out of this vertex, of which the first SuccCount are in
  /// use.
  member _.Succs with get() = succs

  /// Gets how many edges go out of this vertex.
  member _.SuccCount with get() = succCount

  /// Adds the given edge into this vertex.
  member _.AddPred edge =
    preds <- append preds predCount edge
    predCount <- predCount + 1

  /// Adds the given edge out of this vertex.
  member _.AddSucc edge =
    succs <- append succs succCount edge
    succCount <- succCount + 1

  /// Removes the edges into this vertex that the predicate answers true for.
  member _.RemovePreds pred =
    predCount <- removeWhere preds predCount pred

  /// Removes the edges out of this vertex that the predicate answers true for.
  member _.RemoveSuccs pred =
    succCount <- removeWhere succs succCount pred

/// Represents a directed graph that is modified in place, keeping its state
/// in hash tables of its own.
type MutableDiGraph<'V, 'E when 'V: equality and 'E: equality>
  private(initialID: VertexID) =

  let vertices = Dictionary<VertexID, AdjacentVertex<'V, 'E>>()

  (* The key is a struct tuple, for a reference tuple would put one allocation
     on every lookup, and looking an edge up is what most of the modifying
     operations start with. *)
  let edges = Dictionary<struct (VertexID * VertexID), Edge<'V, 'E>>()

  let exits = HashSet<IVertex<'V>>()

  let mutable id = initialID

  let roots = List<IVertex<'V>>()

  (* The adjacency lists of a vertex hold the edges rather than their far
     endpoints, which is what lets the edges of a vertex be handed out without
     a lookup of their own, and is what the persistent graph holds, too.
     Reading the endpoints out of them one by one is what keeps an accessor to
     the single allocation of its result; mapping over them would add one
     more. *)
  let toSrcArray (v: AdjacentVertex<'V, 'E>) =
    let arr = Array.zeroCreate v.PredCount
    let preds = v.Preds
    for i in 0 .. v.PredCount - 1 do arr[i] <- preds[i].First
    arr

  let toDstArray (v: AdjacentVertex<'V, 'E>) =
    let arr = Array.zeroCreate v.SuccCount
    let succs = v.Succs
    for i in 0 .. v.SuccCount - 1 do arr[i] <- succs[i].Second
    arr

  (* A vertex belongs to this graph only when it is the very object we store
     for its ID. Comparing IDs is not enough, because a vertex of another
     graph can carry an ID we also use. *)
  let tryFindOwn (v: IVertex<'V>): AdjacentVertex<'V, 'E> | null =
    match vertices.TryGetValue v.ID with
    | true, v' when obj.ReferenceEquals(v', v) -> v'
    | _ -> null

  let isOwnVertex v = not (isNull (tryFindOwn v))

  (* An edge is this graph's own only when its endpoints are the very objects
     the given ones are, for the same reason. *)
  let hasOwnEnds (edge: Edge<'V, 'E>) src dst =
    obj.ReferenceEquals(edge.First, src)
    && obj.ReferenceEquals(edge.Second, dst)

  let findOwnVertex (v: IVertex<'V>) =
    match tryFindOwn v with
    | null -> GraphUtils.raiseVertexNotFoundByID v.ID
    | own -> own

  (* An edge of this graph joins vertices of its own, so either end is the
     object the graph made for it. *)
  let ownEnd (v: IVertex<'V>) = v :?> AdjacentVertex<'V, 'E>

  let addVertex (data: VertexData<'V>) (vid: VertexID) =
    let v = AdjacentVertex<'V, 'E>(vid, data)
    if roots.Count = 0 then roots.Add v else ()
    vertices.Add(vid, v) |> ignore
    exits.Add v |> ignore
    v :> IVertex<'V>

  let addVertexWithData (data: VertexData<'V>) =
    id <- id + 1
    addVertex data id

  let addVertexWithDataAndID (data: VertexData<'V>) (vid: VertexID) =
    GraphUtils.checkVertexIDNotReserved vid
    GraphUtils.checkVertexIDNotTaken (vertices.ContainsKey vid) vid
    id <- max id vid
    addVertex data vid

  let addEdge (src: IVertex<'V>) (dst: IVertex<'V>) label hasLabel =
    let src = findOwnVertex src
    let dst = findOwnVertex dst
    let key = struct (src.ID, dst.ID)
    if edges.ContainsKey key then
      ()
    else
      let edge = Edge(src, dst, label, hasLabel)
      edges[key] <- edge
      src.AddSucc edge
      dst.AddPred edge
      exits.Remove src |> ignore

  let removeEdge (src: IVertex<'V>) (dst: IVertex<'V>) =
    let src = findOwnVertex src
    let dst = findOwnVertex dst
    let srcID = src.ID
    let dstID = dst.ID
    src.RemoveSuccs(fun e -> e.Second.ID = dstID)
    dst.RemovePreds(fun e -> e.First.ID = srcID)
    if src.SuccCount = 0 then exits.Add src |> ignore else ()
    edges.Remove(struct (srcID, dstID)) |> ignore

  (* The edges of a vertex to go leave only the lists of its neighbors, as its
     own lists go with it. Removing each edge from both lists instead would
     walk the list of the vertex once for every edge, which costs the square
     of the edges of a vertex that a hundred thousand others call. *)
  let removeVertex v =
    let v = findOwnVertex v
    let vid = v.ID
    for i in 0 .. v.PredCount - 1 do
      let src = ownEnd v.Preds[i].First
      if src.ID <> vid then
        src.RemoveSuccs(fun e -> e.Second.ID = vid)
        if src.SuccCount = 0 then exits.Add src |> ignore else ()
      else
        ()
      edges.Remove(struct (src.ID, vid)) |> ignore
    for i in 0 .. v.SuccCount - 1 do
      let dst = ownEnd v.Succs[i].Second
      if dst.ID <> vid then dst.RemovePreds(fun e -> e.First.ID = vid) else ()
      edges.Remove(struct (vid, dst.ID)) |> ignore
    vertices.Remove vid |> ignore
    exits.Remove v |> ignore
    roots.Remove v |> ignore

  let addRoot v =
    let v = findOwnVertex v
    if roots.Contains v then () else roots.Add v

  let setRoots vs =
    let vs =
      vs |> Seq.map (fun v -> findOwnVertex v :> IVertex<'V>) |> Seq.toArray
    roots.Clear()
    roots.AddRange vs

  let tryFindVertexBy fn =
    vertices.Values
    |> Seq.tryFind (fun v -> fn (v :> IVertex<'V>))
    |> Option.map (fun v -> v :> IVertex<'V>)

  let toVertexArray () =
    let arr = Array.zeroCreate vertices.Count
    let mutable i = 0
    for v in vertices.Values do
      arr[i] <- v :> IVertex<'V>
      i <- i + 1
    arr

  let clone () =
    let g = MutableDiGraph<'V, 'E>(id)
    let ig = g :> IMutableDiGraph<'V, 'E>
    for v in vertices.Values do ig.AddVertexCopy v |> ignore
    for e in edges.Values do g.CopyEdgeFrom e
    for v in vertices.Values do g.CopyAdjacencyOrder v
    g.CopyRootsFrom roots
    g

  new() = MutableDiGraph 0

  /// Returns a copy of this graph, which can be modified without affecting
  /// this graph. The copy holds vertices of its own, each carrying the ID of
  /// the one it stands for, so a vertex of this graph crosses over to the copy
  /// by its name. A persistent graph forks by taking a snapshot
  /// instead, which costs no copy at all, hence this is not an operation both
  /// of the protocols offer.
  member _.Clone() = clone ()

  /// Checks whether a vertex of the given ID belongs to this graph. An ID
  /// names a vertex only within the graph that handed it out, hence this is a
  /// service of a graph holding a name index rather than of a graph as such.
  /// Use `Contains` when a vertex, not an ID, is what one has at hand.
  member _.HasVertexByID(vid) = vertices.ContainsKey vid

  /// Finds the vertex of the given ID, raising `VertexNotFoundException` when
  /// this graph holds no such vertex.
  member _.FindVertexByID(vid) =
    match vertices.TryGetValue vid with
    | true, v -> v :> IVertex<'V>
    | false, _ -> GraphUtils.raiseVertexNotFoundByID vid

  /// Finds the vertex of the given ID, answering None when this graph holds no
  /// such vertex.
  member _.TryFindVertexByID(vid) =
    match vertices.TryGetValue vid with
    | true, v -> Some(v :> IVertex<'V>)
    | false, _ -> None

  /// Adds a copy of the given edge, keeping the absence of its label.
  member private _.CopyEdgeFrom(e: Edge<'V, 'E>) =
    let src = vertices[e.First.ID]
    let dst = vertices[e.Second.ID]
    addEdge src dst e.RawLabel e.HasLabel

  /// Rewrites the adjacency lists of the copy of the given vertex to follow
  /// the order of its own. Copying the edges above adds them in whatever order
  /// the edge table hands them out, which is not the order the original was
  /// built in, and adjacency order is what a traversal order follows.
  member private _.CopyAdjacencyOrder(orig: AdjacentVertex<'V, 'E>) =
    let copy = vertices[orig.ID]
    let reorder (dst: Edge<'V, 'E>[]) (src: Edge<'V, 'E>[]) count =
      for i in 0 .. count - 1 do
        let e = src[i]
        dst[i] <- edges[struct (e.First.ID, e.Second.ID)]
    reorder copy.Succs orig.Succs orig.SuccCount
    reorder copy.Preds orig.Preds orig.PredCount

  /// Replaces the roots of this graph with the ones matching the given.
  member private _.CopyRootsFrom(rs: List<IVertex<'V>>) =
    rs |> Seq.map (fun r -> vertices[r.ID]) |> setRoots

  interface IDiGraph<'V, 'E> with

    member _.VertexCount with get() = vertices.Count

    member _.EdgeCount with get() = edges.Count

    member _.Vertices with get() = toVertexArray ()

    member _.Edges with get() = GraphUtils.toArray edges.Values

    member _.Exits with get() = GraphUtils.toArray exits

    member _.Roots with get() = GraphUtils.toArray roots

    member _.SingleRoot with get() = GraphUtils.singleRoot roots

    member _.ImplementationType with get() = Mutable

    member _.IsEmpty with get() = vertices.Count = 0

    member _.Contains v = isOwnVertex v

    member _.HasEdge(src, dst) =
      match edges.TryGetValue(key = struct (src.ID, dst.ID)) with
      | true, edge -> hasOwnEnds edge src dst
      | false, _ -> false

    member _.FindVertexBy fn = GraphUtils.findVertexBy tryFindVertexBy fn

    member _.TryFindVertexBy fn = tryFindVertexBy fn

    member _.FindVertexByData data =
      GraphUtils.findVertexByData tryFindVertexBy data

    member _.TryFindVertexByData data =
      GraphUtils.tryFindVertexByData tryFindVertexBy data

    member _.FindEdge(src: IVertex<'V>, dst: IVertex<'V>) =
      match edges.TryGetValue(key = struct (src.ID, dst.ID)) with
      | true, edge when hasOwnEnds edge src dst -> edge
      | _ -> raise EdgeNotFoundException

    member _.TryFindEdge(src: IVertex<'V>, dst: IVertex<'V>) =
      match edges.TryGetValue(key = struct (src.ID, dst.ID)) with
      | true, edge when hasOwnEnds edge src dst -> Some edge
      | _ -> None

    member _.GetPreds(v: IVertex<'V>) =
      match tryFindOwn v with
      | null -> [||]
      | own -> toSrcArray own

    member _.GetPredEdges(v: IVertex<'V>) =
      match tryFindOwn v with
      | null -> [||]
      | own -> Array.sub own.Preds 0 own.PredCount

    member _.GetSuccs(v: IVertex<'V>) =
      match tryFindOwn v with
      | null -> [||]
      | own -> toDstArray own

    member _.GetSuccEdges(v: IVertex<'V>) =
      match tryFindOwn v with
      | null -> [||]
      | own -> Array.sub own.Succs 0 own.SuccCount

    member this.Reverse vs = ReversedDiGraph(this, Seq.toArray vs)

  interface IMutableDiGraph<'V, 'E> with

    member _.AddVertex v = addVertexWithData (VertexData v)

    member _.AddVertex(v, vid) = addVertexWithDataAndID (VertexData v) vid

    member _.AddVertex() = addVertexWithData null

    member _.AddVertexCopy(v: IVertex<'V>) =
      if v.HasData then addVertexWithDataAndID (VertexData v.VData) v.ID
      else addVertexWithDataAndID null v.ID

    member _.RemoveVertex v = removeVertex v

    member _.AddEdge(src: IVertex<'V>, dst: IVertex<'V>, label) =
      addEdge src dst label true

    member _.AddEdge(src: IVertex<'V>, dst: IVertex<'V>) =
      addEdge src dst Unchecked.defaultof<'E> false

    member _.RemoveEdge(src: IVertex<'V>, dst: IVertex<'V>) =
      removeEdge src dst

    member _.RemoveEdge(edge: Edge<'V, 'E>) =
      removeEdge edge.First edge.Second

    member _.AddRoot v = addRoot v

    member _.SetRoots vs = setRoots vs
