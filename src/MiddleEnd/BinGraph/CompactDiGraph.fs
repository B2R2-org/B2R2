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

/// Store the first slot inline. Only vertices with multiple neighbors
/// in the same direction need an array.
[<Struct>]
type internal CompactAdjacency private(count: int, first: int, rest: int[]) =
  member _.Count = count

  member _.Item
    with get i = if i = 0 then first else rest[i - 1]

  member _.Add(slot) =
    match count with
    | 0 ->
      CompactAdjacency(1, slot, Array.empty)
    | n ->
      let mutable items = rest
      if n > items.Length then
        Array.Resize(&items, max 1 (2 * items.Length))
      else
        ()
      items[n - 1] <- slot
      CompactAdjacency(n + 1, first, items)

  member _.Remove(slot) =
    if count = 1 then
      CompactAdjacency()
    else
      let head = if first = slot then rest[0] else first
      let pos =
        if first = slot then 0 else Array.IndexOf(rest, slot, 0, count - 1)
      let length = count - pos - 2
      if length > 0 then Array.Copy(rest, pos + 1, rest, pos, length) else ()
      let items = if count = 2 then Array.empty else rest
      CompactAdjacency(count - 1, head, items)

  member this.Remap(mapping: int[]) =
    let mutable copy = CompactAdjacency()
    for i = 0 to count - 1 do copy <- copy.Add(mapping[this[i]])
    copy

type internal CompactVertex<'V when 'V: equality>
  (id: VertexID, data: 'V voption) =
  member _.ID = id

  member val Preds = CompactAdjacency() with get, set

  member val Succs = CompactAdjacency() with get, set

  interface IVertex<'V> with
    member _.ID = id

    member _.VData =
      match data with
      | ValueSome value -> value
      | ValueNone -> raise DummyDataAccessException

    member _.HasData = data.IsSome

  interface IFormattable with
    member this.ToString(_, _) = this.ToString()

  override _.ToString() =
    match data with
    | ValueSome value -> $"Vertex({value})"
    | ValueNone -> $"Vertex(#{id})"

  override _.GetHashCode() = id

  override this.Equals(other) = obj.ReferenceEquals(this, other)

/// Keep insertion slots stable and reuse holes in dictionary order. Only
/// vertices outside their natural slot need an entry in the side index.
type private VertexIndex<'V when 'V: equality>() =
  let slots = ResizeArray<CompactVertex<'V> | null>()
  let mutable free: Stack<int> | null = null
  let mutable moved: Dictionary<int, int> | null = null

  let locate id =
    let direct = id > 0 && id <= slots.Count
    let v: CompactVertex<'V> | null =
      if direct then slots[id - 1] else null
    match v with
    | v when not (isNull v) && v.ID = id ->
      id - 1
    | _ ->
      let mutable i = 0
      if not (isNull moved) && (nonNull moved).TryGetValue(id, &i) then i
      else -1

  member _.Count =
    if isNull free then slots.Count else slots.Count - (nonNull free).Count

  member _.Values =
    seq {
      for i = 0 to slots.Count - 1 do
        let v: CompactVertex<'V> | null = slots[i]
        match v with
        | null -> ()
        | v -> yield v
    }

  member _.Item
    with get id =
      let i = locate id
      if i >= 0 then nonNull slots[i] else raise (KeyNotFoundException())

  member _.Add(id, v) =
    let mutable i = 0
    if not (isNull free) && (nonNull free).TryPop(&i) then
      slots[i] <- v
    else
      i <- slots.Count
      slots.Add v
    if i + 1 <> id then
      if isNull moved then moved <- Dictionary() else ()
      (nonNull moved).Add(id, i)
    else
      ()

  member _.Remove id =
    let i = locate id
    if i + 1 <> id then (nonNull moved).Remove id |> ignore else ()
    slots[i] <- null
    if isNull free then free <- Stack() else ()
    (nonNull free).Push i

  member _.TryGetValue(id: int) =
    let i = locate id
    if i >= 0 then ValueSome(nonNull slots[i]) else ValueNone

  member _.ContainsKey id = locate id >= 0

/// A mutable graph with reusable slots for vertices and edges.
type CompactDiGraph<'V, 'E when 'V: equality and 'E: equality>
  private(initialID: VertexID) =

  let vertices = VertexIndex<'V>()
  let mutable edges = Array.empty<Edge<'V, 'E> | null>
  let mutable used = 0
  let mutable count = 0
  let mutable free: Stack<int> | null = null

  let allocate () =
    match free with
    | slots when not (isNull slots) && slots.Count > 0 ->
      slots.Pop()
    | _ ->
      if used = edges.Length then Array.Resize(&edges, max 4 (2 * used))
      else ()
      used <- used + 1
      used - 1

  let release i =
    edges[i] <- null
    if isNull free then free <- Stack() else ()
    (nonNull free).Push i
    count <- count - 1

  let edgeAt i = nonNull edges[i]

  let exits = HashSet<IVertex<'V>>()

  let mutable id = initialID

  let roots = List<IVertex<'V>>()

  let adjacent (slots: CompactAdjacency) project =
    let arr = Array.zeroCreate slots.Count
    for i = 0 to slots.Count - 1 do arr[i] <- project slots[i]
    arr

  let source i = (edgeAt i).First

  let target i = (edgeAt i).Second

  (* Scan the shorter list so inserting a star costs linear time even
     when its center has a very high degree. *)
  let findSlot (src: CompactVertex<'V>) (dst: CompactVertex<'V>) =
    let outgoing = src.Succs.Count <= dst.Preds.Count
    let slots = if outgoing then src.Succs else dst.Preds
    let mutable found = -1
    let mutable j = 0
    while j < slots.Count && found < 0 do
      let i = slots[j]
      if (edgeAt i).First.ID = src.ID && (edgeAt i).Second.ID = dst.ID then
        found <- i
      else
        ()
      j <- j + 1
    found

  (* A vertex belongs to this graph only when it is the very object we store
     for its ID. Comparing IDs is not enough, because a vertex of another
     graph can carry an ID we also use. *)
  let tryFindOwn (v: IVertex<'V>): CompactVertex<'V> | null =
    match vertices.TryGetValue v.ID with
    | ValueSome v' when obj.ReferenceEquals(v', v) -> v'
    | _ -> null

  let isOwnVertex v = not (isNull (tryFindOwn v))

  let trySlot src dst =
    match tryFindOwn src with
    | null ->
      -1
    | a ->
      match tryFindOwn dst with
      | null -> -1
      | b -> findSlot a b

  let findOwnVertex (v: IVertex<'V>) =
    match tryFindOwn v with
    | null -> GraphUtils.raiseVertexNotFoundByID v.ID
    | own -> own

  let addVertex (data: 'V voption) (vid: VertexID) =
    let v = CompactVertex<'V>(vid, data)
    if roots.Count = 0 then roots.Add v else ()
    vertices.Add(vid, v) |> ignore
    exits.Add v |> ignore
    v :> IVertex<'V>

  let addVertexWithData (data: 'V voption) =
    id <- id + 1
    addVertex data id

  let addVertexWithDataAndID (data: 'V voption) (vid: VertexID) =
    GraphUtils.checkVertexIDNotReserved vid
    GraphUtils.checkVertexIDNotTaken (vertices.ContainsKey vid) vid
    id <- max id vid
    addVertex data vid

  let addEdge (src: IVertex<'V>) (dst: IVertex<'V>) label hasLabel =
    let src = findOwnVertex src
    let dst = findOwnVertex dst
    if findSlot src dst < 0 then
      let i = allocate ()
      edges[i] <- Edge(src, dst, label, hasLabel)
      src.Succs <- src.Succs.Add(i)
      dst.Preds <- dst.Preds.Add(i)
      count <- count + 1
      exits.Remove src |> ignore
    else
      ()

  let removeSucc (src: CompactVertex<'V>) i =
    src.Succs <- src.Succs.Remove(i)
    if src.Succs.Count = 0 then exits.Add src |> ignore else ()

  let removeEdge src dst =
    let src = findOwnVertex src
    let dst = findOwnVertex dst
    let i = findSlot src dst
    if i >= 0 then
      removeSucc src i
      dst.Preds <- dst.Preds.Remove(i)
      release i
    else
      ()

  (* Drop the vertex's own lists as a whole. Release self-loops only
     in the second pass, while both lists still name valid slots. *)
  let removeVertex v =
    let v = findOwnVertex v
    for j = 0 to v.Preds.Count - 1 do
      let i = v.Preds[j]
      if (edgeAt i).First.ID <> v.ID then
        removeSucc vertices[(edgeAt i).First.ID] i
        release i
      else
        ()
    for j = 0 to v.Succs.Count - 1 do
      let i = v.Succs[j]
      let dst = vertices[(edgeAt i).Second.ID]
      if dst.ID <> v.ID then dst.Preds <- dst.Preds.Remove(i) else ()
      release i
    v.Preds <- CompactAdjacency()
    v.Succs <- CompactAdjacency()
    vertices.Remove v.ID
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
    let g = CompactDiGraph<'V, 'E>(id)
    let ig = g :> IMutableDiGraph<'V, 'E>
    for v in vertices.Values do ig.AddVertexCopy v |> ignore
    let mapping = Array.zeroCreate used
    for i = 0 to used - 1 do
      if not (isNull edges[i]) then
        mapping[i] <- ig.EdgeCount
        g.CopyEdgeFrom(edgeAt i)
      else
        ()
    for v in vertices.Values do g.CopyAdjacencyOrder(v, mapping)
    g.CopyRootsFrom roots
    g

  new() = CompactDiGraph 0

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
    | ValueSome v -> v :> IVertex<'V>
    | ValueNone -> GraphUtils.raiseVertexNotFoundByID vid

  /// Finds the vertex of the given ID, answering None when this graph holds no
  /// such vertex.
  member _.TryFindVertexByID(vid) =
    match vertices.TryGetValue vid with
    | ValueSome v -> Some(v :> IVertex<'V>)
    | ValueNone -> None

  member private _.CopyEdgeFrom(edge: Edge<'V, 'E>) =
    let src = vertices[edge.First.ID]
    let dst = vertices[edge.Second.ID]
    let i = allocate ()
    edges[i] <- Edge(src, dst, edge.RawLabel, edge.HasLabel)
    count <- count + 1
    exits.Remove src |> ignore

  /// Original slots are visited in enumeration order. Rebuild the lists
  /// in their own order using the corresponding slots in the dense copy.
  member private _.CopyAdjacencyOrder(orig: CompactVertex<'V>, mapping) =
    let copy = vertices[orig.ID]
    copy.Succs <- orig.Succs.Remap(mapping)
    copy.Preds <- orig.Preds.Remap(mapping)

  /// Replaces the roots of this graph with the ones matching the given.
  member private _.CopyRootsFrom(rs: List<IVertex<'V>>) =
    rs |> Seq.map (fun r -> vertices[r.ID]) |> setRoots

  interface IDiGraph<'V, 'E> with

    member _.VertexCount with get() = vertices.Count

    member _.EdgeCount with get() = count

    member _.Vertices with get() = toVertexArray ()

    member _.Edges with get() =
      let result = Array.zeroCreate count
      let mutable pos = 0
      for i = 0 to used - 1 do
        if not (isNull edges[i]) then
          result[pos] <- edgeAt i
          pos <- pos + 1
        else
          ()
      result

    member _.Exits with get() = GraphUtils.toArray exits

    member _.Roots with get() = GraphUtils.toArray roots

    member _.SingleRoot with get() = GraphUtils.singleRoot roots

    member _.ImplementationType with get() = Mutable

    member _.IsEmpty with get() = vertices.Count = 0

    member _.Contains v = isOwnVertex v

    member _.HasEdge(src, dst) = trySlot src dst >= 0

    member _.FindVertexBy fn = GraphUtils.findVertexBy tryFindVertexBy fn

    member _.TryFindVertexBy fn = tryFindVertexBy fn

    member _.FindVertexByData data =
      GraphUtils.findVertexByData tryFindVertexBy data

    member _.TryFindVertexByData data =
      GraphUtils.tryFindVertexByData tryFindVertexBy data

    member _.FindEdge(src, dst) =
      let i = trySlot src dst
      if i < 0 then raise EdgeNotFoundException else edgeAt i

    member _.TryFindEdge(src, dst) =
      let i = trySlot src dst
      if i < 0 then None else Some(edgeAt i)

    member _.GetPreds(v: IVertex<'V>) =
      match tryFindOwn v with
      | null -> [||]
      | own -> adjacent own.Preds source

    member _.GetPredEdges(v: IVertex<'V>) =
      match tryFindOwn v with
      | null -> [||]
      | own -> adjacent own.Preds edgeAt

    member _.GetSuccs(v: IVertex<'V>) =
      match tryFindOwn v with
      | null -> [||]
      | own -> adjacent own.Succs target

    member _.GetSuccEdges(v: IVertex<'V>) =
      match tryFindOwn v with
      | null -> [||]
      | own -> adjacent own.Succs edgeAt

    member this.Reverse vs = ReversedDiGraph(this, Seq.toArray vs)

  interface IMutableDiGraph<'V, 'E> with

    member _.AddVertex v = addVertexWithData (ValueSome v)

    member _.AddVertex(v, vid) = addVertexWithDataAndID (ValueSome v) vid

    member _.AddVertex() = addVertexWithData ValueNone

    member _.AddVertexCopy(v: IVertex<'V>) =
      if v.HasData then addVertexWithDataAndID (ValueSome v.VData) v.ID
      else addVertexWithDataAndID ValueNone v.ID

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
