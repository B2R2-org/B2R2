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

/// Represents a vertex of a compact graph, which takes a slot of the graph. It
/// names the first and the last of the edges into it and out of it by their
/// slots in the graph, each of which names the next one, so that a vertex holds
/// no list of its own: a big binary has tens of millions of them.
type internal CompactVertex<'V when 'V: equality>(id: VertexID, data: 'V) =
  member _.ID = id

  /// Gets or sets the slot of the graph that the vertex takes, or -1 once the
  /// graph let it go.
  member val Slot = -1 with get, set

  /// Gets or sets the first edge into the vertex, or -1 if none is.
  member val FirstPred = -1 with get, set

  /// Gets or sets the last edge into the vertex, or -1 if none is.
  member val LastPred = -1 with get, set

  /// Gets or sets the first edge out of the vertex, or -1 if none is.
  member val FirstSucc = -1 with get, set

  /// Gets or sets the last edge out of the vertex, or -1 if none is.
  member val LastSucc = -1 with get, set

  interface IVertex<'V> with
    member _.ID = id

    member _.VData = data

    member _.HasData = true

  interface IFormattable with
    member this.ToString(_, _) = this.ToString()

  override this.ToString() =
    let v = this :> IVertex<'V>
    if v.HasData then $"Vertex({v.VData})" else $"Vertex(#{id})"

  override _.GetHashCode() = id

  override this.Equals(other) = obj.ReferenceEquals(this, other)

/// Represents a vertex of a compact graph that has no data. This is a type of
/// its own, as hardly any vertex is one, so that the others need not tell.
and [<Sealed>] internal CompactDummyVertex<'V when 'V: equality>(id) =
  inherit CompactVertex<'V>(id, Unchecked.defaultof<'V>)

  interface IVertex<'V> with
    member _.ID = id

    member _.VData = raise DummyDataAccessException

    member _.HasData = false

/// Represents an edge as it sits in its slot of a compact graph. The graph
/// makes an object of it only for a caller that asks for one, as an object for
/// every edge would take several times the room.
[<Struct; NoEquality; NoComparison>]
type internal CompactEdge<'E> =
  /// Slot of the source, or its complement if the edge has no label.
  val mutable Source: int

  /// Slot of the target, or -1 if the slot of the edge is free.
  val mutable Target: int

  /// The next edge out of the source, or the next free slot if this is one.
  val mutable NextSucc: int

  /// The next edge into the target.
  val mutable NextPred: int

  val mutable Label: 'E

  new(source, target, label) =
    { Source = source
      Target = target
      NextSucc = -1
      NextPred = -1
      Label = label }

[<AutoOpen>]
module private CompactDiGraph =
  /// Maps the edges of a vertex to an array, given the slot of the first one
  /// and how to find the one next to each. This is inlined along with what it
  /// is given, as every traversal of a graph goes through here.
  let inline mapFrom first
                     ([<InlineIfLambda>] next: int -> int)
                     ([<InlineIfLambda>] project: int -> 'T) =
    let mutable count = 0
    let mutable slot = first
    while slot >= 0 do
      count <- count + 1
      slot <- next slot
    if count = 0 then
      [||]
    else
      let arr = Array.zeroCreate<'T> count
      slot <- first
      for i = 0 to count - 1 do
        arr[i] <- project slot
        slot <- next slot
      arr

/// A mutable graph with reusable slots for vertices and edges.
type CompactDiGraph<'V, 'E when 'V: equality and 'E: equality>
  private(initialID: VertexID) =

  let mutable vertices = Array.empty<CompactVertex<'V> | null>

  let mutable usedVertices = 0

  /// The slots that removed vertices left, of which the last one gets reused
  /// first.
  let mutable freeVertices: Stack<int> | null = null

  /// The slots of the vertices by their IDs, or null until someone looks a
  /// vertex up by an ID that does not tell its slot.
  let mutable slotsByID: Dictionary<VertexID, int> | null = null

  let mutable edges = Array.empty<CompactEdge<'E>>

  let mutable usedEdges = 0

  /// The slot of the edge removed last, which gets reused first, or -1.
  let mutable freeEdge = -1

  let mutable edgeCount = 0

  let mutable id = initialID

  (* Nearly every graph has one root. *)
  let mutable firstRoot: IVertex<'V> | null = null

  let mutable otherRoots: List<IVertex<'V>> | null = null

  let vertexCount () =
    match freeVertices with
    | null -> usedVertices
    | slots -> usedVertices - slots.Count

  let vertexAt slot = nonNull vertices[slot]

  let slotOfSource source = if source >= 0 then source else ~~~source

  let sourceOf slot = vertexAt (slotOfSource edges[slot].Source)

  let targetOf slot = vertexAt edges[slot].Target

  let toEdge slot =
    let label = edges[slot].Label
    Edge<'V, 'E>(sourceOf slot, targetOf slot, label, edges[slot].Source >= 0)

  (* A vertex belongs to this graph only when it is the very object we store
     in its slot. Comparing IDs is not enough, because a vertex of another
     graph can carry an ID we also use. *)
  let tryFindOwn (v: IVertex<'V>): CompactVertex<'V> | null =
    match v with
    | :? CompactVertex<'V> as own ->
      let slot = own.Slot
      let isInUse = slot >= 0 && slot < usedVertices
      if isInUse && obj.ReferenceEquals(vertices[slot], own) then own
      else null
    | _ ->
      null

  let isOwnVertex v = not (isNull (tryFindOwn v))

  let findOwnVertex (v: IVertex<'V>) =
    match tryFindOwn v with
    | null -> GraphUtils.raiseVertexNotFoundByID v.ID
    | own -> own

  let indexByID () =
    let index = Dictionary<VertexID, int>()
    for slot = 0 to usedVertices - 1 do
      match vertices[slot] with
      | null -> ()
      | v -> index[v.ID] <- slot
    slotsByID <- index
    index

  /// Finds the slot of the vertex of the given ID, or -1 if there is none. A
  /// graph whose vertices all took their IDs from it, and never let one go,
  /// has each of them in the slot that its ID tells.
  let locate id =
    let direct: CompactVertex<'V> | null =
      if id > 0 && id <= usedVertices then vertices[id - 1] else null
    match direct with
    | v when not (isNull v) && v.ID = id ->
      id - 1
    | _ when vertexCount () = 0 ->
      -1
    | _ ->
      let index =
        match slotsByID with
        | null -> indexByID ()
        | index -> index
      match index.TryGetValue id with
      | true, slot -> slot
      | false, _ -> -1

  /// Finds the edge between the given vertices, or -1 if there is none. This
  /// goes through the edges of both ends by turns, so that inserting a star
  /// costs linear time even when its center has a very high degree.
  let findSlot (src: CompactVertex<'V>) (dst: CompactVertex<'V>) =
    let mutable found = -1
    let mutable succ = src.FirstSucc
    let mutable pred = dst.FirstPred
    while found < 0 && succ >= 0 && pred >= 0 do
      if edges[succ].Target = dst.Slot then
        found <- succ
      elif slotOfSource edges[pred].Source = src.Slot then
        found <- pred
      else
        succ <- edges[succ].NextSucc
        pred <- edges[pred].NextPred
    found

  let trySlot src dst =
    match tryFindOwn src with
    | null ->
      -1
    | a ->
      match tryFindOwn dst with
      | null -> -1
      | b -> findSlot a b

  let takeVertexSlot () =
    match freeVertices with
    | slots when not (isNull slots) && slots.Count > 0 ->
      slots.Pop()
    | _ ->
      if usedVertices = vertices.Length then
        Array.Resize(&vertices, max 4 (2 * usedVertices))
      else
        ()
      usedVertices <- usedVertices + 1
      usedVertices - 1

  let addVertex (v: CompactVertex<'V>) =
    let slot = takeVertexSlot ()
    vertices[slot] <- v
    v.Slot <- slot
    match slotsByID with
    | null -> ()
    | index -> index[v.ID] <- slot
    if isNull firstRoot then firstRoot <- v else ()
    v :> IVertex<'V>

  let nextID () =
    id <- id + 1
    id

  let takeID (vid: VertexID) =
    GraphUtils.checkVertexIDNotReserved vid
    GraphUtils.checkVertexIDNotTaken (locate vid >= 0) vid
    id <- max id vid
    vid

  let takeEdgeSlot () =
    if freeEdge >= 0 then
      let slot = freeEdge
      freeEdge <- edges[slot].NextSucc
      slot
    else
      if usedEdges = edges.Length then
        Array.Resize(&edges, max 4 (2 * usedEdges))
      else
        ()
      usedEdges <- usedEdges + 1
      usedEdges - 1

  let appendSucc (src: CompactVertex<'V>) slot =
    if src.FirstSucc < 0 then src.FirstSucc <- slot
    else edges[src.LastSucc].NextSucc <- slot
    src.LastSucc <- slot

  let appendPred (dst: CompactVertex<'V>) slot =
    if dst.FirstPred < 0 then dst.FirstPred <- slot
    else edges[dst.LastPred].NextPred <- slot
    dst.LastPred <- slot

  let putEdge (src: CompactVertex<'V>) (dst: CompactVertex<'V>) label labeled =
    let slot = takeEdgeSlot ()
    let source = if labeled then src.Slot else ~~~src.Slot
    edges[slot] <- CompactEdge(source, dst.Slot, label)
    edgeCount <- edgeCount + 1
    slot

  let addEdge (src: IVertex<'V>) (dst: IVertex<'V>) label isLabeled =
    let src = findOwnVertex src
    let dst = findOwnVertex dst
    if findSlot src dst < 0 then
      let slot = putEdge src dst label isLabeled
      appendSucc src slot
      appendPred dst slot
    else
      ()

  let releaseEdge slot =
    edges[slot] <- CompactEdge(-1, -1, Unchecked.defaultof<'E>)
    edges[slot].NextSucc <- freeEdge
    freeEdge <- slot
    edgeCount <- edgeCount - 1

  /// Takes the edge out of the edges of its source, keeping their order.
  let unlinkSucc (src: CompactVertex<'V>) slot =
    let next = edges[slot].NextSucc
    if src.FirstSucc = slot then
      src.FirstSucc <- next
      if next < 0 then src.LastSucc <- -1 else ()
    else
      let mutable prev = src.FirstSucc
      while edges[prev].NextSucc <> slot do prev <- edges[prev].NextSucc
      edges[prev].NextSucc <- next
      if next < 0 then src.LastSucc <- prev else ()

  /// Takes the edge out of the edges of its target, keeping their order.
  let unlinkPred (dst: CompactVertex<'V>) slot =
    let next = edges[slot].NextPred
    if dst.FirstPred = slot then
      dst.FirstPred <- next
      if next < 0 then dst.LastPred <- -1 else ()
    else
      let mutable prev = dst.FirstPred
      while edges[prev].NextPred <> slot do prev <- edges[prev].NextPred
      edges[prev].NextPred <- next
      if next < 0 then dst.LastPred <- prev else ()

  let removeEdge src dst =
    let src = findOwnVertex src
    let dst = findOwnVertex dst
    let slot = findSlot src dst
    if slot >= 0 then
      unlinkSucc src slot
      unlinkPred dst slot
      releaseEdge slot
    else
      ()

  let removeRoot (v: IVertex<'V>) =
    if obj.ReferenceEquals(firstRoot, v) then
      match otherRoots with
      | others when not (isNull others) && others.Count > 0 ->
        firstRoot <- others[0]
        others.RemoveAt 0
      | _ ->
        firstRoot <- null
    else
      match otherRoots with
      | null -> ()
      | others -> others.Remove v |> ignore

  (* Drop the vertex's own lists as a whole. Release self-loops only
     in the second pass, while both lists still name valid slots. *)
  let removeVertex v =
    let v = findOwnVertex v
    let mutable slot = v.FirstPred
    while slot >= 0 do
      let next = edges[slot].NextPred
      let src = sourceOf slot
      if obj.ReferenceEquals(src, v) then
        ()
      else
        unlinkSucc src slot
        releaseEdge slot
      slot <- next
    slot <- v.FirstSucc
    while slot >= 0 do
      let next = edges[slot].NextSucc
      let dst = targetOf slot
      if obj.ReferenceEquals(dst, v) then () else unlinkPred dst slot
      releaseEdge slot
      slot <- next
    v.FirstPred <- -1
    v.LastPred <- -1
    v.FirstSucc <- -1
    v.LastSucc <- -1
    vertices[v.Slot] <- null
    if isNull freeVertices then freeVertices <- Stack() else ()
    (nonNull freeVertices).Push v.Slot
    v.Slot <- -1
    match slotsByID with
    | null -> ()
    | index -> index.Remove v.ID |> ignore
    removeRoot v

  let isRoot (v: IVertex<'V>) =
    obj.ReferenceEquals(firstRoot, v)
    || (not (isNull otherRoots) && (nonNull otherRoots).Contains v)

  let appendRoot (v: IVertex<'V>) =
    match firstRoot, otherRoots with
    | null, _ -> firstRoot <- v
    | _, null -> otherRoots <- List [ v ]
    | _, others -> others.Add v

  let addRoot v =
    let v = findOwnVertex v
    if isRoot v then () else appendRoot v

  let setRoots vs =
    let vs =
      vs |> Seq.map (fun v -> findOwnVertex v :> IVertex<'V>) |> Seq.toArray
    firstRoot <- null
    otherRoots <- null
    for v in vs do appendRoot v

  let toRootArray () =
    match firstRoot, otherRoots with
    | null, _ ->
      [||]
    | root, null ->
      [| root |]
    | root, others ->
      let arr = Array.zeroCreate (others.Count + 1)
      arr[0] <- root
      others.CopyTo(arr, 1)
      arr

  let tryFindVertexBy fn =
    let mutable found: IVertex<'V> option = None
    let mutable slot = 0
    while found.IsNone && slot < usedVertices do
      match vertices[slot] with
      | null -> ()
      | v -> if fn (v :> IVertex<'V>) then found <- Some v else ()
      slot <- slot + 1
    found

  let collectVertices () =
    let count = vertexCount ()
    let arr = Array.zeroCreate<IVertex<'V>> count
    let mutable i = 0
    for slot = 0 to usedVertices - 1 do
      match vertices[slot] with
      | null ->
        ()
      | v ->
        arr[i] <- v
        i <- i + 1
    arr

  let isExit (v: CompactVertex<'V> | null) =
    match v with
    | null -> false
    | v -> v.FirstSucc < 0

  let collectExits () =
    let mutable count = 0
    for slot = 0 to usedVertices - 1 do
      if isExit vertices[slot] then count <- count + 1 else ()
    let arr = Array.zeroCreate<IVertex<'V>> count
    let mutable i = 0
    for slot = 0 to usedVertices - 1 do
      if isExit vertices[slot] then
        arr[i] <- vertexAt slot
        i <- i + 1
      else
        ()
    arr

  let clone () =
    let g = CompactDiGraph<'V, 'E>(id)
    g.CopyFrom(vertices, usedVertices, edges, usedEdges, toRootArray ())
    g

  new() = CompactDiGraph 0

  /// Returns a copy of this graph, which can be modified without affecting
  /// this graph. The copy holds vertices of its own, each carrying the ID of
  /// the one it stands for, so a vertex of this graph crosses over to the copy
  /// by its name. A persistent graph forks by taking a snapshot
  /// instead, which costs no copy at all, hence this is not an operation both
  /// of the protocols offer.
  member _.Clone() = clone ()

  /// Gives back the room that the graph has taken for vertices and edges to
  /// come, as one does that is done growing.
  member _.TrimExcess() =
    if usedVertices < vertices.Length then Array.Resize(&vertices, usedVertices)
    else ()
    if usedEdges < edges.Length then Array.Resize(&edges, usedEdges) else ()
    slotsByID <- null

  /// Checks if any edge has a label that the given predicate admits, which
  /// takes no edge to be made.
  member _.ExistsLabel(pred: 'E -> bool) =
    let mutable found = false
    let mutable slot = 0
    while not found && slot < usedEdges do
      let edge = &edges[slot]
      found <- edge.Target >= 0 && edge.Source >= 0 && pred edge.Label
      slot <- slot + 1
    found

  /// Checks whether a vertex of the given ID belongs to this graph. An ID
  /// names a vertex only within the graph that handed it out, hence this is a
  /// service of a graph holding a name index rather than of a graph as such.
  /// Use `Contains` when a vertex, not an ID, is what one has at hand.
  member _.HasVertexByID(vid) = locate vid >= 0

  /// Finds the vertex of the given ID, raising `VertexNotFoundException` when
  /// this graph holds no such vertex.
  member _.FindVertexByID(vid) =
    match locate vid with
    | -1 -> GraphUtils.raiseVertexNotFoundByID vid
    | slot -> vertexAt slot :> IVertex<'V>

  /// Finds the vertex of the given ID, answering None when this graph holds no
  /// such vertex.
  member _.TryFindVertexByID(vid) =
    match locate vid with
    | -1 -> None
    | slot -> Some(vertexAt slot :> IVertex<'V>)

  /// Copies the vertices and the edges in the given slots, one right after
  /// another, keeping the order of the edges of each vertex, along with the
  /// given roots. The graph has to be an empty one.
  member private _.CopyFrom(srcVertices: (CompactVertex<'V> | null)[],
                            srcUsedVertices,
                            srcEdges: CompactEdge<'E>[],
                            srcUsedEdges,
                            roots: IVertex<'V>[]) =
    let copies = Array.zeroCreate<CompactVertex<'V>> srcUsedVertices
    let slots = Array.zeroCreate srcUsedEdges
    let follow (next: int -> int) first append =
      let mutable slot = first
      while slot >= 0 do
        append slots[slot]
        slot <- next slot
    for i = 0 to srcUsedVertices - 1 do
      match srcVertices[i] with
      | null ->
        ()
      | v ->
        let copy =
          match v :> IVertex<'V> with
          | v when v.HasData -> CompactVertex<'V>(v.ID, v.VData)
          | v -> CompactDummyVertex<'V>(v.ID)
        addVertex copy |> ignore
        copies[i] <- copy
    for i = 0 to srcUsedEdges - 1 do
      let e = srcEdges[i]
      if e.Target >= 0 then
        let isLabeled = e.Source >= 0
        let src = copies[slotOfSource e.Source]
        slots[i] <- putEdge src copies[e.Target] e.Label isLabeled
      else
        ()
    for i = 0 to srcUsedVertices - 1 do
      match srcVertices[i] with
      | null ->
        ()
      | v ->
        let copy = copies[i]
        follow (fun s -> srcEdges[s].NextSucc) v.FirstSucc (appendSucc copy)
        follow (fun s -> srcEdges[s].NextPred) v.FirstPred (appendPred copy)
    roots
    |> Array.map (fun r -> copies[(r :?> CompactVertex<'V>).Slot] :> IVertex<_>)
    |> setRoots

  interface IDiGraph<'V, 'E> with

    member _.VertexCount with get() = vertexCount ()

    member _.EdgeCount with get() = edgeCount

    member _.Vertices with get() = collectVertices ()

    member _.Edges with get() =
      let result = Array.zeroCreate edgeCount
      let mutable pos = 0
      for slot = 0 to usedEdges - 1 do
        if edges[slot].Target >= 0 then
          result[pos] <- toEdge slot
          pos <- pos + 1
        else
          ()
      result

    member _.Exits with get() = collectExits ()

    member _.Roots with get() = toRootArray ()

    member _.SingleRoot with get() = GraphUtils.singleRoot (toRootArray ())

    member _.ImplementationType with get() = Mutable

    member _.IsEmpty with get() = vertexCount () = 0

    member _.Contains v = isOwnVertex v

    member _.HasEdge(src, dst) = trySlot src dst >= 0

    member _.FindVertexBy fn = GraphUtils.findVertexBy tryFindVertexBy fn

    member _.TryFindVertexBy fn = tryFindVertexBy fn

    member _.FindVertexByData data =
      GraphUtils.findVertexByData tryFindVertexBy data

    member _.TryFindVertexByData data =
      GraphUtils.tryFindVertexByData tryFindVertexBy data

    member _.FindEdge(src, dst) =
      let slot = trySlot src dst
      if slot < 0 then raise EdgeNotFoundException else toEdge slot

    member _.TryFindEdge(src, dst) =
      let slot = trySlot src dst
      if slot < 0 then None else Some(toEdge slot)

    member _.GetPreds(v: IVertex<'V>) =
      match tryFindOwn v with
      | null ->
        [||]
      | own ->
        mapFrom own.FirstPred
                (fun slot -> edges[slot].NextPred)
                (fun slot -> sourceOf slot :> IVertex<'V>)

    member _.GetPredEdges(v: IVertex<'V>) =
      match tryFindOwn v with
      | null ->
        [||]
      | own ->
        mapFrom own.FirstPred (fun slot -> edges[slot].NextPred) toEdge

    member _.GetSuccs(v: IVertex<'V>) =
      match tryFindOwn v with
      | null ->
        [||]
      | own ->
        mapFrom own.FirstSucc
                (fun slot -> edges[slot].NextSucc)
                (fun slot -> targetOf slot :> IVertex<'V>)

    member _.GetSuccEdges(v: IVertex<'V>) =
      match tryFindOwn v with
      | null ->
        [||]
      | own ->
        mapFrom own.FirstSucc (fun slot -> edges[slot].NextSucc) toEdge

    member this.Reverse vs = ReversedDiGraph(this, Seq.toArray vs)

  interface IMutableDiGraph<'V, 'E> with

    member _.AddVertex v = addVertex (CompactVertex<'V>(nextID (), v))

    member _.AddVertex(v, vid) = addVertex (CompactVertex<'V>(takeID vid, v))

    member _.AddVertex() = addVertex (CompactDummyVertex<'V>(nextID ()))

    member _.AddVertexCopy(v: IVertex<'V>) =
      let vid = takeID v.ID
      if v.HasData then addVertex (CompactVertex<'V>(vid, v.VData))
      else addVertex (CompactDummyVertex<'V> vid)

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
