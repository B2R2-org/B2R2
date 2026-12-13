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

open System.Buffers
open System.Text
open System.Text.Json
open System.Collections.Generic

/// Represents a serializer of a graph.
type Serializer =
  static member private NewGraph<'V, 'E when 'V: equality
                                         and 'E: equality>(g) =
    let roots =
      (g: IDiGraph<'V, 'E>).Roots |> Array.map (fun v -> v.ID)
    let vertices =
      g.Vertices
      |> Array.map (fun v ->
        let lbl = if v.HasData then v.VData.ToString() else ""
        { ID = v.ID; Label = lbl })
    let edges =
      g.Edges
      |> Array.map (fun e ->
        let lbl = if e.HasLabel then e.Label.ToString() else ""
        { From = e.First.ID; To = e.Second.ID; Label = lbl })
    { Roots = roots; Vertices = vertices; Edges = edges }

  static member private NewGraph<'V, 'E when 'V: equality
                                         and 'E: equality>(g, vFn, edgeFn) =
    let roots =
      (g: IDiGraph<'V, 'E>).Roots |> Array.map (fun v -> v.ID)
    let vertices =
      g.Vertices
      |> Array.map (fun v -> { ID = v.ID; Label = vFn v })
    let edges =
      g.Edges
      |> Array.map (fun e ->
        { From = e.First.ID; To = e.Second.ID; Label = edgeFn e })
    { Roots = roots; Vertices = vertices; Edges = edges }

  static member private WriteVertex(writer: Utf8JsonWriter, v) =
    writer.WriteStartObject()
    writer.WriteNumber("id", v.ID)
    writer.WriteString("label", v.Label)
    writer.WriteEndObject()

  static member private WriteEdge(writer: Utf8JsonWriter, e) =
    writer.WriteStartObject()
    writer.WriteNumber("from", e.From)
    writer.WriteNumber("to", e.To)
    writer.WriteString("label", e.Label)
    writer.WriteEndObject()

  /// Writes the given graph field by field, in the names and the order that
  /// SerializableGraph declares, as the reflection that would find them is not
  /// there under Native AOT.
  static member private WriteGraph(writer: Utf8JsonWriter, g) =
    writer.WriteStartObject()
    writer.WriteStartArray "roots"
    for id in g.Roots do writer.WriteNumberValue(id: VertexID)
    writer.WriteEndArray()
    writer.WriteStartArray "vertices"
    for v in g.Vertices do Serializer.WriteVertex(writer, v)
    writer.WriteEndArray()
    writer.WriteStartArray "edges"
    for e in g.Edges do Serializer.WriteEdge(writer, e)
    writer.WriteEndArray()
    writer.WriteEndObject()

  static member private ToJson(g: SerializableGraph) =
    let buffer = ArrayBufferWriter<byte>()
    use writer = new Utf8JsonWriter(buffer)
    Serializer.WriteGraph(writer, g)
    writer.Flush()
    Encoding.UTF8.GetString buffer.WrittenSpan

  /// Exports the given graph to a string in the JSON format using the default
  /// string representations of vertices and edges as labels.
  static member ToJson g = Serializer.ToJson(Serializer.NewGraph g)

  /// <summary>
  /// Exports the given graph to a string in the JSON format.
  /// </summary>
  /// <param name="g">The graph to export.</param>
  /// <param name="vertexFn">Converts each vertex to a label.</param>
  /// <param name="edgeFn">Converts each edge to a label.</param>
  static member ToJson(g, vertexFn, edgeFn) =
    Serializer.ToJson(Serializer.NewGraph(g, vertexFn, edgeFn))

  /// Raises `InvalidSerializedGraphException` with the given message.
  static member private RaiseInvalidGraph msg =
    raise <| InvalidSerializedGraphException msg

  /// Raises the JsonException that the import reports as malformed JSON.
  static member private RaiseMalformed(what: string) =
    raise <| JsonException $"Expected {what}."

  static member private CheckObject(e: JsonElement) =
    if e.ValueKind = JsonValueKind.Object then ()
    else Serializer.RaiseMalformed "an object"

  /// Reads the named field of the given object, or returns the given default
  /// when the object has no such field.
  static member private ReadField(o: JsonElement, name: string, read, absent) =
    match o.TryGetProperty name with
    | true, e -> read e
    | false, _ -> absent

  /// Reads an array, of which a null is an empty one.
  static member private ReadArray(e: JsonElement, read) =
    match e.ValueKind with
    | JsonValueKind.Array -> e.EnumerateArray() |> Seq.map read |> Seq.toArray
    | JsonValueKind.Null -> [||]
    | _ -> Serializer.RaiseMalformed "an array"

  static member private ReadID(e: JsonElement) =
    let mutable id = 0
    if e.ValueKind = JsonValueKind.Number && e.TryGetInt32(&id) then id
    else Serializer.RaiseMalformed "an ID"

  /// Reads a label, of which a null is an empty one.
  static member private ReadLabel(e: JsonElement) =
    match e.ValueKind with
    | JsonValueKind.String -> e.GetString()
    | JsonValueKind.Null -> ""
    | _ -> Serializer.RaiseMalformed "a label"

  static member private ReadVertex(e: JsonElement) =
    Serializer.CheckObject e
    { ID = Serializer.ReadField(e, "id", Serializer.ReadID, 0)
      Label = Serializer.ReadField(e, "label", Serializer.ReadLabel, "") }

  static member private ReadEdge(e: JsonElement) =
    Serializer.CheckObject e
    { From = Serializer.ReadField(e, "from", Serializer.ReadID, 0)
      To = Serializer.ReadField(e, "to", Serializer.ReadID, 0)
      Label = Serializer.ReadField(e, "label", Serializer.ReadLabel, "") }

  /// Reads a graph the way the reflection-based deserializer once did, short
  /// of its nulls: a field that is missing is empty, or zero for an ID, one
  /// that is unknown is skipped, and the last of a repeated one counts.
  static member private ReadGraph(e: JsonElement) =
    Serializer.CheckObject e
    let readArray name read =
      let readElements a = Serializer.ReadArray(a, read)
      Serializer.ReadField(e, name, readElements, [||])
    { Roots = readArray "roots" Serializer.ReadID
      Vertices = readArray "vertices" Serializer.ReadVertex
      Edges = readArray "edges" Serializer.ReadEdge }

  /// Deserializes the given JSON string, rejecting an input that carries no
  /// graph at all.
  static member private Deserialize(json: string) =
    try
      use doc = JsonDocument.Parse json
      if doc.RootElement.ValueKind = JsonValueKind.Null then
        Serializer.RaiseInvalidGraph "No graph in JSON"
      else
        Serializer.ReadGraph doc.RootElement
    with :? JsonException as e ->
      Serializer.RaiseInvalidGraph $"Malformed JSON: {e.Message}"

  /// Collects the IDs of the given vertices, rejecting a duplicate one.
  static member private CollectVertexIDs(vertices: SerializableVertex[]) =
    let ids = HashSet<VertexID>()
    for v in vertices do
      if ids.Add v.ID then ()
      else Serializer.RaiseInvalidGraph $"Duplicate vertex ID {v.ID}"
    ids

  /// Ensures that the given ID is one of the declared vertex IDs.
  static member private CheckDefined(ids: HashSet<VertexID>, what, id) =
    if ids.Contains id then ()
    else Serializer.RaiseInvalidGraph $"{what} refers to unknown ID {id}"

  /// Ensures that a graph having vertices also has at least one root, which
  /// every graph of this package maintains.
  static member private CheckRoots(vertices: 'a[], roots: 'b[]) =
    if vertices.Length = 0 || roots.Length > 0 then ()
    else Serializer.RaiseInvalidGraph "A non-empty graph has no root"

  /// Validates the given serialized graph before any vertex of it is built.
  static member private Validate(g: SerializableGraph) =
    let ids = Serializer.CollectVertexIDs g.Vertices
    for e in g.Edges do
      Serializer.CheckDefined(ids, "An edge", e.From)
      Serializer.CheckDefined(ids, "An edge", e.To)
    for r in g.Roots do Serializer.CheckDefined(ids, "A root", r)
    Serializer.CheckRoots(g.Vertices, g.Roots)

  static member private CopyGraph<'V, 'E when 'V: equality
                                          and 'E: equality>(inGraph,
                                                            outGraph,
                                                            vConstructor,
                                                            eConstructor) =
    Serializer.Validate(inGraph: SerializableGraph)
    let outGraph: IMutableDiGraph<'V, 'E> = outGraph
    let vMap = Dictionary<VertexID, IVertex<'V>>()
    for v in inGraph.Vertices do
      vMap[v.ID] <- outGraph.AddVertex(vConstructor v.Label, v.ID)
    for e in inGraph.Edges do
      (* Validated above: every ID an edge or a root refers to is in vMap. *)
      outGraph.AddEdge(vMap[e.From], vMap[e.To], eConstructor e.Label)
    inGraph.Roots |> Array.map (fun id -> vMap[id]) |> outGraph.SetRoots

  /// <summary>
  /// Imports the graph from the given JSON string into the given empty graph,
  /// and returns that very graph.
  /// </summary>
  /// <param name="json">The JSON string that contains a serialized
  /// graph.</param>
  /// <param name="g">An empty graph to fill in.</param>
  /// <param name="vConstructor">Constructs vertex data from a vertex
  /// label.</param>
  /// <param name="eConstructor">Constructs edge data from an edge
  /// label.</param>
  /// <exception
  ///   cref="T:B2R2.MiddleEnd.BinGraph.InvalidSerializedGraphException">
  /// Thrown when the given JSON string does not represent a valid graph. The
  /// given graph stays empty in that case, as the check precedes any filling
  /// in.
  /// </exception>
  static member FromJson(json: string,
                         g: IMutableDiGraph<'V, 'E>,
                         vConstructor,
                         eConstructor) =
    let sg = Serializer.Deserialize json
    Serializer.CopyGraph(sg, g, vConstructor, eConstructor)
    g

  /// <summary>
  /// Imports the graph from the given JSON string into the given empty graph,
  /// and returns the resulting graph.
  /// </summary>
  /// <param name="json">The JSON string that contains a serialized
  /// graph.</param>
  /// <param name="g">An empty graph to fill in.</param>
  /// <param name="vConstructor">Constructs vertex data from a vertex
  /// label.</param>
  /// <param name="eConstructor">Constructs edge data from an edge
  /// label.</param>
  /// <exception
  ///   cref="T:B2R2.MiddleEnd.BinGraph.InvalidSerializedGraphException">
  /// Thrown when the given JSON string does not represent a valid graph. The
  /// given graph stays empty in that case, as the check precedes any filling
  /// in.
  /// </exception>
  static member FromJson(json: string,
                         g: IPersistentDiGraph<'V, 'E>,
                         vConstructor,
                         eConstructor) =
    let sg = Serializer.Deserialize json
    let g = MutablePersistentDiGraph g
    Serializer.CopyGraph(sg, g, vConstructor, eConstructor)
    g.Snapshot

  /// Escapes the given text so that it reads back as one DOT label. A label is
  /// a quoted string, in which a backslash and a quote each stand for
  /// themselves only when escaped, and a line break has to be written out.
  static member private EscapeDOTLabel(s: string) =
    let sb = StringBuilder()
    for ch in s do
      match ch with
      | '\\' -> sb.Append("\\\\") |> ignore
      | '"' -> sb.Append("\\\"") |> ignore
      | '\n' -> sb.Append("\\n") |> ignore
      | '\r' -> ()
      | _ -> sb.Append(ch) |> ignore
    sb.ToString()

  /// Exports the given graph to a string in the DOT format, labeling every
  /// vertex and every edge with its own string representation.
  static member ToDOT(g: IDiGraph<_, _>, name) =
    let vertexAttrFn (v: IVertex<_>) =
      $"[label=\"{Serializer.EscapeDOTLabel(v.ToString())}\"]"
    let edgeLabelFn (e: Edge<_, _>) = e.ToString()
    Serializer.ToDOT(g, name, vertexAttrFn, edgeLabelFn)

  /// <summary>
  /// Exports the given graph to a string in the DOT format.
  /// </summary>
  /// <param name="g">The graph to export.</param>
  /// <param name="name">The name the resulting DOT graph carries.</param>
  /// <param name="vertexAttrFn">Returns the attribute list of a vertex,
  /// brackets and all, e.g. <c>[label="entry"]</c>. It goes into the output
  /// as it is, hence a label of its own making is this function's to escape.
  /// The overload taking no function does that escaping itself.</param>
  /// <param name="edgeLabelFn">Returns the label of an edge as plain text,
  /// which this function escapes and puts into a label attribute of its
  /// own.</param>
  static member ToDOT(g: IDiGraph<_, _>, name, vertexAttrFn, edgeLabelFn) =
    let (!!) (sb: StringBuilder) (s: string) = sb.Append s |> ignore
    let sb = StringBuilder()
    let vertexToString (v: IVertex<_>) =
      !!sb $"  {v.ID} {vertexAttrFn v};\n"
    let edgeToString (e: Edge<_, _>) =
      let lbl = Serializer.EscapeDOTLabel(edgeLabelFn e)
      !!sb $"  {e.First.ID} -> {e.Second.ID} [label=\"{lbl}\"];\n"
    !!sb $"digraph {name} {{\n"
    !!sb $"  node[shape=box]\n"
    g |> DiGraph.iterVertex vertexToString
    g |> DiGraph.iterEdge edgeToString
    sb.Append("}\n").ToString()
