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

namespace B2R2.RearEnd.Visualization

open System.Buffers
open System.IO
open System.Text
open System.Text.Json
open System.Text.Json.Serialization
open B2R2
open B2R2.FrontEnd.BinLifter
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph

/// Represents an x-y coordinate as the JSON output carries it.
[<CLIMutable>]
type JsonCoordinate =
  { /// The x position, growing to the right.
    [<JsonPropertyName("x")>]
    X: float
    /// The y position, growing downwards.
    [<JsonPropertyName("y")>]
    Y: float }

/// Represents a node of the graph as the JSON output carries it.
[<CLIMutable>]
type JsonNode =
  { /// The address of the basic block that this node stands for.
    [<JsonPropertyName("pPoint")>]
    PPoint: Addr
    /// The assembly words of the block, by line and then by word within the
    /// line, each word being its text paired with the name of its kind.
    [<JsonPropertyName("terms")>]
    Terms: string[][][]
    /// The width of the node.
    [<JsonPropertyName("width")>]
    Width: float
    /// The height of the node.
    [<JsonPropertyName("height")>]
    Height: float
    /// The top-left corner of the node.
    [<JsonPropertyName("coordinate")>]
    Coordinate: JsonCoordinate }

/// Represents an edge of the graph as the JSON output carries it.
[<CLIMutable>]
type JsonEdge =
  { /// The name of the kind of control flow that this edge stands for.
    [<JsonPropertyName("type")>]
    Type: string
    /// The points of the polyline that the edge is drawn as, from its source
    /// port to its destination port.
    [<JsonPropertyName("points")>]
    Points: JsonCoordinate[]
    /// Whether the edge runs against the layering.
    [<JsonPropertyName("isBackEdge")>]
    IsBackEdge: bool }

/// Represents a whole laid-out graph as the JSON output carries it. This is
/// what the visualization finally answers.
[<CLIMutable>]
type JsonGraph =
  { /// The addresses of the blocks that the graph is rooted at.
    [<JsonPropertyName("roots")>]
    Roots: Addr[]
    /// The nodes of the graph, in no particular order.
    [<JsonPropertyName("nodes")>]
    Nodes: JsonNode[]
    /// The edges of the graph, in no particular order.
    [<JsonPropertyName("edges")>]
    Edges: JsonEdge[] }

/// Provides the JSON rendering of a laid-out graph.
module JsonExport =
  let private getJsonTerms (visualizableAsm: AsmWord[][]) =
    visualizableAsm
    |> Array.map (Array.map AsmWord.ToStringArray)

  let private ofVisGraph (g: VisGraph) =
    let roots =
      g.Roots |> Array.map (fun r -> (r.VData :> IVisualizable).BlockAddress)
    let nodes =
      g |> DiGraph.foldVertex (fun acc v ->
        let vData = v.VData :> IVisualizable
        { PPoint = vData.BlockAddress
          Terms = vData.Visualize() |> getJsonTerms
          Width = v.VData.Width
          Height = v.VData.Height
          Coordinate = { X = v.VData.Coordinate.X
                         Y = v.VData.Coordinate.Y } } :: acc) []
      |> List.toArray
    let edges =
      g |> DiGraph.foldEdge (fun acc e ->
        let e = e.Label
        { Type = CFGEdgeKind.toString e.Type
          Points = e.Points |> Array.map (fun p -> { X = p.X; Y = p.Y })
          IsBackEdge = e.IsBackEdge } :: acc) []
      |> List.toArray
    { Roots = roots; Nodes = nodes; Edges = edges }

  let private writeTerms (writer: Utf8JsonWriter) (terms: string[][][]) =
    writer.WriteStartArray()
    for line in terms do
      writer.WriteStartArray()
      for word in line do
        writer.WriteStartArray()
        for s in word do writer.WriteStringValue(s: string)
        writer.WriteEndArray()
      writer.WriteEndArray()
    writer.WriteEndArray()

  let private writeCoordinate (writer: Utf8JsonWriter) (c: JsonCoordinate) =
    writer.WriteStartObject()
    writer.WriteNumber("x", c.X)
    writer.WriteNumber("y", c.Y)
    writer.WriteEndObject()

  let private writeNode (writer: Utf8JsonWriter) (node: JsonNode) =
    writer.WriteStartObject()
    writer.WriteNumber("pPoint", node.PPoint)
    writer.WritePropertyName "terms"
    writeTerms writer node.Terms
    writer.WriteNumber("width", node.Width)
    writer.WriteNumber("height", node.Height)
    writer.WritePropertyName "coordinate"
    writeCoordinate writer node.Coordinate
    writer.WriteEndObject()

  let private writeEdge (writer: Utf8JsonWriter) (edge: JsonEdge) =
    writer.WriteStartObject()
    writer.WriteString("type", edge.Type)
    writer.WriteStartArray "points"
    for p in edge.Points do writeCoordinate writer p
    writer.WriteEndArray()
    writer.WriteBoolean("isBackEdge", edge.IsBackEdge)
    writer.WriteEndObject()

  /// Writes the given graph field by field, in the names and the order that
  /// the types above declare, as the reflection that would find them is not
  /// there under Native AOT.
  let private writeGraph (writer: Utf8JsonWriter) (g: JsonGraph) =
    writer.WriteStartObject()
    writer.WriteStartArray "roots"
    for root in g.Roots do writer.WriteNumberValue(root: Addr)
    writer.WriteEndArray()
    writer.WriteStartArray "nodes"
    for node in g.Nodes do writeNode writer node
    writer.WriteEndArray()
    writer.WriteStartArray "edges"
    for edge in g.Edges do writeEdge writer edge
    writer.WriteEndArray()
    writer.WriteEndObject()

  /// Renders the given laid-out graph as the JSON a viewer reads. What the
  /// graph is rooted at rides along in it, so there is nothing to say about
  /// the roots that the graph does not already answer.
  let toStr g =
    let buffer = ArrayBufferWriter<byte>()
    use writer = new Utf8JsonWriter(buffer)
    ofVisGraph g |> writeGraph writer
    writer.Flush()
    Encoding.UTF8.GetString buffer.WrittenSpan

  /// Writes the JSON of the given laid-out graph to the given path. Nothing in
  /// the repository calls this; it is here for dumping a graph by hand when a
  /// layout wants looking at.
  let toFile path g =
    let jsonStr = toStr g
    File.WriteAllText(path, jsonStr, Encoding.UTF8)
