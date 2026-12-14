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

/// Provides the basic blocks and the flow graphs of an export.
[<RequireQualifiedAccess>]
module internal B2R2.RearEnd.BinExport.FlowGraphs

open System.Collections.Generic
open B2R2
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.RearEnd.BinExport.BinExport2

/// Represents the basic blocks of an export and the flow graphs over them.
type Graphs =
  { /// The basic blocks, which functions share, sorted by address.
    BasicBlocks: BasicBlock[]
    /// The flow graph of each function, in the order of the functions.
    FlowGraphs: FlowGraph[] }

/// Returns the ranges of the indices of the instructions of the given block,
/// which runs of consecutive indices make up.
let private rangesOf (indices: Dictionary<Addr, int>) v =
  let ranges = List<IndexRange>()
  for ins in (v: IVertex<DisasmBasicBlock>).VData.Internals.Instructions do
    let idx = indices[ins.Address]
    let last = ranges.Count - 1
    if last >= 0 && ranges[last].End = idx then
      ranges[last] <- { ranges[last] with End = idx + 1 }
    else
      ranges.Add { Begin = idx; End = idx + 1 }
  ranges.ToArray()

/// Returns the distinct blocks among the given ones, sorted by where they
/// start and then by where they end, along with the index of each.
let private indexBlocks (blocks: IndexRange[][]) =
  let blocks =
    blocks
    |> Array.distinct
    |> Array.sortBy (fun r -> r[0].Begin, r[r.Length - 1].End)
  let indices = Dictionary(HashIdentity.Structural)
  blocks |> Array.iteri (fun idx ranges -> indices[ranges] <- idx)
  blocks, indices

let private toEdgeType kind =
  match kind with
  | InterCJmpTrueEdge -> FlowGraphEdgeType.ConditionTrue
  | InterCJmpFalseEdge -> FlowGraphEdgeType.ConditionFalse
  | IndirectJmpEdge -> FlowGraphEdgeType.Switch
  | _ -> FlowGraphEdgeType.Unconditional

/// Tells whether the given edge goes back to a block that dominates its
/// source, which makes it close a loop.
let private isBackEdge (dom: IDominance<_>) (edge: Edge<_, _>) =
  dom.Dominators edge.First |> Seq.contains edge.Second

let private toFlowGraph (blockOf: IVertex<_> -> int) (g: DisasmCFG) entry =
  let df = Dominance.CooperDominanceFrontier()
  let dom = Dominance.LengauerTarjanDominance.create g df
  let edges =
    g.Edges
    |> Array.map (fun edge ->
      { SourceBlock = blockOf edge.First
        TargetBlock = blockOf edge.Second
        Type = toEdgeType edge.Label
        IsBackEdge = isBackEdge dom edge })
    |> Array.sortBy (fun edge -> edge.SourceBlock, edge.TargetBlock, edge.Type)
  { BasicBlockIndices = g.Vertices |> Array.map blockOf |> Array.sort
    EntryBasicBlockIndex = blockOf entry
    Edges = edges }

let private findEntry (g: DisasmCFG) entryPoint =
  g.Vertices
  |> Array.tryFind (fun v -> v.VData.Internals.BlockAddress = entryPoint)

/// Builds the basic blocks and the flow graphs of the given functions, each
/// along with its entry point and its CFG, over the instructions at the given
/// indices. A function whose CFG has no block at its entry point has no flow
/// graph, since BinDiff finds a flow graph by its entry block.
let build indices (cfgs: (Addr * DisasmCFG)[]) =
  let rangesOfCFG (_, g: DisasmCFG) =
    g.Vertices |> Array.map (fun v -> v, rangesOf indices v) |> dict
  let ranges = cfgs |> Array.map rangesOfCFG
  let blocks, blockIndices =
    ranges |> Array.collect (fun r -> Seq.toArray r.Values) |> indexBlocks
  let flowGraphs =
    Array.zip cfgs ranges
    |> Array.choose (fun ((entryPoint, g), r) ->
      let blockOf v = blockIndices[r[v]]
      findEntry g entryPoint |> Option.map (toFlowGraph blockOf g))
  { BasicBlocks = blocks |> Array.map (fun r -> { InstructionRanges = r })
    FlowGraphs = flowGraphs }
