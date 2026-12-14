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

/// Provides the way to turn what B2R2 has recovered of a binary into an export
/// of BinExport2.
[<RequireQualifiedAccess>]
module internal B2R2.RearEnd.BinExport.BinExporter

open System
open System.Collections.Generic
open B2R2.FrontEnd.BinLifter
open B2R2.MiddleEnd
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.RearEnd.BinExport.BinExport2

/// Returns the functions of the given brew that have code, sorted by address.
let private functionsWithCode (brew: BinaryBrew<_, _>) =
  brew.Functions.Sequence
  |> Seq.filter (fun fn -> not fn.IsExternal && not fn.CFG.IsEmpty)
  |> Seq.sortBy (fun fn -> fn.EntryPoint)
  |> Seq.toArray

/// Returns the entry point of each given function along with its
/// disassembly-based CFG.
let private collectCFGs wordSize (fns: Function[]) =
  let builder = AsmWordDisasmBuilder(false, null, wordSize)
  fns |> Array.map (fun fn -> fn.EntryPoint, DisasmCFG.create builder fn.CFG)

let private instructionsOf (_, g: DisasmCFG) =
  g.Vertices |> Array.collect (fun v -> v.VData.Internals.Instructions)

/// Builds the export of what the given brew has recovered, as of now.
let build (brew: BinaryBrew<_, _>) =
  let file = brew.BinHandle.File
  let meta = Executable.meta file (DateTimeOffset.UtcNow.ToUnixTimeSeconds())
  let fns = functionsWithCode brew
  let cfgs = collectCFGs file.ISA.WordSize fns
  let entries = HashSet(cfgs |> Array.map fst)
  let inss = cfgs |> Array.collect instructionsOf
  let calls = brew.Functions.Sequence |> Seq.toArray |> Calls.build
  let table =
    Instructions.build brew.BinHandle inss entries calls.CallTargets
  let graphs = FlowGraphs.build table.Indices cfgs
  { BinExport2.empty meta with
      Expressions = table.Expressions
      Operands = table.Operands
      Mnemonics = table.Mnemonics
      Instructions = table.Instructions
      BasicBlocks = graphs.BasicBlocks
      FlowGraphs = graphs.FlowGraphs
      CallGraph = calls.CallGraph
      Sections = Executable.sections file
      DataReferences = DataReferences.build file table.Indices fns }
