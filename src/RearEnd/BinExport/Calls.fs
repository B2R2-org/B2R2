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

/// Provides the calls of an export: the call graph, and the targets of the
/// instructions that call.
[<RequireQualifiedAccess>]
module internal B2R2.RearEnd.BinExport.Calls

open System.Collections.Generic
open B2R2
open B2R2.FrontEnd.NameMangling
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.RearEnd.BinExport.BinExport2

/// Represents the calls of an export.
type Table =
  { /// The call graph.
    CallGraph: CallGraph
    /// The functions that the instruction at each address calls.
    CallTargets: Dictionary<Addr, Addr[]> }

/// Returns the name of the given function, if it has one of its own rather
/// than the one that B2R2 makes up out of its address.
let private nameOf (fn: Function) =
  if fn.Name = Addr.toFuncName fn.EntryPoint then None else Some fn.Name

let private demangle name =
  match Demangler.Demangle name with
  | Ok demangled when demangled <> name -> Some demangled
  | _ -> None

let private typeOf (fn: Function) =
  if fn.IsExternal then CallGraphVertexType.Imported
  else CallGraphVertexType.Normal

let private toVertex (fn: Function) =
  let name = nameOf fn
  { Address = fn.EntryPoint
    Type = typeOf fn
    MangledName = name
    DemangledName = name |> Option.bind demangle }

/// Returns the call sites of the given function, sorted by address, each along
/// with the functions it calls.
let private callSitesOf (fn: Function) =
  if fn.IsExternal then
    [||]
  else
    fn.Callees
    |> Seq.choose (fun (KeyValue(site, callee)) ->
      let addr = site.CallSiteAddress
      match callee with
      | RegularCallee target -> Some(addr, [| target |])
      | IndirectCallees targets -> Some(addr, Set.toArray targets)
      | _ -> None)
    |> Seq.toArray

let private toEdges (vertexIndices: Dictionary<Addr, int>) src targets =
  targets
  |> Array.choose (fun target ->
    match vertexIndices.TryGetValue target with
    | true, dst -> Some { SourceVertex = src; TargetVertex = dst }
    | false, _ -> None)

/// Builds the calls among the given functions. A vertex stands for each of
/// them, in the order of their addresses, which BinDiff looks them up by, and
/// an edge for each function that each call site calls.
let build (functions: Function[]) =
  let functions = functions |> Array.sortBy (fun fn -> fn.EntryPoint)
  let vertexIndices = Dictionary()
  functions |> Array.iteri (fun idx fn -> vertexIndices[fn.EntryPoint] <- idx)
  let callTargets = Dictionary()
  let edges =
    functions
    |> Array.mapi (fun src fn ->
      callSitesOf fn
      |> Array.collect (fun (site, targets) ->
        callTargets[site] <- targets
        toEdges vertexIndices src targets))
    |> Array.concat
  { CallGraph = { Vertices = Array.map toVertex functions; Edges = edges }
    CallTargets = callTargets }
