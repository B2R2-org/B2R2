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

namespace B2R2.MiddleEnd.DataFlow

open System.Collections.Generic
open B2R2
open B2R2.Collections
open B2R2.BinIR
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph

/// Represents an abstract value used in reaching definition analysis.
type InsAndOuts =
  { /// The set of variable points that reach the current vertex.
    Ins: Set<VarPoint>
    /// The set of variable points that are defined at the current vertex.
    Outs: Set<VarPoint> }

/// Computes reaching definitions for each vertex in a CFG. Each call to
/// `Compute` starts over, so one instance can serve a CFG that keeps changing.
type ReachingDefinitionAnalysis() =
  let gens = Dictionary<IVertex<LowUIRBasicBlock>, Set<VarPoint>>()

  let kills = Dictionary<IVertex<LowUIRBasicBlock>, Set<VarPoint>>()

  let findDefs (v: IVertex<LowUIRBasicBlock>) =
    v.VData.Internals.LiftedInstructions
    |> Array.fold (fun list lifted ->
      lifted.Stmts
      |> Array.foldi (fun list idx stmt ->
        match stmt with
        | LowUIR.Put(Dst = LowUIR.TempVar(Index = n)) ->
          let pp = ProgramPoint(lifted.Original.Address, idx)
          { ProgramPoint = pp; VarKind = Temporary n } :: list
        | LowUIR.Put(Dst = LowUIR.Var(RegisterID = id)) ->
          let pp = ProgramPoint(lifted.Original.Address, idx)
          { ProgramPoint = pp; VarKind = Regular id } :: list
        | _ ->
          list
      ) list
    ) []

  let initGensAndKills (g: IDiGraph<LowUIRBasicBlock, _>) =
    gens.Clear()
    kills.Clear()
    let vpPerVar = Dictionary<VarKind, Set<VarPoint>>()
    let vpPerVertex = Dictionary<IVertex<LowUIRBasicBlock>, VarPoint list>()
    g |> DiGraph.iterVertex (fun v ->
      let defs = findDefs v
      gens[v] <- defs |> Set.ofList
      vpPerVertex[v] <- defs
      defs |> List.iter (fun ({ VarKind = v } as vp) ->
        if vpPerVar.ContainsKey v then vpPerVar[v] <- Set.add vp vpPerVar[v]
        else vpPerVar[v] <- Set.singleton vp
      )
    )
    g |> DiGraph.iterVertex (fun v ->
      let defVarPoints = vpPerVertex[v]
      let vars = defVarPoints |> List.map (fun vp -> vp.VarKind)
      let vps = defVarPoints |> Set.ofList
      let alldefs =
        vars |> List.fold (fun acc v -> Set.union acc vpPerVar[v]) Set.empty
      kills[v] <- Set.difference alldefs vps
    )

  let lattice =
    { new ILattice<InsAndOuts> with
        member _.Bottom = { Ins = Set.empty; Outs = Set.empty }

        member _.Join(a, b) =
          { Ins = Set.union a.Ins b.Ins; Outs = Set.union a.Outs b.Outs }

        member _.Meet(a, b) =
          { Ins = Set.intersect a.Ins b.Ins
            Outs = Set.intersect a.Outs b.Outs }

        member _.Subsume(a, b) =
          Set.isSuperset a.Ins b.Ins && Set.isSuperset a.Outs b.Outs }

  let st = ReachingDefinitionState lattice

  let analysis (g: IDiGraph<_, _>) =
    { new WorklistDataFlow.IScheme<IVertex<LowUIRBasicBlock>, InsAndOuts> with
        member _.Transfer v =
          let ins =
            g.GetPreds v
            |> Seq.fold (fun acc pred ->
              let absValue = (st :> IAbsValProvider<_, _>).GetAbsValue pred
              let outs = absValue.Outs
              Set.union acc outs) Set.empty
          let outs = Set.union gens[v] (Set.difference ins kills[v])
          { Ins = ins; Outs = outs }

        member _.GetNextWorks v = g.GetSuccs v }

  interface IDataFlowComputable<IVertex<LowUIRBasicBlock>,
                                InsAndOuts,
                                LowUIRBasicBlock> with
    member _.Compute cfg =
      st.Reset()
      initGensAndKills cfg
      let lst = List<IVertex<LowUIRBasicBlock>>()
      Traversal.DFS.iterRevPostorder cfg lst.Add
      WorklistDataFlow.compute lst (analysis cfg) st

/// Represents the state of the reaching definition analysis.
and internal ReachingDefinitionState =
  WorklistDataFlow.State<IVertex<LowUIRBasicBlock>, InsAndOuts>
