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

/// Provides SSA-based sparse data flow analysis framework, which is based on
/// the idea of sparse conditional constant propagation algorithm by Wegman et
/// al.
module B2R2.MiddleEnd.DataFlow.SSASparseDataFlow

open System.Collections.Generic
open B2R2
open B2R2.Collections
open B2R2.BinIR
open B2R2.BinIR.SSA
open B2R2.FrontEnd
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph

/// Gets the kind of the variable that holds the stack pointer, as the lifter of
/// the given binary makes it, if its architecture has one. The name that the
/// register factory gives the register may differ from that of the variable.
let tryGetStackPointerKind (hdl: BinHandle) =
  match hdl.RegisterFactory.StackPointer with
  | Some sp ->
    match hdl.RegisterFactory.GetRegVar sp with
    | LowUIR.Var(Type = rt; RegisterID = rid; Name = name) ->
      Some(RegVar(rt, rid, name))
    | _ ->
      None
  | None ->
    None

/// Represents an edge of an SSA CFG as the pair of its endpoints. The source
/// is absent for the edge into a root, which comes from no vertex at all.
type private SSAFlowEdge =
  (IVertex<SSABasicBlock> | null) * IVertex<SSABasicBlock>

/// Represents an SSA-variable-based data flow state.
/// Set refineWithPi to meet equal operands. Leave it false when tracking
/// register origins, since equal values can have different origins.
type State<'Lattice when 'Lattice: equality>
  public(hdl: BinHandle,
         lattice: ILattice<'Lattice>,
         scheme: IScheme<'Lattice>,
         refineWithPi: bool) =

  let mutable ssaEdges: SSAEdges | null = null

  /// Represents register values per SSA variable.
  let regValues = Dictionary<Variable, 'Lattice>()

  /// Represents memory values for constant cells. Each SSA memory instance has
  /// its own mapping because SSA expressions do not track data dependencies
  /// between memory cells. That is, memory cells (even though their addresses
  /// are constant) do not have an SSA edge to its dependent memory cells.
  let memValues = Dictionary<int, Map<Addr, 'Lattice>>()

  /// Holds the executable edges from a vertex to another. If there is no
  /// element in this set, the edge is not executable.
  let executableEdges = HashSet<SSAFlowEdge>()

  /// Holds the executed edges from a vertex to another.
  let executedEdges = HashSet<SSAFlowEdge>()

  /// Holds the worklist of blocks.
  let flowWorkList = Queue<SSAFlowEdge>()

  /// Represents a worklist for SSA statements, this stack stores a list of def
  /// variables, and we will use SSAEdges to find all related SSA statements.
  let ssaWorkList = UniqueQueue<Variable>()

  let markExecutable src dst =
    if executableEdges.Add(src, dst) then flowWorkList.Enqueue(src, dst) else ()

  let isMemVar (var: Variable) =
    match var.Kind with
    | MemVar -> true
    | _ -> false

  let defaultRegType = WordSize.toRegType hdl.ISA.WordSize

  let isAligned rt addr =
    let align = RegType.toByteWidth rt |> uint64
    (rt = defaultRegType) && (addr % align = 0UL)

  /// Gets the scheme that drives this analysis.
  member _.Scheme with get() = scheme

  /// Gets or sets the SSA edges of the CFG under analysis. It is null until
  /// the analysis starts, so it stays hidden behind the accessors below.
  member internal _.SSAEdges with get() = ssaEdges and set v = ssaEdges <- v

  /// Gets the worklist of CFG edges that are executable but not yet executed.
  member _.FlowWorkList with get() = flowWorkList

  /// Gets the worklist of SSA variables whose definitions have changed, and
  /// whose uses therefore need to be revisited.
  member _.SSAWorkList with get() = ssaWorkList

  /// Gets the set of CFG edges that the analysis has already executed.
  member _.ExecutedEdges with get() = executedEdges

  member internal this.EvalPi(dst, src, rhs) =
    let value = this.GetRegValue src
    if refineWithPi then
      this.SetRegValue(dst, lattice.Meet(value, scheme.EvalExpr rhs))
    else
      this.SetRegValue(dst, value)

  /// Tries to get the statement that defines the given SSA variable. It
  /// returns None when the analysis has yet to build its SSA edges.
  member _.TryGetSSADef var =
    match ssaEdges with
    | null ->
      None
    | edges ->
      match edges.Defs.TryGetValue var with
      | true, stmt -> Some stmt
      | false, _ -> None

  /// Returns the locations that use the given SSA variable, which is empty
  /// when the analysis has yet to build its SSA edges.
  member internal _.GetSSAUses var =
    match ssaEdges with
    | null ->
      Seq.empty
    | edges ->
      match edges.Uses.TryGetValue var with
      | true, uses -> uses :> seq<_>
      | false, _ -> Seq.empty

  /// Gets register value.
  member _.GetRegValue(var: Variable) =
    match regValues.TryGetValue var with
    | true, v -> v
    | false, _ when var.Identifier = 0 -> scheme.GetBaseCase var
    | false, _ -> lattice.Bottom

  /// Seeds the abstract value of the given register without waking the
  /// worklist, which is how an analysis states what holds on entry.
  member _.SeedRegValue(var: Variable, value: 'Lattice) =
    regValues[var] <- value

  /// Seeds the entry definition of the stack pointer register with the
  /// initial stack pointer value, mapped into this domain by the given
  /// function. An architecture without a stack pointer seeds nothing.
  member this.SeedStackPointer(toAbsVal) =
    match tryGetStackPointerKind hdl with
    | Some(RegVar(rt, _, _) as kind) ->
      let spVal = BitVector(Constants.InitialStackPointer, rt)
      this.SeedRegValue({ Kind = kind; Identifier = 0 }, toAbsVal spVal)
    | _ ->
      ()

  /// Checks if the register has been initialized.
  member _.IsRegSet(var: Variable) = regValues.ContainsKey var

  /// Sets register value.
  member _.SetRegValue(var: Variable, value: 'Lattice) =
    if not (regValues.ContainsKey var) then
      regValues[var] <- value
      ssaWorkList.Enqueue var
    elif lattice.Subsume(regValues[var], value) then
      ()
    else
      regValues[var] <- lattice.Join(regValues[var], value)
      ssaWorkList.Enqueue var

  /// Returns the abstract value of the memory cell at the given address. An
  /// access that the value map cannot answer is handed over to the scheme.
  member _.GetMemValue(var: Variable, rt: RegType, addr: Addr) =
    assert (isMemVar var)
    match memValues.TryGetValue var.Identifier with
    | true, map when isAligned rt addr -> Map.tryFind addr map
    | _ -> None
    |> Option.defaultWith (fun () -> scheme.ReadMemFromBinaryFile(rt, addr))

  /// Joins the abstract values that reach the given phi over its executed
  /// sources into the phi's destination.
  member this.EvalPhi(ssaCFG, blk, dst: Variable, srcIDs) =
    for i in this.GetExecutedSources(ssaCFG, blk, srcIDs) do
      this.SetRegValue(dst, this.GetRegValue { dst with Identifier = i })

  /// Gets the list of executed source vertices.
  member _.GetExecutedSources(ssaCFG, blk: IVertex<_>, srcIDs) =
    let preds = (ssaCFG: IDiGraph<_, _>).GetPreds blk |> Seq.toArray
    srcIDs
    |> Array.mapi (fun i srcID ->
      if executedEdges.Contains(preds[i], blk) then Some srcID else None)
    |> Array.choose id

  /// Marks every outgoing edge of the given vertex as executable.
  member _.MarkSuccessorsExecutable(ssaCFG, blk: IVertex<_>) =
    for succ in (ssaCFG: IDiGraph<_, _>).GetSuccs blk do
      markExecutable blk succ

  /// Marks the edge from the given source to the given destination as
  /// executable, and enqueues it when it was not already marked.
  member _.MarkExecutable(src, dst) = markExecutable src dst

  /// Returns how many of the incoming edges of the given vertex have been
  /// executed.
  member _.GetNumIncomingExecutedEdges(ssaCFG, blk: IVertex<_>) =
    let mutable count = 0
    for pred in (ssaCFG: IDiGraph<_, _>).GetPreds blk do
      if executedEdges.Contains(pred, blk) then count <- count + 1 else ()
    count

  /// Evaluates the given expression in the current abstract state.
  member _.EvalExpr expr = scheme.EvalExpr expr

  interface IAbsValProvider<SSAVarPoint, 'Lattice> with
    member this.GetAbsValue ssaVarPoint =
      match ssaVarPoint with
      | RegularSSAVar v ->
        this.GetRegValue v
      | MemorySSAVar(id, addr) ->
        match memValues.TryGetValue id with
        | true, map -> Map.find addr map
        | false, _ -> lattice.Bottom

/// Represents the core interface for SSA-based data flow analysis.
and IScheme<'Lattice when 'Lattice: equality> =
  /// Updates the abstract state with the effect of the given definition.
  abstract EvalDef: Variable * Expr -> unit

  /// Checks if the given phi destination is a variable that this analysis
  /// tracks. A phi that defines any other variable is left alone.
  abstract IsPhiTarget: Variable -> bool

  /// Returns the abstract value of the memory cell at the given address, which
  /// a scheme may read off the binary file. A scheme that cannot tell must
  /// return the top of its lattice: a memory cell never receives a definition
  /// that would later raise a bottom, so a bottom here stays bottom and gets
  /// absorbed by every join.
  abstract ReadMemFromBinaryFile: RegType * Addr -> 'Lattice

  /// Returns the abstract value of a variable that the function never defines,
  /// i.e. one that comes in from the outside. Such a variable never receives a
  /// definition that would raise a bottom, so this must be a sound
  /// over-approximation.
  abstract GetBaseCase: Variable -> 'Lattice

  /// Evaluates the given expression based on the current abstract state.
  abstract EvalExpr: Expr -> 'Lattice

/// Represents an SSA variable point.
and SSAVarPoint =
  /// Everything except memory variable, i.e., register, temporary, stack var,
  /// etc.
  | RegularSSAVar of Variable
  /// Memory variable. Since SSA.Variable doesn't have a field for address, we
  /// use this type to represent a memory variable at a specific address. The
  /// first field is the ID of the SSA memory instance.
  | MemorySSAVar of memId: int * addr: Addr

/// Runs the effect of the given statement on the state. Every statement but a
/// definition acts alike in every analysis, so the scheme only sees the ones
/// that need its domain.
let private transfer (state: State<_>) ssaCFG blk stmt =
  match stmt with
  | Def(var, e) ->
    state.Scheme.EvalDef(var, e)
  | Pi(dst, src, RelOp(BinIR.RelOpType.EQ, _, Var x, rhs)) when x = src ->
    state.EvalPi(dst, src, rhs)
  | Pi(dst, src, _) ->
    state.Scheme.EvalDef(dst, Var src)
  | Phi(dst, srcIDs) when state.Scheme.IsPhiTarget dst ->
    state.EvalPhi(ssaCFG, blk, dst, srcIDs)
  | Jmp _ ->
    state.MarkSuccessorsExecutable(ssaCFG, blk)
  | Phi _ | LMark _ | ExternalCall _ | SideEffect _ ->
    ()

/// Takes one executable edge off the flow worklist, runs the transfer function
/// over every statement of its destination, and marks the fall-through
/// successors executable.
let private processFlow (state: State<_>) ssaCFG =
  match state.FlowWorkList.TryDequeue() with
  | false, _ ->
    ()
  | true, (parent, blk) ->
    state.ExecutedEdges.Add(parent, blk) |> ignore
    blk.VData.Internals.Statements
    |> Array.iter (fun (_, stmt) ->
      transfer state ssaCFG blk stmt)
    match blk.VData.Internals.LastStmt with
    | Jmp _ ->
      ()
    | _ -> (* Fall-through cases. *)
      ssaCFG.GetSuccs blk
      |> Seq.iter (fun succ -> state.MarkExecutable(blk, succ))

/// Takes one changed definition off the SSA worklist and runs the transfer
/// function over each of its uses that sits in an already executed vertex.
let private processSSA (state: State<_>) ssaCFG =
  match state.SSAWorkList.TryDequeue() with
  | false, _ ->
    ()
  | true, def ->
    for (v, idx) in state.GetSSAUses def do
      if state.GetNumIncomingExecutedEdges(ssaCFG, v) > 0 then
        let _, stmt = v.VData.Internals.Statements[idx]
        transfer state ssaCFG v stmt
      else
        ()

/// Runs the sparse data flow analysis on the given SSA CFG until both
/// worklists are exhausted, and returns the resulting state.
[<CompiledName "Compute">]
let compute cfg (state: State<_>) =
  state.SSAEdges <- SSAEdges cfg
  cfg.Roots
  |> Seq.iter (fun root -> state.FlowWorkList.Enqueue(null, root))
  while state.FlowWorkList.Count > 0 || state.SSAWorkList.Count > 0 do
    processFlow state cfg
    processSSA state cfg
  state
