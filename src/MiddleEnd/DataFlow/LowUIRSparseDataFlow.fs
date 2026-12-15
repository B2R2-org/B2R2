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

/// Implements sparse data-flow analysis over the LowUIR representation.
module B2R2.MiddleEnd.DataFlow.LowUIRSparseDataFlow

open System.Collections.Generic
open B2R2
open B2R2.Collections
open B2R2.BinIR
open B2R2.BinIR.LowUIR
open B2R2.ABI
open B2R2.FrontEnd
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.BinGraph

type private DomainCell<'L> =
  { mutable Value: 'L
    /// Definitions whose evaluation reads this value.
    Uses: HashSet<VarPoint> }

/// Only queried definitions and their dependencies enter the worklist.
/// A read during evaluation returns the current approximation. If it grows,
/// revisit the reader, including when the dependency closes a cycle.
type private DemandSolver<'L when 'L: equality>
  (lattice: ILattice<'L>, stmts: LowUIRStmtCache, evaluate: VarPoint -> 'L) =

  /// Cached values and their uses, indexed by definition.
  let cells = Dictionary<VarPoint, DomainCell<'L>>()

  /// Cached definitions belonging to each basic block.
  let owners = Dictionary<IVertex<LowUIRBasicBlock>, HashSet<VarPoint>>()

  /// Definitions awaiting evaluation. The head stays in place while it runs.
  let pending = UniqueQueue<VarPoint>()

  let recordOwner v vp =
    match owners.TryGetValue v with
    | true, defs -> defs.Add vp |> ignore
    | _ -> owners[v] <- HashSet [ vp ]

  let getOrEnqueue (vp: VarPoint) =
    match cells.TryGetValue vp with
    | true, cell ->
      cell
    | _ ->
      let cell = { Value = lattice.Bottom; Uses = HashSet() }
      match stmts.StmtOfBBLs.TryGetValue vp.ProgramPoint with
      | true, (_, v) ->
        cells[vp] <- cell
        recordOwner v vp
        pending.Enqueue vp
      | _ ->
        ()
      cell

  /// Dependencies can be cyclic, so we use a simple worklist to reach a
  /// fixed point. Whenever a value grows, we revisit its users.
  let solve () =
    while not pending.IsEmpty do
      let vp = pending.Peek()
      let cell = cells[vp]
      let value = evaluate vp
      (* A self-dependency may enqueue this definition again. *)
      pending.Dequeue() |> ignore
      if not (lattice.Subsume(cell.Value, value)) then
        cell.Value <- lattice.Join(cell.Value, value)
        for useVp in cell.Uses do
          if cells.ContainsKey useVp then pending.Enqueue useVp else ()
      else
        ()

  member _.Read vp =
    let isQuery = pending.IsEmpty
    let cell = getOrEnqueue vp
    if isQuery then
      try
        solve ()
      with _ ->
        (* Never expose a partial fixed point after a failed query. *)
        pending.Clear()
        cells.Clear()
        owners.Clear()
        reraise ()
    else
      cell.Uses.Add(pending.Peek()) |> ignore
    cell.Value

  /// A changed input can make a value more precise. Discard the entire
  /// dependent slice so even a cycle starts again from bottom.
  member _.Invalidate v =
    match owners.TryGetValue v with
    | true, defs ->
      owners.Remove v |> ignore
      for vp in defs do pending.Enqueue vp
      while not pending.IsEmpty do
        let _, vp = pending.TryDequeue()
        match cells.TryGetValue vp with
        | true, cell ->
          cells.Remove vp |> ignore
          for useVp in cell.Uses do pending.Enqueue useVp
        | _ ->
          ()
    | _ ->
      ()

/// Represents a state used in LowUIR-based sparse dataflow analysis.
/// Set refineWithPi to meet equal operands. Leave it false when tracking
/// register origins, since equal values can have different origins.
type State<'Lattice when 'Lattice: equality>
  public(hdl: BinHandle,
         lattice: ILattice<'Lattice>,
         scheme: IScheme<'Lattice>,
         refineWithPi: bool,
         ?initialValueProvider,
         ?entryPoint: Addr) =

  /// Holds the initial stack pointer value in the address domain.
  let spInitial = LowUIRAddress.initialValue hdl

  let initialValueProvider =
    defaultArg initialValueProvider (RegisterInitialValueProvider.create hdl)

  /// Caches the statements of every CFG vertex, along with their program
  /// points.
  let stmtCache = LowUIRStmtCache()

  let piInfos = Dictionary<IVertex<LowUIRBasicBlock>, PiInfo>()

  let mutable domain: Lazy<DemandSolver<'Lattice>> option = None

  /// Maps a VarPoint to its abstract value in the address domain.
  let spAbsValues = Dictionary<VarPoint, AddressDomain.Lattice>()

  let phiInfos = Dictionary<IVertex<LowUIRBasicBlock>, PhiInfo>()

  let perVertexIncomingDefs =
    Dictionary<IVertex<LowUIRBasicBlock>, Map<VarKind, VarPoint>>()

  let perVertexOutgoingDefs =
    Dictionary<IVertex<LowUIRBasicBlock>, Map<VarKind, VarPoint>>()

  let defUseMap = Dictionary<VarPoint, HashSet<VarPoint>>()

  let useDefMap = Dictionary<VarPoint, VarPoint>()

  /// Caches the variable kinds each vertex reads, so that phi placement does
  /// not re-walk a vertex's statements on every call.
  let usedVarKindsMemo =
    Dictionary<IVertex<LowUIRBasicBlock>, HashSet<VarKind>>()

  /// Accumulates every variable kind ever read anywhere in the function. This
  /// only grows: a vertex is scanned into it once, when it is first pending,
  /// and its statements never change afterwards.
  let everUsedVarKinds = HashSet<VarKind>()

  /// Maps a program point to the stack slot whose address the statement there
  /// puts in a register other than those that follow the stack, where a
  /// callee may get it.
  let stackAddrEscapes = Dictionary<ProgramPoint, int>()

  /// Maps a program point to the stack slot in which the statement there saves
  /// what a register holds on entry.
  let registerSaves = Dictionary<ProgramPoint, int>()

  /// Holds the offsets of the stack slots that the function reads anywhere.
  let usedStackOffsets = SortedSet<int>()

  /// Maps a call to the offsets of the stack slots that its callee may write,
  /// in ascending order.
  let callClobbers = Dictionary<IVertex<LowUIRBasicBlock>, int[]>()

  /// Holds the registers in which the calling convention passes arguments.
  let argRegisters =
    lazy
      match hdl.ISA.Arch with
      | Architecture.EVM ->
        [||]
      | _ ->
        hdl.Conventions.Calling.IntArgs
        |> Array.choose (function
          | ArgLocation.Reg rid -> Some rid
          | _ -> None)

  /// Holds the vertices that need to be analyzed for reconstructing data flow
  /// information.
  let verticesForProcessing = HashSet<IVertex<LowUIRBasicBlock>>()

  /// Holds the vertices that need to be removed.
  let verticesForRemoval = Queue<IVertex<LowUIRBasicBlock>>()

  /// Counts up to give every SSA variable a fresh identifier.
  let mutable ssaVarCounter = 0

  /// Maps a variable point to its corresponding SSA variable.
  let vpToSSAVar = Dictionary<VarPoint, SSA.Variable>()

  /// Maps an SSA variable to its corresponding variable point.
  let ssaVarToVp = Dictionary<SSA.Variable, VarPoint>()

  let domainGetAbsValue (vp: VarPoint) =
    if vp.ProgramPoint.IsFake then
      scheme.GetBaseCase vp.VarKind
    else
      match domain with
      | Some solver -> solver.Value.Read vp
      | None -> lattice.Bottom

  let forgetDomain v =
    match domain with
    | Some solver when solver.IsValueCreated -> solver.Value.Invalidate v
    | _ -> ()

  let spGetInitialAbsValue varKind =
    match spInitial with
    | Some(stackVar, c) when varKind = stackVar ->
      c
    | _ ->
      (* What the function gets is unknown, unless the binary fixes it, as it
         fixes the global pointer of MIPS. *)
      match RegisterInitialValueProvider.tryGetInitialVarValue
              initialValueProvider varKind with
      | Some bv -> AddressDomain.Const bv
      | None -> AddressDomain.NotAConst

  let spGetAbsValue vp =
    match spAbsValues.TryGetValue vp with
    | true, c -> c
    | false, _ when vp.ProgramPoint.IsFake -> spGetInitialAbsValue vp.VarKind
    | false, _ -> AddressDomain.Undef

  let spEvaluateVar varKind pp =
    let vp = { ProgramPoint = pp; VarKind = varKind }
    match useDefMap.TryGetValue vp with
    | true, defVp -> spGetAbsValue defVp
    | false, _ -> AddressDomain.Undef

  let spEvaluateExpr pp e = LowUIRAddress.evalExpr spEvaluateVar pp e

  let getStatements v = stmtCache.GetStmtInfos v

  /// Finds how far the canonical frame address lies above the stack pointer at
  /// the given address, as the FDE that starts at the given entry tells, if
  /// the FDE counts it from the stack pointer there.
  let tryFindFrameDepth (elf: BinFile.ELFBinFile) entry addr =
    match elf.TryFindFDERange addr with
    | Some range when range.Min = entry ->
      match elf.TryFindCFARegOffset addr with
      | Some(rid, off) when hdl.RegisterFactory.IsStackPointer rid -> Some off
      | _ -> None
    | _ ->
      None

  /// Checks if the given statement puts a value in the stack pointer.
  let putsStackPointer stmt =
    match stmt with
    | Put(Dst = dst) ->
      match VarKind.ofIRExpr dst with
      | Regular rid -> hdl.RegisterFactory.IsStackPointer rid
      | _ -> false
    | _ ->
      false

  /// Finds the address past the instruction of the statement at the given
  /// program point, if no other statement of the instruction puts a value in
  /// the stack pointer, so that the stack pointer holds past the instruction
  /// what the statement puts there.
  let tryFindAddrPastSolePut (pp: ProgramPoint) =
    match stmtCache.StmtOfBBLs.TryGetValue pp with
    | true, (_, v) when not v.VData.Internals.IsAbstract ->
      let puts =
        getStatements v
        |> Array.filter (fun (stmt, p: ProgramPoint) ->
          p.Address = pp.Address && putsStackPointer stmt)
      v.VData.Internals.Instructions
      |> Array.tryFind (fun ins -> ins.Address = pp.Address)
      |> Option.filter (fun _ -> puts.Length = 1)
      |> Option.map (fun ins -> ins.Address + uint64 ins.Length)
    | _ ->
      None

  /// Finds how much deeper the frame of the function goes past the statement
  /// at the given program point than on entry, as the FDE that starts at the
  /// given entry tells.
  let tryFindFrameGrowth elf entry pp =
    let depthAt = tryFindFrameDepth elf entry
    match depthAt entry, tryFindAddrPastSolePut pp |> Option.bind depthAt with
    | Some depth0, Some depth -> Some(depth - depth0)
    | _ -> None

  /// Finds where the stack pointer points past the statement at the given
  /// program point from the call frame information of the function, which
  /// starts at the entry of the function: the canonical frame address stays
  /// put, so the stack pointer lies as much below where it lies on entry as
  /// the frame has grown deeper.
  let tryFindStackPointerByFrame pp =
    match hdl.File, entryPoint with
    | (:? BinFile.ELFBinFile as elf), Some entry ->
      match spInitial, tryFindFrameGrowth elf entry pp with
      | Some(_, AddressDomain.StackAddr init), Some growth ->
        let delta = BitVector(-(int64 growth), init.Length)
        Some(AddressDomain.StackAddr(BitVector.Add(init, delta)))
      | _ ->
        None
    | _ ->
      None

  /// Returns a fresh identifier for the given variable kind and increments the
  /// identifier.
  let getNewVarId () =
    ssaVarCounter <- ssaVarCounter + 1
    ssaVarCounter

  /// Converts a variable kind to an SSA variable kind.
  let toSSAVarKind vk =
    match vk with
    | Regular rid ->
      let rt = hdl.RegisterFactory.GetRegType rid
      let rname = hdl.RegisterFactory.GetRegisterName rid
      SSA.RegVar(rt, rid, rname)
    | Memory ->
      SSA.MemVar
    | StackLocal offset ->
      SSA.StackVar(0<rt>, offset)
    | Global addr ->
      SSA.GlobalVar(0<rt>, addr)
    | Temporary n ->
      let rt = 0<rt>
      SSA.TempVar(rt, n)

  /// Returns an empty SSA variable for the given variable kind.
  let mkEmptySSAVar vk = { SSA.Kind = toSSAVarKind vk; SSA.Identifier = 0 }

  /// Returns an SSA variable for the given variable point.
  let getSSAVar vp =
    match vpToSSAVar.TryGetValue vp with
    | true, v ->
      v
    | false, _ when vp.ProgramPoint.IsFake ->
      mkEmptySSAVar vp.VarKind
    | false, _ ->
      let ssaVarId = getNewVarId ()
      let ssaVarKind = toSSAVarKind vp.VarKind
      let ssaVar = { SSA.Kind = ssaVarKind; SSA.Identifier = ssaVarId }
      vpToSSAVar[vp] <- ssaVar
      ssaVarToVp[ssaVar] <- vp
      ssaVar

  /// Returns an SSA variable for the given use.
  let getSSAVarFromUse pp vk =
    let vp = { ProgramPoint = pp; VarKind = vk }
    match useDefMap.TryGetValue vp with
    | false, _ -> Terminator.impossible ()
    | true, defVp -> getSSAVar defVp

  /// Translates an IR expression to its SSA expression.
  let rec translateToSSAExpr (pp: ProgramPoint) e =
    match e with
    | Num(Value = bv) ->
      SSA.Num bv
    | PCVar(Type = rt) ->
      assert (Option.isNone pp.CallSite)
      SSA.Num <| BitVector(pp.Address, rt)
    | Var _ | TempVar _ ->
      let vk = VarKind.ofIRExpr e
      let ssaVar = getSSAVarFromUse pp vk
      SSA.Var ssaVar
    | ExprList(Elements = exprs) ->
      List.map (translateToSSAExpr pp) exprs
      |> SSA.ExprList
    | Load(Type = rt; Addr = addr) ->
      let addrValue = spEvaluateExpr pp addr
      match LowUIRAddress.tryGetMemoryVarKind addrValue with
      | Some vk ->
        let ssaVar = getSSAVarFromUse pp vk
        SSA.Var ssaVar
      | None ->
        let emptyMemVar = mkEmptySSAVar Memory
        let e = translateToSSAExpr pp addr
        SSA.Load(emptyMemVar, rt, e)
    | BinOp(Op = binOpType; Type = rt; Left = e1; Right = e2) ->
      let e1 = translateToSSAExpr pp e1
      let e2 = translateToSSAExpr pp e2
      SSA.BinOp(binOpType, rt, e1, e2)
    | RelOp(Op = relOpType; Left = e1; Right = e2) ->
      let rt = Expr.typeOf e1
      let e1 = translateToSSAExpr pp e1
      let e2 = translateToSSAExpr pp e2
      SSA.RelOp(relOpType, rt, e1, e2)
    | Extract(Operand = e; Type = rt; StartPos = startPos) ->
      let e = translateToSSAExpr pp e
      SSA.Extract(e, rt, startPos)
    | UnOp(Op = unOpType; Operand = e) ->
      let rt = Expr.typeOf e
      let e = translateToSSAExpr pp e
      SSA.UnOp(unOpType, rt, e)
    | Cast(Kind = castKind; Type = rt; Operand = e) ->
      let e = translateToSSAExpr pp e
      SSA.Cast(castKind, rt, e)
    | RoundCtrl(Mode = mode; Body = body) ->
      let rt = Expr.typeOf body
      let mode = translateToSSAExpr pp mode
      let body = translateToSSAExpr pp body
      SSA.RoundCtrl(mode, rt, body)
    | FuncName(Name = s) ->
      SSA.FuncName s
    | Undefined(Type = rt; Reason = s) ->
      SSA.Undefined(rt, s)
    | Ite(Cond = e1; TrueExpr = e2; FalseExpr = e3) ->
      let rt = Expr.typeOf e2
      let e1 = translateToSSAExpr pp e1
      let e2 = translateToSSAExpr pp e2
      let e3 = translateToSSAExpr pp e3
      SSA.Ite(e1, rt, e2, e3)
    | _ ->
      Terminator.impossible ()

  let translateLabel addr = function
    | JmpDest(Target = lbl) -> lbl
    | Undefined(Reason = s) -> AST.label s -1 addr
    | _ -> raise InvalidExprException

  /// Translates an ordinary IR statement to an SSA statement. It returns a
  /// dummy exception statement if the given IR statement is invalid.
  let translateToSSAStmt pp stmt =
    match stmt with
    | Put(Dst = dst; Src = src) ->
      let vk = VarKind.ofIRExpr dst
      let vp = { ProgramPoint = pp; VarKind = vk }
      let v = getSSAVar vp
      let e = translateToSSAExpr pp src
      SSA.Def(v, e)
    | Store(Addr = addr; Value = value) ->
      let addrValue = spEvaluateExpr pp addr
      match LowUIRAddress.tryGetMemoryVarKind addrValue with
      | Some vk ->
        let vp = { ProgramPoint = pp; VarKind = vk }
        let v = getSSAVar vp
        let e = translateToSSAExpr pp value
        SSA.Def(v, e)
      | None ->
        let prevMemVar = mkEmptySSAVar Memory (* empty one *)
        let newMemVar = getSSAVar { ProgramPoint = pp; VarKind = Memory }
        let rt = Expr.typeOf value
        let e1 = translateToSSAExpr pp addr
        let e2 = translateToSSAExpr pp value
        let e = SSA.Store(prevMemVar, rt, e1, e2)
        SSA.Def(newMemVar, e)
    | Jmp(Target = expr) ->
      let addr = 0x0UL (* use dummy address for simplicity *)
      let label = translateLabel addr expr
      let e = SSA.IntraJmp label
      SSA.Jmp e
    | CJmp(Cond = expr; TrueTarget = label1; FalseTarget = label2) ->
      let addr = 0x0UL (* use dummy address for simplicity *)
      let expr = translateToSSAExpr pp expr
      let label1 = translateLabel addr label1
      let label2 = translateLabel addr label2
      let e = SSA.IntraCJmp(expr, label1, label2)
      SSA.Jmp e
    | InterJmp(Target = expr) ->
      let expr = translateToSSAExpr pp expr
      let e = SSA.InterJmp(expr)
      SSA.Jmp e
    | InterCJmp(Cond = expr1; TrueTarget = expr2; FalseTarget = expr3) ->
      let expr1 = translateToSSAExpr pp expr1
      let expr2 = translateToSSAExpr pp expr2
      let expr3 = translateToSSAExpr pp expr3
      let e = SSA.InterCJmp(expr1, expr2, expr3)
      SSA.Jmp e
    | SideEffect(Effect = sideEff) ->
      SSA.SideEffect sideEff
    | _ ->
      SSA.SideEffect UndefinedInstruction

  let convertDefsToIds defs =
    defs
    |> Seq.map (fun def ->
      let v = getSSAVar def
      v.Identifier)
    |> Seq.toArray

  /// Generates a phi statement for the given variable point.
  let generatePhiSSAStmt vp =
    let _, v = stmtCache.StmtOfBBLs[vp.ProgramPoint]
    let phiInfo = phiInfos[v]
    let varKind = vp.VarKind
    let defs = phiInfo[varKind]
    let var = getSSAVar vp
    let ids = convertDefsToIds defs.Values
    SSA.Phi(var, ids)

  /// Finds the variable point that the given empty SSA variable stands for,
  /// which getSSAVar makes of a variable coming in from outside the function:
  /// the fake one of its kind.
  let tryGetFakeVp (v: SSA.Variable) =
    match v.Kind with
    | SSA.RegVar(_, rid, _) -> Some(Regular rid)
    | SSA.TempVar(_, n) -> Some(Temporary n)
    | SSA.StackVar(_, offset) -> Some(StackLocal offset)
    | SSA.GlobalVar(_, addr) -> Some(Global addr)
    | SSA.MemVar -> Some Memory
    | SSA.PCVar _ -> None
    |> Option.map (fun vk -> { ProgramPoint = ProgramPoint.Fake; VarKind = vk })

  /// Gets the definitions that the phi defining the given variable point
  /// joins, if a phi defines it.
  let tryGetPhiOperands vp =
    match stmtCache.StmtOfBBLs.TryGetValue vp.ProgramPoint with
    | true, (_, v) when v.VData.Internals.PPoint = vp.ProgramPoint ->
      match phiInfos.TryGetValue v with
      | true, phiInfo when phiInfo.ContainsKey vp.VarKind ->
        Some(Seq.toArray phiInfo[vp.VarKind].Values)
      | _ ->
        None
    | _ ->
      None

  /// Gets the call that makes the given definition of a stack slot, which a
  /// call makes of a slot that its callee may write.
  let tryGetCallDefining vp =
    match vp.VarKind with
    | StackLocal _ ->
      match stmtCache.StmtOfBBLs.TryGetValue vp.ProgramPoint with
      | true, (_, v) when v.VData.Internals.IsAbstract -> Some v
      | _ -> None
    | _ ->
      None

  /// Gets the definition of the given variable kind that reaches the given
  /// vertex.
  let tryGetIncomingDef v vk =
    match perVertexIncomingDefs.TryGetValue v with
    | true, defs -> Map.tryFind vk defs
    | false, _ -> None

  /// Collects into defs the definitions that statements make and that reach
  /// the given ones through phis and past the calls that may write a stack
  /// slot. Returns false if what the function gets on entry reaches them.
  let rec collectDefsBeyondCalls (visited: HashSet<_>) defs vps =
    match vps with
    | [] ->
      true
    | vp :: _ when vp.ProgramPoint.IsFake ->
      false
    | vp :: rest when not (visited.Add vp) ->
      collectDefsBeyondCalls visited defs rest
    | vp :: rest ->
      match tryGetPhiOperands vp, tryGetCallDefining vp with
      | Some operands, _ ->
        collectDefsBeyondCalls visited defs (List.ofArray operands @ rest)
      | None, Some v ->
        match tryGetIncomingDef v vp.VarKind with
        | Some def -> collectDefsBeyondCalls visited defs (def :: rest)
        | None -> false
      | None, None ->
        (defs: ResizeArray<_>).Add vp
        collectDefsBeyondCalls visited defs rest

  /// A register may hold a stack address without naming a stack slot.
  /// Follow its copies and constant offsets only for an equal SP edge.
  let evaluatePi pp src =
    let rec read depth vk usePp =
      let useVp = { ProgramPoint = usePp; VarKind = vk }
      match useDefMap.TryGetValue useVp with
      | false, _ ->
        AddressDomain.Undef
      | true, def ->
        let p = def.ProgramPoint
        let value = spGetAbsValue def
        if depth = 0 || p.Position <= 0 then
          value
        else
          match stmtCache.StmtOfBBLs.TryGetValue p with
          | true, (Put(Src = e), _) ->
            match e with
            | Var _ | TempVar _
            | BinOp(Op = BinOpType.ADD; Right = Num _)
            | BinOp(Op = BinOpType.SUB; Right = Num _) ->
              LowUIRAddress.evalExpr (read (depth - 1)) p e
            | _ ->
              value
          | _ ->
            value
    let maxCopyDepth = 12
    LowUIRAddress.evalExpr (read maxCopyDepth) pp src

  let spSubState =
    let flowQueue = UniqueQueue()
    let defSiteQueue = UniqueQueue()
    let blockEntryQueue = Queue()
    let executedFlows = HashSet()
    let executedVertices = HashSet()
    { new ISubState<AddressDomain.Lattice> with
        member _.FlowQueue = flowQueue
        member _.DefSiteQueue = defSiteQueue
        member _.BlockEntryQueue = blockEntryQueue
        member _.ExecutedFlows = executedFlows
        member _.ExecutedVertices = executedVertices
        member _.EvalPi(pp, src, peer) =
          let eval e = evaluatePi pp e |> AddressDomain.holdInStackPointer
          match src with
          | Var(RegisterID = rid) when hdl.RegisterFactory.IsStackPointer rid ->
            AddressDomain.meet (eval src) (eval peer)
          | _ ->
            AddressDomain.meet (spEvaluateExpr pp src) (spEvaluateExpr pp peer)
        member _.Bottom = AddressDomain.Undef
        member _.GetAbsValue vp = spGetAbsValue vp
        member _.SetAbsValue(vp, absVal) = spAbsValues[vp] <- absVal
        member _.Join(a, b) = AddressDomain.join a b
        member _.Meet(a, b) = AddressDomain.meet a b
        member _.Subsume(a, b) = AddressDomain.subsume a b }

  let resetSubState (subState: ISubState<_>) =
    subState.FlowQueue.Clear()
    subState.DefSiteQueue.Clear()
    subState.BlockEntryQueue.Clear()
    subState.ExecutedFlows.Clear()
    subState.ExecutedVertices.Clear()

  let reset () =
    stmtCache.Clear()
    piInfos.Clear()
    domain <- None
    spAbsValues.Clear()
    phiInfos.Clear()
    perVertexIncomingDefs.Clear()
    perVertexOutgoingDefs.Clear()
    defUseMap.Clear()
    useDefMap.Clear()
    verticesForProcessing.Clear()
    verticesForRemoval.Clear()
    usedVarKindsMemo.Clear()
    everUsedVarKinds.Clear()
    stackAddrEscapes.Clear()
    registerSaves.Clear()
    usedStackOffsets.Clear()
    callClobbers.Clear()
    vpToSSAVar.Clear()
    ssaVarCounter <- 0
    ssaVarToVp.Clear()
    resetSubState spSubState

  /// Returns the binary handle associated with this state.
  member _.BinHandle with get() = hdl

  /// Returns the scheme used for this data flow analysis.
  member _.Scheme with get() = scheme

  /// Maps a CFG vertex to its phi information.
  member _.PhiInfos with get() = phiInfos :> IReadOnlyDictionary<_, _>

  member internal _.MutablePhiInfos with get() = phiInfos

  member internal _.PiInfos = piInfos

  /// Maps a CFG vertex to its incoming definitions.
  member _.PerVertexIncomingDefs
    with get() = perVertexIncomingDefs :> IReadOnlyDictionary<_, _>

  member internal _.MutablePerVertexIncomingDefs
    with get() = perVertexIncomingDefs

  /// Maps a CFG vertex to its outgoing definitions.
  member _.PerVertexOutgoingDefs
    with get() = perVertexOutgoingDefs :> IReadOnlyDictionary<_, _>

  member internal _.MutablePerVertexOutgoingDefs
    with get() = perVertexOutgoingDefs

  /// Maps a variable def to its uses.
  member _.DefUseMap with get() = defUseMap :> IReadOnlyDictionary<_, _>

  member internal _.MutableDefUseMap with get() = defUseMap

  /// Maps a variable use to its definition.
  member _.UseDefMap with get() = useDefMap :> IReadOnlyDictionary<_, _>

  member internal _.MutableUseDefMap with get() = useDefMap

  member internal _.UsedVarKindsMemo with get() = usedVarKindsMemo

  member internal _.EverUsedVarKinds with get() = everUsedVarKinds

  member internal _.StackAddrEscapes with get() = stackAddrEscapes

  member internal _.RegisterSaves with get() = registerSaves

  member internal _.UsedStackOffsets with get() = usedStackOffsets

  member internal _.CallClobbers with get() = callClobbers

  member internal _.ArgRegisters with get() = argRegisters.Value

  /// Tells whether a call defines the stack slots that its callee may write
  /// through the pointers that the call hands it, as the summary of the callee
  /// tells. It holds unless a client turns it off, which keeps every slot
  /// across every call. A slot that a callee writes then has no definition in
  /// the function, so it holds whatever it held on entry.
  member val TracksCallClobbers = true with get, set

  /// Maps an SSA variable to its corresponding variable point.
  member _.SSAVarToVp with get() = ssaVarToVp :> IReadOnlyDictionary<_, _>

  /// Maps a program point to `StmtOfBBL`, which is a pair of a Low-UIR
  /// statement and its corresponding vertex that contains the statement.
  member _.StmtOfBBLs with get() = stmtCache.StmtOfBBLs

  /// Returns the sub-state for the address domain.
  member internal _.StackPointerSubState with get() = spSubState

  member internal _.Lattice = lattice

  /// Returns the vertices that are currently pending for processing.
  member _.PendingVertices with get(): IEnumerable<IVertex<LowUIRBasicBlock>> =
    verticesForProcessing

  /// Checks if any vertex is pending for processing or for removal.
  member internal _.HasVerticesToProcess with get() =
    verticesForProcessing.Count > 0 || verticesForRemoval.Count > 0

  member internal _.PrepareDomain evaluate =
    if domain.IsNone then
      domain <- Some(lazy (DemandSolver(lattice, stmtCache, evaluate)))
    else
      ()

  member internal _.ForgetDomain v = forgetDomain v

  member internal _.EvalPi(pp, src, peer) =
    let value = scheme.EvalExpr(pp, src)
    if refineWithPi then lattice.Meet(value, scheme.EvalExpr(pp, peer))
    else value

  /// Evaluates the given expression at the given program point in the address
  /// domain, telling an address on the stack from a constant.
  member _.EvaluateAddressExpr(pp, e: Expr) = spEvaluateExpr pp e

  /// Finds where the stack pointer points past the statement at the given
  /// program point, which puts there a value that the data flow cannot tell,
  /// from the call frame information of the function, if the state knows the
  /// entry of the function. GCC computes the stack pointer that way past a
  /// loop that probes a big frame page by page.
  member _.TryFindStackPointerByFrame(pp: ProgramPoint) =
    tryFindStackPointerByFrame pp

  /// Marks the given vertex as pending, which means that the vertex needs to be
  /// processed.
  member _.MarkVertexAsPending v = verticesForProcessing.Add v |> ignore

  /// Marks the given vertex as removal, which means that the vertex needs to be
  /// removed.
  member _.MarkVertexAsRemoval v = verticesForRemoval.Enqueue v |> ignore

  /// Checks if the given vertex is pending for processing.
  member _.IsVertexPending v = verticesForProcessing.Contains v

  /// Clears the pending vertices.
  member _.ClearPendingVertices() = verticesForProcessing.Clear()

  /// Enqueues the pending vertices to the given sub-state.
  member internal _.EnqueuePendingVertices(subState: ISubState<_>) =
    for v in verticesForProcessing do
      subState.FlowQueue.Enqueue(null, v)

  /// Dequeues the vertex for removal. When there is no vertex to remove, it
  /// returns `false`.
  member _.DequeueVertexForRemoval() =
    let found, v = verticesForRemoval.TryDequeue()
    (* A pending vertex would repopulate the cache after removal. *)
    if found then verticesForProcessing.Remove v |> ignore
    else ()
    found, v

  /// Returns the array of StmtInfos of the given vertex.
  member _.GetStmtInfos v = getStatements v

  member internal _.PeekStmtInfos v = stmtCache.PeekStmtInfos v

  /// Retire a definition whose meaning changes at the same program point.
  member internal _.RetireDefinition vp =
    match vpToSSAVar.TryGetValue vp with
    | true, var ->
      ssaVarToVp.Remove var |> ignore
      vpToSSAVar.Remove vp |> ignore
    | false, _ ->
      ()

  /// A more precise input cannot be propagated by joining it with top.
  member internal _.ForgetValue vp =
    spAbsValues.Remove vp |> ignore
    match stmtCache.StmtOfBBLs.TryGetValue vp.ProgramPoint with
    | true, (_, v) -> forgetDomain v
    | _ -> ()

  member internal _.DetachUse vp =
    match useDefMap.TryGetValue vp with
    | true, def ->
      defUseMap[def].Remove vp |> ignore
      useDefMap.Remove vp |> ignore
    | false, _ ->
      ()

  /// Returns the SSA variable at a definition.
  member _.GetSSAVar vp = getSSAVar vp

  /// Forgets the statements of the given vertex.
  member internal _.RemoveStmtsOf v = stmtCache.Remove v

  /// Returns the terminator statement of the given vertex in an SSA form.
  member _.GetTerminatorInSSA v =
    getStatements v
    |> Array.last
    |> fun (irStmt, pp) -> translateToSSAStmt pp irStmt

  /// A pi reads both registers even when it defines only the stack pointer.
  /// Classify the site first and check the requested register on SSA lookup.
  member internal _.ClassifyDefSite(v: IVertex<LowUIRBasicBlock>, pp) =
    if pp <> v.VData.Internals.PPoint then
      StatementDef
    else
      match piInfos.TryGetValue v with
      | true, pi -> PiDef pi
      | false, _ -> PhiDef

  /// Tries to get the definition of the given SSA variable in an SSA form.
  member this.TryGetSSADef var =
    match ssaVarToVp.TryGetValue var with
    | false, _ ->
      None
    | true, vp ->
      let pp = vp.ProgramPoint
      let stmt, v = stmtCache.StmtOfBBLs[pp]
      match this.ClassifyDefSite(v, pp) with
      | StatementDef ->
        (* A call can define a stack slot at a statement defining another
           variable. Treat that slot as coming from outside. *)
        match translateToSSAStmt pp stmt with
        | SSA.Def(defined, _) as s when defined = var -> Some s
        | _ -> None
      | PhiDef ->
        Some(generatePhiSSAStmt vp)
      | PiDef pi when pi.Defines vp.VarKind ->
        let src = getSSAVarFromUse pp vp.VarKind
        let peer = if pi.Target = vp.VarKind then pi.Peer else pi.Source
        let rhs = translateToSSAExpr pp peer
        let rt = Expr.typeOf peer
        let cond = SSA.RelOp(RelOpType.EQ, rt, SSA.Var src, rhs)
        Some(SSA.Pi(var, src, cond))
      | PiDef _ ->
        None

  /// Tries to get the operand that the given SSA variable takes along the edge
  /// from pred to v, as an SSA variable. Returns None unless a phi of v defines
  /// the variable.
  member _.TryGetSSAPhiOperand(var, pred, v: IVertex<LowUIRBasicBlock>) =
    match ssaVarToVp.TryGetValue var with
    | true, vp when vp.ProgramPoint = v.VData.Internals.PPoint ->
      let _, endPP = getStatements pred |> Array.last
      match phiInfos.TryGetValue v with
      | true, phiInfo when phiInfo.ContainsKey vp.VarKind ->
        match phiInfo[vp.VarKind].TryGetValue endPP with
        | true, def -> Some(getSSAVar def)
        | false, _ -> None
      | _ ->
        None
    | _ ->
      None

  /// Gets the definitions that the phi defining the given variable point
  /// joins, if a phi defines it.
  member _.TryGetPhiOperands vp = tryGetPhiOperands vp

  /// Returns the abstract value that the given definition would hold if no
  /// call wrote the stack slots that it may write: the join of what the
  /// statements that reach the definition through phis and past such calls
  /// define. A call only may write such a slot, so this tells what the slot
  /// holds if the call does not, which whoever reads it has to confirm on its
  /// own. Returns None if what the function gets on entry reaches it.
  member _.TryGetAbsValueBeyondCalls vp =
    let defs = ResizeArray()
    if collectDefsBeyondCalls (HashSet()) defs [ vp ] then
      defs
      |> Seq.map domainGetAbsValue
      |> Seq.fold (fun acc v -> lattice.Join(acc, v)) lattice.Bottom
      |> Some
    else
      None

  /// Returns the abstract value at the given variable point.
  member _.GetAbsValue vp = domainGetAbsValue vp

  /// Returns the abstract value of the definition that reaches the given use,
  /// or the bottom of the lattice when no definition reaches it.
  member _.GetAbsValueOfUse(pp, varKind) =
    match useDefMap.TryGetValue { ProgramPoint = pp; VarKind = varKind } with
    | true, defVp -> domainGetAbsValue defVp
    | false, _ -> lattice.Bottom

  /// Tries to get the abstract value of the given SSA variable. A variable
  /// that comes in from outside the function holds what the analysis assumes
  /// on entry. It returns None for a variable that the analysis never defined.
  member _.TryGetAbsValueOfSSAVar v =
    match ssaVarToVp.TryGetValue v with
    | true, vp ->
      Some <| domainGetAbsValue vp
    | false, _ when v.Identifier = 0 ->
      tryGetFakeVp v |> Option.map domainGetAbsValue
    | false, _ ->
      None

  /// Resets this state.
  member _.Reset() = reset ()

  interface IAbsValProvider<VarPoint, 'Lattice> with
    member _.GetAbsValue absLoc = domainGetAbsValue absLoc

/// Represents a substate for the LowUIR-based sparse dataflow analysis.
and ISubState<'Lattice when 'Lattice: equality> =
  inherit IAbsValProvider<VarPoint, 'Lattice>
  inherit ILattice<'Lattice>

  /// Returns the edge queue for calculating the data flow.
  abstract FlowQueue:
    UniqueQueue<IVertex<LowUIRBasicBlock> | null * IVertex<LowUIRBasicBlock>>

  /// Returns the definition site queue for calculating the data flow.
  abstract DefSiteQueue: UniqueQueue<ProgramPoint>

  /// Pairs each block-entry use with the input that changed.
  abstract BlockEntryQueue: Queue<VarPoint * VarPoint>

  /// Returns the edges executed during the data flow calculation.
  abstract ExecutedFlows:
    HashSet<IVertex<LowUIRBasicBlock> | null * IVertex<LowUIRBasicBlock>>

  /// Returns the vertices executed during the data flow calculation.
  abstract ExecutedVertices: HashSet<IVertex<LowUIRBasicBlock>>

  /// Refines the source with the equality established on this edge.
  abstract EvalPi: ProgramPoint * Expr * Expr -> 'Lattice

  /// Sets the abstract value at the given location.
  abstract SetAbsValue: vp: VarPoint * 'Lattice -> unit

/// Distinguishes ordinary definitions from those at a block entry.
and [<Struct>] internal DefinitionSite =
  | StatementDef
  | PhiDef
  | PiDef of PiInfo

  override this.ToString() =
    match this with
    | StatementDef -> "Statement"
    | PhiDef -> "Phi"
    | PiDef _ -> "Pi"

/// Records a register equality on the only edge entering a block.
and internal PiInfo =
  { Edge: IVertex<LowUIRBasicBlock> * bool
    Source: Expr
    Peer: Expr }

  member this.Target = VarKind.ofIRExpr this.Source

  member this.Other = VarKind.ofIRExpr this.Peer

  member this.Defines vk =
    this.Target = vk || this.Other = vk

  member this.ForEachTarget f =
    f this.Target
    f this.Other

/// Represents a mapping from a variable kind of a phi to its definitions. We
/// represent each definition as a mapping from a predecessor's program point
/// to a variable point. This way, a definition from the same predecessor can
/// be replaced by the latest definition.
and private PhiInfo = Dictionary<VarKind, Dictionary<ProgramPoint, VarPoint>>

/// Represents how we perform LowUIR-based sparse dataflow analysis.
and IScheme<'Lattice when 'Lattice: equality> =
  inherit IExprEvaluatable<ProgramPoint, 'Lattice>

  /// Returns the abstract value of a variable that the function never defines,
  /// i.e. one that comes in from the outside. Such a variable never receives a
  /// definition that would raise a bottom, so this must be a sound
  /// over-approximation, unless the function never reads the variable before
  /// it defines it, as a slot of its own frame, where a bottom lets the way
  /// that never defines it give way to the others.
  abstract GetBaseCase: VarKind -> 'Lattice

[<AutoOpen>]
module internal AnalysisCore = begin

  /// Removes the phis of `v` from the uses of their operands, as the phis leave
  /// the graph with `v`. A vertex that takes the place of `v` later has phis of
  /// the same variable points, which must not inherit these uses.
  let removePhisOf (state: State<_>) (v: IVertex<LowUIRBasicBlock>) =
    match state.PhiInfos.TryGetValue v with
    | true, phiInfo ->
      let pp = v.VData.Internals.PPoint
      for (KeyValue(vk, defs)) in phiInfo do
        let phi = { ProgramPoint = pp; VarKind = vk }
        for def in defs.Values do
          state.MutableDefUseMap[def].Remove phi |> ignore
    | false, _ ->
      ()

  /// Forgets what the statements of the given vertex tell about the stack:
  /// the slots whose addresses they hand on and those in which they save
  /// registers.
  let forgetStackFacts (state: State<_>) v =
    for _, pp in state.GetStmtInfos v do
      state.StackAddrEscapes.Remove pp |> ignore
      state.RegisterSaves.Remove pp |> ignore
    state.CallClobbers.Remove v |> ignore

  /// Invalidates the dataflow chains of the vertices that are pending
  /// removal, since a vertex leaving the graph makes its chains invalid.
  let rec removeInvalidChains (state: State<_>) =
    match state.DequeueVertexForRemoval() with
    | true, v when state.PerVertexIncomingDefs.ContainsKey v ->
      state.ForgetDomain v
      forgetStackFacts state v
      state.RemoveStmtsOf v
      removePhisOf state v
      state.MutablePhiInfos.Remove v |> ignore
      state.MutablePerVertexIncomingDefs.Remove v |> ignore
      state.MutablePerVertexOutgoingDefs.Remove v |> ignore
      state.UsedVarKindsMemo.Remove v |> ignore
      removeInvalidChains state
    | true, _ ->
      removeInvalidChains state
    | false, _ ->
      ()

  /// Resolves a temporary within its instruction, or a flag within the block.
  /// The index returned with an expression is where its operands were read.
  let rec resolveOperand (stmts: StmtInfo[]) i expr =
    match expr with
    | TempVar _ -> resolveLocal stmts i expr
    | Var(Type = t) when t = 1<rt> -> resolveLocal stmts i expr
    | _ -> expr, i

  and resolveLocal (stmts: StmtInfo[]) i expr =
    let rec find j =
      if j < 0 then
        expr, i
      else
        let stmt, pp = stmts[j]
        match expr, stmt with
        | TempVar _, _ when pp.Address <> (snd stmts[i]).Address ->
          expr, i
        | _, Put(Dst = dst; Src = src) when dst = expr ->
          resolveOperand stmts j src
        | _ ->
          find (j - 1)
    find (i - 1)

  /// Recognizes equality on one branch, including a zero flag that tests
  /// the difference of the operands of a comparison.
  let rec tryEquality stmts i taken cond =
    match resolveOperand stmts i cond with
    | RelOp(Op = RelOpType.EQ; Left = x; Right = Num(Value = n)), j
        when n.IsZero && n.Length = 1<rt> ->
      tryEquality stmts j (not taken) x
    | RelOp(Op = RelOpType.EQ; Left = x; Right = Num(Value = n)), j
        when n.IsZero && taken ->
      match resolveOperand stmts j x with
      | BinOp(Op = BinOpType.SUB; Left = a; Right = b), k -> Some(a, b, k)
      | _ -> None
    | RelOp(Op = op; Left = a; Right = b), j
        when (op = RelOpType.EQ && taken)
          || (op = RelOpType.NEQ && not taken) ->
      Some(a, b, j)
    | _ ->
      None

  /// A comparison constrains only the versions it read. Reject either
  /// operand if it has since been overwritten.
  let tryRegister (stmts: StmtInfo[]) i expr =
    match resolveOperand stmts i expr with
    | Var(RegisterID = rid) as reg, j ->
      let mutable valid = true
      for k = j to stmts.Length - 1 do
        match fst stmts[k] with
        | Put(Dst = Var(RegisterID = r)) when r = rid -> valid <- false
        | _ -> ()
      if valid then Some reg else None
    | _ ->
      None

  let tryRegisterPi (stmts: StmtInfo[]) taken =
    let i = stmts.Length - 1
    match Array.tryLast stmts with
    | Some(InterCJmp(Cond = cond), _) ->
      match tryEquality stmts i taken cond with
      | Some(a, b, j) ->
        match tryRegister stmts j a, tryRegister stmts j b with
        | Some(Var(RegisterID = r) as x), Some(Var(RegisterID = s) as y)
            when r <> s ->
          Some(x, y)
        | _ ->
          None
      | None ->
        None
    | _ ->
      None

  /// Gets the kind of the variable that names the memory at the address that
  /// the given expression gives at the given point, if that is a known one.
  let tryGetMemoryVarKind (state: State<_>) pp e =
    state.EvaluateAddressExpr(pp, e)
    |> LowUIRAddress.tryGetMemoryVarKind

  /// Queues a phi operand that the chains have just added or replaced, since
  /// the phi may belong to a vertex that has already run, and no flow is bound
  /// to bring the operand in. Address evaluation reads the address of a
  /// load but never the value at that address, so a memory phi has no
  /// operand to revisit in the stack pointer pass.
  let enqueuePhiOperand (state: State<_>) (phi: VarPoint) def =
    match phi.VarKind with
    | StackLocal _ | Global _ -> ()
    | _ -> state.StackPointerSubState.BlockEntryQueue.Enqueue((phi, def))
    match state.StmtOfBBLs.TryGetValue phi.ProgramPoint with
    | true, (_, v) -> state.ForgetDomain v
    | _ -> ()

  /// Work deferred across the propagation passes when pi definitions change.
  type PiChanges =
    { /// Follow uses of new definitions once the chains have been rebuilt.
      NewDefs: VarPoint list
      /// Retry affected puts still at bottom after the queues drain.
      Puts: ResizeArray<VarPoint>
      /// Rebuild memory joins once stack addresses have settled.
      MemoryVertices: HashSet<IVertex<LowUIRBasicBlock>> }

  /// Read the old slot before dropping any address values or use-def links.
  let noteLoads state (loads: HashSet<_>) pp expr =
    let note = function
      | (StackLocal _ | Global _) as vk ->
        loads.Add { ProgramPoint = pp; VarKind = vk } |> ignore
      | _ ->
        ()
    VarKind.iterUses note (tryGetMemoryVarKind state pp) expr

  let collectPiUsers (state: State<_>) (changes: PiChanges) roots =
    let defs = HashSet<VarPoint>()
    let work = Queue<VarPoint>()
    let stores = HashSet<ProgramPoint>()
    let loads = HashSet<VarPoint>()
    let add vp =
      let fresh = defs.Add vp
      if fresh then work.Enqueue vp else ()
      fresh
    let visit (useVp: VarPoint) =
      let pp = useVp.ProgramPoint
      match (state: State<_>).StmtOfBBLs.TryGetValue pp with
      | true, (_, v) when pp = v.VData.Internals.PPoint ->
        add useVp |> ignore
      | true, (Put(Dst = dst; Src = src), _) ->
        let vp = { ProgramPoint = pp; VarKind = VarKind.ofIRExpr dst }
        if add vp then
          noteLoads state loads pp src
          changes.Puts.Add vp
        else
          ()
      | true, (Store(Addr = addr; Value = value), v) when stores.Add pp ->
        noteLoads state loads pp addr
        noteLoads state loads pp value
        changes.MemoryVertices.Add v |> ignore
        state.StackPointerSubState.DefSiteQueue.Enqueue pp
        match tryGetMemoryVarKind state pp addr with
        | Some vk -> add { ProgramPoint = pp; VarKind = vk } |> ignore
        | None -> ()
      | _ ->
        ()
    for root in roots do add root |> ignore
    while work.Count > 0 do
      match state.DefUseMap.TryGetValue(work.Dequeue()) with
      | true, uses -> for u in uses do visit u
      | false, _ -> ()
    for load in loads do state.DetachUse load
    defs

  /// Rejoin the unaffected inputs. The changed ones will reach the phi
  /// through normal propagation when their definitions acquire a value.
  let revisitPiUsers (state: State<_>) changes roots =
    let defs = collectPiUsers state changes roots
    for vp in defs do
      state.ForgetValue vp
      match vp.VarKind with
      | StackLocal _ | Global _ ->
        state.RetireDefinition vp
        match state.TryGetPhiOperands vp with
        | Some incoming ->
          let _, v = state.StmtOfBBLs[vp.ProgramPoint]
          for def in incoming do state.MutableDefUseMap[def].Remove vp |> ignore
          state.MutablePhiInfos[v].Remove vp.VarKind |> ignore
          changes.MemoryVertices.Add v |> ignore
        | None ->
          ()
      | _ ->
        match state.TryGetPhiOperands vp with
        | Some incoming ->
          for def in incoming do
            if not (defs.Contains def) then enqueuePhiOperand state vp def
            else ()
        | None ->
          ()

  let tryPiEdge (g: IDiGraph<_, _>) v =
    match g.GetPredEdges v with
    | [| e |] when e.First <> v && g.GetSuccs(e.First).Length = 2 ->
      match e.Label with
      | InterCJmpTrueEdge -> Some(e.First, true)
      | InterCJmpFalseEdge -> Some(e.First, false)
      | _ -> None
    | _ ->
      None

  let installPi (state: State<_>) v pi replace =
    state.PiInfos[v] <- pi
    state.UsedVarKindsMemo.Remove v |> ignore
    if state.PerVertexIncomingDefs.ContainsKey v then
      match state.PhiInfos.TryGetValue v with
      | true, phis ->
        for vk in phis.Keys do replace v vk
        pi.ForEachTarget(fun vk ->
          if not (phis.ContainsKey vk) then replace v vk else ())
        removePhisOf state v
        state.MutablePhiInfos.Remove v |> ignore
      | false, _ ->
        pi.ForEachTarget(replace v)
    else
      ()

  let removePi (state: State<_>) v (pi: PiInfo) =
    state.PiInfos.Remove v |> ignore
    let pp = v.VData.Internals.PPoint
    state.DetachUse { ProgramPoint = pp; VarKind = pi.Target }
    state.DetachUse { ProgramPoint = pp; VarKind = pi.Other }

  let tryInstallPi g state (v: IVertex<LowUIRBasicBlock>) replace =
    match tryPiEdge g v with
    | Some(pred, taken) when v.VData.Internals.PPoint.Position = 0 ->
      (* Probing a predecessor must not reassign statements during a split. *)
      let stmts = (state: State<_>).PeekStmtInfos pred
      match tryRegisterPi stmts taken with
      | Some(src, peer) ->
        let pi = { Edge = (pred, taken); Source = src; Peer = peer }
        installPi state v pi replace
      | None ->
        ()
    | _ ->
      ()

  /// A lost edge can make a join more precise or unnecessary. Retire its
  /// definitions before placement so their users can start from bottom.
  let discardStalePhis (g: IDiGraph<_, _>) (state: State<_>) v replace =
    match state.PhiInfos.TryGetValue v with
    | true, phis ->
      let incoming = HashSet<ProgramPoint>()
      for pred in g.GetPreds v do
        let _, pp = state.PeekStmtInfos pred |> Array.last
        incoming.Add pp |> ignore
      let stale pp = not (incoming.Contains pp)
      if phis.Values |> Seq.exists (fun defs -> Seq.exists stale defs.Keys) then
        for vk in phis.Keys do replace v vk
        removePhisOf state v
        state.MutablePhiInfos.Remove v |> ignore
      else
        ()
    | _ ->
      ()

  /// A pi and the phi replacing it define the same variable at block entry.
  let prepareBlockEntries (g: IDiGraph<_, _>) (state: State<_>) =
    let mutable changed = []
    let mutable newDefs = []
    let replace (v: IVertex<LowUIRBasicBlock>) vk =
      let vp = { ProgramPoint = v.VData.Internals.PPoint; VarKind = vk }
      state.RetireDefinition vp
      if state.PiInfos.ContainsKey v && state.TryGetPhiOperands(vp).IsNone then
        newDefs <- vp :: newDefs
      else
        changed <- vp :: changed
      if g.Contains v then
        state.StackPointerSubState.ExecutedFlows.Remove((null, v)) |> ignore
      else
        ()
    for KeyValue(v, pi) in state.PiInfos do
      if not (g.Contains v) || tryPiEdge g v <> Some pi.Edge then
        removePi state v pi
        pi.ForEachTarget(replace v)
        if g.Contains v then state.MarkVertexAsPending v else ()
      else
        ()
    for v in state.PendingVertices do
      if g.Contains v && not (state.PiInfos.ContainsKey v) then
        tryInstallPi g state v replace
        discardStalePhis g state v replace
      else
        ()
    match changed, newDefs with
    | [], [] ->
      None
    | _ ->
      let changes =
        { NewDefs = newDefs
          Puts = ResizeArray()
          MemoryVertices = HashSet() }
      match changed with
      | [] -> ()
      | roots -> revisitPiUsers state changes roots
      Some changes

  /// A store that regains its stack slot can require a phi beyond its
  /// immediate successors. Include those joins in normal phi placement.
  let includePiJoins (g: IDiGraph<_, _>) state (dom: IForwardDominance<_>) =
    let pending = (state: State<_>).PendingVertices
    let work = Queue<_>(pending |> Seq.filter g.Contains)
    while work.Count > 0 do
      for join in dom.DominanceFrontier(work.Dequeue()) do
        if state.IsVertexPending join then
          ()
        else
          state.MarkVertexAsPending join
          work.Enqueue join

  /// Gets the stack slots that the call at the given vertex lets its callee
  /// write, along with the program point at which it defines them: its last
  /// statement.
  let tryGetCallClobbers (state: State<_>) v =
    match state.CallClobbers.TryGetValue v with
    | true, offsets when offsets.Length > 0 ->
      state.GetStmtInfos v
      |> Array.tryLast
      |> Option.map (fun (_, pp) -> pp, offsets)
    | _ ->
      None

  /// Computes the inverse dominance frontier in linear time.
  let computeInverseDF g (dom: IForwardDominance<_>) v =
    let g: IDiGraph<_, _> = g
    let s = HashSet()
    for pred in g.GetPreds v do
      let mutable x = pred
      while x <> dom.ImmediateDominator v do
        s.Add x |> ignore
        x <- dom.ImmediateDominator x
    s

  /// Collects the vertices that are candidates for phi insertion at this point.
  /// We reduce the search space to only those vertices that are possibly
  /// affected by the changes in the graph.
  let collectPhiInsertionCandidates g state =
    let workset = HashSet()
    for v in (state: State<_>).PendingVertices do
      if not <| (g: IDiGraph<_, _>).Contains v then
        ()
      else
        workset.Add v |> ignore
        for succ in g.GetSuccs v do
          if g.GetPreds succ |> Seq.length > 1 then workset.Add succ |> ignore
          else ()
    workset

  let placePhi state v varKind =
    let phiInfos = (state: State<_>).MutablePhiInfos
    if not <| phiInfos.ContainsKey v then phiInfos[v] <- PhiInfo () else ()
    let phiInfo = phiInfos[v]
    if phiInfo.ContainsKey varKind then
      false
    else
      phiInfo[varKind] <- Dictionary ()
      true

  let isInnerScopeVarKind (v: IVertex<LowUIRBasicBlock>) = function
    | Temporary _ when v.VData.Internals.PPoint.Position = 0 -> true
    | _ -> false

  let getDefinedVarKinds memo (state: State<_>) v =
    match (memo: Dictionary<_, _>).TryGetValue v with
    | true, kinds ->
      kinds
    | false, _ ->
      let varKinds = HashSet()
      match state.PiInfos.TryGetValue v with
      | true, pi -> pi.ForEachTarget(fun vk -> varKinds.Add vk |> ignore)
      | _ -> ()
      for (stmt, pp) in state.GetStmtInfos v do
        match stmt with
        | Put(Dst = dst) ->
          let vk = VarKind.ofIRExpr dst
          varKinds.Add vk |> ignore
        | Store(Addr = addr) ->
          tryGetMemoryVarKind state pp addr
          |> Option.iter (fun vk -> varKinds.Add vk |> ignore)
        | _ ->
          ()
      match tryGetCallClobbers state v with
      | Some(_, offsets) ->
        for off in offsets do varKinds.Add(StackLocal off) |> ignore
      | None ->
        ()
      memo[v] <- varKinds
      varKinds

  /// Returns the variable kinds read by the given vertex, i.e. the ones a phi
  /// placed for this vertex could actually feed. A store's own destination is
  /// a definition, not a use, so only its address and value are walked.
  let getUsedVarKinds memo (state: State<_>) v =
    match (memo: Dictionary<_, _>).TryGetValue v with
    | true, kinds ->
      kinds
    | false, _ ->
      let varKinds = HashSet()
      let onVarRead vk = varKinds.Add vk |> ignore
      match state.PiInfos.TryGetValue v with
      | true, pi ->
        onVarRead pi.Target
        onVarRead pi.Other
      | _ ->
        ()
      for (stmt, pp) in state.GetStmtInfos v do
        match stmt with
        | Put(Src = src) ->
          VarKind.iterUses onVarRead (tryGetMemoryVarKind state pp) src
        | Store(Addr = addr; Value = src) ->
          VarKind.iterUses onVarRead (tryGetMemoryVarKind state pp) addr
          VarKind.iterUses onVarRead (tryGetMemoryVarKind state pp) src
        | Jmp(Target = e) | CJmp(Cond = e) | InterJmp(Target = e) ->
          VarKind.iterUses onVarRead (tryGetMemoryVarKind state pp) e
        | InterCJmp(Cond = c; TrueTarget = e1; FalseTarget = e2) ->
          VarKind.iterUses onVarRead (tryGetMemoryVarKind state pp) c
          VarKind.iterUses onVarRead (tryGetMemoryVarKind state pp) e1
          VarKind.iterUses onVarRead (tryGetMemoryVarKind state pp) e2
        | _ ->
          ()
      memo[v] <- varKinds
      varKinds

  /// Returns the variable kinds defined by the phi nodes of the given vertex.
  /// A phi node is a definition on its own, so it can require another phi node
  /// down the dominance frontier.
  let getPhiVarKinds (state: State<_>) v =
    match state.PhiInfos.TryGetValue v with
    | true, phiInfo -> phiInfo.Keys :> seq<_>
    | false, _ -> Seq.empty

  /// Places the phi nodes that the definitions of `affectingVertex` require at
  /// the insertion point `v`. Returns true if a new phi node has been placed.
  /// Skips a variable kind that is never read anywhere in the function: no
  /// query can ever reach such a phi, since every consumer of this analysis
  /// starts from a real use in some IR expression.
  let placePhisFrom (everUsed: HashSet<_>) state buf memo v affectingVertex =
    let mutable changed = false
    for varKind in getDefinedVarKinds memo state affectingVertex do
      if isInnerScopeVarKind v varKind || not (everUsed.Contains varKind) then
        ()
      elif placePhi state v varKind then
        changed <- true
      else
        ()
    (buf: ResizeArray<_>).Clear()
    buf.AddRange(getPhiVarKinds state affectingVertex)
    for varKind in buf do
      if isInnerScopeVarKind v varKind || not (everUsed.Contains varKind) then
        ()
      elif placePhi state v varKind then
        changed <- true
      else
        ()
    changed

  /// Notes the variable kinds that the pending vertices read, along with the
  /// stack slots among them, and returns those that nothing read before. Every
  /// vertex is marked pending at least once, when it is first added, so
  /// folding only the currently pending ones into the persistent sets (rather
  /// than rescanning the whole graph every time) still accounts for every
  /// vertex exactly once over the state's lifetime.
  let noteUsedVarKinds (state: State<_>) =
    let newlyUsed = HashSet()
    for v in state.PendingVertices do
      for varKind in getUsedVarKinds state.UsedVarKindsMemo state v do
        if state.EverUsedVarKinds.Add varKind then
          newlyUsed.Add varKind |> ignore
          match varKind with
          | StackLocal off -> state.UsedStackOffsets.Add off |> ignore
          | _ -> ()
        else
          ()
    newlyUsed

  /// Tells whether only a Put defines the given kind, as a store defines a
  /// slot or a global, and a call that lets its callee write a slot defines
  /// that slot.
  let isPutKind = function
    | Regular _ | Temporary _ -> true
    | Memory | StackLocal _ | Global _ -> false

  /// Checks if the call at the given vertex lets its callee write a slot that
  /// is among the given kinds.
  let clobbersAny state (kinds: HashSet<_>) v =
    match tryGetCallClobbers state v with
    | Some(_, offsets) -> offsets |> Array.exists (StackLocal >> kinds.Contains)
    | None -> false

  /// Checks if the given vertex defines any of the given kinds, as
  /// getDefinedVarKinds would tell, without collecting what it defines. What
  /// its stores and its call define, which the stack pointer propagation
  /// tells, matters only if the given flag says that the kinds hold a slot or
  /// a global.
  let definesAny (state: State<_>) (kinds: HashSet<_>) readsMemory v =
    let stmts = state.GetStmtInfos v
    let mutable found = false
    let mutable i = 0
    while not found && i < stmts.Length do
      match stmts[i] with
      | Put(Dst = dst), _ ->
        found <- kinds.Contains(VarKind.ofIRExpr dst)
      | Store(Addr = addr), pp when readsMemory ->
        match tryGetMemoryVarKind state pp addr with
        | Some kind -> found <- kinds.Contains kind
        | None -> ()
      | _ ->
        ()
      i <- i + 1
    found || (readsMemory && clobbersAny state kinds v)

  /// Maps each vertex to the insertion points whose inverse dominance frontier
  /// it belongs to, so that a newly placed phi node only wakes up the insertion
  /// points that can possibly need another one.
  let buildInverseDFIndex g dom candidates =
    let invDFs = Dictionary()
    let dependents = Dictionary()
    for v in candidates do
      let invDF = computeInverseDF g dom v
      invDFs[v] <- invDF
      for affectingVertex in invDF do
        match dependents.TryGetValue affectingVertex with
        | true, lst -> (lst: ResizeArray<_>).Add v
        | false, _ -> dependents[affectingVertex] <- ResizeArray [ v ]
    invDFs, dependents

  /// Adds the given vertex to the insertion points, as the iterated dominance
  /// frontier of a vertex that has gained a phi node reaches it.
  let addInsertionPoint g dom invDFs dependents v =
    let invDF = computeInverseDF g dom v
    (invDFs: Dictionary<_, _>)[v] <- invDF
    for affectingVertex in invDF do
      match (dependents: Dictionary<_, _>).TryGetValue affectingVertex with
      | true, lst -> (lst: ResizeArray<_>).Add v
      | false, _ -> dependents[affectingVertex] <- ResizeArray [ v ]

  /// Places the phi nodes. We do not calculate all dominance frontier sets,
  /// but only those that are selectively used to insert phi nodes. Since a phi
  /// node is itself a definition, we repeat the placement until it converges,
  /// revisiting an insertion point only when one of the vertices it depends on
  /// has gained a phi node, and taking in as an insertion point any vertex in
  /// the dominance frontier of such a vertex. A vertex that gains a phi node
  /// becomes pending, as the uses that it dominates now read the phi node.
  /// The given variable kinds have been read for the first time since the
  /// last placement, besides those that the pending vertices read first.
  let placePhis g state (dom: IForwardDominance<_>) newlyUsed =
    let memo = Dictionary()
    let buf = ResizeArray()
    let newlyUsed = HashSet(newlyUsed: HashSet<VarKind>)
    newlyUsed.UnionWith(noteUsedVarKinds state)
    let everUsed = state.EverUsedVarKinds
    let candidates = collectPhiInsertionCandidates g state
    (* A first read can require phis at old joins. Seed the same worklist
       with the dominance frontiers of the definitions we skipped before. *)
    if newlyUsed.Count > 0 then
      let readsMemory = not (Seq.forall isPutKind newlyUsed)
      for v in g.Vertices do
        if definesAny state newlyUsed readsMemory v then
          candidates.UnionWith(dom.DominanceFrontier v)
        else
          ()
    else
      ()
    let invDFs, dependents = buildInverseDFIndex g dom candidates
    let worklist = Queue candidates
    let queued = HashSet candidates
    while worklist.Count > 0 do
      let v = worklist.Dequeue()
      queued.Remove v |> ignore
      let mutable changed = false
      for affectingVertex in invDFs[v] do
        if placePhisFrom everUsed state buf memo v affectingVertex then
          changed <- true
        else
          ()
      if changed then
        state.MarkVertexAsPending v
        for w in dom.DominanceFrontier v do
          if invDFs.ContainsKey w then ()
          else addInsertionPoint g dom invDFs dependents w
      else
        ()
      match dependents.TryGetValue v with
      | true, lst when changed ->
        for dependent in lst do
          if queued.Add dependent then worklist.Enqueue dependent else ()
      | _ ->
        ()

  let updateIncomingDefsWithPhis state (v: IVertex<LowUIRBasicBlock>) ins =
    match (state: State<_>).PhiInfos.TryGetValue v with
    | false, _ ->
      ins
    | true, phiInfo ->
      let pp = v.VData.Internals.PPoint
      phiInfo.Keys
      |> Seq.fold (fun ins vk ->
        let vp = { ProgramPoint = pp; VarKind = vk }
        Map.add vk vp ins) ins

  let updateDefUseChain state useVp defVp =
    match (state: State<_>).MutableDefUseMap.TryGetValue defVp with
    | false, _ -> state.MutableDefUseMap[defVp] <- HashSet [ useVp ]
    | true, uses -> uses.Add useVp |> ignore

  /// Gets a fake variable point for the given variable kind. This is used when
  /// there is no definition for the given variable kind (e.g., function
  /// arguments).
  let getFakeVarPoint vk = { ProgramPoint = ProgramPoint.Fake; VarKind = vk }

  /// Finds the definition of the given variable kind among the given
  /// definitions, or a fake one if none defines it, which it builds only then.
  let findDef (defs: Map<VarKind, VarPoint>) vk =
    match defs.TryGetValue vk with
    | true, vp -> vp
    | false, _ -> getFakeVarPoint vk

  /// Represents the definitions that reach the statements of a vertex as the
  /// chains walk through it: those that its statements have made so far, over
  /// those that reach the vertex. A temporary that a statement defines leaves
  /// with its instruction, while one that reaches the vertex stays. The walk
  /// reuses one of these for every vertex, and builds a map of what reaches
  /// past a vertex only once it is through, rather than a map per definition.
  type internal BlockDefs() =
    let locals = Dictionary<VarKind, VarPoint>()
    let temps = Dictionary<VarKind, VarPoint>()
    let mutable ins = Map.empty

    /// Starts a vertex that the given definitions reach.
    member _.Start(defs) =
      ins <- defs
      locals.Clear()
      temps.Clear()

    /// Ends an instruction, along with the temporaries that it has defined.
    member _.EndInstruction() = temps.Clear()

    /// Notes the definition at the given variable point.
    member _.Define(vp: VarPoint) =
      if VarKind.isTemporary vp.VarKind then temps[vp.VarKind] <- vp
      else locals[vp.VarKind] <- vp

    /// Finds the definition of the given variable kind that reaches the
    /// statement at hand.
    member _.Find(vk) =
      match temps.TryGetValue vk with
      | true, vp ->
        vp
      | false, _ ->
        match locals.TryGetValue vk with
        | true, vp -> vp
        | false, _ -> findDef ins vk

    /// Gets the definitions that reach past the vertex, but the temporaries
    /// that its statements define.
    member _.GetOutgoing() =
      let mutable defs = ins
      for KeyValue(vk, vp) in locals do defs <- Map.add vk vp defs
      defs

    /// Gets every definition that reaches past the vertex, as one that ends
    /// amid an instruction hands its temporaries on.
    member this.GetAll() =
      let mutable defs = this.GetOutgoing()
      for KeyValue(vk, vp) in temps do defs <- Map.add vk vp defs
      defs

  let updateChains state vk (blk: BlockDefs) pp =
    let defVp = blk.Find(vk)
    let useVp = { ProgramPoint = pp; VarKind = vk }
    match (state: State<_>).MutableUseDefMap.TryGetValue useVp with
    | true, prev when prev = defVp ->
      ()
    | found, prev ->
      if found then state.MutableDefUseMap[prev].Remove useVp |> ignore
      else ()
      updateDefUseChain state useVp defVp
      state.MutableUseDefMap[useVp] <- defVp

  let updateWithExpr state blk (pp: ProgramPoint) expr =
    let onVarRead vk = updateChains state vk blk pp
    VarKind.iterUses onVarRead (tryGetMemoryVarKind state pp) expr

  let updateWithJmp state blk pp = function
    | Jmp(Target = expr) ->
      updateWithExpr state blk pp expr
    | CJmp(Cond = expr; TrueTarget = target1; FalseTarget = target2) ->
      updateWithExpr state blk pp expr
      updateWithExpr state blk pp target1
      updateWithExpr state blk pp target2
    | InterJmp(Target = expr; Kind = _jmpKind) ->
      updateWithExpr state blk pp expr
    | InterCJmp(Cond = cond; TrueTarget = target1; FalseTarget = target2) ->
      updateWithExpr state blk pp cond
      updateWithExpr state blk pp target1
      updateWithExpr state blk pp target2
    | _ ->
      Terminator.impossible ()

  /// Updates DU/UD chains stored in the state as well as the definitions of
  /// the vertex at hand by executing the given statement.
  let updateWithStmt state (blk: BlockDefs) stmt pp =
    match stmt with
    | Put(Dst = dst; Src = src) ->
      updateWithExpr state blk pp src
      blk.Define({ ProgramPoint = pp; VarKind = VarKind.ofIRExpr dst })
    | Store(Addr = addr; Value = value) ->
      updateWithExpr state blk pp addr
      updateWithExpr state blk pp value
      match tryGetMemoryVarKind state pp addr with
      | Some kind -> blk.Define({ ProgramPoint = pp; VarKind = kind })
      | None -> ()
    | Jmp _
    | CJmp _
    | InterJmp _
    | InterCJmp _ ->
      updateWithJmp state blk pp stmt
    | _ ->
      ()

  let isIntraEdge lbl =
    match lbl with
    | IntraCJmpTrueEdge
    | IntraCJmpFalseEdge
    | IntraJmpEdge -> true
    | _ -> false

  /// Adds to the given definitions going out of the given vertex those that it
  /// makes of the stack slots that a callee may write, if it is a call that
  /// lets its callee write them.
  let addClobberDefs state v defs =
    match tryGetCallClobbers state v with
    | Some(pp, offsets) ->
      offsets
      |> Array.fold (fun defs off ->
        let kind = StackLocal off
        Map.add kind { ProgramPoint = pp; VarKind = kind } defs) defs
    | None ->
      defs

  /// Updates the DU/UD chains for the given basic block and return the defined
  /// variables in the block.
  let updateChainsWithBBLStmts g (state: State<_>) (blk: BlockDefs) v defs =
    let blkAddr = (v: IVertex<LowUIRBasicBlock>).VData.Internals.PPoint.Address
    let intraBlockContinues =
      (g: IDiGraph<_, _>).GetSuccEdges v
      |> Array.exists (fun e -> isIntraEdge e.Label)
    let stmtInfos = state.GetStmtInfos v
    let mutable prevAddr = blkAddr
    blk.Start(defs)
    match state.PiInfos.TryGetValue v with
    | true, pi ->
      let pp = v.VData.Internals.PPoint
      updateChains state pi.Target blk pp
      updateChains state pi.Other blk pp
      pi.ForEachTarget(fun vk ->
        blk.Define({ ProgramPoint = pp; VarKind = vk }))
    | _ ->
      ()
    for i = 0 to stmtInfos.Length - 1 do
      let stmt, pp = stmtInfos[i]
      if pp.Address <> prevAddr then blk.EndInstruction() else ()
      updateWithStmt state blk stmt pp
      prevAddr <- pp.Address
    if intraBlockContinues then blk.GetAll()
    else addClobberDefs state v (blk.GetOutgoing())

  /// Updates the def-use/use-def chains for the vertices in the dominator tree.
  let rec update g state domTree (visited: HashSet<_>) blk v ins =
    assert (not <| visited.Contains v)
    visited.Add v |> ignore
    (state: State<_>).ForgetDomain v
    let ins = updateIncomingDefsWithPhis state v ins
    let outs = updateChainsWithBBLStmts g state blk v ins
    for child in (domTree: DominatorTree<_>).GetChildren v do
      update g state domTree visited blk child outs
    state.MutablePerVertexIncomingDefs[v] <- ins
    state.MutablePerVertexOutgoingDefs[v] <- outs

  let getOutgoingDefs (state: State<_>) v =
    match state.PerVertexOutgoingDefs.TryGetValue v with
    | false, _ -> Map.empty
    | true, defs -> defs

  /// Updates the data-flow chains, visiting only the vertices that have
  /// changed.
  let rec incrementalUpdate g state visited blk (dom: IForwardDominance<_>) v =
    if (visited: HashSet<_>).Contains v then
      ()
    elif (state: State<_>).IsVertexPending v
         && (g: IDiGraph<_, _>).Contains v then
      let idom = dom.ImmediateDominator v
      let defs = if isNull idom then Map.empty else getOutgoingDefs state idom
      update g state dom.DominatorTree visited blk v defs
    else
      for child in dom.DominatorTree.GetChildren v do
        incrementalUpdate g state visited blk dom child

  #if DEBUG
  let hasProperPhiOperandNumbers state g v =
    match (state: State<_>).PhiInfos.TryGetValue v with
    | false, _ ->
      true
    | true, phiInfo ->
      let predCount = (g: IDiGraph<_, _>).GetPreds v |> Seq.length
      phiInfo.Values |> Seq.forall (fun d -> d.Count <= predCount)
  #endif

  let getEndPP (state: State<_>) v =
    (state: State<_>).GetStmtInfos v
    |> Array.last
    |> snd

  /// Removes the phi `useSite` from the uses of `def`, an operand that it has
  /// just lost, unless another predecessor still brings `def` in. The uses of
  /// a definition thus tell exactly which phis it is an operand of.
  let removePhiUse (state: State<_>) (inDefs: Dictionary<_, _>) def useSite =
    if Seq.contains def inDefs.Values then ()
    else state.MutableDefUseMap[def].Remove useSite |> ignore

  let updatePhiWithPredecessor state inDefs pred incomingDef useSite =
    let incomingPP = getEndPP state pred
    match (inDefs: Dictionary<_, _>).TryGetValue incomingPP with
    | true, oldDef when oldDef = incomingDef ->
      () (* already added *)
    | true, oldDef ->
      inDefs[incomingPP] <- incomingDef
      removePhiUse state inDefs oldDef useSite
      updateDefUseChain state useSite incomingDef
      enqueuePhiOperand state useSite incomingDef
    | false, _ ->
      inDefs[incomingPP] <- incomingDef
      updateDefUseChain state useSite incomingDef
      enqueuePhiOperand state useSite incomingDef

  /// Updates the operands of the phis of the given vertex with what its
  /// predecessors define.
  let updatePhisOf g (state: State<_>) v =
    match state.PhiInfos.TryGetValue v with
    | true, phiInfo ->
      for pred in (g: IDiGraph<_, _>).GetPreds v do
        let outDefs = getOutgoingDefs state pred
        for (KeyValue(vk, inDefs)) in phiInfo do
          let def = findDef outDefs vk
          { ProgramPoint = v.VData.Internals.PPoint; VarKind = vk }
          |> updatePhiWithPredecessor state inDefs pred def
    | false, _ ->
      ()
  #if DEBUG
    assert (hasProperPhiOperandNumbers state g v)
  #endif

  /// Updates the dataflow information of phis. Unlike Cytron's approach though,
  /// the update process is done **after** the dominator tree traversal. This is
  /// to ensure that the predecessors of phi insertion points are executed
  /// before updating the phi information. The phis to update are those of the
  /// visited vertices and of their successors, since what a visited vertex
  /// passes on may have changed, even to a successor that it does not
  /// dominate, which the traversal does not visit.
  let updatePhis g (state: State<_>) (visited: HashSet<_>) =
    let targets = HashSet visited
    for v in visited do
      for succ in (g: IDiGraph<_, _>).GetSuccs v do targets.Add succ |> ignore
    for v in targets do updatePhisOf g state v

  /// Calculates the def-use/use-def chains. This is a modification of
  /// Cytron's algorithm that uses the dominator tree
  /// to calculate the def-use/use-def chains. This has theoretically the same
  /// worst-case time complexity as the original algorithm, but it is more
  /// efficient for incremental changes in practice since its search space is
  /// reduced to the affected vertices that are possibly updated.
  let calculateChains g state dom newlyUsed =
    let visited = HashSet<IVertex<LowUIRBasicBlock>>()
    let blk = BlockDefs()
    placePhis g state dom newlyUsed
    (* A vertex that two roots of the graph share has no dominator, so the
       walk starts from it as well. *)
    for root in dom.DominatorTree.Roots do
      incrementalUpdate g state visited blk dom root
    updatePhis g state visited

  let isStackRelatedRegister (hdl: BinHandle) rid =
    hdl.RegisterFactory.IsStackPointer rid
    || hdl.RegisterFactory.IsFramePointer rid

  /// At position zero a changed input wakes a pi or one operand of a phi.
  /// Queue ordinary statements by program point.
  let enqueueUse (subState: ISubState<_>) def (useVp: VarPoint) =
    if useVp.ProgramPoint.Position = 0 then
      subState.BlockEntryQueue.Enqueue((useVp, def))
    else
      subState.DefSiteQueue.Enqueue useVp.ProgramPoint

  let updateAbsValue subState defUseMap vp prev curr =
    if (subState: ISubState<_>).Subsume(prev, curr) then
      ()
    else
      subState.SetAbsValue(vp, subState.Join(prev, curr))
      match (defUseMap: IReadOnlyDictionary<_, _>).TryGetValue vp with
      | false, _ ->
        ()
      | true, uses ->
        uses |> Seq.iter (enqueueUse subState vp)

  /// Notes whether the given value, which the statement at pp puts in a
  /// register other than those that follow the stack, is the address of a
  /// stack slot.
  let noteStackAddrEscape (state: State<_>) pp value =
    match value with
    | AddressDomain.OnStack off ->
      state.StackAddrEscapes[pp] <- LowUIRAddress.toFrameOffset off
    | _ ->
      state.StackAddrEscapes.Remove pp |> ignore

  /// Checks if no definition in the function reaches the given use of a
  /// variable at pp, which then holds what it held on entry.
  let readsEntryValue (state: State<_>) pp e =
    let vp = { ProgramPoint = pp; VarKind = VarKind.ofIRExpr e }
    match state.UseDefMap.TryGetValue vp with
    | true, def -> def.ProgramPoint.IsFake
    | false, _ -> false

  /// Checks if the given value, which the statement at pp stores, is what a
  /// register holds on entry, or the low part of it, as MIPS stores a word.
  let isEntryValueOfRegister state pp value =
    match value with
    | Var _ ->
      readsEntryValue state pp value
    | Extract(Operand = Var _ as reg; StartPos = 0) ->
      readsEntryValue state pp reg
    | _ ->
      false

  /// Notes whether the store at pp saves in a stack slot what a register holds
  /// on entry.
  let noteRegisterSave (state: State<_>) pp addr value =
    match state.EvaluateAddressExpr(pp, addr) with
    | AddressDomain.OnStack off when isEntryValueOfRegister state pp value ->
      state.RegisterSaves[pp] <- LowUIRAddress.toFrameOffset off
    | _ ->
      state.RegisterSaves.Remove pp |> ignore

  /// Takes where the call frame information says that the stack pointer
  /// points past the statement at pp, if the data flow loses it there.
  let recoverStackPointer (state: State<_>) rid pp value =
    match value with
    | AddressDomain.NotAConst
      when state.BinHandle.RegisterFactory.IsStackPointer rid ->
      state.TryFindStackPointerByFrame pp |> Option.defaultValue value
    | _ ->
      value

  /// Checks if the given expression adds to a register a constant whose low
  /// sixteen bits are clear, as LDAH of Alpha does.
  let addsHighHalf (hdl: BinHandle) src =
    match src with
    | BinOp(Op = BinOpType.ADD; Right = Num(Value = c)) ->
      hdl.ISA.IsAlpha && not c.IsZero && c.ToUInt64() &&& 0xffffUL = 0UL
    | _ ->
      false

  /// Turns the given value, which the code puts in a register other than
  /// those that follow the stack, into what the register holds. An address
  /// on the stack that Alpha code reaches with LDAH stays there, far: no
  /// displacement reaches a slot of a big frame from the stack pointer, so the
  /// code forms the high half of its address anew for each access.
  let holdInRegister (state: State<_>) src value =
    match value with
    | AddressDomain.StackAddr off when addsHighHalf state.BinHandle src ->
      AddressDomain.FarStackAddr off
    | _ ->
      AddressDomain.hold value

  let spTransfer (state: State<_>) (stmt, pp) =
    match stmt with
    | Put(Dst = dst; Src = src) ->
      let varKind = VarKind.ofIRExpr dst
      let currConst =
        match varKind with
        | Regular _ when src = dst ->
          (* A register that the code puts onto itself keeps what it holds,
             as the zero register of RISCV does at every jump that links
             nothing, where the lifter puts it onto itself. *)
          state.EvaluateAddressExpr(pp, src) |> Some
        | Regular rid when isStackRelatedRegister state.BinHandle rid ->
          state.EvaluateAddressExpr(pp, src)
          |> AddressDomain.holdInStackPointer
          |> recoverStackPointer state rid pp
          |> Some
        | Regular _ ->
          let value = state.EvaluateAddressExpr(pp, src)
          noteStackAddrEscape state pp value
          holdInRegister state src value |> Some
        | Temporary _ ->
          state.EvaluateAddressExpr(pp, src) |> Some
        | _ ->
          None
      match currConst with
      | None ->
        ()
      | Some currConst ->
        let vp = { ProgramPoint = pp; VarKind = varKind }
        let subState = state.StackPointerSubState
        let prevConst = subState.GetAbsValue vp
        let defUseMap = state.DefUseMap
        updateAbsValue subState defUseMap vp prevConst currConst
    | Store(Addr = addr; Value = value) ->
      noteRegisterSave state pp addr value
    | _ ->
      ()

  /// Gets the stack slots that a call defines at the statement at pp, if it
  /// is the one at which the call lets its callee write them.
  let tryGetClobbersAt (state: State<_>) (pp: ProgramPoint) =
    if pp.CallSite.IsSome then
      match state.StmtOfBBLs.TryGetValue pp with
      | true, (_, v) ->
        match tryGetCallClobbers state v with
        | Some(clobberPP, offsets) when clobberPP = pp -> Some offsets
        | _ -> None
      | false, _ ->
        None
    else
      None

  let evalStatement (state: State<_>) (vp: VarPoint) stmt =
    let pp = vp.ProgramPoint
    match tryGetClobbersAt state pp, vp.VarKind with
    | Some offsets, StackLocal n when Array.contains n offsets ->
      let rt = WordSize.toRegType state.BinHandle.ISA.WordSize
      state.Scheme.EvalExpr(pp, AST.undef rt "clobbered")
    | _ ->
      match stmt with
      | Put(Dst = dst; Src = src) when VarKind.ofIRExpr dst = vp.VarKind ->
        state.Scheme.EvalExpr(pp, src)
      | Store(Addr = addr; Value = value)
        when tryGetMemoryVarKind state pp addr = Some vp.VarKind ->
        state.Scheme.EvalExpr(pp, value)
      | _ ->
        state.Lattice.Bottom

  let evalDomain (state: State<_>) (vp: VarPoint) =
    let pp = vp.ProgramPoint
    let stmt, v = state.StmtOfBBLs[pp]
    match state.ClassifyDefSite(v, pp) with
    | PiDef pi when pi.Target = vp.VarKind ->
      state.EvalPi(pp, pi.Source, pi.Peer)
    | PiDef pi when pi.Other = vp.VarKind ->
      state.EvalPi(pp, pi.Peer, pi.Source)
    | PhiDef | PiDef _ ->
      match state.TryGetPhiOperands vp with
      | Some defs ->
        let mutable value = state.Lattice.Bottom
        for def in defs do
          value <- state.Lattice.Join(value, state.GetAbsValue def)
        value
      | None ->
        evalStatement state vp stmt
    | StatementDef ->
      evalStatement state vp stmt

  let transferPhi state subState phiInfo defPp =
    phiInfo
    |> Seq.iter (fun (KeyValue(varKind, defs: Dictionary<_, _>)) ->
      let vp = { ProgramPoint = defPp; VarKind = varKind }
      let prev = (subState: ISubState<_>).GetAbsValue vp
      let curr =
        defs.Values |> Seq.fold (fun c (def: VarPoint) ->
          subState.Join(c, subState.GetAbsValue def)) subState.Bottom
      let defUseMap = (state: State<_>).DefUseMap
      updateAbsValue subState defUseMap vp prev curr)

  /// Joins into each phi of a vertex the operand that comes from `pred`.
  let transferPhiFrom state subState phiInfo defPp pred =
    let predPp = getEndPP state pred
    phiInfo
    |> Seq.iter (fun (KeyValue(varKind, defs: Dictionary<_, _>)) ->
      match defs.TryGetValue predPp with
      | true, def ->
        let vp = { ProgramPoint = defPp; VarKind = varKind }
        let prev = (subState: ISubState<_>).GetAbsValue vp
        let curr = subState.GetAbsValue def
        updateAbsValue subState (state: State<_>).DefUseMap vp prev curr
      | false, _ ->
        ())

  let isExecuted state (subState: ISubState<_>) defPp =
    match (state: State<_>).StmtOfBBLs.TryGetValue defPp with
    | false, _ -> false
    | true, (_, v) -> subState.ExecutedVertices.Contains v

  /// Joins again every operand of the phis at the given program point, if it
  /// starts a vertex. The phis of a vertex inside an instruction share the
  /// program point of the label. A changed operand queues the label instead.
  let transferPhisAt state subState v defPp =
    match (state: State<_>).PhiInfos.TryGetValue v with
    | true, phiInfo when v.VData.Internals.PPoint = defPp ->
      transferPhi state subState phiInfo defPp
    | _ ->
      ()

  let processDefSite state (subState: ISubState<_>) fnTransfer =
    match subState.DefSiteQueue.TryDequeue() with
    | true, defPp when isExecuted state subState defPp ->
      let stmt, v = (state: State<_>).StmtOfBBLs[defPp]
      transferPhisAt state subState v defPp
      fnTransfer state (stmt, defPp)
    | _ ->
      ()

  /// Ignore inputs that have been detached or whose block has yet to run.
  let isLiveEntryUse state subState (useVp: VarPoint) def =
    isExecuted state subState useVp.ProgramPoint
    && (state: State<_>).DefUseMap[def].Contains useVp

  /// Join only the changed input, avoiding a scan of all predecessors.
  let transferPhiOperand (state: State<_>) (sub: ISubState<_>) phi def =
    let prev = sub.GetAbsValue phi
    let curr = sub.GetAbsValue def
    updateAbsValue sub state.DefUseMap phi prev curr

  let transferPi (state: State<_>) (sub: ISubState<_>) pp (pi: PiInfo) =
    let write src peer =
      let dst = { ProgramPoint = pp; VarKind = VarKind.ofIRExpr src }
      let value = sub.EvalPi(pp, src, peer)
      updateAbsValue sub state.DefUseMap dst (sub.GetAbsValue dst) value
    write pi.Source pi.Peer
    write pi.Peer pi.Source

  /// Revisit a block-entry definition when one of its inputs changes.
  let processBlockEntry state (sub: ISubState<_>) =
    match sub.BlockEntryQueue.TryDequeue() with
    | true, (useVp, def) when isLiveEntryUse state sub useVp def ->
      let pp = useVp.ProgramPoint
      let _, v = state.StmtOfBBLs[pp]
      match state.ClassifyDefSite(v, pp) with
      | PhiDef -> transferPhiOperand state sub useVp def
      | PiDef pi -> transferPi state sub pp pi
      | StatementDef -> Terminator.impossible ()
    | _ ->
      ()

  /// Join all inputs on the first flow and only the incoming operand on
  /// later flows. The block-entry queue handles changes to other inputs.
  /// Phis inside an instruction bypass that queue and join all inputs.
  let transferPhis state subState isFirstRun src v =
    match (state: State<_>).PhiInfos.TryGetValue v with
    | false, _ ->
      ()
    | true, phiInfo ->
      let defPp = (v: IVertex<LowUIRBasicBlock>).VData.Internals.PPoint
      match src with
      | NonNull pred when not isFirstRun && defPp.Position = 0 ->
        transferPhiFrom state subState phiInfo defPp pred
      | _ ->
        transferPhi state subState phiInfo defPp

  let transferFlow state subState g src v fnTransfer =
    let isFirstRun = (subState: ISubState<_>).ExecutedVertices.Add v
    (* Execute phis first. *)
    transferPhis state subState isFirstRun src v
    match state.PiInfos.TryGetValue v with
    | true, pi -> transferPi state subState v.VData.Internals.PPoint pi
    | false, _ -> ()
    for stmt in state.GetStmtInfos v do fnTransfer state stmt done
    (g: IDiGraph<_, _>).GetSuccs v
    |> Array.map (fun succ -> v, succ)
    |> Array.iter subState.FlowQueue.Enqueue

  let processFlow g state subState fnTransfer =
    match (subState: ISubState<_>).FlowQueue.TryDequeue() with
    | false, _ ->
      ()
    | true, (src, dst) ->
      (* A flow queued before the graph was rebuilt can name a vertex the
         graph no longer holds, and such a flow leads nowhere. *)
      if not <| subState.ExecutedFlows.Add(src, dst) then
        ()
      elif not <| (g: IDiGraph<_, _>).Contains dst then
        ()
      else
        transferFlow state subState g src dst fnTransfer

  let drainQueues g state (subState: ISubState<_>) fnTransfer =
    while not subState.FlowQueue.IsEmpty
          || not subState.DefSiteQueue.IsEmpty
          || subState.BlockEntryQueue.Count > 0 do
      processFlow g state subState fnTransfer
      processDefSite state subState fnTransfer
      processBlockEntry state subState

  /// A removed definition or a bottom input need not notify its uses.
  /// Only seed statements still waiting after the ordinary queues drain.
  let propagate g state sub transfer pending =
    (state: State<_>).EnqueuePendingVertices sub
    drainQueues g state sub transfer
    match pending with
    | Some(changes: PiChanges) ->
      for vp in changes.Puts do
        if sub.GetAbsValue vp = sub.Bottom then
          sub.DefSiteQueue.Enqueue vp.ProgramPoint
        else
          ()
      if not sub.DefSiteQueue.IsEmpty then drainQueues g state sub transfer
      else ()
    | None ->
      ()

  let propagateStackPointer g state pending =
    propagate g state state.StackPointerSubState spTransfer pending
    (* A copy behind a pi can change even when its register still holds
       NotAConst in the address domain. Recheck it after propagation. *)
    if state.PiInfos.Count > 0 then
      let sub = state.StackPointerSubState
      for KeyValue(v, pi) in state.PiInfos do
        transferPi state sub v.VData.Internals.PPoint pi
      drainQueues g state sub spTransfer
    else
      ()

  /// Gets the stack slot whose address the given register holds as the call
  /// at a vertex with the given incoming definitions starts.
  let tryGetSlotAtCall (state: State<_>) defs rid =
    match Map.tryFind (Regular rid) defs with
    | Some def ->
      match state.StackAddrEscapes.TryGetValue def.ProgramPoint with
      | true, start -> Some start
      | false, _ -> None
    | None ->
      None

  /// Finds what the given summary says that its function writes through the
  /// pointer in the given register.
  let tryGetExtent writes rid =
    match writes with
    | UnknownPointerWrites -> Some AnyBytes
    | PointerWritesOf extents -> Map.tryFind rid extents

  /// Gets the offsets from lo up to hi that a callee writes through a pointer
  /// to the stack slot at start, as the given extent tells. An object whose
  /// size nothing tells runs up to the first slot above it in which the
  /// function saves a register, or else up to the stack pointer on entry. The
  /// address of a slot that saves a register hands on no object, as a frame
  /// pointer of Thumb code points there.
  let tryGetWrittenRange (saves: SortedSet<int>) start extent =
    match extent with
    | WrittenBytes(lo, hi) ->
      Some(start + lo, start + hi)
    | AnyBytes when start < 0 && not (saves.Contains start) ->
      let above = saves.GetViewBetween(start + 1, 0)
      Some(start, if above.Count > 0 then above.Min else 0)
    | AnyBytes ->
      None

  /// Computes the offsets of the stack slots that the callee of the call at
  /// the given vertex may write, among those that the function reads: what
  /// its summary says that it writes through each argument register that
  /// holds the address of a slot as the call starts.
  let computeCallClobbers (state: State<_>) saves v =
    let summary = (v: IVertex<LowUIRBasicBlock>).VData.Internals.AbstractContent
    let defs =
      match state.PerVertexIncomingDefs.TryGetValue v with
      | true, defs -> defs
      | false, _ -> Map.empty
    let clobbered = SortedSet<int>()
    for rid in state.ArgRegisters do
      tryGetSlotAtCall state defs rid
      |> Option.bind (fun start ->
        tryGetExtent summary.PointerWrites rid
        |> Option.bind (tryGetWrittenRange saves start))
      |> Option.iter (fun (lo, hi) ->
        if lo < hi then
          clobbered.UnionWith(state.UsedStackOffsets.GetViewBetween(lo, hi - 1))
        else
          ())
    Seq.toArray clobbered

  /// Updates the stack slots that each call may write, once the stack pointer
  /// propagation has found the slots whose addresses the function puts in
  /// registers. A call whose slots change defines new ones, so it is pending
  /// again, as a new vertex would be, and writes its slots again if it has
  /// run. Returns the variable kinds that it has found read for the first
  /// time.
  let updateCallClobbers g (state: State<_>) =
    let newlyUsed = noteUsedVarKinds state
    let saves = SortedSet(state.RegisterSaves.Values)
    for v in (g: IDiGraph<LowUIRBasicBlock, _>).Vertices do
      if v.VData.Internals.IsAbstract then
        let offsets = computeCallClobbers state saves v
        match state.CallClobbers.TryGetValue v with
        | true, prev when prev = offsets ->
          ()
        | false, _ when Array.isEmpty offsets ->
          ()
        | _ ->
          state.CallClobbers[v] <- offsets
          state.MarkVertexAsPending v
      else
        ()
    newlyUsed

  /// Checks if the given sub-state has nothing queued to propagate.
  let hasNothingQueued (subState: ISubState<_>) =
    subState.FlowQueue.IsEmpty
    && subState.DefSiteQueue.IsEmpty
    && subState.BlockEntryQueue.Count = 0

  /// The second chain pass can still queue stack pointer operands.
  let isSettled (state: State<_>) =
    not state.HasVerticesToProcess
    && hasNothingQueued state.StackPointerSubState

end (* end of AnalysisCore *)

/// Updates the stack slots that each call may write, returning the variable
/// kinds that it has found read for the first time.
let private updateClobbers g (state: State<_>) =
  (* Stack pointer propagation lets us recognize stack slot reads that the
     first pass could not, so the memoized used variable kinds are stale. *)
  state.UsedVarKindsMemo.Clear()
  if state.TracksCallClobbers then updateCallClobbers g state
  else HashSet()

/// Calculates the chains again, along with the given variable kinds that have
/// been read for the first time, and leaves domain evaluation to queries.
let private finishCompute g (state: State<_>) dom newlyUsed changes =
  if Option.isSome changes then includePiJoins g state dom else ()
  calculateChains g state dom newlyUsed
  state.PrepareDomain(evalDomain state)
  state.ClearPendingVertices()
  state

/// Builds the dominance of the given graph.
let private buildDominance g =
  let df = Dominance.CooperDominanceFrontier()
  Dominance.LengauerTarjanDominance.create g df

/// Computes the data flow of a settled state, on which the first pass of the
/// chains and the stack pointer propagation would do nothing, so that only
/// the update of what calls clobber may leave the rest anything to do, as
/// rules often ask for a computation only to read a value, with nothing new
/// since the last one, while building the dominance alone walks the graph.
let private computeSettled g (state: State<_>) =
  let newlyUsed = updateClobbers g state
  if isSettled state && newlyUsed.Count = 0 then state
  else finishCompute g state (buildDominance g) newlyUsed None

/// Computes the data flow of a state that has something to do.
let private computeChanges g (state: State<_>) =
  let dom = buildDominance g
  removeInvalidChains state
  let changes = prepareBlockEntries g state
  calculateChains g state dom (HashSet())
  (* When a pi replaces no phi, its uses only become visible once the
     chains have redirected reads from the previous reaching definition. *)
  match changes with
  | Some c when not c.NewDefs.IsEmpty ->
    revisitPiUsers state c c.NewDefs
  | _ ->
    ()
  propagateStackPointer g state changes
  match changes with
  | Some c -> for v in c.MemoryVertices do state.MarkVertexAsPending v
  | None -> ()
  finishCompute g state dom (updateClobbers g state) changes

/// Computes the data flow incrementally.
[<CompiledName "Compute">]
let compute g (state: State<_>) =
  if isSettled state then computeSettled g state else computeChanges g state
