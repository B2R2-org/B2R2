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
    /// Holds the definitions whose evaluation reads this value.
    Uses: HashSet<VarPoint> }

/// Represents a solver whose worklist takes only the queried definitions and
/// their dependencies. A read during evaluation returns the current
/// approximation; if it grows, the solver revisits the reader, even when the
/// dependency closes a cycle.
type private DemandSolver<'L when 'L: equality>
  (lattice: ILattice<'L>, stmts: LowUIRStmtCache, evaluate: VarPoint -> 'L) =

  /// Caches the values and their uses, indexed by definition.
  let cells = Dictionary<VarPoint, DomainCell<'L>>()

  /// Groups the cached definitions by the basic block they belong to.
  let owners = Dictionary<IVertex<LowUIRBasicBlock>, HashSet<VarPoint>>()

  /// Queues the definitions awaiting evaluation. The head stays in place
  /// while it runs.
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

  /// Runs a simple worklist to a fixed point, since dependencies can be
  /// cyclic. Whenever a value grows, it revisits the users of the value.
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
    if isQuery then solve ()
    else cell.Uses.Add(pending.Peek()) |> ignore
    cell.Value

  /// Discards the values of the given vertex and every value that depends on
  /// them, since a changed input can make a value more precise; even a cycle
  /// then starts again from bottom.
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

/// Represents the queries on the chains of a function. Point queries use
/// partial chains, while enumerating a map needs all chains.
type internal ChainQueries =
  { Resolve: VarPoint -> bool * VarPoint
    Incoming: IVertex<LowUIRBasicBlock> -> VarKind -> VarPoint
    Outgoing: IVertex<LowUIRBasicBlock> -> VarKind -> VarPoint
    Update: IDiGraph<LowUIRBasicBlock, CFGEdgeKind> -> unit
    Expand: unit -> unit }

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

  /// Holds the query callbacks, which share the caches of this function.
  let mutable queries: ChainQueries option = None

  /// Tells whether the complete maps are kept current, as a client can keep
  /// references to them after it first inspects them.
  let mutable full = false

  /// Tells whether the per-block maps are kept current too, which also
  /// describe variables that no statement reads.
  let mutable boundaries = false

  let ensureFull includeBoundaries =
    if not full || (includeBoundaries && not boundaries) then
      boundaries <- includeBoundaries
      full <- true
      match queries with
      | Some q -> q.Expand()
      | None -> ()
    else
      ()

  /// Holds the initial stack pointer value in the address domain.
  let spInitial = LowUIRAddress.initialValue hdl

  let initialValueProvider =
    defaultArg initialValueProvider (RegisterInitialValueProvider.create hdl)

  /// The tables of what the state knows, or null while it knows nothing.
  let mutable ownTables: StateTables | null = null

  let tables () =
    match ownTables with
    | null ->
      let made = StateTables()
      ownTables <- made
      made
    | tables ->
      tables

  let mutable domain: Lazy<DemandSolver<'Lattice>> option = None

  let mutable addresses: DemandSolver<AddressDomain.Lattice> option = None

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

  /// Counts up to give every SSA variable a fresh identifier.
  let mutable ssaVarCounter = 0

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

  let spGetAbsValue (vp: VarPoint) =
    if vp.ProgramPoint.IsFake then
      spGetInitialAbsValue vp.VarKind
    else
      match addresses with
      | Some solver -> solver.Read vp
      | None -> AddressDomain.Undef

  let forgetValues v =
    forgetDomain v
    match addresses with
    | Some solver -> solver.Invalidate v
    | None -> ()

  let tryFindReachingDef vp =
    match queries with
    | Some q -> q.Resolve vp
    | None -> (tables ()).UseDefMap.TryGetValue vp

  /// Finds how far the canonical frame address lies above the stack pointer at
  /// the given address, if the call frame information counts it from there.
  let tryFindFrameDepth (elf: BinFile.ELFBinFile) addr =
    match elf.TryFindCFARegOffset addr with
    | Some(rid, off) when hdl.RegisterFactory.IsStackPointer rid -> Some off
    | _ -> None

  /// Holds the code that the FDE starting at the entry of the function covers,
  /// along with how far the canonical frame address lies above the stack
  /// pointer on entry, if the binary has such an FDE. Many functions have none,
  /// which is found out only once.
  let frame =
    lazy
      match hdl.File, entryPoint with
      | (:? BinFile.ELFBinFile as elf), Some entry ->
        match elf.TryFindFDERange entry, tryFindFrameDepth elf entry with
        | Some range, Some depth when range.Min = entry ->
          Some(elf, range, depth)
        | _ ->
          None
      | _ ->
        None

  /// Finds where the stack pointer points at the given address from the call
  /// frame information of the function, which starts at the entry of the
  /// function: the canonical frame address stays put, so the stack pointer
  /// lies as much below where it lies on entry as the frame has grown deeper.
  let tryFindStackPointerByFrame (addr: Addr) =
    match spInitial, frame.Value with
    | Some(_, AddressDomain.StackAddr init), Some(elf, range, depth0)
      when range.IsIncluding addr ->
      tryFindFrameDepth elf addr
      |> Option.map (fun depth ->
        let delta = BitVector(int64 depth0 - int64 depth, init.Length)
        AddressDomain.StackAddr(BitVector.Add(init, delta)))
    | _ ->
      None

  /// Finds where the stack pointer points on entry to the given block from the
  /// call frame information, unless the block starts amid an instruction or
  /// stands for a callee, which may be the function itself. The paths into the
  /// block may bring it different values, as one past a call that never returns
  /// does, where the words pushed for the callee are left, while the code of
  /// the block runs at a single depth.
  let tryFindStackPointerOnEntry (v: IVertex<LowUIRBasicBlock>) =
    let blk = v.VData.Internals
    if blk.IsAbstract || blk.PPoint.Position <> 0 then None
    else tryFindStackPointerByFrame blk.PPoint.Address

  /// Finds the block of the statement at the given program point if the given
  /// definition, which reaches the statement, comes into the block from other
  /// blocks. This leaves out one that a call makes, as the call tells how much
  /// its callee pops, while clang tells so only past the instruction after the
  /// call.
  let tryFindBlockEnteredBy (pp: ProgramPoint) (def: VarPoint) =
    let stmts = (tables ()).StmtCache.StmtOfBBLs
    match stmts.TryGetValue pp with
    | true, (_, v) when not def.ProgramPoint.HasCallSite ->
      match stmts.TryGetValue def.ProgramPoint with
      | true, (_, owner)
        when obj.ReferenceEquals(v, owner)
             && def.ProgramPoint <> v.VData.Internals.PPoint ->
        None
      | _ ->
        Some v
    | _ ->
      None

  let isStackPointer = function
    | Regular rid -> hdl.RegisterFactory.IsStackPointer rid
    | _ -> false

  /// Evaluates the stack pointer that the given definition brings to the
  /// statement at the given program point. The value on entry to a block comes
  /// from the call frame information first, whatever the paths into the block
  /// bring, so that it does not hang on which of them gets evaluated first.
  let spEvaluateStackPointer pp def =
    if Option.isNone frame.Value then
      spGetAbsValue def
    else
      match tryFindBlockEnteredBy pp def with
      | Some v ->
        match tryFindStackPointerOnEntry v with
        | Some sp -> sp
        | None -> spGetAbsValue def
      | None ->
        spGetAbsValue def

  let spEvaluateVar varKind pp =
    let vp = { ProgramPoint = pp; VarKind = varKind }
    match tryFindReachingDef vp with
    | true, def when isStackPointer varKind -> spEvaluateStackPointer pp def
    | true, def -> spGetAbsValue def
    | false, _ -> AddressDomain.Undef

  let pcAt (pp: ProgramPoint) = pp.Address

  let spEvaluateExpr pp e = LowUIRAddress.evalExpr pcAt spEvaluateVar pp e

  let getStatements v = (tables ()).StmtCache.GetStmtInfos v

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
    match (tables ()).StmtCache.StmtOfBBLs.TryGetValue pp with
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
    | Global(rt, addr) ->
      SSA.GlobalVar(rt, addr)
    | Temporary n ->
      let rt = 0<rt>
      SSA.TempVar(rt, n)

  /// Returns an empty SSA variable for the given variable kind.
  let mkEmptySSAVar vk = { SSA.Kind = toSSAVarKind vk; SSA.Identifier = 0 }

  /// Returns an SSA variable for the given variable point.
  let getSSAVar vp =
    match (tables ()).VpToSSAVar.TryGetValue vp with
    | true, v ->
      v
    | false, _ when vp.ProgramPoint.IsFake ->
      mkEmptySSAVar vp.VarKind
    | false, _ ->
      let ssaVarId = getNewVarId ()
      let ssaVarKind = toSSAVarKind vp.VarKind
      let ssaVar = { SSA.Kind = ssaVarKind; SSA.Identifier = ssaVarId }
      (tables ()).VpToSSAVar[vp] <- ssaVar
      (tables ()).SSAVarToVp[ssaVar] <- vp
      ssaVar

  /// Returns an SSA variable for the given use.
  let getSSAVarFromUse pp vk =
    let vp = { ProgramPoint = pp; VarKind = vk }
    match tryFindReachingDef vp with
    | false, _ -> Terminator.impossible ()
    | true, defVp -> getSSAVar defVp

  /// Translates an IR expression to its SSA expression.
  let rec translateToSSAExpr (pp: ProgramPoint) e =
    match e with
    | Num(Value = bv) ->
      SSA.Num bv
    | PCVar(Type = rt) ->
      assert (not pp.HasCallSite)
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
      match LowUIRAddress.tryGetMemoryVarKind rt addrValue with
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
      let rt = Expr.typeOf value
      match LowUIRAddress.tryGetMemoryVarKind rt addrValue with
      | Some vk ->
        let vp = { ProgramPoint = pp; VarKind = vk }
        let v = getSSAVar vp
        let e = translateToSSAExpr pp value
        SSA.Def(v, e)
      | None ->
        let prevMemVar = mkEmptySSAVar Memory (* empty one *)
        let newMemVar = getSSAVar { ProgramPoint = pp; VarKind = Memory }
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
    let _, v = (tables ()).StmtCache.StmtOfBBLs[vp.ProgramPoint]
    let phiInfo = (tables ()).PhiInfos[v]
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
    | SSA.GlobalVar(rt, addr) -> Some(Global(rt, addr))
    | SSA.MemVar -> Some Memory
    | SSA.PCVar _ -> None
    |> Option.map (fun vk -> { ProgramPoint = ProgramPoint.Fake; VarKind = vk })

  let tryGetDef select v kind =
    match queries with
    | Some q ->
      let def: VarPoint = select q v kind
      if def.ProgramPoint.IsFake then None else Some def
    | None ->
      None

  let tryGetIncomingDef v kind = tryGetDef _.Incoming v kind

  /// Gets the definitions that the phi at the given variable point joins.
  let tryGetPhiOperands vp =
    match (tables ()).StmtCache.StmtOfBBLs.TryGetValue vp.ProgramPoint with
    | true, (_, v) when v.VData.Internals.PPoint = vp.ProgramPoint ->
      tryGetIncomingDef v vp.VarKind |> ignore
      match (tables ()).PhiInfos.TryGetValue v with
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
      match (tables ()).StmtCache.StmtOfBBLs.TryGetValue vp.ProgramPoint with
      | true, (_, v) when v.VData.Internals.IsAbstract -> Some v
      | _ -> None
    | _ ->
      None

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

  /// Evaluates a pi, following the copies and constant offsets of a register
  /// only for an equal SP edge, as a register may hold a stack address
  /// without naming a stack slot.
  let evaluatePi pp src =
    let rec read depth vk usePp =
      let useVp = { ProgramPoint = usePp; VarKind = vk }
      match tryFindReachingDef useVp with
      | false, _ ->
        AddressDomain.Undef
      | true, def ->
        let p = def.ProgramPoint
        let value = spGetAbsValue def
        if depth = 0 || p.Position <= 0 then
          value
        else
          match (tables ()).StmtCache.StmtOfBBLs.TryGetValue p with
          | true, (Put(Src = e), _) ->
            match e with
            | Var _ | TempVar _
            | BinOp(Op = BinOpType.ADD; Right = Num _)
            | BinOp(Op = BinOpType.SUB; Right = Num _) ->
              LowUIRAddress.evalExpr pcAt (read (depth - 1)) p e
            | _ ->
              value
          | _ ->
            value
    let maxCopyDepth = 12
    LowUIRAddress.evalExpr pcAt (read maxCopyDepth) pp src

  let reset () =
    queries <- None
    full <- false
    boundaries <- false
    domain <- None
    addresses <- None
    ssaVarCounter <- 0
    match ownTables with
    | null -> ()
    | tables -> tables.Clear()

  /// Returns the binary handle associated with this state.
  member _.BinHandle with get() = hdl

  /// Returns the scheme used for this data flow analysis.
  member _.Scheme with get() = scheme

  /// Returns where the function that this state analyzes starts, if whoever
  /// made the state told it.
  member _.EntryPoint with get() = entryPoint

  /// Maps a CFG vertex to its phi information.
  member _.PhiInfos
    with get() =
      ensureFull false
      (tables ()).PhiInfos :> IReadOnlyDictionary<_, _>

  member internal _.MutablePhiInfos with get() = (tables ()).PhiInfos

  member internal _.PiInfos = (tables ()).PiInfos

  /// Maps a CFG vertex to its incoming definitions.
  member _.PerVertexIncomingDefs
    with get() =
      ensureFull true
      (tables ()).PerVertexIncomingDefs :> IReadOnlyDictionary<_, _>

  member internal _.MutablePerVertexIncomingDefs
    with get() = (tables ()).PerVertexIncomingDefs

  /// Maps a CFG vertex to its outgoing definitions.
  member _.PerVertexOutgoingDefs
    with get() =
      ensureFull true
      (tables ()).PerVertexOutgoingDefs :> IReadOnlyDictionary<_, _>

  member internal _.MutablePerVertexOutgoingDefs
    with get() = (tables ()).PerVertexOutgoingDefs

  /// Maps a variable def to its uses.
  member _.DefUseMap
    with get() =
      ensureFull false
      (tables ()).DefUseMap :> IReadOnlyDictionary<_, _>

  member internal _.MutableDefUseMap with get() = (tables ()).DefUseMap

  /// Maps a variable use to its definition.
  member _.UseDefMap
    with get() =
      ensureFull false
      (tables ()).UseDefMap :> IReadOnlyDictionary<_, _>

  member internal _.MutableUseDefMap with get() = (tables ()).UseDefMap

  member internal _.RegisterSaves with get() = (tables ()).RegisterSaves

  member internal _.UsedStackOffsets with get() = (tables ()).UsedStackOffsets

  member internal _.CallClobbers with get() = (tables ()).CallClobbers

  member internal _.ArgRegisters with get() = argRegisters.Value

  /// Tells whether a call defines the stack slots that its callee may write
  /// through the pointers that the call hands it, as the summary of the callee
  /// tells. It holds unless a client turns it off, which keeps every slot
  /// across every call. A slot that a callee writes then has no definition in
  /// the function, so it holds whatever it held on entry. A call defines every
  /// global variable that the code may change either way, as any function may
  /// write it with no pointer from its caller.
  member val TracksCallClobbers = true with get, set

  /// Tells whether every callee gives back the registers that the calling
  /// convention has it preserve, where its summary does not tell what it leaves
  /// in them. The summary of a function that the recovery has yet to end where
  /// it ends, as at a call that turns out never to return, may tell so. It does
  /// not hold unless a client turns it on.
  member val TrustsConvention = false with get, set

  /// Maps an SSA variable to its corresponding variable point.
  member _.SSAVarToVp
    with get() = (tables ()).SSAVarToVp :> IReadOnlyDictionary<_, _>

  /// Maps a program point to `StmtOfBBL`, which is a pair of a Low-UIR
  /// statement and its corresponding vertex that contains the statement.
  member _.StmtOfBBLs with get() = (tables ()).StmtCache.StmtOfBBLs

  member internal _.Queries
    with get() = queries
    and set value = queries <- value

  member internal _.NeedsFullChains = full

  member internal _.NeedsBlockMaps = boundaries

  member internal _.Lattice = lattice

  /// Returns the vertices that are currently pending for processing.
  member _.PendingVertices with get(): IEnumerable<IVertex<LowUIRBasicBlock>> =
    (tables ()).VerticesForProcessing

  /// Checks if any vertex is pending for processing or for removal.
  member internal _.HasVerticesToProcess with get() =
    match ownTables with
    | null ->
      false
    | tables ->
      tables.VerticesForProcessing.Count > 0
      || tables.VerticesForRemoval.Count > 0

  /// Finds the definition reaching a use without enumerating other chains.
  member _.TryFindReachingDef vp =
    match tryFindReachingDef vp with
    | true, def -> Some def
    | _ -> None

  /// Finds the definition on entry, before any pi at the given vertex.
  member _.TryGetIncomingDef(v, vk) = tryGetIncomingDef v vk

  /// Finds the definition on exit from the given vertex, or None if the value
  /// on entry to the function reaches there. Unlike PerVertexOutgoingDefs, it
  /// does not make the state keep the block maps.
  member _.TryGetOutgoingDef(v, vk) = tryGetDef _.Outgoing v vk

  member internal _.PrepareDomains(sp, evalAddress, evalDomain) =
    let stmtCache = (tables ()).StmtCache
    addresses <- Some(DemandSolver(sp, stmtCache, evalAddress))
    domain <- Some(lazy (DemandSolver(lattice, stmtCache, evalDomain)))

  member internal _.ForgetValues v = forgetValues v

  /// Reads where the given definition points in the address domain.
  member _.ReadAddress vp = spGetAbsValue vp

  member internal _.EvalAddressPi(pp, src, peer) =
    let eval e = evaluatePi pp e |> AddressDomain.holdInStackPointer
    match src with
    | Var(RegisterID = rid) when hdl.RegisterFactory.IsStackPointer rid ->
      AddressDomain.meet (eval src) (eval peer)
    | _ ->
      AddressDomain.meet (spEvaluateExpr pp src) (spEvaluateExpr pp peer)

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
    tryFindAddrPastSolePut pp |> Option.bind tryFindStackPointerByFrame

  /// Finds where the stack pointer points on entry to the block of the given
  /// definition from the call frame information of the function, if the
  /// definition is the phi of the stack pointer there and the state knows the
  /// entry of the function.
  member _.TryFindStackPointerAtPhi(vp: VarPoint) =
    if not (isStackPointer vp.VarKind)
       || vp.ProgramPoint.HasCallSite
       || Option.isNone frame.Value
    then
      None
    else
      match (tables ()).StmtCache.StmtOfBBLs.TryGetValue vp.ProgramPoint with
      | true, (_, v) when vp.ProgramPoint = v.VData.Internals.PPoint ->
        tryFindStackPointerOnEntry v
      | _ ->
        None

  /// Marks the given vertex as pending, which means that the vertex needs to be
  /// processed.
  member _.MarkVertexAsPending v =
    (tables ()).VerticesForProcessing.Add v |> ignore

  /// Marks the given vertex as removal, which means that the vertex needs to be
  /// removed.
  member _.MarkVertexAsRemoval v =
    (tables ()).VerticesForRemoval.Enqueue v |> ignore

  /// Checks if the given vertex is pending for processing.
  member _.IsVertexPending v = (tables ()).VerticesForProcessing.Contains v

  /// Clears the pending vertices.
  member _.ClearPendingVertices() = (tables ()).VerticesForProcessing.Clear()

  /// Dequeues the vertex for removal. When there is no vertex to remove, it
  /// returns `false`.
  member _.DequeueVertexForRemoval() =
    let found, v = (tables ()).VerticesForRemoval.TryDequeue()
    (* A pending vertex would repopulate the cache after removal. *)
    if found then (tables ()).VerticesForProcessing.Remove v |> ignore
    else ()
    found, v

  /// Returns the array of StmtInfos of the given vertex.
  member _.GetStmtInfos v = getStatements v

  member internal _.PeekStmtInfos v = (tables ()).StmtCache.PeekStmtInfos v

  /// Retires a definition whose meaning changes at the same program point.
  member internal _.RetireDefinition vp =
    match (tables ()).VpToSSAVar.TryGetValue vp with
    | true, var ->
      (tables ()).SSAVarToVp.Remove var |> ignore
      (tables ()).VpToSSAVar.Remove vp |> ignore
    | false, _ ->
      ()

  /// Returns the SSA variable at a definition.
  member _.GetSSAVar vp = getSSAVar vp

  /// Forgets the statements of the given vertex.
  member internal _.RemoveStmtsOf v = (tables ()).StmtCache.Remove v

  /// Returns the terminator statement of the given vertex in an SSA form.
  member _.GetTerminatorInSSA v =
    getStatements v
    |> Array.last
    |> fun (irStmt, pp) -> translateToSSAStmt pp irStmt

  /// Classifies the definition site first, leaving the requested register to
  /// the SSA lookup, as a pi reads both registers even when it defines only
  /// the stack pointer.
  member internal _.ClassifyDefSite(v: IVertex<LowUIRBasicBlock>, pp) =
    if pp <> v.VData.Internals.PPoint then
      StatementDef
    else
      match (tables ()).PiInfos.TryGetValue v with
      | true, pi -> PiDef pi
      | false, _ -> PhiDef

  /// Tries to get the definition of the given SSA variable in an SSA form.
  member this.TryGetSSADef var =
    match (tables ()).SSAVarToVp.TryGetValue var with
    | false, _ ->
      None
    | true, vp ->
      let pp = vp.ProgramPoint
      let stmt, v = (tables ()).StmtCache.StmtOfBBLs[pp]
      match this.ClassifyDefSite(v, pp) with
      | StatementDef ->
        (* A call can define a stack slot or a global variable at a statement
           defining another variable, and so can a store that overlaps a
           global variable or writes anywhere. Treat what they define as
           coming from outside. *)
        match translateToSSAStmt pp stmt with
        | SSA.Def(defined, _) as s when defined = var -> Some s
        | _ -> None
      | PhiDef ->
        match tryGetPhiOperands vp with
        | Some _ -> Some(generatePhiSSAStmt vp)
        | None -> None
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
    match (tables ()).SSAVarToVp.TryGetValue var with
    | true, vp when vp.ProgramPoint = v.VData.Internals.PPoint ->
      tryGetIncomingDef v vp.VarKind |> ignore
      let _, endPP = getStatements pred |> Array.last
      match (tables ()).PhiInfos.TryGetValue v with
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
    match tryFindReachingDef { ProgramPoint = pp; VarKind = varKind } with
    | true, defVp -> domainGetAbsValue defVp
    | false, _ -> lattice.Bottom

  /// Tries to get the abstract value of the given SSA variable. A variable
  /// that comes in from outside the function holds what the analysis assumes
  /// on entry. It returns None for a variable that the analysis never defined.
  member _.TryGetAbsValueOfSSAVar v =
    match (tables ()).SSAVarToVp.TryGetValue v with
    | true, vp ->
      Some <| domainGetAbsValue vp
    | false, _ when v.Identifier = 0 ->
      tryGetFakeVp v |> Option.map domainGetAbsValue
    | false, _ ->
      None

  /// Resets this state.
  member _.Reset() = reset ()

  /// Resets this state and gives back the room that its facts and statements
  /// took up, as a function that is done needs none of them until the CFG
  /// recovery comes back to it, which marks every vertex pending again.
  member _.Release() =
    ownTables <- null
    reset ()

  interface IAbsValProvider<VarPoint, 'Lattice> with
    member _.GetAbsValue absLoc = domainGetAbsValue absLoc

/// Holds what a state knows of the CFG that it analyzes, which it lets go of as
/// a whole once the function is done, as the CFG recovery of a big binary holds
/// the states of every function at once.
and private StateTables() =
  /// Caches the statements of every CFG vertex, along with their program
  /// points.
  member val StmtCache: LowUIRStmtCache = LowUIRStmtCache()

  member val PiInfos: Dictionary<IVertex<LowUIRBasicBlock>, PiInfo> =
    Dictionary()

  member val PhiInfos: Dictionary<IVertex<LowUIRBasicBlock>, PhiInfo> =
    Dictionary()

  member val PerVertexIncomingDefs:
    Dictionary<IVertex<LowUIRBasicBlock>, Map<VarKind, VarPoint>> =
    Dictionary()

  member val PerVertexOutgoingDefs:
    Dictionary<IVertex<LowUIRBasicBlock>, Map<VarKind, VarPoint>> =
    Dictionary()

  member val DefUseMap: Dictionary<VarPoint, HashSet<VarPoint>> = Dictionary()

  member val UseDefMap: Dictionary<VarPoint, VarPoint> = Dictionary()

  /// Maps a program point to the stack slot in which the statement there saves
  /// what a register holds on entry.
  member val RegisterSaves: Dictionary<ProgramPoint, int> = Dictionary()

  /// Holds the offsets of the stack slots that the function reads anywhere.
  member val UsedStackOffsets: SortedSet<int> = SortedSet()

  /// Maps a call to the offsets of the stack slots that its callee may write,
  /// in ascending order.
  member val CallClobbers: Dictionary<IVertex<LowUIRBasicBlock>, int[]> =
    Dictionary()

  /// Holds the vertices that need to be analyzed for reconstructing data flow
  /// information.
  member val VerticesForProcessing: HashSet<IVertex<LowUIRBasicBlock>> =
    HashSet()

  /// Holds the vertices that need to be removed.
  member val VerticesForRemoval: Queue<IVertex<LowUIRBasicBlock>> = Queue()

  /// Maps a variable point to its corresponding SSA variable.
  member val VpToSSAVar: Dictionary<VarPoint, SSA.Variable> = Dictionary()

  /// Maps an SSA variable to its corresponding variable point.
  member val SSAVarToVp: Dictionary<SSA.Variable, VarPoint> = Dictionary()

  /// Forgets everything, keeping the room that it took up.
  member this.Clear() =
    this.StmtCache.Clear()
    this.PiInfos.Clear()
    this.PhiInfos.Clear()
    this.PerVertexIncomingDefs.Clear()
    this.PerVertexOutgoingDefs.Clear()
    this.DefUseMap.Clear()
    this.UseDefMap.Clear()
    this.RegisterSaves.Clear()
    this.UsedStackOffsets.Clear()
    this.CallClobbers.Clear()
    this.VerticesForProcessing.Clear()
    this.VerticesForRemoval.Clear()
    this.VpToSSAVar.Clear()
    this.SSAVarToVp.Clear()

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

  /// Forgets register saves and call clobbers in the removed vertex.
  let forgetStackFacts (state: State<_>) v =
    for _, pp in state.PeekStmtInfos v do
      state.RegisterSaves.Remove pp |> ignore
    state.CallClobbers.Remove v |> ignore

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

  /// Tries to get a register operand of a comparison, rejecting one that has
  /// since been overwritten, as a comparison constrains only the versions it
  /// read.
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

  /// Gets the kind of the variable that names what the code accesses as a
  /// value of the given type at the address that the given expression gives at
  /// the given point, if that is a known one.
  let tryGetMemoryVarKind (state: State<_>) pp rt e =
    LowUIRAddress.tryGetMemoryVarKind rt (state.EvaluateAddressExpr(pp, e))

  let tryPiEdge (g: IDiGraph<_, _>) v =
    match g.GetPredEdges v with
    | [| e |] when e.First <> v && g.GetSuccs(e.First).Length = 2 ->
      match e.Label with
      | InterCJmpTrueEdge -> Some(e.First, true)
      | InterCJmpFalseEdge -> Some(e.First, false)
      | _ -> None
    | _ ->
      None

  /// Checks if the function of the given graph starts with the given block, so
  /// that what the function gets on entry comes into the block, besides what
  /// its predecessors bring, as a function that calls itself as its tail jumps
  /// back to where it starts. The state may know where the function starts;
  /// the graph grows from there otherwise.
  let startsFunction (state: State<_>) (g: IDiGraph<_, _>) v =
    match state.EntryPoint with
    | Some entry ->
      let blk = (v: IVertex<LowUIRBasicBlock>).VData.Internals
      blk.PPoint = ProgramPoint(entry, 0)
    | None ->
      g.Roots |> Array.contains v

  let tryInstallPi g state (v: IVertex<LowUIRBasicBlock>) =
    match tryPiEdge g v with
    | Some(pred, taken) when v.VData.Internals.PPoint.Position = 0
                             && not (startsFunction state g v) ->
      (* Probing a predecessor must not reassign statements during a split. *)
      let stmts = (state: State<_>).PeekStmtInfos pred
      match tryRegisterPi stmts taken with
      | Some(src, peer) ->
        let pi = { Edge = (pred, taken); Source = src; Peer = peer }
        state.PiInfos[v] <- pi
      | None ->
        ()
    | _ ->
      ()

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

  let updateDefUseChain state useVp defVp =
    match (state: State<_>).MutableDefUseMap.TryGetValue defVp with
    | false, _ -> state.MutableDefUseMap[defVp] <- HashSet [ useVp ]
    | true, uses -> uses.Add useVp |> ignore

  /// Gets a fake variable point for the given variable kind. This is used when
  /// there is no definition for the given variable kind (e.g., function
  /// arguments).
  let getFakeVarPoint vk = { ProgramPoint = ProgramPoint.Fake; VarKind = vk }

  let isIntraEdge lbl =
    match lbl with
    | IntraCJmpTrueEdge
    | IntraCJmpFalseEdge
    | IntraJmpEdge -> true
    | _ -> false

  let getEndPP (state: State<_>) v =
    (state: State<_>).GetStmtInfos v
    |> Array.last
    |> snd

  let isStackRelatedRegister (hdl: BinHandle) rid =
    hdl.RegisterFactory.IsStackPointer rid
    || hdl.RegisterFactory.IsFramePointer rid

  /// Checks if no definition in the function reaches the given use of a
  /// variable at pp, which then holds what it held on entry.
  let readsEntryValue (state: State<_>) pp e =
    let vp = { ProgramPoint = pp; VarKind = VarKind.ofIRExpr e }
    match state.TryFindReachingDef vp with
    | Some def -> def.ProgramPoint.IsFake
    | None -> false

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
    let slot =
      if isEntryValueOfRegister state pp value then
        state.EvaluateAddressExpr(pp, addr)
      else
        AddressDomain.Undef
    match slot with
    | AddressDomain.OnStack off ->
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

  let isStackPointer (hdl: BinHandle) rid =
    hdl.RegisterFactory.IsStackPointer rid

  /// Finds where the stack pointer points past the call at the given point, as
  /// the calling convention tells, if the state trusts it: where it pointed
  /// before, but for the return address that the callee pops.
  let tryRestoreStackPointer (state: State<_>) (pp: ProgramPoint) = function
    | Regular rid as kind when state.TrustsConvention
                            && pp.HasCallSite
                            && isStackPointer state.BinHandle rid ->
      let hdl = state.BinHandle
      let _, v = state.StmtOfBBLs[pp]
      let popped =
        match hdl.Conventions.Calling.ReturnAddressLocation with
        | OnStack -> WordSize.toByteWidth hdl.ISA.WordSize
        | InRegister _ -> 0
      let popped = BitVector(popped, hdl.RegisterFactory.GetRegType rid)
      state.TryGetIncomingDef(v, kind)
      |> Option.map (fun def ->
        AddressDomain.add (state.ReadAddress def) (AddressDomain.Const popped))
    | _ ->
      None

  let evalAddressStatement (state: State<_>) (vp: VarPoint) stmt =
    let pp = vp.ProgramPoint
    match stmt with
    | Put(Dst = dst; Src = src) when VarKind.ofIRExpr dst = vp.VarKind ->
      let value =
        match src, tryRestoreStackPointer state pp vp.VarKind with
        | Undefined _, Some value -> value
        | _ -> state.EvaluateAddressExpr(pp, src)
      match vp.VarKind with
      | Regular _ when src = dst ->
        (* A self-copy preserves even the zero register of RISC-V. *)
        value
      | Regular rid when isStackRelatedRegister state.BinHandle rid ->
        value
        |> AddressDomain.holdInStackPointer
        |> recoverStackPointer state rid pp
      | Regular _ ->
        holdInRegister state src value
      | _ ->
        value
    | _ ->
      AddressDomain.Undef

  /// Gets the stack slots that a call defines at the statement at pp, if it
  /// is the one at which the call lets its callee write them.
  let tryGetClobbersAt (state: State<_>) (pp: ProgramPoint) =
    if pp.HasCallSite then
      match state.StmtOfBBLs.TryGetValue pp with
      | true, (_, v) ->
        match tryGetCallClobbers state v with
        | Some(clobberPP, offsets) when clobberPP = pp -> Some offsets
        | _ -> None
      | false, _ ->
        None
    else
      None

  /// Evaluates what a store of the given value at one global variable leaves
  /// in another one that it overlaps: a part of the value if the store writes
  /// every byte of the other, or else nothing that the value alone tells.
  let evalOverlap (state: State<_>) pp endian value (stored, kind) =
    match stored, kind with
    | Global(storedType, start), Global(rt, addr) ->
      let size, width = RegType.toByteWidth storedType, RegType.toByteWidth rt
      let skipped = addr - start
      if skipped <= uint64 (size - width) && width <= size then
        let low =
          if endian = Endian.Little then int skipped
          else size - width - int skipped
        state.Scheme.EvalExpr(pp, AST.extract value rt (low * 8))
      else
        state.Scheme.EvalExpr(pp, AST.undef rt "partly written")
    | _ ->
      state.Lattice.Bottom

  /// Finds the definition that reaches the call at the given point of the
  /// register that the callee preserves, if the state trusts that it does.
  let tryFindPreserved (state: State<_>) (pp: ProgramPoint) = function
    | Regular rid as kind when state.TrustsConvention && pp.HasCallSite ->
      let hdl = state.BinHandle
      if hdl.Conventions.Calling.IsCalleeSaved rid
         && not (isStackPointer hdl rid) then
        let _, v = state.StmtOfBBLs[pp]
        state.TryGetIncomingDef(v, kind)
      else
        None
    | _ ->
      None

  let evalStatement (state: State<_>) (vp: VarPoint) stmt =
    let pp = vp.ProgramPoint
    match tryGetClobbersAt state pp, vp.VarKind with
    | Some offsets, StackLocal n when Array.contains n offsets ->
      let rt = WordSize.toRegType state.BinHandle.ISA.WordSize
      state.Scheme.EvalExpr(pp, AST.undef rt "clobbered")
    | _, Global(rt, _) when pp.HasCallSite ->
      state.Scheme.EvalExpr(pp, AST.undef rt "clobbered")
    | _ ->
      match stmt with
      | Put(Dst = dst; Src = src) when VarKind.ofIRExpr dst = vp.VarKind ->
        match src, tryFindPreserved state pp vp.VarKind with
        | Undefined _, Some def -> state.GetAbsValue def
        | _ -> state.Scheme.EvalExpr(pp, src)
      | Store(Endian = endian; Addr = addr; Value = value) ->
        match tryGetMemoryVarKind state pp (Expr.typeOf value) addr with
        | Some kind when kind = vp.VarKind ->
          state.Scheme.EvalExpr(pp, value)
        | Some kind when VarKind.overlaps kind vp.VarKind ->
          evalOverlap state pp endian value (kind, vp.VarKind)
        | None when vp.VarKind.IsGlobal ->
          state.Scheme.EvalExpr(pp, AST.undef (Expr.typeOf value) "clobbered")
        | _ ->
          state.Lattice.Bottom
      | _ ->
        state.Lattice.Bottom

  /// Evaluates a definition in either domain. Both domains follow the same
  /// definitions, with separate transfer functions and separate worklists for
  /// cyclic dependencies.
  let evalDefinition (state: State<_>) evalPi evalPhi evalStmt (vp: VarPoint) =
    let pp = vp.ProgramPoint
    let stmt, v = state.StmtOfBBLs[pp]
    match state.ClassifyDefSite(v, pp) with
    | PiDef pi when pi.Target = vp.VarKind ->
      evalPi (pp, pi.Source, pi.Peer)
    | PiDef pi when pi.Other = vp.VarKind ->
      evalPi (pp, pi.Peer, pi.Source)
    | PhiDef | PiDef _ ->
      match state.TryGetPhiOperands vp with
      | Some defs -> evalPhi defs
      | None -> evalStmt vp stmt
    | StatementDef ->
      evalStmt vp stmt

  let evalPhi (lattice: ILattice<_>) read (defs: VarPoint[]) =
    let mutable value = lattice.Bottom
    for def in defs do value <- lattice.Join(value, read def)
    value

  let prepareDomains (state: State<_>) =
    let sp = AddressDomain.createLattice ()
    let spPhi = evalPhi sp state.ReadAddress
    let phi = evalPhi state.Lattice state.GetAbsValue
    let address = evalDefinition state state.EvalAddressPi spPhi
    let domain = evalDefinition state state.EvalPi phi
    let evalAddress = address (evalAddressStatement state)
    let evalAddressByFrame vp =
      match state.TryFindStackPointerAtPhi vp with
      | Some value -> value
      | None -> evalAddress vp
    state.PrepareDomains(sp, evalAddressByFrame, domain (evalStatement state))

  /// Finds the stack slot whose address the given argument register holds at
  /// the call, before holdInRegister discards that stack address.
  let tryGetSlotAtCall (state: State<_>) v rid =
    match state.TryGetIncomingDef(v, Regular rid) with
    | Some(def: VarPoint) when not def.ProgramPoint.IsFake ->
      let pp = def.ProgramPoint
      match state.StmtOfBBLs.TryGetValue pp with
      | true, (Put(Dst = dst; Src = src), _)
        when dst <> src
             && VarKind.ofIRExpr dst = def.VarKind
             && not (isStackRelatedRegister state.BinHandle rid) ->
        match state.EvaluateAddressExpr(pp, src) with
        | AddressDomain.OnStack off -> Some(LowUIRAddress.toFrameOffset off)
        | _ -> None
      | _ ->
        None
    | _ ->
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
    let clobbered = SortedSet<int>()
    for rid in state.ArgRegisters do
      tryGetExtent summary.PointerWrites rid
      |> Option.bind (fun extent ->
        tryGetSlotAtCall state v rid
        |> Option.bind (fun start -> tryGetWrittenRange saves start extent))
      |> Option.iter (fun (lo, hi) ->
        if lo < hi then
          clobbered.UnionWith(state.UsedStackOffsets.GetViewBetween(lo, hi - 1))
        else
          ())
    Seq.toArray clobbered

  /// Marks the calls whose clobbers have changed as pending, so that their
  /// memory chains are rebuilt.
  let updateCallClobbers g (state: State<_>) =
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

end (* end of AnalysisCore *)

let private iterReads note memory stmt =
  let visit e = VarKind.iterUses note memory e
  match stmt with
  | Put(Src = src) | Jmp(Target = src) | InterJmp(Target = src) ->
    visit src
  | Store(Addr = addr; Value = value) ->
    visit addr
    visit value
  | CJmp(Cond = c; TrueTarget = t; FalseTarget = f)
  | InterCJmp(Cond = c; TrueTarget = t; FalseTarget = f) ->
    visit c
    visit t
    visit f
  | _ ->
    ()

let private isRead (state: State<_>) (vp: VarPoint) stmt =
  let mutable found = false
  let note kind = if kind = vp.VarKind then found <- true else ()
  let memory rt addr =
    match vp.VarKind with
    | StackLocal _ | Global _ ->
      tryGetMemoryVarKind state vp.ProgramPoint rt addr
    | _ ->
      None
  iterReads note memory stmt
  found

/// Gets the lines of memory that the global variable of the given type at the
/// given address lies in, each as the kind that names the whole line. Two
/// global variables that overlap share a line.
let private linesOf rt addr =
  let size = 16UL
  let last = (addr + uint64 (RegType.toByteWidth rt) - 1UL) / size
  [| for line in addr / size .. last -> Global(128<rt>, line * size) |]

/// Finds where the last of the given numbers up to the limit lies among them,
/// which ascend, or -1 if all of them are greater.
let private findLastUpTo limit (numbers: ResizeArray<int>) =
  let mutable lo = 0
  let mutable hi = numbers.Count - 1
  while lo <= hi do
    let mid = (lo + hi) / 2
    if numbers[mid] <= limit then lo <- mid + 1 else hi <- mid - 1
  hi

/// Represents the def-use chains that queries build on demand, caching only
/// the paths that the queries traverse. Even a block that forwards its sole
/// input depends on the predecessor set seen during the lookup.
type private DemandChains<'L when 'L: equality>(state: State<'L>) =
  let preds = Dictionary<IVertex<LowUIRBasicBlock>, _>()

  /// The blocks among those of preds that the function starts with, which what
  /// the function gets on entry comes into as well.
  let entries = HashSet<IVertex<LowUIRBasicBlock>>()

  let dependents = Dictionary<_, HashSet<IVertex<LowUIRBasicBlock>>>()

  /// Maps block entries to what they resolve to, including copies and
  /// provisional loop names.
  let incoming = Dictionary<VarPoint, VarPoint>()

  /// Caches each variable's last definition in the block, or None if the
  /// block does not define it.
  let lastLocalDefs = Dictionary<VarPoint, VarPoint option>()

  /// Holds the last definitions of every block that a full scan found, which
  /// frontier queries reuse instead of rescanning each store.
  let scanned = Dictionary<IVertex<LowUIRBasicBlock>, Map<VarKind, VarPoint>>()

  /// Collects the kinds read or explicitly queried, which remain eligible for
  /// joins as the CFG grows. A definition alone does not require a phi.
  let everUsed = HashSet<VarKind>()

  /// Indexes both caches by owner for invalidation.
  let cachedVars = Dictionary<_, HashSet<VarPoint>>()

  /// Caches the reaching definitions at individual uses, grouped by block.
  let uses = Dictionary<_, Dictionary<VarPoint, VarPoint>>()

  /// Maps each statement of a block to its index in the block.
  let positions = Dictionary<IVertex<LowUIRBasicBlock>, Dictionary<_, int>>()

  /// Indexes, for each block, the statements that define each register or
  /// temporary. Building it reads no address, so a lookup that the address
  /// domain makes while it evaluates can build it.
  let regDefs = Dictionary<IVertex<LowUIRBasicBlock>, Dictionary<_, _>>()

  /// Indexes, for each block, the statements that define each stack slot and
  /// those that write global variables in each line of memory, which their
  /// addresses tell, and as Memory those whose addresses tell nothing.
  let memDefs = Dictionary<IVertex<LowUIRBasicBlock>, Dictionary<_, _>>()

  /// Counts the blocks whose statements write global variables in each line.
  let globalDefiners = Dictionary<VarKind, int>()

  /// Maps each line of memory with global variables that no block writes to
  /// the blocks whose lookups found so, which a block that comes to write in
  /// the line undoes.
  let undefinedGlobals = Dictionary<VarKind, HashSet<IVertex<_>>>()

  /// Tells whether the code may change each global variable looked up so far.
  let changeable = Dictionary<VarKind, bool>()

  let key (v: IVertex<LowUIRBasicBlock>) kind =
    { ProgramPoint = v.VData.Internals.PPoint; VarKind = kind }

  /// Tracks cached variables by block so forget can remove their entries
  /// from incoming and lastLocalDefs without scanning either cache.
  let recordCachedVar v id =
    match cachedVars.TryGetValue v with
    | true, ids -> ids.Add id |> ignore
    | _ -> cachedVars[v] <- HashSet [ id ]

  let predecessors (g: IDiGraph<LowUIRBasicBlock, CFGEdgeKind>) v =
    match preds.TryGetValue v with
    | true, ps ->
      ps
    | _ ->
      let ps = g.GetPreds v
      preds[v] <- ps
      if startsFunction state g v then entries.Add v |> ignore else ()
      for pred in ps do
        match dependents.TryGetValue pred with
        | true, vs -> vs.Add v |> ignore
        | _ -> dependents[pred] <- HashSet [ v ]
      ps

  /// Updates the count of the blocks that write in each line of memory that
  /// the given index of a block names.
  let countGlobals (idx: Dictionary<VarKind, ResizeArray<int>>) delta =
    for KeyValue(kind, _) in idx do
      match kind with
      | Global _ ->
        let prev =
          match globalDefiners.TryGetValue kind with
          | true, n -> n
          | _ -> 0
        let n = prev + delta
        if n = 0 then globalDefiners.Remove kind |> ignore
        else globalDefiners[kind] <- n
      | _ ->
        ()

  /// Builds the index of the statements that define each variable, either
  /// the registers and temporaries or the variables in memory.
  let buildDefIndex (stmts: StmtInfo[]) memory =
    let idx = Dictionary<VarKind, ResizeArray<int>>()
    let add kind i =
      match idx.TryGetValue kind with
      | true, l -> l.Add i
      | _ -> idx[kind] <- ResizeArray [ i ]
    for i = 0 to stmts.Length - 1 do
      match fst stmts[i] with
      | Put(Dst = dst) when not memory ->
        add (VarKind.ofIRExpr dst) i
      | Store(Addr = addr; Value = value) when memory ->
        let rt = Expr.typeOf value
        match tryGetMemoryVarKind state (snd stmts[i]) rt addr with
        | Some(Global(rt, addr)) -> for l in linesOf rt addr do add l i
        | Some kind -> add kind i
        | None -> add Memory i
      | _ ->
        ()
    idx

  /// Gets the index of the given block that covers the given kind.
  let defIndexOf v kind stmts =
    let memory =
      match kind with
      | StackLocal _ | Global _ -> true
      | _ -> false
    let cache = if memory then memDefs else regDefs
    match cache.TryGetValue v with
    | true, idx ->
      idx
    | _ ->
      let idx = buildDefIndex stmts memory
      cache[v] <- idx
      if memory then countGlobals idx 1 else ()
      idx

  /// Checks if the store at the given index overlaps the given variable.
  let isOverlappedBy kind (stmts: StmtInfo[]) i =
    match stmts[i] with
    | Store(Addr = addr; Value = value), pp ->
      tryGetMemoryVarKind state pp (Expr.typeOf value) addr
      |> Option.exists (VarKind.overlaps kind)
    | _ ->
      false

  /// Finds the index of the last store at or before limit that overlaps the
  /// given global variable, or -1 if none does, as the given index of its
  /// block tells.
  let lastOverlapAtOrBefore (idx: Dictionary<_, _>) kind lines stmts limit =
    let mutable found = -1
    for line in lines do
      match idx.TryGetValue line with
      | true, (defs: ResizeArray<int>) ->
        let mutable at = findLastUpTo limit defs
        while at >= 0 && defs[at] > found do
          if isOverlappedBy kind stmts defs[at] then found <- defs[at]
          else at <- at - 1
      | _ ->
        ()
    found

  /// Checks if the code may change the given global variable, so that a call
  /// or a store at an address that is not known may write it.
  let mayChange kind =
    match changeable.TryGetValue kind, kind with
    | (true, answer), _ ->
      answer
    | _, Global(_, addr) ->
      let answer = LoaderOnlyMemory.mayChange state.BinHandle.File addr
      changeable[kind] <- answer
      answer
    | _ ->
      false

  /// Finds the index of the last statement of the block at or before limit
  /// that defines the given kind, or -1 if none does. A store at an address
  /// that is not known defines every global variable that may change.
  let lastDefAtOrBefore v kind stmts limit =
    let idx = defIndexOf v kind stmts
    let lastOf kind =
      match idx.TryGetValue kind with
      | true, defs ->
        let at = findLastUpTo limit defs
        if at >= 0 then defs[at] else -1
      | _ ->
        -1
    match kind with
    | Global(rt, addr) ->
      lastOverlapAtOrBefore idx kind (linesOf rt addr) stmts limit
      |> max (if mayChange kind then lastOf Memory else -1)
    | _ ->
      lastOf kind

  /// Finds the index of the last statement at or before limit that puts a
  /// value in the given register or temporary, or -1 if none does. A
  /// temporary is searched for only within the instruction at addr.
  let scanRegister kind (stmts: StmtInfo[]) limit addr =
    let rec loop i =
      if i < 0 then
        -1
      else
        let stmt, pp = stmts[i]
        if VarKind.isTemporary kind && pp.Address <> addr then
          -1
        else
          match stmt with
          | Put(Dst = dst) when VarKind.ofIRExpr dst = kind -> i
          | _ -> loop (i - 1)
    loop limit

  /// Finds the nearest definition in the block at or before limit, which a
  /// temporary only finds within the instruction at addr, or else the pi at
  /// the entry of the block, before searching its predecessors. Only a big
  /// block pays for an index of its registers, as unrolled hash rounds need.
  let scan v kind (stmts: StmtInfo[]) limit addr =
    let found =
      match kind with
      | _ when limit < 0 -> -1
      | StackLocal _ | Global _ -> lastDefAtOrBefore v kind stmts limit
      | _ when stmts.Length > 64 -> lastDefAtOrBefore v kind stmts limit
      | _ -> scanRegister kind stmts limit addr
    if VarKind.isTemporary kind then
      if found >= 0 && (snd stmts[found]).Address = addr then
        Some { ProgramPoint = snd stmts[found]; VarKind = kind }
      else
        None
    elif found >= 0 then
      Some { ProgramPoint = snd stmts[found]; VarKind = kind }
    else
      match state.PiInfos.TryGetValue v with
      | true, pi when pi.Defines kind -> Some(key v kind)
      | _ -> None

  /// Finds where the call at the given vertex defines the given kind: a stack
  /// slot that its callee may write, or a global variable that may change, as
  /// any function may write it.
  let tryFindCallDef (v: IVertex<LowUIRBasicBlock>) kind =
    match kind with
    | StackLocal off ->
      match tryGetCallClobbers state v with
      | Some(pp, offsets) when Array.contains off offsets -> Some pp
      | _ -> None
    | Global _ when v.VData.Internals.IsAbstract && mayChange kind ->
      state.GetStmtInfos v |> Array.tryLast |> Option.map snd
    | _ ->
      None

  let findLocal v kind =
    let id = key v kind
    match lastLocalDefs.TryGetValue id with
    | true, def ->
      def
    | _ ->
      let def =
        match tryFindCallDef v kind with
        | Some pp ->
          Some { ProgramPoint = pp; VarKind = kind }
        | None ->
          let stmts = state.GetStmtInfos v
          let last = stmts.Length - 1
          let addr = if last < 0 then 0UL else (snd stmts[last]).Address
          scan v kind stmts last addr
      recordCachedVar v id
      lastLocalDefs[id] <- def
      def

  let tryLocal v kind =
    match scanned.TryGetValue v, kind with
    | _, (Temporary _ | Global _) -> findLocal v kind
    | (true, defs), _ -> Map.tryFind kind defs
    | _ -> findLocal v kind

  /// Follows the chain of provisional names to the last definition, as a
  /// provisional name, which breaks a cycle, may be left over after the join
  /// has collapsed.
  let rec canonical def =
    match incoming.TryGetValue def with
    | true, next when next <> def -> canonical next
    | _ -> def

  let outgoing v kind =
    match tryLocal v kind with
    | Some def -> def
    | None -> canonical (key v kind)

  /// Decides the definition on entry to the given block: the block's own phi
  /// if its predecessors bring distinct definitions, or else the one they
  /// bring. What the function gets counts as brought by one more predecessor
  /// of the block that the function starts with. Following Braun et al.,
  /// "Simple and Efficient SSA Construction" (CC 2013), solve sets
  /// incoming[id] to id before visiting predecessors to break cycles, so this
  /// ignores that self-reference when deciding whether the other operands
  /// require a phi.
  let join read v kind =
    let id = key v kind
    let mutable first =
      if entries.Contains v then ValueSome(getFakeVarPoint kind) else ValueNone
    let mutable distinct = false
    for pred in preds[v] do
      let def = read pred kind
      if def <> id then
        match first with
        | ValueNone -> first <- ValueSome def
        | ValueSome old -> distinct <- distinct || old <> def
      else
        ()
    if distinct then id
    else ValueOption.defaultValue (getFakeVarPoint kind) first

  /// Builds the graph of the pending phis, whose edges point to operands so
  /// that Tarjan visits them before their users.
  let buildPhiGraph read (joins: ResizeArray<_>) kind =
    let graph = MutableDiGraph<_, unit>() :> IMutableDiGraph<_, unit>
    let nodes = Dictionary<_, _>()
    for v in joins do
      let id = key v kind
      if incoming[id] = id then nodes[id] <- graph.AddVertex v else ()
    for node in nodes.Values do
      for pred in preds[node.VData] do
        match nodes.TryGetValue(read pred kind) with
        | true, operand -> graph.AddEdge(node, operand)
        | _ -> ()
    graph, nodes

  /// Adapts Algorithm 5 of Braun et al., "Simple and Efficient SSA
  /// Construction" (CC 2013), to the unresolved joins of the current query or
  /// map build. In irreducible loops, redundant phis can refer to one another.
  /// For example, a = phi(x, b) and b = phi(x, a) both reduce to x.
  let rec collapseCycles read joins kind =
    let graph, nodes = buildPhiGraph read joins kind
    for scc in SCC.Tarjan.compute graph do
      let inputs = HashSet<VarPoint>()
      let inner = ResizeArray()
      for node in scc do
        let mutable isInner = not (entries.Contains node.VData)
        if isInner then () else inputs.Add(getFakeVarPoint kind) |> ignore
        for pred in preds[node.VData] do
          let def = read pred kind
          match nodes.TryGetValue def with
          | true, operand when scc.Contains operand ->
            ()
          | _ ->
            isInner <- false
            inputs.Add def |> ignore
        if isInner then inner.Add node.VData else ()
      if inputs.Count = 1 then
        let def = Seq.head inputs
        for node in scc do incoming[key node.VData kind] <- def
      elif inputs.Count > 1 && inner.Count > 1 then
        (* Phis with no external operands can still form a redundant cycle
           inside a nontrivial SCC. *)
        collapseCycles read inner kind
      else
        ()

  /// Finishes the pending joins, collapsing those that closing a back edge has
  /// turned into a copy of their only non-self operand before exposing any
  /// phi to callers.
  let finishJoins read (joins: ResizeArray<_>) kind =
    let mutable changed = true
    let mutable remaining = 0
    while changed do
      changed <- false
      remaining <- 0
      for v in joins do
        let id = key v kind
        if incoming[id] = id then
          let def = join read v kind
          if def <> id then
            incoming[id] <- def
            changed <- true
          else
            remaining <- remaining + 1
        else
          ()
    if remaining > 1 then collapseCycles read joins kind else ()
    for v in joins do
      let id = key v kind
      if incoming[id] = id then
        placePhi state v kind |> ignore
        let defs = state.MutablePhiInfos[v][kind]
        let addOperand pp def =
          defs[pp] <- def
          if state.NeedsFullChains then updateDefUseChain state id def else ()
        for pred in preds[v] do
          addOperand (getEndPP state pred) (read pred kind)
        if entries.Contains v then
          addOperand ProgramPoint.Fake (getFakeVarPoint kind)
        else
          ()
      else
        ()

  /// Visits predecessors in postorder without consuming the process stack.
  let solveAux g root kind =
    let work = Stack<_>()
    let joins = ResizeArray<_>()
    work.Push(root, false)
    while work.Count > 0 do
      let v, isProvisional = work.Pop()
      let id = key v kind
      recordCachedVar v id
      if isProvisional then
        let def = join outgoing v kind
        incoming[id] <- def
        if def = id then joins.Add v else ()
      elif incoming.ContainsKey id then (* Prevents infinite loops. *)
        ()
      elif isInnerScopeVarKind v kind || (predecessors g v).Length = 0 then
        incoming[id] <- getFakeVarPoint kind
      else
        incoming[id] <- id
        work.Push(v, true)
        for pred in preds[v] do
          match tryLocal pred kind with
          | None -> work.Push(pred, false)
          | _ -> ()
    finishJoins outgoing joins kind

  /// Checks if no block of the given graph writes in any of the given lines of
  /// memory, as SH4 code reads its literal pools.
  let isNeverWritten (g: IDiGraph<LowUIRBasicBlock, _>) lines =
    if memDefs.Count <> g.VertexCount then
      for v in g.Vertices do
        defIndexOf v (Array.head lines) (state.GetStmtInfos v) |> ignore
    else
      ()
    not (Array.exists globalDefiners.ContainsKey lines)

  /// Resolves the entry of the given block, where a global variable that no
  /// one may change, nor any block defines, holds what it holds on entry,
  /// without walking the graph.
  let solve g root kind =
    match kind with
    | Global(rt, addr) when not (mayChange kind)
                            && isNeverWritten g (linesOf rt addr) ->
      let id = key root kind
      recordCachedVar root id
      incoming[id] <- getFakeVarPoint kind
      for line in linesOf rt addr do
        match undefinedGlobals.TryGetValue line with
        | true, roots -> roots.Add root |> ignore
        | _ -> undefinedGlobals[line] <- HashSet [ root ]
    | _ ->
      solveAux g root kind

  let lookup g v kind =
    let id = key v kind
    if not (incoming.ContainsKey id) then solve g v kind
    else ()
    canonical id

  let readExit g v kind =
    match tryLocal v kind with
    | Some def -> def
    | None -> lookup g v kind

  /// Reads the given kind on entry to the given block. A pi reads its sole
  /// predecessor before defining the same kind at entry, so this keeps that
  /// input separate from the pi's own SSA name.
  let readEntry g v kind =
    match state.PiInfos.TryGetValue v with
    | true, pi when pi.Defines kind ->
      let pred = (predecessors g v)[0]
      readExit g pred kind
    | _ ->
      lookup g v kind

  let visitStatements (v: IVertex<LowUIRBasicBlock>) endInstr read define =
    let mutable addr = v.VData.Internals.PPoint.Address
    for stmt, pp in state.GetStmtInfos v do
      if pp.Address <> addr then endInstr () else ()
      addr <- pp.Address
      let memory = tryGetMemoryVarKind state pp
      iterReads (read pp) memory stmt
      match stmt with
      | Put(Dst = dst) ->
        define pp (VarKind.ofIRExpr dst)
      | Store(Addr = e; Value = value) ->
        memory (Expr.typeOf value) e |> Option.iter (define pp)
      | _ ->
        ()

  /// Finds the index of the statement at the given point in its block.
  let indexOf v pp =
    match positions.TryGetValue v with
    | true, idx ->
      idx[pp]
    | _ ->
      let idx = Dictionary<ProgramPoint, int>()
      state.GetStmtInfos v |> Array.iteri (fun i (_, p) -> idx[p] <- i)
      positions[v] <- idx
      idx[pp]

  /// Finds the definition of the given kind that reaches the statement at the
  /// given point of the given block.
  let findDefBefore g v (pp: ProgramPoint) kind =
    let stmts = state.GetStmtInfos v
    match scan v kind stmts (indexOf v pp - 1) pp.Address with
    | Some def -> def
    | None -> lookup g v kind

  /// Finds the definition of the given kind that reaches the statement at the
  /// given point, up to which a full scan of the given block has found the
  /// given definitions. They name a store for one global variable alone.
  let findScannedDef g v (temps: Dictionary<_, _>) defs pp kind =
    match temps.TryGetValue kind, kind with
    | (true, def), _ ->
      def
    | _, Global _ ->
      findDefBefore g v pp kind
    | _ ->
      match Map.tryFind kind defs with
      | Some def -> def
      | None -> readEntry g v kind

  /// Walks a block once when a client requests complete maps. Only reads
  /// preceding a local definition need the backward search.
  let scanBlock (g: IDiGraph<_, _>) v =
    let start = (v: IVertex<LowUIRBasicBlock>).VData.Internals.PPoint
    let mutable defs = Map.empty
    let temps = Dictionary<VarKind, VarPoint>()
    let define pp kind =
      let def = { ProgramPoint = pp; VarKind = kind }
      if not (state.MutableDefUseMap.ContainsKey def) then
        state.MutableDefUseMap[def] <- HashSet()
      else
        ()
      if VarKind.isTemporary kind then temps[kind] <- def
      else defs <- Map.add kind def defs
    let read pp kind =
      everUsed.Add kind |> ignore
      let site = { ProgramPoint = pp; VarKind = kind }
      let def = findScannedDef g v temps defs pp kind
      state.MutableUseDefMap[site] <- def
      updateDefUseChain state site def
    match state.PiInfos.TryGetValue v with
    | true, pi ->
      pi.ForEachTarget(read start)
      pi.ForEachTarget(define start)
    | _ ->
      ()
    visitStatements v temps.Clear read define
    if g.GetSuccEdges v |> Array.exists (fun e -> isIntraEdge e.Label) then
      for KeyValue(kind, def) in temps do defs <- Map.add kind def defs
    else
      ()
    match tryGetCallClobbers state v with
    | Some(pp, offsets) ->
      for off in offsets do define pp (StackLocal off)
    | None ->
      ()
    scanned[v] <- defs

  /// Adds the definitions of the given global variable to those that the full
  /// scans found, which note each store for the variable that it names alone,
  /// not for the others that it may write, nor for those that a call may.
  let addGlobalDefs (g: IDiGraph<_, _>) kind =
    for v in g.Vertices do
      findLocal v kind
      |> Option.iter (fun def -> scanned[v] <- Map.add kind def scanned[v])

  /// Collects only changes to inherited names. A temporary follows the
  /// edges of its instruction, so the point query resolves it.
  let collectChanges (g: IDiGraph<_, _>) frontier entry =
    let changes = Dictionary<_, Map<VarKind, VarPoint>>()
    let work = Queue<_>()
    for v in g.Vertices do
      changes[v] <- Map.empty
      for KeyValue(kind, _) in scanned[v] do
        if everUsed.Contains kind then work.Enqueue(v, kind) else ()
    while work.Count > 0 do
      let v, kind = work.Dequeue()
      let temp = VarKind.isTemporary kind
      let targets = if temp then g.GetSuccs v :> seq<_> else frontier v
      for succ in targets do
        if isInnerScopeVarKind succ kind || changes[succ].ContainsKey kind then
          ()
        else
          let def = if temp then readEntry g succ kind else entry succ kind
          changes[succ] <- Map.add kind def changes[succ]
          if not (scanned[succ].ContainsKey kind) then work.Enqueue(succ, kind)
          else ()
    changes

  let overlay defs changes =
    Map.fold (fun m k v -> Map.add k v m) defs changes

  /// Shares the dominator's persistent map. Temporary names are already
  /// supplied by collectChanges and must not cross instruction boundaries.
  let inheritMaps (tree: DominatorTree<_>) (changes: Dictionary<_, _>) =
    let ins = state.MutablePerVertexIncomingDefs
    let outs = state.MutablePerVertexOutgoingDefs
    let stripTemps defs changes =
      Map.fold (fun m k _ ->
        if VarKind.isTemporary k then Map.remove k m else m) defs changes
    let work = Stack<_>()
    for root in tree.Roots do work.Push(root, Map.empty)
    while work.Count > 0 do
      let v, inherited = work.Pop()
      let delta, locals = changes[v], scanned[v]
      ins[v] <- overlay inherited delta
      outs[v] <- overlay ins[v] locals
      let shared = stripTemps (stripTemps outs[v] delta) locals
      for child in tree.GetChildren v do work.Push(child, shared)

  /// Gives each unresolved frontier entry a provisional name. Once the
  /// dominator walk has filled the maps, every operand is available at
  /// its predecessor's exit without a backward search.
  let buildDominatedMaps g =
    let df = Dominance.CooperDominanceFrontier()
    let dom = Dominance.LengauerTarjanDominance.create g df
    let pending = Dictionary<VarKind, ResizeArray<_>>()
    let entry v kind =
      let id = key v kind
      if incoming.ContainsKey id then
        canonical id
      else
        recordCachedVar v id
        incoming[id] <- id
        match pending.TryGetValue kind with
        | true, joins -> joins.Add v
        | _ -> pending[kind] <- ResizeArray [ v ]
        id
    (* An inherited name depends on every edge along its path. *)
    for v in g.Vertices do predecessors g v |> ignore
    let changes = collectChanges g dom.DominanceFrontier entry
    inheritMaps dom.DominatorTree changes
    let read v kind =
      match Map.tryFind kind state.MutablePerVertexOutgoingDefs[v] with
      | Some def -> canonical def
      | None -> getFakeVarPoint kind
    let mutable collapsed = false
    for KeyValue(kind, joins) in pending do
      finishJoins read joins kind
      for v in joins do
        let id = key v kind
        if incoming[id] <> id then
          changes[v] <- Map.add kind (canonical id) changes[v]
          collapsed <- true
        else
          ()
    if collapsed then inheritMaps dom.DominatorTree changes else ()

  let buildBlockMaps (g: IDiGraph<_, _>) =
    let ins = state.MutablePerVertexIncomingDefs
    let outs = state.MutablePerVertexOutgoingDefs
    ins.Clear()
    outs.Clear()
    let reachable =
      Traversal.DFS.foldPreorderWithRoots g g.Roots (fun n _ -> n + 1) 0
    if reachable = g.VertexCount then
      buildDominatedMaps g
    else
      (* Unreachable predecessors have no dominance information. *)
      let succs v = g.GetSuccs v :> seq<_>
      let changes = collectChanges g succs (readEntry g)
      for v in g.Vertices do
        ins[v] <- changes[v]
        outs[v] <- overlay ins[v] scanned[v]

  /// Gathers reads across all blocks before selecting frontier queries,
  /// retaining any phi already requested by a point query.
  let materialize (g: IDiGraph<_, _>) =
    state.MutableUseDefMap.Clear()
    state.MutableDefUseMap.Clear()
    for KeyValue(v, phis) in state.MutablePhiInfos do
      for KeyValue(kind, operands) in phis do
        everUsed.Add kind |> ignore
        let site = key v kind
        for def in operands.Values do updateDefUseChain state site def
    for v in g.Vertices do scanBlock g v
    for kind in everUsed do
      match kind with
      | Global _ -> addGlobalDefs g kind
      | _ -> ()
    if state.NeedsBlockMaps then buildBlockMaps g else ()

  let resolve g v stmt (site: VarPoint) =
    let pp, kind = site.ProgramPoint, site.VarKind
    let cache =
      match uses.TryGetValue v with
      | true, cache ->
        cache
      | _ ->
        let cache = Dictionary()
        uses[v] <- cache
        cache
    match cache.TryGetValue site with
    | true, def ->
      true, def
    | _ ->
      match state.PiInfos.TryGetValue v with
      | true, pi when pp = v.VData.Internals.PPoint && pi.Defines kind ->
        let def = readEntry g v kind
        cache[site] <- def
        true, def
      | _ when isRead state site stmt ->
        let def = findDefBefore g v pp kind
        cache[site] <- def
        true, def
      | _ ->
        false, site

  let forget v =
    state.ForgetValues v
    scanned.Remove v |> ignore
    uses.Remove v |> ignore
    positions.Remove v |> ignore
    regDefs.Remove v |> ignore
    match memDefs.TryGetValue v with
    | true, idx -> countGlobals idx (-1)
    | _ -> ()
    memDefs.Remove v |> ignore
    match cachedVars.TryGetValue v with
    | true, ids ->
      for id in ids do
        incoming.Remove id |> ignore
        lastLocalDefs.Remove id |> ignore
      cachedVars.Remove v |> ignore
    | _ ->
      ()
    match state.MutablePhiInfos.TryGetValue v with
    | true, phis ->
      for kind in phis.Keys do state.RetireDefinition(key v kind)
      state.MutablePhiInfos.Remove v |> ignore
    | _ ->
      ()
    match preds.TryGetValue v with
    | true, ps ->
      for pred in ps do
        let vs = dependents[pred]
        vs.Remove v |> ignore
        if vs.Count = 0 then dependents.Remove pred |> ignore else ()
      preds.Remove v |> ignore
      entries.Remove v |> ignore
    | _ ->
      ()

  /// Invalidates what depends on the given blocks, as CFG recovery can add or
  /// remove predecessors after a query. It follows the old dependencies even
  /// where no phi was needed, so the next query recomputes affected
  /// definitions and values against the new CFG. A path can change a stack
  /// address, so it forgets every kind in the block.
  let invalidate roots =
    let work = Queue<_>()
    let seen = HashSet<_>()
    for v in roots do work.Enqueue v
    while work.Count > 0 do
      let v = work.Dequeue()
      if seen.Add v then
        match dependents.TryGetValue v with
        | true, vs -> for user in vs do work.Enqueue user
        | _ -> ()
      else
        ()
    for v in seen do forget v
    seen

  let retireRemoved removed =
    if state.SSAVarToVp.Count > 0 then
      let gone = HashSet<_>(removed: seq<_>)
      for vp in state.SSAVarToVp.Values do
        match state.StmtOfBBLs.TryGetValue vp.ProgramPoint with
        | true, (_, owner) when gone.Contains owner -> state.RetireDefinition vp
        | _ -> ()
    else
      ()
    for v in removed do
      forgetStackFacts state v
      state.RemoveStmtsOf v

  /// Notes the stack slots that the given block reads and the registers that
  /// it saves. Stack slots and call arguments use register queries, so a call
  /// summary can change without forcing the complete maps.
  let noteStackFacts v =
    let note = function
      | StackLocal off -> state.UsedStackOffsets.Add off |> ignore
      | _ -> ()
    for stmt, pp in state.GetStmtInfos v do
      iterReads note (tryGetMemoryVarKind state pp) stmt
      match stmt with
      | Store(Addr = addr; Value = value) ->
        noteRegisterSave state pp addr value
      | _ ->
        ()

  /// Finds the blocks whose lookups found no block that writes in a line of
  /// memory in which one of the given blocks, which have changed, now does.
  let collectNewlyDefinedGlobals (g: IDiGraph<_, _>) (affected: seq<_>) =
    let roots = ResizeArray()
    for v in affected do
      if g.Contains v && undefinedGlobals.Count > 0 then
        let idx = defIndexOf v (Global(8<rt>, 0UL)) (state.GetStmtInfos v)
        for KeyValue(kind, _) in idx do
          match undefinedGlobals.TryGetValue kind with
          | true, vs ->
            roots.AddRange vs
            undefinedGlobals.Remove kind |> ignore
          | _ ->
            ()
      else
        ()
    roots

  let refreshEntries (g: IDiGraph<_, _>) (removed: ResizeArray<_>) =
    let changed = ResizeArray<_>()
    for KeyValue(v, pi) in state.PiInfos do
      if not (g.Contains v) || tryPiEdge g v <> Some pi.Edge then
        pi.ForEachTarget(fun kind -> state.RetireDefinition(key v kind))
        state.PiInfos.Remove v |> ignore
        changed.Add v
        state.MarkVertexAsPending v
      else
        ()
    for v in state.PendingVertices do
      if g.Contains v then
        let hadPi = state.PiInfos.ContainsKey v
        if not hadPi then tryInstallPi g state v else ()
        let samePi = hadPi = state.PiInfos.ContainsKey v
        match preds.TryGetValue v with
        | true, ps when samePi && ps = g.GetPreds v ->
          ()
        | _ ->
          changed.Add v
      else
        ()
    let affected = invalidate (Seq.append removed changed)
    if removed.Count > 0 then retireRemoved removed else ()
    for v in state.PendingVertices do
      if g.Contains v then state.GetStmtInfos v |> ignore else ()
    state.ClearPendingVertices()
    if state.TracksCallClobbers then
      for v in affected do
        if g.Contains v then noteStackFacts v else ()
    else
      ()
    let undone = collectNewlyDefinedGlobals g affected
    if undone.Count > 0 then invalidate undone |> ignore else ()
    affected.Count > 0

  let updateBlocks (g: IDiGraph<_, CFGEdgeKind>) =
    let removed = ResizeArray()
    let rec collect () =
      match state.DequeueVertexForRemoval() with
      | true, v ->
        removed.Add v
        collect ()
      | _ ->
        ()
    collect ()
    refreshEntries g removed

  let query read (g: IDiGraph<_, _>) v kind =
    let def = read g v kind
    (* A first query can introduce a phi into previously exposed maps. *)
    let ready = state.NeedsBlockMaps && scanned.Count = g.VertexCount
    if ready && everUsed.Add kind then
      match kind with
      | Global _ -> addGlobalDefs g kind
      | _ -> ()
      buildBlockMaps g
    else
      ()
    def

  member _.Update(g: IDiGraph<_, CFGEdgeKind>) =
    let changed = state.HasVerticesToProcess && updateBlocks g
    if state.TracksCallClobbers then updateCallClobbers g state else ()
    let callsChanged = state.HasVerticesToProcess
    if callsChanged then
      invalidate state.PendingVertices |> ignore
      state.ClearPendingVertices()
    else
      ()
    if state.NeedsFullChains && (changed || callsChanged) then materialize g
    else ()

  member _.Incoming(g, v, kind) = query readEntry g v kind

  member _.Outgoing(g, v, kind) = query readExit g v kind

  member _.Materialize g = materialize g

  member _.Resolve(g, vp: VarPoint) =
    match state.StmtOfBBLs.TryGetValue vp.ProgramPoint with
    | true, (stmt, v) -> resolve g v stmt vp
    | _ -> false, vp

/// Starts the queries on the given state, which all use the same reaching
/// definitions, including requests to enumerate the complete maps, and keeps
/// them current once exposed.
let private startQueries (g: IDiGraph<_, _>) (state: State<_>) =
  let chains = DemandChains state
  let mutable graph = g
  let update current =
    graph <- current
    chains.Update current
  prepareDomains state
  state.Queries <-
    Some { Resolve = fun site -> chains.Resolve(graph, site)
           Incoming = fun v kind -> chains.Incoming(graph, v, kind)
           Outgoing = fun v kind -> chains.Outgoing(graph, v, kind)
           Update = update
           Expand = fun () -> chains.Materialize graph }
  update g

/// Computes the data flow incrementally.
[<CompiledName "Compute">]
let compute g (state: State<_>) =
  match state.Queries with
  | Some q -> q.Update g
  | None -> startQueries g state
  state
