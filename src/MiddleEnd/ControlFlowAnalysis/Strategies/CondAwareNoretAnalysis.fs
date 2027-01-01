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

namespace B2R2.MiddleEnd.ControlFlowAnalysis.Strategies

open System.Collections.Generic
open System.Runtime.InteropServices
open B2R2
open B2R2.ABI
open B2R2.BinIR
open B2R2.Collections
open B2R2.FrontEnd
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ConcEval
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.DataFlow
open type UntouchedValueDomain.UntouchedTag

module internal NoRetGuards =
  let ofTerms = function
    | [] -> NotNoRet
    | tests -> ConditionalNoRet(List.distinct tests |> List.sort)

  /// Order summaries by increasing sets of inputs on which we allow a
  /// return. NoRet is bottom and NotNoRet is top. UnknownNoRet is a
  /// sentinel for an absent judgment, so it contributes nothing to a join.
  ///
  /// A conditional summary stores a disjunction of sufficient no-return
  /// tests. Its order is reverse inclusion of the sets of atomic tests.
  /// For example, { A, B } <= { B } because dropping A admits more returns.
  /// Once a caller has recovered a return edge, a later summary must keep
  /// that return possible. Each strict conditional update thus removes at
  /// least one test from the finite set initially published.
  ///
  /// To rule out a return across two exits or two successive judgments,
  /// a test must suffice for both. The least upper bound in this domain
  /// keeps their common atoms, e.g. (A or B) join (B or C) gives B.
  /// For independent A and B, the exact no-return condition for their
  /// join would be A and B. We can only express disjunctions of individual
  /// tests. Keeping either test alone would wrongly exclude a possible
  /// return. With no shared test we therefore use the empty disjunction,
  /// NotNoRet, which allows a return without asserting that one occurs.
  let join a b =
    match a, b with
    | _ when a = b ->
      a
    | UnknownNoRet, _ ->
      b
    | _, UnknownNoRet ->
      a
    | NoRet, _ ->
      b
    | _, NoRet ->
      a
    | NotNoRet, _ | _, NotNoRet ->
      NotNoRet
    | ConditionalNoRet xs, ConditionalNoRet ys ->
      xs |> List.filter (fun t -> List.contains t ys) |> ofTerms

  let isRelaxation oldStatus status =
    oldStatus <> UnknownNoRet && oldStatus <> status
    && join oldStatus status = status

[<AutoOpen>]
module private CondAwareNoretAnalysisHelper =
  /// Represents the untouched value data flow of the IR, computed only once a
  /// judgment needs it. Typed as Lazy<_>, a parameter of this type let F#
  /// generalize its function over the subtypes of the state, and the generic
  /// closures that followed crashed the Native AOT compiler.
  type LazyIRState =
    Lazy<LowUIRSparseDataFlow.State<UntouchedValueDomain.Lattice>>

  /// Checks if the given value of an argument is what the given condition
  /// tells, so that the callee does not return.
  let isMet condition (value: BitVector) =
    match condition with
    | OnNonZero -> not value.IsZero
    | OnZero -> value.IsZero

  let isMetInRegister cond st rid =
    match (st: ConcState).TryGetReg rid with
    | Def bv -> isMet cond bv
    | _ -> false

  let tryGetStackPointer (hdl: BinHandle) (st: ConcState) =
    hdl.RegisterFactory.StackPointer
    |> Option.bind (fun rid ->
      match st.TryGetReg rid with
      | Def sp -> Some sp
      | _ -> None)

  let isMetOnStack cond (hdl: BinHandle) st (layout: StackArgLayout) =
    match tryGetStackPointer hdl st with
    | Some sp ->
      let p = sp + BitVector(layout.FirstOffset, sp.Length)
      let rt = RegType.fromByteWidth layout.SlotSize
      match Memory.read (p.ToUInt64()) hdl.ISA.Endian rt st.Memory with
      | Ok v -> isMet cond v
      | Error _ -> false
    | None ->
      false

  /// Checks if the argument at the given location is what the given condition
  /// tells in the state.
  let isMetAt cond hdl st loc =
    match loc with
    | ArgLocation.Reg rid -> isMetInRegister cond st rid
    | ArgLocation.Stack layout -> isMetOnStack cond hdl st layout
    | ArgLocation.RegPair _ -> false

  /// Checks if the given address, which the i-th statement of a block reads,
  /// may lie in the frame of the function, following the definitions in the
  /// block, which tryFindDef finds before a statement. What the block reads as
  /// it comes in is taken for an address in the frame only if it is the stack
  /// or the frame pointer.
  let rec mayLieInFrame (hdl: BinHandle) tryFindDef i addr =
    match addr with
    | LowUIR.Var(RegisterID = rid) ->
      match tryFindDef i addr with
      | Some(j, src) ->
        mayLieInFrame hdl tryFindDef j src
      | None ->
        hdl.RegisterFactory.IsStackPointer rid
        || hdl.RegisterFactory.IsFramePointer rid
    | LowUIR.BinOp(Left = l; Right = r) ->
      mayLieInFrame hdl tryFindDef i l || mayLieInFrame hdl tryFindDef i r
    | LowUIR.Num _ | LowUIR.Load _ ->
      false
    | _ ->
      true

  /// Finds the expression that makes the given one, which the i-th statement
  /// of a block reads, within the block: a number, a computation, or a load
  /// from outside the frame. Returns None if the block takes the value as it
  /// comes in, from its frame, or in another way that does not tell.
  let rec tryFindMaking hdl tryFindDef i e =
    match e with
    | LowUIR.Num _ ->
      Some e
    | LowUIR.Var _ | LowUIR.TempVar _ ->
      tryFindDef i e
      |> Option.bind (fun (j, src) -> tryFindMaking hdl tryFindDef j src)
    | LowUIR.Load(Addr = addr) when not (mayLieInFrame hdl tryFindDef i addr) ->
      Some e
    | LowUIR.Extract(Operand = e) | LowUIR.Cast(Operand = e) ->
      tryFindMaking hdl tryFindDef i e
    | LowUIR.BinOp(Right = LowUIR.Num(Value = n)) when not n.IsZero ->
      Some e
    | _ ->
      None

  /// Finds the statement before the i-th of the given ones that defines the
  /// given variable, along with its index and what it defines the variable as.
  let rec tryFindDefBefore (stmts: LowUIR.Stmt[]) i var =
    if i = 0 then
      None
    else
      match stmts[i - 1] with
      | LowUIR.Put(Dst = dst; Src = src) when dst = var -> Some(i - 1, src)
      | _ -> tryFindDefBefore stmts (i - 1) var

  /// Finds the expression that makes what the given register holds at the end
  /// of the given blocks, through which the control runs in turn, as
  /// tryFindMaking does.
  let tryFindMakingOf hdl (blks: IVertex<LowUIRBasicBlock>[]) rid =
    let reg = (hdl: BinHandle).RegisterFactory.GetRegVar(rid: RegisterID)
    let stmts =
      blks
      |> Array.collect (fun blk -> blk.VData.Internals.LiftedInstructions)
      |> Array.collect _.Stmts
    tryFindMaking hdl (tryFindDefBefore stmts) stmts.Length reg

  /// Checks if the given blocks make the argument at the given location of
  /// something that is not known to be zero, such as an address.
  let makesNoZero hdl blks loc =
    match loc with
    | ArgLocation.Reg rid ->
      match tryFindMakingOf hdl blks rid with
      | Some(LowUIR.Num(Value = n)) -> not n.IsZero
      | making -> Option.isSome making
    | _ ->
      false

  /// Locally analyzes the given basic blocks, through which the control runs
  /// in turn, and checks if the argument at the given location, which the call
  /// ending the last block passes, is what the given condition tells, whether
  /// the frame pointer holds zero or points to the stack. A frame pointer of
  /// zero alone would read what the binary holds near zero where the code reads
  /// a frame that it has not written, as SPARC does above the frame pointer,
  /// while what the blocks write to the frame and read back stays the same
  /// either way. Many a function aborts on a null pointer, but its callers
  /// mostly pass what is plainly no constant zero, which takes no evaluation.
  let passes hdl blks loc cond =
    not (cond = OnZero && makesNoZero hdl blks loc)
    && [ CFGEvaluator.evalBlocksFromScratch
         CFGEvaluator.evalBlocksWithFrameOnStack ]
       |> List.forall (fun eval -> isMetAt cond hdl (eval hdl blks) loc)

  /// Checks if every predecessor of the given caller, none of which may be a
  /// call it returns from, sets the argument at the given location, which the
  /// call ending the caller passes, to one that the given condition tells.
  let passesFromPreds hdl (g: IDiGraph<_, _>) caller loc cond =
    let preds = g.GetPreds caller
    not (Array.isEmpty preds)
    && preds |> Array.forall (fun (pred: IVertex<LowUIRBasicBlock>) ->
      not pred.VData.Internals.IsAbstract
      && passes hdl [| pred; caller |] loc cond)

  /// Represents what holds a value within the statements of a vertex: a
  /// register, or a temporary of the instruction that they belong to.
  [<RequireQualifiedAccess>]
  type Holder =
    | Reg of RegisterID
    | Temp of int

  let tryHolderOf e =
    match e with
    | LowUIR.Var(RegisterID = r) -> Some(Holder.Reg r)
    | LowUIR.TempVar(Index = i) -> Some(Holder.Temp i)
    | _ -> None

  /// Follows the given holder of a value back from the i-th of the given
  /// statements to what holds the value before the first one, through the
  /// copies that pass it on, unless a statement computes the value.
  let rec tryTraceCopy (stmts: LowUIR.Stmt[]) i holder =
    if i < 0 then
      Some holder
    else
      match stmts[i] with
      | LowUIR.Put(Dst = dst; Src = src) when tryHolderOf dst = Some holder ->
        tryHolderOf src |> Option.bind (tryTraceCopy stmts (i - 1))
      | _ ->
        tryTraceCopy stmts (i - 1) holder

  /// Follows the given holder of a value at the end of the given vertex back
  /// to what holds the value at its start, unless the vertex computes it.
  let tryTraceBack (v: IVertex<LowUIRBasicBlock>) holder =
    let stmts = v.VData.Internals.LiftedInstructions |> Array.collect _.Stmts
    tryTraceCopy stmts (stmts.Length - 1) holder

  /// Checks if the given holder holds a value that the given condition tells
  /// at the end of the given vertex, whatever the control brings into it.
  let isMetAtEnd cond hdl v holder =
    let st = CFGEvaluator.evalBlockWith hdl [||] v
    let value =
      match holder with
      | Holder.Reg r -> st.TryGetReg r
      | Holder.Temp i -> st.TryGetTmp i
    match value with
    | Def bv -> isMet cond bv
    | _ -> false

  /// Tells whether the given vertex starts past the first statement of an
  /// instruction, where only the conditional jumps within the instruction
  /// lead, so that no other code may come to enter it.
  let isWithinInstruction (v: IVertex<LowUIRBasicBlock>) =
    v.VData.Internals.PPoint.Position > 0

  /// Returns which way a conditional jump goes as the control takes an edge of
  /// the given kind, if the edge stands for one.
  let tryGetOutcome kind =
    match kind with
    | IntraCJmpTrueEdge | InterCJmpTrueEdge -> Some true
    | IntraCJmpFalseEdge | InterCJmpFalseEdge -> Some false
    | _ -> None

  /// Gets the condition of the conditional jump that ends the given vertex.
  let tryGetJumpCondition (v: IVertex<LowUIRBasicBlock>) =
    (Array.last v.VData.Internals.LiftedInstructions).Stmts
    |> Array.rev
    |> Array.tryPick (fun stmt ->
      match stmt with
      | LowUIR.CJmp(Cond = c) | LowUIR.InterCJmp(Cond = c) -> Some c
      | _ -> None)

  /// Checks if the conditional jump that ends the given vertex would not go the
  /// given way, were the value that the given holder holds at the end of the
  /// vertex zero: the value comes from a register that the vertex compares, as
  /// when a conditional move turns any value up to one into one.
  let isCutOnZero hdl u holder outcome =
    match tryTraceBack u holder, tryGetJumpCondition u with
    | Some(Holder.Reg r), Some cond ->
      let zero = BitVector.Zero((hdl: BinHandle).RegisterFactory.GetRegType r)
      let st = CFGEvaluator.evalBlockWith hdl [| r, zero |] u
      match SafeEvaluator.evalExpr st cond with
      | Ok(Def taken) -> taken.IsZero = outcome
      | _ -> false
    | _ ->
      false

  /// The most vertices that the paths to a call may cross back to find what
  /// sets the argument that the call passes.
  let [<Literal>] MaxPathLength = 16

  /// Checks if the value that the given holder holds at the end of the given
  /// vertex is what the given condition tells on every path to it, crossing
  /// back at most the given number of vertices. A path ends where a vertex
  /// computes the value, or, for a condition on a non-zero value, where a guard
  /// would turn a zero one away. Only the caller of the call that passes the
  /// value and the parts of an instruction past its conditional jumps let a
  /// path go further back, as no other code may come to enter the parts, while
  /// the caller is judged again once it gains a predecessor.
  let rec isMetOnPaths cond hdl g caller fuel v holder =
    match tryTraceBack v holder with
    | None ->
      isMetAtEnd cond hdl v holder
    | Some start when fuel > 0 && (v = caller || isWithinInstruction v) ->
      let edges = (g: IDiGraph<LowUIRBasicBlock, _>).GetPredEdges v
      not (Array.isEmpty edges)
      && edges |> Array.forall (isMetAcross cond hdl g caller (fuel - 1) start)
    | Some _ ->
      false

  and isMetAcross cond hdl g caller fuel holder (e: Edge<_, _>) =
    let u = e.First
    let isCut = isCutOnZero hdl u holder
    not u.VData.Internals.IsAbstract
    && (cond = OnNonZero && Option.exists isCut (tryGetOutcome e.Label)
        || isMetOnPaths cond hdl g caller fuel u holder)

  /// Checks if every path to the call ending the given caller sets the
  /// argument at the given location to one that the given condition tells, or
  /// passes a guard that a zero one would not pass, where the condition tells
  /// a non-zero one, such as the comparison that decides whether a conditional
  /// move turns the argument into one.
  let passesOnPaths hdl g caller loc cond =
    match loc with
    | ArgLocation.Reg rid ->
      isMetOnPaths cond hdl g caller MaxPathLength caller (Holder.Reg rid)
    | _ ->
      false

  [<return: Struct>]
  let (|Zero|_|) e =
    match e with
    | LowUIR.Num(Value = n) when n.IsZero -> ValueSome()
    | _ -> ValueNone

  /// Matches the difference that ARM computes to compare one operand with
  /// another, adding the complement of the other and one to the first, and
  /// gives the two operands.
  [<return: Struct>]
  let (|SubByComplement|_|) e =
    match e with
    | LowUIR.BinOp(Op = BinOpType.ADD
                   Left = LowUIR.BinOp(Op = BinOpType.ADD
                                       Left = e1
                                       Right = LowUIR.UnOp(Op = UnOpType.NOT
                                                           Operand = e2))
                   Right = LowUIR.Num(Value = n)) when n.IsOne ->
      ValueSome(e1, e2)
    | _ ->
      ValueNone

/// Represents a non-returning function identification strategy that can check
/// conditionally non-returning functions. We currently support only those
/// simple patterns that are handled by compilers, but we may have to extend
/// this as the compilers evolve.
type CondAwareNoretAnalysis([<Optional; DefaultParameterValue(true)>] strict) =
  /// Default value used for unknown non-returning status.
  let defaultStatus = if strict then NoRet else NotNoRet

  let tryGetValue (state: LowUIRSparseDataFlow.State<_>) v varKind =
    match state.TryGetIncomingDef(v, varKind) with
    | Some defVp -> state.GetAbsValue defVp |> Some
    | None -> None

  /// Checks if the binary fixes what the given register holds on entry to its
  /// functions, whoever calls them, as RISC-V does the zero register.
  let isFixedRegister hdl rid =
    (RegisterInitialValueProvider.create hdl).TryGetInitialValue rid
    |> Option.isSome

  /// Gets the location of the argument that the given register holds on
  /// entry. A callee preserves none of the registers it takes arguments in,
  /// whichever convention a compiler picks for a function of its own, and it
  /// takes none in a register whose value no caller chooses.
  let tryGetRegArgLocation (hdl: BinHandle) rid =
    let cc = hdl.Conventions.Calling
    if cc.IsCalleeSaved rid
       || hdl.RegisterFactory.IsStackPointer rid
       || isFixedRegister hdl rid
    then
      None
    else
      Some(ArgLocation.Reg rid)

  /// Gets the location of the argument that lies at the given offset from the
  /// stack pointer on entry, if the calling convention passes arguments there.
  let tryGetStackArgLocation (hdl: BinHandle) offset =
    match Array.tryLast hdl.Conventions.Calling.IntArgs with
    | Some(ArgLocation.Stack layout) when offset >= layout.FirstOffset ->
      Some(ArgLocation.Stack { layout with FirstOffset = offset })
    | _ ->
      None

  /// Gets the location of the argument that the function takes in the given
  /// variable of the IR-level data flow, whose stack offsets grow upward from
  /// the stack pointer on entry.
  let tryGetArgLocationFromIR hdl varKind =
    match varKind with
    | Regular rid -> tryGetRegArgLocation hdl rid
    | StackLocal offset -> tryGetStackArgLocation hdl offset
    | _ -> None

  let isStackPointer (hdl: BinHandle) dst =
    match dst with
    | LowUIR.Var(RegisterID = rid) -> hdl.RegisterFactory.IsStackPointer rid
    | _ -> false

  /// Gets the stack pointer on entry to the callee of the given abstract
  /// vertex, which the summary of the callee reads to adjust it.
  let tryGetCalleeEntrySP hdl (state: LowUIRSparseDataFlow.State<_>) absV =
    state.GetStmtInfos absV
    |> Array.tryPick (fun (stmt, pp) ->
      match stmt with
      | LowUIR.Put(Dst = dst) when isStackPointer hdl dst ->
        match state.EvaluateAddressExpr(pp, dst) with
        | AddressDomain.StackAddr sp -> Some sp
        | _ -> None
      | _ ->
        None)

  /// Finds the variable in which the caller of the given abstract vertex
  /// passes the callee its argument at the given location.
  let tryGetPassingVarFromIR hdl state absV loc =
    match loc with
    | ArgLocation.Reg rid ->
      Some(Regular rid)
    | ArgLocation.Stack layout ->
      tryGetCalleeEntrySP hdl state absV
      |> Option.map (fun sp ->
        let offset = LowUIRAddress.toFrameOffset sp
        StackLocal(offset + layout.FirstOffset))
    | ArgLocation.RegPair _ ->
      None

  /// Finds where the caller of the given abstract vertex takes the argument
  /// that it passes the callee at the given location, if it passes on one of
  /// its own arguments untouched.
  let tryGetConnectedArgumentFromIRCFG hdl state absV loc =
    tryGetPassingVarFromIR hdl state absV loc
    |> Option.bind (fun varKind ->
      match tryGetValue state absV varKind with
      | Some(UntouchedValueDomain.Untouched(RegisterTag origin)) ->
        tryGetArgLocationFromIR hdl origin
      | Some _ ->
        None
      | None ->
        (* With no definition reaching the callee, the caller passes on what
           it took in the same variable. *)
        tryGetArgLocationFromIR hdl varKind)

  /// Collects the abstract vertices of the calls to conditionally
  /// non-returning functions, each with the location of the argument that
  /// decides whether its callee returns, and with the condition on it.
  let collectCondNoRetCallees (ctx: CFGBuildingContext<_, _>) =
    ctx.IntraCallTable.Callees
    |> Seq.fold (fun acc (KeyValue(cs, calleeKind)) ->
      match calleeKind with
      | RegularCallee callee ->
        if ctx.FunctionAddress = callee then acc
        else ProgramPoint(cs, callee, 0) :: acc
      | IndirectCallees callees ->
        Set.fold (fun acc c -> ProgramPoint(cs, c, 0) :: acc) acc callees
      | _ ->
        acc) []
    |> List.choose (fun pp ->
      let absV = ctx.Vertices[pp]
      match absV.VData.Internals.AbstractContent.ReturningStatus with
      | ConditionalNoRet tests -> Some(pp, absV, tests)
      | _ -> None)

  /// Translate each callee test to the caller argument passed at this
  /// call. Compute and cache the list only when the call matters.
  let connectArguments ctx tryConnect =
    let callerLocs = Dictionary()
    for pp, absV, tests in collectCondNoRetCallees ctx do
      callerLocs[absV] <-
        lazy
          (tests
           |> List.choose (fun (loc, cond) ->
             tryConnect pp absV loc cond |> Option.map (fun arg -> arg, cond)))
    fun absV ->
      match callerLocs.TryGetValue absV with
      | true, callerLoc -> callerLoc.Value
      | false, _ -> []

  let getLazyIRState g (uva: Lazy<UntouchedValueAnalysis>) =
    lazy ((uva.Value :> IDataFlowComputable<_, _, _>).Compute g |> ignore
          uva.Value.State)

  /// Finds the statement before the i-th of the given ones that defines the
  /// given variable, along with its index and what it defines the variable as.
  let rec tryFindLocalDef (stmts: (LowUIR.Stmt * ProgramPoint)[]) i var =
    if i = 0 then
      None
    else
      match fst stmts[i - 1] with
      | LowUIR.Put(Dst = dst; Src = src) when dst = var -> Some(i - 1, src)
      | _ -> tryFindLocalDef stmts (i - 1) var

  /// Checks if the block that ends in the call of the given abstract vertex
  /// makes the argument in the given register.
  let isMadeByCaller (ctx: CFGBuildingContext<_, _>) absV rid =
    ctx.CFG.GetPreds absV
    |> Array.forall (fun caller ->
      tryFindMakingOf ctx.BinHandle [| caller |] rid |> Option.isSome)

  /// Checks if the given vertex is the first block of the function, which the
  /// control enters only as the function is called.
  let isFirstBlock (ctx: CFGBuildingContext<_, _>) v =
    (v: IVertex<LowUIRBasicBlock>).VData.Internals.BlockAddress
      = ctx.FunctionAddress
    && Array.isEmpty (ctx.CFG.GetPreds v)

  /// Finds the argument of the function that its first block hands to the
  /// callee of the given abstract vertex in the given register, if the block
  /// ends in the call.
  let tryFindHandedOnFirst (ctx: CFGBuildingContext<_, _>) absV rid =
    match ctx.CFG.GetPreds absV with
    | [| caller |] when isFirstBlock ctx caller ->
      match tryTraceBack caller (Holder.Reg rid) with
      | Some(Holder.Reg origin) -> tryGetRegArgLocation ctx.BinHandle origin
      | _ -> None
    | _ ->
      None

  /// Connects arguments as connectArguments does, computing the data flow only
  /// for a call whose own block does not tell what it passes. A callee that
  /// does not return on zero is not worth even that: many a function aborts on
  /// a null pointer, while hardly any of its callers gets a constant one, so
  /// what matters is a mere wrapper, whose first block tells.
  let connectArgumentsInIRCFG ctx (state: LazyIRState) =
    let hdl = (ctx: CFGBuildingContext<_, _>).BinHandle
    connectArguments ctx (fun _ absV loc cond ->
      match loc, cond with
      | ArgLocation.Reg rid, OnZero ->
        tryFindHandedOnFirst ctx absV rid
      | _, OnZero ->
        None
      | ArgLocation.Reg rid, _ when isMadeByCaller ctx absV rid ->
        None
      | _ ->
        tryGetConnectedArgumentFromIRCFG hdl state.Value absV loc)

  let findSSAVertexByAddr (ssa: SSACFG) addr =
    ssa.FindVertexBy(fun v ->
      if v.VData.Internals.IsAbstract then false
      else v.VData.Internals.Range.IsIncluding addr)

  let tryGetFrameDistance (ctx: CFGBuildingContext<_, _>) callSite =
    match ctx.IntraCallTable.TryGetFrameDistance callSite with
    | true, dist -> Some dist
    | false, _ -> None

  /// Finds the variable in which the caller passes the callee its argument at
  /// the given location, where the frame of the callee lies at the given
  /// distance below the stack pointer of the caller on entry.
  let tryGetPassingVarFromSSA (hdl: BinHandle) frameDist loc =
    match loc, frameDist with
    | ArgLocation.Reg rid, _ ->
      let rt = hdl.RegisterFactory.GetRegType rid
      let name = hdl.RegisterFactory.GetRegisterName rid
      Some(SSA.RegVar(rt, rid, name))
    | ArgLocation.Stack layout, Some dist ->
      let rt = RegType.fromByteWidth layout.SlotSize
      Some(SSA.StackVar(rt, dist - layout.FirstOffset))
    | _ ->
      None

  /// Gets the location of the argument that the function takes in the given
  /// variable of the SSA-level data flow, whose stack offsets grow downward
  /// from the stack pointer on entry.
  let tryGetArgLocationFromSSA hdl varKind =
    match varKind with
    | Regular rid -> tryGetRegArgLocation hdl rid
    | StackLocal offset -> tryGetStackArgLocation hdl (-offset)
    | _ -> None

  let tryGetConnectedArgumentFromSSACFG ctx (ssa: SSACFG) dom state pp loc =
    let callSite = (pp: ProgramPoint).CallSite |> Option.get
    let callerSSAV = findSSAVertexByAddr ssa callSite.CallSiteAddress
    let absSSAV = ssa.GetSuccs callerSSAV |> Seq.exactlyOne
    let hdl = (ctx: CFGBuildingContext<_, _>).BinHandle
    let frameDist = tryGetFrameDistance ctx callSite
    tryGetPassingVarFromSSA hdl frameDist loc
    |> Option.bind (fun varKind ->
      match SSACFG.findReachingDef dom absSSAV varKind with
      | Some(SSA.Def(var, _))
      | Some(SSA.Phi(var, _)) ->
        match (state: SSASparseDataFlow.State<_>).GetRegValue var with
        | UntouchedValueDomain.Untouched(RegisterTag origin) ->
          tryGetArgLocationFromSSA hdl origin
        | _ ->
          None
      | Some _ ->
        None
      | None ->
        (* With no definition reaching the callee, the caller passes on what
           it took in the same variable. *)
        tryGetArgLocationFromSSA hdl (VarKind.ofSSAVarKind varKind))

  let getLazySSAState g (uva: SSAUntouchedValueAnalysis) =
    lazy ((uva :> IDataFlowComputable<_, _, _>).Compute g |> ignore
          uva.State)

  let connectArgumentsInSSACFG ctx ssaCFG dom =
    let hdl = (ctx: CFGBuildingContext<_, _>).BinHandle
    let state = SSAUntouchedValueAnalysis hdl |> getLazySSAState ssaCFG
    connectArguments ctx (fun pp _ loc _ ->
      tryGetConnectedArgumentFromSSACFG ctx ssaCFG dom state.Value pp loc)

  /// Any test from a dominating call, or from the call that the exit itself
  /// stands for, can rule out this exit.
  let collectDominatingTests (dom: IForwardDominance<_>) getCallerTests v =
    dom.Dominators v
    |> Seq.collect getCallerTests
    |> Seq.toList

  let isTailCall (g: IDiGraph<_, _>) v =
    g.GetPredEdges v |> Array.exists (fun e -> e.Label = TailCallEdge)

  /// Judges whether the function returns through the given abstract vertex,
  /// which exits the function by calling a conditionally non-returning one
  /// that takes the argument deciding it at the given location. A call exits
  /// only once it is found to pass an argument that the given condition tells,
  /// but a tail call returns for the function itself, which judgeReturn judges,
  /// unless it passes such an argument, too.
  let judgeConditionalExit ctx judgeReturn v tests =
    let g = (ctx: CFGBuildingContext<_, _>).CFG
    if isTailCall g v then
      let caller = g.GetPreds v |> Seq.exactlyOne
      let blocks (loc, cond) = passes ctx.BinHandle [| caller |] loc cond
      if List.exists blocks tests then NoRet else judgeReturn v
    else
      NoRet

  /// Gets the returning status of the callee that the given abstract vertex
  /// stands for. The recovery reads a table of functions only as far as its
  /// entries lead to functions that it knows, so a jump through such a table
  /// may well call another function, which returns, whatever this one does.
  let getCalleeStatus (ctx: CFGBuildingContext<_, _>) v =
    let blk = (v: IVertex<LowUIRBasicBlock>).VData.Internals
    let isCalledFrom (jmptbl: JmpTableInfo) =
      blk.PPoint.CallSite = Some(LeafCallSite jmptbl.InsAddr)
    let isThroughTable =
      ctx.JumpTables.Values
      |> Seq.exists (fun tbl -> tbl.IsFunctionPointerTable && isCalledFrom tbl)
    if isThroughTable then NotNoRet
    else blk.AbstractContent.ReturningStatus

  /// Checks if the given abstract vertex stands for the callee of a call that
  /// never returns to the function, although the callee may return, as the
  /// code after the call lies past the frame of the call.
  let leavesFrame (ctx: CFGBuildingContext<_, _>) v =
    ctx.CFG.GetPreds v
    |> Array.exists (fun (caller: IVertex<LowUIRBasicBlock>) ->
      let ins = caller.VData.Internals.LastInstruction
      ReturnAddress.leavesFrame ctx.BinHandle ins)

  /// Judges whether the function returns through the given exit vertex,
  /// leaving to judgeReturn an exit through which it returns unless one of its
  /// arguments keeps it from there.
  let judgeExit ctx judgeReturn (v: IVertex<_>) =
    let vData = v.VData :> ILowUIRBasicBlock
    if not vData.IsAbstract then
      if (ctx: CFGBuildingContext<_, _>).Returns vData then
        if ExitEvaluation.returnsToCaller ctx v then judgeReturn v
        else NoRet
      elif vData.LastInstruction.IsIndirectBranch then
        NotNoRet
      else
        UnknownNoRet
    else
      match getCalleeStatus ctx v with
      | ConditionalNoRet tests ->
        judgeConditionalExit ctx judgeReturn v tests
      | NotNoRet when leavesFrame ctx v ->
        NoRet
      | NotNoRet ->
        judgeReturn v
      | status ->
        status

  /// Joins the statuses that the given judge finds for the given exits, until
  /// the function turns out to return.
  let rec joinExits judge status exits =
    match exits with
    | v :: rest when status <> NotNoRet ->
      joinExits judge (NoRetGuards.join status (judge v)) rest
    | _ ->
      status

  /// Gets the condition of the conditional jump that ends the given vertex,
  /// whether it jumps out of its instruction or within it, along with the
  /// statements of the vertex, which tell what it reads.
  let tryGetCondition (state: LowUIRSparseDataFlow.State<_>) v =
    if (v: IVertex<LowUIRBasicBlock>).VData.Internals.IsAbstract then
      None
    else
      let stmts = state.GetStmtInfos v
      match fst stmts[stmts.Length - 1] with
      | LowUIR.InterCJmp(Cond = c; TrueTarget = t; FalseTarget = f)
      | LowUIR.CJmp(Cond = c; TrueTarget = t; FalseTarget = f) when t <> f ->
        Some(stmts, c)
      | _ ->
        None

  /// Checks if the given expression, which the i-th of the given statements
  /// reads, is zero, following the definitions in the block. What the block
  /// reads as it comes in is zero if the given function finds it so at the
  /// read, as the data flow finds the zero register of MIPS.
  let rec isZeroAt isKnownZero stmts i e =
    match e with
    | Zero ->
      true
    | LowUIR.Var _ | LowUIR.TempVar _ ->
      match tryFindLocalDef stmts i e with
      | Some(j, src) -> isZeroAt isKnownZero stmts j src
      | None -> isKnownZero (snd stmts[i]) e
    | _ ->
      false

  /// Checks if the given expression is a code that is never zero: a non-zero
  /// number, or a choice between such codes.
  let rec isNonZeroCode e =
    match e with
    | LowUIR.Num(Value = n) ->
      not n.IsZero
    | LowUIR.Ite(TrueExpr = t; FalseExpr = f) ->
      isNonZeroCode t && isNonZeroCode f
    | _ ->
      false

  /// Matches a comparison of the given kind between two operands, one of
  /// which the given function finds zero, and gives the other.
  [<return: Struct>]
  let (|ComparisonWithZero|_|) isZero op e =
    match e with
    | LowUIR.RelOp(Op = o; Left = l; Right = r) when o = op ->
      if isZero r then ValueSome l
      elif isZero l then ValueSome r
      else ValueNone
    | _ ->
      ValueNone

  /// Finds what the given expression, which the i-th of the given statements
  /// of a block reads, tests against zero: a register or memory read, along
  /// with the program point at which it is read, and whether the expression
  /// is non-zero exactly when the read is zero. Only those tests that tell
  /// zero from any other value count, and the definitions in the block are
  /// followed. The given function tells whether what the block reads as it
  /// comes in is zero. A read of memory outside the frame of the function does
  /// not count, as no argument lies there.
  let rec tryFindZeroTest hdl isKnownZero stmts i e =
    let find = tryFindZeroTest hdl isKnownZero stmts i
    let isZero = isZeroAt isKnownZero stmts i
    let negate = Option.map (fun (read, pp, onZero) -> read, pp, not onZero)
    match e with
    | LowUIR.Var _ | LowUIR.TempVar _ ->
      match tryFindLocalDef stmts i e with
      | Some(j, src) -> tryFindZeroTest hdl isKnownZero stmts j src
      | None -> Some(e, snd stmts[i], false)
    | LowUIR.Load(Addr = addr) ->
      if mayLieInFrame hdl (tryFindLocalDef stmts) i addr then
        Some(e, snd stmts[i], false)
      else
        None
    | ComparisonWithZero isZero RelOpType.EQ e ->
      find e |> negate
    | ComparisonWithZero isZero RelOpType.NEQ e ->
      find e
    | LowUIR.UnOp(Op = UnOpType.NOT; Operand = e)
      when LowUIR.Expr.typeOf e = 1<rt> ->
      find e |> negate
    (* SPARC branches where a flag is one by comparing the flag with one, which
       tells what the flag itself does. *)
    | LowUIR.RelOp(Op = RelOpType.EQ; Left = e; Right = LowUIR.Num(Value = n))
      when LowUIR.Expr.typeOf e = 1<rt> && n.IsOne ->
      find e
    (* Thumb tells CBNZ from CBZ by xoring the test of the register with one
       rather than zero. *)
    | LowUIR.BinOp(Op = BinOpType.XOR; Left = LowUIR.Num(Value = n); Right = e)
    | LowUIR.BinOp(Op = BinOpType.XOR; Left = e; Right = LowUIR.Num(Value = n))
      when LowUIR.Expr.typeOf e = 1<rt> ->
      if n.IsZero then find e else find e |> negate
    | LowUIR.BinOp(Op = (BinOpType.AND | BinOpType.OR); Left = e1; Right = e2)
      when e1 = e2 ->
      find e1
    (* S390 sets its condition code to zero exactly where the comparison that
       it makes finds equality, and to a non-zero code otherwise. *)
    | LowUIR.Ite(Cond = c; TrueExpr = z; FalseExpr = code)
      when isZero z && isNonZeroCode code ->
      find c |> negate
    | LowUIR.BinOp(Op = BinOpType.SUB; Left = e; Right = z) when isZero z ->
      find e
    (* ARM subtracts zero to compare with it by adding its complement and one,
       which leaves what it compares. *)
    | SubByComplement(e, z) when isZero z ->
      find e
    (* The low part of a register holds an argument narrower than the
       register, such as an int in RDI, which is what a test of it tells. *)
    | LowUIR.Extract(Operand = e; StartPos = 0)
    | LowUIR.Cast(Kind = (CastKind.ZeroExt | CastKind.SignExt); Operand = e) ->
      find e
    | _ ->
      None

  /// Checks if the callee that the given vertex stands for, if it does so,
  /// leaves the given register undefined, such as one that it returns in.
  let isLeftByCallee reg (v: IVertex<LowUIRBasicBlock>) =
    let blk = v.VData.Internals
    blk.IsAbstract
    && blk.AbstractContent.Rundown |> Array.exists (fun stmt ->
      match stmt with
      | LowUIR.Put(Dst = dst; Src = LowUIR.Undefined _) -> dst = reg
      | _ -> false)

  /// Checks if the given condition, which ends the given vertex, tests what
  /// the call right before the vertex leaves in a register against zero, which
  /// is no argument.
  let testsCallResult (ctx: CFGBuildingContext<_, _>) v (stmts, cond) =
    let isKnownZero _ _ = false
    let i = Array.length stmts - 1
    match tryFindZeroTest ctx.BinHandle isKnownZero stmts i cond with
    | Some(LowUIR.Var _ as reg, _, _) ->
      let preds = ctx.CFG.GetPreds v
      not (Array.isEmpty preds) && Array.forall (isLeftByCallee reg) preds
    | _ ->
      false

  /// Gets the location of the argument that the given read at the given
  /// program point gets untouched since the entry.
  let tryGetUntouchedArgument hdl state pp read =
    match (state: LowUIRSparseDataFlow.State<_>).Scheme.EvalExpr(pp, read) with
    | UntouchedValueDomain.Untouched(RegisterTag origin) ->
      tryGetArgLocationFromIR hdl origin
    | _ ->
      None

  /// Finds the definition that alone reaches the given read of a variable at
  /// the given program point from another block, as the statements of that
  /// block, the index of the definition among them, and what it defines the
  /// variable as. Where several definitions meet, a phi defines the variable
  /// at the start of its block, where no statement defines anything.
  let tryFindOuterDef (state: LowUIRSparseDataFlow.State<_>) pp read =
    let vp = { ProgramPoint = pp; VarKind = VarKind.ofIRExpr read }
    match state.TryFindReachingDef vp with
    | Some defVp ->
      match state.StmtOfBBLs.TryGetValue defVp.ProgramPoint with
      | true, (LowUIR.Put(Src = src), v) ->
        let stmts = state.GetStmtInfos v
        let i = stmts |> Array.findIndex (fun (_, p) -> p = defVp.ProgramPoint)
        Some(stmts, i, src)
      | _ ->
        None
    | None ->
      None

  /// Checks if the data flow of the given state finds the given expression
  /// zero at the given program point, as it finds the zero register of MIPS.
  let isKnownZero (state: LowUIRSparseDataFlow.State<_>) pp e =
    match state.EvaluateAddressExpr(pp, e) with
    | AddressDomain.Const bv -> bv.IsZero
    | _ -> false

  /// Traces the given test of a read at a program point back to the argument
  /// that the function gets untouched, through the definitions that reach the
  /// read from other blocks, as when a conditional instruction of ARM parts a
  /// comparison from the instruction that reads its flag. Gives the argument
  /// along with whether the test holds exactly when the argument is zero.
  let rec tryTraceZeroTest hdl state (read, pp, onZero) =
    match tryGetUntouchedArgument hdl state pp read, read with
    | Some loc, _ ->
      Some(loc, onZero)
    | None, (LowUIR.Var _ | LowUIR.TempVar _) ->
      tryFindOuterDef state pp read
      |> Option.bind (fun (stmts, i, src) ->
        tryFindZeroTest hdl (isKnownZero state) stmts i src)
      |> Option.bind (fun (read, pp, onDefZero) ->
        tryTraceZeroTest hdl state (read, pp, onZero <> onDefZero))
    | None, _ ->
      None

  /// Finds the argument that the given guard tests against zero, along with
  /// the condition on it that the guard lets no path through on. The data flow,
  /// which tells what the guard compares with zero and whether that is one, is
  /// computed only once the guard may compare something with zero.
  let tryGetConditionOnGuard hdl (state: LazyIRState) ((stmts, cond), outcome) =
    let isZero pp e = isKnownZero state.Value pp e
    tryFindZeroTest hdl isZero stmts (Array.length stmts - 1) cond
    |> Option.bind (tryTraceZeroTest hdl state.Value)
    |> Option.map (fun (loc, onZero) ->
      if onZero = outcome then loc, OnNonZero else loc, OnZero)

  /// Gets the condition that ends the given vertex, as tryGetCondition does,
  /// unless it tests what a call leaves, which is no argument.
  let tryGetOwnCondition ctx (uva: Lazy<UntouchedValueAnalysis>) v =
    tryGetCondition uva.Value.State v
    |> Option.filter (testsCallResult ctx v >> not)

  /// Checks if the given guard may test an argument against zero, as far as
  /// the block that it ends tells, whether what the block reads as it comes in
  /// is zero or not.
  let mayTestArgument hdl ((stmts, cond), _) =
    let i = Array.length stmts - 1
    [ false; true ]
    |> List.exists (fun isZero ->
      tryFindZeroTest hdl (fun _ _ -> isZero) stmts i cond |> Option.isSome)

  /// Checks if a guard that every path to the given vertex passes, or each of
  /// those on the edges into the vertex, may test an argument against zero.
  let mayHangOnArgument ctx uva dom v =
    let g = (ctx: CFGBuildingContext<_, _>).CFG
    let mayTest = mayTestArgument ctx.BinHandle
    let tryGetCond = tryGetOwnCondition ctx uva
    Guard.collectDominating tryGetCond g dom v |> List.exists mayTest
    || Guard.collect tryGetCond g v
       |> List.forall (snd >> Option.exists mayTest)

  /// Finds the argument and the condition on it that the guards on the edges
  /// into the given vertex all let no path through on, as where a compiler
  /// joins the ways that each find a status zero into one return.
  let tryFindConditionOnEveryEdge hdl tryGetCondition state g v =
    let conds =
      Guard.collect tryGetCondition g v
      |> List.map (snd >> Option.bind (tryGetConditionOnGuard hdl state))
    match conds with
    | Some cond :: rest when List.forall ((=) (Some cond)) rest -> Some cond
    | _ -> None

  /// Each dominating guard independently rules out reaching this return.
  let collectGuardTests ctx uva state dom v =
    let g = (ctx: CFGBuildingContext<_, _>).CFG
    let tryGetCond = tryGetOwnCondition ctx uva
    let conds =
      Guard.collectDominating tryGetCond g dom v
      |> Seq.choose (tryGetConditionOnGuard ctx.BinHandle state)
      |> Seq.toList
    match tryFindConditionOnEveryEdge ctx.BinHandle tryGetCond state g v with
    | Some test -> test :: conds
    | None -> conds

  /// Judges the returns of the function, each given with the tests that the
  /// calls on the way to it tell, and joins what it finds with the status that
  /// the other exits tell. A return that only some argument reaches, as the
  /// guards on the way tell, keeps the function from returning on any other
  /// only if another exit never returns, or does not on some argument, and only
  /// if every other return hangs on an argument, too, so the data flow that
  /// tells it waits until both seem so. The calls and the guards each keep the
  /// function from a return on their own, so both count: if a call were enough
  /// to leave out the guards, the function would seem to return in more cases
  /// while its callee returns in fewer, as far as the recovery knows yet, and
  /// what its callers learn would hang on when the recovery asked.
  let judgeReturns ctx uva state dom status returns =
    let hangsOnCall (_, callTests) = not (List.isEmpty callTests)
    let mayHang (v, callTests) =
      hangsOnCall (v, callTests) || mayHangOnArgument ctx uva dom v
    let readsGuards =
      (status = NoRet || List.exists hangsOnCall returns)
      && List.forall mayHang returns
    let judge (v, callTests) =
      if readsGuards then
        NoRetGuards.ofTerms (callTests @ collectGuardTests ctx uva state dom v)
      else
        NoRetGuards.ofTerms callTests
    joinExits judge status returns

  let analyze (ctx: CFGBuildingContext<_, _>) uva state getCallerTests =
    let df = Dominance.CooperDominanceFrontier()
    let dom = Dominance.LengauerTarjanDominance.create ctx.CFG df
    let returns = List()
    let deferReturn v =
      returns.Add v
      UnknownNoRet
    let exits = LowUIRCFG.findOwnExits ctx.CFG |> List.ofArray
    match joinExits (judgeExit ctx deferReturn) UnknownNoRet exits with
    | NotNoRet ->
      NotNoRet
    | status ->
      returns
      |> Seq.map (fun v -> v, collectDominatingTests dom getCallerTests v)
      |> Seq.toList
      |> judgeReturns ctx uva state dom status

  (* Non-returning function identification for IR-based CFG. *)
  interface ICFGAnalysis<unit -> unit> with
    member _.Unwrap env =
      let ctx = env.Context
      fun () ->
        let uva = lazy ctx.UVA
        let state = getLazyIRState ctx.CFG uva
        let getCallerTests = connectArgumentsInIRCFG ctx state
        match analyze ctx uva state getCallerTests with
        | UnknownNoRet -> ctx.NonReturningStatus <- defaultStatus
        | status -> ctx.NonReturningStatus <- status
#if CFGDEBUG
        dbglog ctx.ThreadID (nameof CondAwareNoretAnalysis)
        <| $"{ctx.FunctionAddress:x}: {ctx.NonReturningStatus}"
#endif

  (* Non-returning function identification for SSA-based CFG. *)
  interface ICFGAnalysis<SSACFGWithDominance -> unit> with
    member _.Unwrap env =
      let ctx = env.Context
      fun (r: SSACFGWithDominance) ->
        let uva =
          lazy
            let vs, entry = ctx.CFG.Vertices, ctx.FunctionAddress
            let a = UntouchedValueAnalysis(ctx.BinHandle, vs, entry)
            a.State.TracksCallClobbers <- ctx.ForgetsWrittenSlots
            a
        let state = getLazyIRState ctx.CFG uva
        let getCallerTests = connectArgumentsInSSACFG ctx r.Graph r.Dominance
        match analyze ctx uva state getCallerTests with
        | UnknownNoRet -> ctx.NonReturningStatus <- defaultStatus
        | status -> ctx.NonReturningStatus <- status
#if CFGDEBUG
        dbglog ctx.ThreadID (nameof CondAwareNoretAnalysis)
        <| $"{ctx.FunctionAddress:x}: {ctx.NonReturningStatus} (w/ SSA)"
#endif

/// Provides the checks of CondAwareNoretAnalysis on the arguments that a call
/// passes, which the CFG recovery also makes on its own.
module CondAwareNoretAnalysis =
  /// Checks if the call ending the given caller in the given CFG passes an
  /// argument at the given location that the given condition tells, on which
  /// its callee does not return, however the control reaches it. A caller that
  /// sets no argument of its own leaves it to its predecessors, as when a
  /// compiler merges the calls of several paths into one, or to a guard that
  /// no other argument would pass, so the answer holds only while no other
  /// predecessor joins them.
  let neverReturns hdl g caller loc cond =
    CondAwareNoretAnalysisHelper.passes hdl [| caller |] loc cond
    || CondAwareNoretAnalysisHelper.passesFromPreds hdl g caller loc cond
    || CondAwareNoretAnalysisHelper.passesOnPaths hdl g caller loc cond
