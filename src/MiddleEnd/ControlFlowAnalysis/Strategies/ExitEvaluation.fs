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
open B2R2
open B2R2.BinIR
open B2R2.BinIR.LowUIR
open B2R2.Collections
open B2R2.FrontEnd
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ConcEval
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis

/// Provides what a function leaves as it returns, for a function whose return
/// moves the stack pointer by what its caller passes, so that the block of the
/// return alone cannot tell where the return goes: _chkstk of MSVC takes the
/// amount in EAX, and __SEH_prolog4 takes it on the stack. The paths to such a
/// return are evaluated in terms of what the function reads as it is entered,
/// which tells whether the return goes back to the caller after all, and what
/// the function leaves in its stack pointer and in the registers its callers
/// keep.
[<RequireQualifiedAccess>]
module internal ExitEvaluation =
  /// Bounds the number of vertices of a function whose paths are evaluated,
  /// as the functions that need it are small helpers.
  let [<Literal>] private MaxVertices = 32

  /// Bounds the number of blocks that the paths to one return run through.
  let [<Literal>] private MaxSteps = 256

  /// Represents a value that the function reads as it is entered.
  type private EntryValue =
    /// The register as the function is entered.
    | EntryReg of RegisterID
    /// The word that the stack holds the given number of bytes above where the
    /// stack pointer points as the function is entered: the return address at
    /// zero, and the arguments above it.
    | EntrySlot of int64
    /// The stack pointer as the function is entered, moved by the given number
    /// of bytes and rounded down by the given mask, as a function does that
    /// keeps on the stack what needs a larger alignment than its callers give.
    | AlignedStack of Offset: int64 * Mask: int64

  /// Represents a value as a sum of entry values, each times a coefficient,
  /// and a constant, in the arithmetic of the width of the value, or a value
  /// that no such sum is known to give.
  type private LinearValue =
    | Linear of Terms: Map<EntryValue, int64> * Offset: int64
    | Unknown

  /// Represents what a path has computed so far.
  type private State =
    { Regs: Map<RegisterID, LinearValue>
      Temps: Map<int, LinearValue>
      /// The stores of the path, the latest first, each with its address,
      /// value, and size in bytes.
      Stores: (LinearValue * LinearValue * int) list
      /// Whether the path may have stored anywhere at all.
      Havoc: bool
      /// Where the last jump of the path goes.
      Target: LinearValue }

  /// Represents what the evaluation of one function reads.
  type private Env =
    { Hdl: BinHandle
      SP: RegisterID
      WordBytes: int
      /// Whether a store to an address that the evaluation does not know is
      /// taken to spare the frame.
      SparesFrame: bool }

  /// Represents what a function leaves as it returns through its exits.
  type private ExitState =
    { /// Whether every path to the exits returns to the caller.
      Returns: bool
      StackPointer: LinearValue
      /// What the registers that callers keep hold.
      Saved: (RegisterID * LinearValue) list }

  /// Checks if the return instruction that ends the given vertex reads the
  /// register with the given ID.
  let private returnReads rid (v: IVertex<LowUIRBasicBlock>) =
    let rset = RegisterSet()
    let exprsReadBy stmt =
      match stmt with
      | Put(Src = e) | InterJmp(Target = e) -> [| e |]
      | Store(Addr = addr; Value = value) -> [| addr; value |]
      | _ -> [||]
    (Array.last v.VData.Internals.LiftedInstructions).Stmts
    |> Array.collect exprsReadBy
    |> Array.iter (AST.updateRegsUses rset)
    rset.Contains(int rid)

  /// Checks if the given exit vertex has a corrupted stack pointer value before
  /// executing the return instruction, which reads it when it pops the return
  /// address. This means that the block alone cannot decide whether the return
  /// instruction will jump to the caller or not. A return through a link
  /// register, which reads no stack pointer, jumps to the caller whatever the
  /// stack pointer holds.
  let private hasUndecidableReturnTarget (ctx: CFGBuildingContext<_, _>) v =
    let hdl = ctx.BinHandle
    let st = CFGEvaluator.evalBlockFromScratch hdl v
    let rid = hdl.RegisterFactory.StackPointer.Value
    match st.TryGetReg(rid) with
    | Def(_) ->
      false
    | _ when not (returnReads rid v) ->
      false
    | _ ->
#if CFGDEBUG
      let blkAddr = v.VData.Internals.BlockAddress
      let fnAddr = ctx.FunctionAddress
      dbglog ctx.ThreadID "ExitEvaluation"
      <| $"[*] Undecidable return: {blkAddr:x} @ {fnAddr}"
#endif
      true

  /// Finds the vertices of the given graph from which the given vertex can be
  /// reached, itself included.
  let private findVerticesReaching (g: LowUIRCFG) (target: IVertex<_>) =
    let visited = HashSet<VertexID>()
    let rec visit (v: IVertex<LowUIRBasicBlock>) =
      if visited.Add v.ID then
        for p in g.GetPreds v do visit p
      else
        ()
    visit target
    visited

  /// Finds the vertices that the given vertex reaches through at least one
  /// edge.
  let private findReachable (g: LowUIRCFG) (v: IVertex<LowUIRBasicBlock>) =
    let visited = HashSet<VertexID>()
    let rec visit (u: IVertex<LowUIRBasicBlock>) =
      for w in g.GetSuccs u do
        if visited.Add w.ID then visit w else ()
    visit v
    visited

  /// Maps every vertex that lies on a cycle to the vertices of its strongly
  /// connected component.
  let private findCycles (g: LowUIRCFG) =
    let reach = g.Vertices |> Array.map (fun v -> v.ID, findReachable g v)
    let reachOf = dict reach
    reach
    |> Array.filter (fun (id, rs) -> rs.Contains id)
    |> Array.map (fun (id, rs) ->
      id, rs |> Seq.filter (fun w -> reachOf[w].Contains id) |> HashSet)
    |> dict

  /// Wraps the given value around the given width in bits, extending its sign,
  /// as two values that agree in their low bits are one value of that width.
  let private wrap bits (v: int64) =
    if bits >= 64 then v else (v <<< (64 - bits)) >>> (64 - bits)

  /// Reads the given value of the given width in bits as an unsigned one.
  let private unsignedOf bits (v: int64) =
    if bits >= 64 then uint64 v else uint64 v &&& ((1UL <<< bits) - 1UL)

  let private constant bits v = Linear(Map.empty, wrap bits v)

  let private entryOf ev = Linear(Map.ofList [ ev, 1L ], 0L)

  [<return: Struct>]
  let private (|Const|_|) v =
    match v with
    | Linear(terms, c) when Map.isEmpty terms -> ValueSome c
    | _ -> ValueNone

  /// Adds the given multiple of the second value to the first.
  let private addScaled bits a k b =
    match a, b with
    | Linear(ta, ca), Linear(tb, cb) ->
      let add acc ev c =
        let old = Option.defaultValue 0L (Map.tryFind ev acc)
        let sum = wrap bits (old + k * c)
        if sum = 0L then Map.remove ev acc else Map.add ev sum acc
      Linear(Map.fold add ta tb, wrap bits (ca + k * cb))
    | _ ->
      Unknown

  /// Gets the coefficient of the entry stack pointer in the given value,
  /// whether rounded down or not.
  let private stackCoefficient env v =
    match v with
    | Linear(terms, _) ->
      terms |> Map.fold (fun sum ev k ->
        match ev with
        | EntryReg rid when rid = env.SP -> sum + k
        | AlignedStack _ -> sum + k
        | _ -> sum) 0L
    | Unknown ->
      0L

  let private isStackAddress env v = stackCoefficient env v = 1L

  /// Matches the entry stack pointer moved by a number of bytes, and gives the
  /// number.
  [<return: Struct>]
  let private (|EntryStack|_|) env v =
    match v with
    | Linear(terms, offset) when terms = Map.ofList [ EntryReg env.SP, 1L ] ->
      ValueSome offset
    | _ ->
      ValueNone

  /// Matches a mask that rounds down to a multiple of a power of two.
  [<return: Struct>]
  let private (|AlignmentMask|_|) v =
    match v with
    | Const mask when mask < 0L && (-mask &&& (-mask - 1L)) = 0L ->
      ValueSome mask
    | _ ->
      ValueNone

  let private evalBinOp env bits op a b =
    match op, a, b with
    | BinOpType.ADD, _, _ ->
      addScaled bits a 1L b
    | BinOpType.SUB, _, _ ->
      addScaled bits a -1L b
    | BinOpType.MUL, Const k, _ ->
      addScaled bits (constant bits 0L) k b
    | BinOpType.MUL, _, Const k ->
      addScaled bits (constant bits 0L) k a
    | BinOpType.AND, Const x, Const y ->
      constant bits (x &&& y)
    | BinOpType.AND, Const -1L, v
    | BinOpType.AND, v, Const -1L ->
      v
    | BinOpType.AND, EntryStack env offset, AlignmentMask mask
    | BinOpType.AND, AlignmentMask mask, EntryStack env offset ->
      entryOf (AlignedStack(offset, mask))
    | BinOpType.OR, Const x, Const y ->
      constant bits (x ||| y)
    | BinOpType.OR, Const 0L, v
    | BinOpType.OR, v, Const 0L ->
      v
    | BinOpType.XOR, Const x, Const y ->
      constant bits (x ^^^ y)
    | BinOpType.XOR, Linear _, _ when a = b ->
      constant bits 0L
    | _ ->
      Unknown

  /// Evaluates a comparison of two values of the given width in bits. An
  /// address on the stack is taken for larger than any amount that holds no
  /// stack pointer, as no amount that a function takes off its stack pointer
  /// reaches past zero.
  let private evalRelOp env bits op a b =
    let ofBool c = constant 1 (if c then 1L else 0L)
    match op, a, b with
    | RelOpType.EQ, Const x, Const y ->
      ofBool (x = y)
    | RelOpType.EQ, Linear _, _ when a = b ->
      ofBool true
    | RelOpType.LT, Const x, Const y ->
      ofBool (unsignedOf bits x < unsignedOf bits y)
    | RelOpType.LT, _, Linear _ when isStackAddress env a
                                     && stackCoefficient env b = 0L ->
      ofBool false
    | _ ->
      Unknown

  /// Checks if an access of the given size at the first given address ends at
  /// or below the second one, as one does below where the stack pointer was
  /// rounded down from, wherever that has left it.
  let private endsBelow env (a, sizeA) b =
    match a, b with
    | Linear(terms, k), EntryStack env offset ->
      match Map.toList terms with
      | [ AlignedStack(from, _), 1L ] -> from + k + int64 sizeA <= offset
      | _ -> false
    | _ ->
      false

  /// Tells whether accesses of the given sizes at the given addresses may
  /// touch a byte in common. An address on the stack and one that holds no
  /// stack pointer never do, as a function reaches the stack through its stack
  /// pointer alone, and the amounts that an address takes in are taken to be
  /// never negative, as what a function takes off its stack pointer is.
  let private mayOverlap env (a, sizeA) (b, sizeB) =
    let ca, cb = stackCoefficient env a, stackCoefficient env b
    if a = Unknown || b = Unknown then
      true
    elif (ca = 1L && cb = 0L) || (ca = 0L && cb = 1L) then
      false
    elif endsBelow env (a, sizeA) b || endsBelow env (b, sizeB) a then
      false
    else
      match addScaled 64 a -1L b with
      | Const d ->
        d < int64 sizeB && d > -(int64 sizeA)
      | Linear(terms, d) when terms |> Map.forall (fun _ c -> c < 0L) ->
        d + int64 sizeA > 0L
      | Linear(terms, d) when terms |> Map.forall (fun _ c -> c > 0L) ->
        d < int64 sizeB
      | _ ->
        true

  /// Reads what the function found at the given address as it was entered, a
  /// word of the stack at or above where the stack pointer pointed.
  let private readEntrySlot env addr size =
    match addr with
    | EntryStack env k when k >= 0L && size = env.WordBytes ->
      entryOf (EntrySlot k)
    | _ ->
      Unknown

  let private load env state addr size =
    let rec find stores =
      match stores with
      | (a, v, s) :: rest ->
        if a = addr && s = size then v
        elif mayOverlap env (addr, size) (a, s) then Unknown
        else find rest
      | [] ->
        readEntrySlot env addr size
    if state.Havoc || addr = Unknown then Unknown else find state.Stores

  let private readReg state rid =
    match Map.tryFind rid state.Regs with
    | Some v -> v
    | None -> entryOf (EntryReg rid)

  let rec private eval env state e =
    let bits = RegType.toBitWidth (Expr.typeOf e)
    match e with
    | Num(Value = bv) ->
      constant bits (int64 (bv.ToUInt64()))
    | Var(RegisterID = rid) ->
      readReg state rid
    | TempVar(Index = n) ->
      Map.tryFind n state.Temps |> Option.defaultValue Unknown
    | BinOp(Op = BinOpType.APP) ->
      (* An application of an intrinsic, whose name and argument list are no
         values to evaluate. *)
      Unknown
    | BinOp(Op = op; Left = l; Right = r) ->
      evalBinOp env bits op (eval env state l) (eval env state r)
    | RelOp(Op = op; Left = l; Right = r) ->
      let width = RegType.toBitWidth (Expr.typeOf l)
      evalRelOp env width op (eval env state l) (eval env state r)
    | UnOp(Op = UnOpType.NEG; Operand = o) ->
      addScaled bits (constant bits 0L) -1L (eval env state o)
    | UnOp(Op = UnOpType.NOT; Operand = o) ->
      evalNot bits (eval env state o)
    | Load(Type = rt; Addr = addr) ->
      load env state (eval env state addr) (RegType.toByteWidth rt)
    | Cast(Kind = kind; Operand = o) ->
      evalCast env state bits kind o
    | Extract(Operand = o; StartPos = pos) ->
      evalExtract bits pos (eval env state o)
    | Ite(Cond = c; TrueExpr = t; FalseExpr = f) ->
      evalIte env state c t f
    | _ ->
      Unknown

  and private evalNot bits v =
    match v with
    | Const c -> constant bits ~~~c
    | _ -> Unknown

  and private evalCast env state bits kind o =
    let from = RegType.toBitWidth (Expr.typeOf o)
    match kind, eval env state o with
    | CastKind.ZeroExt, Const c ->
      constant bits (int64 (unsignedOf from c))
    | CastKind.SignExt, Const c ->
      constant bits c
    | (CastKind.ZeroExt | CastKind.SignExt), v when from = bits ->
      v
    | _ ->
      Unknown

  and private evalExtract bits pos v =
    match v with
    | Const c -> constant bits (int64 (unsignedOf 64 c >>> pos))
    | _ -> Unknown

  and private evalIte env state c t f =
    match eval env state c with
    | Const 0L -> eval env state f
    | Const _ -> eval env state t
    | _ when t = f -> eval env state t
    | _ -> Unknown

  /// Writes the given value to the given register, leaving unknown every
  /// register that shares bits with it.
  let private writeReg env state rid v =
    let aliases = env.Hdl.RegisterFactory.GetRegisterIDAliases rid
    let regs =
      aliases
      |> Array.fold (fun regs alias -> Map.add alias Unknown regs) state.Regs
    { state with Regs = Map.add rid v regs }

  let private store env state addr value size =
    match addr with
    | Unknown when env.SparesFrame -> state
    | Unknown -> { state with Havoc = true }
    | _ -> { state with Stores = (addr, value, size) :: state.Stores }

  /// Evaluates the given statement, giving none for one whose effect the
  /// evaluation does not follow, such as a jump within an instruction.
  let private evalStmt env state stmt =
    match stmt with
    | Put(Dst = Var(RegisterID = rid); Src = src) ->
      Some(writeReg env state rid (eval env state src))
    | Put(Dst = TempVar(Index = n); Src = src) ->
      Some { state with Temps = Map.add n (eval env state src) state.Temps }
    | Put(Dst = PCVar _) ->
      Some state
    | Put _ | Jmp _ | CJmp _ | ExternalCall _ ->
      None
    | Store(Addr = addr; Value = value) ->
      let size = RegType.toByteWidth (Expr.typeOf value)
      Some(store env state (eval env state addr) (eval env state value) size)
    | InterJmp(Target = target) ->
      Some { state with Target = eval env state target }
    | _ ->
      Some state

  let private evalStmts env state stmts =
    stmts
    |> Array.fold (fun acc stmt ->
      Option.bind (fun st -> evalStmt env st stmt) acc) (Some state)

  let private evalBlock env state (v: IVertex<LowUIRBasicBlock>) =
    if v.VData.Internals.IsAbstract then
      None
    else
      v.VData.Internals.LiftedInstructions
      |> Array.collect _.Stmts
      |> evalStmts env state

  /// Collects the registers that the given vertices write, and tells whether
  /// they store anything.
  let private collectWrites env (g: LowUIRCFG) (ids: HashSet<VertexID>) =
    let regs = HashSet<RegisterID>()
    let mutable stores = false
    for v in g.Vertices do
      if ids.Contains v.ID && not v.VData.Internals.IsAbstract then
        for ins in v.VData.Internals.LiftedInstructions do
          for stmt in ins.Stmts do
            match stmt with
            | Put(Dst = Var(RegisterID = rid)) ->
              regs.Add rid |> ignore
              for a in env.Hdl.RegisterFactory.GetRegisterIDAliases rid do
                regs.Add a |> ignore
            | Store _ ->
              stores <- true
            | _ ->
              ()
      else
        ()
    regs, stores

  /// Forgets what the cycle that the given vertex lies on, entered from
  /// another vertex, may write as it goes around, as a path goes around it
  /// once at most.
  let private havocCycle env g (cycles: IDictionary<_, HashSet<_>>) prev v st =
    match cycles.TryGetValue((v: IVertex<LowUIRBasicBlock>).ID) with
    | true, scc when not (scc.Contains prev) ->
      let regs, stores = collectWrites env g scc
      let regs = regs |> Seq.fold (fun m r -> Map.add r Unknown m) st.Regs
      { st with Regs = regs; Havoc = st.Havoc || stores }
    | _ ->
      st

  /// Represents a path that has just entered the function.
  let private entryState =
    { Regs = Map.empty
      Temps = Map.empty
      Stores = []
      Havoc = false
      Target = Unknown }

  /// Evaluates every path from the root to the given exit, each going through
  /// a vertex once at most, giving the states that they leave the exit in, or
  /// none where a path holds what the evaluation does not follow.
  let private evaluatePaths env g (root: IVertex<_>) (exit: IVertex<_>) =
    let reaching = findVerticesReaching (g: LowUIRCFG) exit
    let cycles = findCycles g
    let states = List<State>()
    let steps = ref 0
    let rec visit visited prev state (v: IVertex<LowUIRBasicBlock>) =
      steps.Value <- steps.Value + 1
      if steps.Value > MaxSteps then
        false
      else
        let state = havocCycle env g cycles prev v state
        match evalBlock env state v with
        | None ->
          false
        | Some st when v.ID = exit.ID ->
          states.Add st
          true
        | Some st ->
          g.GetSuccs v
          |> Array.filter (fun w ->
            reaching.Contains w.ID && not (Set.contains w.ID visited))
          |> Array.forall (fun w -> visit (Set.add w.ID visited) v.ID st w)
    if visit (Set.singleton root.ID) (-1) entryState root then
      Some(List.ofSeq states)
    else
      None

  /// Gives the value that every one of the given values agrees on, if any.
  let private agree values =
    match List.distinct values with
    | [ v ] -> v
    | _ -> Unknown

  /// Combines the states that the paths leave the exits in.
  let private combine env (states: State list) =
    let hdl = env.Hdl
    { Returns =
        states |> List.forall (fun st -> st.Target = entryOf (EntrySlot 0L))
      StackPointer =
        states |> List.map (fun st -> readReg st env.SP) |> agree
      Saved =
        [ for rid in hdl.Conventions.Calling.CalleeSavedRegisters do
            rid, states |> List.map (fun st -> readReg st rid) |> agree ] }

  let private makeEnv (hdl: BinHandle) =
    { Hdl = hdl
      SP = hdl.RegisterFactory.StackPointer.Value
      WordBytes = WordSize.toByteWidth hdl.ISA.WordSize
      SparesFrame = false }

  /// Evaluates the paths of the function of the given context to the given
  /// exits, unless the function is too large for it.
  let private tryEvaluate (ctx: CFGBuildingContext<_, _>) exits =
    let g = ctx.CFG
    let env = makeEnv ctx.BinHandle
    match ctx.Vertices.TryGetValue(ProgramPoint(ctx.FunctionAddress, 0)) with
    | true, root when g.VertexCount <= MaxVertices ->
      exits
      |> List.map (evaluatePaths env g root)
      |> List.fold (fun acc s -> Option.map2 (@) acc s) (Some [])
      |> Option.filter (List.isEmpty >> not)
      |> Option.map (combine env)
    | _ ->
      None

  /// Evaluates the code that every path goes through first, from the given
  /// root on, where the function sets up its frame: up to where the control may
  /// go two ways or come from elsewhere, or up to the given exit. Only the root
  /// may come again on the way, as any other vertex there has one predecessor,
  /// which came before it. A call leaves what the summary of its callee tells,
  /// as position-independent code reads the PC by one before it saves
  /// everything.
  let private evaluateOpening env (g: LowUIRCFG) root exit =
    let eval state (v: IVertex<LowUIRBasicBlock>) =
      let blk = v.VData.Internals
      if blk.IsAbstract then evalStmts env state blk.AbstractContent.Rundown
      else evalBlock env state v
    let rec go state v =
      match eval state v with
      | None ->
        state
      | Some next ->
        match g.GetSuccs v with
        | [| w |] when w <> root && w <> exit && (g.GetPreds w).Length = 1 ->
          go next w
        | _ ->
          next
    go entryState root

  /// Forgets what every register holds that the function writes, as the code
  /// between the opening and an exit may leave anything there, but for the
  /// frame pointer, and the stack pointer, which points where the opening left
  /// it as the function ends, unless it puts the stack back from the former.
  let private forgetBody env (g: LowUIRCFG) state =
    let ids = g.Vertices |> Array.map _.ID |> HashSet
    let regs, _ = collectWrites env g ids
    let isKept rid =
      rid = env.SP || env.Hdl.RegisterFactory.IsFramePointer rid
    let forget regs rid = if isKept rid then regs else Map.add rid Unknown regs
    { state with Regs = Seq.fold forget state.Regs regs }

  /// Checks if the return that ends the given vertex pops what the call left
  /// on the stack, provided that the code of the function keeps its frame
  /// pointer, its stack pointer, and what the opening saved in the frame, as
  /// code that a compiler makes does. What the exit pops tells if it does not:
  /// it is no return address then. A function that realigns its stack saves
  /// where the stack was, and puts it back from there as it returns, which this
  /// tells without going through the paths in between, however large the
  /// function is.
  let private putsStackBack (ctx: CFGBuildingContext<_, _>) v =
    let g = ctx.CFG
    let env = { makeEnv ctx.BinHandle with SparesFrame = true }
    match ctx.Vertices.TryGetValue(ProgramPoint(ctx.FunctionAddress, 0)) with
    | true, root when root <> v ->
      let state = evaluateOpening env g root v
      evalBlock env (forgetBody env g state) v
      |> Option.exists (fun st -> st.Target = entryOf (EntrySlot 0L))
    | _ ->
      false

  /// Checks if the return that ends the given vertex goes back to the caller.
  /// A return whose target the block alone cannot tell goes back to it if
  /// every path to it pops what the call left on the stack, or if it puts back
  /// the stack that the function realigned.
  let returnsToCaller ctx v =
    not (hasUndecidableReturnTarget ctx v)
    || (tryEvaluate ctx [ v ] |> Option.exists _.Returns)
    || putsStackBack ctx v

  /// Gets the vertices that return to the caller, through a return
  /// instruction, unless a gap analysis made them.
  let private findReturns (ctx: CFGBuildingContext<_, _>) =
    LowUIRCFG.findOwnExits ctx.CFG
    |> Array.filter (fun v ->
      let blk = v.VData.Internals
      not blk.IsAbstract
      && ctx.Returns blk
      && not (ctx.GapAnalysisVertices.Contains blk.PPoint))
    |> Array.toList

  /// Converts the given value, in terms of what the function read as it was
  /// entered, to an expression of the caller, past the call, where every
  /// register still holds what the function read.
  let private toExpr env v =
    let hdl = env.Hdl
    let rt = WordSize.toRegType hdl.ISA.WordSize
    let sp = hdl.RegisterFactory.GetRegVar env.SP
    let num (n: int64) = AST.num (BitVector(uint64 n, rt))
    let atom ev =
      match ev with
      | EntryReg rid ->
        hdl.RegisterFactory.GetRegVar rid
      | EntrySlot k ->
        AST.load hdl.ISA.Endian rt (AST.binop BinOpType.ADD sp (num k))
      | AlignedStack(k, mask) ->
        let moved = AST.binop BinOpType.ADD sp (num k)
        AST.binop BinOpType.AND moved (num mask)
    let addTerm acc ev k =
      match k with
      | 1L ->
        AST.binop BinOpType.ADD acc (atom ev)
      | -1L ->
        AST.binop BinOpType.SUB acc (atom ev)
      | _ ->
        AST.binop BinOpType.ADD acc (AST.binop BinOpType.MUL (atom ev) (num k))
    match v with
    | Linear(terms, c) -> Map.fold addTerm (num c) terms
    | Unknown -> Terminator.impossible ()

  let private reads (rid: RegisterID) e =
    let rset = RegisterSet()
    AST.updateRegsUses rset e
    rset.Contains(int rid)

  /// Orders the given definitions so that one that reads a register comes
  /// before the one that writes it, giving none where they read each other's.
  let rec private orderDefs acc defs =
    match defs with
    | [] ->
      Some(List.rev acc)
    | _ ->
      let isReadByOthers (rid, _) =
        defs |> List.exists (fun (other, e) -> other <> rid && reads rid e)
      match defs |> List.tryFind (isReadByOthers >> not) with
      | Some((rid, _) as def) ->
        orderDefs (def :: acc) (List.filter (fun (r, _) -> r <> rid) defs)
      | None ->
        None

  /// Makes the definitions of what the given state leaves in the stack
  /// pointer, and in each register that callers keep but the function changes
  /// to a value it knows, ordered so that each reads what the function read.
  let private toExitDefs env st =
    let hdl = env.Hdl
    let changed (rid, v) = v <> Unknown && v <> entryOf (EntryReg rid)
    (env.SP, st.StackPointer) :: List.filter changed st.Saved
    |> List.map (fun (rid, v) -> rid, toExpr env v)
    |> orderDefs []
    |> Option.map (List.map (fun (rid, e) ->
      hdl.RegisterFactory.GetRegVar rid, e))
    |> Option.map Array.ofList
    |> Option.defaultValue [||]

  /// Computes what the function of the given context leaves in its stack
  /// pointer and in the registers that its callers keep, for a function whose
  /// returns are ones whose target the block alone cannot tell, as
  /// definitions in terms of what the function read as it was entered. A
  /// function whose returns tell gets none, the convention and its return
  /// instructions then telling what it leaves.
  let computeExitDefs (ctx: CFGBuildingContext<_, _>) =
    let returns = findReturns ctx
    if List.exists (hasUndecidableReturnTarget ctx) returns then
      match tryEvaluate ctx returns with
      | Some st when st.Returns && st.StackPointer <> Unknown ->
        toExitDefs (makeEnv ctx.BinHandle) st
      | _ ->
        [||]
    else
      [||]
