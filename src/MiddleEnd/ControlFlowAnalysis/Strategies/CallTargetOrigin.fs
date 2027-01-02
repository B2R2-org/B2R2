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

/// Tells whether an indirect call of Intel code may go through a global
/// variable, at far less cost than the constant propagation, which then finds
/// the variable. Most calls of C++ code are virtual ones, which read where to
/// go from an object.
[<RequireQualifiedAccess>]
module internal B2R2.MiddleEnd.ControlFlowAnalysis.Strategies.CallTargetOrigin

open System.Collections.Generic
open B2R2
open B2R2.BinIR
open B2R2.BinIR.LowUIR
open B2R2.FrontEnd
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.DataFlow

/// Represents where the target of an indirect call comes from.
type CallTargetOrigin =
  /// The memory at the given address, as the block of the call alone tells.
  | FixedMemory of Addr
  /// What may be a global variable, as far as this search tells.
  | PossiblyGlobal
  /// Anything but a global variable.
  | NotGlobal

/// Represents what the code uses a value for.
type private Role =
  /// The code calls what lies there, which may come out of a global variable.
  | Target
  /// The code reads the memory there, which may be a global variable.
  | Place
  /// The code names a global variable by its distance from there, which 32-bit
  /// PIC counts from the GOT.
  | Base

/// Represents the search for where a value comes from.
type private Search =
  { /// The binary that holds the code.
    Binary: BinHandle
    /// The CFG of the function.
    CFG: LowUIRCFG
    /// The address that 32-bit PIC counts from, if the code is such.
    GOTBase: Addr option
    /// The registers that bring a value into the block being looked at.
    Incoming: List<struct (Expr * Role)>
    /// The blocks that are yet to be looked at, each along with the register
    /// that it may leave the value in.
    Wanted: Queue<struct (IVertex<LowUIRBasicBlock> * Expr * Role)>
    /// What has been wanted of each block so far.
    Seen: HashSet<struct (VertexID * RegisterID * Role)> }

let private isSameVar e1 e2 =
  match e1, e2 with
  | Var(RegisterID = r1), Var(RegisterID = r2) -> r1 = r2
  | TempVar(Index = i1), TempVar(Index = i2) -> i1 = i2
  | _ -> false

/// Finds what the given statements put last in the given variable before the
/// one at the given position, along with where.
let rec private tryFindPut (rows: (Stmt * ProgramPoint)[]) pos var =
  if pos = 0 then
    None
  else
    match fst rows[pos - 1] with
    | Put(Dst = dst; Src = src) when isSameVar dst var ->
      Some(struct (pos - 1, src))
    | _ ->
      tryFindPut rows (pos - 1) var

/// Evaluates the given expression if its block alone fixes it.
let rec private tryEvalFixed (rows: (Stmt * ProgramPoint)[]) pos e =
  match e with
  | Num(Value = n) ->
    Some(n.ToUInt64())
  | PCVar _ ->
    Some (snd rows[pos]).Address
  | BinOp(Op = BinOpType.ADD; Left = lhs; Right = rhs) ->
    Option.map2 (+) (tryEvalFixed rows pos lhs) (tryEvalFixed rows pos rhs)
  | Var _ | TempVar _ ->
    tryFindPut rows pos e
    |> Option.bind (fun struct (pos, src) -> tryEvalFixed rows pos src)
  | _ ->
    None

/// Finds the address that the given target of a call is loaded from, if its
/// block alone fixes it.
let rec private tryFindFixedMemory rows pos target =
  match target with
  | Load(Addr = addr) ->
    tryEvalFixed rows pos addr
  | Var _ | TempVar _ ->
    tryFindPut rows pos target
    |> Option.bind (fun struct (pos, src) -> tryFindFixedMemory rows pos src)
  | _ ->
    None

/// Checks if the given address counts from the stack or the frame pointer, for
/// the code to read there what it has saved itself.
let rec private isOnStack (hdl: BinHandle) rows pos addr =
  match addr with
  | Var(RegisterID = rid) ->
    hdl.RegisterFactory.IsStackPointer rid
    || hdl.RegisterFactory.IsFramePointer rid
  | BinOp(Left = lhs) ->
    isOnStack hdl rows pos lhs
  | TempVar _ ->
    match tryFindPut rows pos addr with
    | Some(struct (pos, src)) -> isOnStack hdl rows pos src
    | None -> false
  | _ ->
    false

/// Checks if adding the given number to an address in the code gives where the
/// GOT lies, as 32-bit PIC finds the GOT.
let private reachesGOT search (disp: BitVector) =
  match search.GOTBase with
  | Some got ->
    (got - disp.ToUInt64()) &&& 0xffffffffUL
    |> search.Binary.File.IsExecutableAddr
  | None ->
    false

/// Checks if a variable that may change lies as far from the GOT as given.
let private isVariableFromGOT search (disp: BitVector) =
  match search.GOTBase with
  | Some got ->
    (got + disp.ToUInt64()) &&& 0xffffffffUL
    |> LoaderOnlyMemory.mayChange search.Binary.File
  | None ->
    false

/// Checks if the given expression may have come out of a global variable, be
/// the address of one, or be where the GOT lies, as the given role tells,
/// noting the register if one brings it into the block.
let rec private mayBe search rows pos role e =
  match e with
  | Load(Addr = addr) ->
    mayHold search rows pos role addr
  | Var _ | TempVar _ ->
    match tryFindPut rows pos e with
    | Some(struct (pos, src)) ->
      mayBe search rows pos role src
    | None ->
      search.Incoming.Add(struct (e, role))
      false
  | BinOp(Op = BinOpType.AND; Left = e; Right = Num _) when role = Target ->
    mayBe search rows pos role e
  | _ when role = Target ->
    false
  | _ when role = Base ->
    mayBeBase search rows pos e
  | _ ->
    match tryEvalFixed rows pos e with
    | Some addr -> LoaderOnlyMemory.mayChange search.Binary.File addr
    | None -> mayCountFrom search rows pos e

/// Checks if the given sum may give where the GOT lies, or count from there.
and private mayBeBase search rows pos e =
  match e with
  | BinOp(Op = BinOpType.ADD; Right = Num(Value = disp)) ->
    reachesGOT search disp
  | BinOp(Op = BinOpType.ADD; Left = e1; Right = e2) ->
    mayBe search rows pos Base e1 || mayBe search rows pos Base e2
  | _ ->
    false

/// Checks if the memory at the given address may be a global variable, if the
/// code calls what it reads there, or hold the address of one otherwise. x64
/// code names the slot of the GOT that it reads such an address from.
and private mayHold search rows pos role addr =
  match tryEvalFixed rows pos addr with
  | Some addr ->
    role <> Base
    && LoaderOnlyMemory.mayChange search.Binary.File addr = (role = Target)
  | None ->
    isOnStack search.Binary rows pos addr
    || role = Target && mayBe search rows pos Place addr

/// Checks if the given expression may compute the address of a global variable
/// from another one, or from where the GOT lies.
and private mayCountFrom search rows pos e =
  match e with
  | BinOp(Op = BinOpType.ADD; Left = e; Right = Num(Value = disp))
    when isVariableFromGOT search disp ->
    mayBe search rows pos Base e || mayBe search rows pos Place e
  | BinOp(Op = BinOpType.ADD)
    when Option.isSome search.GOTBase && mayBeBase search rows pos e ->
    true
  | BinOp(Left = e; Right = Num _)
  | UnOp(Operand = e)
  | Cast(Operand = e)
  | Extract(Operand = e) ->
    mayBe search rows pos Place e
  | BinOp(Left = e1; Right = e2)
  | Ite(TrueExpr = e1; FalseExpr = e2) ->
    mayBe search rows pos Place e1 || mayBe search rows pos Place e2
  | _ ->
    false

/// Asks the blocks right before the given one for what it takes from them.
let private askPreds search v =
  for struct (var, role) in search.Incoming do
    match var with
    | Var(RegisterID = rid) ->
      for pred in search.CFG.GetPreds(v: IVertex<LowUIRBasicBlock>) do
        if search.Seen.Add(struct (pred.ID, rid, role)) then
          search.Wanted.Enqueue(struct (pred, var, role))
        else
          ()
    | _ ->
      ()
  search.Incoming.Clear()

let private isCalleeSaved (hdl: BinHandle) var =
  match var with
  | Var(RegisterID = rid) -> hdl.Conventions.Calling.IsCalleeSaved rid
  | _ -> false

let private writes var (v: IVertex<LowUIRBasicBlock>) =
  let mutable found = false
  v.VData.IterStatements(fun stmt ->
    match stmt with
    | Put(Dst = dst) when isSameVar dst var -> found <- true
    | _ -> ())
  found

/// Checks if what the given block leaves in the given register may be what the
/// given role tells. A callee leaves what the code cannot tell in a register
/// that it does not preserve.
let private mayLeave search v var role =
  if (v: IVertex<LowUIRBasicBlock>).VData.Internals.IsAbstract then
    if isCalleeSaved search.Binary var then
      search.Incoming.Add(struct (var, role))
    else
      ()
    false
  elif writes var v then
    let rows = v.VData.GetStatementRows()
    mayBe search rows rows.Length role var
  else
    search.Incoming.Add(struct (var, role))
    false

/// Goes through the blocks that bring the wanted registers to the call, back
/// from the given one, checking if any may bring what its role tells.
let rec private mayBring search v =
  askPreds search v
  match search.Wanted.TryDequeue() with
  | true, struct (pred, var, role) ->
    mayLeave search pred var role || mayBring search pred
  | _ ->
    false

let private mayBeGlobal (hdl: BinHandle) cfg v rows target =
  let isX86 = hdl.ISA.WordSize = WordSize.Bit32
  let search =
    { Binary = hdl
      CFG = cfg
      GOTBase = if isX86 then AddressMentions.tryFindGOT hdl.File else None
      Incoming = List()
      Wanted = Queue()
      Seen = HashSet() }
  mayBe search rows (Array.length rows - 1) Target target || mayBring search v

/// Finds where the indirect call ending the given vertex of the given CFG takes
/// its target from. It tells only of Intel code, which names a variable in one
/// instruction.
let find (hdl: BinHandle) cfg v =
  let isIntel = hdl.ISA.Arch = Architecture.Intel
  let rows = (v: IVertex<LowUIRBasicBlock>).VData.GetStatementRows()
  match Array.tryLast rows with
  | Some(InterJmp(Target = target), _) when isIntel ->
    match tryFindFixedMemory rows (rows.Length - 1) target with
    | Some addr -> FixedMemory addr
    | None when mayBeGlobal hdl cfg v rows target -> PossiblyGlobal
    | None -> NotGlobal
  | _ ->
    PossiblyGlobal
