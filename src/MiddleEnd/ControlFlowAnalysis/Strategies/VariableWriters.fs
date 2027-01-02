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

/// Tells whether a function of Intel code may store in given global variables,
/// by the instructions that name one and by what becomes of the addresses that
/// they take. This takes far less than propagating constants through the whole
/// function, which then tells what it stores.
[<RequireQualifiedAccess>]
module internal B2R2.MiddleEnd.ControlFlowAnalysis.Strategies.VariableWriters

open System
open System.Collections.Generic
open B2R2
open B2R2.BinIR
open B2R2.BinIR.LowUIR
open B2R2.FrontEnd
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies.FunctionIdentificationCommon

/// The widest store of Intel code: one of a ZMM register.
[<Literal>]
let MaxStoreWidth = 64UL

/// Represents what a value is, as far as this search tells.
type private Value =
  /// The given number, which may be an address.
  | Fixed of Addr
  /// An address that counts from one close to a variable.
  | NearVariable
  /// An address on the stack.
  | OnStack
  /// Anything else.
  | Other

/// Represents the search for a store in one of the given variables.
type private Search =
  { /// The binary that holds the code.
    Binary: BinHandle
    /// The CFG of the function.
    CFG: LowUIRCFG
    /// The variables, in order.
    Slots: Addr[]
    /// The address that 32-bit PIC counts from, if the code is such.
    GOTBase: Addr option
    /// The registers that hold an address close to a variable, or its distance
    /// from the GOT, as each block starts, along with what they hold.
    Held: Dictionary<VertexID, Dictionary<Expr, Value>>
    /// The blocks that are yet to be looked at.
    Wanted: Queue<IVertex<LowUIRBasicBlock>> }

let private truncate search (addr: Addr) =
  if search.Binary.ISA.WordSize = WordSize.Bit32 then addr &&& 0xffffffffUL
  else addr

/// Checks if a variable lies less than the given number of bytes past the given
/// address.
let private hasSlotWithin search addr width =
  let pos = Array.BinarySearch(search.Slots, addr)
  let pos = if pos < 0 then ~~~pos else pos
  pos < search.Slots.Length && search.Slots[pos] - addr < width

/// Checks if the given value is an address from which a store may reach a
/// variable.
let private isNear search value =
  match value with
  | Fixed addr -> hasSlotWithin search addr MaxStoreWidth
  | NearVariable -> true
  | OnStack | Other -> false

/// Checks if the given value may come to name an address close to a variable
/// in another block: as it is such, or as the distance of one from the GOT,
/// which 32-bit PIC may add there.
let private isWorthHolding search value =
  match value, search.GOTBase with
  | Fixed disp, Some got ->
    isNear search value
    || isNear search (Fixed(truncate search (got + disp)))
  | _ ->
    isNear search value

/// Checks if storing as many bytes as given at the given address may write a
/// variable.
let private mayReach search width addr =
  match addr with
  | Fixed addr -> hasSlotWithin search addr (uint64 width)
  | NearVariable -> true
  | OnStack | Other -> false

/// Tells what adding the given number to what the code alone does not tell
/// gives. 32-bit PIC counts from the GOT, and other code adds an index to the
/// address of an array.
let private addToUnknown search disp =
  let fromGOT =
    search.GOTBase
    |> Option.map (fun got -> Fixed(truncate search (got + disp)))
    |> Option.filter (isNear search)
  match fromGOT with
  | Some value -> value
  | None when isNear search (Fixed disp) -> NearVariable
  | None -> Other

let private add search lhs rhs =
  match lhs, rhs with
  | Fixed a, Fixed b -> Fixed(truncate search (a + b))
  | NearVariable, _ | _, NearVariable -> NearVariable
  | OnStack, _ | _, OnStack -> OnStack
  | Fixed disp, Other | Other, Fixed disp -> addToUnknown search disp
  | Other, Other -> Other

/// Evaluates the given expression, which is part of a statement at the given
/// address, given what the variables set so far in its block hold.
let rec private eval search (vars: Dictionary<Expr, Value>) addr e =
  match e with
  | Num(Value = n) ->
    if n.Length <= 64<rt> then Fixed(n.ToUInt64()) else Other
  | PCVar _ ->
    Fixed addr
  | Var(RegisterID = rid) ->
    match vars.TryGetValue e with
    | true, value -> value
    | _ when search.Binary.RegisterFactory.IsStackPointer rid -> OnStack
    | _ -> Other
  | TempVar _ ->
    match vars.TryGetValue e with
    | true, value -> value
    | _ -> Other
  | BinOp(Op = BinOpType.ADD; Left = lhs; Right = rhs) ->
    add search (eval search vars addr lhs) (eval search vars addr rhs)
  | BinOp(Op = BinOpType.SUB; Left = lhs; Right = rhs) ->
    evalSub search vars addr lhs rhs
  | Cast(Kind = CastKind.ZeroExt; Operand = e) ->
    eval search vars addr e
  | Ite(TrueExpr = e1; FalseExpr = e2)
  | BinOp(Left = e1; Right = e2) ->
    evalMixed search vars addr [ e1; e2 ]
  | UnOp(Operand = e) | Cast(Operand = e) | Extract(Operand = e) ->
    evalMixed search vars addr [ e ]
  | _ ->
    Other

and private evalSub search vars addr lhs rhs =
  match eval search vars addr lhs, eval search vars addr rhs with
  | lhs, Fixed n -> add search lhs (Fixed(truncate search (0UL - n)))
  | NearVariable, _ -> NearVariable
  | Fixed _ as lhs, _ when isNear search lhs -> NearVariable
  | OnStack, _ -> OnStack
  | _ -> Other

/// Tells what comes of the given operands in a way that this search does not
/// follow: an address close to a variable if one of them is such.
and private evalMixed search vars addr operands =
  let values = operands |> List.map (eval search vars addr)
  if List.exists (isNear search) values then NearVariable
  elif List.forall ((=) OnStack) values then OnStack
  else Other

/// Checks if the given statement may write a variable, or puts the address of
/// one in memory, from where the code may take it back, noting what it sets.
let private step search vars addr stmt =
  let eval = eval search vars addr
  let wordType = WordSize.toRegType search.Binary.ISA.WordSize
  match stmt with
  | Store(Addr = dst; Value = src) ->
    let srcType = Expr.typeOf src
    mayReach search (RegType.toByteWidth srcType) (eval dst)
    || srcType >= wordType && isNear search (eval src)
  | Put(Dst = Var _ | TempVar _ as dst; Src = src) ->
    vars[dst] <- if Expr.typeOf src < 32<rt> then Other else eval src
    false
  | _ ->
    false

/// Notes that the given register holds the given value as the given block
/// starts, looking at the block again if that is new.
let private hold search (v: IVertex<LowUIRBasicBlock>) reg value =
  let held =
    match search.Held.TryGetValue v.ID with
    | true, held ->
      held
    | _ ->
      let held = Dictionary()
      search.Held[v.ID] <- held
      held
  match held.TryGetValue reg with
  | true, known when known = value || known = NearVariable ->
    ()
  | isKnown, _ ->
    held[reg] <- if isKnown then NearVariable else value
    search.Wanted.Enqueue v

/// Hands on what the registers hold past the given call, which keeps what it is
/// not known to write, and what the calling convention has it preserve.
let private passCall search (v: IVertex<LowUIRBasicBlock>) held =
  let written = HashSet<RegisterID>()
  v.VData.CollectWrittenRegisters written
  let convention = search.Binary.Conventions.Calling
  for KeyValue(reg, value) in held do
    match reg with
    | Var(RegisterID = rid)
      when written.Contains rid && not (convention.IsCalleeSaved rid) ->
      ()
    | _ ->
      for succ in search.CFG.GetSuccs v do hold search succ reg value
  false

/// Goes through the given block, checking if it may write a variable, and hands
/// on the addresses close to one that its registers hold as it ends.
let private passBlock search (v: IVertex<LowUIRBasicBlock>) vars =
  let mayWrite =
    v.VData.GetStatementRows()
    |> Array.exists (fun (stmt, pp) -> step search vars pp.Address stmt)
  if not mayWrite then
    for KeyValue(var, value) in vars do
      match var with
      | Var _ when isWorthHolding search value ->
        for succ in search.CFG.GetSuccs v do hold search succ var value
      | _ ->
        ()
  else
    ()
  mayWrite

let rec private searchBlocks search =
  match search.Wanted.TryDequeue() with
  | true, v ->
    let held =
      match search.Held.TryGetValue v.ID with
      | true, held -> Dictionary held
      | _ -> Dictionary()
    let mayWrite =
      if v.VData.Internals.IsAbstract then passCall search v held
      else passBlock search v held
    mayWrite || searchBlocks search
  | _ ->
    false

/// Checks if the function of the given CFG may store in one of the given
/// variables, which are in order, as are the places in the code that may name
/// one of them, or an address less than the widest store below.
let mayWriteAny hdl slots places (cfg: LowUIRCFG) =
  let isX86 = (hdl: BinHandle).ISA.WordSize = WordSize.Bit32
  let search =
    { Binary = hdl
      CFG = cfg
      Slots = slots
      GOTBase = if isX86 then AddressMentions.tryFindGOT hdl.File else None
      Held = Dictionary()
      Wanted = Queue() }
  for v in cfg.Vertices do
    let bbl = v.VData.Internals
    if not bbl.IsAbstract && holdsPlaceIn places bbl.Range then
      search.Wanted.Enqueue v
    else
      ()
  let mayWrite = searchBlocks search
  for v in cfg.Vertices do v.VData.ReleaseStatements()
  mayWrite
