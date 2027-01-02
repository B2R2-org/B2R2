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

/// Notes what a function does to the global variables that may hold pointers to
/// code, once the recovery has built it.
[<RequireQualifiedAccess>]
module internal B2R2.MiddleEnd.ControlFlowAnalysis.Strategies.GlobalPointers

open B2R2
open B2R2.BinIR
open B2R2.BinIR.LowUIR
open B2R2.FrontEnd
open B2R2.FrontEnd.BinFile
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.DataFlow

/// Represents what the constant propagation finds in a function, which runs
/// only once something asks for it.
type private Constants =
  Lazy<LowUIRSparseDataFlow.State<ConstantDomain.Lattice>>

/// Finds the memory that the indirect call ending the given vertex loads its
/// target from, if the constant propagation finds the address constant.
let private tryFindLoaded (constants: Constants) v =
  let state = constants.Value
  match state.GetTerminatorInSSA v with
  (* A call of ARM code through a register picks the instruction set by the
     low bit of what it holds, so it jumps to either of two targets. *)
  | SSA.Jmp(SSA.InterJmp target)
  | SSA.Jmp(SSA.InterCJmp(_, target, _)) ->
    LoadedSlot.tryFind state target
  | _ ->
    None

/// Finds the global variable that the indirect call ending the given vertex
/// goes through, if it goes through one that may change.
let private tryFindCall (hdl: BinHandle) cfg constants v =
  let blk = (v: IVertex<LowUIRBasicBlock>).VData.Internals
  let ins = blk.LastInstruction
  if ins.IsCall && ins.IsIndirectBranch then
    match CallTargetOrigin.find hdl cfg v with
    | CallTargetOrigin.FixedMemory addr -> Some addr
    | CallTargetOrigin.PossiblyGlobal -> tryFindLoaded constants v
    | CallTargetOrigin.NotGlobal -> None
    |> Option.filter (LoaderOnlyMemory.mayChange hdl.File)
    |> Option.map (fun slot ->
      { Slot = slot
        IsAssumed = false
        Instruction = ins.Address
        Kind = GlobalPointerUseKind.Call })
  else
    None

/// Tells what storing the given address puts in a global variable, unless it
/// clears the variable.
let private tryJudgeAddress (file: IBinFile) (addr: BitVector) =
  if addr.IsZero then
    None
  elif file.IsExecutableAddr(addr.ToUInt64()) then
    Some(GlobalPointerUseKind.StoreCode(addr.ToUInt64()))
  else
    Some GlobalPointerUseKind.StoreUnknown

/// Finds what the store of the given value puts in each variable that it
/// writes, each as wide as an address, given what finds the argument that the
/// value is, if it is one. A store may write several at once, such as one of a
/// vector register.
let private findKinds (hdl: BinHandle) constants tryFindArgument pp src =
  let width = WordSize.toRegType hdl.ISA.WordSize
  let count = Expr.typeOf src / width
  match (constants: Constants).Value.Scheme.EvalExpr(pp, src) with
  | ConstantDomain.Const value ->
    Array.init count (fun i ->
      let pos = if hdl.ISA.Endian = Endian.Little then i else count - 1 - i
      BitVector.Extract(value, width, pos * int width)
      |> tryJudgeAddress hdl.File)
  | _ when count > 1 ->
    Array.create count (Some GlobalPointerUseKind.StoreUnknown)
  | _ ->
    match tryFindArgument pp src with
    | Some kind -> [| Some(GlobalPointerUseKind.StoreArgument kind) |]
    | None -> [| Some GlobalPointerUseKind.StoreUnknown |]

/// Finds the address that the given expression of 32-bit PIC gives if it counts
/// from the GOT, which the code holds the address of in a register. It tells
/// where the data flow loses the register, as past a call that turns out never
/// to return.
let tryCountFromGOT (hdl: BinHandle) expr =
  match expr with
  | BinOp(Op = BinOpType.ADD; Left = Var _; Right = Num(Value = disp))
    when hdl.ISA.Arch = Architecture.Intel && disp.Length = 32<rt> ->
    AddressMentions.tryFindGOT hdl.File
    |> Option.map (fun got -> (got + disp.ToUInt64()) &&& 0xffffffffUL)
    |> Option.filter hdl.File.IsValidAddr
  | _ ->
    None

/// Finds the address that the given store goes to, if the code determines it,
/// or may go to, along with whether that is only assumed. The address domain
/// tells most of them, at less cost than the constant propagation does, which
/// follows them through memory as well.
let private tryFindAddress hdl (constants: Constants) pp dst =
  let state = constants.Value
  match state.EvaluateAddressExpr(pp, dst) with
  | AddressDomain.Const addr | AddressDomain.Offset addr ->
    Some(struct (addr.ToUInt64(), false))
  | AddressDomain.OnStack _ ->
    None
  | _ ->
    match state.Scheme.EvalExpr(pp, dst) with
    | ConstantDomain.Const addr -> Some(struct (addr.ToUInt64(), false))
    | _ -> tryCountFromGOT hdl dst |> Option.map (fun a -> struct (a, true))

/// Checks if the given statement may store an address anywhere but where the
/// stack pointer tells.
let private mayStore (hdl: BinHandle) wordType stmt =
  match stmt with
  | Store(Addr = addr; Value = src) when Expr.typeOf src >= wordType ->
    match addr with
    | Var(RegisterID = rid)
    | BinOp(Left = Var(RegisterID = rid)) ->
      not (hdl.RegisterFactory.IsStackPointer rid)
    | _ ->
      true
  | _ ->
    false

/// Checks if the given block may store an address in a global variable, going
/// through its statements where they lie, as most blocks store none.
let private mayHoldStore hdl wordType (v: IVertex<LowUIRBasicBlock>) =
  let mutable found = false
  v.VData.IterStatements(fun stmt ->
    if not found && mayStore hdl wordType stmt then found <- true else ())
  found

/// Finds the argument of the function that the given expression gives, if what
/// the analysis of untouched values finds tells that it is one.
let tryFindArgument (untouched: Lazy<UntouchedValueAnalysis>) pp src =
  match untouched.Value.State.Scheme.EvalExpr(pp, src) with
  | UntouchedValueDomain.Untouched(UntouchedValueDomain.RegisterTag kind) ->
    Some kind
  | _ ->
    None

/// Collects what the blocks of the given CFG store in global variables that may
/// change, given what the constant propagation finds in it, which runs only
/// once something asks for it, and what finds the argument that a value stored
/// in a given variable is.
let collectStores hdl constants tryFindArgument cfg =
  let wordType = WordSize.toRegType (hdl: BinHandle).ISA.WordSize
  let width = uint64 (WordSize.toByteWidth hdl.ISA.WordSize)
  let collectFrom (stmt, pp: ProgramPoint) =
    match stmt with
    | Store(Addr = dst; Value = src) when mayStore hdl wordType stmt ->
      match tryFindAddress hdl constants pp dst with
      | Some struct (addr, isAssumed)
        when LoaderOnlyMemory.mayChange hdl.File addr ->
        findKinds hdl constants (tryFindArgument addr) pp src
        |> Array.mapi (fun i kind ->
          kind
          |> Option.map (fun kind ->
            { Slot = addr + uint64 i * width
              IsAssumed = isAssumed
              Instruction = pp.Address
              Kind = kind }))
        |> Array.choose id
      | _ ->
        [||]
    | _ ->
      [||]
  (cfg: LowUIRCFG).Vertices
  |> Array.filter (fun v ->
    not v.VData.Internals.IsAbstract && mayHoldStore hdl wordType v)
  |> Array.collect (fun v -> v.VData.GetStatementRows())
  |> Array.collect collectFrom

/// Runs the given analysis on the given CFG once something asks for it. This is
/// inline, as the native compiler takes no lazy value of a type left open.
let inline private computeLater find cfg =
  lazy
    let analysis = find ()
    (analysis :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
    analysis

/// Collects what the function of the given context does to the global variables
/// that may hold pointers to code: the calls through them, and what it stores
/// in them. Intel code names a variable in the bytes of its instructions, so
/// what stores in the variables that the calls go through is found there once
/// they are known, rather than in every function.
let collect (ctx: CFGBuildingContext<_, _>) =
  let hdl = ctx.BinHandle
  let cp = computeLater (fun () -> ctx.CP) ctx.CFG
  let constants = lazy cp.Value.State
  let calls =
    ctx.IndirectCalls
    |> Seq.collect (fun site ->
      match ctx.CallerVertices.TryGetValue site with
      | true, callers -> Seq.choose (tryFindCall hdl ctx.CFG constants) callers
      | _ -> Seq.empty)
    |> Seq.distinct
    |> Seq.toArray
  if hdl.ISA.Arch = Architecture.Intel then
    calls
  else
    let untouched = computeLater (fun () -> ctx.UVA) ctx.CFG
    let tryFindArgument _ = tryFindArgument untouched
    collectStores hdl constants tryFindArgument ctx.CFG
    |> Array.append calls
