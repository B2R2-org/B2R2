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

namespace B2R2.RearEnd.ROP

open System
open B2R2
open B2R2.BinIR
open B2R2.BinIR.LowUIR
open B2R2.RearEnd.ROP.Simplify

type Reg = string

(* The soft-float arithmetic of x87, as in fmul, builds expressions of about a
   million nodes, which no chain can use and which grow past what memory holds
   once another instruction reads them. *)
module private ExprSize =
  let [<Literal>] Limit = 10000

  /// Returns how many of the given number of nodes are left after counting the
  /// nodes of the given expression, stopping once none are.
  let rec remaining budget e =
    if budget <= 0 then
      budget
    else
      match e with
      | UnOp(Operand = e1)
      | Load(Addr = e1)
      | Cast(Operand = e1)
      | Extract(Operand = e1) ->
        remaining (budget - 1) e1
      | BinOp(Left = e1; Right = e2)
      | RelOp(Left = e1; Right = e2)
      | RoundCtrl(Mode = e1; Body = e2) ->
        remaining (remaining (budget - 1) e1) e2
      | Ite(Cond = e1; TrueExpr = e2; FalseExpr = e3) ->
        remaining (remaining (remaining (budget - 1) e1) e2) e3
      | _ ->
        budget - 1

type Value(expr) =
  let expr =
    if ExprSize.remaining ExprSize.Limit expr <= 0 then
      raise UnsummarizableGadgetException
    else
      simplify expr
  override _.GetHashCode() = expr.GetHashCode()
  override _.Equals x =
    match x with
    | :? Value as x -> expr.Equals <| x.GetExpr()
    | _ -> false
  interface IComparable with
    override this.CompareTo other = this.GetHashCode() - other.GetHashCode()

  member _.GetExpr() = expr

  override _.ToString() = PrettyPrinter.ToString expr

module Value =
  let toLinear (value: Value) =
    match value.GetExpr() with
    | Var(Type = 32<rt>; Name = reg) ->
      Some(reg, 0u)
    | BinOp(Op = BinOpType.ADD
            Left = Var(Type = 32<rt>; Name = reg)
            Right = Num(Value = n))
    | BinOp(Op = BinOpType.ADD
            Left = Num(Value = n)
            Right = Var(Type = 32<rt>; Name = reg)) ->
      Some(reg, n.ToUInt32())
    | BinOp(Op = BinOpType.SUB
            Left = Var(Type = 32<rt>; Name = reg)
            Right = Num(Value = n))
    | BinOp(Op = BinOpType.SUB
            Left = Num(Value = n)
            Right = Var(Type = 32<rt>; Name = reg)) ->
      Some(reg, (BitVector.Neg n).ToUInt32())
    | _ ->
      None

type State =
  { Regs: Map<Reg, Value>
    TempRegs: Map<int, Value>
    Mems: Map<Value, Value>
    SysCall: State list
    SideEff: bool }

module State =
  let inline updateRegs r v regs = Map.add r v regs

  let inline updateMems a v mems = Map.add a v mems

  let initState =
    { Regs = Map.empty
      TempRegs = Map.empty
      Mems = Map.empty
      SysCall = []
      SideEff = false }

  let private getReg state name expr =
    match Map.tryFind name state.Regs with
    | Some v -> v
    | None -> Value expr

  let private getTempReg state name =
    match Map.tryFind name state.TempRegs with
    | Some v -> v
    | None -> failwith $"get T_{name} fail"

  let rec evalExpr state e =
    match e with
    | Var(Name = name) ->
      getReg state name e
    | TempVar(Index = name) ->
      getTempReg state name
    | UnOp(Op = op; Operand = expr) ->
      AST.unop op (getEvalExpr state expr) |> Value
    | BinOp(Op = op; Type = ty; Left = lExpr; Right = rExpr) ->
      AST.binop op (getEvalExpr state lExpr) (getEvalExpr state rExpr) |> Value
    | RelOp(Op = op; Left = lExpr; Right = rExpr) ->
      AST.relop op (getEvalExpr state lExpr) (getEvalExpr state rExpr) |> Value
    | Load(Endian = endian; Type = ty; Addr = expr) ->
      evalLoad state endian ty expr
    | Ite(Cond = cExpr; TrueExpr = tExpr; FalseExpr = fExpr) ->
      AST.ite (getEvalExpr state cExpr)
              (getEvalExpr state tExpr)
              (getEvalExpr state fExpr) |> Value
    | Cast(Kind = kind; Type = ty; Operand = expr) ->
      AST.cast kind ty <| getEvalExpr state expr |> Value
    | Extract(Operand = expr; Type = ty; StartPos = pos) ->
      AST.extract (getEvalExpr state expr) ty pos |> Value
    | RoundCtrl(Mode = mode; Body = body) ->
      AST.roundCtrl (getEvalExpr state mode) (getEvalExpr state body) |> Value
    | _ ->
      Value e // Num, Name, PCVar

  and evalLoad state endian ty expr =
    let addr = evalExpr state expr
    match Map.tryFind addr state.Mems with
    | Some v ->
      let expr = v.GetExpr()
      let vType = Expr.typeOf expr
      if vType = ty then v
      elif vType > ty then AST.extract (v.GetExpr()) ty 0 |> Value
      else AST.load endian ty (addr.GetExpr()) |> Value
    | None ->
      AST.load endian ty (addr.GetExpr()) |> Value

  and getEvalExpr state expr =
    let value = evalExpr state expr
    value.GetExpr()

  let private evalPutTemp state reg value =
    let value = evalExpr state value
    { state with TempRegs = Map.add reg value state.TempRegs }

  let private evalPutVar state reg value =
    let value = evalExpr state value
    { state with Regs = Map.add reg value state.Regs }

  let private evalStore state endian addr value =
    let addr = evalExpr state addr
    let value = evalExpr state value
    { state with Mems = updateMems addr value state.Mems }

  (* A system call writes no register here, though it leaves its result in
     EAX: a gadget with a side effect serves only as the call, which
     Summary.isSysCall judges by what the gadget writes after it. *)
  let private evalSideEff (state: State) = function
    | SysCall | Interrupt 0x80 ->
      { state with SysCall = state :: state.SysCall; SideEff = true }
    | _ ->
      { state with SideEff = true }

  let evalStmt state stmt =
    match stmt with
    | ISMark _ | IEMark _ | LMark _ ->
      state
    | Put(Dst = Var(Name = reg); Src = value) ->
      evalPutVar state reg value
    | Put(Dst = TempVar(Index = reg); Src = value) ->
      evalPutTemp state reg value
    | Store(Endian = endian; Addr = addr; Value = value) ->
      evalStore state endian addr value
    | InterJmp(Target = value) ->
      evalPutVar state "EIP" value
    | SideEffect(Effect = eff) ->
      evalSideEff state eff
    | _ ->
      (* A jump within an instruction, as fcos makes, splits the rest of it
         into paths, which one state cannot follow. *)
      raise UnsummarizableGadgetException
