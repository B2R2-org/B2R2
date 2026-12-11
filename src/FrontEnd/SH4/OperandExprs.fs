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

/// Builds the operands of an instruction as trees that follow the SH4 syntax
/// the disassembler writes: an @ operand as an access to the address written
/// after it, in the order it writes the parts of that address, and a branch
/// as the distance from the program counter that it is written as.
module internal B2R2.FrontEnd.SH4.OperandExprs

open B2R2.FrontEnd.BinLifter

let private reg r = OperandExpr.Reg(Register.toString r)

let private imm (v: Const) = OperandExpr.Imm(uint64 (int64 v))

let private op kind operands = OperandExpr.Op(kind, operands)

let private add a b = op OperatorKind.Add [| a; b |]

let private pcRel disp = op OperatorKind.PCRelative [| imm disp |]

let private deref addr = OperandExpr.Deref addr

let private ofMode mode =
  match mode with
  | Regdir r -> reg r
  | RegIndir r -> deref (reg r)
  | RegIndirPostInc r -> deref (op OperatorKind.PostIncrement [| reg r |])
  | RegIndirPreDec r -> deref (op OperatorKind.PreDecrement [| reg r |])
  | RegIndirDisp(disp, r)
  | GBRIndirDisp(disp, r)
  | PCRelDisp(disp, r) -> deref (add (imm disp) (reg r))
  | IdxRegIndir(idx, r)
  | IdxGBRIndir(idx, r) -> deref (add (reg idx) (reg r))
  | PCRelative disp -> pcRel disp
  | Imm v -> imm v

let private ofOperand operand =
  match operand with
  | OpReg mode -> ofMode mode
  | OpImm v -> OperandExpr.Imm(uint64 (uint32 v))
  | OpAddr disp -> pcRel disp

/// The operands of the instruction as trees.
let ofInstruction (ins: Instruction) =
  match ins.Operands with
  | NoOperand ->
    [||]
  | OneOperand opr ->
    [| ofOperand opr |]
  | TwoOperands(opr1, opr2) ->
    [| ofOperand opr1; ofOperand opr2 |]
  | ThreeOperands(opr1, opr2, opr3) ->
    [| ofOperand opr1; ofOperand opr2; ofOperand opr3 |]
