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

/// Builds the operands of an instruction as trees that follow the AVR syntax
/// the disassembler writes: a relative branch as the distance it is written
/// as, and a pointer register with the decrement, increment or displacement
/// written around it.
module internal B2R2.FrontEnd.AVR.OperandExprs

open B2R2.FrontEnd.BinLifter

let private reg r = OperandExpr.Reg(Register.toString r)

let private imm (v: int64) = OperandExpr.Imm(uint64 v)

let private op kind operands = OperandExpr.Op(kind, operands)

/// The address a pointer register gives, as written: Y+q, -X, X+ or X.
let private address mode =
  match mode with
  | DispMode(r, c) -> op OperatorKind.Add [| reg r; imm (int64 c) |]
  | PreIdxMode r -> op OperatorKind.PreDecrement [| reg r |]
  | PostIdxMode r -> op OperatorKind.PostIncrement [| reg r |]
  | UnchMode r -> reg r

/// An address written out in full, which a direct load or store reaches and
/// a long jump or call goes to.
let private absolute (ins: Instruction) (target: Const) =
  match ins.Opcode with
  | Opcode.LDS | Opcode.STS -> OperandExpr.Deref(imm (int64 target))
  | _ -> imm (int64 target)

let private ofOperand ins operand =
  match operand with
  | OprReg r -> reg r
  | OprImm k -> imm (int64 (uint32 k))
  | OprAddr shift -> op OperatorKind.PCRelative [| imm (int64 shift) |]
  | OprAbsAddr target -> absolute ins target
  | OprMemory mode -> OperandExpr.Deref(address mode)

/// The operands of the instruction as trees.
let ofInstruction (ins: Instruction) =
  match ins.Operands with
  | NoOperand -> [||]
  | OneOperand opr -> [| ofOperand ins opr |]
  | TwoOperands(opr1, opr2) -> [| ofOperand ins opr1; ofOperand ins opr2 |]
