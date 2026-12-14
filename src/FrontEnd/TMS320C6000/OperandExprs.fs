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

/// Builds the operands of an instruction as trees that follow the TMS320C6000
/// syntax the disassembler writes: a register pair as the two registers it
/// writes with a colon between them, and a memory operand as an access to the
/// base register, modified the way the signs written around it say, by the
/// offset written in brackets after it.
module internal B2R2.FrontEnd.TMS320C6000.OperandExprs

open B2R2.FrontEnd.BinLifter

let private reg r = OperandExpr.Reg(Register.toString r)

let private op kind operands = OperandExpr.Op(kind, operands)

let private add a b = op OperatorKind.Add [| a; b |]

let private sub a b = op OperatorKind.Sub [| a; b |]

let private writeBack addr = op OperatorKind.WriteBack [| addr |]

let private postIndex baseR step = op OperatorKind.PostIndex [| baseR; step |]

let private ofOffset offset =
  match offset with
  | OffsetR r -> reg r
  | UCst5 v | UCst15 v -> OperandExpr.Imm v

/// An address whose offset is written: an offset from the base, which a
/// preincrement or a predecrement writes back to it, and a step the base
/// moves by after the access for a postincrement or a postdecrement.
let private offsetAddress baseR modification offset =
  let baseR, offset = reg baseR, ofOffset offset
  match modification with
  | NegativeOffset -> sub baseR offset
  | PositiveOffset -> add baseR offset
  | PreDecrement -> writeBack (sub baseR offset)
  | PreIncrement -> writeBack (add baseR offset)
  | PostDecrement -> postIndex baseR (op OperatorKind.Neg [| offset |])
  | PostIncrement -> postIndex baseR offset

/// An address whose offset is left out, which leaves the base on its own or
/// stepped by the amount the access implies.
let private bareAddress baseR modification =
  let baseR = reg baseR
  match modification with
  | NegativeOffset | PositiveOffset -> baseR
  | PreDecrement -> op OperatorKind.PreDecrement [| baseR |]
  | PreIncrement -> op OperatorKind.PreIncrement [| baseR |]
  | PostDecrement -> op OperatorKind.PostDecrement [| baseR |]
  | PostIncrement -> op OperatorKind.PostIncrement [| baseR |]

let private memory baseR modification offset =
  let address =
    if Disasm.isOffsetWritten offset then
      offsetAddress baseR modification offset
    else
      bareAddress baseR modification
  OperandExpr.Deref address

let private ofOperand operand =
  match operand with
  | OpReg r -> reg r
  | RegisterPair(r1, r2) -> op OperatorKind.Pair [| reg r1; reg r2 |]
  | OprMem(baseR, modification, offset) -> memory baseR modification offset
  | Immediate v -> OperandExpr.Imm v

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
  | FourOperands(opr1, opr2, opr3, opr4) ->
    [| ofOperand opr1; ofOperand opr2; ofOperand opr3; ofOperand opr4 |]
