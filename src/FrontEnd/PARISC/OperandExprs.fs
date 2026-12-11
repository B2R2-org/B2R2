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

/// Builds the operands of an instruction as trees that follow its
/// disassembly: a memory operand as the access at its offset, space and base,
/// in the order the disassembly writes them, and a branch target as the
/// address it writes.
module internal B2R2.FrontEnd.PARISC.OperandExprs

open B2R2
open B2R2.FrontEnd.BinLifter

let private reg r = OperandExpr.Reg(Register.toString r)

let private imm (v: uint64) = OperandExpr.Imm v

let private op kind operands = OperandExpr.Op(kind, operands)

/// The base, with the space ahead of it when the disassembly writes one.
let private spaceAndBase space b =
  if Disasm.printSpace space then
    op OperatorKind.Segment [| reg (Option.get space); reg b |]
  else
    reg b

/// The offset, written ahead of the parentheses, added to what they hold.
let private address b space offset =
  let inner = spaceAndBase space b
  match offset with
  | Some(Imm off) -> op OperatorKind.Add [| imm (uint64 off); inner |]
  | Some(Reg off) -> op OperatorKind.Add [| reg off; inner |]
  | None -> inner

let private ofOperand (ins: Instruction) opr =
  match opr with
  | OpReg r -> reg r
  | OpImm v | OpShiftAmount v -> imm v
  | OpMem(b, space, offset, _) -> OperandExpr.Deref(address b space offset)
  | OpAddr(Relative offset) -> imm (ins.Address + uint64 offset)
  | OpAddr(RelativeBase(b, off)) -> op OperatorKind.Add [| imm off; reg b |]

let private toArray operands =
  match operands with
  | NoOperand -> [||]
  | OneOperand o1 -> [| o1 |]
  | TwoOperands(o1, o2) -> [| o1; o2 |]
  | ThreeOperands(o1, o2, o3) -> [| o1; o2; o3 |]
  | FourOperands(o1, o2, o3, o4) -> [| o1; o2; o3; o4 |]
  | FiveOperands(o1, o2, o3, o4, o5) -> [| o1; o2; o3; o4; o5 |]

/// The operands of the instruction as trees.
let ofInstruction (ins: Instruction) =
  toArray ins.Operands |> Array.map (ofOperand ins)
