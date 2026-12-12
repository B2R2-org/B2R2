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

/// Builds the operands of an eBPF instruction as trees that follow its
/// disassembly: a register by its name, a number as the bits the disassembly
/// writes, the memory a load or a store reaches as the register it starts from
/// plus how far it reaches, and a jump as the distance it names.
module internal B2R2.FrontEnd.BPF.OperandExprs

open B2R2.FrontEnd.BinLifter

let private reg r = OperandExpr.Reg(Register.toString r)

/// The memory an operand reaches. Its distance is written after a plus sign
/// as the bits of the halfword widened to a word, so a negative one is the
/// word those bits make rather than a subtraction.
let private memory baseReg (disp: Disp) =
  let addr = [| reg baseReg; OperandExpr.Imm(uint64 (uint32 disp)) |]
  OperandExpr.Deref(OperandExpr.Op(OperatorKind.Add, addr))

/// A jump, which the disassembly writes as the distance it goes.
let private relative rel =
  OperandExpr.Op(OperatorKind.PCRelative, [| OperandExpr.Imm(uint64 rel) |])

let private ofOperand opr =
  match opr with
  | OprReg r -> reg r
  | OprImm v -> OperandExpr.Imm v
  | OprMem(baseReg, disp) -> memory baseReg disp
  | OprAddr rel -> relative rel

/// The operands of the instruction as trees.
let ofInstruction (ins: Instruction) =
  match ins.Operands with
  | NoOperand -> [||]
  | OneOperand o -> [| ofOperand o |]
  | TwoOperands(o1, o2) -> [| ofOperand o1; ofOperand o2 |]
  | ThreeOperands(o1, o2, o3) -> [| ofOperand o1; ofOperand o2; ofOperand o3 |]
