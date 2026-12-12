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

/// <summary>
/// Builds the operands of an instruction as trees that follow its disassembly:
/// the operands in the order it writes them, and a memory operand as the
/// displacement and the base register it writes.
///
/// A displacement is the bits of the 32-bit word it was widened to, as the
/// disassembly writes it, rather than a signed number.
/// </summary>
module internal B2R2.FrontEnd.Alpha.OperandExprs

open B2R2.FrontEnd.BinLifter

let private reg r = OperandExpr.Reg(Register.toString r)

let private disp (d: Disp) = OperandExpr.Imm(uint64 (uint32 d))

/// A displacement counted from a base, both in the order the disassembly
/// writes them: the displacement ahead of the base in parentheses.
let private memory b d =
  OperandExpr.Deref(OperandExpr.Op(OperatorKind.Add, [| disp d; reg b |]))

/// Whether the instruction branches to the address its base register holds,
/// rather than reaching memory there.
let private isJump (ins: Instruction) =
  match ins.Opcode with
  | Opcode.JMP | Opcode.JSR | Opcode.RET | Opcode.JSR_COROUTINE -> true
  | _ -> false

/// A register named alone in parentheses: the target of a jump, or else the
/// memory it reaches.
let private ofBase ins b =
  if isJump ins then reg b else OperandExpr.Deref(reg b)

/// A branch, which the disassembly writes as its displacement.
let private relative d =
  OperandExpr.Op(OperatorKind.PCRelative, [| disp d |])

let private ofOperand ins opr =
  match opr with
  | OprReg r -> reg r
  | OprImm v -> OperandExpr.Imm v
  | OprAddr d -> relative d
  | OprMem(b, d) -> memory b d
  | OprBase b -> ofBase ins b

let private toArray operands =
  match operands with
  | NoOperand -> [||]
  | OneOperand o1 -> [| o1 |]
  | TwoOperands(o1, o2) -> [| o1; o2 |]
  | ThreeOperands(o1, o2, o3) -> [| o1; o2; o3 |]

/// The operands of the instruction as trees.
let ofInstruction (ins: Instruction) =
  toArray ins.Operands |> Array.map (ofOperand ins)

// vim: set tw=80 sts=2 sw=2:
