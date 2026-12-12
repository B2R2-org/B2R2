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

/// Builds the operands of an instruction as trees that follow its disassembly:
/// the operands in the order it writes them, a memory operand as the offset
/// and the base it writes, and a branch as the address it writes.
module internal B2R2.FrontEnd.MIPS.OperandExprs

open B2R2.FrontEnd.BinLifter

let private reg ins r = OperandExpr.Reg(Disasm.regToString ins r)

let private imm (v: uint64) = OperandExpr.Imm v

let private op kind operands = OperandExpr.Op(kind, operands)

/// An offset counted from a base, both in the order the disassembly writes
/// them: the offset ahead of the base in parentheses.
let private memory ins b offset =
  let offset =
    match offset with
    | Imm off -> imm (uint64 off)
    | Reg r -> reg ins r
  OperandExpr.Deref(op OperatorKind.Add [| offset; reg ins b |])

/// A branch target, as the address the disassembly writes for it.
let private target (ins: Instruction) jumpTarget =
  match jumpTarget with
  | Relative offset -> imm (ins.Address + uint64 offset)
  | Region index -> imm (JumpTarget.regionTarget ins.Address ins.WordSize index)

let private regList ins regs =
  op OperatorKind.RegList (regs |> List.map (reg ins) |> Array.ofList)

/// The tree of an operand, or None for one the disassembly does not write.
let private ofOperand ins opr =
  match opr with
  | OpReg r -> Some(reg ins r)
  | OpImm v
  | OpShiftAmount v -> Some(imm v)
  | OpMem(b, offset, _) -> Some(memory ins b offset)
  | OpAddr jumpTarget -> Some(target ins jumpTarget)
  | OpRegList [] -> None
  | OpRegList regs -> Some(regList ins regs)
  | GoToLabel _ -> raise InvalidOperandException

let private toArray operands =
  match operands with
  | NoOperand -> [||]
  | OneOperand o1 -> [| o1 |]
  | TwoOperands(o1, o2) -> [| o1; o2 |]
  | ThreeOperands(o1, o2, o3) -> [| o1; o2; o3 |]
  | FourOperands(o1, o2, o3, o4) -> [| o1; o2; o3; o4 |]

/// The operands of the instruction as trees.
let ofInstruction (ins: Instruction) =
  toArray ins.Operands |> Array.choose (ofOperand ins)
