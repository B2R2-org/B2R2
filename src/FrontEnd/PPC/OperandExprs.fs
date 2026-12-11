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
/// the operands of the mnemonic it is written under, a memory operand as its
/// displacement added to its base, the way it is written, and a bit of the
/// condition register as its field scaled by four plus the name of its bit.
module internal B2R2.FrontEnd.PPC.OperandExprs

open B2R2.FrontEnd.BinLifter

let private reg (r: Register) = OperandExpr.Reg(Register.toString r)

let private imm (v: uint64) = OperandExpr.Imm v

let private op kind operands = OperandExpr.Op(kind, operands)

let private memory disp baseReg =
  OperandExpr.Deref(op OperatorKind.Add [| imm disp; reg baseReg |])

let private crField bi = reg (Disasm.crFieldOf bi)

let private crBit bi =
  let scaled = op OperatorKind.Mul [| imm 4UL; crField bi |]
  let cond = Disasm.getCond bi |> Disasm.condToString |> OperandExpr.Sym
  op OperatorKind.Add [| scaled; cond |]

let private target ins offset = imm (Disasm.branchTarget ins offset)

let private ofOperand ins opr =
  match opr with
  | OprReg r -> OperandExpr.Reg(Disasm.regName r)
  | OprMem(disp, b) -> memory (uint64 (uint32 disp)) b
  | OprMem64(disp, b) -> memory (uint64 disp) b
  | OprImm v -> imm v
  | OprAddr offset -> target ins offset
  | OprBI bi -> crBit bi

let private toArray operands =
  match operands with
  | NoOperand -> [||]
  | OneOperand o1 -> [| o1 |]
  | TwoOperands(o1, o2) -> [| o1; o2 |]
  | ThreeOperands(o1, o2, o3) -> [| o1; o2; o3 |]
  | FourOperands(o1, o2, o3, o4) -> [| o1; o2; o3; o4 |]
  | FiveOperands(o1, o2, o3, o4, o5) -> [| o1; o2; o3; o4; o5 |]
  | SixOperands(o1, o2, o3, o4, o5, o6) -> [| o1; o2; o3; o4; o5; o6 |]

/// The operands of the instruction as trees.
let ofInstruction (ins: Instruction) =
  match Disasm.form ins with
  | Disasm.Full -> toArray ins.Operands |> Array.map (ofOperand ins)
  | Disasm.Bare _ -> [||]
  | Disasm.CrField(_, bi) -> [| crField bi |]
  | Disasm.CrTarget(_, bi, addr) -> [| crField bi; target ins addr |]
  | Disasm.Target(_, addr) -> [| target ins addr |]
  | Disasm.Rotate(_, ra, rs, n) -> [| reg ra; reg rs; imm n |]
