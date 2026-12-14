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
module internal B2R2.FrontEnd.RISCV.OperandExprs

open B2R2
open B2R2.FrontEnd.BinLifter

let private reg r = OperandExpr.Reg(Register.toString r)

let private imm (v: uint64) = OperandExpr.Imm v

let private op kind operands = OperandExpr.Op(kind, operands)

/// The offset written ahead of a base in parentheses, added to it.
let private offsetFrom b (off: uint64) =
  op OperatorKind.Add [| imm off; reg b |]

let private memory b offset =
  match offset with
  | Some(Imm off) -> OperandExpr.Deref(offsetFrom b (uint64 off))
  | None -> OperandExpr.Deref(reg b)

/// A relative branch target, as the address the disassembly writes for it,
/// computed in the width the architecture addresses with.
let private relative (ins: Instruction) (offset: int64) =
  let target = ins.Address + uint64 offset
  if ins.WordSize = WordSize.Bit32 then imm (target &&& 0xFFFFFFFFUL)
  else imm target

/// The names of the parts a flag operand writes, leaving out the empty ones.
let private names kind (parts: string list) =
  match List.filter ((<>) "") parts with
  | [] ->
    None
  | parts ->
    let syms = parts |> List.map OperandExpr.Sym |> Array.ofList
    Some(op (OperatorKind.Custom kind) syms)

let private ordering aq rl =
  [ (if aq then "aq" else ""); (if rl then "rl" else "") ]
  |> names "ordering"

let private fence pred succ =
  [ Disasm.fenceMaskToString pred; Disasm.fenceMaskToString succ ]
  |> names "fence"

let private roundMode rm =
  if rm = RoundMode.DYN then None
  else Some(OperandExpr.Sym(Disasm.roundModeToString rm))

/// The tree of an operand, or None for one the disassembly does not write.
let private ofOperand ins opr =
  match opr with
  | OpReg r -> Some(reg r)
  | OpImm v
  | OpShiftAmount v -> Some(imm v)
  | OpMem(b, offset, _) -> Some(memory b offset)
  | OpAddr(Relative offset) -> Some(relative ins offset)
  | OpAddr(RelativeBase(b, off)) -> Some(offsetFrom b off)
  | OpAtomMemOperation(aq, rl) -> ordering aq rl
  | OpFenceMask(pred, succ) -> fence pred succ
  | OpRoundMode rm -> roundMode rm
  | OpCSR csr -> Some(imm (uint64 csr))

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
  toArray ins.Operands |> Array.choose (ofOperand ins)
