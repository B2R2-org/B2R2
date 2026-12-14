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

/// Builds the operand of a CIL instruction as a tree that follows its
/// disassembly. What an instruction works on comes from the evaluation stack,
/// so the one operand it may carry is a number: a variable by its index, a
/// constant, a metadata token, the address a branch reaches, or the table of
/// addresses a switch may reach.
module internal B2R2.FrontEnd.CIL.OperandExprs

open B2R2.FrontEnd.BinLifter

let private imm (v: uint64) = OperandExpr.Imm v

/// The targets of a switch, which the disassembly writes as one list in
/// parentheses, in the order its table has them.
let private targets addrs =
  let targets = addrs |> List.map imm |> List.toArray
  OperandExpr.Op(OperatorKind.Custom "list", targets)

let private ofOperand opr =
  match opr with
  | OprVar idx -> imm (uint64 idx)
  | OprI4 v -> imm (uint64 (int64 v))
  | OprI8 v -> imm (uint64 v)
  | OprR4 v -> OperandExpr.FImm(float v)
  | OprR8 v -> OperandExpr.FImm v
  | OprTarget target -> imm target
  | OprTargets addrs -> targets addrs
  | OprToken token -> imm (uint64 token)
  | OprByte b -> imm (uint64 b)

/// The operands of the instruction as trees.
let ofInstruction (ins: Instruction) =
  match ins.Operands with
  | NoOperand -> [||]
  | OneOperand opr -> [| ofOperand opr |]

// vim: set tw=80 sts=2 sw=2:
