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
/// disassembly: the two operands a memory access adds up as one access, the
/// completers of a branch as names ahead of its other operands, and every
/// other operand as written.
module internal B2R2.FrontEnd.SPARC.OperandExprs

open B2R2
open B2R2.FrontEnd.BinLifter

let private reg r = OperandExpr.Reg(Register.toString r)

/// A constant, as the 32 bits the disassembly writes in hex.
let private imm (k: Const) = OperandExpr.Imm(uint64 (uint32 k))

let private sym name = OperandExpr.Sym name

let private op kind operands = OperandExpr.Op(kind, operands)

let private ofOperand opr =
  match opr with
  | OprReg r | OprPriReg r -> reg r
  | OprImm k -> imm k
  | OprAddr k -> op OperatorKind.PCRelative [| imm k |]
  | OprCC cc -> OperandExpr.Reg(ConditionCode.toString cc)
  | OprMemory _ -> Terminator.impossible ()

let private sum opr1 opr2 =
  op OperatorKind.Add [| ofOperand opr1; ofOperand opr2 |]

let private memory opr1 opr2 = OperandExpr.Deref(sum opr1 opr2)

let private annulled annul =
  match annul with
  | OprImm 0b0 -> [||]
  | OprImm 0b1 -> [| sym "a" |]
  | _ -> Terminator.impossible ()

let private predicted predict =
  match predict with
  | OprImm 0b0 -> sym "pn"
  | OprImm 0b1 -> sym "pt"
  | _ -> Terminator.impossible ()

let private ofTwo (ins: Instruction) opr1 opr2 =
  match ins.Opcode, opr1 with
  | op, _ when Disasm.isCCBranch op ->
    Array.append (annulled opr1) [| ofOperand opr2 |]
  | Opcode.SETHI, OprImm _ ->
    [| op (OperatorKind.Custom "hi") [| ofOperand opr1 |]; ofOperand opr2 |]
  | _ ->
    [| ofOperand opr1; ofOperand opr2 |]

let private ofThree (ins: Instruction) opr1 opr2 opr3 =
  match ins.Opcode with
  | op when Disasm.isLoad op -> [| memory opr1 opr2; ofOperand opr3 |]
  | op when Disasm.isStore op -> [| ofOperand opr1; memory opr2 opr3 |]
  | Opcode.JMPL -> [| sum opr1 opr2; ofOperand opr3 |]
  | _ -> [| ofOperand opr1; ofOperand opr2; ofOperand opr3 |]

let private ofFour (ins: Instruction) opr1 opr2 opr3 opr4 =
  match ins.Opcode with
  | op when Disasm.isPredictedBranch op ->
    let flags = Array.append (annulled opr3) [| predicted opr4 |]
    Array.append flags [| ofOperand opr1; ofOperand opr2 |]
  | op when Disasm.isAltLoad op ->
    [| memory opr1 opr2; ofOperand opr3; ofOperand opr4 |]
  | op when Disasm.isAltStore op ->
    [| ofOperand opr1; memory opr2 opr3; ofOperand opr4 |]
  | op when Disasm.isCompareAndSwap op ->
    let addr = OperandExpr.Deref(ofOperand opr1)
    [| addr; ofOperand opr2; ofOperand opr3; ofOperand opr4 |]
  | _ ->
    [| ofOperand opr1; ofOperand opr2; ofOperand opr3; ofOperand opr4 |]

/// The operands of the instruction as trees.
let ofInstruction (ins: Instruction) =
  match ins.Operands with
  | NoOperand ->
    [||]
  | OneOperand opr ->
    [| ofOperand opr |]
  | TwoOperands(opr1, opr2) ->
    ofTwo ins opr1 opr2
  | ThreeOperands(opr1, opr2, opr3) ->
    ofThree ins opr1 opr2 opr3
  | FourOperands(opr1, opr2, opr3, opr4) ->
    ofFour ins opr1 opr2 opr3 opr4
  | FiveOperands(opr1, opr2, opr3, opr4, opr5) ->
    Array.map ofOperand [| opr1; opr2; opr3; opr4; opr5 |]
