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
/// disassembly: the operands in the order it writes them, a storage operand
/// as the access at its displacement, index and base, and a relative operand
/// as the offset it adds to or subtracts from the instruction's address.
module internal B2R2.FrontEnd.S390.OperandExprs

open B2R2
open B2R2.FrontEnd.BinLifter

let private reg r = OperandExpr.Reg(Register.toString r)

let private imm (v: uint64) = OperandExpr.Imm v

let private op kind operands = OperandExpr.Op(kind, operands)

/// The offset of a relative operand from the address of the instruction,
/// whose sign the disassembly writes as a word of its own.
let private relative immTyp =
  let offset = Disasm.relativeOffset immTyp
  let signed =
    if offset < 0L then op OperatorKind.Neg [| imm (uint64 -offset) |]
    else imm (uint64 offset)
  op OperatorKind.PCRelative [| signed |]

let private dispValue disp =
  match disp with
  | DispS v -> imm (uint64 (uint32 v))
  | DispU v -> imm (uint64 v)
  | DispS20 bv | DispU12 bv -> imm (bv.ToUInt64())

/// D(X,B) or D(B): the displacement, the index and the base, added up.
let private storage idx b disp =
  let withIndex =
    match idx with
    | Some x -> op OperatorKind.Add [| dispValue disp; reg x |]
    | None -> dispValue disp
  OperandExpr.Deref(op OperatorKind.Add [| withIndex; reg b |])

/// D(L,B): the displacement and the base, with the length between them.
let private storageWithLength (len: Length) b disp =
  let parts = [| dispValue disp; imm (uint64 len); reg b |]
  OperandExpr.Deref(op (OperatorKind.Custom "length") parts)

let private ofOperand opr =
  match opr with
  | OpReg r -> reg r
  | OpImm v -> imm (Disasm.immValue v)
  | OpRImm v -> relative v
  | OpMask m -> imm (uint64 m)
  | OpStore(idx, b, disp) -> storage idx b disp
  | OpStoreLen(len, b, disp) -> storageWithLength len b disp

/// The operands of the instruction as trees.
let ofInstruction (ins: Instruction) =
  Disasm.operandsInOrder ins |> Array.map ofOperand
