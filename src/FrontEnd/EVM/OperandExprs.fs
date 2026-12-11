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

/// Builds the operands of an EVM instruction as trees that follow its
/// disassembly. The only operand the machine writes into its code is the item
/// a push places on the stack; every other instruction takes what it works on
/// from the stack and names nothing.
module internal B2R2.FrontEnd.EVM.OperandExprs

open B2R2
open B2R2.FrontEnd.BinLifter

/// The item a push carries, if the opcode is one carrying an item.
let private pushedItem opcode =
  match opcode with
  | PUSH1 v
  | PUSH2 v
  | PUSH3 v
  | PUSH4 v
  | PUSH5 v
  | PUSH6 v
  | PUSH7 v
  | PUSH8 v
  | PUSH9 v
  | PUSH10 v
  | PUSH11 v
  | PUSH12 v
  | PUSH13 v
  | PUSH14 v
  | PUSH15 v
  | PUSH16 v
  | PUSH17 v
  | PUSH18 v
  | PUSH19 v
  | PUSH20 v
  | PUSH21 v
  | PUSH22 v
  | PUSH23 v
  | PUSH24 v
  | PUSH25 v
  | PUSH26 v
  | PUSH27 v
  | PUSH28 v
  | PUSH29 v
  | PUSH30 v
  | PUSH31 v
  | PUSH32 v -> ValueSome v
  | _ -> ValueNone

/// The item as an integer when it fits the sixty-four bits an integer leaf
/// holds. A wider one has no integer leaf to go in, so it stays the name its
/// hexadecimal digits spell, as the disassembly writes it.
let private ofItem (v: BitVector) =
  let n = v.ToBigInt()
  if n <= bigint System.UInt64.MaxValue then OperandExpr.Imm(uint64 n)
  else OperandExpr.Sym(v.ToValueString())

/// The operands of the instruction as trees.
let ofInstruction (ins: Instruction) =
  match pushedItem ins.Opcode with
  | ValueSome v -> [| ofItem v |]
  | ValueNone -> [||]
