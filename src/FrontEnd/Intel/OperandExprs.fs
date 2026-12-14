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

/// Builds the operands of an instruction as trees that follow Intel syntax:
/// the operands in the order it writes them, the address of a memory operand
/// in the order it writes its parts, and the EVEX decorations it writes after
/// an operand wrapped around that operand.
module internal B2R2.FrontEnd.Intel.OperandExprs

open B2R2
open B2R2.FrontEnd.BinLifter

let private reg r = OperandExpr.Reg(Register.toString r)

let private imm (v: uint64) = OperandExpr.Imm v

let private op kind operands = OperandExpr.Op(kind, operands)

let private ofScaledIndex (struct (index, scale: Scale)) =
  if scale = Scale.X1 then reg index
  else op OperatorKind.Mul [| reg index; imm (uint64 (int scale)) |]

/// The base and the scaled index, the terms written ahead of a displacement.
let private baseAndIndex (opr: Operand) =
  match opr.MemBase, opr.MemIndex with
  | ValueSome b, ValueSome si ->
    ValueSome(op OperatorKind.Add [| reg b; ofScaledIndex si |])
  | ValueSome b, ValueNone ->
    ValueSome(reg b)
  | ValueNone, ValueSome si ->
    ValueSome(ofScaledIndex si)
  | ValueNone, ValueNone ->
    ValueNone

/// A displacement following other terms, which Intel syntax writes with its
/// sign, so a negative one is subtracted.
let private addDisp terms (disp: int64) =
  if disp < 0L then op OperatorKind.Sub [| terms; imm (uint64 -disp) |]
  else op OperatorKind.Add [| terms; imm (uint64 disp) |]

/// A displacement standing alone, which Intel syntax writes unsigned, in the
/// width of an address.
let private bareDisp wordSize (disp: int64) =
  let mask = WordSize.toRegType wordSize |> RegType.makeMask |> uint64
  imm (uint64 disp &&& mask)

let private address (ins: Instruction) (opr: Operand) =
  match baseAndIndex opr, opr.MemDisp with
  | ValueSome terms, ValueSome disp -> addDisp terms disp
  | ValueSome terms, ValueNone -> terms
  | ValueNone, ValueSome disp -> bareDisp ins.WordSize disp
  | ValueNone, ValueNone -> op OperatorKind.Add [||]

let private withSegment (ins: Instruction) addr =
  match Prefix.getSegment ins.Prefixes with
  | Some seg -> op OperatorKind.Segment [| reg seg; addr |]
  | None -> addr

let private memory (ins: Instruction) (opr: Operand) =
  let access = address ins opr |> withSegment ins |> OperandExpr.Deref
  if Disasm.IntelSyntax.ptrDirective ins opr.Size = "" then access
  else OperandExpr.Sized(int opr.Size, access)

let private immediate (ins: Instruction) (opr: Operand) =
  imm (uint64 (opr.Value &&& Disasm.getMask ins.MainOperationSize))

let private farTarget (opr: Operand) =
  let selector = imm (uint64 opr.Selector)
  op OperatorKind.Segment [| selector; imm (uint64 opr.Value) |]

let private relative (opr: Operand) =
  op OperatorKind.PCRelative [| imm (uint64 opr.Value) |]

let private ofOperand ins (opr: Operand) =
  match opr.Kind with
  | OperandKind.Reg -> reg opr.Register
  | OperandKind.Mem -> memory ins opr
  | OperandKind.Imm -> immediate ins opr
  | OperandKind.Absolute -> farTarget opr
  | OperandKind.Relative -> relative opr
  | _ -> Terminator.impossible ()

let private withMask (ins: Instruction) expr =
  let masked =
    match ins.OpMask with
    | ValueSome k -> op OperatorKind.Mask [| expr; reg k |]
    | ValueNone -> expr
  if ins.IsZeroing then op OperatorKind.Zeroing [| masked |] else masked

let private withBroadcast ins expr =
  match Disasm.broadcastLanes ins with
  | ValueSome lanes -> op OperatorKind.Broadcast [| expr; imm (uint64 lanes) |]
  | ValueNone -> expr

let private withRounding ins expr =
  match Disasm.evexPrefixOf ins with
  | ValueSome ePrx ->
    op (OperatorKind.Rounding(Disasm.roundingText ePrx)) [| expr |]
  | ValueNone ->
    expr

/// Wraps an operand in the decorations Intel syntax writes after it, in the
/// order it writes them; which operand each belongs to goes by position, as
/// it does in the disassembly.
let private decorate ins roundingIdx idx (opr: Operand) expr =
  expr
  |> (if idx = 0 then withMask ins else id)
  |> (if opr.Kind = OperandKind.Mem then withBroadcast ins else id)
  |> (if idx = roundingIdx then withRounding ins else id)

/// The operands of the instruction as trees.
let ofInstruction (ins: Instruction) =
  let count = Operands.count ins.Operands
  let roundingIdx = Disasm.roundingOperandIndex ins count
  Array.init count (fun i ->
    let opr = Operands.item i ins.Operands
    ofOperand ins opr |> decorate ins roundingIdx i opr)
