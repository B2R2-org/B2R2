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

/// Builds the operands of an instruction as trees that follow the Motorola
/// syntax the disassembler writes: the parts of an effective address in the
/// order it writes them, a value written with a separate minus sign as the
/// negation of the magnitude it writes, and a branch as the displacement from
/// the program counter that it writes.
module internal B2R2.FrontEnd.M68K.OperandExprs

open System
open B2R2
open B2R2.FrontEnd.BinLifter

let private reg r = OperandExpr.Reg(Register.toString r)

let private op kind operands = OperandExpr.Op(kind, operands)

let private custom name operands = op (OperatorKind.Custom name) operands

let private add a b = op OperatorKind.Add [| a; b |]

/// A signed value, which the disassembly writes as its magnitude, after a
/// minus sign of its own where it is negative.
let private signed (v: int64) =
  if v < 0L then op OperatorKind.Neg [| OperandExpr.Imm(uint64 -v) |]
  else OperandExpr.Imm(uint64 v)

let private bigEndian (bytes: byte[]) offset count =
  Array.sub bytes offset count
  |> Array.fold (fun acc b -> (acc <<< 8) ||| uint64 b) 0UL

/// The value of an extended-precision real: a sign and a fifteen-bit exponent,
/// sixteen bits of nothing, and a mantissa with an explicit integer bit.
let private extended bytes =
  let se = bigEndian bytes 0 2
  let mantissa = bigEndian bytes 4 8
  let magnitude =
    if se &&& 0x7fffUL <> 0x7fffUL then
      Math.ScaleB(float mantissa, int (se &&& 0x7fffUL) - 16383 - 63)
    elif mantissa <<< 1 = 0UL then
      Double.PositiveInfinity
    else
      Double.NaN
  if se &&& 0x8000UL = 0UL then magnitude else -magnitude

/// The value of a packed-decimal real: the signs of the mantissa and the
/// exponent, three digits of exponent, and a mantissa of one digit before the
/// point and sixteen after it.
let private packed (bytes: byte[]) =
  let digit i = float ((bytes[i / 2] >>> (4 * (1 - i % 2))) &&& 0xfuy)
  let exponent = digit 1 * 100.0 + digit 2 * 10.0 + digit 3
  let place i = digit i * 10.0 ** float (7 - i)
  let mantissa = Seq.sumBy place [ 7 .. 23 ]
  let exponent = if bytes[0] &&& 0x40uy = 0uy then exponent else -exponent
  let magnitude = mantissa * 10.0 ** exponent
  if bytes[0] &&& 0x80uy = 0uy then magnitude else -magnitude

/// A real immediate, which the disassembly writes as the bits it is held in,
/// as the number those bits hold in the format of the operation.
let private realImm (ins: Instruction) (bytes: byte[]) =
  let value =
    match bytes.Length with
    | 4 -> BitConverter.Int32BitsToSingle(int (bigEndian bytes 0 4)) |> float
    | 8 -> BitConverter.Int64BitsToDouble(int64 (bigEndian bytes 0 8))
    | _ when ins.Size = OperandSize.Packed -> packed bytes
    | _ -> extended bytes
  OperandExpr.FImm value

/// The index register, read at the width the disassembly states and scaled
/// by the factor it writes when that is not one.
let private index (idx: IndexReg) =
  let sized = OperandExpr.Sized((if idx.IsLong then 32 else 16), reg idx.Reg)
  if idx.Scale > 1 then
    op OperatorKind.Mul [| sized; OperandExpr.Imm(uint64 idx.Scale) |]
  else
    sized

let private withIndex expr idx =
  match idx with
  | Some idx -> add expr (index idx)
  | None -> expr

/// The base displacement, which is always written, and the base register.
let private baseAddress (mem: IndexedMem) =
  let disp = signed (int64 mem.BaseDisp)
  match mem.Base with
  | Some r -> add disp (reg r)
  | None -> disp

/// An indexed operand, whose memory indirect forms read the intermediate
/// address the brackets enclose and add the outer displacement to it, the
/// index going inside the brackets when it is added before that read.
let private indexed (mem: IndexedMem) =
  match mem.OuterDisp with
  | None ->
    withIndex (baseAddress mem) mem.Index
  | Some od when mem.IsPreIndexed ->
    let inner = OperandExpr.Deref(withIndex (baseAddress mem) mem.Index)
    add inner (signed (int64 od))
  | Some od ->
    let inner = OperandExpr.Deref(baseAddress mem)
    add (withIndex inner mem.Index) (signed (int64 od))

let private address mem =
  match mem with
  | Direct r -> reg r
  | PostInc r -> op OperatorKind.PostIncrement [| reg r |]
  | PreDec r -> op OperatorKind.PreDecrement [| reg r |]
  | Disp(disp, r) -> add (signed (int64 disp)) (reg r)
  | Indexed mem -> indexed mem

let private range (first, last) =
  if first = last then reg first
  else op OperatorKind.Range [| reg first; reg last |]

/// A register list, as the ranges the disassembly writes, or the zero mask
/// that it writes for a list of no register.
let private regList regs =
  if Array.isEmpty regs then
    op OperatorKind.RegList [| OperandExpr.Imm 0UL |]
  else
    let ranges = Disasm.regListRuns regs |> List.map range
    op OperatorKind.RegList (List.toArray ranges)

let private field opr =
  match opr with
  | OpReg r -> reg r
  | OpImm v -> signed v
  | _ -> Terminator.impossible ()

let private derefReg r = OperandExpr.Deref(reg r)

let rec private ofOperand ins operand =
  match operand with
  | OpReg r -> reg r
  | OpImm v -> signed v
  | OpAddr addr -> OperandExpr.Deref(OperandExpr.Imm addr)
  | OpMem mem -> OperandExpr.Deref(address mem)
  | OpRelAddr disp -> op OperatorKind.PCRelative [| signed (int64 disp) |]
  | OpRegList regs -> regList regs
  | OpCaches caches -> OperandExpr.Sym(Disasm.cachesToString caches)
  | OpFImm bytes -> realImm ins bytes
  | OpRegPair(r1, r2) -> op OperatorKind.Pair [| reg r1; reg r2 |]
  | OpMemPair(r1, r2) -> op OperatorKind.Pair [| derefReg r1; derefReg r2 |]
  | OpBitField(ea, spec) -> bitField ins ea spec

and private bitField ins ea spec =
  custom "bitfield" [| ofOperand ins ea; field spec.Offset; field spec.Width |]

/// The operands of the instruction as trees.
let ofInstruction (ins: Instruction) =
  let operands =
    match ins.Operands with
    | NoOperand -> [||]
    | OneOperand o1 -> [| o1 |]
    | TwoOperands(o1, o2) -> [| o1; o2 |]
    | ThreeOperands(o1, o2, o3) -> [| o1; o2; o3 |]
    | FourOperands(o1, o2, o3, o4) -> [| o1; o2; o3; o4 |]
  Array.map (ofOperand ins) operands
