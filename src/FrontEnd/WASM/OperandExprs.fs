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

/// Builds the operands of a WebAssembly instruction as trees that follow its
/// disassembly. The machine takes what it computes on from the stack, so what
/// an instruction names is an immediate: a constant, an index into one of the
/// module's spaces, a type, a field of a memory argument, or a lane.
module internal B2R2.FrontEnd.WASM.OperandExprs

open System
open B2R2
open B2R2.FrontEnd.BinLifter

let private imm (v: uint64) = OperandExpr.Imm v

let private signed (v: int64) = imm (uint64 v)

/// A type the disassembly writes either by name or, for a code it has no name
/// for, as the number itself.
let private namedOrNumber text t =
  if text = string t then signed (int64 t) else OperandExpr.Sym text

/// A blocktype, or a value type of select. A type index is the index the
/// disassembly writes inside type[], and the empty blocktype is nothing at
/// all, since the disassembly writes nothing for it.
let private ofType t =
  match Disasm.typeToString t with
  | "" ->
    ValueNone
  | _ when t >= 0 ->
    ValueSome(OperandExpr.Op(OperatorKind.Custom "type", [| imm (uint64 t) |]))
  | text ->
    ValueSome(namedOrNumber text t)

let private f32Of (bv: BitVector) =
  OperandExpr.FImm(float (BitConverter.UInt32BitsToSingle(bv.ToUInt32())))

let private f64Of (bv: BitVector) =
  OperandExpr.FImm(BitConverter.UInt64BitsToDouble(bv.ToUInt64()))

/// A v128 constant or a shuffle's lanes, which the disassembly writes as four
/// 32-bit words, lowest first.
let private v128Of (words: BitVector[]) =
  let words = words |> Array.map (fun w -> imm (w.ToUInt64()))
  OperandExpr.Op(OperatorKind.Custom "v128", words)

let private ofOperand opr =
  match opr with
  | Type t -> ofType t
  | I32 v -> ValueSome(signed (int64 v))
  | I64 v -> ValueSome(signed v)
  | F32 bv -> ValueSome(f32Of bv)
  | F64 bv -> ValueSome(f64Of bv)
  | V128(w1, w2, w3, w4) -> ValueSome(v128Of [| w1; w2; w3; w4 |])
  | RefType t -> ValueSome(namedOrNumber (Disasm.refTypeToString t) t)
  | Index v | Alignment v | Address v -> ValueSome(imm (uint64 v))
  | LaneIndex v | ConsistencyModel v -> ValueSome(imm (uint64 v))

let private operandsOf (ins: Instruction) =
  match ins.Operands with
  | NoOperand -> []
  | OneOperand o -> [ o ]
  | TwoOperands(o1, o2) -> [ o1; o2 ]
  | ThreeOperands(o1, o2, o3) -> [ o1; o2; o3 ]
  | Operands oprs -> oprs

/// The operands of the instruction as trees, leaving out those the
/// disassembly writes nothing for.
let ofInstruction (ins: Instruction) =
  operandsOf ins
  |> List.choose (ofOperand >> ValueOption.toOption)
  |> List.toArray
