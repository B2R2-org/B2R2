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

namespace B2R2.FrontEnd.BinLifter

open System.Collections.Generic

/// <summary>
/// Represents one operand of an instruction as a tree, the same way for every
/// architecture. The tree follows the disassembly rather than the semantics:
/// its leaves, read left to right, are the registers and the values the
/// disassembly shows, in the order it shows them, which is what the <see
/// cref='T:B2R2.FrontEnd.BinLifter.AsmWordKind'/> Variable and Value words of
/// the same operand carry. What the disassembly leaves implicit, the tree
/// leaves out too; a scale of one that is not written, for instance, is not
/// there. Its cases, and those of <see
/// cref='T:B2R2.FrontEnd.BinLifter.OperatorKind'/>, are written qualified,
/// because their names are common ones an architecture uses too.
/// </summary>
[<RequireQualifiedAccess>]
type OperandExpr =
  /// A register, by the name the disassembly gives it.
  | Reg of string
  /// An integer, as the 64 bits of its two's complement: an immediate, a
  /// displacement, a scale, or a branch offset.
  | Imm of uint64
  /// A floating-point immediate.
  | FImm of float
  /// A name that is neither a register nor a value, such as a condition, a
  /// barrier option, or a symbol.
  | Sym of string
  /// An operator applied to its operands, in the order they are written. A
  /// binary operator nests to the left: a+b-c is Sub(Add(a, b), c).
  | Op of OperatorKind * OperandExpr[]
  /// A memory access at the address the operand computes.
  | Deref of OperandExpr
  /// An operand whose width, in bits, the disassembly states, as the ptr
  /// directive of Intel syntax does.
  | Sized of bits: int * OperandExpr

/// Represents the operator of an <see
/// cref='T:B2R2.FrontEnd.BinLifter.OperandExpr'/>. The operators most
/// architectures share have a case of their own, so that an analysis can tell
/// them apart without reading names; any other goes in Custom.
and [<RequireQualifiedAccess>] OperatorKind =
  /// Addition of the operands.
  | Add
  /// Subtraction of the second operand from the first.
  | Sub
  /// Multiplication of the operands, such as an index by its scale.
  | Mul
  /// A shift or an extension of the first operand by the amount of the second,
  /// named as the disassembly names it, such as lsl, asr, or sxtw.
  | Shift of string
  /// A segment and an offset into it, such as fs:[eax] or a far pointer.
  | Segment
  /// The negation of the operand, where the disassembly writes the sign apart
  /// from the value, such as the #-0x4 of a post-indexed step.
  | Neg
  /// A displacement from the address of the instruction, where the
  /// disassembly writes the displacement rather than the address it reaches,
  /// such as the +0x15 of an Intel call or the .-2 of an AVR rjmp. A target
  /// the disassembly writes as an address is a plain Imm instead.
  | PCRelative
  /// A list of registers, such as {r0-r3}.
  | RegList
  /// A run of registers from the first operand to the second, such as d0-d3
  /// or v0.16b - v3.16b.
  | Range
  /// Two registers used as one operand, such as A1:A0 or d0:d1.
  | Pair
  /// An address written back to its base register once it is computed, as a
  /// pre-indexed access [r0, #4]! does. It wraps the address, inside the
  /// Deref of the access; around a register, as in ldm r0!, it says the
  /// register is updated.
  | WriteBack
  /// An access at the base in the first operand, which then moves by the
  /// step in the second, as [x0], #4 does. It wraps the address, inside the
  /// Deref of the access.
  | PostIndex
  /// The base is decremented by the size of the access before it, as -(a7)
  /// does. It wraps the base, inside the Deref of the access.
  | PreDecrement
  /// The base is incremented by the size of the access before it.
  | PreIncrement
  /// The base is decremented by the size of the access after it.
  | PostDecrement
  /// The base is incremented by the size of the access after it, as (a0)+
  /// does.
  | PostIncrement
  /// An element of the first operand, selected by the second, such as
  /// v0.s[1].
  | Index
  /// A write mask: the first operand, written only where the mask in the
  /// second is set.
  | Mask
  /// The elements a mask leaves out of the operand are zeroed rather than
  /// left as they were.
  | Zeroing
  /// One element read into every lane: the first operand broadcast to the
  /// number of lanes in the second.
  | Broadcast
  /// A rounding mode or exception suppression attached to the operand,
  /// named as the disassembly names it, such as rn-sae.
  | Rounding of string
  /// Any other operator, by the name the disassembly gives it.
  | Custom of string

/// Provides functions over the OperandExpr type.
[<RequireQualifiedAccess>]
module OperandExpr =
  let rec private collect (acc: List<OperandExpr>) expr =
    match expr with
    | OperandExpr.Reg _
    | OperandExpr.Imm _
    | OperandExpr.FImm _
    | OperandExpr.Sym _ -> acc.Add expr
    | OperandExpr.Op(_, operands) -> Array.iter (collect acc) operands
    | OperandExpr.Deref operand
    | OperandExpr.Sized(_, operand) -> collect acc operand

  /// Returns the leaves of the operand, in the order they are written.
  [<CompiledName "Leaves">]
  let leaves expr =
    let acc = List<OperandExpr>()
    collect acc expr
    acc.ToArray()
