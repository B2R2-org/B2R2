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

namespace B2R2.FrontEnd.SPARC

open System
open B2R2
open B2R2.FrontEnd.BinLifter

/// Represents a parser for SPARC instructions.
type Parser(wordSize, reader) =
  let lifter =
    { new ILiftable with
        member _.Lift(ins, builder) = Lifter.translate ins builder
        member _.Disasm(ins, builder) = Disasm.disasm ins builder; builder
        member _.Express ins = OperandExprs.ofInstruction ins }

  /// Gives a transfer the instruction in its delay slot, read from the bytes
  /// right after it. A transfer whose bytes end with it, or go on with bytes
  /// that hold no instruction, gets none, and is told which of the two.
  let withDelaySlot (ins: Instruction) (span: ByteSpan) =
    let rest = span.Slice(int ins.Length)
    if ins.HasDelaySlot && not rest.IsEmpty then
      try
        let slotAddr = ins.NextAddress
        let slot = ParsingMain.parse lifter rest reader wordSize slotAddr
        ins.DelaySlot <- Some slot
      with e when not (Terminator.isCritical e) ->
        ins.HasUndecodableSlot <- true
    else
      ()
    ins

  /// Creates a parser for SPARC's default address width.
  new(reader) = Parser(WordSize.Bit64, reader)

  interface IInstructionParsable with
    member _.MaxInstructionSize = 4

    member _.InstructionAlignment = 4

    member _.Parse(span: ByteSpan, addr) =
      try
        let ins = ParsingMain.parse lifter span reader wordSize addr
        withDelaySlot ins span :> IInstruction
      with e when not (Terminator.isCritical e) ->
        raise ParsingFailureException

    member this.Parse(bs: byte[], addr) =
      (this :> IInstructionParsable).Parse(ReadOnlySpan bs, addr)
