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

namespace B2R2.FrontEnd.AVR

open System
open B2R2
open B2R2.FrontEnd.BinLifter

/// Represents a parser for AVR instructions. The ISA names the core, which the
/// lifter needs even though decoding does not: a call frame on avr6 holds three
/// bytes of return address where every earlier core holds two.
type Parser(isa: ISA, reader) =
  let core = isa.AVRCore

  (* A relative branch wraps around the end of program memory, so its target is
     taken modulo the part's program size; zero when nothing said how big that
     is, in which case no wrap is applied and a branch that relied on one runs
     off the end rather than quietly landing somewhere plausible. *)
  let pcMask =
    match isa.AVRProgramSize with
    | 0UL -> 0UL
    | size -> size - 1UL

  let lifter =
    { new ILiftable with
        member _.Lift(ins, builder) =
          Lifter.translate core pcMask ins builder
        member _.Disasm(ins, builder) = Disasm.disasm ins builder; builder
        member _.Express ins = OperandExprs.ofInstruction ins }

  /// Constructs a parser for a core whose program counter fits in two bytes,
  /// which is every AVR core up to avr51.
  new(reader) = Parser(ISA AVRCore.Classic, reader)

  interface IInstructionParsable with
    member _.MaxInstructionSize = 4

    member _.InstructionAlignment = 2

    member this.Parse(bs: byte[], addr) =
      (this :> IInstructionParsable).Parse(ReadOnlySpan bs, addr)

    member _.Parse(span: ByteSpan, addr) =
      try ParsingMain.parse lifter span reader addr :> IInstruction
      with e when not (Terminator.isCritical e) -> raise ParsingFailureException
