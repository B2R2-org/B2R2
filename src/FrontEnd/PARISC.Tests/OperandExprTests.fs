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

namespace B2R2.FrontEnd.PARISC.Tests

open System
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.PARISC
open B2R2.FrontEnd.Tests

/// Instruction words that reach every format the decoder knows.
module private OperandProbes =
  /// Every value of the upper half, which holds the major opcode, the
  /// registers and most of the sub-opcodes, under a lower half drawn from a
  /// fixed seed.
  let words seed =
    let rnd = Random(seed: int)
    [ for hi in 0 .. 0xffff do
        let lo = rnd.Next 0x10000
        let word = (uint32 hi <<< 16) ||| uint32 lo
        BitConverter.GetBytes word |> Array.rev ]

[<TestClass>]
type OperandExprTests() =
  let parserOf wordSize =
    let isa = ISA(Architecture.PARISC, Endian.Big, wordSize)
    Parser(isa, BinReader.Init Endian.Big) :> IInstructionParsable

  let exprsOf wordSize hex =
    let ins = (parserOf wordSize).Parse(ByteArray.ofHexString hex, 0UL)
    (ins :?> IOperandExpressible).OperandExprs()

  let test hex (expected: OperandExpr[]) =
    CollectionAssert.AreEqual(expected, exprsOf WordSize.Bit32 hex)
    CollectionAssert.AreEqual(expected, exprsOf WordSize.Bit64 hex)

  let reg name = OperandExpr.Reg name

  let imm v = OperandExpr.Imm v

  let op kind operands = OperandExpr.Op(kind, operands)

  let add a b = op OperatorKind.Add [| a; b |]

  let space s b = op OperatorKind.Segment [| reg s; reg b |]

  let deref addr = OperandExpr.Deref addr

  let check wordSize patterns =
    let matches = OperandExprAgreement.defaultValueMatches
    OperandExprAgreement.check matches wordSize (parserOf wordSize) patterns

  [<TestMethod>]
  member _.``Registers and immediates``() =
    test "FA93DA03" [| reg "r20"; imm 8UL; reg "r3" |]

  [<TestMethod>]
  member _.``A displacement, a space and a base``() =
    let addr = add (imm 0x341UL) (space "sr2" "r22")
    test "46D08682" [| deref addr; reg "r16" |]

  [<TestMethod>]
  member _.``An index and a base``() =
    test "0C4C0807" [| deref (add (reg "r12") (reg "rp")); reg "r7" |]

  [<TestMethod>]
  member _.``A base alone``() =
    test "052A302A" [| reg "r10"; deref (reg "r9") |]

  [<TestMethod>]
  member _.``A negative displacement``() =
    let addr = add (imm 0xfffffffffffd4270UL) (space "sr6" "r1")
    test "E02AA4E3" [| deref addr |]

  [<TestMethod>]
  member _.``Operand trees agree with their text``() =
    [ for wordSize in [ WordSize.Bit32; WordSize.Bit64 ] do
        for seed in 1 .. 2 do
          check wordSize (OperandProbes.words seed) ]
    |> OperandExprAgreement.assertAgree 200_000
