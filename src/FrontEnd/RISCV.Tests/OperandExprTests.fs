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

namespace B2R2.FrontEnd.RISCV.Tests

open System
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.RISCV
open B2R2.FrontEnd.Tests

/// Words that reach every kind of operand the decoder makes, in both the
/// 32-bit and the compressed encodings.
module private OperandProbes =
  let word (v: uint32) =
    [| byte v; byte (v >>> 8); byte (v >>> 16); byte (v >>> 24) |]

  /// Every major opcode against every funct3 and every funct7, with the
  /// register fields drawn at random, which is where the 32-bit encoding
  /// keeps what tells its instructions apart.
  let full seed =
    let rnd = Random(seed: int)
    [ for opcode in 0u .. 31u do
        for funct3 in 0u .. 7u do
          for funct7 in 0u .. 127u do
            for _ in 1 .. 3 do
              let regs = uint32 (rnd.Next()) &&& 0x01ff8f80u
              let fixedBits = (opcode <<< 2) ||| (funct3 <<< 12) ||| 3u
              word (fixedBits ||| regs ||| (funct7 <<< 25)) ]

  /// Every halfword of the compressed encoding, with a 32-bit word after it
  /// that does not count.
  let compressed =
    [ for hw in 0u .. 0xffffu do
        if hw &&& 3u <> 3u then word hw else () ]

[<TestClass>]
type OperandExprTests() =
  let address = 0x1000UL

  let parserOf wordSize =
    let isa = ISA(Architecture.RISCV, Endian.Little, wordSize)
    Parser(isa, BinReader.Init Endian.Little) :> IInstructionParsable

  let test wordSize hex (expected: OperandExpr[]) =
    let ins = (parserOf wordSize).Parse(ByteArray.ofHexString hex, address)
    let actual = (ins :?> IOperandExpressible).OperandExprs()
    CollectionAssert.AreEqual(expected, actual)

  let test64 hex expected = test WordSize.Bit64 hex expected

  let test32 hex expected = test WordSize.Bit32 hex expected

  let reg name = OperandExpr.Reg name

  let imm v = OperandExpr.Imm v

  let sym name = OperandExpr.Sym name

  let add a b = OperandExpr.Op(OperatorKind.Add, [| a; b |])

  let custom name operands = OperandExpr.Op(OperatorKind.Custom name, operands)

  let check wordSize patterns =
    let matches = OperandExprAgreement.defaultValueMatches
    OperandExprAgreement.check matches wordSize (parserOf wordSize) patterns

  [<TestMethod>]
  member _.``Registers and an immediate``() =
    test64 "130101ff" [| reg "sp"; reg "sp"; imm (0UL - 16UL) |]

  [<TestMethod>]
  member _.``An offset from a base``() =
    let addr = OperandExpr.Deref(add (imm 8UL) (reg "sp"))
    test64 "03258100" [| reg "a0"; addr |]

  [<TestMethod>]
  member _.``A base alone``() =
    let ordering = custom "ordering" [| sym "aq"; sym "rl" |]
    test64 "2fa50516" [| reg "a0"; OperandExpr.Deref(reg "a1"); ordering |]

  [<TestMethod>]
  member _.``A branch carries the address it reaches``() =
    test64 "6304b500" [| reg "a0"; reg "a1"; imm 0x1008UL |]

  [<TestMethod>]
  member _.``A branch backwards wraps in 32 bits``() =
    test32 "efe00f80" [| reg "ra"; imm 0xfffff000UL |]

  [<TestMethod>]
  member _.``A jump through a register names no memory``() =
    test64 "e7800700" [| reg "ra"; add (imm 0UL) (reg "a5") |]

  [<TestMethod>]
  member _.``A fence names what it orders``() =
    test64 "0f00f00f" [| custom "fence" [| sym "iorw"; sym "iorw" |] |]

  [<TestMethod>]
  member _.``A rounding mode``() =
    test64 "5395c500" [| reg "fa0"; reg "fa1"; reg "fa2"; sym "rtz" |]

  [<TestMethod>]
  member _.``The dynamic rounding mode is left out``() =
    test64 "53f5c500" [| reg "fa0"; reg "fa1"; reg "fa2" |]

  [<TestMethod>]
  member _.``A control and status register``() =
    test64 "73950530" [| reg "a0"; imm 0x300UL; reg "a1" |]

  [<TestMethod>]
  member _.``A compressed load``() =
    test64 "8841" [| reg "a0"; OperandExpr.Deref(add (imm 0UL) (reg "a1")) |]

  [<TestMethod>]
  member _.``Operand trees agree with their text``() =
    [ for wordSize in [ WordSize.Bit32; WordSize.Bit64 ] do
        check wordSize (OperandProbes.full 1)
        check wordSize OperandProbes.compressed ]
    |> OperandExprAgreement.assertAgree 150_000
