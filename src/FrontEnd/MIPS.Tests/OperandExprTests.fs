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

namespace B2R2.FrontEnd.MIPS.Tests

open System
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.MIPS
open B2R2.FrontEnd.Tests

/// Words that reach every kind of operand the decoders make, in each of the
/// three encodings.
module private OperandProbes =
  let word (v: uint32) =
    [| byte (v >>> 24); byte (v >>> 16); byte (v >>> 8); byte v |]

  /// Every primary opcode against every function field, with the fields
  /// between them drawn at random, which is where the 32-bit encoding keeps
  /// what tells its instructions apart.
  let opcodeFunct seed =
    let rnd = Random(seed: int)
    [ for opcode in 0u .. 63u do
        for funct in 0u .. 63u do
          for _ in 1 .. 4 do
            let middle = uint32 (rnd.Next()) &&& 0x3ffffc0u
            word ((opcode <<< 26) ||| middle ||| funct) ]

  /// Words drawn at random, covering the fields the sweep above holds still
  /// and, in the compressed encodings, every pair of halfwords.
  let random seed count =
    let rnd = Random(seed: int)
    [ for _ in 1 .. count do
        let bytes = Array.zeroCreate 4
        rnd.NextBytes bytes
        bytes ]

[<TestClass>]
type OperandExprTests() =
  let address = 0x1000UL

  let parserOf mode (release: MIPSRelease) wordSize =
    let flags = int mode ||| int release
    let isa = ISA(Architecture.MIPS, Endian.Big, wordSize, flags)
    Parser(isa, BinReader.Init Endian.Big) :> IInstructionParsable

  let exprsOf mode wordSize hex =
    let parser = parserOf mode MIPSRelease.PreR6 wordSize
    let ins = parser.Parse(ByteArray.ofHexString hex, address)
    (ins :?> IOperandExpressible).OperandExprs()

  let test mode wordSize hex (expected: OperandExpr[]) =
    CollectionAssert.AreEqual(expected, exprsOf mode wordSize hex)

  let test32 hex expected = test MIPSISAMode.MIPS WordSize.Bit32 hex expected

  let test64 hex expected = test MIPSISAMode.MIPS WordSize.Bit64 hex expected

  let testMicro hex expected =
    test MIPSISAMode.MicroMIPS WordSize.Bit32 hex expected

  let test16 hex expected = test MIPSISAMode.MIPS16 WordSize.Bit32 hex expected

  let reg name = OperandExpr.Reg name

  let imm v = OperandExpr.Imm v

  let regList regs = OperandExpr.Op(OperatorKind.RegList, regs)

  let mem offset b =
    OperandExpr.Deref(OperandExpr.Op(OperatorKind.Add, [| offset; reg b |]))

  let check mode release wordSize patterns =
    let parser = parserOf mode release wordSize
    let matches = OperandExprAgreement.defaultValueMatches
    OperandExprAgreement.check matches wordSize parser patterns

  let checkAll mode patterns =
    [ for release in [ MIPSRelease.PreR6; MIPSRelease.R6 ] do
        for wordSize in [ WordSize.Bit32; WordSize.Bit64 ] do
          check mode release wordSize patterns ]

  [<TestMethod>]
  member _.``Registers and an immediate``() =
    let minus32 = 0UL - 32UL
    test32 "27bdffe0" [| reg "sp"; reg "sp"; imm minus32 |]

  [<TestMethod>]
  member _.``A shift amount``() =
    test32 "00021080" [| reg "v0"; reg "v0"; imm 2UL |]

  [<TestMethod>]
  member _.``An offset from a base``() =
    test32 "8fbf001c" [| reg "ra"; mem (imm 28UL) "sp" |]

  [<TestMethod>]
  member _.``A negative offset is its two's complement``() =
    test64 "8fbffff0" [| reg "ra"; mem (imm (0UL - 16UL)) "sp" |]

  [<TestMethod>]
  member _.``An index register from a base``() =
    test32 "4c850000" [| reg "f0"; mem (reg "a1") "a0" |]

  [<TestMethod>]
  member _.``A branch carries the address it reaches``() =
    test32 "10850004" [| reg "a0"; reg "a1"; imm 0x1014UL |]

  [<TestMethod>]
  member _.``A jump within its region``() =
    test32 "08100000" [| imm 0x400000UL |]

  [<TestMethod>]
  member _.``A microMIPS register list``() =
    let regs = regList [| reg "s0"; reg "s1"; reg "s2"; reg "s3"; reg "ra" |]
    testMicro "45300c00" [| regs; mem (imm 0UL) "sp" |]

  [<TestMethod>]
  member _.``A MIPS16 register list``() =
    let regs = regList [| reg "ra"; reg "s0"; reg "s1" |]
    test16 "64f16500" [| imm 8UL; regs |]

  [<TestMethod>]
  member _.``An empty register list is left out``() =
    test16 "64806500" [| imm 0x80UL |]

  [<TestMethod>]
  member _.``MIPS operand trees agree with their text``() =
    checkAll MIPSISAMode.MIPS (OperandProbes.opcodeFunct 1)
    @ checkAll MIPSISAMode.MIPS (OperandProbes.random 2 40_000)
    |> OperandExprAgreement.assertAgree 140_000

  [<TestMethod>]
  member _.``Compressed operand trees agree with their text``() =
    checkAll MIPSISAMode.MicroMIPS (OperandProbes.random 3 40_000)
    @ checkAll MIPSISAMode.MIPS16 (OperandProbes.random 4 40_000)
    |> OperandExprAgreement.assertAgree 260_000
