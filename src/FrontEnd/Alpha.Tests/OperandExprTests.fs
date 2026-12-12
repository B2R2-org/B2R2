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

namespace B2R2.FrontEnd.Alpha.Tests

open System
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.Alpha
open B2R2.FrontEnd.Tests

/// Words that reach every kind of operand the decoder makes.
module private OperandProbes =
  let word (v: uint32) =
    [| byte v; byte (v >>> 8); byte (v >>> 16); byte (v >>> 24) |]

  /// Every opcode against every function code an Operate or a floating-point
  /// instruction may carry in bits 15 to 5, with the register fields drawn at
  /// random. The function field of the other formats is part of what this
  /// holds, so they are reached too.
  let opcodeFunction seed =
    let rnd = Random(seed: int)
    [ for opcode in 0u .. 63u do
        for func in 0u .. 0x7ffu do
          for _ in 1 .. 2 do
            let regs = uint32 (rnd.Next()) &&& 0x03ff001fu
            word ((opcode <<< 26) ||| regs ||| (func <<< 5)) ]

[<TestClass>]
type OperandExprTests() =
  let address = 0x1000UL

  let parser = Parser(BinReader.Init Endian.Little) :> IInstructionParsable

  let test hex (expected: OperandExpr[]) =
    let ins = parser.Parse(ByteArray.ofHexString hex, address)
    let actual = (ins :?> IOperandExpressible).OperandExprs()
    CollectionAssert.AreEqual(expected, actual)

  let reg name = OperandExpr.Reg name

  let imm v = OperandExpr.Imm v

  let mem disp b =
    OperandExpr.Deref(OperandExpr.Op(OperatorKind.Add, [| imm disp; reg b |]))

  [<TestMethod>]
  member _.``Registers``() =
    test "03042240" [| reg "r1"; reg "r2"; reg "r3" |]

  [<TestMethod>]
  member _.``A literal``() =
    test "03b42040" [| reg "r1"; imm 5UL; reg "r3" |]

  [<TestMethod>]
  member _.``A displacement from a base``() =
    test "08001ea4" [| reg "r0"; mem 8UL "r30" |]

  [<TestMethod>]
  member _.``A negative displacement is the bits of its word``() =
    test "f8ff1ea4" [| reg "r0"; mem 0xfffffff8UL "r30" |]

  [<TestMethod>]
  member _.``A branch carries its displacement``() =
    let disp = imm 0xfffffffcUL
    let target = OperandExpr.Op(OperatorKind.PCRelative, [| disp |])
    test "ffff5fc3" [| reg "r26"; target |]

  [<TestMethod>]
  member _.``A jump names its target register``() =
    test "00005b6b" [| reg "r26"; reg "r27"; imm 0UL |]

  [<TestMethod>]
  member _.``A base alone reaches memory``() =
    test "00800160" [| OperandExpr.Deref(reg "r1") |]

  [<TestMethod>]
  member _.``A PALcode function``() =
    test "83000000" [| imm 0x83UL |]

  [<TestMethod>]
  member _.``Operand trees agree with their text``() =
    let matches = OperandExprAgreement.defaultValueMatches
    let probes = OperandProbes.opcodeFunction 1
    [ OperandExprAgreement.check matches WordSize.Bit64 parser probes ]
    |> OperandExprAgreement.assertAgree 170_000
