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

namespace B2R2.FrontEnd.SH4.Tests

open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.SH4
open B2R2.FrontEnd.Tests

[<TestClass>]
type OperandExprTests() =
  let parser endian = Parser(BinReader.Init endian) :> IInstructionParsable

  let test hex (expected: OperandExpr[]) =
    let ins = (parser Endian.Little).Parse(ByteArray.ofHexString hex, 0UL)
    let actual = (ins :?> IOperandExpressible).OperandExprs()
    CollectionAssert.AreEqual(expected, actual)

  let reg name = OperandExpr.Reg name

  let imm v = OperandExpr.Imm v

  let op kind operands = OperandExpr.Op(kind, operands)

  let add a b = op OperatorKind.Add [| a; b |]

  let unary kind operand = op kind [| operand |]

  let deref addr = OperandExpr.Deref addr

  /// Every halfword, followed by a NOP for a delayed branch to hold.
  let patterns (endian: Endian) =
    let nop = if endian = Endian.Little then [| 9uy; 0uy |] else [| 0uy; 9uy |]
    [ for hw in 0 .. 0xffff do
        let bytes = [| byte hw; byte (hw >>> 8) |]
        Array.append bytes nop ]

  let check endian =
    let matches = OperandExprAgreement.defaultValueMatches
    let patterns = patterns endian
    OperandExprAgreement.check matches WordSize.Bit32 (parser endian) patterns

  [<TestMethod>]
  member _.``Registers``() =
    test "3c32" [| reg "r3"; reg "r2" |]

  [<TestMethod>]
  member _.``An immediate``() =
    test "ffe2" [| imm 255UL; reg "r2" |]

  [<TestMethod>]
  member _.``A register indirect``() =
    test "1262" [| deref (reg "r1"); reg "r2" |]

  [<TestMethod>]
  member _.``A postincremented register``() =
    let postinc = unary OperatorKind.PostIncrement (reg "r1")
    test "1662" [| deref postinc; reg "r2" |]

  [<TestMethod>]
  member _.``A predecremented register``() =
    let predec = unary OperatorKind.PreDecrement (reg "r2")
    test "1622" [| reg "r1"; deref predec |]

  [<TestMethod>]
  member _.``A register with a displacement``() =
    test "1152" [| deref (add (imm 1UL) (reg "r1")); reg "r2" |]

  [<TestMethod>]
  member _.``An indexed register``() =
    test "1e02" [| deref (add (reg "r0") (reg "r1")); reg "r2" |]

  [<TestMethod>]
  member _.``GBR and PC with a displacement``() =
    test "01c6" [| deref (add (imm 1UL) (reg "gbr")); reg "r0" |]
    test "01d1" [| deref (add (imm 1UL) (reg "pc")); reg "r1" |]

  [<TestMethod>]
  member _.``A branch carries its distance``() =
    test "0189" [| unary OperatorKind.PCRelative (imm 1UL) |]

  [<TestMethod>]
  member _.``Operand trees agree with their text``() =
    [ check Endian.Little; check Endian.Big ]
    |> OperandExprAgreement.assertAgree 115_000
