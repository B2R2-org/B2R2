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

namespace B2R2.FrontEnd.AVR.Tests

open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.AVR
open B2R2.FrontEnd.Tests

[<TestClass>]
type OperandExprTests() =
  let parser () = Parser(BinReader.Init Endian.Little) :> IInstructionParsable

  let test hex (expected: OperandExpr[]) =
    let parser = parser ()
    let ins = parser.Parse(ByteArray.ofHexString hex, 0UL)
    let actual = (ins :?> IOperandExpressible).OperandExprs()
    CollectionAssert.AreEqual(expected, actual)

  let reg name = OperandExpr.Reg name

  let imm v = OperandExpr.Imm v

  let op kind operands = OperandExpr.Op(kind, operands)

  let unary kind operand = op kind [| operand |]

  /// Every first word, followed by second words that set no bit and every
  /// bit, so that the 32-bit instructions show addresses of both extremes.
  let patterns =
    let bytesOf (w: int) = [| byte w; byte (w >>> 8) |]
    [ for second in [ 0x0000; 0xffff; 0x5aa5 ] do
        for first in 0 .. 0xffff do
          Array.append (bytesOf first) (bytesOf second) ]

  [<TestMethod>]
  member _.``Register and immediate``() =
    test "00e1" [| reg "r16"; imm 0x10UL |]

  [<TestMethod>]
  member _.``A pointer register with a displacement``() =
    let addr = op OperatorKind.Add [| reg "Y"; imm 5UL |]
    test "8d81" [| reg "r24"; OperandExpr.Deref addr |]

  [<TestMethod>]
  member _.``A pointer register as it is``() =
    test "0c90" [| reg "r0"; OperandExpr.Deref(reg "X") |]

  [<TestMethod>]
  member _.``A predecremented pointer register``() =
    let predec = unary OperatorKind.PreDecrement (reg "X")
    test "0e90" [| reg "r0"; OperandExpr.Deref predec |]

  [<TestMethod>]
  member _.``A postincremented pointer register``() =
    let postinc = unary OperatorKind.PostIncrement (reg "X")
    test "0d90" [| reg "r0"; OperandExpr.Deref postinc |]

  [<TestMethod>]
  member _.``A relative branch carries its signed distance``() =
    test "ffcf" [| unary OperatorKind.PCRelative (imm (0UL - 2UL)) |]

  [<TestMethod>]
  member _.``A direct load reaches its address``() =
    test "00910001" [| reg "r16"; OperandExpr.Deref(imm 0x100UL) |]

  [<TestMethod>]
  member _.``A long jump goes to its address``() =
    test "0c940008" [| imm 0x1000UL |]

  [<TestMethod>]
  member _.``Operand trees agree with their text``() =
    let matches = OperandExprAgreement.defaultValueMatches
    [ OperandExprAgreement.check matches WordSize.Bit32 (parser ()) patterns ]
    |> OperandExprAgreement.assertAgree 190_000
