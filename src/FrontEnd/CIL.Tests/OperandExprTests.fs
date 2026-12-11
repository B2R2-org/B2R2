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

namespace B2R2.FrontEnd.CIL.Tests

open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.CIL
open B2R2.FrontEnd.Tests

/// Every opcode, with and without the 0xfe prefix, followed by bytes that make
/// its operand come out zero, negative, distinctive, or a floating-point
/// constant worth checking: one, one tenth, an infinity and a NaN.
module private OperandProbes =
  let paddings =
    [ [| 0uy; 0uy; 0uy; 0uy; 0uy; 0uy; 0uy; 0uy |]
      [| 0xffuy; 0xffuy; 0xffuy; 0xffuy; 0xffuy; 0xffuy; 0xffuy; 0xffuy |]
      [| 0xf8uy; 0x11uy; 0x22uy; 0x83uy; 0x44uy; 0x55uy; 0x66uy; 0x77uy |]
      [| 0uy; 0uy; 0x80uy; 0x3fuy; 0uy; 0uy; 0uy; 0uy |]
      [| 0uy; 0uy; 0x80uy; 0x7fuy; 0uy; 0uy; 0uy; 0uy |]
      [| 0uy; 0uy; 0xc0uy; 0x7fuy; 0uy; 0uy; 0uy; 0uy |]
      [| 0x9auy; 0x99uy; 0x99uy; 0x99uy; 0x99uy; 0x99uy; 0xb9uy; 0x3fuy |]
      [| 0uy; 0uy; 0uy; 0uy; 0uy; 0uy; 0xf0uy; 0xffuy |] ]

  let heads =
    [ for b in 0 .. 255 do
        [| byte b |]
        [| 0xfeuy; byte b |] ]

  /// Switches with an empty table, one entry, and entries of both signs.
  let switches =
    [ "4500000000"
      "450100000010000000"
      "4503000000f0ffffff0000000020000000" ]
    |> List.map ByteArray.ofHexString

  let all =
    [ for head in heads do
        for padding in paddings do
          Array.append head padding
      yield! switches ]

[<TestClass>]
type OperandExprTests() =
  let parser = Parser(BinReader.Init Endian.Little) :> IInstructionParsable

  let exprsOf addr hex =
    let ins = parser.Parse(ByteArray.ofHexString hex, addr)
    (ins :?> IOperandExpressible).OperandExprs()

  let test hex (expected: OperandExpr[]) =
    CollectionAssert.AreEqual(expected, exprsOf 0UL hex)

  let imm v = OperandExpr.Imm v

  [<TestMethod>]
  member _.``A variable by its index``() =
    test "1105" [| imm 5UL |]
    test "fe090001" [| imm 0x100UL |]

  [<TestMethod>]
  member _.``Integer constants of both signs``() =
    test "1ff6" [| imm (0UL - 10UL) |]
    test "20ffffff7f" [| imm 0x7fffffffUL |]
    test "21ffffffffffffffff" [| imm 0xffffffffffffffffUL |]

  [<TestMethod>]
  member _.``Floating-point constants``() =
    test "220000c03f" [| OperandExpr.FImm 1.5 |]
    test "239a9999999999b93f" [| OperandExpr.FImm 0.1 |]

  [<TestMethod>]
  member _.``A token``() =
    test "2801000006" [| imm 0x06000001UL |]

  [<TestMethod>]
  member _.``A branch by the address it reaches``() =
    CollectionAssert.AreEqual([| imm 0x1004UL |], exprsOf 0x1000UL "2b02")

  [<TestMethod>]
  member _.``A switch lists its targets``() =
    let targets = [| imm 0xdUL; imm 0x1dUL |]
    let expected = OperandExpr.Op(OperatorKind.Custom "list", targets)
    test "4502000000000000001000000000" [| expected |]

  [<TestMethod>]
  member _.``An empty switch lists nothing``() =
    let expected = OperandExpr.Op(OperatorKind.Custom "list", [||])
    test "4500000000" [| expected |]

  [<TestMethod>]
  member _.``A prefix carries its byte``() =
    test "fe1204" [| imm 4UL |]

  [<TestMethod>]
  member _.``Stack operations name nothing``() =
    test "58" [||]

  [<TestMethod>]
  member _.``Operand trees agree with their text``() =
    let matches = OperandExprAgreement.defaultValueMatches
    let probes = OperandProbes.all
    [ OperandExprAgreement.check matches WordSize.Bit64 parser probes ]
    |> OperandExprAgreement.assertAgree 600
