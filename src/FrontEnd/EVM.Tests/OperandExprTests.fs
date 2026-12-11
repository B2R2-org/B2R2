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

namespace B2R2.FrontEnd.EVM.Tests

open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.EVM
open B2R2.FrontEnd.Tests

/// Every opcode byte followed by the 32 bytes the widest push reads, filled
/// so that an item comes out zero, distinctive, all ones, or wide but small
/// enough to fit sixty-four bits.
module private OperandProbes =
  let fills =
    [ Array.zeroCreate 32
      Array.init 32 (fun i -> byte (0x80 + i * 7))
      Array.create 32 0xffuy
      Array.init 32 (fun i -> if i < 24 then 0uy else byte (i + 1)) ]

  let all =
    [ for opcode in 0 .. 255 do
        for fill in fills do
          Array.append [| byte opcode |] fill ]

[<TestClass>]
type OperandExprTests() =
  let parser = Parser(ISA Architecture.EVM) :> IInstructionParsable

  let exprsOf hex =
    let ins = parser.Parse(ByteArray.ofHexString hex, 0UL)
    (ins :?> IOperandExpressible).OperandExprs()

  let test hex (expected: OperandExpr[]) =
    CollectionAssert.AreEqual(expected, exprsOf hex)

  [<TestMethod>]
  member _.``A push carries its item``() =
    test "602a" [| OperandExpr.Imm 0x2aUL |]

  [<TestMethod>]
  member _.``A push of sixty-four bits``() =
    test "67ffffffffffffffff" [| OperandExpr.Imm 0xffffffffffffffffUL |]

  [<TestMethod>]
  member _.``A wide push of a small item is an integer``() =
    test "6900000000000000001234" [| OperandExpr.Imm 0x1234UL |]

  [<TestMethod>]
  member _.``A push too wide for an integer keeps its digits``() =
    let item = OperandExpr.Sym "0x10000000000000000"
    test "68010000000000000000" [| item |]

  [<TestMethod>]
  member _.``Push zero names no item``() =
    test "5f" [||]

  [<TestMethod>]
  member _.``Stack operations name nothing``() =
    test "01" [||]

  [<TestMethod>]
  member _.``Operand trees agree with their text``() =
    let matches = OperandExprAgreement.defaultValueMatches
    let probes = OperandProbes.all
    [ OperandExprAgreement.check matches WordSize.Bit256 parser probes ]
    |> OperandExprAgreement.assertAgree 128
