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

namespace B2R2.FrontEnd.TMS320C6000.Tests

open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.TMS320C6000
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

  let deref addr = OperandExpr.Deref addr

  let pair r1 r2 = op OperatorKind.Pair [| reg r1; reg r2 |]

  /// Every value of the low thirteen bits, where most formats keep their
  /// opcode and unit, under upper bits drawn at random, the same on every run.
  let patterns =
    let rnd = System.Random 6000
    [ for low in 0 .. 0x1fff do
        for _ in 1 .. 32 do
          let word = (rnd.Next() <<< 13) ||| low
          System.BitConverter.GetBytes word ]

  [<TestMethod>]
  member _.``Registers``() =
    test "B03a3003" [| reg "A1"; reg "B12"; reg "A6" |]

  [<TestMethod>]
  member _.``Register pairs``() =
    test "38130802" [| pair "A1" "A0"; pair "B3" "B2"; pair "A5" "A4" |]

  [<TestMethod>]
  member _.``An immediate``() =
    test "20091000" [| pair "A5" "A4"; imm 0UL; pair "A1" "A0" |]

  [<TestMethod>]
  member _.``Offsets from a base``() =
    let neg = op OperatorKind.Sub [| reg "A5"; imm 4UL |]
    let pos = op OperatorKind.Add [| reg "A5"; reg "A4" |]
    test "24809403" [| deref neg; reg "A7" |]
    test "248a9403" [| deref pos; reg "A7" |]
    test "24029403" [| deref (reg "A5"); reg "A7" |]

  [<TestMethod>]
  member _.``A premodified base writes back``() =
    let addr = op OperatorKind.Add [| reg "A5"; imm 4UL |]
    let writeBack = op OperatorKind.WriteBack [| addr |]
    test "24929403" [| deref writeBack; reg "A7" |]
    let predec = op OperatorKind.PreDecrement [| reg "A5" |]
    test "24109403" [| deref predec; reg "A7" |]

  [<TestMethod>]
  member _.``A postmodified base``() =
    let step = op OperatorKind.Neg [| reg "A4" |]
    let addr = op OperatorKind.PostIndex [| reg "A5"; step |]
    test "249c9403" [| deref addr; reg "A7" |]
    let postinc = op OperatorKind.PostIncrement [| reg "A5" |]
    test "24169403" [| deref postinc; reg "A7" |]

  [<TestMethod>]
  member _.``Operand trees agree with their text``() =
    let matches = OperandExprAgreement.defaultValueMatches
    [ OperandExprAgreement.check matches WordSize.Bit32 (parser ()) patterns ]
    |> OperandExprAgreement.assertAgree 215_000
