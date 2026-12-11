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

namespace B2R2.FrontEnd.SPARC.Tests

open System
open System.Globalization
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.SPARC
open B2R2.FrontEnd.Tests

/// Instruction words that reach every format the decoder knows.
module private OperandProbes =
  /// Every value of the upper half, which holds op, rd, op2, op3, cond and the
  /// annul and prediction bits, under a lower half drawn from a fixed seed.
  let words seed =
    let rnd = Random(seed: int)
    [ for hi in 0 .. 0xffff do
        let lo = rnd.Next 0x10000
        let word = (uint32 hi <<< 16) ||| uint32 lo
        BitConverter.GetBytes word |> Array.rev ]

[<TestClass>]
type OperandExprTests() =
  static let parser =
    Parser(BinReader.Init Endian.Big) :> IInstructionParsable

  let exprsOf hex =
    let ins = parser.Parse(ByteArray.ofHexString hex, 0UL)
    (ins :?> IOperandExpressible).OperandExprs()

  let test hex (expected: OperandExpr[]) =
    CollectionAssert.AreEqual(expected, exprsOf hex)

  let reg name = OperandExpr.Reg name

  let imm v = OperandExpr.Imm v

  let sym name = OperandExpr.Sym name

  let pcRel v = OperandExpr.Op(OperatorKind.PCRelative, [| imm v |])

  let add a b = OperandExpr.Op(OperatorKind.Add, [| a; b |])

  let deref addr = OperandExpr.Deref addr

  /// A branch writes its displacement in hex after a "0x" of its own.
  let valueMatches leaf (text: string) =
    let style = NumberStyles.AllowHexSpecifier
    let inv = CultureInfo.InvariantCulture
    match leaf, UInt64.TryParse(text, style, inv) with
    | OperandExpr.Imm v, (true, shown) when shown = v -> true
    | _ -> OperandExprAgreement.defaultValueMatches leaf text

  let check patterns =
    OperandExprAgreement.check valueMatches WordSize.Bit64 parser patterns

  [<TestMethod>]
  member _.``Registers``() =
    test "80600005" [| reg "%g0"; reg "%g5"; reg "%g0" |]

  [<TestMethod>]
  member _.``A negative immediate``() =
    test "a22c7fff" [| reg "%l1"; imm 0xffffffffUL; reg "%l1" |]

  [<TestMethod>]
  member _.``SETHI names the high bits``() =
    let hi = OperandExpr.Op(OperatorKind.Custom "hi", [| imm 0x400000UL |])
    test "03001000" [| hi; reg "%g1" |]

  [<TestMethod>]
  member _.``A load adds its two address operands``() =
    let addr = deref (add (reg "%i6") (imm 0xfffffff8UL))
    test "c05fbff8" [| addr; reg "%g0" |]

  [<TestMethod>]
  member _.``A store adds its two address operands``() =
    test "c2272004" [| reg "%g1"; deref (add (reg "%i4") (imm 4UL)) |]

  [<TestMethod>]
  member _.``An alternate space follows the address``() =
    let addr = deref (add (reg "%o3") (reg "%i2"))
    test "f09ac41a" [| addr; imm 0x20UL; reg "%i0" |]

  [<TestMethod>]
  member _.``Compare and swap reads its address from one register``() =
    test "d3e11000" [| deref (reg "%g4"); imm 0x80UL; reg "%g0"; reg "%o1" |]

  [<TestMethod>]
  member _.``JMPL adds without an access``() =
    test "81c7e008" [| add (reg "%i7") (imm 8UL); reg "%g0" |]

  [<TestMethod>]
  member _.``A call carries its displacement``() =
    test "40000010" [| pcRel 0x40UL |]

  [<TestMethod>]
  member _.``An annulled branch``() =
    test "30800004" [| sym "a"; pcRel 0x10UL |]

  [<TestMethod>]
  member _.``A predicted branch on condition codes``() =
    test "30680004" [| sym "a"; sym "pt"; reg "%xcc"; pcRel 0x10UL |]

  [<TestMethod>]
  member _.``A predicted branch on a register``() =
    test "02c20004" [| sym "pn"; reg "%o0"; pcRel 0x10UL |]

  [<TestMethod>]
  member _.``Operand trees agree with their text``() =
    [ for seed in 1 .. 4 do
        check (OperandProbes.words seed) ]
    |> OperandExprAgreement.assertAgree 200_000
