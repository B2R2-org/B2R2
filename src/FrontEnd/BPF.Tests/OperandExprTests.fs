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

namespace B2R2.FrontEnd.BPF.Tests

open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.BPF
open B2R2.FrontEnd.Tests

/// Words that reach every operand the decoder makes: every opcode byte, with
/// register fields, distances and numbers of both signs.
module private OperandProbes =
  let regFields = [ 0x00uy; 0x01uy; 0x10uy; 0x21uy; 0x1auy; 0xa0uy ]

  /// Plain distances of both signs, and those a signed division or a widening
  /// move names itself by.
  let offsets = [ 0s; 1s; 8s; 16s; 32s; -8s ]

  /// Plain numbers of both signs, the widths a byte swap takes, and the
  /// operations an atomic store names.
  let imms = [ 0; 1; -1; 16; 32; 64; 0x40; 0x41; 0x50; 0xa1; 0xe1; 0xf1 ]

  /// The word after the first, which only the instruction carrying a whole
  /// quadword reads, as the upper half of its number.
  let tail = [| 0uy; 0uy; 0uy; 0uy; 0x44uy; 0x33uy; 0x22uy; 0x11uy |]

  let word code regs (off: int16) (imm: int) =
    Array.concat
      [ [| byte code; regs |]
        System.BitConverter.GetBytes off
        System.BitConverter.GetBytes imm
        tail ]

  let all =
    [ for code in 0 .. 255 do
        for regs in regFields do
          for off in offsets do
            for imm in imms do
              word code regs off imm ]

[<TestClass>]
type OperandExprTests() =
  let parser = Parser(BinReader.Init Endian.Little) :> IInstructionParsable

  let exprsOf hex =
    let ins = parser.Parse(ByteArray.ofHexString hex, 0UL)
    (ins :?> IOperandExpressible).OperandExprs()

  let test hex (expected: OperandExpr[]) =
    CollectionAssert.AreEqual(expected, exprsOf hex)

  let reg name = OperandExpr.Reg name

  let imm v = OperandExpr.Imm v

  let pcRel v = OperandExpr.Op(OperatorKind.PCRelative, [| imm v |])

  let mem r disp =
    OperandExpr.Deref(OperandExpr.Op(OperatorKind.Add, [| reg r; imm disp |]))

  [<TestMethod>]
  member _.``Registers``() =
    test "0f21000000000000" [| reg "r1"; reg "r2" |]

  [<TestMethod>]
  member _.``Register and immediate``() =
    test "b700000001000000" [| reg "r0"; imm 1UL |]

  [<TestMethod>]
  member _.``A quadword immediate``() =
    test "18010000785634120000000044332211"
      [| reg "r1"; imm 0x1122334412345678UL |]

  [<TestMethod>]
  member _.``Memory with a distance``() =
    test "6121080000000000" [| reg "r1"; mem "r2" 8UL |]

  [<TestMethod>]
  member _.``A negative distance is written as its bits``() =
    test "7921f8ff00000000" [| reg "r1"; mem "r2" 0xfffffff8UL |]

  [<TestMethod>]
  member _.``A store of an immediate``() =
    test "7201000005000000" [| mem "r1" 0UL; imm 5UL |]

  [<TestMethod>]
  member _.``A conditional jump``() =
    test "1601030002000000" [| reg "r1"; imm 2UL; pcRel 0x18UL |]

  [<TestMethod>]
  member _.``A backward jump``() =
    test "0500ffff00000000" [| pcRel 0xfffffffffffffff8UL |]

  [<TestMethod>]
  member _.``No operands``() =
    test "9500000000000000" [||]

  [<TestMethod>]
  member _.``Operand trees agree with their text``() =
    let matches = OperandExprAgreement.defaultValueMatches
    let probes = OperandProbes.all
    [ OperandExprAgreement.check matches WordSize.Bit64 parser probes ]
    |> OperandExprAgreement.assertAgree 6_000
