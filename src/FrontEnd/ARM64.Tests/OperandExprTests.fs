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

namespace B2R2.FrontEnd.ARM64.Tests

open System
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.ARM64
open B2R2.FrontEnd.Tests

/// Instruction words spread over the whole encoding space: every value of the
/// upper sixteen bits, which hold the opcode fields, each with a few lower
/// halves drawn from a fixed seed, which hold mostly registers and
/// immediates.
module private OperandProbes =
  let lowHalvesPerHigh = 8

  let toBytes (word: uint32) = BitConverter.GetBytes word

  let words =
    let rng = Random 2016
    [ for high in 0u .. 0xffffu do
        for _ in 1 .. lowHalvesPerHigh do
          (high <<< 16) ||| uint32 (rng.Next 0x10000) |> toBytes ]

  /// Hints, barriers and the PSTATE fields, whose operands sit in the lower
  /// half that the words above sample only sparsely.
  let hints = [ for low in 0u .. 0xffffu do toBytes (0xd5030000u ||| low) ]

  /// SYS and SYSL and their aliases, such as DC and TLBI, with Xt as X0.
  let systems =
    [ for high in [ 0xd508u .. 0xd50fu ] @ [ 0xd528u .. 0xd52fu ] do
        for op in 0u .. 0x7ffu do
          (high <<< 16) ||| (op <<< 5) |> toBytes ]

  /// The floating-point and the vector modified immediates.
  let fpImms =
    [ for ftype in [ 0u; 1u; 3u ] do
        for imm8 in 0u .. 0xffu do
          0x1e201000u ||| (ftype <<< 22) ||| (imm8 <<< 13) |> toBytes
      for qop in 0u .. 3u do
        for cmode in 0u .. 0xfu do
          for o2 in 0u .. 1u do
            for imm8 in 0u .. 0xffu do
              let abc = imm8 >>> 5
              let defgh = imm8 &&& 0x1fu
              0x0f000400u ||| (qop <<< 29) ||| (abc <<< 16) ||| (cmode <<< 12)
              ||| (o2 <<< 11) ||| (defgh <<< 5)
              |> toBytes ]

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

  let sym name = OperandExpr.Sym name

  let op kind operands = OperandExpr.Op(kind, operands)

  let add a b = op OperatorKind.Add [| a; b |]

  let shift name operands = op (OperatorKind.Shift name) operands

  let deref addr = OperandExpr.Deref addr

  let custom name operands = op (OperatorKind.Custom name) operands

  let vec name spec = custom "arrangement" [| reg name; sym spec |]

  let postIndex addr step = deref (op OperatorKind.PostIndex [| addr; step |])

  let regList elems = op OperatorKind.RegList elems

  [<TestMethod>]
  member _.``Registers and an immediate``() =
    test "20040091" [| reg "x0"; reg "x1"; imm 1UL |]

  [<TestMethod>]
  member _.``A shifted register``() =
    let shifted = shift "lsl" [| reg "x2"; imm 3UL |]
    test "200c028b" [| reg "x0"; reg "x1"; shifted |]

  [<TestMethod>]
  member _.``An extended register``() =
    let extended = shift "uxtw" [| reg "w1"; imm 2UL |]
    test "e04b218b" [| reg "x0"; reg "sp"; extended |]

  [<TestMethod>]
  member _.``A shifted immediate``() =
    test "0002a0f2" [| reg "x0"; shift "lsl" [| imm 0x10UL; imm 16UL |] |]

  [<TestMethod>]
  member _.``A base and an offset``() =
    test "200440f9" [| reg "x0"; deref (add (reg "x1") (imm 8UL)) |]

  [<TestMethod>]
  member _.``A negative offset``() =
    test "20805ff8" [| reg "x0"; deref (add (reg "x1") (imm (0UL - 8UL))) |]

  [<TestMethod>]
  member _.``A base alone``() =
    test "200040f9" [| reg "x0"; deref (reg "x1") |]

  [<TestMethod>]
  member _.``A pre-indexed access writes back``() =
    let addr = add (reg "x1") (imm 8UL)
    test "208c40f8" [| reg "x0"; deref (op OperatorKind.WriteBack [| addr |]) |]

  [<TestMethod>]
  member _.``A post-indexed access``() =
    test "208440f8" [| reg "x0"; postIndex (reg "x1") (imm 8UL) |]

  [<TestMethod>]
  member _.``A shifted index register``() =
    let index = shift "lsl" [| reg "x2"; imm 3UL |]
    test "207862f8" [| reg "x0"; deref (add (reg "x1") index) |]

  [<TestMethod>]
  member _.``A load from a label``() =
    test "40000058" [| reg "x0"; deref (imm 8UL) |]

  [<TestMethod>]
  member _.``A branch to a label``() =
    test "40000054" [| imm 8UL |]

  [<TestMethod>]
  member _.``ADRP writes its page``() =
    test "00000090" [| reg "x0"; imm 0UL |]

  [<TestMethod>]
  member _.``A vector element``() =
    let element = op OperatorKind.Index [| vec "v0" "s"; imm 1UL |]
    test "201c0c4e" [| element; reg "w1" |]

  [<TestMethod>]
  member _.``A list of vector registers``() =
    let list = regList [| vec "v0" "4s"; vec "v1" "4s" |]
    test "00a8404c" [| list; deref (reg "x0") |]

  [<TestMethod>]
  member _.``A list of four is a range``() =
    let range = op OperatorKind.Range [| vec "v0" "16b"; vec "v3" "16b" |]
    test "0020404c" [| regList [| range |]; deref (reg "x0") |]

  [<TestMethod>]
  member _.``An element of a list, post-indexed by a register``() =
    let list = op OperatorKind.Index [| regList [| vec "v0" "s" |]; imm 3UL |]
    test "0090c24d" [| list; postIndex (reg "x0") (reg "x2") |]

  [<TestMethod>]
  member _.``A floating-point immediate``() =
    test "00106e1e" [| reg "d0"; OperandExpr.FImm 1.0 |]

  [<TestMethod>]
  member _.``A condition and flags``() =
    test "040841fa" [| reg "x0"; imm 1UL; imm 4UL; sym "eq" |]

  [<TestMethod>]
  member _.``A barrier option``() =
    test "bf3b03d5" [| sym "ish" |]

  [<TestMethod>]
  member _.``A PSTATE field``() =
    test "df4203d5" [| sym "daifset"; imm 2UL |]

  [<TestMethod>]
  member _.``A hint option``() =
    test "5f2403d5" [| sym "c" |]

  [<TestMethod>]
  member _.``A system register``() =
    test "00423bd5" [| reg "x0"; reg "nzcv" |]

  [<TestMethod>]
  member _.``A data cache operation``() =
    test "207e0bd5" [| sym "civac"; reg "x0" |]

  [<TestMethod>]
  member _.``RET leaves out X30``() =
    test "c0035fd6" [||]

  [<TestMethod>]
  member _.``Operand trees agree with their text``() =
    let matches = OperandExprAgreement.defaultValueMatches
    [ OperandProbes.words
      OperandProbes.hints
      OperandProbes.systems
      OperandProbes.fpImms ]
    |> List.map (OperandExprAgreement.check matches WordSize.Bit64 parser)
    |> OperandExprAgreement.assertAgree 200_000
