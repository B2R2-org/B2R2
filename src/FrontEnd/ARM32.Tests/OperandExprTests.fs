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

namespace B2R2.FrontEnd.ARM32.Tests

open System
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.ARM32
open B2R2.FrontEnd.Tests

/// Byte patterns that reach every kind of operand the decoder makes, in ARM
/// and in Thumb.
module private OperandProbes =
  /// The register and immediate fields of an A32 probe, laid out as the four
  /// nibbles above the shape field and the one below it, distinctive rather
  /// than zero. One names the PC where a literal access is told apart, and the
  /// last three fill in the fixed fields of the barriers, RFE and SRS.
  let payloads =
    [ 0x1234u; 0x0000u; 0x9abcu; 0xf234u; 0x5f8du; 0xff0fu; 0x10a0u; 0xd053u ]

  /// Every A32 opcode byte and shape field, under a condition that is
  /// written, one that is not, and the unconditional space.
  let armWords =
    [ for cond in [ 0xeu; 0x1u; 0xfu ] do
        for opcodeByte in 0u .. 255u do
          for shape in 0u .. 15u do
            for payload in payloads do
              (cond <<< 28) ||| (opcodeByte <<< 20)
              ||| ((payload >>> 4) <<< 8) ||| (shape <<< 4)
              ||| (payload &&& 0xfu) ]

  /// Random words, from a fixed seed, for the fields the walk above holds
  /// still.
  let randomWords seed count =
    let rnd = Random(seed: int)
    [ for _ in 1 .. count do uint32 (rnd.NextInt64(0L, 0x1_0000_0000L)) ]

  let ofWord (word: uint32) = BitConverter.GetBytes word

  /// Every halfword, followed by a NOP for the narrow ones to leave alone and
  /// the wide ones to read as their second half.
  let thumbNarrow =
    [ for halfword in 0us .. 65535us do
        Array.append (BitConverter.GetBytes halfword) [| 0x00uy; 0xbfuy |] ]

  let ofHalves (first: uint32) (second: uint32) =
    [| byte first; byte (first >>> 8); byte second; byte (second >>> 8) |]

  /// The fields that name a wide instruction, under each prefix that marks
  /// one: the opcode field of the first half and the top two nibbles of the
  /// second are walked, Rn is the PC or drawn at random, and the low byte is
  /// drawn at random, from a fixed seed.
  let thumbWide =
    let rnd = Random 7
    [ for prefix in [ 0b11101u; 0b11110u; 0b11111u ] do
        for opcodeField in 0u .. 127u do
          for rn in [ 0xfu; uint32 (rnd.Next 16) ] do
            for high in 0u .. 15u do
              for middle in 0u .. 15u do
                let first = (prefix <<< 11) ||| (opcodeField <<< 4) ||| rn
                let low = uint32 (rnd.Next 256)
                ofHalves first ((high <<< 12) ||| (middle <<< 8) ||| low) ]

[<TestClass>]
type OperandExprTests() =
  let isa = ISA(Architecture.ARMv7, Endian.Little)

  let parserOf isThumb = Parser(isa, isThumb, BinReader.Init Endian.Big)

  let exprsOf isThumb hex =
    let parser = parserOf isThumb :> IInstructionParsable
    let ins = parser.Parse(ByteArray.ofHexString hex, 0x1000UL)
    (ins :?> IOperandExpressible).OperandExprs()

  let testARM hex (expected: OperandExpr[]) =
    CollectionAssert.AreEqual(expected, exprsOf false hex)

  let testThumb hex (expected: OperandExpr[]) =
    CollectionAssert.AreEqual(expected, exprsOf true hex)

  let reg name = OperandExpr.Reg name

  let imm v = OperandExpr.Imm v

  let sym name = OperandExpr.Sym name

  let op kind operands = OperandExpr.Op(kind, operands)

  let custom name operands = op (OperatorKind.Custom name) operands

  let add a b = op OperatorKind.Add [| a; b |]

  let sub a b = op OperatorKind.Sub [| a; b |]

  let shift name operands = op (OperatorKind.Shift name) operands

  let regList regs = op OperatorKind.RegList regs

  let writeBack expr = op OperatorKind.WriteBack [| expr |]

  let postIndex addr step = op OperatorKind.PostIndex [| addr; step |]

  let deref addr = OperandExpr.Deref addr

  /// A parser that starts every instruction outside an IT block, so that a
  /// probe does not decide the condition of the probes after it.
  let outsideIT isThumb =
    let parser = Parser(isa, isThumb, BinReader.Init Endian.Little)
    let parsable = parser :> IInstructionParsable
    let switch = parser :> IModeSwitchable
    { new IInstructionParsable with
        member _.MaxInstructionSize = parsable.MaxInstructionSize
        member _.InstructionAlignment = parsable.InstructionAlignment
        member _.Parse(bs: byte[], addr) =
          switch.ITState <- 0uy
          parsable.Parse(bs, addr)
        member _.Parse(span: ByteSpan, addr) =
          switch.ITState <- 0uy
          parsable.Parse(span, addr) }

  let check isThumb patterns =
    let matches = OperandExprAgreement.defaultValueMatches
    let parser = outsideIT isThumb
    OperandExprAgreement.check matches WordSize.Bit32 parser patterns

  [<TestMethod>]
  member _.``Registers and an immediate``() =
    testARM "e2810010" [| reg "r0"; reg "r1"; imm 0x10UL |]

  [<TestMethod>]
  member _.``A shifted register joins its shift``() =
    let shifted = shift "lsl" [| reg "r2"; imm 2UL |]
    testARM "e0810102" [| reg "r0"; reg "r1"; shifted |]

  [<TestMethod>]
  member _.``A register-shifted register``() =
    let shifted = shift "lsl" [| reg "r2"; reg "r3" |]
    testARM "e0810312" [| reg "r0"; reg "r1"; shifted |]

  [<TestMethod>]
  member _.``RRX shifts by no written amount``() =
    let shifted = shift "rrx" [| reg "r2" |]
    testARM "e0810062" [| reg "r0"; reg "r1"; shifted |]

  [<TestMethod>]
  member _.``An immediate offset``() =
    testARM "e5910004" [| reg "r0"; deref (add (reg "r1") (imm 4UL)) |]

  [<TestMethod>]
  member _.``A negative offset subtracts``() =
    testARM "e5110004" [| reg "r0"; deref (sub (reg "r1") (imm 4UL)) |]

  [<TestMethod>]
  member _.``A zero offset is left out``() =
    testARM "e5910000" [| reg "r0"; deref (reg "r1") |]

  [<TestMethod>]
  member _.``A pre-indexed access writes back``() =
    let addr = deref (writeBack (add (reg "r1") (imm 4UL)))
    testARM "e5b10004" [| reg "r0"; addr |]

  [<TestMethod>]
  member _.``A post-indexed access moves its base afterwards``() =
    let addr = deref (postIndex (reg "r1") (imm 4UL))
    testARM "e4910004" [| reg "r0"; addr |]

  [<TestMethod>]
  member _.``A negative post-index is negated``() =
    let offset = op OperatorKind.Neg [| imm 4UL |]
    let addr = deref (postIndex (reg "r1") offset)
    testARM "e4110004" [| reg "r0"; addr |]

  [<TestMethod>]
  member _.``A shifted register offset``() =
    let offset = shift "lsl" [| reg "r2"; imm 2UL |]
    testARM "e7910102" [| reg "r0"; deref (add (reg "r1") offset) |]

  [<TestMethod>]
  member _.``A subtracted register offset``() =
    testARM "e7110002" [| reg "r0"; deref (sub (reg "r1") (reg "r2")) |]

  [<TestMethod>]
  member _.``A literal load reads the address it names``() =
    testARM "e59f0010" [| reg "r0"; deref (imm 0x1018UL) |]

  [<TestMethod>]
  member _.``A branch carries its target``() =
    testARM "ea000002" [| imm 0x1010UL |]

  [<TestMethod>]
  member _.``A register list with a written-back base``() =
    let regs = regList [| reg "r1"; reg "r2"; reg "pc" |]
    testARM "e8b08006" [| writeBack (reg "r0"); regs |]

  [<TestMethod>]
  member _.``A caret follows its register list``() =
    let regs = custom "caret" [| regList [| reg "r1"; reg "r2" |] |]
    testARM "e8d00006" [| reg "r0"; regs |]

  [<TestMethod>]
  member _.``A special register names its fields``() =
    let dst = custom "fields" [| reg "cpsr"; sym "fc" |]
    testARM "e129f001" [| dst; reg "r1" |]

  [<TestMethod>]
  member _.``RFE and SRS write their base back``() =
    testARM "f8b10a00" [| writeBack (reg "r1") |]
    testARM "f96d0513" [| writeBack (reg "sp"); imm 0x13UL |]

  [<TestMethod>]
  member _.``A hint option``() =
    testARM "e320f012" [| sym "csync" |]
    testThumb "f3af8012" [| sym "csync" |]

  [<TestMethod>]
  member _.``A barrier option``() =
    testARM "f57ff05f" [| sym "sy" |]

  [<TestMethod>]
  member _.``A barrier option without a name``() =
    testARM "f57ff050" [| imm 0UL |]

  [<TestMethod>]
  member _.``Interrupt flags and an endianness``() =
    testARM "f10c01c0" [| sym "aif" |]
    testARM "f1010200" [| sym "be" |]

  [<TestMethod>]
  member _.``A SIMD element``() =
    let elem = op OperatorKind.Index [| reg "d1"; imm 1UL |]
    testARM "ee210b10" [| elem; reg "r0" |]

  [<TestMethod>]
  member _.``A SIMD list with alignment and a post-index``() =
    let regs = regList [| reg "d0"; reg "d1" |]
    let aligned = custom "align" [| reg "r1"; imm 64UL |]
    let addr = deref (postIndex aligned (reg "lr"))
    testARM "f421081e" [| regs; addr |]

  [<TestMethod>]
  member _.``A SIMD list replicated to all lanes``() =
    let lanes = custom "alllanes" [| reg "d0" |]
    testARM "f4a10c0f" [| regList [| lanes |]; deref (reg "r1") |]

  [<TestMethod>]
  (* A floating-point immediate is written as the bits it encodes. *)
  member _.``A floating-point immediate``() =
    testARM "eeb70a00" [| reg "s0"; imm 0x3f800000UL |]

  [<TestMethod>]
  member _.``A Thumb push``() =
    testThumb "b503" [| regList [| reg "r0"; reg "r1"; reg "lr" |] |]

  [<TestMethod>]
  member _.``A Thumb literal load``() =
    testThumb "4801" [| reg "r0"; deref (imm 0x1008UL) |]

  [<TestMethod>]
  member _.``An IT condition``() =
    testThumb "bf08" [| sym "eq" |]

  [<TestMethod>]
  (* IT writes no condition for AL, so it has no operand to show. *)
  member _.``An IT condition that is not written``() =
    testThumb "bfe8" [||]

  [<TestMethod>]
  member _.``A wide Thumb pre-indexed load``() =
    let addr = deref (writeBack (sub (reg "r1") (imm 4UL)))
    testThumb "f8510d04" [| reg "r0"; addr |]

  [<TestMethod>]
  member _.``ARM operand trees agree with their text``() =
    [ check false (List.map OperandProbes.ofWord OperandProbes.armWords)
      check false
        (OperandProbes.randomWords 42 100_000
         |> List.map OperandProbes.ofWord) ]
    |> OperandExprAgreement.assertAgree 130_000

  [<TestMethod>]
  member _.``Thumb operand trees agree with their text``() =
    [ check true OperandProbes.thumbNarrow
      check true OperandProbes.thumbWide ]
    |> OperandExprAgreement.assertAgree 140_000
