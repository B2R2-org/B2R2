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

namespace B2R2.FrontEnd.PPC.Tests

open System
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.PPC
open B2R2.FrontEnd.Tests

/// Byte patterns that reach every kind of operand the decoder makes, in the
/// base encoding, the prefixed one and VLE.
module private OperandProbes =
  let word po d a b rest =
    (po <<< 26) ||| (d <<< 21) ||| (a <<< 16) ||| (b <<< 11) ||| rest

  let bigEndian (w: uint32) =
    [| byte (w >>> 24); byte (w >>> 16); byte (w >>> 8); byte w |]

  /// Every primary opcode with every value of the eleven bits below the
  /// register fields, which say which instruction a word is, under register
  /// fields drawn from a fixed seed. The fields also hold BO and BI, so the
  /// draws reach some of the simplified mnemonics of the branches.
  let words (primaries: uint32 list) seed =
    let rnd = Random(seed: int)
    let field () = uint32 (rnd.Next 32)
    [ for po in primaries do
        for rest in 0u .. 2047u do
          let d = field ()
          let a = field ()
          bigEndian (word po d a (field ()) rest) ]

  let branchWords (rnd: Random) =
    [ for bo in 0u .. 31u do
        for bi in 0u .. 31u do
          for aaLk in 0u .. 3u do
            let bd = uint32 (rnd.Next 0x10000) &&& 0xfffcu
            word 16u bo bi 0u (bd ||| aaLk)
          for xo in [ 16u; 528u; 560u ] do
            for lk in 0u .. 1u do
              word 19u bo bi 0u ((xo <<< 1) ||| lk) ]

  let rotateWords (rnd: Random) =
    [ for sh in 0u .. 31u do
        for mb in 0u .. 31u do
          for me in 0u .. 31u do
            let rest = (mb <<< 6) ||| (me <<< 1)
            word 21u (uint32 (rnd.Next 32)) (uint32 (rnd.Next 32)) sh rest ]

  /// The words whose fields pick a simplified mnemonic: the conditional
  /// branches under every BO and BI, and rlwinm under every shift and mask.
  /// Drawing the fields would rarely reach the forms that need two of them
  /// to hold one value each, such as blr.
  let simplified seed =
    let rnd = Random(seed: int)
    branchWords rnd @ rotateWords rnd |> List.map bigEndian

  /// The prefixes of the loads, the stores and paddi under either value of R,
  /// with a displacement drawn from a fixed seed, and then any prefix at all.
  let prefixes (rnd: Random) =
    [ for form in [ 0x04000000u; 0x06000000u ] do
        for r in [ 0u; 0x00100000u ] do
          form ||| r ||| uint32 (rnd.Next 0x40000)
      0x05000000u ||| uint32 (rnd.Next 0x10000)
      0x07900000u ||| uint32 (rnd.Next 0x40000)
      0x07000000u
      0x04000000u ||| uint32 (rnd.Next 0x4000000) ]

  /// Prefixed instructions, each prefix followed by a suffix of every primary
  /// opcode.
  let prefixed seed =
    let rnd = Random(seed: int)
    [ for _ in 1 .. 192 do
        for prefix in prefixes rnd do
          for po in 0u .. 63u do
            let suffix = (po <<< 26) ||| uint32 (rnd.Next 0x4000000)
            Array.append (bigEndian prefix) (bigEndian suffix) ]

  /// Every leading halfword of VLE, followed by a halfword drawn from a fixed
  /// seed, so that both the short and the long forms are reached.
  let vle seed =
    let rnd = Random(seed: int)
    [ for half in 0 .. 0xffff do
        let low = rnd.Next 0x10000
        [| byte (half >>> 8); byte half; byte (low >>> 8); byte low |] ]

[<TestClass>]
type OperandExprTests() =
  let parserOf wordSize category =
    Parser(wordSize, category, BinReader.Init Endian.Big)
    :> IInstructionParsable

  let exprsOn wordSize category hex =
    let ins = (parserOf wordSize category).Parse(ByteArray.ofHexString hex, 0UL)
    (ins :?> IOperandExpressible).OperandExprs()

  let testOn wordSize category hex (expected: OperandExpr[]) =
    CollectionAssert.AreEqual(expected, exprsOn wordSize category hex)

  let test32 hex expected = testOn WordSize.Bit32 Category.Server hex expected

  let test64 hex expected = testOn WordSize.Bit64 Category.Server hex expected

  let testVLE hex expected = testOn WordSize.Bit32 Category.VLE hex expected

  let reg name = OperandExpr.Reg name

  let imm v = OperandExpr.Imm v

  let op kind operands = OperandExpr.Op(kind, operands)

  let mem disp name =
    OperandExpr.Deref(op OperatorKind.Add [| imm disp; reg name |])

  let crBit field cond =
    let scaled = op OperatorKind.Mul [| imm 4UL; reg field |]
    op OperatorKind.Add [| scaled; OperandExpr.Sym cond |]

  let check wordSize category patterns =
    let parser = parserOf wordSize category
    let matches = OperandExprAgreement.defaultValueMatches
    OperandExprAgreement.check matches wordSize parser patterns

  [<TestMethod>]
  member _.``Registers and an immediate``() =
    test32 "38640005" [| reg "r3"; reg "r4"; imm 5UL |]

  [<TestMethod>]
  member _.``A displacement and its base``() =
    test32 "80610010" [| reg "r3"; mem 0x10UL "r1" |]

  [<TestMethod>]
  (* The displacement is written as the 32 bits of its two's complement. *)
  member _.``A negative displacement``() =
    test32 "9421fff0" [| reg "r1"; mem 0xfffffff0UL "r1" |]

  [<TestMethod>]
  member _.``A prefixed 34-bit displacement``() =
    test64 "04000000e4640010" [| reg "r3"; mem 0x10UL "r4"; imm 0UL |]

  [<TestMethod>]
  member _.``A negative prefixed displacement``() =
    let addr = mem 0xfffffffffffffff0UL "r4"
    test64 "0403ffffe464fff0" [| reg "r3"; addr; imm 0UL |]

  [<TestMethod>]
  member _.``A prefixed PC-relative access``() =
    test64 "04100000e4600010" [| reg "r3"; mem 0x10UL "r0"; imm 1UL |]

  [<TestMethod>]
  member _.``An I-form branch carries its target``() =
    test32 "48000100" [| imm 0x100UL |]

  [<TestMethod>]
  member _.``A conditional branch names a CR bit``() =
    test32 "42860008" [| imm 0x14UL; crBit "cr1" "eq"; imm 8UL |]

  [<TestMethod>]
  member _.``A simplified branch names a CR field and a target``() =
    test32 "41860008" [| reg "cr1"; imm 8UL |]

  [<TestMethod>]
  member _.``A backward target wraps at the word size``() =
    test32 "4200fff8" [| imm 0xfffffff8UL |]
    test64 "4200fff8" [| imm 0xfffffffffffffff8UL |]

  [<TestMethod>]
  member _.``A branch to a register names a CR field or nothing``() =
    test32 "4d820020" [| reg "cr0" |]
    test32 "4e800020" [||]

  [<TestMethod>]
  member _.``CR logic names three CR bits``() =
    let expected = [| crBit "cr0" "gt"; crBit "cr0" "eq"; crBit "cr0" "so" |]
    test32 "4c221a02" expected

  [<TestMethod>]
  member _.``A rotate under a simplified mnemonic``() =
    test32 "5483103a" [| reg "r3"; reg "r4"; imm 2UL |]

  [<TestMethod>]
  member _.``A VLE displacement and its base``() =
    testVLE "50610010" [| reg "r3"; mem 0x10UL "r1" |]

  [<TestMethod>]
  member _.``Base operand trees agree with their text``() =
    let all = [ 0u .. 63u ]
    [ check WordSize.Bit32 Category.Server (OperandProbes.words all 1)
      check WordSize.Bit64 Category.Server (OperandProbes.words all 2) ]
    |> OperandExprAgreement.assertAgree 190_000

  [<TestMethod>]
  member _.``Simplified mnemonic operand trees agree with their text``() =
    [ check WordSize.Bit32 Category.Server (OperandProbes.simplified 7)
      check WordSize.Bit64 Category.Server (OperandProbes.simplified 8) ]
    |> OperandExprAgreement.assertAgree 80_000

  [<TestMethod>]
  member _.``Category operand trees agree with their text``() =
    let shared = [ 4u; 31u ]
    [ for category in
        [ Category.SignalProcessing
          Category.LegacyIntegerMultiplyAccumulate
          Category.Embedded
          Category.LegacyMoveAssist ] do
        for seed in [ 3; 4 ] do
          check WordSize.Bit32 category (OperandProbes.words shared seed) ]
    |> OperandExprAgreement.assertAgree 8_000

  [<TestMethod>]
  member _.``Prefixed operand trees agree with their text``() =
    [ check WordSize.Bit64 Category.Server (OperandProbes.prefixed 5) ]
    |> OperandExprAgreement.assertAgree 5_000

  [<TestMethod>]
  member _.``VLE operand trees agree with their text``() =
    [ check WordSize.Bit32 Category.VLE (OperandProbes.vle 5)
      check WordSize.Bit64 Category.VLE (OperandProbes.vle 6) ]
    |> OperandExprAgreement.assertAgree 100_000
