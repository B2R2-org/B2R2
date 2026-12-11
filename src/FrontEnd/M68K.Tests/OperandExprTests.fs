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

namespace B2R2.FrontEnd.M68K.Tests

open System
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.M68K
open B2R2.FrontEnd.Tests

/// Reads a real immediate back from the bits the disassembly writes, which
/// the shared checker cannot, so that it can be compared with the number the
/// tree holds.
module private RealBits =
  let digits (hex: string) =
    hex.Substring 2 |> Seq.map (fun c -> Convert.ToInt32(string c, 16))

  let single (hex: string) =
    let bits = Convert.ToUInt32(hex.Substring 2, 16)
    float (BitConverter.UInt32BitsToSingle bits)

  let double (hex: string) =
    BitConverter.UInt64BitsToDouble(Convert.ToUInt64(hex.Substring 2, 16))

  let extended (hex: string) =
    let se = Convert.ToInt32(hex.Substring(2, 4), 16)
    let mantissa = Convert.ToUInt64(hex.Substring 10, 16)
    let magnitude =
      if se &&& 0x7fff <> 0x7fff then
        Math.ScaleB(float mantissa, (se &&& 0x7fff) - 16383 - 63)
      elif mantissa <<< 1 = 0UL then
        Double.PositiveInfinity
      else
        Double.NaN
    if se &&& 0x8000 = 0 then magnitude else -magnitude

  let packed (hex: string) =
    let d = digits hex |> Seq.map float |> Seq.toArray
    let exponent = d[1] * 100.0 + d[2] * 10.0 + d[3]
    let place i = d[i] * 10.0 ** float (7 - i)
    let mantissa = Seq.sumBy place [ 7 .. 23 ]
    let flags = int d[0]
    let exponent = if flags &&& 4 = 0 then exponent else -exponent
    let magnitude = mantissa * 10.0 ** exponent
    if flags &&& 8 = 0 then magnitude else -magnitude

  let candidates (hex: string) =
    match hex.Length - 2 with
    | 8 -> [ single hex ]
    | 16 -> [ double hex ]
    | 24 -> [ extended hex; packed hex ]
    | _ -> []

  let agrees (f: float) (shown: float) =
    shown = f
    || (Double.IsNaN f && Double.IsNaN shown)
    || abs (shown - f) <= 1e-6 * max 1.0 (abs f)

  let valueMatches leaf (text: string) =
    match leaf with
    | OperandExpr.FImm f when text.StartsWith "0x" ->
      candidates text |> List.exists (agrees f)
    | _ ->
      OperandExprAgreement.defaultValueMatches leaf text

/// Byte patterns that reach the operands of every instruction: each first
/// word, followed by extension words that read as brief and full extension
/// words of both preindexed and postindexed forms, and as values of both
/// signs.
module private OperandProbes =
  let tails =
    [ [| 0x0000; 0x0000; 0x0000; 0x0000; 0x0000; 0x0000; 0x0000 |]
      [| 0x12f8; 0x8000; 0x0004; 0x1234; 0x5678; 0x9abc; 0xdef0 |]
      [| 0x1922; 0x0010; 0x0020; 0x0030; 0x0040; 0x0050; 0x0060 |]
      [| 0x9d26; 0xfff0; 0xffe0; 0xffd0; 0xffc0; 0xffb0; 0xffa0 |]
      [| 0xffff; 0xffff; 0xffff; 0xffff; 0xffff; 0xffff; 0xffff |] ]

  let bytesOf (words: int[]) =
    words |> Array.collect (fun w -> [| byte (w >>> 8); byte w |])

  /// Every first word under each of the tails picked, with the tail read
  /// again so that the longest instruction still has the words it needs.
  let firstWords picks =
    [ for pick in picks do
        let tail = List.item pick tails
        for first in 0 .. 0xffff do
          bytesOf (Array.concat [ [| first |]; tail; tail ]) ]

  /// The first words whose operands a second word gives, under every second
  /// word: the floating-point line, reading a register or an immediate, a bit
  /// field, and a long multiply.
  let secondWords =
    let firsts = [ 0xf200; 0xf23c; 0xe9c0; 0x4c00 ]
    [ for first in firsts do
        for second in 0 .. 0xffff do
          bytesOf (Array.append [| first; second |] (List.item 1 tails)) ]

[<TestClass>]
type OperandExprTests() =
  let parser (model: M68KModel) =
    let isa = ISA model
    Parser(isa, BinReader.Init Endian.Big) :> IInstructionParsable

  let test hex (expected: OperandExpr[]) =
    let ins = (parser M68KModel.M68040).Parse(ByteArray.ofHexString hex, 0UL)
    let actual = (ins :?> IOperandExpressible).OperandExprs()
    CollectionAssert.AreEqual(expected, actual)

  let reg name = OperandExpr.Reg name

  let imm v = OperandExpr.Imm v

  let op kind operands = OperandExpr.Op(kind, operands)

  let add a b = op OperatorKind.Add [| a; b |]

  let custom name operands = op (OperatorKind.Custom name) operands

  let deref addr = OperandExpr.Deref addr

  let neg v = op OperatorKind.Neg [| imm v |]

  let check model patterns =
    let matches = RealBits.valueMatches
    OperandExprAgreement.check matches WordSize.Bit32 (parser model) patterns

  [<TestMethod>]
  member _.``Registers and a negative immediate``() =
    test "70ff" [| neg 1UL; reg "d0" |]

  [<TestMethod>]
  member _.``Postincrement and predecrement``() =
    let src = deref (op OperatorKind.PostIncrement [| reg "a0" |])
    let dst = deref (op OperatorKind.PreDecrement [| reg "a1" |])
    test "3318" [| src; dst |]

  [<TestMethod>]
  member _.``A displacement of either sign``() =
    test "20280008" [| deref (add (imm 8UL) (reg "a0")); reg "d0" |]
    test "2028fff8" [| deref (add (neg 8UL) (reg "a0")); reg "d0" |]

  [<TestMethod>]
  member _.``A sized and scaled index``() =
    let idx = op OperatorKind.Mul [| OperandExpr.Sized(16, reg "d1"); imm 2UL |]
    let addr = add (add (imm 4UL) (reg "a0")) idx
    test "20301204" [| deref addr; reg "d0" |]

  [<TestMethod>]
  member _.``Memory indirect, preindexed and postindexed``() =
    let based = add (imm 0x10UL) (reg "a0")
    let idx = OperandExpr.Sized(32, reg "d1")
    let pre = add (deref (add based idx)) (imm 0x20UL)
    let post = add (add (deref based) idx) (imm 0x20UL)
    test "2030192200100020" [| deref pre; reg "d0" |]
    test "2030192600100020" [| deref post; reg "d0" |]

  [<TestMethod>]
  member _.``An absolute address``() =
    test "203900001000" [| deref (imm 0x1000UL); reg "d0" |]

  [<TestMethod>]
  member _.``A register list``() =
    let range = op OperatorKind.Range [| reg "d0"; reg "d3" |]
    let list = op OperatorKind.RegList [| range; reg "a0" |]
    let predec = op OperatorKind.PreDecrement [| reg "a7" |]
    test "48e7f080" [| list; deref predec |]

  [<TestMethod>]
  member _.``A branch carries its displacement``() =
    test "6010" [| op OperatorKind.PCRelative [| imm 0x10UL |] |]
    test "60fe" [| op OperatorKind.PCRelative [| neg 2UL |] |]

  [<TestMethod>]
  member _.``A bit field``() =
    let field = custom "bitfield" [| reg "d0"; imm 1UL; imm 8UL |]
    test "e9c01048" [| field; reg "d1" |]

  [<TestMethod>]
  member _.``Caches``() =
    test "f4d8" [| OperandExpr.Sym "bc" |]

  [<TestMethod>]
  member _.``Real immediates``() =
    test "f23c44003f800000" [| OperandExpr.FImm 1.0; reg "fp0" |]
    let ext = "f23c48003fff00008000000000000000"
    test ext [| OperandExpr.FImm 1.0; reg "fp0" |]

  [<TestMethod>]
  member _.``Register and memory pairs``() =
    let pair r1 r2 = op OperatorKind.Pair [| r1; r2 |]
    let regs = pair (reg "d0") (reg "d3")
    let mems = pair (deref (reg "a0")) (deref (reg "a4"))
    test "0cfc8000c0c0" [| pair (reg "d0") (reg "d0"); regs; mems |]

  [<TestMethod>]
  member _.``Operand trees agree with their text``() =
    (* The models differ in which instructions they have more than in how they
       address, so each one meets a tail of its own and the 68040, which has
       the most, the rest of them. *)
    [ check M68KModel.M68000 (OperandProbes.firstWords [ 1 ])
      check M68KModel.M68020 (OperandProbes.firstWords [ 2 ])
      check M68KModel.M68040 (OperandProbes.firstWords [ 0; 3; 4 ])
      check M68KModel.M68060 (OperandProbes.firstWords [ 1 ])
      check M68KModel.M68040 OperandProbes.secondWords ]
    |> OperandExprAgreement.assertAgree 300_000
