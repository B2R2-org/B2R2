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

namespace B2R2.FrontEnd.Intel.Tests

open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.Intel
open B2R2.FrontEnd.Tests

/// Byte patterns that reach every kind of operand the decoder makes, together
/// with the decorations EVEX attaches to them.
module private OperandProbes =
  /// Bytes appended to every probe so that a displacement or an immediate
  /// still decodes. They are distinctive rather than zero, so that values of
  /// both signs and of every width show up.
  let padding = [| 0xf8uy; 0x11uy; 0x22uy; 0x83uy; 0x44uy; 0x55uy; 0x66uy |]

  /// Register-direct, plain memory, SIB with a negative disp8, and SIB with
  /// no base, for every reg digit.
  let modRMs =
    [ for reg in 0 .. 7 do
        [| byte (0xc1 + reg * 8) |]
        [| byte (0x01 + reg * 8) |]
        [| byte (0x44 + reg * 8); 0x58uy; 0xf8uy |]
        [| byte (0x04 + reg * 8); 0x85uy |] ]

  let legacyPrefixes =
    [ [||]; [| 0x66uy |]; [| 0xf2uy |]; [| 0xf3uy |]; [| 0x64uy |] ]

  let escapes =
    [ [||]; [| 0x0fuy |]; [| 0x0fuy; 0x38uy |]; [| 0x0fuy; 0x3auy |] ]

  let rexes wordSize =
    if wordSize = WordSize.Bit64 then [ [||]; [| 0x48uy |] ] else [ [||] ]

  let withOpcodes (heads: byte[] list) =
    [ for head in heads do
        for opcode in 0 .. 255 do
          for modRM in modRMs do
            Array.concat [ head; [| byte opcode |]; modRM; padding ] ]

  let legacy wordSize =
    [ for prefix in legacyPrefixes do
        for rex in rexes wordSize do
          for escape in escapes do
            Array.concat [ prefix; rex; escape ] ]
    |> withOpcodes

  /// VEX in both its two- and three-byte forms, under every map, width,
  /// length and implied prefix.
  let vex =
    [ for pp in 0 .. 3 do
        for l in [ 0; 4 ] do
          [| 0xc5uy; byte (0xf8 ||| l ||| pp) |]
          for map in 1 .. 3 do
            for w in [ 0; 0x80 ] do
              let last = byte (w ||| 0x78 ||| l ||| pp)
              [| 0xc4uy; byte (0xe0 ||| map); last |] ]
    |> withOpcodes

  /// EVEX under every map, width and implied prefix, with P2 chosen to show
  /// no decoration, a write mask, a zeroing mask, a broadcast or a static
  /// rounding (b set on a memory or a register operand), and both together.
  let evex =
    [ for map in 1 .. 3 do
        for w in [ 0; 0x80 ] do
          for pp in 0 .. 3 do
            for p2 in [ 0x48uy; 0x49uy; 0xc9uy; 0x58uy; 0x18uy; 0x3auy ] do
              [| 0x62uy; byte (0xf0 ||| map); byte (w ||| 0x7c ||| pp); p2 |] ]
    |> withOpcodes

[<TestClass>]
type OperandExprTests() =
  let parse wordSize (bytes: byte[]) =
    let parser = Parser(wordSize, BinReader.Init Endian.Little)
    (parser :> IInstructionParsable).Parse(bytes, 0UL)

  let exprsOf wordSize hex =
    let ins = parse wordSize (ByteArray.ofHexString hex)
    (ins :?> IOperandExpressible).OperandExprs()

  let test wordSize hex (expected: OperandExpr[]) =
    CollectionAssert.AreEqual(expected, exprsOf wordSize hex)

  let testX86 hex expected = test WordSize.Bit32 hex expected

  let testX64 hex expected = test WordSize.Bit64 hex expected

  let reg name = OperandExpr.Reg name

  let imm v = OperandExpr.Imm v

  let op kind operands = OperandExpr.Op(kind, operands)

  let add a b = op OperatorKind.Add [| a; b |]

  let sub a b = op OperatorKind.Sub [| a; b |]

  let mul a b = op OperatorKind.Mul [| a; b |]

  let deref bits addr = OperandExpr.Sized(bits, OperandExpr.Deref addr)

  let check wordSize patterns =
    let parser =
      Parser(wordSize, BinReader.Init Endian.Little) :> IInstructionParsable
    let matches = OperandExprAgreement.defaultValueMatches
    OperandExprAgreement.check matches wordSize parser patterns

  [<TestMethod>]
  member _.``Register and immediate``() =
    testX86 "0500000100" [| reg "EAX"; imm 0x10000UL |]

  [<TestMethod>]
  member _.``Base, scaled index and displacement``() =
    let addr = add (add (reg "EAX") (mul (reg "EBX") (imm 2UL))) (imm 0x100UL)
    testX86 "838458000100000a" [| deref 32 addr; imm 0xaUL |]

  [<TestMethod>]
  member _.``A negative displacement subtracts``() =
    testX64 "488b45f8" [| reg "RAX"; deref 64 (sub (reg "RBP") (imm 8UL)) |]

  [<TestMethod>]
  member _.``An index without a base``() =
    let addr = add (mul (reg "EAX") (imm 4UL)) (imm 0x10UL)
    testX86 "8b048510000000" [| reg "EAX"; deref 32 addr |]

  [<TestMethod>]
  member _.``A displacement alone``() =
    testX86 "a100100000" [| reg "EAX"; deref 32 (imm 0x1000UL) |]

  [<TestMethod>]
  member _.``A segment override``() =
    let addr = op OperatorKind.Segment [| reg "FS"; reg "EAX" |]
    testX86 "648b00" [| reg "EAX"; deref 32 addr |]

  [<TestMethod>]
  member _.``LEA names no width``() =
    let addr = OperandExpr.Deref(sub (reg "RBP") (imm 8UL))
    testX64 "488d45f8" [| reg "RAX"; addr |]

  [<TestMethod>]
  (* The offset is the one the disassembly shows, which counts from the
     branch itself rather than from the instruction after it. *)
  member _.``A relative branch carries its offset``() =
    let target = op OperatorKind.PCRelative [| imm 0x15UL |]
    testX86 "e810000000" [| target |]

  [<TestMethod>]
  member _.``A far branch carries its selector and offset``() =
    let target = op OperatorKind.Segment [| imm 0x10UL; imm 0x2000UL |]
    testX86 "ea002000001000" [| target |]

  [<TestMethod>]
  member _.``A write mask``() =
    let dst = op OperatorKind.Mask [| reg "ZMM0"; reg "K1" |]
    testX64 "62f17c4910c1" [| dst; reg "ZMM1" |]

  [<TestMethod>]
  member _.``A zeroing write mask``() =
    let masked = op OperatorKind.Mask [| reg "ZMM0"; reg "K1" |]
    let dst = op OperatorKind.Zeroing [| masked |]
    testX64 "62f17cc910c1" [| dst; reg "ZMM1" |]

  [<TestMethod>]
  member _.``A broadcast``() =
    let src = op OperatorKind.Broadcast [| deref 32 (reg "RAX"); imm 16UL |]
    testX64 "62f174585800" [| reg "ZMM0"; reg "ZMM1"; src |]

  [<TestMethod>]
  member _.``A static rounding``() =
    let src = op (OperatorKind.Rounding "rn-sae") [| reg "ZMM2" |]
    testX64 "62f1741858c2" [| reg "ZMM0"; reg "ZMM1"; src |]

  [<TestMethod>]
  member _.``Legacy operand trees agree with their text``() =
    [ check WordSize.Bit32 (OperandProbes.legacy WordSize.Bit32)
      check WordSize.Bit64 (OperandProbes.legacy WordSize.Bit64) ]
    |> OperandExprAgreement.assertAgree 100_000

  [<TestMethod>]
  member _.``VEX and EVEX operand trees agree with their text``() =
    [ check WordSize.Bit64 OperandProbes.vex
      check WordSize.Bit64 OperandProbes.evex ]
    |> OperandExprAgreement.assertAgree 100_000
