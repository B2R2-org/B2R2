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

namespace B2R2.FrontEnd.WASM.Tests

open System
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.WASM
open B2R2.FrontEnd.Tests

/// Every opcode of the four opcode spaces, followed by bytes that make its
/// immediates come out as every kind the decoder reads: zero, negative and
/// multi-byte LEB128 numbers, value types, a type index, the empty blocktype,
/// reference types, codes no type has, vectors, a memory argument naming its
/// memory, and floating-point constants worth checking.
module private OperandProbes =
  let leads =
    [ [||]
      [| 0x7fuy; 0x7fuy; 0x7fuy |]
      [| 0x40uy |]
      [| 0x7buy; 0x7cuy; 0x6fuy |]
      [| 0x05uy; 0x03uy; 0x02uy; 0x01uy; 0x07uy |]
      [| 0x70uy; 0x6fuy |]
      [| 0x60uy; 0x60uy |]
      [| 0x80uy; 0x01uy; 0x81uy; 0x7fuy |]
      [| 0x02uy; 0x01uy; 0x02uy; 0x03uy |]
      [| 0x42uy; 0x01uy; 0x10uy; 0x05uy |]
      [| 0x00uy; 0x00uy; 0xc0uy; 0x3fuy |]
      [| 0x00uy; 0x00uy; 0xc0uy; 0x7fuy |]
      [| 0x9auy; 0x99uy; 0x99uy; 0x99uy; 0x99uy; 0x99uy; 0xb9uy; 0x3fuy |]
      [| 0x00uy; 0x00uy; 0x00uy; 0x00uy; 0x00uy; 0x00uy; 0xf0uy; 0xffuy |]
      [| 0xf8uy; 0x11uy; 0x22uy; 0x83uy; 0x44uy; 0x55uy; 0x66uy |] ]

  /// Each lead padded out to the widest immediate, a v128 constant.
  let paddings =
    leads |> List.map (fun lead -> Array.append lead (Array.zeroCreate 20))

  /// A sub-opcode after a prefix, which the spec encodes as a LEB128 u32.
  let subOpcode n =
    if n < 0x80 then [| byte n |] else [| byte (n &&& 0x7f ||| 0x80); 1uy |]

  let heads =
    [ for b in 0 .. 0xfb do
        [| byte b |]
      for prefix in [ 0xfcuy; 0xfduy; 0xfeuy ] do
        for n in 0 .. 0xff do
          Array.append [| prefix |] (subOpcode n) ]

  let all =
    [ for head in heads do
        for padding in paddings do
          Array.append head padding ]

[<TestClass>]
type OperandExprTests() =
  let parser = Parser(BinReader.Init Endian.Little) :> IInstructionParsable

  let exprsOf hex =
    let ins = parser.Parse(ByteArray.ofHexString hex, 0UL)
    (ins :?> IOperandExpressible).OperandExprs()

  let test hex (expected: OperandExpr[]) =
    CollectionAssert.AreEqual(expected, exprsOf hex)

  let imm v = OperandExpr.Imm v

  let typeIndex v = OperandExpr.Op(OperatorKind.Custom "type", [| imm v |])

  /// Reads the type[N] a type index is written as, and anything else the
  /// default way.
  let valueMatches leaf (text: string) =
    if text.StartsWith "type[" && text.EndsWith "]" then
      let digits = text.Substring(5, text.Length - 6)
      match leaf, UInt64.TryParse digits with
      | OperandExpr.Imm v, (true, n) -> v = n
      | _ -> false
    else
      OperandExprAgreement.defaultValueMatches leaf text

  [<TestMethod>]
  member _.``Integer constants of both signs``() =
    test "417b" [| imm (0UL - 5UL) |]
    test "42ff7e" [| imm (0UL - 129UL) |]
    test "41ffffffff07" [| imm 0x7fffffffUL |]

  [<TestMethod>]
  member _.``Floating-point constants``() =
    test "430000c03f" [| OperandExpr.FImm 1.5 |]
    test "449a9999999999b93f" [| OperandExpr.FImm 0.1 |]

  [<TestMethod>]
  member _.``A blocktype by name``() =
    test "027f" [| OperandExpr.Sym "i32" |]

  [<TestMethod>]
  member _.``A blocktype by type index``() =
    test "0203" [| typeIndex 3UL |]

  [<TestMethod>]
  member _.``The empty blocktype is not written``() =
    test "0240" [||]

  [<TestMethod>]
  member _.``Indices``() =
    test "1005" [| imm 5UL |]
    test "0e02010203" [| imm 1UL; imm 2UL; imm 3UL |]

  [<TestMethod>]
  member _.``The value types of select``() =
    test "1c027f7c" [| OperandExpr.Sym "i32"; OperandExpr.Sym "f64" |]

  [<TestMethod>]
  member _.``A memory argument``() =
    test "280210" [| imm 2UL; imm 0x10UL |]
    test "28420110" [| imm 2UL; imm 1UL; imm 0x10UL |]

  [<TestMethod>]
  member _.``A memory argument and a lane``() =
    test "fd54001003" [| imm 0UL; imm 0x10UL; imm 3UL |]

  [<TestMethod>]
  member _.``A reference type``() =
    test "d070" [| OperandExpr.Sym "func" |]
    test "d06f" [| OperandExpr.Sym "extern" |]

  [<TestMethod>]
  member _.``A v128 constant``() =
    let words = [| imm 0x03020100UL; imm 0x07060504UL; imm 0UL; imm 0UL |]
    let v128 = OperandExpr.Op(OperatorKind.Custom "v128", words)
    test "fd0c000102030405060700000000000000000000" [| v128 |]

  [<TestMethod>]
  member _.``Stack operations name nothing``() =
    test "6a" [||]

  [<TestMethod>]
  member _.``Operand trees agree with their text``() =
    let probes = OperandProbes.all
    [ OperandExprAgreement.check valueMatches WordSize.Bit32 parser probes ]
    |> OperandExprAgreement.assertAgree 2_000
