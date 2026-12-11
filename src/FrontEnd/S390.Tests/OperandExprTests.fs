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

namespace B2R2.FrontEnd.S390.Tests

open System
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.S390
open B2R2.FrontEnd.Tests

/// Instructions that reach every format the decoder knows.
module private OperandProbes =
  /// Every value of the first two bytes, which hold the opcode and its
  /// extensions in the second byte, and every value of the first and the last
  /// byte, which hold it for the formats that extend it there, with the other
  /// bytes drawn from a fixed seed.
  let instructions seed =
    let rnd = Random(seed: int)
    let random () =
      let bytes = Array.zeroCreate 4
      rnd.NextBytes bytes
      bytes
    [ for first in 0 .. 255 do
        for other in 0 .. 255 do
          Array.append [| byte first; byte other |] (random ())
          Array.concat [ [| byte first |]; random (); [| byte other |] ] ]

/// Checks the instructions whose disassembly writes the comment naming a
/// branch target in the middle of the operands, after the relative operand
/// rather than at the end. The shared check stops at the comment, so these
/// are compared with the comment taken out.
module private InnerComments =
  let isShown (word: AsmWord) =
    word.AsmWordKind = AsmWordKind.Variable
    || word.AsmWordKind = AsmWordKind.Value

  let commentAt (words: AsmWord[]) =
    words
    |> Array.findIndex (fun w -> w.AsmWordKind = AsmWordKind.CommentDelimiter)

  /// Whether a register or a value follows the target the comment names.
  let has (words: AsmWord[]) =
    words
    |> Array.exists (fun w -> w.AsmWordKind = AsmWordKind.CommentDelimiter)
    && Array.exists isShown words[commentAt words + 2..]

  /// The words without the comment: its delimiter and the target after it.
  let strip (words: AsmWord[]) =
    let at = commentAt words
    Array.append words[..at - 1] words[at + 2..]

[<TestClass>]
type OperandExprTests() =
  let parserOf wordSize =
    let isa = ISA(Architecture.S390, Endian.Big, wordSize)
    Parser(isa, BinReader.Init Endian.Big) :> IInstructionParsable

  let exprsOf hex =
    let parser = parserOf WordSize.Bit64
    let ins = parser.Parse(ByteArray.ofHexString hex, 0UL)
    (ins :?> IOperandExpressible).OperandExprs()

  let test hex (expected: OperandExpr[]) =
    CollectionAssert.AreEqual(expected, exprsOf hex)

  let reg name = OperandExpr.Reg name

  let imm v = OperandExpr.Imm v

  let op kind operands = OperandExpr.Op(kind, operands)

  let pcRel offset = op OperatorKind.PCRelative [| offset |]

  let add a b = op OperatorKind.Add [| a; b |]

  let deref addr = OperandExpr.Deref addr

  /// A mask is written in binary, as B'0101'.
  let valueMatches leaf (text: string) =
    match leaf with
    | OperandExpr.Imm v when text.StartsWith "B'" ->
      Convert.ToUInt64(text.Trim('B', '\''), 2) = v
    | _ ->
      OperandExprAgreement.defaultValueMatches leaf text

  let wordsOf wordSize (ins: IInstruction) =
    ins.Decompose(AsmWordDisasmBuilder(false, null, wordSize))

  let tryParse (parser: IInstructionParsable) (bytes: byte[]) =
    try Some(parser.Parse(bytes, 0UL))
    with :? ParsingFailureException -> None

  let disagreement wordSize (ins: IInstruction) =
    let words = wordsOf wordSize ins |> InnerComments.strip
    let leaves =
      (ins :?> IOperandExpressible).OperandExprs()
      |> Array.collect OperandExpr.leaves
    if OperandExprAgreement.agreesWith valueMatches words leaves then None
    else Some $"{ins.Disasm()}: [{OperandExprAgreement.leavesToString leaves}]"

  /// The instructions with an inner comment, compared as check compares the
  /// others.
  let checkInner wordSize instrs =
    let failures =
      instrs
      |> List.choose (disagreement wordSize)
      |> List.distinct
    List.length instrs, List.truncate 30 failures

  let check wordSize patterns =
    let parser = parserOf wordSize
    let hasInner bytes =
      match tryParse parser bytes with
      | Some ins -> InnerComments.has (wordsOf wordSize ins)
      | None -> false
    let inner, plain = List.partition hasInner patterns
    let parsed = List.choose (tryParse parser) inner
    [ OperandExprAgreement.check valueMatches wordSize parser plain
      checkInner wordSize parsed ]

  [<TestMethod>]
  member _.``Registers``() =
    test "1834" [| reg "R3"; reg "R4" |]

  [<TestMethod>]
  member _.``An immediate``() =
    test "ecfcb761f2db" [| reg "R15"; imm 0xb761UL; reg "R12" |]

  [<TestMethod>]
  member _.``A displacement, an index and a base``() =
    let addr = add (add (imm 0x682UL) (reg "R0")) (reg "R8")
    test "46d08682" [| reg "R13"; deref addr |]

  [<TestMethod>]
  member _.``A displacement and a base``() =
    test "9334304d" [| deref (add (imm 0x4dUL) (reg "R3")) |]

  [<TestMethod>]
  member _.``A length between the displacement and the base``() =
    let parts = [| imm 0x8d7UL; imm 7UL; reg "R11" |]
    let addr = op (OperatorKind.Custom "length") parts
    test "eb6ab8d73bc0" [| deref addr |]

  [<TestMethod>]
  member _.``The RS format writes its mask ahead of its address``() =
    let addr = deref (add (imm 0xe7fUL) (reg "R10"))
    test "bfd1ae7f" [| reg "R13"; imm 1UL; addr |]

  [<TestMethod>]
  member _.``A forward relative operand``() =
    let offset = op OperatorKind.PCRelative [| imm 0x65126446UL |]
    test "c03032893223" [| reg "R3"; offset |]

  [<TestMethod>]
  member _.``A backward relative operand``() =
    let offset = pcRel (op OperatorKind.Neg [| imm 0xfae0UL |])
    test "a7f48290" [| imm 15UL; offset |]

  [<TestMethod>]
  member _.``A relative operand ahead of another``() =
    let offset = pcRel (op OperatorKind.Neg [| imm 0xcb44UL |])
    test "850d9a5e" [| reg "R0"; offset; reg "R13" |]

  [<TestMethod>]
  member _.``Operand trees agree with their text``() =
    [ for wordSize in [ WordSize.Bit32; WordSize.Bit64 ] do
        yield! check wordSize (OperandProbes.instructions 1) ]
    |> OperandExprAgreement.assertAgree 180_000
