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

namespace B2R2.FrontEnd.Tests

open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2.FrontEnd.BinLifter

[<TestClass>]
type OperandExprAgreementTests() =
  let word kind value = { AsmWordKind = kind; AsmWordValue = value }

  let mnemonic = word AsmWordKind.Mnemonic

  let text = word AsmWordKind.String

  let var = word AsmWordKind.Variable

  let value = word AsmWordKind.Value

  let reg name = OperandExpr.Reg name

  let imm v = OperandExpr.Imm v

  let agrees words leaves =
    OperandExprAgreement.agreesWith
      OperandExprAgreement.defaultValueMatches words leaves

  let assertAgrees words leaves =
    Assert.AreEqual<bool>(true, agrees words leaves)

  let assertDisagrees words leaves =
    Assert.AreEqual<bool>(false, agrees words leaves)

  /// mov eax, dword ptr [ebx-0x8] ; <comment 0x10>
  let words =
    [| mnemonic "mov"
       text " "
       var "eax"
       text ", "
       text "dword ptr ["
       var "ebx"
       text "-"
       value "0x8"
       text "]"
       word AsmWordKind.CommentDelimiter " ; "
       value "0x10" |]

  [<TestMethod>]
  member _.``Leaves agree with the words they show``() =
    assertAgrees words [| reg "eax"; reg "ebx"; imm 8UL |]

  [<TestMethod>]
  member _.``A word left unmatched disagrees``() =
    assertDisagrees words [| reg "eax"; reg "ebx" |]

  [<TestMethod>]
  member _.``A leaf with no word disagrees``() =
    assertDisagrees words [| reg "eax"; reg "ebx"; imm 8UL; imm 1UL |]

  [<TestMethod>]
  member _.``A wrong value disagrees``() =
    assertDisagrees words [| reg "eax"; reg "ebx"; imm 9UL |]

  [<TestMethod>]
  member _.``Leaves out of order disagree``() =
    assertDisagrees words [| reg "ebx"; reg "eax"; imm 8UL |]

  [<TestMethod>]
  member _.``A name may match plain text``() =
    let words = [| mnemonic "b"; text "."; text "eq"; text " "; value "#0x10" |]
    assertAgrees words [| OperandExpr.Sym "eq"; imm 0x10UL |]

  [<TestMethod>]
  member _.``Signed and decimal values are read as integers``() =
    let words = [| value "-0x10"; value "+0x15"; value "4" |]
    let leaves = [| imm (0UL - 0x10UL); imm 0x15UL; imm 4UL |]
    assertAgrees words leaves

  [<TestMethod>]
  member _.``A rounded fraction matches its float``() =
    let words = [| value "#0.10000000" |]
    assertAgrees words [| OperandExpr.FImm 0.1 |]
