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
type OperandExprTests() =
  let reg name = OperandExpr.Reg name

  let imm v = OperandExpr.Imm v

  let op kind operands = OperandExpr.Op(kind, operands)

  /// dword ptr fs:[eax+ebx*4-0x8]
  let memory =
    let index = op OperatorKind.Mul [| reg "ebx"; imm 4UL |]
    let sum = op OperatorKind.Add [| reg "eax"; index |]
    let addr = op OperatorKind.Sub [| sum; imm 8UL |]
    let segmented = op OperatorKind.Segment [| reg "fs"; addr |]
    OperandExpr.Sized(32, OperandExpr.Deref segmented)

  [<TestMethod>]
  member _.``Leaves come in the order they are written``() =
    let expected = [| reg "fs"; reg "eax"; reg "ebx"; imm 4UL; imm 8UL |]
    CollectionAssert.AreEqual(expected, OperandExpr.leaves memory)

  [<TestMethod>]
  member _.``A decoration's own leaves follow the operand it decorates``() =
    let masked = op OperatorKind.Mask [| reg "zmm0"; reg "k1" |]
    let zeroed = op OperatorKind.Zeroing [| masked |]
    let expected = [| reg "zmm0"; reg "k1" |]
    CollectionAssert.AreEqual(expected, OperandExpr.leaves zeroed)

  [<TestMethod>]
  member _.``A leaf is its own only leaf``() =
    let fimm = OperandExpr.FImm 1.5
    let sym = OperandExpr.Sym "eq"
    CollectionAssert.AreEqual([| fimm |], OperandExpr.leaves fimm)
    CollectionAssert.AreEqual([| sym |], OperandExpr.leaves sym)
