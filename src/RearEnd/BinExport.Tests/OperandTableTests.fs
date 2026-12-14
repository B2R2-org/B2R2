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

namespace B2R2.RearEnd.BinExport.Tests

open System
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd
open B2R2.FrontEnd.BinLifter
open B2R2.RearEnd.BinExport
open B2R2.RearEnd.BinExport.BinExport2

[<TestClass>]
type OperandTableTests() =
  static let reg name = OperandExpr.Reg name

  static let imm v = OperandExpr.Imm v

  static let op kind operands = OperandExpr.Op(kind, operands)

  static let deref bits addr = OperandExpr.Sized(bits, OperandExpr.Deref addr)

  /// Returns the label of the given expression in a drawn tree.
  static let labelOf (expr: Expression) =
    match expr.Symbol, expr.Immediate with
    | Some symbol, _ -> symbol
    | None, Some imm -> "0x" + imm.ToString "x"
    | None, None -> "?"

  /// Draws the tree of the given operand of the given table, as each label
  /// followed by its children in parentheses.
  static let draw (table: OperandTable) operandIdx =
    let exprs = table.Expressions
    let indices = table.Operands[operandIdx].ExpressionIndices
    let rec drawAt i =
      let children =
        indices
        |> Array.filter (fun j -> exprs[j].ParentIndex = Some indices[i])
        |> Array.map (fun j -> drawAt (Array.findIndex ((=) j) indices))
      let label = labelOf exprs[indices[i]]
      if Array.isEmpty children then label
      else label + "(" + String.concat "," children + ")"
    drawAt 0

  /// Draws the trees of the given operands as one table lowers them.
  static let drawAll operands target =
    let table = OperandTable()
    table.AddOperands(operands, target) |> Array.map (draw table)

  [<TestMethod>]
  member _.``OperandTable flattens an address into one plus``() =
    let scaled = op OperatorKind.Mul [| reg "EBX"; imm 2UL |]
    let sum = op OperatorKind.Add [| reg "EAX"; scaled |]
    let addr = op OperatorKind.Add [| sum; imm 0x100UL |]
    let actual = drawAll [| deref 32 addr |] None
    CollectionAssert.AreEqual([| "b4([(+(EAX,*(EBX,0x2),0x100)))" |], actual)

  [<TestMethod>]
  member _.``OperandTable turns a subtracted displacement negative``() =
    let addr = op OperatorKind.Sub [| reg "RBP"; imm 8UL |]
    let actual = drawAll [| deref 64 addr |] None
    let expected = [| "b8([(+(RBP,0xfffffffffffffff8)))" |]
    CollectionAssert.AreEqual(expected, actual)

  [<TestMethod>]
  member _.``OperandTable puts a segment before its access``() =
    let addr = op OperatorKind.Segment [| reg "FS"; reg "EAX" |]
    let actual = drawAll [| deref 32 addr |] None
    CollectionAssert.AreEqual([| "b4(FS:([(EAX)))" |], actual)

  [<TestMethod>]
  member _.``OperandTable writes the target of a direct branch``() =
    let offset = op OperatorKind.PCRelative [| imm 0x15UL |]
    let actual = drawAll [| offset |] (Some 0x1015UL)
    CollectionAssert.AreEqual([| "0x1015" |], actual)

  [<TestMethod>]
  member _.``OperandTable names an operator that BinDiff cannot draw``() =
    let shifted = op (OperatorKind.Shift "lsl") [| reg "r2"; imm 2UL |]
    let extended = op (OperatorKind.Shift "sxtw") [| reg "w2" |]
    let actual = drawAll [| shifted; extended |] None
    CollectionAssert.AreEqual([| " lsl (r2,0x2)"; "sxtw (w2)" |], actual)

  [<TestMethod>]
  member _.``OperandTable keeps apart a register at two positions``() =
    let table = OperandTable()
    let addr = op OperatorKind.Add [| reg "EAX"; reg "EAX" |]
    let operands = table.AddOperands([| deref 32 addr |], None)
    Assert.AreEqual<string>("b4([(+(EAX,EAX)))", draw table operands[0])
    Assert.AreEqual<int>(5, table.Expressions.Length)

  [<TestMethod>]
  member _.``OperandTable shares the operands of two instructions``() =
    let table = OperandTable()
    let first = table.AddOperands([| reg "EAX"; imm 1UL |], None)
    let second = table.AddOperands([| reg "EBX"; imm 1UL |], None)
    Assert.AreEqual<int>(first[1], second[1])
    Assert.AreEqual<int>(3, table.Operands.Length)
    Assert.AreEqual<int>(3, table.Expressions.Length)

  [<TestMethod>]
  member _.``OperandTable writes a floating-point immediate as text``() =
    let table = OperandTable()
    table.AddOperands([| OperandExpr.FImm 1.5 |], None) |> ignore
    let expected =
      { Type = ExpressionType.ImmediateFloat
        Symbol = Some "1.5"
        Immediate = Some 0x3ff8000000000000UL
        ParentIndex = None }
    Assert.AreEqual<Expression>(expected, table.Expressions[0])

  [<TestMethod>]
  member _.``OperandTable lowers the operands of an instruction``() =
    let code = Convert.FromHexString "488b45f8e810000000"
    let hdl = BinHandle.LoadRawImage(code, ISA "x64")
    let unit = hdl.NewLiftingUnit()
    let table = OperandTable()
    let mov = table.AddOperands(unit.ParseInstruction 0UL)
    let call = table.AddOperands(unit.ParseInstruction 4UL)
    let actual = Array.append mov call |> Array.map (draw table)
    let expected = [| "RAX"; "b8([(+(RBP,0xfffffffffffffff8)))"; "0x19" |]
    CollectionAssert.AreEqual(expected, actual)
