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

namespace B2R2.RearEnd.BinExport

open System
open System.Collections.Generic
open System.Globalization
open B2R2
open B2R2.FrontEnd.BinLifter
open B2R2.RearEnd.BinExport.BinExport2

/// Provides how an operand tree of B2R2 takes the shape that BinDiff draws.
[<RequireQualifiedAccess>]
module private Lowering =
  /// Represents a node of an operand tree in the shape of BinExport2.
  type Node =
    { /// The kind of the node.
      Type: ExpressionType
      /// The text of the node.
      Symbol: string option
      /// The value of an integer.
      Immediate: uint64 option
      /// The children of the node.
      Children: Node[] }

  let leaf kind symbol imm =
    { Type = kind; Symbol = symbol; Immediate = imm; Children = [||] }

  let inner kind symbol children =
    { Type = kind; Symbol = Some symbol; Immediate = None; Children = children }

  /// Returns the node of a floating-point immediate, whose text BinDiff draws,
  /// along with its bits.
  let floatOf (value: float) =
    let text = value.ToString CultureInfo.InvariantCulture
    let bits = uint64 (BitConverter.DoubleToInt64Bits value)
    leaf ExpressionType.ImmediateFloat (Some text) (Some bits)

  /// Adds to the given terms those of the given sum. A sum nests to the left,
  /// and an integer it subtracts is a negative one it adds, which BinDiff draws
  /// as a subtraction.
  let rec addTerms (terms: List<OperandExpr>) expr =
    match expr with
    | OperandExpr.Op(OperatorKind.Add, operands) when operands.Length > 0 ->
      addTerms terms operands[0]
      for i in 1 .. operands.Length - 1 do terms.Add operands[i]
    | OperandExpr.Op(OperatorKind.Sub, [| lhs; OperandExpr.Imm v |]) ->
      addTerms terms lhs
      terms.Add(OperandExpr.Imm(0UL - v))
    | _ ->
      terms.Add expr

  /// Returns the symbol of an operator of the given kind with the given number
  /// of operands. An operator that BinDiff can draw as the disassembly does
  /// keeps its sign. Any other goes by its name, spaced apart from what BinDiff
  /// draws around it: its operands on either side when it has two or more, and
  /// its one operand after it otherwise.
  let symbolOf kind arity =
    let named name = if arity > 1 then " " + name + " " else name + " "
    match kind with
    | OperatorKind.Add | OperatorKind.PreIncrement -> "+"
    | OperatorKind.Sub | OperatorKind.Neg | OperatorKind.Range -> "-"
    | OperatorKind.PreDecrement -> "-"
    | OperatorKind.Mul -> "*"
    | OperatorKind.Segment | OperatorKind.Pair -> ":"
    | OperatorKind.RegList -> "{"
    | OperatorKind.WriteBack -> "!"
    | OperatorKind.PostIndex -> ","
    | OperatorKind.Shift name
    | OperatorKind.Rounding name
    | OperatorKind.Custom name -> named name
    | OperatorKind.PCRelative -> named "pcrel"
    | OperatorKind.PostDecrement -> named "postdec"
    | OperatorKind.PostIncrement -> named "postinc"
    | OperatorKind.Index -> named "index"
    | OperatorKind.Mask -> named "mask"
    | OperatorKind.Zeroing -> named "zeroing"
    | OperatorKind.Broadcast -> named "broadcast"

  /// Returns the node of the given operand tree of an instruction that
  /// branches directly to the given target, if any. A sum becomes one plus
  /// over all its terms, a segment goes before the access it qualifies, and
  /// the target stands in for a PC-relative offset, as BinDiff draws the
  /// address that a branch reaches.
  let rec toNode target expr =
    match expr with
    | OperandExpr.Reg name ->
      leaf ExpressionType.Register (Some name) None
    | OperandExpr.Imm v ->
      leaf ExpressionType.ImmediateInt None (Some v)
    | OperandExpr.FImm v ->
      floatOf v
    | OperandExpr.Sym name ->
      leaf ExpressionType.Symbol (Some name) None
    | OperandExpr.Deref(OperandExpr.Op(OperatorKind.Segment,
                                      [| OperandExpr.Reg segment; addr |])) ->
      let access = toNode target (OperandExpr.Deref addr)
      inner ExpressionType.Operator (segment + ":") [| access |]
    | OperandExpr.Deref addr ->
      inner ExpressionType.Dereference "[" [| toNode target addr |]
    | OperandExpr.Sized(bits, operand) ->
      let prefix = "b" + string (bits / 8)
      inner ExpressionType.SizePrefix prefix [| toNode target operand |]
    | OperandExpr.Op(OperatorKind.PCRelative, _) when Option.isSome target ->
      leaf ExpressionType.ImmediateInt None target
    | OperandExpr.Op(OperatorKind.Add, _)
    | OperandExpr.Op(OperatorKind.Sub, [| _; OperandExpr.Imm _ |]) ->
      let terms = List()
      addTerms terms expr
      let children = terms.ToArray() |> Array.map (toNode target)
      inner ExpressionType.Operator "+" children
    | OperandExpr.Op(kind, operands) ->
      let children = operands |> Array.map (toNode target)
      inner ExpressionType.Operator (symbolOf kind operands.Length) children

/// Represents the expressions and the operands of BinExport2 that the operands
/// of instructions lower into, which instructions share. An operand lays out
/// its tree from the root down, every node before its children, as the
/// reference implementation does. An expression is shared only where its
/// parent and its position among its siblings are the same too, so that the
/// two halves of [eax+eax] stay two.
type internal OperandTable() =
  let expressions = List<Expression>()

  let expressionIndices =
    Dictionary<struct (Expression * int), int>(HashIdentity.Structural)

  let operands = List<Operand>()

  let operandIndices = Dictionary<int[], int>(HashIdentity.Structural)

  let indexOf expr position =
    let key = struct (expr, position)
    match expressionIndices.TryGetValue key with
    | true, idx ->
      idx
    | false, _ ->
      let idx = expressions.Count
      expressions.Add expr
      expressionIndices[key] <- idx
      idx

  let rec addNode (indices: List<int>) parent position (node: Lowering.Node) =
    let expr =
      { Type = node.Type
        Symbol = node.Symbol
        Immediate = node.Immediate
        ParentIndex = parent }
    let idx = indexOf expr position
    indices.Add idx
    node.Children |> Array.iteri (addNode indices (Some idx))

  let addOperand target expr =
    let indices = List()
    Lowering.toNode target expr |> addNode indices None 0
    let indices = indices.ToArray()
    match operandIndices.TryGetValue indices with
    | true, idx ->
      idx
    | false, _ ->
      let idx = operands.Count
      operands.Add { ExpressionIndices = indices }
      operandIndices[indices] <- idx
      idx

  /// The expressions that the operands have lowered into.
  member _.Expressions with get() = expressions.ToArray()

  /// The operands that have been lowered.
  member _.Operands with get() = operands.ToArray()

  /// Lowers the given operand trees of an instruction, which branches directly
  /// to the given target, if any, and returns the indices of the operands.
  member _.AddOperands(exprs: OperandExpr[], target: Addr option) =
    exprs |> Array.map (addOperand target)

  /// Lowers the operands of the given instruction and returns their indices.
  /// An instruction that gives no operand trees has no operands.
  member this.AddOperands(ins: IInstruction) =
    match ins with
    | :? IOperandExpressible as expressible ->
      let mutable addr = 0UL
      let target = if ins.DirectBranchTarget &addr then Some addr else None
      this.AddOperands(expressible.OperandExprs(), target)
    | _ ->
      [||]
