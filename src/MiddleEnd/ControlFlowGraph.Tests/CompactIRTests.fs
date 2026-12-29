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

namespace B2R2.MiddleEnd.ControlFlowGraph.Tests

open System
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2.BinIR.LowUIR
open B2R2.MiddleEnd.ControlFlowGraph

[<TestClass>]
type CompactIRTests() =
  [<TestMethod>]
  member _.``Empty instructions retain their own boundaries``() =
    let builder = CompactIRBuilder()
    let first, last = AST.ismark 1u, AST.iemark 1u
    Assert.AreEqual(0, builder.Build().InstructionCount)
    builder.BeginInstruction()
    builder.Append(first)
    builder.BeginInstruction()
    builder.BeginInstruction()
    builder.Append(last)
    let ir = builder.Build()
    builder.Append(first)
    Assert.AreEqual(3, ir.InstructionCount)
    Assert.AreEqual(2, ir.StatementCount)
    Assert.AreEqual(0, ir.GetStatements(1).Length)
    Assert.AreSame(last, ir.GetStatement(2, 0))
    CollectionAssert.AreEqual([| first; last |], ir.Statements.ToArray())
    let visited = ResizeArray<Stmt>()
    ir.Iter(visited.Add)
    CollectionAssert.AreEqual(ir.Statements.ToArray(), visited.ToArray())
    Assert.AreEqual(2, ir.Fold((fun n _ -> n + 1), 0))
    Assert.Throws<IndexOutOfRangeException>(fun () ->
      ir.GetStatement(1, 0) |> ignore) |> ignore

  [<TestMethod>]
  member _.``Statements need an instruction``() =
    let builder = CompactIRBuilder()
    Assert.Throws<InvalidOperationException>(fun () ->
      builder.Append(AST.ismark 1u)) |> ignore
