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

namespace B2R2.MiddleEnd.ControlFlowGraph

open System
open B2R2.BinIR.LowUIR

/// Immutable statements in instruction order. The final offset is a sentinel
/// so adjacent offsets delimit even an instruction that produced no IR.
[<Sealed>]
type CompactIR internal(statements: Stmt[], offsets: int[]) =
  /// Represents the snapshot of a block without any instruction.
  static member val internal Empty = CompactIR([||], [| 0 |])

  /// Number of instructions, including those with no statements.
  member _.InstructionCount = offsets.Length - 1

  /// Number of statements across all instructions.
  member _.StatementCount = statements.Length

  /// Borrows the statements of the whole block without copying.
  member _.Statements = ReadOnlySpan<Stmt>(statements)

  /// Flattens the instruction arrays returned by a replay or a legacy caller.
  static member internal OfArrays(rows: Stmt[][]) =
    let offsets = Array.zeroCreate (rows.Length + 1)
    for i = 0 to rows.Length - 1 do
      offsets[i + 1] <- offsets[i] + rows[i].Length
    CompactIR(Array.concat rows, offsets)

  /// Borrows the statements of a single instruction.
  member this.GetStatements(index: int) =
    if index < 0 || index >= this.InstructionCount then
      invalidArg (nameof index) "Instruction index outside the block."
    else
      ()
    let start = offsets[index]
    ReadOnlySpan<Stmt>(statements, start, offsets[index + 1] - start)

  /// Looks up a statement by its position within the instruction.
  member this.GetStatement(index, position: int) =
    let span = this.GetStatements(index)
    span[position]

  /// Visits statements in instruction order.
  member _.Iter(action) = Array.iter action statements

  /// Accumulates a value in instruction order.
  member _.Fold(folder, initial) = Array.fold folder initial statements

  /// Copies a contiguous range, trimming the first and last instructions.
  member internal _.Slice(first, skip, last, take) =
    let start = offsets[first] + skip
    let finish = offsets[last] + take
    let copy = Array.zeroCreate (last - first + 2)
    for i = first + 1 to last do copy[i - first] <- offsets[i] - start
    copy[copy.Length - 1] <- finish - start
    CompactIR(statements[start..finish - 1], copy)

/// Builds a snapshot in forward order. Each Build owns its arrays, so the
/// builder can continue appending without changing previous snapshots.
and CompactIRBuilder() =
  let statements = ResizeArray<Stmt>()

  let starts = ResizeArray<int>()

  /// Takes ownership of the reverse instruction boundaries recorded by
  /// the lifter. Each instruction retains its original statement order.
  static member internal FromReverseStream(stream: ResizeArray<Stmt>,
                                          offsets: int[]) =
    let count = offsets.Length - 1
    let stmts = Array.zeroCreate stream.Count
    for i = 0 to count - 1 do
      let start = offsets[i + 1]
      let length = offsets[i] - start
      offsets[i] <- stream.Count - offsets[i]
      stream.CopyTo(start, stmts, offsets[i], length)
    offsets[count] <- stream.Count
    CompactIR(stmts, offsets)

  /// Starts the next instruction, which may contribute no statements.
  member _.BeginInstruction() = starts.Add statements.Count

  /// Appends one statement to the current instruction.
  member _.Append(stmt) =
    if starts.Count = 0 then invalidOp "Call BeginInstruction first."
    else statements.Add stmt

  /// Copies the current contents into an independent block.
  member _.Build() =
    let offsets = Array.zeroCreate (starts.Count + 1)
    starts.CopyTo offsets
    offsets[starts.Count] <- statements.Count
    CompactIR(statements.ToArray(), offsets)
