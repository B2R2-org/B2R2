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

open B2R2
open B2R2.BinIR
open B2R2.FrontEnd.BinLifter

/// Represents a basic block containing a sequence of lifted IR statements.
type ILowUIRAccessible =
  /// Gets the lifted instructions. The array could be empty if the basic
  /// block is abstract.
  abstract LiftedInstructions: LiftedInstruction[]

  /// Gets the terminator statement of the basic block.
  abstract Terminator: LowUIR.Stmt

  /// Checks if this basic block starts with a semantically no-op
  /// instruction. By semantically no-op, we mean that the instruction does
  /// not change the CPU state except for the program counter.
  abstract StartsWithNop: bool

/// Represents a lifted instruction.
and LiftedInstruction =
  { /// Original assembly instruction.
    Original: IInstruction
    /// IR statements.
    Stmts: LowUIR.Stmt[]
    /// Corresponding BBL's address.
    BBLAddr: Addr }

/// Represents where the counters of temporary variables and labels of a
/// lifting stood right before it lifted an instruction, from which lifting
/// the instruction again names its temporaries and labels as before.
and [<Struct>] LiftingCounters =
  { /// How many temporary variables the lifting had made.
    TempVars: int
    /// How many labels the lifting had made.
    Labels: int }

  override this.ToString() =
    $"{nameof LiftingCounters}({this.TempVars}, {this.Labels})"

/// Represents a lifter that lifts instructions again, giving each of them the
/// statements that it got when it was first lifted.
and ILiftingReplayable =
  /// Lifts the given instructions again, each from the counters that its first
  /// lifting started from.
  abstract Replay: IInstruction[] * LiftingCounters[] -> LowUIR.Stmt[][]

  /// Tells whether parsing an instruction again gives the instruction first
  /// parsed there, wherever the parsing starts, which lets a basic block let
  /// go of its instructions along with their statements.
  abstract CanReparse: bool

  /// Parses again the given number of instructions that lie one right after
  /// another from the given address.
  abstract Reparse: Addr * int -> IInstruction[]
