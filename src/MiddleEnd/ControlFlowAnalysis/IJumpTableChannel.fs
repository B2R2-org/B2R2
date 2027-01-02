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

namespace B2R2.MiddleEnd.ControlFlowAnalysis

open B2R2

/// Represents the channel through which a function builder coordinates jump
/// table recovery with the TaskManager. Jump tables can be shared or overlapped
/// by multiple functions, so the TaskManager arbitrates them globally.
type IJumpTableChannel =
  /// Notifies the manager that a new jump table entry is about to be recovered,
  /// and gets the decision about what to do next.
  abstract NotifyRecovery:
       fnAddr: Addr
     * jmptbl: JmpTableInfo
    -> JumpTableRecoveryDecision

  /// Notifies the manager that a bogus jump table entry is found, and gets the
  /// decision whether to continue the analysis or not.
  abstract NotifyBogusEntry:
       fnAddr: Addr
     * tblAddr: Addr
     * idx: int
    -> bool

  /// Lets the manager know that the jump table recovery is canceled.
  abstract CancelRecovery:
       fnAddr: Addr
     * insAddr: Addr
     * tblAddr: Addr
    -> unit

  /// Reports the success of jump table entry recovery to the manager, and gets
  /// the decision whether to continue the analysis or not. The potential next
  /// target is that of the entry after the recovered one, or None if the slot
  /// after it holds no entry, which ends the table.
  abstract ReportSuccess:
       fnAddr: Addr
     * tblAddr: Addr
     * idx: int
     * potentialNextTarget: Addr option
     * isFunctionPointerTable: bool
    -> bool

/// Represents a decision about what to do next in the jump table registration
/// process.
and JumpTableRecoveryDecision =
  /// Continue the recovery process.
  | GoRecovery
  /// Error occurred during the recovery process, but we can recover it, so
  /// reload the builder.
  | StopRecoveryButReload
  /// Stop the recovery process since this is a fatal error that we cannot
  /// handle.
  | StopRecoveryAndContinue
  /// Do not recover the table from where its code computes it to start, since
  /// that address lies within the entries of another table, which end at the
  /// given address: the table may start there instead. This also tells whether
  /// a lower jump of the same function holds the other table.
  | Overlapping of tableEnd: Addr * isHeldByLowerJump: bool
  /// Do not recover the table for now, since nothing tells where it starts: it
  /// lies past the table of an earlier jump of the function, whose end nothing
  /// tells. The tables of other jumps may tell once they are recovered.
  | StartUnknown
