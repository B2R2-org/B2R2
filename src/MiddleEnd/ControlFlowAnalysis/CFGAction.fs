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
open B2R2.BinIR.LowUIR
open B2R2.MiddleEnd.ControlFlowGraph

/// Represents an action that our CFG reconstruction algorithm consumes. Each
/// action has a priority, which is used to determine the order of the actions
/// to run.
type CFGAction =
  /// Build an initial CFG that is reachable from the given function start
  /// address.
  | InitiateCFG
  /// Add more reachable edges to the initial CFG using the new program points.
  | ExpandCFG of pps: ProgramPoint list
  /// Expand a CFG from the given address for gap completion.
  | StartGapAnalysis of addr: Addr
  /// Create an abstract call node and connect it to the caller and fallthrough
  /// nodes when necessary.
  | MakeCall of callSite: CallSite * calleeAddr: Addr * CalleeInfo
  /// Create an abstract tail-call node and connect it to the caller and
  /// fallthrough nodes when necessary.
  | MakeTlCall of callSite: CallSite * calleeAddr: Addr * CalleeInfo
  /// Create an abstract call node for an indirect call and connect it to the
  /// caller and the fallthrough node.
  | MakeIndCall of callSite: CallSite
  /// Create an abstract syscall node and connect it to the caller and
  /// fallthrough nodes when necessary.
  | MakeSyscall of callSite: CallSite * exit: bool
  /// Create edges for the indirect branch at the given address. We find the
  /// possible targets of the branch and connect them with the vertex that ends
  /// with it.
  | MakeIndEdges of ins: Addr
  /// Creates edges for the indirect branch at the given address once more, if
  /// the CFG has gained edges since its analysis failed with the given number
  /// of them. The analysis reads the data flow of the CFG built so far, which
  /// may lack the paths that give the branch its targets.
  | RetryIndEdges of ins: Addr * numEdges: int
  /// Wait for the callee to be resolved.
  | WaitForCallee of calleeAddr: Addr
  /// Start recovering a jump table entry (only single entry at a time).
  | StartTblRec of tbl: JmpTableInfo * idx: int * dst: Addr
  /// Report the recovery result of a jump table entry. This will always be
  /// followed by a `StartTblRec` action to denote the end of the recovery.
  | EndTblRec of tbl: JmpTableInfo * idx: int
  /// Update the call edge(s) for the callee's abstract vertex. This action is
  /// used to inform that the callee's information (e.g., non-returning status)
  /// has been changed, and the call edges should be updated accordingly.
  | UpdateCallEdges of calleeAddr: Addr * CalleeInfo
  /// Can be used to wait for an event to happen. It depends on the usage in a
  /// specific strategy.
  | ResumeAnalysis of pp: ProgramPoint * callbackAction: CFGAction
    /// Report the end of the gap analysis.
  | EndGapAnalysis
with
  /// Returns the priority of the action. Higher values mean higher priority.
  member this.Priority(p: IPrioritizable) = p.GetPriority this

/// Represents the abstract information of a callee.
and CalleeInfo =
  { /// Whether the callee returns.
    Status: NonReturningStatus
    /// The number of bytes that the callee unwinds from the stack.
    Unwinding: int
    /// The caller-saved registers that the callee may modify.
    Clobbered: Set<RegisterID>
    /// What the callee leaves in the stack pointer and in the registers that
    /// callers keep, each defined by what the callee read as it was entered,
    /// where the convention and its return instructions do not tell. They
    /// tell for nearly every callee, which has none.
    ExitDefs: (Expr * Expr)[]
    /// Whether the callee is an external function.
    IsExternal: bool
    /// What the callee writes through the pointers it gets.
    PointerWrites: PointerWrites }
with
  /// Returns the callee information to be replaced with the real one once the
  /// callee is built. Nothing is assumed about the callee until then.
  static member Unknown =
    { Status = UnknownNoRet
      Unwinding = 0
      Clobbered = Set.empty
      ExitDefs = [||]
      IsExternal = false
      PointerWrites = UnknownPointerWrites }

/// Represents an interface for setting the priority of an action.
and IPrioritizable =
  /// Gets the priority of the action. A higher value means higher priority.
  abstract GetPriority: CFGAction -> int
