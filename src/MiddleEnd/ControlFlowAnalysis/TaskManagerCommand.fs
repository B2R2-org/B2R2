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
open B2R2.MiddleEnd.ControlFlowGraph

/// Represents request messages for the task manager.
type internal TaskManagerCommand<'FnCtx, 'GlCtx> =
  /// Start building a CFG for a function at the given address using the given
  /// operation mode.
  | StartBuilding of Addr
  /// Start building the CFGs of the functions that the recovery targets from
  /// the outset, and go on as when every builder is done if none of them has
  /// anything to build.
  | StartRecovery of targets: Addr[]
  /// Note the instruction set that the function at the given address starts
  /// in, for a builder yet to be made.
  | NoteEntryMode of Addr * ARM32Mode
  /// Add a dependency between two functions.
  | AddDependency of caller: Addr
                   * callee: Addr
                   * AgentReplyChannel<CalleeStatus>
  /// Add a dependency between two functions, of which the caller calls the
  /// callee as its tail.
  | AddTailCallDependency of caller: Addr
                           * callee: Addr
                           * AgentReplyChannel<CalleeStatus>
  /// Add a dependency of the caller on the fragment that it enters at the
  /// given entry, building the fragment on its own if nothing is built there,
  /// and presuming it a function if a jump of the caller shows one there.
  | AddFragmentDependency of caller: Addr
                           * entry: Addr
                           * showsFunction: bool
                           * AgentReplyChannel<CalleeStatus>
  /// Prove that a function starts where the fragment at the given address
  /// starts, as the fragment calls its own entry.
  | ProveEntry of Addr * AgentReplyChannel<unit>
  /// Report the result of a task.
  | ReportCFGResult of Addr * CFGResult
  /// Report an unexpected exception raised while building a CFG.
  | ReportCFGException of Addr * exn
  /// Retrieve the status of a function.
  | GetCalleeStatus of Addr * AgentReplyChannel<CalleeStatus>
  /// Check if a function starts at the given address.
  | IsFunctionEntry of Addr * AgentReplyChannel<bool>
  /// Check if a function is known to start at the given address, rather than
  /// presumed to.
  | IsKnownFunctionEntry of Addr * AgentReplyChannel<bool>
  /// Check if a function other than the given caller calls the given callee.
  | IsCalledByOther of callee: Addr * caller: Addr * AgentReplyChannel<bool>
  /// Retrieve where the fragments start within the range of a builder.
  | GetFragmentEntriesWithin of Addr * AgentReplyChannel<Addr[]>
  /// Retrieve the status of an external function, creating its builder if
  /// needed.
  | GetExternalCalleeStatus of
    ExternalFunctionReference * string * AgentReplyChannel<CalleeStatus>
  /// Get where the closest function past the given address starts.
  | GetNextFunctionAddress of Addr * AgentReplyChannel<Addr option>
  /// Get where the closest function below the given address starts.
  | GetPreviousFunctionAddress of Addr * AgentReplyChannel<Addr option>
  /// Coordinate jump table recovery with the manager.
  | JumpTable of JumpTableRequest
  /// Access the global context with the accessor, which has a side effect.
  | AccessGlobalContext of accessor: ('GlCtx -> unit) * AgentReplyChannel<unit>
  /// Update global context.
  | UpdateGlobalContext of updater: ('GlCtx -> 'GlCtx)

/// Represents jump table recovery requests, which the JumpTableCoordinator of
/// the task manager handles.
and internal JumpTableRequest =
  /// Notify the manager that a new jump table entry is about to be recovered.
  /// The manager returns the decision about the next action.
  | NotifyRecovery of fn: Addr
                    * tbl: JmpTableInfo
                    * AgentReplyChannel<JumpTableRecoveryDecision>
  /// Notify the manager that we found a bogus jump table entry. The manager
  /// returns whether the recovery should continue or not.
  | NotifyBogusEntry of
    fn: Addr * tbl: Addr * idx: int * AgentReplyChannel<bool>
  /// Cancel the jump table recovery because we found that the indirect branch
  /// is not using a jump table.
  | CancelRecovery of fn: Addr * ins: Addr * tbl: Addr
  /// Report jump entry recovery result (success only) to the manager. The
  /// manager will then decide whether to continue the analysis or not.
  | ReportSuccess of fn: Addr
                   * tbl: Addr
                   * idx: int
                   * next: Addr option
                   * isFunctionPointerTable: bool
                   * AgentReplyChannel<bool>
