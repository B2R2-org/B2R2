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

/// <namespacedoc>
///   <summary>
///   Contains the control-flow graphs that B2R2's middle-end analyses run on,
///   built out of the graph data structures of
///   <c>B2R2.MiddleEnd.BinGraph</c>. A CFG comes in one flavor per program
///   representation (LowUIR, disassembly, SSA, and the call graph), each with
///   its own kind of basic block, but all sharing the same edge kind and the
///   same abstraction for the functions a call reaches.
///   </summary>
/// </namespacedoc>
///
/// <summary>
/// Represents the kind of a CFG edge. Every edge of a CFG carries one, which
/// is what tells the control transfer it stands for from the others.
/// </summary>
type CFGEdgeKind =
  /// An edge of a direct jump, e.g., JMP +0x42.
  | InterJmpEdge
  /// An edge of a conditional jump that is exercised when the condition is
  /// true.
  | InterCJmpTrueEdge
  /// An edge of a conditional jump that is exercised when the condition is
  /// false.
  | InterCJmpFalseEdge
  /// A direct jump edge only visible from an IR-level CFG, because there is a
  /// control-flow inside a machine instruction.
  | IntraJmpEdge
  /// A true conditional edge only visible from an IR-level CFG, because there
  /// is a control-flow inside a machine instruction.
  | IntraCJmpTrueEdge
  /// A false conditional edge only visible from an IR-level CFG, because there
  /// is a control-flow inside a machine instruction.
  | IntraCJmpFalseEdge
  /// An edge of a regular call instruction.
  | CallEdge
  /// An edge of a tail-call instruction.
  | TailCallEdge
  /// An edge of a recursive call instruction.
  | RecursiveCallEdge
  /// An edge from an indirect jmp instruction.
  | IndirectJmpEdge
  /// An edge from an indirect call instruction.
  | IndirectCallEdge
  /// An edge of a jmp instruction to an external function or PLT.
  | ExternalJmpEdge
  /// An edge of a call instruction to an external function or PLT.
  | ExternalCallEdge
  /// An edge of a function return.
  | RetEdge
  /// A simple fall-through case. This type is created when an edge cuts in two
  /// consecutive instructions.
  | FallThroughEdge
  /// A fall-through after a no-return call instruction. This edge will never be
  /// executed. We have this edge to include all "codes" compiler emitted. If we
  /// do not consider such "unreachable" codes from CFG building, we'll never
  /// see this edge in the result CFG.
  | NoReturnFallThroughEdge
  /// A fall-through representing C++ exception flows. If there is a function
  /// call which can raise an exception, then this edge will be used.
  | ExceptionFallThroughEdge
  /// An edge to a filter of an exception, which the runtime calls as it looks
  /// for a handler, to tell whether the handler that the filter guards takes
  /// the exception, and which returns to the runtime rather than to the caller
  /// of the function, as a filter of the SEH of 32-bit Windows code does.
  | ExceptionFilterEdge
  /// An edge to a termination handler, which the runtime calls as it unwinds
  /// the frame of the function, and which returns to the runtime rather than
  /// to the caller of the function, as a __finally block of the SEH of 32-bit
  /// Windows code does.
  | TerminationHandlerEdge
  /// An implicit edge that is not explicitly visible from the current CALL
  /// instruction, but visible within the function. If there is a path in the
  /// callee that calls a function, then we create an implicit edge from a
  /// caller to any of the callees.
  | ImplicitCallEdge
  /// Unknown edge type. This should be an error case.
  | UnknownEdge

/// Provides functions over the CFGEdgeKind type.
[<RequireQualifiedAccess>]
module CFGEdgeKind =
  /// Returns the name of the given edge kind.
  [<CompiledName "ToString">]
  let toString = function
    | InterJmpEdge -> "InterJmpEdge"
    | InterCJmpTrueEdge -> "InterCJmpTrueEdge"
    | InterCJmpFalseEdge -> "InterCJmpFalseEdge"
    | IntraJmpEdge -> "IntraJmpEdge"
    | IntraCJmpTrueEdge -> "IntraCJmpTrueEdge"
    | IntraCJmpFalseEdge -> "IntraCJmpFalseEdge"
    | CallEdge -> "CallEdge"
    | TailCallEdge -> "TailCallEdge"
    | RecursiveCallEdge -> "RecursiveCallEdge"
    | IndirectJmpEdge -> "IndirectJmpEdge"
    | IndirectCallEdge -> "IndirectCallEdge"
    | ExternalJmpEdge -> "ExternalJmpEdge"
    | ExternalCallEdge -> "ExternalCallEdge"
    | RetEdge -> "RetEdge"
    | FallThroughEdge -> "FallThroughEdge"
    | NoReturnFallThroughEdge -> "NoReturnFallThroughEdge"
    | ExceptionFallThroughEdge -> "ExceptionFallThroughEdge"
    | ExceptionFilterEdge -> "ExceptionFilterEdge"
    | TerminationHandlerEdge -> "TerminationHandlerEdge"
    | ImplicitCallEdge -> "ImplicitCallEdge"
    | UnknownEdge -> "UnknownEdge"

  /// Tells whether an edge of the given kind leads to code that the runtime
  /// calls and that returns to the runtime rather than to the caller of the
  /// function: a filter of an exception, or a termination handler.
  [<CompiledName "IsRuntimeCallback">]
  let isRuntimeCallback = function
    | ExceptionFilterEdge | TerminationHandlerEdge -> true
    | _ -> false
