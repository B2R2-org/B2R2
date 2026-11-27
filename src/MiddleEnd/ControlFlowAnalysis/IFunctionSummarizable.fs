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
open B2R2.BinIR
open B2R2.FrontEnd
open B2R2.FrontEnd.BinLifter
open B2R2.MiddleEnd.ControlFlowGraph

/// Represents an interface for summarizing a function based on the given
/// context to abstract data.
type IFunctionSummarizable<'FnCtx, 'GlCtx> =
  /// Summarizes the function at `callee`, which the function of the given
  /// context calls with the call instruction `ins`. The context belongs to the
  /// caller, as the callee may be building on another thread; `calleeInfo` is
  /// what the caller knows about the callee.
  abstract Summarize:
       ctx: CFGBuildingContext<'FnCtx, 'GlCtx>
     * callee: Addr
     * calleeInfo: CalleeInfo
     * ins: IInstruction
    -> FunctionSummary<LowUIR.Stmt>

  /// Makes a dummy function summary for an unknown function, the callee of an
  /// indirect call whose target is unknown. It leaves unknown every register
  /// that the calling convention lets a callee modify, apart from what every
  /// callee leaves, such as the return address in ra past a call of Alpha
  /// code, unless the call links elsewhere than the convention says, as one of
  /// a routine that keeps a convention of its own does, and writes through
  /// none of the pointers that the call may hand it, as nothing tells which
  /// registers it takes.
  abstract MakeUnknownFunctionSummary:
       hdl: BinHandle
     * ins: IInstruction
     * unwindingBytes: int
    -> FunctionSummary<LowUIR.Stmt>

  /// Computes the stack unwinding amount of a function based on the given
  /// context.
  abstract ComputeUnwindingAmount:
       ctx: CFGBuildingContext<'FnCtx, 'GlCtx>
    -> int
