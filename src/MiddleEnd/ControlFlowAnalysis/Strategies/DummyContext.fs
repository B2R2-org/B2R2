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

namespace B2R2.MiddleEnd.ControlFlowAnalysis.Strategies

open B2R2.MiddleEnd.ControlFlowAnalysis

/// <namespacedoc>
///   <summary>
///   Contains the CFG building strategies that drive the recovery engine of
///   <c>B2R2.MiddleEnd.ControlFlowAnalysis</c>, along with the analyses they
///   are assembled from: function identification, jump table recovery,
///   non-returning function analysis, function summarization, and the
///   architecture-specific rules that tell how each instruction set transfers
///   control. <c>CFGRecovery</c> is the default strategy, and EVM has a
///   strategy of its own.
///   </summary>
/// </namespacedoc>
///
/// <summary>
/// Represents a dummy context.
/// </summary>
type DummyContext() =
  interface IResettable with
    member _.Reset() = ()
