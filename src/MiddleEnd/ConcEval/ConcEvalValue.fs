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

namespace B2R2.MiddleEnd.ConcEval

open B2R2
open B2R2.MiddleEnd.Executor

/// <summary>
/// Represents a value that can be evaluated in the context of concrete
/// evaluation of LowUIR statements, which can be either defined or undefined.
/// </summary>
[<Struct>]
type ConcEvalValue =
  /// Undefined value.
  | Undef
  /// Concrete value.
  | Def of BitVector

  override this.ToString() =
    match this with
    | Undef -> "Undef"
    | Def bv -> $"Def {bv}"

  /// Returns the value of the given variable, or `Undef` when the variable is
  /// not defined.
  static member TryGetOrUndef(vars: Variables<'K, BitVector>, k) =
    match vars.TryGet k with
    | ValueSome v -> Def v
    | ValueNone -> Undef
