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

namespace B2R2.RearEnd.BinExplore.GUI

open B2R2.MiddleEnd

/// Represents how far the collection of the cross references of a binary has
/// gone.
[<RequireQualifiedAccess>]
type CrossReferenceState =
  /// The collection has not started.
  | NotStarted
  /// The collection has started, but nothing has come of it yet.
  | Started
  /// The cross references of the calls have come, while the others are being
  /// collected, of which the numbers tell how many functions are done out of
  /// all.
  | CallsReady of CrossReferences * finished: int * total: int
  /// All the cross references have come.
  | Ready of CrossReferences
  /// The collection failed for the given reason.
  | Failed of reason: string

[<RequireQualifiedAccess>]
module CrossReferenceState =
  /// Returns the cross references that have come so far, if any.
  let tryGetCrossReferences = function
    | CrossReferenceState.CallsReady(xrefs, _, _)
    | CrossReferenceState.Ready xrefs -> Some xrefs
    | _ -> None
