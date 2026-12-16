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

namespace B2R2.RearEnd.BinExplore

open System
open System.Threading
open System.Threading.Tasks
open B2R2.MiddleEnd

/// Represents the collection of the cross references of a binary, which runs
/// in the background. Those of its calls come first, as its functions keep
/// them at hand, and all of them come after, once the constant propagation of
/// each function finds its data references.
type CrossReferenceJob private(calls: Task<CrossReferences>,
                               all: Task<CrossReferences>,
                               total: int,
                               finished: int ref,
                               cancellation: CancellationTokenSource) =
  /// Returns the cross references that the calls of the binary make.
  member _.Calls with get() = calls

  /// Returns all the cross references of the binary.
  member _.All with get() = all

  /// Returns how many functions of the binary have their cross references
  /// collected.
  member _.Finished with get() = Volatile.Read(&finished.contents)

  /// Returns how many functions the binary has.
  member _.Total with get() = total

  /// Starts collecting the cross references of the given brew, leaving one
  /// processor to the rest of the program.
  static member Start(brew: BinaryBrew<_, _>) =
    let cancellation = new CancellationTokenSource()
    let finished = ref 0
    let onDone () = Interlocked.Increment(&finished.contents) |> ignore
    let options =
      ParallelOptions(
        CancellationToken = cancellation.Token,
        MaxDegreeOfParallelism = max 1 (Environment.ProcessorCount - 1)
      )
    let calls = Task.Run(fun () -> CrossReferences.ofCalls brew)
    let collect () = CrossReferences.create brew options onDone
    let all = Task.Run(collect, cancellation.Token)
    let total = brew.Functions.Count
    CrossReferenceJob(calls, all, total, finished, cancellation)

  /// Stops the collection, as the session that started it closes.
  member _.Cancel() = cancellation.Cancel()
