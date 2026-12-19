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

open System
open System.Collections.Concurrent
open System.Runtime.ExceptionServices
open System.Threading

/// Provides operations on arrays that go through the elements in parallel on
/// threads of their own rather than on the thread pool, as the manager of the
/// recovery waits on them, and the recovery has to go on even while the pool
/// runs nothing. An array too small to pay for starting a thread is gone
/// through on the calling thread alone, as are those of most binaries; only
/// the functions of a binary as large as a browser call for threads.
module internal ParallelArray =
  /// The fewest elements that each thread goes through, as starting a thread
  /// costs about as much as reading some ten thousand objects that lie all
  /// over the heap.
  let private minElementsPerThread = 32768

  /// The elements that a thread takes on at a time, few enough that what a
  /// chunk of them gives fits in an array too small for the large object heap,
  /// whose arrays only a full collection frees.
  let private chunkSize = 2048

  /// Takes the chunks of indices that make up the given count one after
  /// another, from the given counter of where the next one starts, applying
  /// the given action to each, from where it starts up to right before where
  /// it ends, until none is left.
  let rec private takeChunks (next: int ref) count action =
    let lo = Interlocked.Add(&next.contents, chunkSize) - chunkSize
    if lo < count then
      action lo (min count (lo + chunkSize))
      takeChunks next count action
    else
      ()

  /// Applies the given action to the chunks of indices that make up the given
  /// count on as many threads of their own as the given number, the calling
  /// thread among them, and raises the first exception that any raises.
  let private runOnThreads numThreads count action =
    let next = ref 0
    let errors = ConcurrentQueue<exn>()
    let work () =
      try
        takeChunks next count action
      with e ->
        errors.Enqueue e
    let threads =
      Array.init (numThreads - 1) (fun _ ->
        Thread(ThreadStart work, IsBackground = true))
    for thread in threads do thread.Start()
    work ()
    for thread in threads do thread.Join()
    match errors.TryPeek() with
    | true, e -> ExceptionDispatchInfo.Capture(e).Throw()
    | false, _ -> ()

  /// Applies the given action to the chunks of indices that make up the given
  /// count, each from where it starts up to right before where it ends, on as
  /// many threads as the count pays for.
  let private forEachChunk count (action: int -> int -> unit) =
    let numThreads =
      min Environment.ProcessorCount (count / minElementsPerThread)
    if numThreads <= 1 then takeChunks (ref 0) count action
    else runOnThreads numThreads count action

  /// Builds the array of what the given function gives for each element.
  let map (mapping: 'T -> 'U) (array: 'T[]) =
    let result = Array.zeroCreate array.Length
    forEachChunk array.Length (fun lo hi ->
      for i = lo to hi - 1 do result[i] <- mapping array[i])
    result

  /// Builds the array of what the given function gives for each element along
  /// with its index.
  let mapi (mapping: int -> 'T -> 'U) (array: 'T[]) =
    let result = Array.zeroCreate array.Length
    forEachChunk array.Length (fun lo hi ->
      for i = lo to hi - 1 do result[i] <- mapping i array[i])
    result

  /// Applies the given action to each element along with its index.
  let iteri (action: int -> 'T -> unit) (array: 'T[]) =
    forEachChunk array.Length (fun lo hi ->
      for i = lo to hi - 1 do action i array[i])

  /// Gathers what the given function gives for each chunk of the given array,
  /// in the order of the chunks, so that what a chunk gives lies in an array
  /// of its own rather than in one as long as the given one.
  let private gather (gatherChunk: int -> int -> 'U[]) (array: 'T[]) =
    let parts = Array.zeroCreate ((array.Length + chunkSize - 1) / chunkSize)
    forEachChunk array.Length (fun lo hi ->
      parts[lo / chunkSize] <- gatherChunk lo hi)
    Array.concat parts

  /// Builds the array of the values that the given function chooses, in the
  /// order of the elements. The function gives a value option, so that the
  /// choice of each element allocates nothing, as each round of a recovery
  /// chooses among all of its functions.
  let choose (chooser: 'T -> 'U voption) (array: 'T[]) =
    array
    |> gather (fun lo hi ->
      let chosen = ResizeArray<'U>()
      for i = lo to hi - 1 do
        match chooser array[i] with
        | ValueSome v -> chosen.Add v
        | ValueNone -> ()
      chosen.ToArray())

  /// Builds the array of the elements that the given predicate holds for, in
  /// their order.
  let filter (predicate: 'T -> bool) (array: 'T[]) =
    array
    |> gather (fun lo hi ->
      let kept = ResizeArray<'T>()
      for i = lo to hi - 1 do
        if predicate array[i] then kept.Add array[i] else ()
      kept.ToArray())

  /// Builds the array of the arrays that the given function gives for each
  /// element, concatenated in the order of the elements.
  let collect (mapping: 'T -> 'U[]) (array: 'T[]) =
    array
    |> gather (fun lo hi ->
      Array.init (hi - lo) (fun i -> mapping array[lo + i]) |> Array.concat)
