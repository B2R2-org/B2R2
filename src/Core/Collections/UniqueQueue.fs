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

namespace B2R2.Collections

open System.Collections.Generic
open System.Runtime.InteropServices

/// Represents a queue that stores each element at most once.
type UniqueQueue<'T>() =
  let queue = Queue<'T>()
  let set = HashSet<'T>()

  /// Gets the number of elements in the queue.
  member _.Count = queue.Count

  /// Checks whether the queue is empty.
  member _.IsEmpty with get() = queue.Count = 0

  /// Enqueues the given element only when it is not already present in the
  /// queue.
  member _.Enqueue(x: 'T) = if set.Add x |> not then () else queue.Enqueue x

  /// Returns the oldest element without removing it from the queue.
  member _.Peek() = queue.Peek()

  /// Dequeues the oldest element. Raises an exception when the queue is empty.
  member _.Dequeue() =
    let x = queue.Dequeue()
    if set.Remove x then x else B2R2.Terminator.impossible ()

  /// Tries to dequeue the oldest element. Returns false when the queue is
  /// empty.
  member _.TryDequeue([<Out>] result: byref<'T>) =
    if not <| queue.TryDequeue(&result) then false
    elif set.Remove result then true
    else B2R2.Terminator.impossible ()

  /// Clears all elements from the queue.
  member _.Clear() =
    queue.Clear()
    set.Clear()
