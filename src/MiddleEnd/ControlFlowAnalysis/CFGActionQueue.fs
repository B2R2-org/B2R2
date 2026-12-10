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

open System.Collections.Generic

/// Represents a priority queue that stores CFGActions. The given prioritizer
/// orders every action in the queue.
type CFGActionQueue(judge: IPrioritizable) =
  let pq = PriorityQueue<CFGAction, Priority<int>>()
  let mutable count = 0

  let toPriority p =
    let myCount = count
    count <- count + 1
    (-p, myCount)

  /// Returns the number of actions in the queue.
  member _.Count with get() = pq.Count

  /// Returns the actions in the queue, along with their priorities, in no
  /// particular order.
  member _.UnorderedItems with get() = pq.UnorderedItems

  /// Pushes an action to the queue.
  member _.Push(action: CFGAction) =
    pq.Enqueue(action, toPriority (action.Priority judge))

  /// Pops an action from the queue.
  member _.Pop() = pq.Dequeue()

  /// Peeks at the action with the highest priority.
  member _.Peek() = pq.Peek()

  /// Checks if the queue is empty.
  member _.IsEmpty() = pq.Count = 0

  /// Clears the queue.
  member _.Clear() = pq.Clear()

and private Priority<'P> = 'P * int