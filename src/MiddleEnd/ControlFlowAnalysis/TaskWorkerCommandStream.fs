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
open System.Threading
open B2R2

/// Represents a stream of commands consumed by task workers. A worker blocks
/// on the stream until a command arrives, and posting the command wakes it up
/// directly instead of queueing work on the thread pool. Urgent commands come
/// first, from the last one posted, and the others in the order posted. A
/// function that is built in part holds much more memory than one that is yet
/// to start or is done, so the recovery makes going on with one urgent, along
/// with building what one waits for: it then finishes what it has started
/// before it starts more, rather than holds most functions of a big binary in
/// part at once.
type internal TaskWorkerCommandStream<'FnCtx, 'GlCtx>() =
  let gate = obj ()

  /// Counts the commands in the stream, and one more once it is closed, which
  /// each worker that finds no command left hands on to the next.
  let available = new SemaphoreSlim(0)

  let urgents = Stack<TaskWorkerCommand<'FnCtx, 'GlCtx>>()

  let others = LinkedList<TaskWorkerCommand<'FnCtx, 'GlCtx>>()

  /// Where each command that is not urgent lies, by the entry of its function.
  let nodes = Dictionary<Addr, LinkedListNode<_>>()

  let mutable isClosed = false

  let entryOf (BuildCFG builder: TaskWorkerCommand<'FnCtx, 'GlCtx>) =
    builder.EntryPoint

  let add command isUrgent =
    if isUrgent then urgents.Push command
    else nodes[entryOf command] <- others.AddLast(value = command)

  let takeOther () =
    match others.First with
    | null ->
      available.Release() |> ignore
      NotAvailable
    | node ->
      others.Remove node
      nodes.Remove(entryOf node.Value) |> ignore
      Received node.Value

  let take () =
    if urgents.Count > 0 then Received(urgents.Pop()) else takeOther ()

  /// Posts a command to the stream, telling whether it is urgent. A command
  /// posted after the stream is closed is dropped.
  member _.Post(command, isUrgent) =
    lock gate (fun () ->
      if isClosed then
        ()
      else
        add command isUrgent
        available.Release() |> ignore)

  /// Makes the command to build the function at the given address urgent, if
  /// the stream holds one that is not.
  member _.MakeUrgent(entryPoint: Addr) =
    lock gate (fun () ->
      match nodes.TryGetValue entryPoint with
      | true, node ->
        nodes.Remove entryPoint |> ignore
        others.Remove node
        urgents.Push node.Value
      | false, _ ->
        ())

  /// Receives a command from the stream, blocking until one arrives. It
  /// returns NotAvailable once the stream is closed and drained.
  member _.Receive(ct: CancellationToken) =
    available.Wait ct
    lock gate take

  /// Stops receiving and producing commands.
  member _.Close() =
    lock gate (fun () ->
      if isClosed then
        ()
      else
        isClosed <- true
        available.Release() |> ignore)

/// Status of a task worker command.
and internal TaskWorkerCommandStatus<'FnCtx, 'GlCtx> =
  /// The stream is closed, and no command is left.
  | NotAvailable
  /// A command has arrived.
  | Received of TaskWorkerCommand<'FnCtx, 'GlCtx>
