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

namespace B2R2.MiddleEnd.Tests

open System.Threading
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies

[<TestClass>]
type TaskWorkerCommandStreamTests() =
  /// Makes a stream along with a function that posts to it the builder of the
  /// function at the given address, telling whether it is urgent.
  let newStream () =
    let hdl = BinHandle.LoadRawImage(Array.create 0x80 0x90uy, ISA "x64")
    let strategy =
      CFGRecovery<DummyContext, DummyContext>(CFGRecoveryOptions.Default)
    let table = CFGBuilderTable(hdl, ExceptionInfo hdl, null, strategy)
    let stream = TaskWorkerCommandStream<DummyContext, DummyContext>()
    let post isUrgent (addr: Addr) =
      let builder = table.TryGetOrCreateBuilder(null, addr) |> Option.get
      stream.Post(BuildCFG builder, isUrgent)
    stream, post

  /// Closes the stream and receives every command left, returning the entries
  /// of the builders in the order that they came.
  let drain (stream: TaskWorkerCommandStream<_, _>) =
    let rec receive acc =
      match stream.Receive CancellationToken.None with
      | Received(BuildCFG builder) -> receive (builder.EntryPoint :: acc)
      | NotAvailable -> List.rev acc |> List.toArray
    stream.Close()
    receive []

  [<TestMethod>]
  member _.``Commands that are not urgent come in the order posted``() =
    let stream, post = newStream ()
    for addr in [ 0x10UL; 0x20UL; 0x30UL ] do post false addr
    CollectionAssert.AreEqual([| 0x10UL; 0x20UL; 0x30UL |], drain stream)

  [<TestMethod>]
  member _.``Urgent commands come first from the last one posted``() =
    let stream, post = newStream ()
    post false 0x10UL
    post true 0x20UL
    post false 0x30UL
    post true 0x40UL
    let expected = [| 0x40UL; 0x20UL; 0x10UL; 0x30UL |]
    CollectionAssert.AreEqual(expected, drain stream)

  [<TestMethod>]
  member _.``A command that turns urgent comes first and only once``() =
    let stream, post = newStream ()
    for addr in [ 0x10UL; 0x20UL; 0x30UL ] do post false addr
    stream.MakeUrgent 0x20UL
    CollectionAssert.AreEqual([| 0x20UL; 0x10UL; 0x30UL |], drain stream)

  [<TestMethod>]
  member _.``Nothing turns urgent that the stream does not hold``() =
    let stream, post = newStream ()
    post false 0x10UL
    stream.Receive CancellationToken.None |> ignore
    stream.MakeUrgent 0x10UL
    stream.MakeUrgent 0x20UL
    CollectionAssert.AreEqual(Array.empty<Addr>, drain stream)

  [<TestMethod>]
  member _.``A closed stream drops what is posted``() =
    let stream, post = newStream ()
    post false 0x10UL
    stream.Close()
    post false 0x20UL
    post true 0x30UL
    CollectionAssert.AreEqual([| 0x10UL |], drain stream)

  /// Checks that closing the stream wakes up every worker that waits on it,
  /// rather than one of them.
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``Closing the stream lets go of every worker``() =
    let stream, _ = newStream ()
    let isLetGo = Array.create 4 false
    let workers =
      isLetGo
      |> Array.mapi (fun i _ ->
        let work () =
          let status = stream.Receive CancellationToken.None
          isLetGo[i] <- status.IsNotAvailable
        Thread(work, IsBackground = true))
    for worker in workers do worker.Start()
    stream.Close()
    for worker in workers do worker.Join()
    CollectionAssert.AreEqual(Array.create 4 true, isLetGo)
