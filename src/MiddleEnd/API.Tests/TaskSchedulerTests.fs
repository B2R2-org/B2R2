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
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies
open B2R2.MiddleEnd.ControlFlowGraph

/// Tests the order that the scheduler builds functions in. The tests stand in
/// for the only worker, which takes a command only once the scheduler has
/// handled every message, so that the order is the same each time.
[<TestClass>]
type TaskSchedulerTests() =
  /// The most builds that any of the tests takes, which only a recovery that
  /// never ends goes past.
  let maxBuilds = 100

  /// Makes an identification that knows only the entry of the binary up front,
  /// and that finds the given functions and guesses the given ones once the
  /// function there is built.
  let newIdentification found guesses =
    { new IGuessingFunctionIdentifiable with
        member _.GuessMore _ = guesses
      interface IIncrementalFunctionIdentifiable with
        member _.Identify() = [| 0x0UL |]
        member _.IdentifyMore _ = found } :> IIncrementalFunctionIdentifiable

  /// Waits until the scheduler has handled every message: the first reply comes
  /// after those posted so far, and the second one after what the scheduler
  /// has posted to itself while handling them.
  let settle (msgbox: Agent<TaskManagerCommand<_, _>>) =
    for _ in 1 .. 2 do
      msgbox.PostAndReply(fun _ ch -> IsFunctionEntry(0x0UL, ch)) |> ignore

  /// Builds what the scheduler asks for until the recovery ends.
  let rec work (scheduler: TaskScheduler<_, _>) stream msgbox strategy count =
    settle msgbox
    Assert.IsLessThan(maxBuilds, count)
    let token = CancellationToken.None
    match (stream: TaskWorkerCommandStream<_, _>).Receive token with
    | Received(BuildCFG builder) ->
      let result = builder.Build strategy
      scheduler.PostCommand(ReportCFGResult(builder.EntryPoint, result))
      work scheduler stream msgbox strategy (count + 1)
    | NotAvailable ->
      ()

  /// Recovers the functions of the given code of the given ISA, which starts at
  /// address zero, from the given entries on. The given function readies the
  /// table of the builders first.
  let recoverFrom isa ready identification entries (code: string list) =
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let hdl = BinHandle.LoadRawImage(bytes, ISA(isa: string))
    let strategy = CFGRecovery<DummyContext, DummyContext>()
    let table = CFGBuilderTable(hdl, ExceptionInfo hdl, null, strategy)
    ready table
    let stream = TaskWorkerCommandStream<DummyContext, DummyContext>()
    let depMap = FunctionDependenceMap()
    let scheduler =
      TaskScheduler<_, _>(table, strategy, stream, depMap, identification)
    use cts = new CancellationTokenSource()
    let msgbox = scheduler.Start cts.Token
    scheduler.StartRecovery entries
    try work scheduler stream msgbox strategy 0
    finally cts.Cancel()
    table.ToFunctions()

  /// Recovers the functions of the given code of 32-bit ARM, which starts at
  /// address zero with the entry of the binary, returning where they start. The
  /// given function readies the table of the builders first.
  let recoverWith ready found guesses code =
    let identification = Some(newIdentification found guesses)
    recoverFrom "armv7" ready identification [| 0x0UL |] code
    |> Array.map _.EntryPoint

  let recover found guesses code = recoverWith ignore found guesses code

  (* f and g call each other, and f runs on into v, which a guess takes for a
     function while f is yet to be built. The guess waits for the worker behind
     f and g, which are more urgent as each waits for the other, so f must not
     build again before the guess is given up, lest it run into it forever. *)
  [<TestMethod>]
  member _.``A function waits for a guess that it refutes to be given up``() =
    let entries =
      recover [| 0x4UL |] [| 0x24UL |]
        [ "1eff2fe1" (* main: bx lr *)
          "10402de9" (* g: push {r4, lr} *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "10402de9" (* f: push {r4, lr} *)
          "000050e3" (* cmp r0, #0 *)
          "0000000a" (* beq 0x20 *)
          "f8ffffeb" (* bl g *)
          "0100a0e3" (* 0x20: mov r0, #1 *)
          "1080bde8" (* v: pop {r4, pc} *) ]
    CollectionAssert.AreEqual([| 0x0UL; 0x4UL; 0x10UL |], entries)

  (* A guess takes f for a function in Thumb, as a word of data that looks like
     a pointer to one says, which waits for the worker as g turns up a call to
     f from ARM code. The call tells that f starts in ARM, so f builds again in
     ARM once the guess fails, rather than fails along with g. *)
  [<TestMethod>]
  member _.``A call says how the guess that waits for the worker starts``() =
    let readsAsThumb (table: CFGBuilderTable<_, _>) =
      table.NoteEntryMode(0x10UL, ARM32Mode.Thumb)
    let entries =
      recoverWith readsAsThumb [| 0x4UL |] [| 0x10UL |]
        [ "1eff2fe1" (* main: bx lr *)
          "10402de9" (* g: push {r4, lr} *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "1eff2fe1" (* f: bx lr *) ]
    CollectionAssert.AreEqual([| 0x0UL; 0x4UL; 0x10UL |], entries)

  (* The table of f has six entries at first, and the nops between its two cases
     are a gap without code. The table of g starts at the last entry, however,
     so f builds again with five, which all go to the first case, and the gap
     that starts with the nops now holds the other case, too. *)
  [<TestMethod>]
  member _.``A gap without code may hold some as its function starts over``() =
    let fns =
      recoverFrom "x64" ignore None [| 0x0UL; 0x20UL; 0x38UL |]
        [ "488d1535000000" (* f: lea rdx, [rip + 0x35], the table of f *)
          "486304ba" (* movsxd rax, dword ptr [rdx + rdi*4] *)
          "4801d0" (* add rax, rdx *)
          "ffe0" (* jmp rax *)
          "b801000000" (* 0x10: mov eax, 1 *)
          "c3" (* ret *)
          "660f1f440000" (* nop *)
          "c3" (* 0x1c: ret *)
          "0f1f00" (* nop *)
          "488d1529000000" (* g: lea rdx, [rip + 0x29], the table of g *)
          "486304ba" (* movsxd rax, dword ptr [rdx + rdi*4] *)
          "4801d0" (* add rax, rdx *)
          "ffe0" (* jmp rax *)
          "c3" (* 0x30: ret *)
          "0f1f8000000000" (* nop *)
          "c3" (* 0x38: ret *)
          "0f1f00" (* nop *)
          "d4ffffffd4ffffffd4ffffffd4ffffffd4ffffff" (* 0x3c: the table of f *)
          "e0ffffff" (* 0x50: the table of g *)
          "00000000" ]
    let f = fns |> Array.find (fun fn -> fn.EntryPoint = 0x0UL)
    let holdsOtherCase (v: IVertex<LowUIRBasicBlock>) =
      let bbl = v.VData.Internals
      not bbl.IsAbstract && bbl.Range.IsIncluding 0x1cUL
    Assert.HasCount(1, f.JumpTables)
    Assert.AreEqual<int>(5, f.JumpTables[0].NumEntries)
    Assert.HasCount(1, Array.filter holdsOtherCase f.CFG.Vertices)
