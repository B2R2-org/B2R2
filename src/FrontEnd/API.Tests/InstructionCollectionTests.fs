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

namespace B2R2.FrontEnd.Tests

open System.Threading
open B2R2
open B2R2.FrontEnd
open B2R2.FrontEnd.BinLifter
open Microsoft.VisualStudio.TestTools.UnitTesting

[<TestClass>]
type InstructionCollectionTests() =
  static let isa = ISA(Architecture.Intel, WordSize.Bit64)

  /// An image of 0x2000 one-byte "nop"s, large enough that the sweep does not
  /// necessarily finish before the constructor returns.
  static let hdl = BinHandle.LoadRawImage(Array.create 0x2000 0x90uy, isa)

  static let newCollection () =
    InstructionCollection(LinearSweepInstructionCollector hdl)

  /// A collector whose sweep fails, to check that the failure is observable.
  static let failing =
    { new IInstructionCollectable with
        member _.Collect(_, _) = failwith "sweep blew up"
        member _.ParseInstructionCandidate _ = Error ErrorCase.ParsingFailure }

  [<TestMethod>]
  member _.``[InstructionCollection] count is final after completion test``() =
    let instrs = newCollection ()
    instrs.Completion.Wait()
    Assert.AreEqual<bool>(true, instrs.Completion.IsCompleted)
    Assert.AreEqual<int>(0x2000, instrs.Count)

  (* A lookup must not depend on how far the sweep has progressed: a miss is
     parsed on demand. This is checked without waiting for Completion. *)
  [<TestMethod>]
  member _.``[InstructionCollection] lookup before completion test``() =
    let instrs = newCollection ()
    Assert.AreEqual<bool>(true, Result.isOk (instrs.TryFind 0x1fffUL))
    Assert.AreEqual<string>("nop", (instrs.Find 0x1ffeUL).Disasm())

  (* Find used to read the cache directly, so it threw KeyNotFoundException for
     an address the sweep had not reached yet. It must now fall back like
     TryFind, differing only in how it reports failure. *)
  [<TestMethod>]
  member _.``[InstructionCollection] find falls back to parsing test``() =
    let instrs = newCollection ()
    instrs.Cancel()
    instrs.Completion.Wait()
    Assert.AreEqual<string>("nop", (instrs.Find 0x1fffUL).Disasm())

  (* Parsing on demand runs on a unit of each thread's own, which used to come
     fresh from BinHandle and so read the instruction set BinHandle picks
     rather than the one of the unit the collector sweeps with. *)
  [<TestMethod>]
  member _.``[InstructionCollection] on-demand parsing keeps the mode test``() =
    let code = ByteArray.ofHexString "1eff2fe1" (* bx lr *)
    let hdl = BinHandle.LoadRawImage(code, ISA "thumb")
    let unit = hdl.NewLiftingUnit()
    unit.IsThumb <- false
    let collector: IInstructionCollectable =
      LinearSweepInstructionCollector(hdl, unit)
    match collector.ParseInstructionCandidate 0UL with
    | Ok(OnlyOne ins) ->
      Assert.AreEqual<bool>(false, (ins :?> ARM32.Instruction).IsThumb)
    | _ ->
      Assert.Fail()

  (* The unit that parses on demand stays inside an IT block once it has read an
     IT, as the instruction right past it needs. One anywhere else used to come
     out as part of the block as well. *)
  [<TestMethod>]
  member _.``[InstructionCollection] IT block ends at another address test``() =
    let code = ByteArray.ofHexString "08bf012001200120" (* it eq; movs r0, 1 *)
    let hdl = BinHandle.LoadRawImage(code, ISA "thumb")
    let collector: IInstructionCollectable = LinearSweepInstructionCollector hdl
    let conditionAt addr =
      match collector.ParseInstructionCandidate addr with
      | Ok(OnlyOne ins) -> (ins :?> ARM32.Instruction).Condition
      | _ -> ARM32.Condition.NV
    let beforeIT = conditionAt 0x4UL
    conditionAt 0x0UL |> ignore
    Assert.AreEqual<ARM32.Condition>(ARM32.Condition.EQ, conditionAt 0x2UL)
    conditionAt 0x0UL |> ignore
    Assert.AreEqual<ARM32.Condition>(beforeIT, conditionAt 0x4UL)
    Assert.AreNotEqual<ARM32.Condition>(ARM32.Condition.EQ, beforeIT)

  [<TestMethod>]
  member _.``[InstructionCollection] find at a bad address raises test``() =
    let instrs = newCollection ()
    instrs.Completion.Wait()
    Assert.ThrowsExactly<ParsingFailureException>(fun () ->
      instrs.Find 0x9999UL |> ignore) |> ignore
    Assert.AreEqual(Error ErrorCase.ParsingFailure, instrs.TryFind 0x9999UL)

  (* Cancelling stops the sweep instead of faulting it, so Completion still
     finishes successfully and the collection stays usable. *)
  [<TestMethod>]
  member _.``[InstructionCollection] cancel stops the sweep test``() =
    let instrs = newCollection ()
    instrs.Cancel()
    instrs.Completion.Wait()
    Assert.AreEqual<bool>(false, instrs.Completion.IsFaulted)
    Assert.AreEqual<bool>(true, instrs.Count <= 0x2000)
    Assert.AreEqual<bool>(true, Result.isOk (instrs.TryFind 0x10UL))

  (* The failure used to vanish into an ignored task, leaving an empty
     collection indistinguishable from a binary with no code. *)
  [<TestMethod>]
  member _.``[InstructionCollection] sweep failure is observable test``() =
    let instrs = InstructionCollection failing
    let exn =
      Assert.ThrowsExactly<System.AggregateException>(fun () ->
        instrs.Completion.Wait())
    Assert.AreEqual<string>("sweep blew up", exn.InnerException.Message)
