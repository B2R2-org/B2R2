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

open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.MiddleEnd.ControlFlowAnalysis

/// Tests how the notebook treats a jump table whose code computes it to start
/// within the entries that the range check of the table before it admits, as
/// when the code folds the smallest index into the address of the table. The
/// functions recovering the tables can register them in either order.
[<TestClass>]
type JmpTableRecoveryNotebookTests() =
  /// Builds a table of four-byte entries at the given address, whose range
  /// check admits the given number of entries from the first, if it has one.
  let table insAddr tblAddr guardBoundedCount =
    { InsAddr = insAddr
      JumpBase = 0UL
      TableAddress = tblAddr
      EntrySize = 4
      EntryShift = 0
      IsSignedEntry = true
      NumEntries = 0
      WaitingInstructions = []
      IsSingleEntry = false
      AdmittedEntryCount = guardBoundedCount
      GuardBoundedEntryCount = guardBoundedCount
      MaskedEntries = None
      EntriesBeforeData = None
      IsStartInferred = false
      IsFunctionPointerTable = false }

  /// Finds where the table that holds the start of the given one ends.
  let heldEndOf (notes: JmpTableRecoveryNotebook) jmptbl =
    notes.TryFindHolder jmptbl |> Option.map snd

  (* Eight entries, the last four of which are where the folded table is
     computed to start, four entries before it really does. *)
  let holder = table 0x1010UL 0x400118UL (Some 8)

  let folded = table 0x2010UL 0x400128UL None

  [<TestMethod>]
  member _.``Distinct jumps in different functions keep the first owner``() =
    let a = table 0x1010UL 0x400000UL None
    let b = table 0x2010UL 0x400000UL None
    let check owner first waiter second =
      let notes = JmpTableRecoveryNotebook()
      notes.Register(owner, first) |> ignore
      for _ in 1 .. 2 do
        match notes.Register(waiter, second) with
        | RegistrationSucceeded -> ()
        | result -> Assert.Fail $"{result}"
      match notes.Register(waiter, first) with
      | SharedByFunctions addr -> Assert.AreEqual<Addr>(owner, addr)
      | result -> Assert.Fail $"{result}"
      let waiting = notes.GiveUp(a.TableAddress, owner)
      CollectionAssert.AreEqual([| waiter |], waiting)
    check 0x1000UL a 0x2000UL b
    check 0x2000UL b 0x1000UL a

  [<TestMethod>]
  member _.``Notebook moves a table that starts within a registered one``() =
    let notes = JmpTableRecoveryNotebook()
    notes.Register(0x1000UL, holder) |> ignore
    Assert.AreEqual<Addr option>(Some 0x400138UL, heldEndOf notes folded)

  [<TestMethod>]
  member _.``Notebook caps the end index of an unbounded table``() =
    let notes = JmpTableRecoveryNotebook()
    notes.Register(0x2000UL, folded) |> ignore
    let idx = notes.GetPotentialEndPointIndex folded.TableAddress
    Assert.AreEqual<int>(System.Int32.MaxValue, idx)

  [<TestMethod>]
  member _.``Notebook keeps a table that starts after a registered one``() =
    let notes = JmpTableRecoveryNotebook()
    notes.Register(0x1000UL, holder) |> ignore
    let next = table 0x2010UL 0x400138UL None
    Assert.AreEqual<Addr option>(None, heldEndOf notes next)

  [<TestMethod>]
  member _.``Notebook keeps a table that checks its own range``() =
    let notes = JmpTableRecoveryNotebook()
    notes.Register(0x1000UL, holder) |> ignore
    let checking =
      { folded with
          AdmittedEntryCount = Some 6
          GuardBoundedEntryCount = Some 6 }
    Assert.AreEqual<Addr option>(None, heldEndOf notes checking)

  [<TestMethod>]
  member _.``Notebook marks a table registered before its holder``() =
    let notes = JmpTableRecoveryNotebook()
    notes.Register(0x2000UL, folded) |> ignore
    match notes.Register(0x1000UL, holder) with
    | RegisteredOverPhantoms [ phantom ] ->
      Assert.AreEqual<Addr>(0x2000UL, phantom.HostFunctionAddr)
    | result ->
      Assert.Fail $"{result}"
    Assert.AreEqual<bool>(false, notes.IsExpandable(folded.TableAddress, 1))
    Assert.AreEqual<bool>(true, notes.IsExpandable(holder.TableAddress, 7))
    Assert.AreEqual<Addr option>(Some 0x400138UL, heldEndOf notes folded)

  (* The second jump of a function is inferred to start its table where the
     first one does, which comes first, as its table does. *)
  [<TestMethod>]
  member _.``Notebook keeps an inferred table past one of a lower jump``() =
    let first = table 0x1010UL 0x400100UL (Some 3)
    let second = table 0x1020UL 0x400100UL None
    let inferred = { second with IsStartInferred = true }
    let endsBefore (notes: JmpTableRecoveryNotebook) fnAddr =
      notes.TryFindEarlierTable(fnAddr, inferred) |> Option.map snd
    let notes = JmpTableRecoveryNotebook()
    notes.Register(0x1000UL, first) |> ignore
    Assert.AreEqual<Addr option option>(Some(Some 0x40010cUL),
                                        endsBefore notes 0x1000UL)
    Assert.AreEqual<Addr option option>(None, endsBefore notes 0x2000UL)
    let notes = JmpTableRecoveryNotebook()
    notes.Register(0x1000UL, inferred) |> ignore
    let refutedBy jmptbl =
      notes.FindRefutedTables(0x1000UL, jmptbl) |> Array.map _.StartingPoint
    CollectionAssert.AreEqual([| 0x400100UL |], refutedBy first)
    let later = { first with InsAddr = 0x1030UL; TableAddress = 0x400200UL }
    CollectionAssert.AreEqual([||], refutedBy later)

  (* A start that the recovery has inferred may be wrong, while the end of a
     table never moves back up, so it ends a table of its own function alone,
     whichever of the two is registered first. *)
  [<DataRow(0x1000UL, 4)>]
  [<DataRow(0x2000UL, System.Int32.MaxValue)>]
  [<TestMethod>]
  member _.``An inferred table ends none of another function``(host, lastIdx) =
    let holder = table 0x1010UL 0x400100UL None
    let inferred =
      { table 0x2010UL 0x400114UL None with IsStartInferred = true }
    let notes = JmpTableRecoveryNotebook()
    notes.Register(host, inferred) |> ignore
    notes.Register(0x1000UL, holder) |> ignore
    let idx = notes.GetPotentialEndPointIndex holder.TableAddress
    Assert.AreEqual<int>(lastIdx, idx)
    let notes = JmpTableRecoveryNotebook()
    notes.Register(0x1000UL, holder) |> ignore
    match notes.Register(host, inferred) with
    | OverlappingNote note ->
      Assert.AreEqual<Addr>(0x1000UL, host)
      Assert.AreEqual<Addr>(holder.TableAddress, note.StartingPoint)
    | result ->
      Assert.AreEqual<Addr>(0x2000UL, host)
      Assert.AreEqual<JmpTableRegistrationResult>(RegistrationSucceeded, result)
      let idx = notes.GetPotentialEndPointIndex holder.TableAddress
      Assert.AreEqual<int>(lastIdx, idx)

  (* A function takes a table of another for its own, as it has inferred, and
     the code of the other one computes the address of the table. *)
  [<TestMethod>]
  member _.``Notebook prefers a computed start to an inferred one``() =
    let computed = table 0x2010UL 0x400100UL None
    let inferred =
      { table 0x1010UL 0x400100UL None with IsStartInferred = true }
    let notes = JmpTableRecoveryNotebook()
    notes.Register(0x1000UL, inferred) |> ignore
    Assert.AreEqual<bool>(false, notes.IsStartTaken inferred)
    let refuted = notes.FindRefutedTables(0x2000UL, computed)
    let hosts = refuted |> Array.map _.HostFunctionAddr
    CollectionAssert.AreEqual([| 0x1000UL |], hosts)
    notes.Unregister(0x400100UL, 0x1000UL) |> ignore
    notes.Register(0x2000UL, computed) |> ignore
    Assert.AreEqual<bool>(true, notes.IsStartTaken inferred)
    let refuted = notes.FindRefutedTables(0x1000UL, inferred)
    Assert.AreEqual<int>(0, refuted.Length)

  (* GCC on ARM may lay a table of halfwords right after a table of bytes, so
     the table before ends at its own last byte, one byte before the next
     table starts, rather than one halfword before. The overlap is resolved as
     the coordinator does, by ending the table before the next one. *)
  [<TestMethod>]
  member _.``Notebook ends a table of bytes right before one of halfwords``() =
    let notes = JmpTableRecoveryNotebook()
    let bytes = { table 0x1010UL 0x400100UL (Some 14) with EntrySize = 1 }
    let halves = { table 0x1020UL 0x40010eUL (Some 4) with EntrySize = 2 }
    notes.Register(0x1000UL, bytes) |> ignore
    match notes.Register(0x1000UL, halves) with
    | OverlappingNote note ->
      notes.EndBefore(note.StartingPoint, halves.TableAddress) |> ignore
    | result ->
      Assert.Fail $"{result}"
    notes.Register(0x1000UL, halves) |> ignore
    let idx = notes.GetPotentialEndPointIndex bytes.TableAddress
    Assert.AreEqual<int>(13, idx)

  (* A function walks a table from its first entry again as it builds on,
     confirming the entries as it goes, while the entries that an earlier walk
     reached stay in its CFG until it starts over. Ending the table before them
     has to tell so, however far the current walk has come. *)
  [<TestMethod>]
  member _.``Notebook tells that an earlier walk reached past a new end``() =
    let walked = table 0x1010UL 0x400100UL None
    let endsBefore walks =
      let notes = JmpTableRecoveryNotebook()
      notes.Register(0x1000UL, walked) |> ignore
      for idx in walks do notes.SetConfirmedEndPoint(walked.TableAddress, idx)
      notes.EndBefore(walked.TableAddress, 0x400110UL)
    Assert.AreEqual<bool>(false, endsBefore [ 1 ])
    Assert.AreEqual<bool>(true, endsBefore [ 6; 1 ])

  [<TestMethod>]
  member _.``Notebook refuses a table that starts at a phantom``() =
    let notes = JmpTableRecoveryNotebook()
    notes.Register(0x2000UL, folded) |> ignore
    notes.MarkPhantom folded.TableAddress
    let result = notes.Register(0x2000UL, folded)
    Assert.AreEqual<JmpTableRegistrationResult>(PhantomStart, result)
