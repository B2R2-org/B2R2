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
open B2R2.FrontEnd
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies

[<TestClass>]
type FragmentWatchTests() =
  let none = Array.empty<Addr>

  let finish (builder: ICFGBuildable<_, _> option) =
    builder |> Option.iter (fun b -> b.ForceFinish CalleeInfo.Unknown)

  /// Makes the builder table of a raw x86-64 image of nops with functions and
  /// fragments built at the given entries.
  let tableOf functions fragments =
    let isa = ISA(Architecture.Intel, WordSize.Bit64)
    let hdl = BinHandle.LoadRawImage(Array.create 0x80 0x90uy, isa)
    let strategy =
      CFGRecovery<DummyContext, DummyContext>(CFGRecoveryOptions.Default)
    let table = CFGBuilderTable(hdl, ExceptionInfo hdl, null, strategy)
    for entry in functions do
      table.TryGetOrCreateBuilder(null, entry) |> finish
    for entry in fragments do
      table.TryGetOrCreateFragmentBuilder(null, entry, 0x0UL) |> finish
    table

  /// Has the function at the given caller address show a function at each of
  /// the given entries.
  let show (table: CFGBuilderTable<_, _>) (map: FunctionDependenceMap) calls =
    for caller, entry in calls do
      let ways = table[caller].Context.GetOrCreateFragmentWays()
      ways.NoteShowingFunction entry
      map.AddDependency(caller, entry, false)

  /// Has the builder at the given caller address leave for the given entry
  /// within its range.
  let leaveWithinRange (table: CFGBuilderTable<_, _>) caller entry =
    let ways = table[caller].Context.GetOrCreateFragmentWays()
    ways.Ways.Add(struct (caller, entry, FragmentWayKind.Jump)) |> ignore
    ways.NoteLeavingWithinRange caller

  /// Has the function at the given address forget what it calls.
  let forget (watch: FragmentWatch<_, _>) (map: FunctionDependenceMap) addr =
    watch.NoteLosing addr
    map.RemoveCallEdgesFrom addr

  [<TestMethod>]
  member _.``Fragments that only each other enter are unreached``() =
    (* The function at 0x0 enters the fragment at 0x10, which enters the one
       at 0x20 past the function at 0x18, which goes back to the first one.
       Once the function enters none, no function reaches either. *)
    let table = tableOf [ 0x0UL; 0x18UL ] [ 0x10UL; 0x20UL ]
    let map = FunctionDependenceMap()
    let watch = FragmentWatch(table, map)
    map.AddDependency(0x0UL, 0x10UL, false)
    map.AddDependency(0x10UL, 0x20UL, false)
    map.AddDependency(0x20UL, 0x10UL, false)
    for entry in [ 0x10UL; 0x20UL ] do watch.Note entry
    CollectionAssert.AreEqual(none, watch.TakeUnreached())
    forget watch map 0x0UL
    CollectionAssert.AreEqual([| 0x10UL; 0x20UL |], watch.TakeUnreached())

  [<TestMethod>]
  member _.``A fragment that another one runs into is unreached``() =
    (* The fragment at 0x10 ranges past the one at 0x20, as no function lies
       between them, so it would hold the code there itself, if no fragment
       started there. *)
    let table = tableOf [ 0x0UL ] [ 0x10UL; 0x20UL ]
    let map = FunctionDependenceMap()
    let watch = FragmentWatch(table, map)
    map.AddDependency(0x0UL, 0x10UL, false)
    map.AddDependency(0x10UL, 0x20UL, false)
    for entry in [ 0x10UL; 0x20UL ] do watch.Note entry
    CollectionAssert.AreEqual([| 0x20UL |], watch.TakeUnreached())

  [<TestMethod>]
  member _.``A fragment that another one leaves for in its range stays``() =
    (* The fragment at 0x10 ranges past the one at 0x20, but leaves for it all
       the same, as the rules of an architecture tell that a function starts
       there, which they tell whether a fragment starts there or not. *)
    let table = tableOf [ 0x0UL ] [ 0x10UL; 0x20UL ]
    let map = FunctionDependenceMap()
    let watch = FragmentWatch(table, map)
    map.AddDependency(0x0UL, 0x10UL, false)
    map.AddDependency(0x10UL, 0x20UL, false)
    leaveWithinRange table 0x10UL 0x20UL
    for entry in [ 0x10UL; 0x20UL ] do watch.Note entry
    CollectionAssert.AreEqual(none, watch.TakeUnreached())

  [<TestMethod>]
  member _.``A jump within a range brings a fragment back once``() =
    (* The fragment at 0x10 goes back to the one at 0x8 and leaves for the one
       at 0x20 within its range. *)
    let table = tableOf [ 0x0UL ] [ 0x8UL; 0x10UL; 0x18UL; 0x20UL ]
    let watch = FragmentWatch(table, FunctionDependenceMap())
    leaveWithinRange table 0x10UL 0x20UL
    let actual =
      [ 0x18UL; 0x8UL; 0x8UL; 0x20UL; 0x20UL ]
      |> List.map (fun entry -> watch.BringsBack(0x10UL, entry))
    Assert.AreEqual<bool list>([ false; true; true; true; false ], actual)

  [<TestMethod>]
  member _.``Fragments past a function that only each other enter stay``() =
    (* The fragment at 0x10 goes on into the one at 0x18, which enters the one
       at 0x28 past the function at 0x20, which goes back to it. The one at
       0x10, whose code a function reaches, would enter the one at 0x28 itself
       if no fragment started at 0x18, so the two have a place there. *)
    let table = tableOf [ 0x0UL; 0x20UL ] [ 0x10UL; 0x18UL; 0x28UL ]
    let map = FunctionDependenceMap()
    let watch = FragmentWatch(table, map)
    map.AddDependency(0x0UL, 0x10UL, false)
    map.AddDependency(0x10UL, 0x18UL, false)
    map.AddDependency(0x18UL, 0x28UL, false)
    map.AddDependency(0x28UL, 0x18UL, false)
    for entry in [ 0x10UL; 0x18UL; 0x28UL ] do watch.Note entry
    CollectionAssert.AreEqual(none, watch.TakeUnreached())
    forget watch map 0x0UL
    let unreached = watch.TakeUnreached()
    CollectionAssert.AreEqual([| 0x10UL; 0x18UL; 0x28UL |], unreached)

  [<TestMethod>]
  member _.``What a fragment enters is checked again once it retires``() =
    (* The fragment at 0x10 goes on into the one at 0x20, which jumps back to
       the one at 0x18. Once the one at 0x20 retires, the one at 0x10 takes in
       its code, which reaches the one at 0x18 amid the range that it is a
       part of from then on. *)
    let table = tableOf [ 0x0UL ] [ 0x10UL; 0x18UL; 0x20UL ]
    let map = FunctionDependenceMap()
    let watch = FragmentWatch(table, map)
    map.AddDependency(0x0UL, 0x10UL, false)
    map.AddDependency(0x10UL, 0x20UL, false)
    map.AddDependency(0x20UL, 0x18UL, false)
    for entry in [ 0x10UL; 0x18UL; 0x20UL ] do watch.Note entry
    CollectionAssert.AreEqual([| 0x20UL |], watch.TakeUnreached())
    table.Retire 0x20UL
    forget watch map 0x10UL
    map.AddDependency(0x10UL, 0x18UL, false)
    CollectionAssert.AreEqual([| 0x18UL |], watch.TakeUnreached())

  [<TestMethod>]
  member _.``A function that has retired reaches no fragment``() =
    (* The function at 0x20 has retired, although the one at 0x0 calls it, and
       enters the fragment at 0x30, which enters the one at 0x10. Neither has
       a place, however far it is from the retired function, or the first would
       bring back the second each time that it retires. *)
    let table = tableOf [ 0x0UL; 0x20UL ] [ 0x10UL; 0x30UL ]
    let map = FunctionDependenceMap()
    let watch = FragmentWatch(table, map)
    map.AddDependency(0x0UL, 0x20UL, false)
    map.AddDependency(0x20UL, 0x30UL, false)
    map.AddDependency(0x30UL, 0x10UL, false)
    table.Retire 0x20UL
    for entry in [ 0x10UL; 0x30UL ] do watch.Note entry
    CollectionAssert.AreEqual([| 0x10UL; 0x30UL |], watch.TakeUnreached())

  [<TestMethod>]
  member _.``A jump from right before shows no function``() =
    (* The jump of the function at 0x0 shows a function at 0x20 as it goes
       there over the one at 0x18, without which the code there would lie in
       the range of the function itself. *)
    let table = tableOf [ 0x0UL; 0x18UL ] [ 0x20UL ]
    let map = FunctionDependenceMap()
    let watch = FragmentWatch(table, map)
    show table map [ 0x0UL, 0x20UL ]
    table.Presume 0x20UL
    watch.Note 0x20UL
    CollectionAssert.AreEqual(none, watch.TakeUnfounded(fun _ -> false))
    table.Retire 0x18UL
    watch.Note 0x20UL
    let unfounded = watch.TakeUnfounded(fun _ -> false)
    CollectionAssert.AreEqual([| 0x20UL |], unfounded)

  [<TestMethod>]
  member _.``Presumed functions that show each other are unfounded``() =
    (* The function at 0x0 shows a function at 0x20, which shows one at 0x40,
       which shows the first one back. Once the function at 0x0 shows none,
       nothing but the two tells that they are functions. *)
    let table = tableOf [ 0x0UL; 0x18UL; 0x30UL ] [ 0x20UL; 0x40UL ]
    let map = FunctionDependenceMap()
    let watch = FragmentWatch(table, map)
    let entries = [| 0x20UL; 0x40UL |]
    show table map [ 0x0UL, 0x20UL; 0x20UL, 0x40UL; 0x40UL, 0x20UL ]
    for entry in entries do table.Presume entry
    for entry in entries do watch.Note entry
    CollectionAssert.AreEqual(none, watch.TakeUnfounded(fun _ -> false))
    forget watch map 0x0UL
    watch.Note 0x40UL
    CollectionAssert.AreEqual(entries, watch.TakeUnfounded(fun _ -> false))

  [<TestMethod>]
  member _.``A presumed function that code runs into is unfounded``() =
    let table = tableOf [ 0x0UL; 0x18UL ] [ 0x20UL ]
    let map = FunctionDependenceMap()
    let watch = FragmentWatch(table, map)
    show table map [ 0x0UL, 0x20UL ]
    table.Presume 0x20UL
    watch.Note 0x20UL
    let unfounded = watch.TakeUnfounded(fun entry -> entry = 0x20UL)
    CollectionAssert.AreEqual([| 0x20UL |], unfounded)
