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

open System.Collections.Generic
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.MiddleEnd.ControlFlowAnalysis

[<TestClass>]
type FunctionDependenceMapTests() =
  let none = Array.empty<Addr>

  [<TestMethod>]
  member _.``Callers keep their order when one stops calling``() =
    let map = FunctionDependenceMap()
    for caller in [ 0x10UL; 0x20UL; 0x30UL ] do
      map.AddDependency(caller, 0x100UL, false)
    map.RemoveCallEdgesFrom 0x20UL
    let callers = map.GetConfirmedCallers 0x100UL
    CollectionAssert.AreEqual([| 0x10UL; 0x30UL |], callers)

  /// Checks that calls keep the order in which they came on either side of
  /// each, however many have come and gone in between.
  [<TestMethod>]
  member _.``Calls keep their order as others come and go``() =
    let map = FunctionDependenceMap()
    let call caller callee = map.AddDependency(caller, callee, false)
    let calleesOf caller =
      let callees = List<Addr>()
      map.IterConfirmedCallees(caller, callees.Add)
      callees.ToArray()
    for callee in [ 0x100UL; 0x200UL; 0x300UL ] do
      for caller in [ 0x10UL; 0x20UL; 0x30UL ] do call caller callee
    map.RemoveCallEdgesFrom 0x10UL
    map.RemoveCallEdgesFrom 0x30UL
    call 0x30UL 0x300UL
    call 0x10UL 0x200UL
    call 0x30UL 0x100UL
    CollectionAssert.AreEqual([| 0x20UL; 0x30UL |],
                              map.GetConfirmedCallers 0x100UL)
    CollectionAssert.AreEqual([| 0x20UL; 0x10UL |],
                              map.GetConfirmedCallers 0x200UL)
    CollectionAssert.AreEqual([| 0x300UL; 0x100UL |], calleesOf 0x30UL)
    CollectionAssert.AreEqual([| 0x100UL; 0x200UL; 0x300UL |], calleesOf 0x20UL)

  [<TestMethod>]
  member _.``Removing a function drops the calls from and to it``() =
    let map = FunctionDependenceMap()
    map.AddDependency(0x10UL, 0x100UL, false)
    map.AddDependency(0x100UL, 0x200UL, false)
    let callers = map.RemoveConfirmed 0x100UL
    CollectionAssert.AreEqual([| 0x10UL |], callers)
    CollectionAssert.AreEqual(none, map.GetConfirmedCallers 0x100UL)
    CollectionAssert.AreEqual(none, map.GetConfirmedCallers 0x200UL)

  [<TestMethod>]
  member _.``Confirming a function moves its temporary callers``() =
    let map = FunctionDependenceMap()
    map.AddDependency(0x10UL, 0x100UL, true)
    map.AddDependency(0x20UL, 0x100UL, true)
    let expected = [| 0x10UL; 0x20UL |]
    CollectionAssert.AreEqual(expected, map.Confirm 0x100UL)
    CollectionAssert.AreEqual(expected, map.GetConfirmedCallers 0x100UL)

  [<TestMethod>]
  member _.``A callee is awaited until it is confirmed``() =
    let map = FunctionDependenceMap()
    map.AddDependency(0x10UL, 0x100UL, true)
    map.AddDependency(0x100UL, 0x100UL, true)
    map.AddDependency(0x10UL, 0x200UL, false)
    let isAwaited () = List.map map.IsAwaited [ 0x10UL; 0x100UL; 0x200UL ]
    Assert.AreEqual<bool list>([ false; true; false ], isAwaited ())
    map.Confirm 0x100UL |> ignore
    Assert.AreEqual<bool list>([ false; false; false ], isAwaited ())

  [<TestMethod>]
  member _.``Callees are gone through whether confirmed or not``() =
    let map = FunctionDependenceMap()
    map.AddDependency(0x10UL, 0x100UL, true)
    map.AddDependency(0x10UL, 0x200UL, false)
    map.AddDependency(0x10UL, 0x10UL, false)
    map.AddDependency(0x20UL, 0x300UL, false)
    let callees = List<Addr>()
    map.IterCallees(0x10UL, callees.Add)
    CollectionAssert.AreEqual([| 0x100UL; 0x200UL |], callees.ToArray())

  /// A function that many call, as a routine that reports a failure does,
  /// loses a caller each time one is built again, which must cost nothing
  /// like a walk over all of its callers.
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``Dropping the calls to a function that many call is fast``() =
    let map = FunctionDependenceMap()
    let callers = [| 1UL .. 200000UL |]
    for caller in callers do map.AddDependency(caller, 0UL, false)
    for caller in callers do map.RemoveCallEdgesFrom caller
    CollectionAssert.AreEqual(none, map.GetConfirmedCallers 0UL)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``Removing a function that many call is fast``() =
    let map = FunctionDependenceMap()
    let callers = [| 1UL .. 200000UL |]
    for caller in callers do map.AddDependency(caller, 0UL, true)
    CollectionAssert.AreEqual(callers, map.Confirm 0UL)
    CollectionAssert.AreEqual(callers, map.RemoveConfirmed 0UL)
