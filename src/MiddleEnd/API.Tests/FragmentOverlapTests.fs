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

[<TestClass>]
type FragmentOverlapTests() =
  /// Finds the needed ones among the given fragments, as the given ways, each
  /// from one of them to another, and those that code around them enters tell.
  let findNeeded entries entered ways =
    let callersOf entry =
      ways |> List.filter (snd >> (=) entry) |> List.map fst |> List.toArray
    let isEntered entry = List.contains entry entered
    FragmentOverlap.findNeeded entries callersOf isEntered
    |> Seq.sort
    |> Seq.toList

  let check expected entries entered ways =
    let needed = findNeeded entries entered ways
    Assert.AreEqual<Addr list>(expected, needed)

  /// Checks that a fragment is needed where two others go on into it, and that
  /// what only that one goes on into then is not, whichever way leads there.
  [<TestMethod>]
  member _.``A fragment is needed where two others meet``() =
    let entries = [| 0x10UL; 0x20UL; 0x30UL; 0x40UL; 0x50UL; 0x60UL |]
    let ways =
      [ 0x10UL, 0x30UL
        0x20UL, 0x30UL
        0x30UL, 0x40UL
        0x30UL, 0x50UL
        0x40UL, 0x60UL
        0x50UL, 0x60UL ]
    check [ 0x10UL; 0x20UL; 0x30UL ] entries [ 0x10UL; 0x20UL ] ways

  /// Checks that a fragment is needed at the head of a loop that jumps back
  /// below the only fragment that code around them enters, as that one does
  /// not hold the code there.
  [<TestMethod>]
  member _.``A loop below a fragment needs fragments``() =
    let ways = [ 0x50UL, 0x55UL; 0x55UL, 0x40UL; 0x40UL, 0x55UL ]
    let entries = [| 0x40UL; 0x50UL; 0x55UL |]
    check [ 0x40UL; 0x50UL; 0x55UL ] entries [ 0x50UL ] ways

  /// Checks that fragments amid the code of one that code around them enters
  /// are not needed, though they jump back and forth to each other, as that one
  /// holds all of their code on its own.
  [<TestMethod>]
  member _.``Fragments amid another one do not keep each other``() =
    let ways =
      [ 0x10UL, 0x20UL
        0x10UL, 0x30UL
        0x20UL, 0x30UL
        0x30UL, 0x20UL ]
    check [ 0x10UL ] [| 0x10UL; 0x20UL; 0x30UL |] [ 0x10UL ] ways

  /// Checks that nothing is needed that no code around the fragments leads to.
  [<TestMethod>]
  member _.``Fragments that nothing enters are not needed``() =
    let ways = [ 0x10UL, 0x20UL; 0x20UL, 0x10UL ]
    check [] [| 0x10UL; 0x20UL |] [] ways
