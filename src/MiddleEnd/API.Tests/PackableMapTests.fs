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
open B2R2.MiddleEnd.ControlFlowAnalysis

[<TestClass>]
type PackableMapTests() =
  let contentsOf (map: PackableMap<string, int, HashSet<int>>) =
    [ for KeyValue(key, values) in map.Table do key, Seq.toList values ]

  let newMap () =
    let map = PackableMap<string, int, HashSet<int>>()
    map.Table["b"] <- HashSet [ 3; 1 ]
    map.Table["a"] <- HashSet [ 2 ]
    map.Table["b"].Add 7 |> ignore
    map

  /// Checks that a map gives back everything in the order in which it came,
  /// as the recovery goes through the calls of a callee in that order.
  [<TestMethod>]
  member _.``A packed map keeps the order of its keys and values``() =
    let map = newMap ()
    let expected = [ "b", [ 3; 1; 7 ]; "a", [ 2 ] ]
    map.Pack()
    Assert.AreEqual<(string * int list) list>(expected, contentsOf map)

  [<TestMethod>]
  member _.``A packed map takes in more once it is used again``() =
    let map = newMap ()
    map.Pack()
    map.Pack()
    map.Table["a"].Add 5 |> ignore
    map.Table["c"] <- HashSet [ 4 ]
    map.Pack()
    let expected = [ "b", [ 3; 1; 7 ]; "a", [ 2; 5 ]; "c", [ 4 ] ]
    Assert.AreEqual<(string * int list) list>(expected, contentsOf map)

  [<TestMethod>]
  member _.``A cleared map is empty whether it is packed or not``() =
    let map = newMap ()
    map.Pack()
    map.Clear()
    Assert.AreEqual<int>(0, map.Table.Count)
    map.Table["a"] <- HashSet [ 1 ]
    map.Clear()
    Assert.AreEqual<int>(0, map.Table.Count)
