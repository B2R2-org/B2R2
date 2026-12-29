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


namespace B2R2.FrontEnd.BinLifter.Tests

open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.BinIR
open B2R2.BinIR.LowUIR
open B2R2.FrontEnd.BinLifter

[<TestClass>]
type LowUIRStreamTests() =
  /// Checks that a stream whose counters go back to where they stood names
  /// the next temporary and label as it did from there, which is what lifting
  /// an instruction again needs to give it the statements it got first.
  [<TestMethod>]
  member _.``Rewound Counters Test``() =
    let stream = LowUIRStream()
    stream.NewTempVar 32<rt> |> ignore
    let temps, labels = stream.TempVarCount, stream.LabelCount
    let tmp = stream.NewTempVar 32<rt>
    let label = stream.NewLabel "L"
    stream.RewindCounters(temps, labels)
    Assert.AreEqual<Expr>(tmp, stream.NewTempVar 32<rt>)
    Assert.AreEqual<Label>(label, stream.NewLabel "L")

  /// Checks that a stream takes room for statements only once it gets them,
  /// as a unit that only parses holds a stream that it never fills, and a
  /// recovery of a big binary holds such a unit for every function.
  [<TestMethod>]
  member _.``Empty Stream Room Test``() =
    let stream = LowUIRStream()
    Assert.AreEqual<int>(0, stream.Capacity)
    stream.Append(AST.ismark 1u)
    Assert.AreEqual<int>(1, stream.ToStmts().Length)
