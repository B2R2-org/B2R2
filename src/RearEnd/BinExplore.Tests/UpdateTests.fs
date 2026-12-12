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

namespace B2R2.RearEnd.BinExplore.Tests

open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2.RearEnd.BinExplore
open B2R2.RearEnd.BinExplore.GUI

[<TestClass>]
type UpdateTests() =
  /// Returns a model that has one binary open and selected.
  static let withBinary () =
    let info =
      { BinaryID = BinaryID.Create()
        Target = { Path = "/bin/ls"; Slice = None } }
    let model = Model.create Dark []
    { model with
        Binaries = Map.ofList [ info.BinaryID, BinaryModel.init info ]
        SelectedBinaryID = Some info.BinaryID }

  [<TestMethod>]
  member _.``A section toggled twice is folded again``() =
    let opened, _ = Update.toggleSection (withBinary ()) 0x1000UL
    let closed, _ = Update.toggleSection opened 0x1000UL
    Assert.AreEqual<Set<uint64>>(set [ 0x1000UL ], opened.ExpandedSections)
    Assert.AreEqual<Set<uint64>>(Set.empty, closed.ExpandedSections)
