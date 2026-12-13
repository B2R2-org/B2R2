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

open Avalonia
open Avalonia.Controls
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2.RearEnd.BinExplore.GUI.MVU
open B2R2.RearEnd.BinExplore.GUI.MVU.DSL

[<TestClass>]
type DSLTests() =
  static let marginOf attr =
    (VirtualDom.create (Border.create [ attr ]) :?> Border).Margin

  static let headerOf attr =
    (VirtualDom.create (MenuItem.create [ attr ]) :?> MenuItem).Header

  [<TestMethod>]
  member _.``A margin takes one, two or four widths``() =
    let margins =
      Headless.Run(fun () ->
        [ marginOf (Border.margin 1.0)
          marginOf (Border.margin (1.0, 2.0))
          marginOf (Border.margin (1.0, 2.0, 3.0, 4.0)) ])
    let expected =
      [ Thickness 1.0; Thickness(1.0, 2.0); Thickness(1.0, 2.0, 3.0, 4.0) ]
    Assert.AreEqual<Thickness list>(expected, margins)

  [<TestMethod>]
  member _.``A header takes a string or a view``() =
    Headless.Run(fun () ->
      let viewHeader = MenuItem.header (TextBlock.create [])
      Assert.AreEqual<obj>("File", headerOf (MenuItem.header "File"))
      Assert.IsInstanceOfType<TextBlock>(headerOf viewHeader) |> ignore)
