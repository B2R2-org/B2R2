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
open Avalonia.Controls.Primitives
open Avalonia.Headless
open Avalonia.Layout
open Avalonia.Threading
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2.RearEnd.BinExplore.GUI

[<TestClass>]
type SearchBoxTests() =
  /// Builds a search result row, a button and the preview that goes with it.
  static let makeRow (preview: Popup) =
    let row = Grid(Width = 100.0, Height = 30.0)
    row.HorizontalAlignment <- HorizontalAlignment.Left
    row.VerticalAlignment <- VerticalAlignment.Top
    row.Children.Add(Button(Width = 100.0, Height = 30.0))
    row.Children.Add preview
    row

  /// Moves the pointer to the given point, and tells whether the preview is
  /// open once the UI thread has caught up.
  static let hover (window: Window) (preview: Popup) (x, y) =
    window.MouseMove(Point(x, y))
    Dispatcher.UIThread.RunJobs()
    preview.IsOpen

  /// Takes the row out of the window and puts it back, which detaches the
  /// preview from the visual tree and attaches it again.
  static let reattach (host: StackPanel) row =
    host.Children.Remove row |> ignore
    host.Children.Add row
    Dispatcher.UIThread.RunJobs()

  /// Tells whether the preview is open over the row, away from it, and over
  /// and away from it again once the row has been put back.
  static let openStates () =
    let preview = Popup(Child = Border(Width = 10.0, Height = 10.0))
    Toolbar.SearchBox.bindSearchResultHover preview
    let row = makeRow preview
    let host = StackPanel()
    host.Children.Add row
    let window = Window(Width = 300.0, Height = 200.0, Content = host)
    window.Show()
    Dispatcher.UIThread.RunJobs()
    let first =
      [ hover window preview (50.0, 15.0)
        hover window preview (250.0, 150.0) ]
    reattach host row
    let again =
      [ hover window preview (50.0, 15.0)
        hover window preview (250.0, 150.0) ]
    window.Close()
    first @ again

  (* The preview followed the pointer through a binding that found the row by
     its type, which needed reflection that Native AOT does not keep. *)
  [<TestMethod>]
  member _.``A preview is open exactly while the pointer is over its row``() =
    let states = Headless.Run openStates
    Assert.AreEqual<bool list>([ true; false; true; false ], states)
