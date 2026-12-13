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

open Avalonia.Controls
open Avalonia.LogicalTree
open Avalonia.Threading
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2.MiddleEnd
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies
open B2R2.RearEnd.BinExplore
open B2R2.RearEnd.BinExplore.GUI

[<TestClass>]
type MainWindowTests() =
  /// Returns a loader that has nothing to load.
  static let loader =
    { new IBrewLoadable<DummyContext, DummyContext> with
        member _.Resolve path = Resolved { Path = path; Slice = None }
        member _.LoadBrew(_, _) = failwith "Nothing is loaded." }

  /// Returns the texts that the given window shows, including the headers of
  /// its menu items.
  static let texts (window: Window) =
    window.GetLogicalDescendants()
    |> Seq.choose (function
      | :? TextBlock as block -> Some block.Text
      | :? MenuItem as item -> Some(string item.Header)
      | _ -> None)
    |> Array.ofSeq

  /// Opens a main window with no binary, and returns the texts it shows.
  static let showEmptyWindow () =
    let window = MainWindow(Arbiter(loader, None), Dark, [], [])
    window.Show()
    Dispatcher.UIThread.RunJobs()
    let shown = texts window
    window.Close()
    shown

  [<TestMethod>]
  member _.``The main window greets with the welcome view``() =
    let shown = Headless.Run showEmptyWindow
    CollectionAssert.Contains(shown, "Open a binary file to start exploring")

  [<TestMethod>]
  member _.``The main window has the File and View menus``() =
    let shown = Headless.Run showEmptyWindow
    CollectionAssert.IsSubsetOf([| "File"; "View" |], shown)
