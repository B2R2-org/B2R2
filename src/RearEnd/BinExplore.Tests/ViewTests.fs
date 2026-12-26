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

open System
open Avalonia
open Avalonia.Controls
open Avalonia.Headless
open Avalonia.Input
open Avalonia.Interactivity
open Avalonia.LogicalTree
open Avalonia.Media
open Avalonia.Threading
open Avalonia.VisualTree
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2.RearEnd.BinExplore
open B2R2.RearEnd.BinExplore.GUI
open B2R2.RearEnd.BinExplore.GUI.MVU

/// Renders the views of the GUI, each on its own, from models made up here.
[<TestClass>]
type ViewTests() =
  /// Shows the view in a window, and returns what the given function finds in
  /// the host of the view.
  static let inspect (view: IView) (find: HostControl -> 'T) =
    let host = HostControl()
    host.Update(Some view)
    let window = Window(Width = 400.0, Height = 600.0, Content = host)
    window.Show()
    Dispatcher.UIThread.RunJobs()
    let found = find host
    window.Close()
    found

  /// Returns the texts that the host shows, including those of list items.
  static let texts (host: HostControl) =
    host.GetVisualDescendants()
    |> Seq.choose (function
      | :? TextBlock as block -> Some block.Text
      | _ -> None)
    |> Array.ofSeq

  /// Tells whether the host shows a control of the given type name.
  static let showsControl typeName (host: HostControl) =
    host.GetLogicalDescendants()
    |> Seq.exists (fun control -> control.GetType().Name = typeName)

  /// Returns the messages that the view sends as the given function acts on
  /// the window that shows it.
  static let sentBy (makeView: (Message -> unit) -> IView) act =
    let sent = ResizeArray<Message>()
    Headless.Run(fun () ->
      inspect (makeView sent.Add) (fun host ->
        act host
        Dispatcher.UIThread.RunJobs()))
    List.ofSeq sent

  /// Presses the button with the given tooltip that the host shows.
  static let press tooltip (host: HostControl) =
    let button =
      host.GetVisualDescendants() |> Seq.pick (function
        | :? Button as button when ToolTip.GetTip button = box tooltip ->
          Some button
        | _ ->
          None)
    button.RaiseEvent(RoutedEventArgs Button.ClickEvent)

  [<TestMethod>]
  member _.``The tab strip shows the title of each open tab``() =
    let shown =
      Headless.Run(fun () ->
        let binaryID = BinaryID.Create()
        let tabs = [ Tab.ofLinearView binaryID; Tab.ofHexdump binaryID ]
        let model, paneID = GUIModels.withTabs tabs
        inspect (WorkspaceTabs.view paneID model ignore) texts)
    CollectionAssert.IsSubsetOf([| "Linear View"; "Hexdump" |], shown)

  [<TestMethod>]
  member _.``The hex overview draws its bar in the panel colors``() =
    let model = Model.create Dark []
    let background, hasLayer =
      Headless.Run(fun () ->
        inspect (HexOverview.view model ignore) (fun host ->
          let border = host.Content :?> Border
          let color = (border.Background :?> ISolidColorBrush).Color
          color, showsControl "HexOverviewLayer" host))
    Assert.AreEqual(Color.Parse model.Theme.Panel.Background, background)
    Assert.AreEqual(true, hasLayer)

  [<TestMethod>]
  member _.``Only an expanded section shows its details``() =
    let section = GUIModels.textSection
    let detailsShown expanded =
      let model =
        GUIModels.withBinary (fun binary ->
          { binary with
              Sections = [ section ]
              ExpandedSections =
                if expanded then set [ section.Address ] else Set.empty })
      Headless.Run(fun () -> inspect (SectionList.view model ignore) texts)
      |> Array.contains "Permission"
    let shown = [ detailsShown true; detailsShown false ]
    Assert.AreEqual<bool list>([ true; false ], shown)

  [<TestMethod>]
  member _.``The function list shows each function through its template``() =
    let items = GUIModels.functionItems ()
    Assert.AreNotEqual(0, List.length items)
    let model =
      GUIModels.withBinary (fun binary -> { binary with Functions = items })
    let shown =
      Headless.Run(fun () -> inspect (FunctionList.view model ignore) texts)
    let prefixes = items |> List.map (fun item -> $"{item.Address:X}: ")
    CollectionAssert.IsSubsetOf(Array.ofList prefixes, shown)

  [<TestMethod>]
  member _.``The toolbar has the search box, the CFG kinds and two toggles``() =
    let model = Model.create Dark []
    let counts =
      Headless.Run(fun () ->
        inspect (Toolbar.view model ignore) (fun host ->
          let visuals = host.GetVisualDescendants() |> Array.ofSeq
          let count isKind = visuals |> Array.filter isKind |> Array.length
          let isSearchBox (v: Visual) =
            match v with
            | :? TextBox as box -> box.PlaceholderText = "Search..."
            | _ -> false
          let isToggle (v: Visual) = v :? Primitives.ToggleButton
          [ count isSearchBox
            count (fun v -> v :? ComboBox)
            count isToggle ]))
    Assert.AreEqual<int list>([ 1; 1; 2 ], counts)

  [<TestMethod>]
  member _.``Typing in the search box sends what is typed``() =
    let model = Model.create Dark []
    let sent = ResizeArray<Message>()
    Headless.Run(fun () ->
      inspect (Toolbar.view model sent.Add) (fun host ->
        let box = host.GetVisualDescendants() |> Seq.pick (function
          | :? TextBox as box -> Some box
          | _ -> None)
        box.Text <- "push"))
    let typed =
      sent |> Seq.exists (function
        | SetSearchText(_, "push") -> true
        | _ -> false)
    Assert.AreEqual(true, typed)

  [<TestMethod>]
  member _.``A hexdump tab draws its bytes through its own layers``() =
    let bytes = ReadOnlyMemory(Array.init 64 byte)
    let hexdump = HexdumpState.ofBytes 0UL bytes 8 12.0
    let withHexdump binary = { binary with Hexdump = Some hexdump }
    let model = GUIModels.withBinary withHexdump
    let pane = GUIModels.paneWith (Tab.ofHexdump model.SelectedBinaryID.Value)
    let layers =
      Headless.Run(fun () ->
        inspect (HexContent.view pane model ignore) (fun host ->
          [ showsControl "HexdumpRenderLayer" host
            showsControl "HexdumpInteractionCanvas" host ]))
    Assert.AreEqual<bool list>([ true; true ], layers)

  (* The token context provider serves a loaded CFG only. *)
  [<TestMethod>]
  member _.``A CFG tab says so while its function is not loaded``() =
    let model = GUIModels.withBinary id
    let fnItem = GUIModels.functionItems () |> List.head
    let tab = Tab.ofFunctionItem model.SelectedBinaryID.Value fnItem
    let pane = GUIModels.paneWith tab
    let provider = Unchecked.defaultof<ITokenContextProvider>
    let shown =
      Headless.Run(fun () ->
        inspect (CFGContent.view provider pane model ignore) texts)
    CollectionAssert.Contains(shown, "CFG is not loaded.")

  (* What a view sends as a navigation is what going back returns from. *)
  [<TestMethod>]
  member _.``Picking a function in the list is a navigation``() =
    let items = GUIModels.functionItems ()
    let model =
      GUIModels.withBinary (fun binary -> { binary with Functions = items })
    let sent =
      sentBy (fun send -> FunctionList.view model send) (fun host ->
        let list = host.GetVisualDescendants() |> Seq.pick (function
          | :? ListBox as list -> Some list
          | _ -> None)
        list.SelectedIndex <- 0)
    let opened =
      sent |> List.choose (function
        | Navigate(OpenCFGTab fn) -> Some fn.Address
        | OpenCFGTab _ -> failwith "The list opens it without a navigation."
        | _ -> None)
    Assert.AreEqual<uint64 list>([ items.Head.Address ], opened)

  [<TestMethod>]
  member _.``Pressing another tab is a navigation``() =
    let binaryID = BinaryID.Create()
    let tab = Tab.ofLinearView binaryID
    let model, paneID = GUIModels.withTabs [ tab; Tab.ofHexdump binaryID ]
    let sent =
      sentBy (fun send -> WorkspaceTabs.view paneID model send) (fun host ->
        let window = TopLevel.GetTopLevel host :?> Window
        window.MouseDown(Point(20.0, 10.0), MouseButton.Right))
    let switched =
      sent |> List.exists (function
        | Navigate(SwitchTab(_, tabID)) -> tabID = tab.ID
        | _ -> false)
    Assert.AreEqual<bool>(true, switched)

  [<TestMethod>]
  member _.``The toolbar opens the linear view and the hexdump to go to``() =
    let model = Model.create Dark []
    let sent =
      sentBy (fun send -> Toolbar.view model send) (fun host ->
        press "Open linear view" host
        press "Open hexdump view" host)
    let opened =
      sent |> List.choose (function
        | Navigate OpenLinearViewTab -> Some "linear"
        | Navigate OpenHexdumpTab -> Some "hexdump"
        | _ -> None)
    Assert.AreEqual<string list>([ "linear"; "hexdump" ], opened)
