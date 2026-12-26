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
open B2R2
open B2R2.RearEnd.BinExplore
open B2R2.RearEnd.BinExplore.GUI

/// Checks that whatever takes the views elsewhere leaves a place to go back
/// to, and that going back and forward shows each place as it was.
[<TestClass>]
type NavigationTests() =
  /// Handles the messages that the tests send as the main window does.
  static let rec update arbiter msg model =
    match msg with
    | Navigate msg ->
      Update.navigate (update arbiter) model msg
    | GoBack ->
      Update.goBack arbiter model
    | GoForward ->
      Update.goForward arbiter model
    | OpenCFGTab fn ->
      Update.openCFGTab arbiter model fn
    | OpenCFGTabAt(fn, addr) ->
      Update.openCFGTabAt arbiter model fn addr
    | OpenLinearViewAt addr ->
      Update.openLinearViewAt arbiter model addr
    | OpenHexdumpTab ->
      Update.openHexdumpTab arbiter model
    | SwitchTab(paneID, tabID) ->
      Update.switchTab arbiter model paneID tabID
    | CFGPaneMsg msg ->
      Update.updateCFG arbiter model msg
    | HexdumpPaneMsg msg ->
      Update.updateHexdump arbiter model msg
    | GoToSearchResult target ->
      Update.goToSearchResult (update arbiter) model target
    | StepSearch forward ->
      Update.stepSearch (update arbiter) model forward
    | SetSearchText(context, text) ->
      Update.setSearchText model context text
    | _ ->
      failwith $"The tests do not send {msg}."

  static let send arbiter model msg = update arbiter msg model |> fst

  /// Completes the load of the CFG that the active tab waits for, if any.
  static let finishLoad arbiter (model: Model) =
    match model.ActiveTab with
    | Some { ID = tabID; Content = CFGContent(fn, Loading analysis) } ->
      let source = (arbiter: Arbiter<_, _>).ForBinary analysis.BinaryID
      let request =
        { Analysis = analysis
          TabID = tabID
          Address = fn.Address
          Kind = CFGKind.Disasm }
      match API.getDisasmCFG source fn.Address 7.0 14.0 with
      | Ok cfg -> Update.loadCFGCompleted arbiter model request cfg |> fst
      | Error reason -> failwith reason
    | _ ->
      model

  /// Sends the given message, and waits for the CFG that it opens, if any.
  static let sendAndLoad arbiter model msg =
    send arbiter model msg |> finishLoad arbiter

  static let functionAt addr (model: Model) =
    model.FunctionsByAddress |> Map.find addr

  /// Tells what the active tab shows: its title, and where its view is.
  static let shown (model: Model) =
    match model.ActiveTab with
    | Some { Title = title; Content = LinearContent } ->
      let state = model.LinearViewState.Value
      title, $"{state.ScrollOffsetY} {state.TokenSelection}"
    | Some { Title = title; Content = HexContent } ->
      let hexdump = model.Hexdump.Value
      let marked = hexdump.HighlightSpans |> List.map (fun span -> span.Start)
      title, $"{hexdump.View.ScrollRow} {hexdump.Selection} {marked}"
    | Some { Title = title; Content = CFGContent(_, Loaded loaded) } ->
      let view = loaded.ViewState
      let selected =
        view.SelectedToken
        |> Option.bind (fun token -> token.Range)
        |> Option.map (fun range -> range.Min)
      title, $"{round view.PanX} {round view.PanY} {selected}"
    | Some { Title = title } ->
      title, "not loaded"
    | None ->
      "", ""

  /// Sends the given messages to a model that has an image open, one after
  /// another, and returns what is shown at first and after each of them.
  static let trace makeMessages =
    let arbiter, model = GUIModels.withImage ()
    Headless.Run(fun () ->
      let states =
        makeMessages model |> List.scan (sendAndLoad arbiter) model
      states |> List.map shown)

  static let searchFor text model =
    SetSearchText(SearchContext.ofModel model, text)

  [<TestMethod>]
  member _.``Going back from a function returns to the linear view``() =
    let states =
      trace (fun model ->
        [ OpenLinearViewAt 0x100UL
          Navigate(OpenCFGTab(functionAt 0x10UL model))
          GoBack
          GoForward ])
    Assert.AreNotEqual<string * string>(states[1], states[2])
    Assert.AreEqual<string * string>(states[1], states[3])
    Assert.AreEqual<string>(fst states[2], fst states[4])

  [<TestMethod>]
  member _.``Going back in the hexdump shows the bytes left``() =
    let states =
      trace (fun _ ->
        [ OpenHexdumpTab
          HexdumpPaneMsg(JumpToRange(0x200L, 4L))
          HexdumpPaneMsg(StartSelection 0x210L)
          HexdumpPaneMsg(UpdateSelection 0x213L)
          HexdumpPaneMsg EndSelection
          Navigate(HexdumpPaneMsg(JumpToRange(0x800L, 2L)))
          GoBack
          GoForward ])
    Assert.AreNotEqual<string * string>(states[5], states[6])
    Assert.AreEqual<string * string>(states[5], states[7])
    Assert.AreEqual<string * string>(states[6], states[8])

  [<TestMethod>]
  member _.``Going back returns to the hexdump from another view``() =
    let states =
      trace (fun model ->
        [ OpenHexdumpTab
          HexdumpPaneMsg(JumpToRange(0x200L, 4L))
          Navigate(OpenCFGTab(functionAt 0UL model))
          GoBack ])
    Assert.AreEqual<string * string>(states[2], states[4])

  [<TestMethod>]
  member _.``Going to a search result leaves a place to go back to``() =
    let arbiter, model = GUIModels.withImage ()
    let start, results, returned =
      Headless.Run(fun () ->
        let start = send arbiter model (OpenLinearViewAt 0x100UL)
        let typed = send arbiter start (searchFor "pop" start)
        let picked =
          typed.SearchBox.Results
          |> Array.last
          |> fun result -> send arbiter typed (GoToSearchResult result.Target)
        let stepped = send arbiter picked (StepSearch false)
        let back = send arbiter stepped GoBack
        let backAgain = send arbiter back GoBack
        shown start, [ shown picked; shown back ], shown backAgain)
    Assert.AreNotEqual<string * string>(start, results[0])
    Assert.AreEqual<string * string>(results[0], results[1])
    Assert.AreEqual<string * string>(start, returned)

  [<TestMethod>]
  member _.``Going back within a CFG returns to where it was panned``() =
    let arbiter, model = GUIModels.withImage ()
    let before, after, returned =
      Headless.Run(fun () ->
        let fn = functionAt 0UL model
        let opened = sendAndLoad arbiter model (OpenCFGTab fn)
        let typed = send arbiter opened (searchFor "ret" opened)
        let target = typed.SearchBox.Results[0].Target
        let picked = send arbiter typed (GoToSearchResult target)
        let back = send arbiter picked GoBack
        shown opened, shown picked, shown back)
    Assert.AreNotEqual<string * string>(before, after)
    Assert.AreEqual<string * string>(before, returned)

  (* A tab of the preview is taken by the next function, so going back to it
     loads its CFG again, which must not lose where its view was. *)
  [<TestMethod>]
  member _.``A CFG that loads again shows where its view was``() =
    let states =
      trace (fun model ->
        [ OpenCFGTab(functionAt 0UL model)
          CFGPaneMsg(JumpPan(0.0, 40.0))
          Navigate(OpenCFGTab(functionAt 0x10UL model))
          GoBack ])
    Assert.AreNotEqual<string * string>(states[1], states[2])
    Assert.AreEqual<string * string>(states[2], states[4])

  [<TestMethod>]
  member _.``Passing by a CFG before it loads keeps its place``() =
    let arbiter, model = GUIModels.withImage ()
    let landed, returned =
      Headless.Run(fun () ->
        let f, g = functionAt 0UL model, functionAt 0x10UL model
        let atF = sendAndLoad arbiter model (Navigate(OpenCFGTabAt(f, 9UL)))
        let atG = sendAndLoad arbiter atF (Navigate(OpenCFGTab g))
        (* Neither CFG that these pass by has the time to load. *)
        let passed = List.fold (send arbiter) atG [ GoBack; GoBack ]
        let returned = sendAndLoad arbiter passed GoForward
        shown atF, shown returned)
    Assert.AreEqual<string * string>(landed, returned)

  [<TestMethod>]
  member _.``Going back returns to a linear view that has yet to come``() =
    let arbiter, model = GUIModels.withImage ()
    let request = AnalysisRequest.create model.SelectedBinaryID.Value
    let awaitLinearView binary =
      { binary with
          LinearDocument = None
          LinearViewState = None
          LinearRequest = Some request }
    let model = Model.mapSelectedBinary awaitLinearView model
    let returned =
      Headless.Run(fun () ->
        let toF = Navigate(OpenCFGTab(functionAt 0UL model))
        send arbiter (sendAndLoad arbiter model toF) GoBack)
    Assert.AreEqual<bool>(true, Tab.isLinearView returned.ActiveTab.Value)

  [<TestMethod>]
  member _.``Going nowhere leaves no place to go back to``() =
    let arbiter, model = GUIModels.withImage ()
    let history =
      Headless.Run(fun () ->
        let fn = functionAt 0UL model
        let opened = sendAndLoad arbiter model (OpenCFGTab fn)
        (send arbiter opened (Navigate(OpenCFGTab fn))).History)
    Assert.AreEqual<NavigationHistory>(NavigationHistory.empty, history)

  [<TestMethod>]
  member _.``A tab of another binary takes no place of this one``() =
    let arbiter, model = GUIModels.withImage ()
    let other =
      BinaryModel.init
        { BinaryID = BinaryID.Create()
          Target = { Path = "other"; Slice = None } }
    let otherID = other.Info.BinaryID
    let tab = Tab.ofLinearView otherID
    let paneID = model.RootPane.ID
    let addTab pane = { pane with OpenTabs = pane.OpenTabs @ [ tab ] }
    let model =
      { Model.mapPaneByID paneID addTab model with
          Binaries = Map.add otherID other model.Binaries }
    let switched =
      Headless.Run(fun () ->
        send arbiter model (Navigate(SwitchTab(paneID, tab.ID))))
    let histories =
      switched.Binaries |> Map.toList |> List.map (fun (_, b) -> b.History)
    let expected = [ NavigationHistory.empty; NavigationHistory.empty ]
    Assert.AreEqual<BinaryID option>(Some otherID, switched.SelectedBinaryID)
    Assert.AreEqual<NavigationHistory list>(expected, histories)
