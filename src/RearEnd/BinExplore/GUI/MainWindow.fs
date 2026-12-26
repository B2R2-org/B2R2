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

namespace B2R2.RearEnd.BinExplore.GUI

open System
open Avalonia.Controls
open Avalonia.Input
open Avalonia.Interactivity
open Avalonia.Platform
open B2R2
open B2R2.BinIR
open B2R2.FrontEnd.BinFile
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.RearEnd.BinExplore
open B2R2.RearEnd.BinExplore.GUI.MVU

type MainWindow<'FnCtx, 'GlCtx>
  public(arbiter: Arbiter<'FnCtx, 'GlCtx>, theme, recent, pending) as this =
  inherit Window()

  let host = HostControl()

  let init () =
    Model.create theme recent
    |> Update.initializeSession arbiter
    |> Update.openOnStart pending

  let rec update (msg: Message) (model: Model) =
    match msg with
    | Message.SelectBinary id ->
      Update.selectBinary arbiter model id
    | SetBinaryListExpanded expanded ->
      Update.setBinaryListExpanded model expanded
    | SetBinaryListHeight height ->
      Update.setBinaryListHeight model height
    | TabMsg(tabID, message) ->
      Update.routeTabMessage update model tabID message
    | OpenBinaries paths ->
      Update.openBinaries arbiter model paths
    | OpenRecentBinary recent ->
      Update.openRecentBinary arbiter model recent
    | RetryBinaryLoad requestID ->
      Update.retryBinaryLoad arbiter model requestID
    | Message.CancelBinaryLoad requestID ->
      Update.cancelBinaryLoad arbiter model requestID
    | DismissBinaryLoad requestID ->
      Update.dismissBinaryLoad model requestID
    | BinaryTargetResolved(requestID, resolution) ->
      Update.binaryTargetResolved arbiter model requestID resolution
    | ChooseSlice(requestID, slice) ->
      Update.chooseSlice arbiter model requestID slice
    | OpenBinaryCompleted(requestID, info) ->
      Update.openBinaryCompleted arbiter model requestID info
    | OpenBinaryFailed(requestID, reason) ->
      Update.openBinaryFailed arbiter model requestID reason
    | LinearAnalysisCompleted(request, doc, state) ->
      Update.linearAnalysisCompleted arbiter model request doc state
    | LinearAnalysisFailed(request, reason) ->
      Update.linearAnalysisFailed model request reason
    | CrossReferencesUpdated(id, state) ->
      Update.crossReferencesUpdated model id state
    | CloseWorkspace ->
      Update.closeWorkspace arbiter model
    | OpenCFGTab fnItem ->
      Update.openCFGTab arbiter model fnItem
    | OpenCFGTabAt(fnItem, addr) ->
      Update.openCFGTabAt arbiter model fnItem addr
    | OpenLinearViewAt addr ->
      Update.openLinearViewAt arbiter model addr
    | Navigate message ->
      Update.navigate update model message
    | GoBack ->
      Update.goBack arbiter model
    | GoForward ->
      Update.goForward arbiter model
    | OpenReferenceList(title, addr) ->
      Update.openReferenceList model title addr
    | SetReferenceFilter text ->
      Update.setReferenceFilter model text
    | SelectReferenceRow index ->
      Update.selectReferenceRow model index
    | CloseReferenceList ->
      Update.closeReferenceList model
    | OpenHexdumpTab ->
      Update.openHexdumpTab arbiter model
    | OpenLinearViewTab ->
      Update.openLinearViewTab arbiter model
    | PinCFGTab fnItem ->
      Update.pinCFGTab arbiter model fnItem
    | FocusPane paneID ->
      Update.focusPane arbiter model paneID
    | CloseTab(paneID, tabID) ->
      Update.closeTab arbiter model paneID tabID
    | SwitchTab(paneID, tabID) ->
      Update.switchTab arbiter model paneID tabID
    | StartTabDrag(paneID, tabID) ->
      Update.startTabDrag model paneID tabID
    | ReorderTab(paneID, draggedTabID, targetTabID) ->
      Update.reorderTab model paneID draggedTabID targetTabID
    | MoveTabToPane(sourcePaneID, targetPaneID, tabID) ->
      Update.moveTabToPane arbiter model sourcePaneID targetPaneID tabID
    | MoveTabRelative(placement, tabID) ->
      Update.moveTabRelative arbiter model placement tabID
    | EndTabDrag ->
      Update.endTabDrag model
    | UpdateViewportSize(paneID, width, height) ->
      Update.updateViewportSize arbiter model paneID width height
    | CFGLoadMsg cfgMsg ->
      Update.updateCFGLoad arbiter model cfgMsg
    | CFGPaneMsg cfgMsg ->
      Update.updateCFG arbiter model cfgMsg
    | LinearPaneMsg msg ->
      Update.updateLinear arbiter model msg
    | HexdumpPaneMsg msg ->
      Update.updateHexdump arbiter model msg
    | SetTopFileOffset offset ->
      Update.setTopFileOffset arbiter model offset
    | RegisterCustomTheme(themeId, theme) ->
      Update.registerCustomTheme model themeId theme
    | SetThemeMode mode ->
      Update.setThemeMode this arbiter model mode
    | UpdateFunctionFilter text ->
      Update.updateFunctionFilter model text
    | SelectWorkspacePanel panel ->
      Update.selectWorkspacePanel model panel
    | ToggleSection address ->
      Update.toggleSection model address
    | SetSearchText(context, text) ->
      Update.setSearchText model context text
    | SelectSearchResult index ->
      Update.selectSearchResult model index
    | GoToSearchResult target ->
      Update.goToSearchResult update model target
    | StepSearch forward ->
      Update.stepSearch update model forward
    | CloseSearch ->
      Update.closeSearch model
    | ClearSearch ->
      Update.clearSearch model
    | SetSyncEnabled enabled ->
      Update.setSyncEnabled arbiter model enabled
    | UpdateStatusMsg msg ->
      Update.updateStatusMsg model msg
    | ClearStatusMsg ->
      Update.clearStatusMsg model
    | UpdateStatusOffsetCtx(sOff, eOff, sects) ->
      Update.updateStatusOffsetCtx model sOff eOff sects
    | ExitApplication ->
      this.Close()
      model, Cmd.none

  /// Makes the window dispatch the messages of the shortcuts that it takes
  /// before any of its controls, whichever has the focus, if any.
  let subscribeShortcuts _ =
    let tunnel = RoutingStrategies.Tunnel
    let subscribe dispatch =
      let onKey = MainView.onShortcutKeyDown dispatch
      let onPress = MainView.onShortcutPointerPressed dispatch
      let keyDown = EventHandler<KeyEventArgs>(fun _ e -> onKey e)
      let pressed = EventHandler<PointerPressedEventArgs>(fun _ e -> onPress e)
      this.AddHandler(InputElement.KeyDownEvent, keyDown, tunnel)
      this.AddHandler(InputElement.PointerPressedEvent, pressed, tunnel)
    [ subscribe ]

  let tokenContextProvider (binaryID: BinaryID) =
    { new ITokenContextProvider with
        member _.GetInstructionInfo addr =
          match arbiter.GetBinaryBrew(binaryID) with
          | Ok brew ->
            let liftingUnit = brew.BinHandle.NewLiftingUnit()
            let ins = liftingUnit.ParseInstruction addr
            let stmts = liftingUnit.LiftInstruction ins
            let facts = LowUIR.StaticValueFacts.ofStmts ins.Address stmts
            let reads = facts.MemReadAddrs |> Array.map (fun a -> $"{a:X}")
            let writes = facts.MemWriteAddrs |> Array.map (fun a -> $"{a:X}")
            let defs =
              facts.RegConstDefs
              |> Array.map (fun (r, v) ->
                let getRegName =
                  brew.BinHandle.RegisterFactory.GetRegisterName r
                getRegName, $"{v.ToValueString():X}")
            {| Stmts = stmts |> Array.map PrettyPrinter.ToString
               ReadAddrs = reads
               WriteAddrs = writes
               ConstDefs = defs
               PCTargets = facts.PCDefs |}
          | Error _ ->
            {| Stmts = [||]
               ReadAddrs = [||]
               WriteAddrs = [||]
               ConstDefs = [||]
               PCTargets = [||] |}

        member _.GetCallers funcAddr =
          match arbiter.GetBinaryBrew(binaryID) with
          | Ok brew -> brew.Functions[funcAddr].Callers |> Seq.toArray
          | Error _ -> [||]

        member _.IsAddressInFunction(fnAddr, queryAddr) =
          match arbiter.GetBinaryBrew(binaryID) with
          | Ok brew ->
            brew.Functions[fnAddr].CFG.Vertices
            |> Array.exists (fun v ->
              not v.VData.Internals.IsAbstract &&
              v.VData.Internals.Range.IsIncluding queryAddr)
          | Error _ ->
            false

        member _.TryGetSectionName addr =
          match arbiter.GetBinaryBrew(binaryID) with
          | Ok brew ->
            BinFileOps.tryFindSectionNameByAddr brew.BinHandle.File addr
            |> Result.toOption
          | Error _ ->
            None }

  do
    base.Title <- "BinExplore"
    let iconUri = Uri "avares://B2R2.RearEnd.BinExplore/Assets/b2r2.ico"
    use iconStream = AssetLoader.Open iconUri
    base.Icon <- WindowIcon iconStream
    base.MinWidth <- 800.0
    base.MinHeight <- 600.0
    let screen = this.Screens.Primary
    if screen <> null then
      base.Width <- float screen.WorkingArea.Width / screen.Scaling * 0.8
      base.Height <- float screen.WorkingArea.Height / screen.Scaling * 0.8
      base.WindowStartupLocation <- WindowStartupLocation.CenterScreen
    else
      ()
    base.Content <- host
    Program.mkProgram init update (MainView.view tokenContextProvider)
    |> Program.withSubscription subscribeShortcuts
    |> Program.withHost host
    |> Program.run
