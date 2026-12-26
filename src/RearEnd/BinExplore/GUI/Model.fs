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
open System.IO
open B2R2
open B2R2.FrontEnd.BinFile
open B2R2.RearEnd.BinExplore

/// Represents the state of the main view.
type Model =
  { /// Analysis and navigation state keyed by binary identity.
    Binaries: Map<BinaryID, BinaryModel>
    /// Opened binaries in their original loading order.
    BinaryOrder: BinaryID list
    /// Whether the opened-binary list is expanded.
    BinaryListExpanded: bool
    /// User-selected list height, or None to size it to its contents.
    BinaryListHeight: float option
    /// Binary currently shown in the navigation panels.
    SelectedBinaryID: BinaryID option
    /// Requested files waiting, loading, or available for retry.
    BinaryLoads: BinaryLoad list
    /// Most recently opened binaries, newest first.
    RecentBinaries: RecentBinary list
    /// Root of the editor pane tree.
    RootPane: Pane
    /// Currently focused leaf pane.
    FocusedPaneID: PaneID option
    /// Tab currently being dragged across panes/tabs, if any.
    DraggingTab: TabDragState option
    /// Registered custom themes.
    CustomThemes: Map<ThemeId, Theme>
    /// Current theme mode.
    ThemeMode: ThemeMode
    /// Current UI theme.
    Theme: Theme
    /// Flag indicating whether the user is currently panning in the CFG view.
    CFGIsPanning: bool
    /// Initial pointer position recorded when the user presses in the CFG view.
    CFGPressedPointer: (float * float) option
    /// Last pointer position used for CFG panning.
    CFGPanPointer: (float * float) option
    /// Spots that CFG tabs are to focus on once their graphs come, keyed by the
    /// ID of each tab.
    CFGFocusRequests: Map<string, CFGSpot>
    /// Press of the pointer that may drag the linear view, if any.
    LinearDrag: LinearDrag option
    /// List of all the references to an address, which a window over the
    /// views shows, if open.
    ReferenceList: ReferenceListState option
    /// Window over the views that goes to what the user types, if open.
    GoTo: GoToState option
    /// Transient status message overriding the selected binary's status.
    StatusMessage: StatusMessage option
    /// State of the search box in the toolbar.
    SearchBox: SearchState }

and TabDragState =
  { SourcePaneID: PaneID
    Tab: Tab }

module Model =
  /// Creates the model of a session that has nothing open yet, in the given
  /// built-in theme, along with the binaries opened recently.
  let create theme recent =
    let themeMode = Builtin theme
    let customThemes = Map.empty
    let rootPane = Pane.createLeaf ()
    { Binaries = Map.empty
      BinaryOrder = []
      BinaryListExpanded = true
      BinaryListHeight = None
      SelectedBinaryID = None
      BinaryLoads = []
      RecentBinaries = recent
      RootPane = rootPane
      FocusedPaneID = Some rootPane.ID
      DraggingTab = None
      CustomThemes = customThemes
      ThemeMode = themeMode
      Theme = Theme.resolve themeMode customThemes
      CFGIsPanning = false
      CFGPressedPointer = None
      CFGPanPointer = None
      CFGFocusRequests = Map.empty
      LinearDrag = None
      ReferenceList = None
      GoTo = None
      StatusMessage = None
      SearchBox = SearchState.empty }

  /// Returns the name of the given slice of a universal binary in brackets,
  /// set apart by a space, or nothing when there is no slice.
  let getSliceTag (slice: FatSlice option) =
    match slice with
    | Some slice -> $" [{slice.ArchName}]"
    | None -> ""

  /// Returns the file name of the given binary, tagged with its slice when it
  /// is one of a universal binary.
  let getBinaryName (info: BinaryInfo) =
    Path.GetFileName info.Target.Path + getSliceTag info.Target.Slice

  let getBinaryLabel id (model: Model) =
    match Map.tryFind id model.Binaries with
    | Some binary ->
      let path = binary.Info.Target.Path
      let name = getBinaryName binary.Info
      let duplicated =
        model.Binaries |> Map.exists (fun otherID other ->
          let otherName = getBinaryName other.Info
          otherID <> id
          && StringComparer.OrdinalIgnoreCase.Equals(otherName, name))
      if duplicated then $"{name} - {Path.GetDirectoryName path}"
      else name
    | None ->
      ""

  let tryGetSelectedBinary (model: Model) =
    model.SelectedBinaryID
    |> Option.bind (fun id -> Map.tryFind id model.Binaries)

  let getSelectedValue fallback project model =
    tryGetSelectedBinary model
    |> Option.map project
    |> Option.defaultValue fallback

  let mapBinary id update (model: Model) =
    match Map.tryFind id model.Binaries with
    | Some binary ->
      { model with Binaries = Map.add id (update binary) model.Binaries }
    | None ->
      model

  let mapSelectedBinary update model =
    match model.SelectedBinaryID with
    | Some id -> mapBinary id update model
    | None -> model

  let rec tryFindFirstLeaf = function
    | Leaf(paneID, paneState) ->
      Some(paneID, paneState)
    | Split(_, _, first, second) ->
      match tryFindFirstLeaf first with
      | Some _ as found -> found
      | None -> tryFindFirstLeaf second

  let getDefaultPaneID model =
    match tryFindFirstLeaf model.RootPane with
    | Some(paneID, _) -> paneID
    | None -> model.RootPane.ID

  let getFocusedPaneID model =
    match model.FocusedPaneID with
    | Some paneID -> paneID
    | None -> getDefaultPaneID model

  let tryGetFocusedPane model =
    match model.FocusedPaneID with
    | Some paneID -> Pane.tryFindLeaf paneID model.RootPane
    | None -> None

  let getFocusedPaneOrDefault model =
    match tryGetFocusedPane model with
    | Some pane ->
      pane
    | None ->
      match tryFindFirstLeaf model.RootPane with
      | Some(_, pane) -> pane
      | None -> failwith "No leaf pane exists in the model."

  let tryGetFocusedActiveTab model =
    tryGetFocusedPane model
    |> Option.bind (fun pane -> pane.ActiveTab)

  let forPane paneID model =
    let model = { model with FocusedPaneID = Some paneID }
    match tryGetFocusedActiveTab model with
    | Some tab -> { model with SelectedBinaryID = Some tab.BinaryID }
    | None -> model

  let restoreContext original updated =
    { updated with
        FocusedPaneID = original.FocusedPaneID
        SelectedBinaryID = original.SelectedBinaryID }

  let followFocusedTab model =
    match tryGetFocusedActiveTab model with
    | Some tab ->
      { model with SelectedBinaryID = Some tab.BinaryID }
      |> mapBinary tab.BinaryID (fun binary ->
        { binary with LastActiveTabID = Some tab.ID })
    | None ->
      model

  let rec private mapPaneState paneID fn = function
    | Leaf(id, paneState) when id = paneID ->
      Leaf(id, fn paneState)
    | Leaf _ as leaf ->
      leaf
    | Split(id, axis, fst, snd) ->
      Split(id, axis, mapPaneState paneID fn fst, mapPaneState paneID fn snd)

  let mapPaneByID paneID fn model =
    { model with RootPane = mapPaneState paneID fn model.RootPane }

  let mapFocusedPane fn model =
    let paneID = getFocusedPaneID model
    mapPaneByID paneID fn { model with FocusedPaneID = Some paneID }

  let getVisibleTabsFromPane pane =
    match pane.PreviewTab with
    | Some preview -> preview :: pane.OpenTabs
    | None -> pane.OpenTabs

  let tryFindVisibleTab model tabID =
    match tryGetFocusedPane model with
    | Some pane ->
      getVisibleTabsFromPane pane
      |> List.tryFind (fun tab -> tab.ID = tabID)
    | None ->
      None

  let tryFindTabWhere predicate model =
    let rec findAllPane = function
      | Leaf(paneID, paneState) ->
        match paneState.PreviewTab with
        | Some preview when predicate preview ->
          Some(paneID, paneState, preview, true)
        | _ ->
          paneState.OpenTabs
          |> List.tryFind predicate
          |> Option.map (fun tab -> paneID, paneState, tab, false)
      | Split(_, _, first, second) ->
        match findAllPane first with
        | Some result -> Some result
        | None -> findAllPane second
    findAllPane model.RootPane

  let tryFindTab model tabID =
    tryFindTabWhere (fun tab -> tab.ID = tabID) model

  let tryFindBinaryTab binaryID predicate model =
    tryFindTabWhere (fun tab -> tab.BinaryID = binaryID && predicate tab) model

  let tryFindSelectedBinaryTab predicate model =
    model.SelectedBinaryID
    |> Option.bind (fun id -> tryFindBinaryTab id predicate model)

type Model with
  member this.SelectedBinary = Model.tryGetSelectedBinary this

  member this.LoadedBinary =
    this.SelectedBinary |> Option.map (fun binary -> binary.Info.Target.Path)

  member this.Functions =
    Model.getSelectedValue [] (fun binary -> binary.Functions) this

  member this.FunctionsByAddress =
    Model.getSelectedValue Map.empty (fun b -> b.FunctionsByAddress) this

  member this.FunctionNames =
    Model.getSelectedValue Map.empty (fun b -> b.FunctionNames) this

  member this.FunctionFilter =
    Model.getSelectedValue "" (fun binary -> binary.FunctionFilter) this

  member this.Sections =
    Model.getSelectedValue [] (fun binary -> binary.Sections) this

  member this.ExpandedSections =
    Model.getSelectedValue Set.empty (fun b -> b.ExpandedSections) this

  member this.ImportList =
    Model.getSelectedValue ImportListState.empty (fun b -> b.ImportList) this

  member this.WorkspacePanel =
    Model.getSelectedValue FunctionPanel (fun b -> b.WorkspacePanel) this

  member this.LinearDocument =
    Model.getSelectedValue None (fun binary -> binary.LinearDocument) this

  member this.LinearViewState =
    Model.getSelectedValue None (fun binary -> binary.LinearViewState) this

  member this.SyncEnabled =
    Model.getSelectedValue true (fun binary -> binary.SyncEnabled) this

  member this.Hexdump =
    Model.getSelectedValue None (fun binary -> binary.Hexdump) this

  member this.OffsetSnapshot =
    Model.getSelectedValue OffsetSnapshot.empty (fun b -> b.OffsetSnapshot) this

  member this.CrossReferences =
    let notStarted = CrossReferenceState.NotStarted
    Model.getSelectedValue notStarted (fun b -> b.CrossReferences) this

  member this.History =
    let empty = NavigationHistory.empty
    Model.getSelectedValue empty (fun binary -> binary.History) this

  member this.StatusBarState =
    match this.StatusMessage with
    | Some status ->
      MessageOnly status.Message
    | None ->
      match this.SelectedBinary with
      | Some { LinearError = Some reason } -> MessageOnly reason
      | Some binary -> binary.StatusBarState
      | None -> EmptyStatus

  member this.ActiveTab = (Model.getFocusedPaneOrDefault this).ActiveTab

  member this.OpenTabs = (Model.getFocusedPaneOrDefault this).OpenTabs

  member this.PreviewTab = (Model.getFocusedPaneOrDefault this).PreviewTab

  member this.ContentViewportSize =
    (Model.getFocusedPaneOrDefault this).ContentViewportSize
