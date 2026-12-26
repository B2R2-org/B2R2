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

module B2R2.RearEnd.BinExplore.GUI.Toolbar

open System
open Avalonia
open Avalonia.Controls
open Avalonia.Controls.Documents
open Avalonia.Controls.Primitives
open Avalonia.Controls.Primitives.PopupPositioning
open Avalonia.Input
open Avalonia.Layout
open Avalonia.Media
open Avalonia.VisualTree
open B2R2.RearEnd.BinExplore
open B2R2.RearEnd.BinExplore.GUI.MVU
open B2R2.RearEnd.BinExplore.GUI.MVU.DSL

let [<Literal>] private ToolbarHeight = 32.0

let private mkIcon (img: IImage) size =
  Image.create [
    Image.source img
    Image.width size
    Image.height size
    Image.stretch Stretch.Uniform
    Image.verticalAlignment VerticalAlignment.Center
    Image.horizontalAlignment HorizontalAlignment.Center
  ]

/// The search box component of the toolbar.
module internal SearchBox = begin

  let [<Literal>] SearchWidth = 240.0
  let [<Literal>] SearchItemHeight = 28.0

  let mutable private searchInput: TextBox option = None

  let mutable private resultList: ScrollViewer option = None

  let focus () =
    match searchInput with
    | Some tb ->
      tb.Focus() |> ignore
      tb.SelectAll()
    | None ->
      ()

  let scrollToItem idx =
    match resultList with
    | Some sv when sv.Viewport.Height > 0.0 ->
      let itemTop = float idx * SearchItemHeight
      let itemBottom = itemTop + SearchItemHeight
      let viewTop = sv.Offset.Y
      let viewBottom = viewTop + sv.Viewport.Height
      if itemTop < viewTop then
        sv.Offset <- Vector(0.0, itemTop)
      elif itemBottom > viewBottom then
        sv.Offset <- Vector(0.0, itemBottom - sv.Viewport.Height)
      else
        ()
    | _ ->
      ()

  let onSearchItemSelect dispatch target _evt =
    dispatch (GoToSearchResult target)

  let onSearchTextChanged context dispatch (txt: string) =
    dispatch (SetSearchText(context, txt))

  let clearSearch model dispatch =
    dispatch ClearSearch
    match Model.tryGetFocusedActiveTab model with
    | Some { Content = HexContent } ->
      dispatch (HexdumpPaneMsg(SetHighlightSpans []))
      dispatch (HexdumpPaneMsg(SetSelection None))
    | _ ->
      ()

  let onSearchKeyDown model dispatch search (results: SearchResult[]) e =
    let count = Array.length results
    match (e: KeyEventArgs).Key with
    | Key.Escape ->
      clearSearch model dispatch
    | Key.Down when count > 0 ->
      let newIdx = min (search.SelectedIndex + 1) (count - 1)
      dispatch (SelectSearchResult newIdx)
      scrollToItem newIdx
      e.Handled <- true
    | Key.Up when count > 0 ->
      let newIdx = max (search.SelectedIndex - 1) -1
      dispatch (SelectSearchResult newIdx)
      if newIdx >= 0 then scrollToItem newIdx else ()
      e.Handled <- true
    | Key.Enter when search.SelectedIndex >= 0 ->
      let result = results[search.SelectedIndex]
      onSearchItemSelect dispatch result.Target null
      e.Handled <- true
    | Key.Enter ->
      let forward = not (e.KeyModifiers.HasFlag KeyModifiers.Shift)
      dispatch (StepSearch forward)
      e.Handled <- true
    | _ ->
      ()

  let searchInputView model dispatch context search (results: _[]) =
    let hasSearchText = not (String.IsNullOrEmpty search.Query)
    TextBox.create [
      TextBox.width SearchWidth
      TextBox.height ToolbarHeight
      TextBox.text search.Query
      TextBox.fontSize model.Theme.Font.Scale.Small
      TextBox.placeHolderText "Search..."
      TextBox.verticalContentAlignment VerticalAlignment.Center
      TextBox.background model.Theme.Toolbar.ControlBackground
      TextBox.foreground model.Theme.Toolbar.ControlForeground
      TextBox.borderBrush model.Theme.Toolbar.ControlBorder
      TextBox.borderThickness (1.0, 1.0, 1.0, 1.0)
      TextBox.cornerRadius (CornerRadius(4.0, 0.0, 0.0, 4.0))
      TextBox.padding (
        if hasSearchText then Thickness(6.0, 0.0, 54.0, 0.0)
        else Thickness(6.0, 0.0, 28.0, 0.0)
      )
      TextBox.onTextChanged (onSearchTextChanged context dispatch)
      Tunnel.OnKeyDown(onSearchKeyDown model dispatch search results)
    ]
    |> View.withOutlet (fun tb -> searchInput <- Some tb)
    :> IView

  let searchClearView model dispatch =
    Button.create [
      Button.width 26.0
      Button.height (ToolbarHeight - 4.0)
      Button.focusable false
      Button.background model.Theme.Common.Transparent
      Button.borderBrush model.Theme.Common.Transparent
      Button.borderThickness 0.0
      Button.padding 0.0
      Tunnel.OnPointerPressed(fun args ->
        clearSearch model dispatch
        args.Handled <- true)
      Button.content (
        TextBlock.create [
          TextBlock.text "x"
          TextBlock.foreground model.Theme.Search.ClearForeground
          TextBlock.fontSize model.Theme.Font.Scale.Medium
          TextBlock.fontWeight FontWeight.Bold
          TextBlock.verticalAlignment VerticalAlignment.Center
          TextBlock.horizontalAlignment HorizontalAlignment.Center
        ]
      )
      Button.onClick (fun _ -> clearSearch model dispatch)
    ]

  let searchIconView model =
    Button.create [
      Button.width 26.0
      Button.height (ToolbarHeight - 4.0)
      Button.isHitTestVisible false
      Button.focusable false
      Button.horizontalAlignment HorizontalAlignment.Right
      Button.background model.Theme.Toolbar.ControlBackground
      Button.borderBrush model.Theme.Toolbar.ControlBorder
      Button.borderThickness (1.0, 1.0, 1.0, 1.0)
      Button.padding (4.0, 0.0)
      Button.margin (0.0, 0.0, 2.0, 0.0)
      Button.content (mkIcon (IconAssets.searchIcon model) 14.0)
    ]

  let searchAdornmentView model dispatch search =
    let hasSearchText = not (String.IsNullOrEmpty search.Query)
    StackPanel.create [
      StackPanel.orientation Orientation.Horizontal
      StackPanel.horizontalAlignment HorizontalAlignment.Right
      StackPanel.children [
        if hasSearchText then yield searchClearView model dispatch
        else ()
        yield searchIconView model
      ]
    ]

  let searchResultColor model isMatch =
    if isMatch then model.Theme.Text.Highlight
    else model.Theme.Search.Foreground

  let searchResultFontWeight isMatch =
    if isMatch then FontWeight.Bold else FontWeight.Regular

  let searchResultInlines model query result =
    let inlines = InlineCollection()
    for isMatch, segment in StringUtils.splitByMatch query result do
      let brush = Brush.Parse(searchResultColor model isMatch)
      let weight = searchResultFontWeight isMatch
      inlines.Add(Run(segment, Foreground = brush, FontWeight = weight))
    AttrBuilder<TextBlock>.CreateProperty<InlineCollection>(
      TextBlock.InlinesProperty,
      inlines,
      ValueNone
    )

  let searchResultItemView model query result expanded =
    TextBlock.create [
      TextBlock.fontFamily model.Theme.Font.Monospace.FontFamily
      TextBlock.fontSize model.Theme.Font.Monospace.FontSize
      TextBlock.verticalAlignment VerticalAlignment.Center
      searchResultInlines model query result
      if expanded then TextBlock.textWrapping TextWrapping.Wrap
      else TextBlock.textTrimming TextTrimming.CharacterEllipsis
    ]

  /// Opens the popup while the pointer is over the row it sits in, the nearest
  /// Grid above it. The row is found once the popup is in the visual tree, as
  /// a binding that named it by type would need reflection.
  let bindSearchResultHover (popup: Popup) =
    let hover = ref (null: IDisposable)
    popup.PlacementAnchor <- PopupAnchor.TopLeft
    popup.PlacementGravity <- PopupGravity.BottomRight
    popup.TakesFocusFromNativeControl <- false
    popup.AttachedToVisualTree.Add(fun _ ->
      match popup.FindAncestorOfType<Grid>() with
      | null ->
        ()
      | row ->
        let isOver = row.GetObservable InputElement.IsPointerOverProperty
        hover.Value <- popup.Bind(Popup.IsOpenProperty, isOver))
    popup.DetachedFromVisualTree.Add(fun _ ->
      if isNull hover.Value then () else hover.Value.Dispose())

  let searchResultPreview model query result (background: string) =
    Popup.create [
      Popup.placement PlacementMode.AnchorAndGravity
      Popup.minWidth SearchWidth
      Popup.maxWidth 560.0
      Popup.isHitTestVisible false
      Popup.child (
        Border.create [
          Border.minHeight SearchItemHeight
          Border.background background
          Border.padding (8.0, 0.0, 8.0, 0.0)
          Border.child (searchResultItemView model query result true)
        ]
      )
    ]
    |> View.withOutlet bindSearchResultHover

  let searchResultBgColor model i selectedIdx =
    if i = selectedIdx then model.Theme.Search.SelectedBackground
    else model.Theme.Search.Background

  let searchResultRows model dispatch search (results: SearchResult[]) =
    let selectedIdx = search.SelectedIndex
    let query = search.Query
    results
    |> Array.toList
    |> List.mapi (fun i result ->
      let background = searchResultBgColor model i selectedIdx
      let content = searchResultItemView model query result.Label false
      Grid.create [
        Grid.children [
          Button.create [
            Button.height SearchItemHeight
            Button.verticalContentAlignment VerticalAlignment.Center
            Button.horizontalContentAlignment HorizontalAlignment.Stretch
            Button.background background
            Button.foreground model.Theme.Search.Foreground
            Button.borderThickness 0.0
            Button.horizontalAlignment HorizontalAlignment.Stretch
            Button.content content
            Button.onClick (onSearchItemSelect dispatch result.Target)
          ]
          searchResultPreview model query result.Label background
        ]
      ] :> IView)

  let searchResultListView model dispatch search results =
    ScrollViewer.create [
      ScrollViewer.maxHeight 300.0
      ScrollViewer.horizontalScrollBarVisibility ScrollBarVisibility.Disabled
      ScrollViewer.content (
        StackPanel.create [
          StackPanel.background model.Theme.Search.Background
          StackPanel.children (
            searchResultRows model dispatch search results
          )
        ]
      )
    ] |> View.withOutlet (fun sv -> resultList <- Some sv)

  let searchResultView model dispatch search (results: _[]) =
    Popup.create [
      Popup.isOpen (search.IsOpen && results.Length > 0)
      Popup.placement PlacementMode.Bottom
      Popup.verticalOffset 4.0
      Popup.width SearchWidth
      Popup.isLightDismissEnabled false
      Popup.onClosed (fun _ -> dispatch CloseSearch)
      Popup.child (searchResultListView model dispatch search results)
    ]

  let view (model: Model) dispatch =
    let context = SearchContext.ofModel model
    let state = SearchContext.getSearch model
    let results = state.Results
    Grid.create [
      Grid.width SearchWidth
      Grid.height ToolbarHeight
      Grid.children [
        searchInputView model dispatch context state results
        searchAdornmentView model dispatch state
        searchResultView model dispatch state results
      ]
    ]
    |> View.withKey $"search-view-{context}"

end

/// Makes a button of the toolbar with the given icon, which works only when
/// enabled.
let private actionButton model icon (tooltip: string) isEnabled onClick =
  Button.create [
    InputElement.isEnabled isEnabled
    Button.width 26.0
    Button.height ToolbarHeight
    Button.padding (4.0, 0.0)
    Button.background model.Theme.Toolbar.ControlBackground
    Button.foreground model.Theme.Toolbar.ControlForeground
    Button.borderBrush model.Theme.Toolbar.ControlBorder
    Button.borderThickness 1.0
    Button.cornerRadius 4.0
    Button.content (mkIcon icon 20.0)
    Button.onClick onClick
    ToolTip.tip tooltip
  ]

/// The buttons that go back and forward through the places that the user left,
/// each with its icon dimmed when there is nowhere to go.
module private HistoryButtons = begin

  let historyButton model icon tooltip isEnabled message dispatch =
    actionButton model icon tooltip isEnabled (fun _ -> dispatch message)

  let back (model: Model) dispatch =
    let isEnabled = not model.History.Back.IsEmpty
    let icon = IconAssets.backIcon model isEnabled
    historyButton model icon "Go back (Alt+Left)" isEnabled GoBack dispatch

  let forward (model: Model) dispatch =
    let isEnabled = not model.History.Forward.IsEmpty
    let icon = IconAssets.forwardIcon model isEnabled
    let tooltip = "Go forward (Alt+Right)"
    historyButton model icon tooltip isEnabled GoForward dispatch

end

/// The buttons that go to the previous and the next match of the search, each
/// with its icon dimmed when the search box holds no text.
module private MatchButtons = begin

  let hasQuery model =
    let search = SearchContext.getSearch model
    not (String.IsNullOrWhiteSpace search.Query)

  let previous (model: Model) dispatch =
    let isEnabled = hasQuery model
    let icon = IconAssets.previousMatchIcon model isEnabled
    let onClick _ = dispatch (StepSearch false)
    actionButton model icon "Previous match (Shift+F3)" isEnabled onClick

  let next (model: Model) dispatch =
    let isEnabled = hasQuery model
    let icon = IconAssets.nextMatchIcon model isEnabled
    let onClick _ = dispatch (StepSearch true)
    actionButton model icon "Next match (F3)" isEnabled onClick

end

module private ViewTabActions = begin

  let linearView model dispatch =
    actionButton
      model
      (IconAssets.linearIcon model)
      "Open linear view"
      true
      (fun _ -> dispatch (Navigate OpenLinearViewTab))

  let hexdumpView model dispatch =
    actionButton
      model
      (IconAssets.binaryIcon model)
      "Open hexdump view"
      true
      (fun _ -> dispatch (Navigate OpenHexdumpTab))

end

module private CFGKindSelect = begin

  let getState model =
    match Model.tryGetFocusedActiveTab model with
    | Some { Content = CFGContent(_, Loaded { ViewState = view }) } ->
      view.CFGKind, true
    | _ ->
      CFGKind.Disasm, false

  let onGraphKindChanged dispatch (args: obj) =
    match args with
    | :? CFGKind as newKind -> dispatch (CFGPaneMsg(ChangeKind newKind))
    | _ -> ()

  let itemTemplate model =
    DataTemplateView.create (fun (txt: string) ->
      TextBlock.create [
        TextBlock.text txt
        TextBlock.foreground model.Theme.Toolbar.ControlForeground
        TextBlock.fontFamily model.Theme.Font.Monospace.FontFamily
        TextBlock.fontSize model.Theme.Font.Scale.Small
        TextBlock.padding (4.0, 2.0)
      ]
    )

  let view model dispatch =
    let currentCFGKind, isEnabled = getState model
    ComboBox.create [
      ComboBox.width 100.0
      ComboBox.height ToolbarHeight
      ComboBox.maxHeight 200.0
      ComboBox.background model.Theme.Toolbar.ControlBackground
      ComboBox.foreground model.Theme.Toolbar.ControlForeground
      ComboBox.borderBrush model.Theme.Toolbar.ControlBorder
      ComboBox.borderThickness 1.0
      ComboBox.dataItems [ CFGKind.Disasm; CFGKind.LowUIR; CFGKind.SSA ]
      ComboBox.selectedItem (box currentCFGKind)
      ComboBox.isEnabled isEnabled
      ComboBox.onSelectedItemChanged (onGraphKindChanged dispatch)
      ItemsControl.itemTemplate (itemTemplate model)
    ]

end

let private isChecked (e: Interactivity.RoutedEventArgs) =
  match e.Source with
  | :? ToggleButton as button -> button.IsChecked.GetValueOrDefault()
  | _ -> false

module private MinimapToggle = begin

  let getState model =
    match Model.tryGetFocusedActiveTab model with
    | Some { ID = id; Content = CFGContent(_, Loaded { ViewState = view }) } ->
      true, view.ShowMinimap, id
    | _ ->
      false, false, "none"

  let background model isActive =
    if isActive then model.Theme.Toolbar.ActiveControlBackground
    else model.Theme.Toolbar.ControlBackground

  let onToggled dispatch tabKey e =
    dispatch (CFGPaneMsg(ToggleMinimap(tabKey, isChecked e)))

  let view model dispatch =
    let isEnabled, isActive, tabKey = getState model
    ToggleButton.create
      [ ToggleButton.width 26.0
        ToggleButton.height ToolbarHeight
        ToggleButton.padding (4.0, 0.0)
        ToggleButton.isChecked isActive
        ToggleButton.isEnabled isEnabled
        ToggleButton.background (background model isActive)
        ToggleButton.foreground model.Theme.Toolbar.ControlForeground
        ToggleButton.borderBrush model.Theme.Toolbar.ControlBorder
        ToggleButton.borderThickness 1.0
        ToggleButton.cornerRadius 4.0
        ToggleButton.onIsCheckedChanged (onToggled dispatch tabKey)
        ToggleButton.content (mkIcon (IconAssets.mapIcon model) 20.0) ]

end

module private SyncToggle = begin

  let view model dispatch =
    let isEnabled = Model.tryGetFocusedActiveTab model |> Option.isSome
    ToggleButton.create
      [ ToggleButton.width 26.0
        ToggleButton.height ToolbarHeight
        ToggleButton.padding (4.0, 0.0)
        ToggleButton.isChecked model.SyncEnabled
        ToggleButton.isEnabled isEnabled
        ToggleButton.background model.Theme.Toolbar.ControlBackground
        ToggleButton.foreground model.Theme.Toolbar.ControlForeground
        ToggleButton.borderBrush model.Theme.Toolbar.ControlBorder
        ToggleButton.borderThickness 1.0
        ToggleButton.cornerRadius 4.0
        ToggleButton.onIsCheckedChanged (fun e ->
          dispatch (SetSyncEnabled(isChecked e)))
        ToggleButton.content (mkIcon (IconAssets.syncIcon model) 20.0) ]

end

let private verticalSeparator model =
  Separator.create [
    Separator.width 1.0
    Separator.height (ToolbarHeight - 6.0)
    Separator.margin (4.0, 3.0, 4.0, 3.0)
    Separator.background model.Theme.Toolbar.Separator
  ]

/// The main toolbar view, which contains the search box and other controls.
let view (model: Model) (dispatch: Message -> unit) =
  Border.create [
    Border.dock Dock.Top
    Border.background model.Theme.Toolbar.Background
    Border.borderThickness (0.0, 0.0, 0.0, 1.0)
    Border.borderBrush model.Theme.Toolbar.Border
    Border.padding (8.0, 4.0, 8.0, 4.0)
    Border.child (
      StackPanel.create [
        StackPanel.orientation Orientation.Horizontal
        StackPanel.spacing 4.0
        StackPanel.children [
          HistoryButtons.back model dispatch
          HistoryButtons.forward model dispatch
          verticalSeparator model
          SearchBox.view model dispatch
          MatchButtons.previous model dispatch
          MatchButtons.next model dispatch
          CFGKindSelect.view model dispatch
          MinimapToggle.view model dispatch
          SyncToggle.view model dispatch
          verticalSeparator model
          ViewTabActions.linearView model dispatch
          ViewTabActions.hexdumpView model dispatch
        ]
      ]
    )
  ]
