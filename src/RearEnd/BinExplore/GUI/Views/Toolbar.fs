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
open B2R2.FrontEnd.BinLifter
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.RearEnd.BinExplore
open B2R2.RearEnd.BinExplore.GUI.MVU
open B2R2.RearEnd.BinExplore.GUI.MVU.DSL
open B2R2.RearEnd.Visualization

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
  let [<Literal>] MaxSearchResults = 50

  let mutable private searchInput: TextBox option = None

  let mutable private resultList: ScrollViewer option = None

  let focus () =
    match searchInput with
    | Some tb ->
      tb.Focus() |> ignore
      tb.SelectAll()
    | None ->
      ()

  type SearchTarget =
    | CFGPoint of gx: float * gy: float
    | FileRange of byteIndex: int64 * length: int64

  type SearchResult =
    { Label: string
      Target: SearchTarget }

  let inline asmLineToString (asmLine: AsmWord[]) =
    asmLine
    |> Array.fold (fun acc word -> acc + word.AsmWordValue) ""

  let searchCFGTab (g: VisGraph) (input: string) =
    [| for v in g.Vertices do
         let cx = v.VData.Coordinate.X + v.VData.Width / 2.0
         let cy = v.VData.Coordinate.Y + v.VData.Height / 2.0
         for line in (v.VData :> IVisualizable).Visualize() do
           let s = asmLineToString line
           if s.Contains(input, StringComparison.OrdinalIgnoreCase) then
             { Label = s
               Target = CFGPoint(cx, cy) }
           else
             () |]

  let appendResult (acc: ResizeArray<SearchResult>) item =
    if acc.Count < MaxSearchResults then acc.Add item else ()

  let normalizeHexDigits (input: string) =
    input
    |> Seq.filter (fun ch -> not (Char.IsWhiteSpace ch))
    |> Array.ofSeq
    |> String

  let tryParseHexAddress (input: string) =
    let trimmed = input.Trim()
    let digits =
      if trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase) then
        trimmed.Substring 2
      else
        trimmed
    if String.IsNullOrWhiteSpace digits then
      None
    elif digits |> Seq.forall Uri.IsHexDigit then
      match UInt64.TryParse(
        digits,
        Globalization.NumberStyles.HexNumber,
        Globalization.CultureInfo.InvariantCulture
      ) with
      | true, addr -> Some addr
      | _ -> None
    else
      None

  let tryParseHexBytes (input: string) =
    let digits = normalizeHexDigits input
    if String.IsNullOrWhiteSpace digits || digits.Length % 2 <> 0 then
      None
    elif digits |> Seq.forall Uri.IsHexDigit then
      let bytes =
        [| for i in 0 .. 2 .. digits.Length - 2 do
             Convert.ToByte(digits.Substring(i, 2), 16) |]
      Some bytes
    else
      None

  let tryGetAsciiBytes (input: string) =
    if input |> Seq.forall (fun ch -> int ch <= 0x7F) then
      Some(input |> Seq.map byte |> Array.ofSeq)
    else
      None

  let findBytePattern (haystack: ReadOnlyMemory<byte>) (needle: byte[]) =
    let haystack = haystack.Span
    if needle.Length = 0 || haystack.Length < needle.Length then
      [||]
    else
      let results = ResizeArray<int64>()
      for startIdx in 0 .. haystack.Length - needle.Length do
        let mutable matched = true
        let mutable i = 0
        while matched && i < needle.Length do
          if haystack[startIdx + i] <> needle[i] then matched <- false else ()
          i <- i + 1
        if matched then results.Add(int64 startIdx) else ()
      results.ToArray()

  let formatAddressLabel addr = $"[addr] 0x{addr:X}"

  let appendAddressResult results input baseAddress totalLength =
    match tryParseHexAddress input with
    | Some addr when totalLength > 0L
                     && addr >= baseAddress
                     && addr < baseAddress + uint64 totalLength ->
      let byteIndex = int64 (addr - baseAddress)
      appendResult results
      <| { Label = formatAddressLabel addr
           Target = FileRange(byteIndex, 1L) }
    | _ ->
      ()

  let formatHexLabel addr (matched: byte[]) =
    let hexText =
      matched
      |> Array.map (fun b -> $"{b:X2}")
      |> String.concat " "
    $"[hex] 0x{addr:X}: {hexText}"

  let formatAsciiLabel addr (matched: string) = $"[ascii] 0x{addr:X}: {matched}"

  let appendHexPatternResults results input baseAddress bytes =
    match tryParseHexBytes input with
    | Some needle ->
      for idx in findBytePattern bytes needle do
        let addr = baseAddress + uint64 idx
        let result =
          { Label = formatHexLabel addr needle
            Target = FileRange(idx, int64 needle.Length) }
        appendResult results result
    | None ->
      ()

  let appendAsciiPatternResults results input baseAddress bytes =
    match tryGetAsciiBytes input with
    | Some asciiBytes when asciiBytes.Length > 0 ->
      for idx in findBytePattern bytes asciiBytes do
        let addr = baseAddress + uint64 idx
        let result =
          { Label = formatAsciiLabel addr input
            Target = FileRange(idx, int64 asciiBytes.Length) }
        appendResult results result
    | _ ->
      ()

  let searchHexdump doc (input: string) =
    let input = input.Trim()
    let results = ResizeArray<SearchResult>()
    appendAddressResult results input doc.BaseAddress doc.Length
    appendHexPatternResults results input doc.BaseAddress doc.Bytes
    appendAsciiPatternResults results input doc.BaseAddress doc.Bytes
    results
    |> Seq.toArray

  let appendLinearAddressResult results (input: string) item =
    let loc = LinearItem.location item
    let s = $"{loc.Address:x}"
    if s.Contains(input, StringComparison.OrdinalIgnoreCase) then
      appendResult results
      <| { Label = formatAddressLabel loc.Address
           Target = FileRange(int64 loc.Offset, int64 loc.ItemLength) }
    else
      ()

  let formatSectionLabel addr (matched: string) =
    $"[section] 0x{addr:X}: {matched}"

  let formatExternalLabel addr (matched: string) =
    $"[ext] 0x{addr:X}: {matched}"

  let formatDisasmLabel addr (matched: string) =
    $"[disasm] 0x{addr:X}: {matched}"

  let appendLinearItemResults results input (items: ResizeArray<LinearItem>) =
    let inputByte = (input: string)[0] |> byte
    for item in items do
      match item with
      | RawByte(loc, b) when String.length input = 1 && b = inputByte ->
        appendLinearAddressResult results input item
        let idx = loc.Offset
        let result =
          { Label = formatHexLabel idx [| b |]
            Target = FileRange(int64 idx, 1L) }
        appendResult results result
      | SectionHeader(loc, secName, _, false) ->
        if secName.Contains(input, StringComparison.OrdinalIgnoreCase) then
          let idx = loc.Offset
          let result =
            { Label = formatSectionLabel idx secName
              Target = FileRange(int64 idx, 1L) }
          appendResult results result
        else
          ()
      | Disassembly(loc, disasm) ->
        appendLinearAddressResult results input item
        if disasm.Contains(input, StringComparison.OrdinalIgnoreCase) then
          let result =
            { Label = formatDisasmLabel loc.Address disasm
              Target = FileRange(int64 loc.Offset, int64 loc.ItemLength) }
          appendResult results result
        else
          ()
      | LinkageTableHeader(loc, name) ->
        if name.Contains(input, StringComparison.OrdinalIgnoreCase) then
          let idx = loc.Offset
          let result =
            { Label = formatExternalLabel idx name
              Target = FileRange(int64 idx, 1L) }
          appendResult results result
        else
          ()
      | _ ->
        ()

  let searchLinearView (doc: LinearDocument) (input: string) =
    let input = input.Trim()
    let res = ResizeArray<SearchResult>()
    appendLinearItemResults res input doc.LinearItems
    res
    |> Seq.toArray

  let search model (input: string) =
    if String.IsNullOrWhiteSpace input then
      [||]
    else
      match Model.tryGetFocusedActiveTab model with
      | Some { Content = CFGContent(_, Loaded loaded) } ->
        searchCFGTab loaded.Graph input
      | Some { Content = HexContent } ->
        model.Hexdump
        |> Option.map (fun state -> searchHexdump state.Document input)
        |> Option.defaultValue [||]
      | Some { Content = LinearContent } ->
        model.LinearDocument
        |> Option.map (fun doc -> searchLinearView doc input)
        |> Option.defaultValue [||]
      | _ ->
        [||]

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
    match target with
    | CFGPoint(cx, cy) ->
      dispatch (CFGPaneMsg(JumpPan(cx, cy)))
    | FileRange(byteIndex, length) ->
      dispatch (HexdumpPaneMsg(JumpToRange(byteIndex, length)))
    dispatch CloseSearch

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

  let onSearchKeyDown model dispatch search (results: _[]) e =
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

  let searchResultRows model dispatch search results =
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

  let getTabID model =
    match Model.tryGetFocusedActiveTab model with
    | Some { ID = id; Content = CFGContent(_, Loaded _) } -> $"{id}-loaded"
    | Some { ID = id } -> $"{id}"
    | None -> "none"

  let getThemeKey model =
    match model.ThemeMode with
    | Builtin Dark -> "dark"
    | Builtin Light -> "light"
    | _ -> "custom"

  let getSearchSourceKey model =
    match Model.tryGetFocusedActiveTab model with
    | Some { Content = LinearContent } ->
      if Option.isSome model.LinearDocument then "linear-ready"
      else "linear-none"
    | Some { Content = HexContent } ->
      if Option.isSome model.Hexdump then "hex-ready" else "hex-none"
    | Some { Content = CFGContent(_, Loaded _) } ->
      "cfg-ready"
    | Some { Content = CFGContent _ } ->
      "cfg-loading"
    | Some { Content = SectionContent } ->
      "section"
    | None ->
      "none"

  (* The search starts over whenever the tab, the theme or the data in view
     changes, as the text typed no longer searches what is shown. *)
  let view (model: Model) dispatch =
    let tabID = getTabID model
    let themeKey = getThemeKey model
    let sourceKey = getSearchSourceKey model
    let context = $"{tabID}-{themeKey}-{sourceKey}"
    let state =
      if model.SearchBox.Context = context then model.SearchBox
      else SearchState.empty
    let results = search model state.Query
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

/// The buttons that go back and forward through the places that following
/// references left, each with its icon dimmed when there is nowhere to go.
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

module private ViewTabActions = begin

  let linearView model dispatch =
    actionButton
      model
      (IconAssets.linearIcon model)
      "Open linear view"
      true
      (fun _ -> dispatch OpenLinearViewTab)

  let hexdumpView model dispatch =
    actionButton
      model
      (IconAssets.binaryIcon model)
      "Open hexdump view"
      true
      (fun _ -> dispatch OpenHexdumpTab)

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
