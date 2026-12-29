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

[<RequireQualifiedAccess>]
module B2R2.RearEnd.BinExplore.GUI.CFGContent

open System
open System.Globalization
open System.Collections.Generic
open Avalonia
open Avalonia.Controls
open Avalonia.Controls.Shapes
open Avalonia.Controls.Primitives
open Avalonia.Layout
open Avalonia.Media
open Avalonia.Input
open B2R2.FrontEnd.BinLifter
open B2R2.MiddleEnd
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.RearEnd.BinExplore.GUI.MVU
open B2R2.RearEnd.BinExplore.GUI.MVU.DSL
open B2R2.RearEnd.Visualization

type private GraphCanvas() =
  inherit Canvas()

[<RequireQualifiedAccess>]
module private GraphCanvas =
  let create (attrs: IAttr<GraphCanvas> list) =
    View.createGeneric GraphCanvas attrs

let private unloadedView model text =
  Border.create [
    Border.background model.Theme.Graph.Background
    Border.child (
      TextBlock.create [
        TextBlock.text text
        TextBlock.foreground model.Theme.Text.Primary
        TextBlock.fontSize model.Theme.Font.Scale.Medium
        TextBlock.margin 12.0
      ]
    )
  ] :> IView

let private brushOfColor =
  let cache = Dictionary<string, IBrush>()
  fun color ->
    match cache.TryGetValue color with
    | true, brush ->
      brush
    | _ ->
      let brush = Brush.Parse color
      cache[color] <- brush
      brush

type private MinimapStaticLayer() =
  inherit Control()

  static let cacheProperty =
    AvaloniaProperty.Register<MinimapStaticLayer, MinimapStaticCache>(
      nameof Unchecked.defaultof<MinimapStaticLayer>.CurrentCache,
      Unchecked.defaultof<MinimapStaticCache>
    )

  static let themeProperty =
    AvaloniaProperty.Register<MinimapStaticLayer, Theme>(
      nameof Unchecked.defaultof<MinimapStaticLayer>.CurrentTheme,
      Unchecked.defaultof<Theme>
    )

  static member CacheProperty = cacheProperty

  static member ThemeProperty = themeProperty

  member this.CurrentCache
    with get() = this.GetValue cacheProperty
    and set value = this.SetValue(cacheProperty, value) |> ignore

  member this.CurrentTheme
    with get() = this.GetValue themeProperty
    and set value = this.SetValue(themeProperty, value) |> ignore

  static member Cache value =
    AttrBuilder<'t>.CreateProperty<MinimapStaticCache>(
      MinimapStaticLayer.CacheProperty, value, ValueNone
    )

  static member Theme value =
    AttrBuilder<'t>.CreateProperty<Theme>(
      MinimapStaticLayer.ThemeProperty, value, ValueNone
    )

  override this.OnPropertyChanged change =
    base.OnPropertyChanged change
    if change.Property = cacheProperty || change.Property = themeProperty then
      this.InvalidateVisual()
    else
      ()

  override this.Render(ctx: DrawingContext) =
    base.Render ctx
    let cache = this.CurrentCache
    let theme = this.CurrentTheme
    if isNull (box cache) || isNull (box theme) then
      ()
    else
      let edgePen = Pen(brushOfColor theme.Graph.MinimapEdge, 0.5)
      let nodeBrush = brushOfColor theme.Graph.MinimapNode
      for pts in cache.EdgePolylines do
        for i in 0 .. pts.Length - 2 do
          ctx.DrawLine(edgePen, pts[i], pts[i + 1])
      for rect in cache.NodeRects do
        ctx.FillRectangle(nodeBrush, rect)

[<RequireQualifiedAccess>]
module private MinimapStaticLayer =
  let create (attrs: IAttr<MinimapStaticLayer> list) =
    View.createGeneric MinimapStaticLayer attrs

let private getEdgeColor (theme: Theme) = function
  | InterJmpEdge -> theme.Graph.InterJmpEdge
  | InterCJmpTrueEdge -> theme.Graph.InterCJmpTrueEdge
  | InterCJmpFalseEdge -> theme.Graph.InterCJmpFalseEdge
  | IntraJmpEdge -> theme.Graph.IntraJmpEdge
  | IntraCJmpTrueEdge -> theme.Graph.IntraCJmpTrueEdge
  | IntraCJmpFalseEdge -> theme.Graph.IntraCJmpFalseEdge
  | FallThroughEdge -> theme.Graph.FallthroughEdge
  | CallEdge -> theme.Graph.CallEdge
  | RetEdge -> theme.Graph.ReturnEdge
  | _ -> theme.Graph.InterJmpEdge

let private arrowheadPoints (tip: Point) (angleDeg: float) (size: float) =
  let rad = angleDeg * Math.PI / 180.0
  let bx = tip.X - size * cos rad
  let by = tip.Y - size * sin rad
  let lx, ly = bx + (size / 2.0) * sin rad, by - (size / 2.0) * cos rad
  let rx, ry = bx - (size / 2.0) * sin rad, by + (size / 2.0) * cos rad
  [| tip; Point(lx, ly); Point(rx, ry) |]

let private edgeHitAreaThickness zoom = 5.0 / sqrt zoom |> max 6.0 |> min 14.0

let private distSquared x1 y1 x2 y2 =
  let dx = x1 - x2
  let dy = y1 - y2
  dx * dx + dy * dy

let rec private tryFindGraphCanvas (source: obj) =
  match source with
  | :? GraphCanvas as canvas ->
    Some canvas
  | :? StyledElement as element when not (isNull element.Parent) ->
    tryFindGraphCanvas (element.Parent :> obj)
  | _ ->
    None

let private pointerXYOnGraphCanvas (e: PointerEventArgs) =
  match tryFindGraphCanvas e.Source with
  | Some canvas ->
    let p = e.GetPosition canvas
    struct (p.X, p.Y)
  | None ->
    struct (0.0, 0.0)

let private onEdgePressed dispatch view (points: Point[]) e =
  if (e: PointerPressedEventArgs).ClickCount = 2 then
    let zoom = (view: CFGViewState).Zoom
    let p1, p2 = points[0], points[points.Length - 1]
    let struct (x, y) = pointerXYOnGraphCanvas e
    let gx = (x - view.PanX) / zoom
    let gy = (y - view.PanY) / zoom
    let distToP1 = distSquared gx gy p1.X p1.Y
    let distToP2 = distSquared gx gy p2.X p2.Y
    let target = if distToP1 <= distToP2 then p2 else p1
    dispatch (Navigate(CFGPaneMsg(JumpPan(target.X, target.Y))))
    e.Handled <- true
  else
    ()

let [<Literal>] private ZoomDelta = 0.05
let [<Literal>] private CFGPanStartThresholdSquared = 16.0

let private tryGetCapturedGraphCanvas (e: PointerEventArgs) =
  match e.Pointer.Captured with
  | null -> None
  | captured -> tryFindGraphCanvas (captured :> obj)

let private pointerXY (e: PointerEventArgs) =
  match tryGetCapturedGraphCanvas e with
  | Some canvas ->
    let p = e.GetPosition canvas
    struct (p.X, p.Y)
  | None ->
    match tryFindGraphCanvas e.Source with
    | Some canvas ->
      let p = e.GetPosition canvas
      struct (p.X, p.Y)
    | None ->
      match e.Source with
      | :? Control as ctrl ->
        let root = TopLevel.GetTopLevel ctrl
        let p = if isNull root then e.GetPosition ctrl else e.GetPosition root
        struct (p.X, p.Y)
      | _ ->
        struct (0.0, 0.0)

let private setPointerCapture shouldCapture (e: PointerEventArgs) =
  match tryFindGraphCanvas e.Source with
  | Some canvas ->
    let target: IInputElement =
      if shouldCapture then canvas :> IInputElement else null
    e.Pointer.Capture target
  | None ->
    match e.Source with
    | :? Control as ctrl ->
      let target: IInputElement =
        if shouldCapture then ctrl :> IInputElement else null
      e.Pointer.Capture target
    | _ ->
      ()

let private capturePointer e = setPointerCapture true e

let private releasePointer e = setPointerCapture false e

let private onWheel dispatch (e: PointerWheelEventArgs) =
  let delta = if e.Delta.Y > 0.0 then ZoomDelta else -ZoomDelta
  let struct (x, y) = pointerXY e
  dispatch (CFGPaneMsg(SetZoom(delta, x, y)))
  e.Handled <- true

let private onPressed dispatch (e: PointerPressedEventArgs) =
  let struct (x, y) = pointerXY e
  dispatch (CFGPaneMsg(StartPan(x, y)))

let private onTapped dispatch (e: TappedEventArgs) =
  dispatch (CFGPaneMsg(SetSelectedToken None))
  e.Handled <- true

let private isAnyButtonPressed (e: PointerEventArgs) =
  let props = e.GetCurrentPoint(null).Properties
  props.IsLeftButtonPressed
  || props.IsRightButtonPressed
  || props.IsMiddleButtonPressed

/// Checks whether the given press is one whose release never came, as when a
/// double click takes the view away before the button goes up, which the
/// pointer moving with no button down tells.
let private isLostPress pressed (e: PointerEventArgs) =
  Option.isSome pressed && not (isAnyButtonPressed e)

let private panAlong (pressed, isPanning) dispatch (e: PointerEventArgs) =
  let struct (x, y) = pointerXY e
  let shouldStartPan =
    match pressed with
    | Some(pressedX, pressedY) when not isPanning ->
      let dx = x - pressedX
      let dy = y - pressedY
      dx * dx + dy * dy >= CFGPanStartThresholdSquared
    | _ ->
      false
  if shouldStartPan then capturePointer e else ()
  if Option.isSome pressed then
    dispatch (CFGPaneMsg(MovePan(x, y, ViewportSpace)))
  else
    ()
  if shouldStartPan || isPanning then e.Handled <- true else ()

/// Pans the view as the pointer moves with a button down, or ends a press
/// whose release never came.
let private onMoved (pressed, isPanning) dispatch e =
  if isLostPress pressed e then dispatch (CFGPaneMsg EndPan)
  else panAlong (pressed, isPanning) dispatch e

(* A release that ends a pan is the pan's; any other release, a click, is
   left to the controls beneath, which is where a right click finds the
   context menu of a token. *)
let private onReleased isPanning dispatch (e: PointerReleasedEventArgs) =
  dispatch (CFGPaneMsg EndPan)
  if isPanning then
    releasePointer e
    e.Handled <- true
  else
    ()

(* The border and padding that VisBBlock lays out around the text of a node. *)
let [<Literal>] private NodeInset = 5.0

(* Below this on-screen font size the text of a node cannot be read, so only
   the box of the node is drawn. *)
let [<Literal>] private MinReadableFontSize = 6.0

let inline private isSelectableToken word =
  match word.AsmWordKind with
  | AsmWordKind.String
  | AsmWordKind.CommentDelimiter
  | AsmWordKind.InstructionDelimiter -> false
  | _ -> true

let private tokenForeground (theme: Theme) = function
  | AsmWordKind.Address -> theme.Text.Address
  | AsmWordKind.Mnemonic -> theme.Text.Mnemonic
  | AsmWordKind.Variable -> theme.Text.Variable
  | AsmWordKind.Value -> theme.Text.Value
  | AsmWordKind.CommentDelimiter -> theme.Text.Secondary
  | AsmWordKind.Comment -> theme.Text.Secondary
  | _ -> theme.Text.Primary

let private makeMonoText (theme: Theme) text (brush: IBrush) =
  let mono = theme.Font.Monospace
  FormattedText(
    text,
    CultureInfo.CurrentCulture,
    FlowDirection.LeftToRight,
    Typeface(FontFamily mono.FontFamily),
    mono.FontSize,
    brush
  )

/// Measures a character of the monospace font the way the layout measured it,
/// so that drawn text and laid-out boxes agree on how big a character is.
let private measureCharSize theme =
  let txt = makeMonoText theme "M" Brushes.Black
  Size(txt.Width, txt.Height)

let private lineTextOf (words: AsmWord[]) =
  words |> Array.map (fun w -> w.AsmWordValue) |> String.concat ""

/// Makes one line of a node into a single text, each token in its own color.
let private makeLineText theme (words: AsmWord[]) =
  let text = lineTextOf words
  let txt = makeMonoText theme text (brushOfColor theme.Text.Primary)
  let mutable start = 0
  for word in words do
    let len = AsmWord.Width word
    let color = tokenForeground theme word.AsmWordKind
    if len > 0 then txt.SetForegroundBrush(brushOfColor color, start, len)
    else ()
    start <- start + len
  txt

/// Represents the text of a node, ready to draw.
type private NodeText =
  { /// One text per line of the node.
    Lines: FormattedText[]
    /// The factor that fits the text, at the size it is drawn, into the box
    /// laid out for it; 1.0 whenever the two agree on the font.
    Fit: float }

let private widestLine (lines: AsmWord[][]) =
  lines |> Array.fold (fun widest line ->
    max widest (Array.sumBy AsmWord.Width line)) 0

let private fitOf (vData: VisBBlock) (charSize: Size) (lines: AsmWord[][]) =
  let widest = widestLine lines
  if widest = 0 || lines.Length = 0 then
    1.0
  else
    let textWidth = float widest * charSize.Width
    let textHeight = float lines.Length * charSize.Height
    let fitX = (vData.Width - 2.0 * NodeInset) / textWidth
    let fitY = (vData.Height - 2.0 * NodeInset) / textHeight
    min fitX fitY

let private makeNodeText theme charSize (vData: VisBBlock) =
  let lines = (vData :> IVisualizable).Visualize()
  { Lines = lines |> Array.map (makeLineText theme)
    Fit = fitOf vData charSize lines }

let private isTextShown (theme: Theme) (view: CFGViewState) =
  theme.Font.Monospace.FontSize * view.Zoom >= MinReadableFontSize

let private selectedTokenOf nID lineIdx wordIdx range =
  { NodeID = nID
    LineIndex = lineIdx
    WordIndex = wordIdx
    Range = range }

let rec private tryFindWordFrom (words: AsmWord[]) col idx start =
  if idx >= words.Length || col < start then
    None
  else
    let next = start + AsmWord.Width words[idx]
    if col < next then Some idx else tryFindWordFrom words col (idx + 1) next

let private tryFindTokenAt nodeID (vData: VisBBlock) row col =
  let lines = (vData :> IVisualizable).Visualize()
  if row < 0 || row >= lines.Length then
    None
  else
    let words = lines[row]
    match tryFindWordFrom words col 0 0 with
    | Some wordIdx when isSelectableToken words[wordIdx] ->
      let ranges = (vData :> IVisualizable).LineAddrRanges
      let range = if row < ranges.Length then Some ranges[row] else None
      Some(selectedTokenOf nodeID row wordIdx range)
    | _ ->
      None

/// Draws one node of a CFG, its box and its text, in the coordinates of the
/// graph. The layer holding it pans and zooms by transforming itself, which
/// leaves what a node has drawn in place, so a node draws only when it first
/// appears or when what it shows changes.
type private CFGNodeVisual(nodeID, vData: VisBBlock, theme, charSize: Size) =
  inherit Control()

  let mutable text = None

  let mutable showText = false

  let mutable selection = None

  let mutable highlight: SearchHighlight option = None

  member _.NodeID = nodeID

  member this.SetShowText value =
    if showText <> value then
      showText <- value
      this.InvalidateVisual()
    else
      ()

  /// Sets the line and word of the token selected in this node, if any.
  member this.SetSelection(value: (int * int) option) =
    if selection <> value then
      selection <- value
      this.InvalidateVisual()
    else
      ()

  /// Sets what this node marks of the search in the toolbar, if anything.
  member this.SetHighlight(value: SearchHighlight option) =
    if highlight <> value then
      highlight <- value
      this.InvalidateVisual()
    else
      ()

  member _.GetText() =
    match text with
    | Some text ->
      text
    | None ->
      let made = makeNodeText theme charSize vData
      text <- Some made
      made

  /// Returns the selectable token at the given point, given in the coordinates
  /// of this node.
  member this.TryFindToken(p: Point) =
    if showText then
      let fit = this.GetText().Fit
      let col = floor ((p.X - NodeInset) / (charSize.Width * fit)) |> int
      let row = floor ((p.Y - NodeInset) / (charSize.Height * fit)) |> int
      tryFindTokenAt nodeID vData row col
    else
      None

  member _.DrawSelection(ctx: DrawingContext) =
    match selection with
    | Some(row, wordIdx) ->
      let lines = (vData :> IVisualizable).Visualize()
      if row < lines.Length && wordIdx < lines[row].Length then
        let words = lines[row]
        let start = words[..wordIdx - 1] |> Array.sumBy AsmWord.Width
        let len = AsmWord.Width words[wordIdx]
        let x, y = float start * charSize.Width, float row * charSize.Height
        let rect = Rect(x, y, float len * charSize.Width, charSize.Height)
        let brush = brushOfColor theme.Search.SelectedBackground
        ctx.DrawRectangle(brush, null, rect, 2.0, 2.0)
      else
        ()
    | None ->
      ()

  /// Marks where the lines of this node hold what the search looks for, in
  /// the color of a selected token if the last step went to this node.
  member _.DrawSearchMarks(ctx: DrawingContext) =
    match highlight with
    | Some highlight ->
      let search = theme.Search
      let isCurrent =
        SearchHighlight.isCurrent highlight (SearchResult.targetOf vData)
      let color =
        if isCurrent then search.SelectedBackground
        else search.MatchBackground
      let brush = brushOfColor color
      (vData :> IVisualizable).Visualize()
      |> Array.iteri (fun row words ->
        let spans = SearchHighlight.findText highlight (lineTextOf words)
        for start, length in spans do
          let x, y = float start * charSize.Width, float row * charSize.Height
          let width = float length * charSize.Width
          ctx.FillRectangle(brush, Rect(x, y, width, charSize.Height)))
    | None ->
      ()

  member this.DrawText(ctx: DrawingContext) =
    let text = this.GetText()
    let transform =
      Matrix.CreateScale(text.Fit, text.Fit)
      * Matrix.CreateTranslation(NodeInset, NodeInset)
    use _ = ctx.PushTransform transform
    this.DrawSearchMarks ctx
    this.DrawSelection ctx
    text.Lines
    |> Array.iteri (fun row line ->
      ctx.DrawText(line, Point(0.0, float row * charSize.Height)))

  override _.MeasureOverride _ = Size(vData.Width, vData.Height)

  override this.Render(ctx: DrawingContext) =
    base.Render ctx
    let pen = Pen(brushOfColor theme.Panel.Border, 1.0)
    let rect = Rect(0.0, 0.0, vData.Width, vData.Height).Deflate 0.5
    let background = brushOfColor theme.Panel.AltBackground
    ctx.DrawRectangle(background, pen, rect, 4.0, 4.0)
    if showText then this.DrawText ctx else ()

let private selectionIn nodeID (token: SelectedToken option) =
  token
  |> Option.filter (fun token -> token.NodeID = nodeID)
  |> Option.map (fun token -> token.LineIndex, token.WordIndex)

/// Returns the part of the graph that the viewport shows, in the coordinates
/// of the graph.
let private shownRect (view: CFGViewState) (viewport: Size) =
  let x, y = -view.PanX / view.Zoom, -view.PanY / view.Zoom
  Rect(x, y, viewport.Width / view.Zoom, viewport.Height / view.Zoom)

[<NoEquality; NoComparison>]
type private GraphLayerState =
  { Loaded: LoadedCFGState
    Palette: Theme
    Viewport: Size
    IsPanning: bool
    Highlight: SearchHighlight option
    Dispatch: Message -> unit }

let private sameGraphLayer a b =
  obj.ReferenceEquals(a.Loaded.Graph, b.Loaded.Graph)
  && obj.ReferenceEquals(a.Loaded.RenderCache, b.Loaded.RenderCache)

let private sameCamera a b =
  let aView, bView = a.Loaded.ViewState, b.Loaded.ViewState
  aView.Zoom = bView.Zoom && aView.PanX = bView.PanX && aView.PanY = bView.PanY
  && a.Viewport = b.Viewport

let private graphTransform (view: CFGViewState) =
  let zoom = view.Zoom
  MatrixTransform(Matrix(zoom, 0.0, 0.0, zoom, view.PanX, view.PanY))

/// Retains edge shapes in graph coordinates, including their hit geometry.
type private CFGEdgeVisual(points: Point[], color: IBrush) as this =
  inherit Canvas()

  let line = Polyline()

  let hit = Polyline()

  let arrow = Polygon()

  do
    let tip, prev = points[points.Length - 1], points[points.Length - 2]
    let angle = Math.Atan2(tip.Y - prev.Y, tip.X - prev.X) * 180.0 / Math.PI
    line.Points <- Avalonia.Collections.AvaloniaList<Point>(points)
    line.Stroke <- color
    line.StrokeThickness <- 1.0
    line.IsHitTestVisible <- false
    hit.Points <- line.Points
    hit.Stroke <- brushOfColor "#01FFFFFF"
    arrow.Points <-
      Avalonia.Collections.AvaloniaList<Point>(arrowheadPoints tip angle 8.0)
    arrow.Fill <- color
    arrow.IsHitTestVisible <- false
    this.Children.Add hit
    this.Children.Add line
    this.Children.Add arrow

  member _.HitArea = hit

  member _.SetColor color =
    line.Stroke <- color
    arrow.Fill <- color

  member _.SetHitWidth width = hit.StrokeThickness <- width

/// Panning changes a single transform; only newly visible edges are built.
type private CFGEdgeLayer() =
  inherit Canvas()

  let edges = Dictionary<int, CFGEdgeVisual>()

  let mutable previous: GraphLayerState option = None

  static let stateProperty =
    AvaloniaProperty.Register<CFGEdgeLayer, GraphLayerState>("State")

  static member State value =
    let same (a: obj, b: obj) =
      let a, b = unbox<GraphLayerState> a, unbox<GraphLayerState> b
      sameGraphLayer a b && sameCamera a b
      && a.Loaded.ViewState.HoveredEdge = b.Loaded.ViewState.HoveredEdge
      && a.Palette = b.Palette
      && a.IsPanning = b.IsPanning
    AttrBuilder<'t>.CreateProperty<GraphLayerState>(
      stateProperty, value, ValueSome same
    )

  member _.Color(state: GraphLayerState, id) =
    let color =
      if state.Loaded.ViewState.HoveredEdge = Some id then
        state.Palette.Graph.HoveredEdge
      else
        getEdgeColor state.Palette state.Loaded.Graph.Edges[id].Label.Type
    brushOfColor color

  member this.Realize(state: GraphLayerState, id) =
    let points = state.Loaded.Graph.Edges[id].Label.Points
    let points = points |> Array.map (fun p -> Point(p.X, p.Y))
    let edge = CFGEdgeVisual(points, this.Color(state, id))
    edge.HitArea.PointerEntered.Add(fun _ ->
      let dispatch = (this.GetValue stateProperty).Dispatch
      dispatch (CFGPaneMsg(SetHoveredEdge(Some id))))
    edge.HitArea.PointerExited.Add(fun _ ->
      (this.GetValue stateProperty).Dispatch(CFGPaneMsg(SetHoveredEdge None)))
    edge.HitArea.PointerPressed.Add(fun e ->
      let current = this.GetValue stateProperty
      let view = current.Loaded.ViewState
      onEdgePressed current.Dispatch view points e)
    edge.ZIndex <- id
    edge.SetHitWidth(edgeHitAreaThickness state.Loaded.ViewState.Zoom
                     / state.Loaded.ViewState.Zoom)
    edges[id] <- edge
    this.Children.Add edge

  member this.SyncEdges(state: GraphLayerState) =
    let view = state.Loaded.ViewState
    let shown = shownRect view state.Viewport
    let near = shown.Inflate(Thickness(shown.Width / 2.0, shown.Height / 2.0))
    let kept = shown.Inflate(Thickness(shown.Width, shown.Height))
    let index = state.Loaded.RenderCache.EdgeIndex
    let keep = HashSet<int>(CFGSpatialIndex.query kept index)
    let removed = edges.Keys |> Seq.filter (keep.Contains >> not) |> Seq.toArray
    for id in removed do
      this.Children.Remove edges[id] |> ignore
      edges.Remove id |> ignore
    for id in CFGSpatialIndex.query near index do
      if not (edges.ContainsKey id) then this.Realize(state, id) else ()
    let thickness = edgeHitAreaThickness view.Zoom / view.Zoom
    for edge in edges.Values do edge.SetHitWidth thickness

  member this.Sync(state: GraphLayerState) =
    let view = state.Loaded.ViewState
    let rebuild =
      previous |> Option.forall (fun old -> not (sameGraphLayer old state))
    let moved =
      previous |> Option.forall (fun old -> not (sameCamera old state))
    if rebuild then
      this.Children.Clear()
      edges.Clear()
    else
      ()
    if rebuild || moved then
      this.RenderTransformOrigin <- RelativePoint.TopLeft
      this.RenderTransform <- graphTransform view
      this.SyncEdges state
    else
      ()
    match previous with
    | Some old when not rebuild && old.Palette <> state.Palette ->
      for KeyValue(id, edge) in edges do edge.SetColor(this.Color(state, id))
    | Some old when old.Loaded.ViewState.HoveredEdge <> view.HoveredEdge ->
      for id in [ old.Loaded.ViewState.HoveredEdge; view.HoveredEdge ] do
        match id with
        | Some id when edges.ContainsKey id ->
          edges[id].SetColor(this.Color(state, id))
        | _ ->
          ()
    | _ ->
      ()
    this.IsHitTestVisible <- not state.IsPanning
    previous <- Some state

  override this.OnPropertyChanged change =
    base.OnPropertyChanged change
    if change.Property = stateProperty then
      this.Sync(this.GetValue stateProperty)
    else
      ()

[<RequireQualifiedAccess>]
module private CFGEdgeLayer =
  let create (attrs: IAttr<CFGEdgeLayer> list) =
    View.createGeneric CFGEdgeLayer attrs

/// Holds the nodes of a CFG. It pans and zooms by transforming itself rather
/// than by moving the nodes, so that a pan redraws nothing that is already on
/// screen. Only the nodes near the viewport are made into controls; a node is
/// made when it comes near, and dropped once it has gone well past.
type private CFGNodeLayer() =
  inherit Canvas()

  let nodes = Dictionary<int, CFGNodeVisual>()

  let mutable charSize = Size()

  let mutable showText = false

  let mutable selected = None

  let mutable highlight = None

  let mutable previous: GraphLayerState option = None

  static let stateProperty =
    AvaloniaProperty.Register<CFGNodeLayer, GraphLayerState>("State")

  static member State value =
    let same (a: obj, b: obj) =
      let a, b = unbox<GraphLayerState> a, unbox<GraphLayerState> b
      sameGraphLayer a b && sameCamera a b
      && a.Loaded.ViewState.SelectedToken = b.Loaded.ViewState.SelectedToken
      && a.Palette = b.Palette
      && a.Highlight = b.Highlight
    AttrBuilder<'t>.CreateProperty<GraphLayerState>(
      stateProperty, value, ValueSome same
    )

  member _.SyncShowText(show) =
    if show <> showText then
      showText <- show
      for node in nodes.Values do node.SetShowText show
    else
      ()

  member _.SyncSelection(next: SelectedToken option) =
    if next <> selected then
      let touched =
        [ selected; next ]
        |> List.choose (Option.map (fun token -> token.NodeID))
        |> List.distinct
      selected <- next
      for nodeID in touched do
        match nodes.TryGetValue nodeID with
        | true, node -> node.SetSelection(selectionIn nodeID next)
        | false, _ -> ()
    else
      ()

  member _.SyncHighlight(next: SearchHighlight option) =
    if next <> highlight then
      highlight <- next
      for node in nodes.Values do node.SetHighlight next
    else
      ()

  member this.Realize(state: GraphLayerState, nodeID) =
    let data = state.Loaded.Graph.Vertices[nodeID].VData
    let node = CFGNodeVisual(nodeID, data, state.Palette, charSize)
    node.SetShowText showText
    node.SetSelection(selectionIn nodeID selected)
    node.SetHighlight highlight
    Canvas.SetLeft(node, data.Coordinate.X)
    Canvas.SetTop(node, data.Coordinate.Y)
    node.ZIndex <- nodeID
    nodes[nodeID] <- node
    this.Children.Add node

  member this.SyncNodes(state: GraphLayerState) =
    let shown = shownRect state.Loaded.ViewState state.Viewport
    let near = shown.Inflate(Thickness(shown.Width / 2.0, shown.Height / 2.0))
    let kept = shown.Inflate(Thickness(shown.Width, shown.Height))
    let index = state.Loaded.RenderCache.NodeIndex
    let keep = HashSet<int>(CFGSpatialIndex.query kept index)
    let removed = nodes.Keys |> Seq.filter (keep.Contains >> not) |> Seq.toArray
    for id in removed do
      this.Children.Remove nodes[id] |> ignore
      nodes.Remove id |> ignore
    for id in CFGSpatialIndex.query near index do
      if not (nodes.ContainsKey id) then this.Realize(state, id) else ()

  member this.Sync(state: GraphLayerState) =
    let view = state.Loaded.ViewState
    let rebuild =
      previous |> Option.forall (fun old ->
        not (sameGraphLayer old state) || old.Palette <> state.Palette)
    let moved =
      previous |> Option.forall (fun old -> not (sameCamera old state))
    if rebuild then
      this.Children.Clear()
      nodes.Clear()
      charSize <- measureCharSize state.Palette
    else
      ()
    this.SyncShowText(isTextShown state.Palette view)
    this.SyncSelection view.SelectedToken
    this.SyncHighlight state.Highlight
    if rebuild || moved then
      this.RenderTransformOrigin <- RelativePoint.TopLeft
      this.RenderTransform <- graphTransform view
      this.SyncNodes state
    else
      ()
    previous <- Some state

  override this.OnPropertyChanged change =
    base.OnPropertyChanged change
    if change.Property = stateProperty then
      this.Sync(this.GetValue stateProperty)
    else
      ()

[<RequireQualifiedAccess>]
module private CFGNodeLayer =
  let create (attrs: IAttr<CFGNodeLayer> list) =
    View.createGeneric CFGNodeLayer attrs

let private onNodeTapped dispatch (e: TappedEventArgs) =
  match e.Source with
  | :? CFGNodeVisual as node ->
    let token = node.TryFindToken(e.GetPosition node)
    dispatch (CFGPaneMsg(SetSelectedToken token))
    e.Handled <- true
  | _ ->
    ()

/// Selects the token under a right press, so that its menu is of the token
/// that it selects, which a jump from the menu leaves, as the linear view
/// does.
let private onNodePressed dispatch (e: PointerPressedEventArgs) =
  match e.Source with
  | :? CFGNodeVisual as node
    when e.GetCurrentPoint(node).Properties.IsRightButtonPressed ->
    match node.TryFindToken(e.GetPosition node) with
    | Some token -> dispatch (CFGPaneMsg(SetSelectedToken(Some token)))
    | None -> ()
  | _ ->
    ()

let private tokenWords loaded token =
  let vertex = loaded.Graph.Vertices[token.NodeID]
  let lines = (vertex.VData :> IVisualizable).Visualize()
  lines[token.LineIndex]

/// Returns the message that goes to the CFG of the function that starts at the
/// given address, or else to the linear view, which going back returns from.
let goToFunction (model: Model) target =
  match Map.tryFind target model.FunctionsByAddress with
  | Some fnItem -> Navigate(OpenCFGTab fnItem)
  | None -> Navigate(OpenLinearViewAt target)

/// Returns the message that goes to the given address from the CFG of the
/// function at the given address: to its instruction if the function has it,
/// or else to the CFG of the function that starts there, or else to the linear
/// view. Going back returns from there.
let goToAddress provider model fnAddr target =
  if (provider: ITokenContextProvider).IsAddressInFunction(fnAddr, target) then
    Navigate(CFGPaneMsg(JumpPanToAddr target))
  else
    goToFunction model target

/// Returns where the comment token of the given line leads: the address that
/// the comment names, or else the target of the cross reference of its
/// instruction, as the name that the comment gives does.
let private tryCommentLink (model: Model) words token =
  let word: AsmWord = (words: AsmWord[])[(token: SelectedToken).WordIndex]
  match token.Range with
  | Some range when word.AsmWordKind = AsmWordKind.Comment ->
    let primary () =
      CrossReferenceState.tryGetCrossReferences model.CrossReferences
      |> Option.bind (fun xrefs ->
        CrossReferenceItem.tryPrimaryReference xrefs range.Min)
      |> Option.map (fun xref -> xref.Target)
    CrossReferenceItem.tryCommentAddress words |> Option.orElseWith primary
  | _ ->
    None

/// Returns the ways that the token menu of the CFG of the function at the
/// given address goes: to CFGs, unless what it goes to has none.
let private navigationOf provider (model: Model) dispatch fnAddr =
  let functions = model.FunctionsByAddress
  { TokenMenu.ToSource =
      fun xref -> dispatch (CrossReferenceItem.goToSource functions xref)
    TokenMenu.ToTarget =
      fun xref -> dispatch (CrossReferenceItem.goToTarget functions xref)
    TokenMenu.ToAddress =
      fun addr -> dispatch (goToAddress provider model fnAddr addr) }

let private subjectOf model loaded token =
  let words = tokenWords loaded token
  let fnAddr = loaded.FunctionAddress
  { TokenMenu.Word = words[token.WordIndex]
    TokenMenu.Words = words
    TokenMenu.Address =
      token.Range |> Option.map (fun r -> r.Min) |> Option.defaultValue fnAddr
    TokenMenu.FunctionEntry = Some fnAddr
    TokenMenu.Link = tryCommentLink model words token }

/// Opens the context menu of the given token, which the linear view shares.
/// Building the menu lifts the instruction, so it happens here, once per
/// request, rather than for every visible token on every render.
let private openTokenMenu provider model dispatch loaded token target =
  let subject = subjectOf model loaded token
  let nav = navigationOf provider model dispatch loaded.FunctionAddress
  let menu = TokenMenu.create provider model dispatch nav subject
  (VirtualDom.create menu :?> ContextMenu).Open target

let private onNodeContextRequested provider model dispatch loaded e =
  match (e: ContextRequestedEventArgs).Source with
  | :? CFGNodeVisual as node ->
    match e.TryGetPosition(node) with
    | true, p ->
      match node.TryFindToken p with
      | Some token ->
        openTokenMenu provider model dispatch loaded token node
        e.Handled <- true
      | None ->
        ()
    | false, _ ->
      ()
  | _ ->
    ()

/// Returns the message that goes to what the instruction in the given range,
/// whose disassembly is of the given words, refers to, if anything: the target
/// of its cross reference, or else where it branches, or else the address that
/// its comment names, as that of an instruction that computes an address does.
/// Falling through to the next instruction is no branch to follow.
let private tryFollowInstruction provider (model: Model) fnAddr range words =
  let addr, next = (range: B2R2.AddrRange).Min, range.Max + 1UL
  let primary =
    CrossReferenceState.tryGetCrossReferences model.CrossReferences
    |> Option.bind (fun xrefs ->
      CrossReferenceItem.tryPrimaryReference xrefs addr)
  match primary with
  | Some xref ->
    Some(CrossReferenceItem.goToTarget model.FunctionsByAddress xref)
  | None ->
    let info = (provider: ITokenContextProvider).GetInstructionInfo addr
    let branch = info.PCTargets |> Array.tryFind (fun t -> t <> next)
    let commentTarget = CrossReferenceItem.tryCommentAddress words
    branch
    |> Option.orElse commentTarget
    |> Option.map (goToAddress provider model fnAddr)

/// Returns the message that a double click on the given token of the given CFG
/// sends to follow what its instruction refers to, if anything.
let private tryFollowToken provider model loaded token =
  let words = tokenWords loaded token
  token.Range
  |> Option.bind (fun range ->
    let fnAddr = loaded.FunctionAddress
    tryFollowInstruction provider model fnAddr range words)

/// Returns the message that follows the token selected in the given CFG as a
/// double click on it does, if it refers to anything.
let tryFollowSelection provider model loaded =
  loaded.ViewState.SelectedToken
  |> Option.bind (tryFollowToken provider model loaded)

/// Returns the address that the references to the token selected in the given
/// CFG are to, or the entry of its function if nothing is selected.
let referredAddress (model: Model) loaded =
  match loaded.ViewState.SelectedToken with
  | Some({ Range = Some _ } as token) ->
    let subject = subjectOf model loaded token
    CrossReferenceItem.referredAddress
      model.CrossReferences subject.Word subject.Link subject.Address
  | _ ->
    loaded.FunctionAddress

let private onNodeDoubleTapped provider model dispatch loaded e =
  match (e: TappedEventArgs).Source with
  | :? CFGNodeVisual as node ->
    match node.TryFindToken(e.GetPosition node) with
    | Some({ Range = Some _ } as token) ->
      (* Following may take the view away before the button goes up, so the
         press that a pan starts from ends here. *)
      dispatch (CFGPaneMsg EndPan)
      tryFollowToken provider model loaded token |> Option.iter dispatch
      e.Handled <- true
    | _ ->
      ()
  | _ ->
    ()

let private nodeLayerView provider model dispatch state =
  let loaded = state.Loaded
  CFGNodeLayer.create [
    CFGNodeLayer.State state
    Tunnel.OnPointerPressed(onNodePressed dispatch)
    Control.onTapped (onNodeTapped dispatch)
    InputElement.onDoubleTapped (
      onNodeDoubleTapped provider model dispatch loaded
    )
    Tunnel.OnContextRequested(
      onNodeContextRequested provider model dispatch loaded
    )
  ] :> IView

let private graphCanvasView provider model vpSize dispatch loaded highlight =
  let viewportWidth, viewportHeight = vpSize
  let state =
    { Loaded = loaded
      Palette = model.Theme
      Viewport = Size(viewportWidth, viewportHeight)
      IsPanning = model.CFGIsPanning
      Highlight = highlight
      Dispatch = dispatch }
  let pan = model.CFGPressedPointer, model.CFGIsPanning
  GraphCanvas.create [
    Canvas.background model.Theme.Graph.Background
    Tunnel.OnPointerWheelChanged(onWheel dispatch)
    Tunnel.OnPointerPressed(onPressed dispatch)
    Control.onTapped (onTapped dispatch)
    Tunnel.OnPointerMoved(onMoved pan dispatch)
    Tunnel.OnPointerReleased(onReleased model.CFGIsPanning dispatch)
    Canvas.children [
      CFGEdgeLayer.create [ CFGEdgeLayer.State state ]
      nodeLayerView provider model dispatch state
    ]
  ]

let private onMinimapClick dispatch (minimap: MinimapStaticCache) viewState e =
  match (e: PointerPressedEventArgs).Source with
  | :? Control as ctrl ->
    let p = e.GetPosition ctrl
    let scale = minimap.Scale
    let gx = (p.X - minimap.OffsetX) / scale + viewState.GraphMinX
    let gy = (p.Y - minimap.OffsetY) / scale + viewState.GraphMinY
    dispatch (CFGPaneMsg(JumpPan(gx, gy)))
    let struct (sx, sy) = pointerXY e
    dispatch (CFGPaneMsg(StartPan(sx, sy)))
    e.Pointer.Capture ctrl
    e.Handled <- true
  | _ ->
    ()

let private onRectMoved dispatch minimapScale e =
  if isAnyButtonPressed e then
    let struct (x, y) = pointerXY e
    dispatch (CFGPaneMsg(MovePan(x, y, MinimapSpace minimapScale)))
    e.Handled <- true
  else
    dispatch (CFGPaneMsg EndPan)

let private onRectReleased dispatch (e: PointerReleasedEventArgs) =
  dispatch (CFGPaneMsg EndPan)
  match e.Source with
  | :? Control -> e.Pointer.Capture null
  | _ -> ()
  e.Handled <- true

let private minimapView model dispatch (minimap: MinimapStaticCache) viewState =
  Border.create [
    Border.width minimap.Width
    Border.height minimap.Height
    Border.background "#44000000"
    Border.borderBrush model.Theme.Panel.Border
    Border.borderThickness 1.0
    Border.cornerRadius 4.0
    Border.cursor (new Cursor(StandardCursorType.SizeAll))
    Border.child (
      Canvas.create [
        Canvas.width minimap.Width
        Canvas.height minimap.Height
        Canvas.background model.Theme.Panel.AltBackground
        Canvas.opacity 0.9
        Tunnel.OnPointerPressed(onMinimapClick dispatch minimap viewState)
        Tunnel.OnPointerMoved(onRectMoved dispatch minimap.Scale)
        Tunnel.OnPointerReleased(onRectReleased dispatch)
        Canvas.children [
          MinimapStaticLayer.create [
            Control.width minimap.Width
            Control.height minimap.Height
            Control.isHitTestVisible false
            MinimapStaticLayer.Cache minimap
            MinimapStaticLayer.Theme model.Theme
          ]
        ]
      ]
    )
  ]

let private onRectPressed dispatch e =
  let struct (x, y) = pointerXY e
  dispatch (CFGPaneMsg(StartPan(x, y)))
  match e.Source with
  | :? Control as ctrl -> e.Pointer.Capture ctrl
  | _ -> ()
  e.Handled <- true

let private minimapViewport model vpSize dispatch minimap viewState =
  let scale = minimap.Scale
  let viewportWidth, viewportHeight = vpSize
  let zoom, panX, panY = viewState.Zoom, viewState.PanX, viewState.PanY
  let minX, minY = viewState.GraphMinX, viewState.GraphMinY
  let offX, offY = minimap.OffsetX, minimap.OffsetY
  let graphLeft = -panX / zoom
  let graphTop = -panY / zoom
  let graphRight = (viewportWidth - panX) / zoom
  let graphBottom = (viewportHeight - panY) / zoom
  let minimapLeft = (graphLeft - minX) * scale + offX
  let minimapTop = (graphTop - minY) * scale + offY
  let minimapRight = (graphRight - minX) * scale + offX
  let minimapBottom = (graphBottom - minY) * scale + offY
  let minimapViewportWidth = minimapRight - minimapLeft
  let minimapViewportHeight = minimapBottom - minimapTop
  Border.create [
    Border.horizontalAlignment HorizontalAlignment.Right
    Border.verticalAlignment VerticalAlignment.Bottom
    Border.margin 12.0
    Border.child (
      Canvas.create [
        Canvas.width minimap.Width
        Canvas.height minimap.Height
        Canvas.clipToBounds true
        Canvas.children [
          Border.create [
            Canvas.left minimapLeft
            Canvas.top minimapTop
            Border.width minimapViewportWidth
            Border.height minimapViewportHeight
            Border.background Brushes.Transparent
            Border.borderBrush model.Theme.Graph.ViewportRect
            Border.borderThickness 3.0
            Border.cursor (new Cursor(StandardCursorType.SizeAll))
            Tunnel.OnPointerPressed(onRectPressed dispatch)
            Tunnel.OnPointerMoved(onRectMoved dispatch scale)
            Tunnel.OnPointerReleased(onRectReleased dispatch)
          ]
        ]
      ]
    )
  ]

let private minimapOverlayView model vpSize dispatch loaded =
  let viewState, minimap = loaded.ViewState, loaded.Minimap
  if viewState.ShowMinimap then
    [ Border.create [
        Border.horizontalAlignment HorizontalAlignment.Right
        Border.verticalAlignment VerticalAlignment.Bottom
        Border.margin 12.0
        Border.child (minimapView model dispatch minimap viewState)
      ] :> IView
      minimapViewport model vpSize dispatch minimap viewState ]
  else
    []

let private loadedView provider model vpSize dispatch loaded highlight =
  Border.create [
    Border.background model.Theme.Graph.Background
    Border.clipToBounds true
    Border.child (
      Grid.create [
        Grid.children [
          graphCanvasView provider model vpSize dispatch loaded highlight
          yield! minimapOverlayView model vpSize dispatch loaded
        ]
      ]
    )
  ]

let view tokenContextProvider pane (model: Model) dispatch =
  let viewKey =
    match pane.ActiveTab with
    | Some tab -> $"cfg-{tab.ID}"
    | None -> "cfg-none"
  Border.create [
    Border.background model.Theme.Graph.Background
    Border.borderThickness 0.0
    Border.child (
      match pane.ActiveTab with
      | Some { Content = CFGContent(_, NotLoaded) } ->
        unloadedView model "CFG is not loaded."
      | Some { Content = CFGContent(_, Loading _) } ->
        unloadedView model "CFG is now loading ..."
      | Some({ Content = CFGContent(_, Loaded loaded) } as tab) ->
        let highlight = SearchContext.tryGetHighlight model tab
        let show = loadedView tokenContextProvider model
        show pane.ContentViewportSize dispatch loaded highlight
      | _ ->
        unloadedView model "Select a function to view its CFG."
    )
  ] |> View.withKey viewKey :> IView
