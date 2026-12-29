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

module B2R2.RearEnd.BinExplore.GUI.Update

open System
open System.IO
open System.Threading.Tasks
open Avalonia.Controls
open Avalonia.Media
open Avalonia.Styling
open Avalonia.Threading
open B2R2
open B2R2.Collections
open B2R2.FrontEnd.BinFile
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.RearEnd.BinExplore
open B2R2.RearEnd.BinExplore.GUI.MVU
open B2R2.RearEnd.Visualization

let private dispatchOnUi dispatch msg =
  Dispatcher.UIThread.Post(fun () -> dispatch msg)

let private cmdOfSub sub: Cmd<Message> = [ sub ]

/// How many seconds the status bar shows a message.
let [<Literal>] private StatusMessageSeconds = 5.0

/// Shows the given message in the status bar for a while, after which the bar
/// goes back to the information of the loaded binary.
let private tellStatus (model: Model) message =
  let status = { MessageID = Guid.NewGuid(); Message = message }
  let expireLater dispatch =
    let expire () = dispatch (ExpireStatusMsg status.MessageID)
    let duration = TimeSpan.FromSeconds StatusMessageSeconds
    DispatcherTimer.RunOnce(expire, duration) |> ignore
  { model with StatusMessage = Some status }, cmdOfSub expireLater

let private getBinarySource (arbiter: Arbiter<_, _>) (model: Model) =
  match model.SelectedBinaryID with
  | Some id ->
    arbiter.ForBinary id
  | None ->
    { new IBinarySource<_, _> with
        member _.GetBinaryBrew() = Error "No binary is selected." }

let private deferHexdumpScrollCmd tabID offsetY: Cmd<Message> =
  cmdOfSub (fun dispatch ->
    Dispatcher.UIThread.Post(
      (fun () ->
        Dispatcher.UIThread.Post(
          (fun () ->
            dispatch (TabMsg(tabID, HexdumpPaneMsg(SetScrollOffset offsetY)))),
          DispatcherPriority.Background
        )),
      DispatcherPriority.Background
    ))

let private isUnderway (request: BinaryLoad) =
  match request.State with
  | ResolvingTarget | LoadingBinary -> true
  | _ -> false

let private updateLoad (model: Model) requestID update =
  let loads =
    model.BinaryLoads |> List.map (fun request ->
      if request.RequestID = requestID then update request else request)
  { model with BinaryLoads = loads }

let private startLoadWorkflowCmd (arbiter: Arbiter<_, _>) requestID target =
  cmdOfSub (fun dispatch ->
    let operation = arbiter.OpenBinaryAsync(target, requestID = requestID)
    Async.Start(async {
      try
        match! operation |> Async.AwaitTask with
        | Ok info ->
          dispatchOnUi dispatch (OpenBinaryCompleted(requestID, info))
        | Error reason ->
          dispatchOnUi dispatch (OpenBinaryFailed(requestID, reason))
      with ex ->
        dispatchOnUi dispatch (OpenBinaryFailed(requestID, ex.Message))
    }))

let private openTarget arbiter model requestID (target: BinaryTarget) =
  let model =
    updateLoad model requestID (fun request ->
      { request with Slice = target.Slice; State = LoadingBinary })
  model, startLoadWorkflowCmd arbiter requestID target

(* A slice wanted by name, as one opened lately is, is opened without asking
   as long as the file still holds it. *)
let private resolveRequest (arbiter: Arbiter<_, _>) (request: BinaryLoad) =
  let path = request.Path
  match request.WantedSlice |> Option.map (BinaryTarget.choose path) with
  | Some(Resolved _ as resolution) -> resolution
  | _ -> arbiter.ResolveTarget path

let private resolveTargetCmd arbiter (request: BinaryLoad) =
  let requestID = request.RequestID
  cmdOfSub (fun dispatch ->
    Async.Start(async {
      let resolution = resolveRequest arbiter request
      dispatchOnUi dispatch (BinaryTargetResolved(requestID, resolution))
    }))

(* A file is looked at before it is opened, unless the slice of it to open has
   been chosen already, since no slice of a universal binary of several is
   opened unasked. *)
let private startLoad arbiter model (request: BinaryLoad) =
  match request.Slice with
  | Some _ ->
    let target: BinaryTarget = { Path = request.Path; Slice = request.Slice }
    openTarget arbiter model request.RequestID target
  | None ->
    let model =
      updateLoad model request.RequestID (fun request ->
        { request with State = ResolvingTarget })
    model, resolveTargetCmd arbiter request

let private startNextBinaryLoad arbiter (model: Model) =
  if model.BinaryLoads |> List.exists isUnderway then
    model, Cmd.none
  else
    match model.BinaryLoads |> List.tryFind (fun r -> r.State = Queued) with
    | Some request -> startLoad arbiter model request
    | None -> model, Cmd.none

let private growBinaryList (model: Model) =
  let count = model.BinaryOrder.Length + model.BinaryLoads.Length
  { model with
      BinaryListHeight =
        model.BinaryListHeight
        |> Option.map (max (NavigationPanel.requiredHeight count)) }

(* Only a file opened whole is merely selected when it is opened again. A
   universal binary is asked about again even with a slice of it open, which
   is how another slice of it gets opened. *)
let private isOpenWhole path (binary: BinaryModel) =
  let target = binary.Info.Target
  Option.isNone target.Slice && BinaryLoad.samePath target.Path path

let private enqueueRequest (model: Model) (request: BinaryLoad) =
  let exists =
    model.Binaries |> Map.exists (fun _ b -> isOpenWhole request.Path b)
  let pending =
    model.BinaryLoads |> List.tryFind (fun r ->
      BinaryLoad.samePath r.Path request.Path)
  match exists, pending with
  | true, _ ->
    model
  | false, Some { State = BinaryLoadState.LoadFailed _ }
  | false, Some { State = LoadCanceled } ->
    let loads =
      model.BinaryLoads |> List.map (fun r ->
        if BinaryLoad.samePath r.Path request.Path then request else r)
    { model with BinaryLoads = loads }
  | false, Some _ ->
    model
  | false, None ->
    { model with BinaryLoads = model.BinaryLoads @ [ request ] }

let private enqueueBinary model path =
  if String.IsNullOrWhiteSpace path then model
  else enqueueRequest model (BinaryLoad.create path)

let private tryFindExistingBinary (model: Model) paths =
  paths
  |> List.tryLast
  |> Option.map BinaryLoad.create
  |> Option.bind (fun request ->
    model.Binaries.Values |> Seq.tryFind (isOpenWhole request.Path))

let private rememberBinaries opened model =
  { model with
      RecentBinaries =
        UserPreferences.record preferencePath opened model.RecentBinaries }

let private rememberTarget target model =
  rememberBinaries [ RecentBinary.ofTarget target ] model

let openBinaries arbiter model paths =
  let model, selectCmd =
    match tryFindExistingBinary model paths with
    | Some binary ->
      let model = rememberTarget binary.Info.Target model
      model, Cmd.ofMsg (Message.SelectBinary binary.Info.BinaryID)
    | None ->
      model, Cmd.none
  let model = List.fold enqueueBinary model paths
  let model, loadCmd =
    { model with StatusMessage = None }
    |> growBinaryList
    |> startNextBinaryLoad arbiter
  model, Cmd.batch [ selectCmd; loadCmd ]

let private tryFindOpenRecent (model: Model) (recent: RecentBinary) =
  model.Binaries.Values |> Seq.tryFind (fun binary ->
    let opened = RecentBinary.ofTarget binary.Info.Target
    BinaryLoad.samePath opened.FilePath recent.FilePath
    && opened.SliceName = recent.SliceName)

let private enqueueRecent arbiter model (recent: RecentBinary) =
  let request =
    { BinaryLoad.create recent.FilePath with WantedSlice = recent.SliceName }
  let model = enqueueRequest model request
  { model with StatusMessage = None }
  |> growBinaryList
  |> startNextBinaryLoad arbiter

(* A slice opened lately is opened again at that slice without asking. *)
let openRecentBinary arbiter model (recent: RecentBinary) =
  match recent.SliceName, tryFindOpenRecent model recent with
  | None, _ ->
    openBinaries arbiter model [ recent.FilePath ]
  | Some _, Some binary ->
    let model = rememberBinaries [ recent ] model
    model, Cmd.ofMsg (Message.SelectBinary binary.Info.BinaryID)
  | Some _, None ->
    enqueueRecent arbiter model recent

let retryBinaryLoad arbiter (model: Model) requestID =
  let loads =
    model.BinaryLoads |> List.map (fun request ->
      match request.State with
      | BinaryLoadState.LoadFailed _ | LoadCanceled
        when request.RequestID = requestID ->
        { request with RequestID = Guid.NewGuid(); State = Queued }
      | _ ->
        request)
  { model with BinaryLoads = loads } |> startNextBinaryLoad arbiter

let cancelBinaryLoad (arbiter: Arbiter<_, _>) model requestID =
  let loads =
    model.BinaryLoads |> List.map (fun request ->
      if request.RequestID <> requestID then
        request
      else
        match request.State with
        | Queued | ResolvingTarget ->
          { request with State = LoadCanceled }
        | LoadingBinary when arbiter.CancelBinaryLoad requestID ->
          { request with State = LoadCanceled }
        | _ ->
          request)
  { model with BinaryLoads = loads } |> startNextBinaryLoad arbiter

let dismissBinaryLoad (model: Model) requestID =
  let loads =
    model.BinaryLoads |> List.filter (fun request ->
      match request.State with
      | BinaryLoadState.LoadFailed _ | LoadCanceled | ChoosingSlice _ ->
        request.RequestID <> requestID
      | _ ->
        true)
  { model with BinaryLoads = loads }, Cmd.none

(* An answer for a load no longer waiting on one, as a load canceled while the
   file was being looked at is, is dropped. *)
let binaryTargetResolved arbiter (model: Model) requestID resolution =
  let isResolving (request: BinaryLoad) =
    request.RequestID = requestID && request.State = ResolvingTarget
  if model.BinaryLoads |> List.exists isResolving then
    match resolution with
    | Resolved target ->
      openTarget arbiter model requestID target
    | Ambiguous slices ->
      updateLoad model requestID (fun request ->
        { request with State = ChoosingSlice slices })
      |> startNextBinaryLoad arbiter
    | Unresolvable reason ->
      updateLoad model requestID (fun request ->
        { request with State = BinaryLoadState.LoadFailed reason })
      |> startNextBinaryLoad arbiter
  else
    model, Cmd.none

let chooseSlice arbiter model requestID slice =
  updateLoad model requestID (fun request ->
    match request.State with
    | ChoosingSlice _ -> { request with Slice = Some slice; State = Queued }
    | _ -> request)
  |> startNextBinaryLoad arbiter

let private startLinearAnalysisCmd source request sections fontSize =
  cmdOfSub (fun dispatch ->
    Async.Start(async {
      try
        match (source: IBinarySource<_, _>).GetBinaryBrew() with
        | Ok brew ->
          let doc = LinearDocument.load brew sections
          let state = LinearViewState.ofDocument doc fontSize
          dispatchOnUi dispatch (LinearAnalysisCompleted(request, doc, state))
        | _ ->
          dispatchOnUi dispatch
          <| LinearAnalysisFailed(request, "Failed to get loaded file.")
      with ex ->
        dispatchOnUi dispatch (LinearAnalysisFailed(request, ex.Message))
    }))

let private ensureLinearAnalysis arbiter (model: Model) id =
  match Map.tryFind id model.Binaries with
  | Some binary
    when binary.Hexdump.IsSome
      && binary.LinearDocument.IsNone
      && binary.LinearRequest.IsNone ->
    let request = AnalysisRequest.create id
    let source = (arbiter: Arbiter<_, _>).ForBinary id
    let model =
      Model.mapBinary id (fun binary ->
        { binary with
            LinearRequest = Some request
            LinearError = None }) model
    let cmd =
      startLinearAnalysisCmd
        source request binary.Sections model.Theme.Font.Monospace.FontSize
    model, cmd
  | _ ->
    model, Cmd.none

let [<Literal>] private XRefPollInterval = 250

let private finalCrossReferenceState (job: CrossReferenceJob) =
  match job.All.Status with
  | TaskStatus.RanToCompletion ->
    Some(CrossReferenceState.Ready job.All.Result)
  | TaskStatus.Faulted ->
    let reason = job.All.Exception.GetBaseException().Message
    Some(CrossReferenceState.Failed reason)
  | _ ->
    None (* The session that started the collection has closed. *)

/// Reports how many functions the given collection has done whenever the
/// number changes from the given one, until the collection ends.
let rec private pollCrossReferences report job calls reported =
  async {
    let job: CrossReferenceJob = job
    let finished = job.Finished
    if job.All.IsCompleted then
      finalCrossReferenceState job |> Option.iter report
    elif finished = reported then
      do! Async.Sleep XRefPollInterval
      return! pollCrossReferences report job calls reported
    else
      report (CrossReferenceState.CallsReady(calls, finished, job.Total))
      do! Async.Sleep XRefPollInterval
      return! pollCrossReferences report job calls finished
  }

/// Reports how far the given collection of the cross references of the given
/// binary goes, until it ends.
let private watchCrossReferencesCmd id (job: CrossReferenceJob) =
  cmdOfSub (fun dispatch ->
    let report state = dispatchOnUi dispatch (CrossReferencesUpdated(id, state))
    Async.Start(async {
      try
        let! calls = Async.AwaitTask job.Calls
        return! pollCrossReferences report job calls -1
      with e ->
        report (CrossReferenceState.Failed e.Message)
    }))

/// Gives each import of the given binary the references to it that have come
/// so far, in the order of the instructions that make them.
let private referToImports (binary: BinaryModel) =
  let state = binary.CrossReferences
  let referencesOf item =
    ImportItem.addresses item
    |> CrossReferenceItem.listAllToAny binary.FunctionsByAddress state
    |> Array.sortBy (fun (_, xref) -> xref.Source)
  let imports = binary.ImportList
  { binary with
      ImportList = ImportListState.withReferences referencesOf state imports }

(* Only the count of the functions done differs between two states that come one
   after the other in the middle of the collection. *)
let private setCrossReferenceState id state model =
  let set (binary: BinaryModel) =
    let last = binary.CrossReferences
    let binary = { binary with CrossReferences = state }
    match last, state with
    | CrossReferenceState.CallsReady(last, _, _),
      CrossReferenceState.CallsReady(xrefs, _, _)
      when Object.ReferenceEquals(last, xrefs) -> binary
    | _ -> referToImports binary
  Model.mapBinary id set model

/// Starts collecting the cross references of the given binary in the
/// background, unless it already has.
let private ensureCrossReferences (arbiter: Arbiter<_, _>) model id =
  match Map.tryFind id (model: Model).Binaries with
  | Some { CrossReferences = CrossReferenceState.NotStarted } ->
    match arbiter.GetCrossReferences(id: BinaryID) with
    | Ok job ->
      let model = setCrossReferenceState id CrossReferenceState.Started model
      model, watchCrossReferencesCmd id job
    | Error reason ->
      let failed = CrossReferenceState.Failed reason
      setCrossReferenceState id failed model, Cmd.none
  | _ ->
    model, Cmd.none

let private mkText typeface fontSize text =
  FormattedText(
    text,
    Globalization.CultureInfo.CurrentCulture,
    FlowDirection.LeftToRight,
    typeface,
    fontSize,
    Brushes.Black
  )

let [<Literal>] private MinHexdumpFontSize = 8.0

let [<Literal>] private MaxHexdumpFontSize = 32.0

let [<Literal>] private MinLinearFontSize = 8.0

let [<Literal>] private MaxLinearFontSize = 32.0

let private clampHexdumpFontSize fontSize =
  max MinHexdumpFontSize (min MaxHexdumpFontSize fontSize)

let private clampLinearFontSize fontSize =
  max MinLinearFontSize (min MaxLinearFontSize fontSize)

let private measureMaxCharSizeWithFontSize model fontSize =
  let fontFamily = FontFamily model.Theme.Font.Monospace.FontFamily
  let typeface = Typeface fontFamily
  let txt = mkText typeface fontSize "M"
  txt.Width, txt.Height

let private measureMaxCharSize model =
  measureMaxCharSizeWithFontSize model model.Theme.Font.Monospace.FontSize

let private clampLinearScrollState linearViewState =
  let contentHeight = LinearViewState.totalHeight linearViewState
  let maxScrollOffset = max 0.0 (contentHeight - linearViewState.ViewportHeight)
  { linearViewState with
      ScrollOffsetY =
        max 0.0 (min maxScrollOffset linearViewState.ScrollOffsetY) }

let private initializeLinearView model linearDoc (state: LinearViewState) =
  let viewportWidth, viewportHeight = (model: Model).ContentViewportSize
  let fontSize =
    if state.FontSize > 0.0 then state.FontSize
    else model.Theme.Font.Monospace.FontSize
  let charWidth, rowHeight =
    if state.CharWidth > 0.0 && state.RowHeight > 0.0 then
      state.CharWidth, state.RowHeight
    else
      measureMaxCharSizeWithFontSize model fontSize
  { state with
      ViewportWidth = viewportWidth
      ViewportHeight = viewportHeight
      FontSize = fontSize
      CharWidth = charWidth
      RowHeight = rowHeight }
  |> LinearViewState.rebuildUniformLayout rowHeight linearDoc

let private computeHexBytesPerRow viewState =
  let charWidth = max viewState.CharWidth 1.0
  let viewportChars = max 0.0 ((viewState.ViewportWidth - 16.0) / charWidth)
  let addressChars = float (viewState.AddressDigits + 3)
  let asciiGapChars = 2.0
  let perByteChars = 4.0
  let bytes =
    floor ((viewportChars - addressChars - asciiGapChars) / perByteChars)
    |> int
  let quantized = if bytes <= 4 then 4 else bytes / 4 * 4
  max 4 quantized

let private computeHexTotalRows hexdump viewState =
  let doc = hexdump.Document
  let bytesPerRow = max 1 viewState.BytesPerRow
  if doc.Length <= 0L then 0L
  else (doc.Length + int64 bytesPerRow - 1L) / int64 bytesPerRow

let private clampHexScrollState hexdump viewState =
  let totalRows = computeHexTotalRows hexdump viewState
  let rowHeight = max viewState.RowHeight 1.0
  let contentHeight = float totalRows * rowHeight
  let maxScrollOffset = max 0.0 (contentHeight - viewState.ViewportHeight)
  let scrollOffsetY = max 0.0 (min maxScrollOffset viewState.ScrollOffsetY)
  let scrollRow = int64 (floor (scrollOffsetY / rowHeight))
  { viewState with ScrollOffsetY = scrollOffsetY; ScrollRow = scrollRow }

let private initializeHexdumpTabView (model: Model) hexdump =
  let view = hexdump.View
  let viewportWidth, viewportHeight = model.ContentViewportSize
  let fontSize =
    if view.FontSize > 0.0 then clampHexdumpFontSize view.FontSize
    else model.Theme.Font.Monospace.FontSize
  let charWidth, rowHeight =
    if view.CharWidth > 0.0 && view.RowHeight > 0.0 then
      view.CharWidth, view.RowHeight
    else
      measureMaxCharSizeWithFontSize model fontSize
  let nextView =
    { view with
        ViewportWidth = viewportWidth
        ViewportHeight = viewportHeight
        FontSize = fontSize
        CharWidth = charWidth
        RowHeight = rowHeight }
  { hexdump with
      View =
        { nextView with
            BytesPerRow =
              if viewportWidth > 0.0 then computeHexBytesPerRow nextView
              else nextView.BytesPerRow } }

let private prepareHexdumpViewForActivation hexdump =
  let viewState = hexdump.View
  { hexdump with
      View =
        { viewState with
            ScrollGuard =
              if viewState.ScrollOffsetY > 0.0 then
                IgnoreNextProgrammatic viewState.ScrollOffsetY
              else
                NoScrollGuard } }

let private activateHexdumpView (model: Model) =
  initializeHexdumpTabView model >> prepareHexdumpViewForActivation

let private buildSectionRange sections =
  match sections with
  | [] -> NoSection
  | [ sec ] -> SingleSection sec
  | [ sec1; sec2 ] -> MultipleSections(sec1, sec2)
  | _ -> MultipleSections(List.head sections, List.last sections)

let private isLinkageSectionName = function
  | ".plt" | ".plt.sec" | ".plt.got"
  | ".got" | ".got.plt"
  | ".dynamic"
  | ".rela.plt" | ".rel.plt" -> true
  | _ -> false

let private isExceptionSectionName = function
  | ".eh_frame" | ".eh_frame_hdr" | ".gcc_except_table"
  | ".ARM.exidx" | ".ARM.extab" -> true
  | _ -> false

let private selectionHighlightSpec (theme: Theme) (sec: BinSection) =
  if isExceptionSectionName sec.Name then
    struct (theme.Hex.ExceptionArea, 8)
  elif isLinkageSectionName sec.Name then
    struct (theme.Hex.LinkageArea, 9)
  elif sec.Permission.HasFlag Permission.Executable then
    struct (theme.Hex.CodeArea, 10)
  elif sec.Permission.HasFlag Permission.Readable
       && sec.Kind <> MetadataSection then
    if sec.Permission.HasFlag Permission.Writable then
      struct (theme.Hex.WritableDataArea, 7)
    else
      struct (theme.Hex.ReadOnlyDataArea, 7)
  else
    struct (theme.Hex.MetadataArea, 6)

let private buildSpans (theme: Theme) (file: IBinFile) =
  let fileLength = int64 file.RawBytes.Length
  [ for sec in BinFileOps.getSections file do
      match sec.Offset with
      | Some offset when sec.FileSize > 0UL ->
        let start = int64 offset
        let length = int64 sec.FileSize
        if start >= 0L && start < fileLength then
          let length = min length (fileLength - start)
          let struct (bg, prio) = selectionHighlightSpec theme sec
          { Start = start
            Length = length
            Foreground = None
            Background = Some bg
            Priority = prio }
        else
          ()
      | _ ->
        () ]

let private buildHexAnnotations theme (file: IBinFile) (state: HexdumpState) =
  { state with AnnotationSpans = buildSpans theme file }

(* A slice of a universal binary is named beside the format, since the file
   alone does not say which of its slices is the one in view. *)
let private formatOf (info: BinaryInfo) (file: IBinFile) =
  let format = FileFormat.toString file.Format
  match info.Target.Slice with
  | Some slice -> $"{format} {slice.ArchName}"
  | None -> format

let private buildLoadedBinaryModel source model info =
  let binary = BinaryModel.init info
  match API.getFunctions source true,
        API.getSections source,
        API.getFile source with
  | Ok fns, Ok secs, Ok file ->
    let externalNames =
      match API.getFunctions source false with
      | Ok fns -> fns |> Array.map (fun fn -> fn.EntryPoint, fn.Name)
      | Error _ -> [||]
    let numDigits = (file.ISA.WordSize |> WordSize.toByteWidth) * 2
    let fontSize = model.Theme.Font.Monospace.FontSize
    let hexdump =
      HexdumpState.ofBytes file.BaseAddress file.RawBytes numDigits fontSize
      |> buildHexAnnotations model.Theme file
      |> initializeHexdumpTabView model
    let functionItems =
      fns |> Array.map (FunctionItem.ofFunction file) |> List.ofArray
    { BinaryModel.withFunctions functionItems externalNames binary with
        Sections = SectionItem.ofSections secs
        ImportList = ImportListState.create (ImportItem.ofFile file)
        Hexdump = Some hexdump
        StatusBarState = FileLoaded(info.Target.Path, formatOf info file) }
  | Error reason, _, _
  | _, Error reason, _
  | _, _, Error reason ->
    { binary with StatusBarState = MessageOnly reason }

let private activateLoadedBinary arbiter (model: Model) id =
  match Map.tryFind id model.Binaries with
  | Some binary ->
    let model =
      { model with
          SelectedBinaryID = Some id
          DraggingTab = None
          StatusMessage = None }
    let existing =
      binary.LastActiveTabID
      |> Option.bind (Model.tryFindTab model)
      |> Option.orElseWith (fun () ->
        Model.tryFindBinaryTab id Tab.isLinearView model)
      |> Option.orElseWith (fun () ->
        Model.tryFindBinaryTab id (fun _ -> true) model)
    let model =
      match existing with
      | Some(paneID, _, tab, _) ->
        Model.mapPaneByID paneID
          (fun pane -> { pane with ActiveTab = Some tab })
          { model with FocusedPaneID = Some paneID }
      | None when binary.Hexdump.IsSome ->
        let tab = Tab.ofLinearView id
        Model.mapFocusedPane (fun pane ->
          { pane with
              ActiveTab = Some tab
              OpenTabs = pane.OpenTabs @ [ tab ] }) model
      | None ->
        model
    let model =
      match model.ActiveTab with
      | Some tab when tab.BinaryID = id -> Model.followFocusedTab model
      | _ -> model
    let model, linearCmd = ensureLinearAnalysis arbiter model id
    let model, xrefCmd = ensureCrossReferences arbiter model id
    model, Cmd.batch [ linearCmd; xrefCmd ]
  | None ->
    model, Cmd.none

let initializeSession (arbiter: Arbiter<_, _>) model =
  let snapshot = arbiter.GetSessionSnapshot()
  let binaries =
    snapshot.Binaries
    |> List.map (fun info ->
      let source = arbiter.ForBinary info.BinaryID
      info.BinaryID, buildLoadedBinaryModel source model info)
    |> Map.ofList
  let model =
    let order = snapshot.Binaries |> List.map (fun info -> info.BinaryID)
    { model with
        Binaries = binaries
        BinaryOrder = order }
  let opened =
    snapshot.Binaries
    |> List.rev
    |> List.map (fun info -> RecentBinary.ofTarget info.Target)
  let model = rememberBinaries opened model
  match snapshot.CurrentBinaryID with
  | Some id -> activateLoadedBinary arbiter model id
  | None -> model, Cmd.none

/// Opens the given files once the session is shown.
let openOnStart paths (model: Model, cmd) =
  if List.isEmpty paths then model, cmd
  else model, Cmd.batch [ cmd; Cmd.ofMsg (OpenBinaries paths) ]

let private isActiveBinaryLoad (model: Model) requestID =
  model.BinaryLoads |> List.exists (fun request ->
    request.RequestID = requestID && request.State = LoadingBinary)

let openBinaryCompleted arbiter model requestID (info: BinaryInfo) =
  let arbiter: Arbiter<_, _> = arbiter
  if isActiveBinaryLoad model requestID then
    let id = info.BinaryID
    let model =
      { model with
          BinaryLoads =
            model.BinaryLoads |> List.filter (fun request ->
              request.RequestID <> requestID) }
    let model =
      if Map.containsKey id model.Binaries then
        model
      else
        let source = arbiter.ForBinary id
        let binary = buildLoadedBinaryModel source model info
        { model with
            Binaries = Map.add id binary model.Binaries
            BinaryOrder = model.BinaryOrder @ [ id ] }
        |> growBinaryList
    let model = rememberTarget info.Target model
    let model, analysisCmd = activateLoadedBinary arbiter model id
    let model, loadCmd = startNextBinaryLoad arbiter model
    model, Cmd.batch [ analysisCmd; loadCmd ]
  else
    model, Cmd.none

let openBinaryFailed arbiter model requestID reason =
  if isActiveBinaryLoad model requestID then
    let loads =
      model.BinaryLoads |> List.map (fun request ->
        if request.RequestID = requestID then
          { request with State = BinaryLoadState.LoadFailed reason }
        else
          request)
    { model with BinaryLoads = loads } |> startNextBinaryLoad arbiter
  else
    model, Cmd.none

let closeWorkspace (arbiter: Arbiter<_, _>) (model: Model) =
  arbiter.CloseSession()
  let rootPane = Pane.createLeaf ()
  { model with
      Binaries = Map.empty
      BinaryOrder = []
      SelectedBinaryID = None
      BinaryLoads = []
      RootPane = rootPane
      FocusedPaneID = Some rootPane.ID
      DraggingTab = None
      CFGIsPanning = false
      CFGPressedPointer = None
      CFGPanPointer = None
      StatusMessage = None }, Cmd.none

let private tryGetSelectedFileOffsetRange selection =
  let startOffset = min selection.Anchor selection.Caret
  let endOffset = max selection.Anchor selection.Caret
  let maxOffset = int64 UInt32.MaxValue
  if startOffset < 0L || endOffset < 0L then None
  elif startOffset > maxOffset || endOffset > maxOffset then None
  else Some(uint32 startOffset, uint32 endOffset)

let private findSectionRange (f: IBinFile) (sOff: uint32) (eOff: uint32) =
  match BinFileOps.tryFindSectionNameByOffset f sOff,
        BinFileOps.tryFindSectionNameByOffset f eOff with
  | Ok secStart, Ok secEnd when secStart = secEnd -> [ secStart ]
  | Ok secStart, Ok secEnd -> [ secStart; secEnd ]
  | _ -> []

let private mkOffsetRangeInfo sOff eOff sections =
  { Range = { Start = sOff; End = eOff }
    SectionRange = buildSectionRange sections }

let private tryGetOffsetRangeInfo source (sOff: uint32) (eOff: uint32) =
  match API.getFile source with
  | Ok file ->
    let sec = findSectionRange file sOff eOff
    Some(mkOffsetRangeInfo sOff eOff sec)
  | Error _ ->
    None

let private tryGetVisibleFileOffsetRange hexdump =
  match HexdumpState.tryGetVisibleByteRange hexdump with
  | Some(startOffset, endOffset) ->
    let maxOffset = int64 UInt32.MaxValue
    if startOffset > maxOffset then None
    else Some(uint32 startOffset, uint32 (min maxOffset endOffset))
  | None ->
    None

let private tryGetVisibleLinearOffsetRange linearDoc linearViewState =
  LinearProjection.tryGetVisibleFileOffsetRange linearDoc linearViewState
  |> Option.map (fun (startOffset, endOffset) ->
    uint32 startOffset, uint32 endOffset)

let private tryGetSelectionOffsetRangeInfo arbiter (model: Model) =
  let source = getBinarySource arbiter model
  match model.ActiveTab, model.Hexdump with
  | Some { Content = HexContent }, Some { Selection = Some sel } ->
    tryGetSelectedFileOffsetRange sel
    |> Option.bind (fun (sOff, eOff) -> tryGetOffsetRangeInfo source sOff eOff)
  | Some { Content = CFGContent(func, Loaded st) }, _ ->
    match st.ViewState.SelectedToken with
    | Some { Range = Some range } ->
      tryGetOffsetRangeInfo source (uint32 range.Min) (uint32 range.Max)
    | _ ->
      tryGetOffsetRangeInfo
        source
        (uint32 func.OffsetRange.Value.Min)
        (uint32 func.OffsetRange.Value.Max)
  | _ ->
    None

let private tryGetViewportOffsetRangeInfo arbiter (model: Model) =
  let source = getBinarySource arbiter model
  match model.ActiveTab with
  | Some { Content = LinearContent } ->
    match model.LinearDocument, model.LinearViewState with
    | Some doc, Some state ->
      tryGetVisibleLinearOffsetRange doc state
      |> Option.bind (fun (sOff, eOff) ->
        tryGetOffsetRangeInfo source sOff eOff)
    | _ ->
      None
  | _ ->
    match model.Hexdump, Model.tryFindSelectedBinaryTab Tab.isHexdump model with
    | Some hexdump, Some _ ->
      tryGetVisibleFileOffsetRange hexdump
      |> Option.bind (fun (sOff, eOff) ->
        tryGetOffsetRangeInfo source sOff eOff)
    | _ ->
      None

let private syncOffsetSnapshotWithActiveTab arbiter (model: Model) =
  match model.ActiveTab with
  | Some tab when Some tab.BinaryID <> model.SelectedBinaryID ->
    model
  | _ ->
    let snapshot =
      { Selection = tryGetSelectionOffsetRangeInfo arbiter model
        Viewport = tryGetViewportOffsetRangeInfo arbiter model }
    Model.mapSelectedBinary (fun binary ->
      { binary with OffsetSnapshot = snapshot }) model

let linearAnalysisFailed (model: Model) request reason =
  let request: AnalysisRequest = request
  match Map.tryFind request.BinaryID model.Binaries with
  | Some binary when binary.LinearRequest = Some request ->
    let reason = $"Failed to analyze linear view: {reason}"
    Model.mapBinary request.BinaryID (fun binary ->
      { binary with
          LinearRequest = None
          LinearError = Some reason }) model, Cmd.none
  | _ ->
    model, Cmd.none

let private replaceTabByID tabID newTab oldTab =
  if oldTab.ID = tabID then newTab else oldTab

let private replaceTabReferences (model: Model) tab =
  let paneID =
    Pane.tryFindLeafByTabID tab.ID model.RootPane
    |> Option.defaultValue (Model.getFocusedPaneID model)
  Model.mapPaneByID paneID (fun pane ->
    let opens = pane.OpenTabs |> List.map (replaceTabByID tab.ID tab)
    let preview = pane.PreviewTab |> Option.map (replaceTabByID tab.ID tab)
    let active = pane.ActiveTab |> Option.map (replaceTabByID tab.ID tab)
    { pane with
        OpenTabs = opens
        PreviewTab = preview
        ActiveTab = active }) model

let private activateOrOpenTab predicate createTab (model: Model) =
  match model.SelectedBinaryID with
  | Some id ->
    match Model.tryFindBinaryTab id predicate model with
    | Some(paneID, _, tab, _) ->
      Model.mapPaneByID paneID
        (fun pane -> { pane with ActiveTab = Some tab })
        { model with FocusedPaneID = Some paneID }
      |> Model.followFocusedTab
    | None ->
      let tab = createTab id
      Model.mapFocusedPane (fun pane ->
        { pane with
            ActiveTab = Some tab
            OpenTabs = pane.OpenTabs @ [ tab ] }) model
      |> Model.followFocusedTab
  | None ->
    model

let openHexdumpTab arbiter (model: Model) =
  match model.Hexdump with
  | Some hexdump ->
    Model.mapSelectedBinary (fun binary ->
      { binary with Hexdump = Some(activateHexdumpView model hexdump) }) model
    |> activateOrOpenTab Tab.isHexdump Tab.ofHexdump
    |> syncOffsetSnapshotWithActiveTab arbiter, Cmd.none
  | None ->
    model, Cmd.none

let openLinearViewTab arbiter (model: Model) =
  match model.SelectedBinaryID with
  | Some id ->
    let model, cmd = ensureLinearAnalysis arbiter model id
    let model =
      match model.LinearDocument, model.LinearViewState with
      | Some doc, Some state ->
        let state = initializeLinearView model doc state
        Model.mapSelectedBinary (fun binary ->
          { binary with LinearViewState = Some state }) model
      | _ ->
        model
    activateOrOpenTab Tab.isLinearView Tab.ofLinearView model
    |> syncOffsetSnapshotWithActiveTab arbiter, cmd
  | None ->
    model, Cmd.none

let private mapCFGTabState newState (tab: Tab) =
  match tab.Content with
  | CFGContent(func, _) -> { tab with Content = CFGContent(func, newState) }
  | _ -> tab

let private createMinimapCache (model: Model) viewState cfg =
  MinimapStaticCache.create model.ContentViewportSize viewState cfg

let private refreshCFGTabMinimap (model: Model) tab =
  match tab.Content with
  | CFGContent(fn, Loaded loaded) ->
    let loaded =
      { loaded with
          Minimap = createMinimapCache model loaded.ViewState loaded.Graph }
    { tab with Content = CFGContent(fn, Loaded loaded) }
  | _ ->
    tab

let private refreshCFGTabMinimapForViewport viewportSize tab =
  match tab.Content with
  | CFGContent(fn, Loaded loaded) ->
    let loaded =
      { loaded with
          Minimap =
            MinimapStaticCache.create
              viewportSize loaded.ViewState loaded.Graph }
    { tab with Content = CFGContent(fn, Loaded loaded) }
  | _ ->
    tab

let private updateHexdumpState arbiter (model: Model) update =
  match model.Hexdump with
  | Some hexdump ->
    let hexdump =
      update hexdump
      |> fun state ->
        let view = clampHexScrollState state state.View
        { state with View = view }
    Model.mapSelectedBinary (fun b -> { b with Hexdump = Some hexdump }) model
    |> syncOffsetSnapshotWithActiveTab arbiter
  | _ ->
    model

let private updateHexViewState arbiter (model: Model) updateView =
  updateHexdumpState arbiter model (fun hexdump ->
    let view = updateView hexdump.View
    { hexdump with View = view }), Cmd.none

let private syncHexViewportWithLinear (model: Model) =
  match model.LinearDocument, model.LinearViewState, model.Hexdump with
  | Some doc, Some state, Some hexdump ->
    match LinearProjection.tryGetTopVisibleFileOffset doc state with
    | Some offset ->
      let row = int64 offset / int64 (max 1 hexdump.View.BytesPerRow)
      let rowHeight = max hexdump.View.RowHeight 1.0
      let view =
        { hexdump.View with
            ScrollRow = row
            ScrollOffsetY = float row * rowHeight
            ScrollGuard = NoScrollGuard }
        |> clampHexScrollState hexdump
      Model.mapSelectedBinary (fun binary ->
        { binary with Hexdump = Some { hexdump with View = view } }) model
    | None ->
      model
  | _ ->
    model

let private updateLinearViewState arbiter (model: Model) update =
  match model.LinearDocument, model.LinearViewState with
  | Some doc, Some state ->
    let linearViewState =
      update doc state
      |> fun state -> clampLinearScrollState state
    Model.mapSelectedBinary (fun binary ->
      { binary with LinearViewState = Some linearViewState }) model
    |> syncHexViewportWithLinear
    |> syncOffsetSnapshotWithActiveTab arbiter
  | _ ->
    model

let private getActiveHexScrollGuard (model: Model) =
  match model.Hexdump with
  | Some hexdump -> hexdump.View.ScrollGuard
  | _ -> NoScrollGuard

let private syncHexScrollOffset hexdump offsetY scrollGuard =
  let rowHeight = max hexdump.View.RowHeight 1.0
  let view =
    { hexdump.View with
        ScrollOffsetY = offsetY
        ScrollRow = int64 (floor (offsetY / rowHeight))
        ScrollGuard = scrollGuard }
    |> clampHexScrollState hexdump
  { hexdump with View = { view with ScrollGuard = scrollGuard } }

let private recomputeHexViewLayout arbiter (model: Model) updateView =
  updateHexdumpState arbiter model (fun hexdump ->
    let viewState = hexdump.View
    let topByte = viewState.ScrollRow * int64 (max 1 viewState.BytesPerRow)
    let nextView = updateView viewState
    let fontSize = clampHexdumpFontSize nextView.FontSize
    let charWidth, rowHeight = measureMaxCharSizeWithFontSize model fontSize
    let nextView =
      { nextView with
          FontSize = fontSize
          CharWidth = charWidth
          RowHeight = rowHeight }
    let nextView =
      { nextView with BytesPerRow = computeHexBytesPerRow nextView }
    let nextScrollRow = topByte / int64 (max 1 nextView.BytesPerRow)
    let view =
      { nextView with
          ScrollRow = nextScrollRow
          ScrollOffsetY = float nextScrollRow * nextView.RowHeight }
    { hexdump with View = view }), Cmd.none

let private resizeOpenedHexdumpTab arbiter (model: Model) paneID width height =
  let containsHexdumpTab pane =
    Model.getVisibleTabsFromPane pane
    |> List.exists (fun tab ->
      Some tab.BinaryID = model.SelectedBinaryID && Tab.isHexdump tab)
  match Pane.tryFindLeaf paneID model.RootPane with
  | Some pane when containsHexdumpTab pane ->
    updateHexdumpState arbiter model (fun hexdump ->
      let viewState = hexdump.View
      let topByte = viewState.ScrollRow * int64 (max 1 viewState.BytesPerRow)
      let fontSize = clampHexdumpFontSize viewState.FontSize
      let charWidth, rowHeight = measureMaxCharSizeWithFontSize model fontSize
      let nextView =
        { viewState with
            ViewportWidth = width
            ViewportHeight = height
            FontSize = fontSize
            CharWidth = charWidth
            RowHeight = rowHeight }
      let nextView =
        { nextView with BytesPerRow = computeHexBytesPerRow nextView }
      let nextScrollRow = topByte / int64 (max 1 nextView.BytesPerRow)
      let view =
        { nextView with
            ScrollRow = nextScrollRow
            ScrollOffsetY = float nextScrollRow * nextView.RowHeight }
      { hexdump with View = view })
  | _ ->
    model

let private resizeOpenedLinearTab arbiter (model: Model) paneID width height =
  let containsLinearTab pane =
    Model.getVisibleTabsFromPane pane
    |> List.exists (fun tab ->
      Some tab.BinaryID = model.SelectedBinaryID && Tab.isLinearView tab)
  match Pane.tryFindLeaf paneID model.RootPane with
  | Some pane when containsLinearTab pane ->
    updateLinearViewState arbiter model (fun doc linearViewState ->
      let fontSize =
        if linearViewState.FontSize > 0.0 then linearViewState.FontSize
        else model.Theme.Font.Monospace.FontSize
      let charWidth, rowHeight = measureMaxCharSizeWithFontSize model fontSize
      { linearViewState with
          ViewportWidth = width
          ViewportHeight = height
          FontSize = fontSize
          CharWidth = charWidth
          RowHeight = rowHeight }
      |> LinearViewState.rebuildUniformLayout rowHeight doc)
  | _ ->
    model

let private computeJumpedHexdump theme hexdump byteIndex length =
  let doc = hexdump.Document
  let viewState = hexdump.View
  let byteIndex = max 0L (min (doc.Length - 1L) byteIndex)
  let matchLength = max 1L length
  let selectionEnd = min (doc.Length - 1L) (byteIndex + matchLength - 1L)
  let highlightLength = selectionEnd - byteIndex + 1L
  let rowHeight = max viewState.RowHeight 1.0
  let bytesPerRow = max 1 viewState.BytesPerRow
  let targetRow = byteIndex / int64 bytesPerRow
  let targetOffsetY = float targetRow * rowHeight
  let scrolledView =
    { viewState with ScrollGuard = NoScrollGuard }
    |> clampHexScrollState hexdump
  let targetOffsetY =
    max 0.0
      (min targetOffsetY
        (let totalRows = computeHexTotalRows hexdump scrolledView
         let contentHeight = float totalRows * rowHeight
         max 0.0 (contentHeight - scrolledView.ViewportHeight)))
  let targetScrollRow = int64 (floor (targetOffsetY / rowHeight))
  let currentOffsetY = viewState.ScrollOffsetY
  let pendingDelta = targetOffsetY - currentOffsetY
  let nextView =
    { scrolledView with
        ScrollOffsetY = targetOffsetY
        ScrollRow = targetScrollRow
        ScrollGuard =
          if abs pendingDelta > 0.5 then IgnoreNextProgrammatic pendingDelta
          else NoScrollGuard }
  { hexdump with
      HighlightSpans =
        [ { Start = byteIndex
            Length = highlightLength
            Foreground = Some theme.Search.Foreground
            Background = Some theme.Search.SelectedBackground
            Priority = 100 } ]
      View = nextView }, targetOffsetY, pendingDelta

let private jumpHexdump (model: Model) byteIndex length =
  match model.Hexdump with
  | Some hexdump ->
    let nextHexdump, targetOffsetY, pendingDelta =
      computeJumpedHexdump model.Theme hexdump byteIndex length
    let model =
      Model.mapSelectedBinary (fun binary ->
        { binary with Hexdump = Some nextHexdump }) model
    let hasHexdumpTab =
      Model.tryFindSelectedBinaryTab Tab.isHexdump model |> Option.isSome
    let cmd =
      match model.ActiveTab with
      | Some tab when hasHexdumpTab && abs pendingDelta > 0.5 ->
        deferHexdumpScrollCmd tab.ID targetOffsetY
      | _ ->
        Cmd.none
    model, cmd
  | _ ->
    model, Cmd.none

let private jumpHexdumpToOffset arbiter model (offset: uint64) =
  updateHexdumpState arbiter model (fun hexdump ->
    computeJumpedHexdump model.Theme hexdump (int64 offset) 1L
    |> fun (nextHexdump, _, _) -> nextHexdump)

let private jumpHexdumpToAddress arbiter model addr =
  match API.getFile (getBinarySource arbiter model) with
  | Ok file when file.IsValidAddr addr ->
    let ptr = file.GetBoundedPointer addr
    jumpHexdumpToOffset arbiter model (uint64 ptr.Offset)
  | _ ->
    model

let private clampHexByteIndex hexdump byteIndex =
  if hexdump.Document.Length <= 0L then None
  else Some(max 0L (min (hexdump.Document.Length - 1L) byteIndex))

let private clampHexSelection hexdump selection =
  selection
  |> Option.bind (fun sel ->
    match clampHexByteIndex hexdump sel.Anchor,
          clampHexByteIndex hexdump sel.Caret with
    | Some anchor, Some caret -> Some { Anchor = anchor; Caret = caret }
    | _ -> None)

let private setHexdumpSelection arbiter model selection =
  updateHexdumpState arbiter model (fun hexdump ->
    { hexdump with Selection = clampHexSelection hexdump selection })

let private setHexdumpSelectionFromAddrRange arbiter model (range: AddrRange) =
  match API.getFile (getBinarySource arbiter model) with
  | Ok file when file.IsValidAddr range.Min ->
    let startPtr = file.GetBoundedPointer range.Min
    let endPtr =
      if file.IsValidAddr range.Max then file.GetBoundedPointer range.Max
      else startPtr
    let selection =
      Some
        { Anchor = int64 startPtr.Offset
          Caret = max (int64 startPtr.Offset) (int64 endPtr.Offset) }
    setHexdumpSelection arbiter model selection
  | _ ->
    model

let private setHexdumpSelectionFromOffsetRange arbiter model (r: AddrRange) =
  let selection = Some { Anchor = int64 r.Min; Caret = int64 r.Max }
  setHexdumpSelection arbiter model selection

type private CFGSyncTarget =
  | CFGAddressRange of AddrRange
  | CFGOffsetRange of AddrRange

let private tryGetActiveCFGSyncTarget (model: Model) =
  match model.ActiveTab with
  | Some { BinaryID = id; Content = CFGContent(fn, Loaded st) }
    when Some id = model.SelectedBinaryID ->
    match st.ViewState.SelectedToken with
    | Some { Range = Some range } -> Some(CFGAddressRange range)
    | _ -> Some(CFGOffsetRange fn.OffsetRange.Value)
  | _ ->
    None

let private tryGetTargetFileOffset source = function
  | CFGAddressRange range ->
    match API.getFile source with
    | Ok file when file.IsValidAddr range.Min ->
      let ptr = file.GetBoundedPointer range.Min
      Some ptr.Offset
    | _ ->
      None
  | CFGOffsetRange range ->
    Some(int range.Min)

let private syncHexdumpWithCFGTarget arbiter (model: Model) = function
  | CFGAddressRange range ->
    let model = setHexdumpSelectionFromAddrRange arbiter model range
    jumpHexdumpToAddress arbiter model range.Min
  | CFGOffsetRange range ->
    let model = setHexdumpSelectionFromOffsetRange arbiter model range
    jumpHexdumpToOffset arbiter model range.Min

let private syncLinearScroll project (model: Model) offset =
  match model.LinearViewState, model.LinearDocument with
  | Some state, Some doc when offset >= 0 && offset <= Int32.MaxValue ->
    match project doc state offset with
    | Some offsetY ->
      let state =
        { state with ScrollOffsetY = offsetY }
        |> clampLinearScrollState
      Model.mapSelectedBinary (fun binary ->
        { binary with LinearViewState = Some state }) model
    | None ->
      model
  | _ ->
    model

let private syncLinearWithFileOffset model offset =
  syncLinearScroll LinearProjection.tryGetScrollOffsetForFileOffset model offset

let private syncLinearWithByte model offset =
  syncLinearScroll LinearProjection.tryGetScrollOffsetForByte model offset

let private syncLinearWithCFGTarget arbiter (model: Model) target =
  match tryGetTargetFileOffset (getBinarySource arbiter model) target with
  | Some offset -> syncLinearWithFileOffset model offset
  | None -> model

let private syncViewsWithActiveCFG arbiter (model: Model) =
  match tryGetActiveCFGSyncTarget model with
  | Some target ->
    let model = syncHexdumpWithCFGTarget arbiter model target
    syncLinearWithCFGTarget arbiter model target
  | None ->
    model

let private syncViewsWithActiveCFGIfEnabled arbiter (model: Model) =
  if model.SyncEnabled then syncViewsWithActiveCFG arbiter model else model

let setTopFileOffset arbiter (model: Model) offset =
  let model =
    match model.Hexdump with
    | Some hexdump ->
      let offset =
        if hexdump.Document.Length <= 0L then 0L
        else max 0L (min (hexdump.Document.Length - 1L) offset)
      let viewState = hexdump.View
      let rowHeight = max viewState.RowHeight 1.0
      let row = offset / int64 (max 1 viewState.BytesPerRow)
      let view =
        { viewState with
            ScrollRow = row
            ScrollOffsetY = float row * rowHeight
            ScrollGuard = NoScrollGuard }
      Model.mapSelectedBinary (fun binary ->
        { binary with Hexdump = Some { hexdump with View = view } }) model
    | None ->
      model
  syncLinearWithFileOffset model (int offset)
  |> syncOffsetSnapshotWithActiveTab arbiter, Cmd.none

let private tryGetFileOffsetOfAddr source addr =
  match API.getFile source with
  | Ok file when file.IsAddrMappedToFile addr ->
    let ptr = file.GetBoundedPointer addr
    if ptr.IsNull then None else Some(int64 ptr.Offset)
  | _ ->
    None

/// Selects the address of the row of the linear view that starts at the given
/// file offset, as a jump lands on it.
let private selectLinearRowAt offset (model: Model) =
  match model.LinearDocument, model.LinearViewState with
  | Some doc, Some state ->
    let index = LinearProjection.tryFindRowIndexAtOffset doc (int offset)
    let state = { state with TokenSelection = Option.map AddressOf index }
    Model.mapSelectedBinary (fun binary ->
      { binary with LinearViewState = Some state }) model
  | _ ->
    model

let private setLinearFocusOffset offset (model: Model) =
  Model.mapSelectedBinary (fun binary ->
    { binary with LinearFocusOffset = offset }) model

/// Tells that the given address has no bytes in the file, along with the
/// section that it is in, if any.
let private noBytesMessage source addr =
  let section =
    API.getFile source
    |> Result.bind (fun file ->
      BinFileOps.tryFindSectionNameByAddr file addr
      |> Result.mapError ErrorCase.toMessage)
  match section with
  | Ok name -> $"0x{addr:X} is in {name}, which has no bytes in the file."
  | Error _ -> $"0x{addr:X} has no bytes in the file."

/// Scrolls the views to the offset that a request left for the linear view
/// before its document came, if any.
let private takeLinearFocusOffset arbiter offset model =
  match offset with
  | Some offset ->
    let model, _ = setTopFileOffset arbiter model offset
    setLinearFocusOffset None model |> selectLinearRowAt offset
  | None ->
    model

let linearAnalysisCompleted arbiter model request doc state =
  let model: Model = model
  let request: AnalysisRequest = request
  match Map.tryFind request.BinaryID model.Binaries with
  | Some binary when binary.LinearRequest = Some request ->
    let context =
      match Model.tryFindBinaryTab request.BinaryID Tab.isLinearView model with
      | Some(paneID, _, _, _) -> Model.forPane paneID model
      | None -> model
    let state = initializeLinearView context doc state
    let model =
      Model.mapBinary request.BinaryID (fun binary ->
        { binary with
            LinearRequest = None
            LinearError = None
            LinearDocument = Some doc
            LinearViewState = Some state }) model
    let model =
      if model.SelectedBinaryID = Some request.BinaryID then
        syncOffsetSnapshotWithActiveTab arbiter model
        |> takeLinearFocusOffset arbiter binary.LinearFocusOffset
      else
        model
    model, Cmd.none
  | _ ->
    model, Cmd.none

/// Opens the shared linear view at the given file offset, which waits for the
/// document if it has yet to come. Whatever the status bar tells, such as
/// that an address before this one had no bytes to show, is over by then.
let private openLinearViewAtOffset arbiter (model: Model) offset =
  let model = { model with StatusMessage = None }
  let model, cmd = openLinearViewTab arbiter model
  match model.LinearDocument with
  | Some _ ->
    let model, _ = setTopFileOffset arbiter model offset
    selectLinearRowAt offset model, cmd
  | None ->
    setLinearFocusOffset (Some offset) model, cmd

/// Opens the shared linear view at the given address.
let openLinearViewAt arbiter (model: Model) addr =
  match tryGetFileOffsetOfAddr (getBinarySource arbiter model) addr with
  | Some offset ->
    openLinearViewAtOffset arbiter model offset
  | None ->
    noBytesMessage (getBinarySource arbiter model) addr |> tellStatus model

/// Scrolls the linear view to the header of the given section, which starts at
/// the given file offset. Nothing is selected if the section has no bytes, as
/// those after its header are of another one.
let private scrollToSectionHeader (section: SectionItem) offset model =
  let scroll doc (state: LinearViewState) =
    let state =
      match LinearDocument.tryFindSectionHeader doc section offset with
      | Some index ->
        { state with ScrollOffsetY = LinearViewState.itemTop state index }
        |> clampLinearScrollState
      | None ->
        state
    if section.Section.FileSize > 0UL then state
    else { state with TokenSelection = None }
  Model.mapSelectedBinary (fun binary ->
    { binary with
        LinearViewState =
          Option.map2 scroll binary.LinearDocument binary.LinearViewState
          |> Option.orElse binary.LinearViewState }) model

/// Opens the shared linear view at the header of the given section. Where the
/// section is in the file tells that, as one that is not loaded, such as a
/// symbol table, has no address. The status bar tells if it has no bytes.
let openLinearViewAtSection arbiter (model: Model) (section: SectionItem) =
  let model, cmd =
    match LinearDocument.tryHeaderOffset model.Sections section with
    | Some offset ->
      let model, cmd = openLinearViewAtOffset arbiter model (int64 offset)
      scrollToSectionHeader section offset model, cmd
    | None ->
      model, Cmd.none
  if section.Section.FileSize > 0UL then
    model, cmd
  else
    let message = $"{section.Name} has no bytes in the file."
    let model, statusCmd = tellStatus model message
    model, Cmd.batch [ cmd; statusCmd ]

let updateHexdump arbiter (model: Model) msg =
  match msg with
  | SetHighlightSpans spans ->
    updateHexdumpState arbiter model (fun hexdump ->
      { hexdump with HighlightSpans = spans }), Cmd.none
  | ChangeFontSize delta when abs delta > 0.0 ->
    recomputeHexViewLayout arbiter model (fun viewState ->
      let fontSize = clampHexdumpFontSize (viewState.FontSize + delta)
      { viewState with FontSize = fontSize })
  | UpdateFontMetrics(charWidth, rowHeight)
    when charWidth > 0.0 && rowHeight > 0.0 ->
    updateHexViewState arbiter model (fun viewState ->
      let topByte = viewState.ScrollRow * int64 (max 1 viewState.BytesPerRow)
      let nextView =
        { viewState with CharWidth = charWidth; RowHeight = rowHeight }
      let nextView =
        { nextView with BytesPerRow = computeHexBytesPerRow nextView }
      let nextScrollRow = topByte / int64 (max 1 nextView.BytesPerRow)
      { nextView with
          ScrollRow = nextScrollRow
          ScrollOffsetY = float nextScrollRow * nextView.RowHeight })
  | JumpToRange(byteIndex, length) ->
    let model = setHexdumpSelection arbiter model None
    let model = syncLinearWithByte model (int byteIndex)
    jumpHexdump model byteIndex length
  | HandleScrollChanged(offsetY, deltaY) ->
    let currentGuard = getActiveHexScrollGuard model
    if Double.IsNaN offsetY then
      model, Cmd.none
    else
      match currentGuard with
      | IgnoreNextProgrammatic _ when abs deltaY <= 0.0 ->
        model, Cmd.none
      | IgnoreNextProgrammatic _ ->
        updateHexdumpState arbiter model (fun hexdump ->
          syncHexScrollOffset hexdump offsetY NoScrollGuard), Cmd.none
      | IgnoreNextEcho _ when abs deltaY <= 0.0 ->
        model, Cmd.none
      | IgnoreNextEcho _ ->
        updateHexdumpState arbiter model (fun hexdump ->
          syncHexScrollOffset hexdump offsetY NoScrollGuard), Cmd.none
      | _ ->
        updateHexdumpState arbiter model (fun hexdump ->
          syncHexScrollOffset hexdump offsetY NoScrollGuard), Cmd.none
  | SetScrollOffset(offsetY) ->
    let updateState =
      updateHexdumpState arbiter model (fun hexdump ->
        syncHexScrollOffset hexdump offsetY hexdump.View.ScrollGuard)
    updateState, Cmd.none
  | ScrollRows(delta) ->
    updateHexdumpState arbiter model (fun hexdump ->
      let viewState = hexdump.View
      let rowHeight = max viewState.RowHeight 1.0
      let scrollRow = viewState.ScrollRow + delta
      let view =
        { viewState with
            ScrollRow = scrollRow
            ScrollOffsetY = float scrollRow * rowHeight
            ScrollGuard = NoScrollGuard }
      { hexdump with View = view }), Cmd.none
  | SetSelection selection ->
    setHexdumpSelection arbiter model selection, Cmd.none
  | StartSelection byteIndex ->
    updateHexdumpState arbiter model (fun hexdump ->
      match clampHexByteIndex hexdump byteIndex with
      | Some byteIndex ->
        { hexdump with
            Selection = Some { Anchor = byteIndex; Caret = byteIndex }
            View = { hexdump.View with IsSelecting = true } }
      | None ->
        hexdump), Cmd.none
  | UpdateSelection byteIndex ->
    updateHexdumpState arbiter model (fun hexdump ->
      match hexdump.View.IsSelecting,
            clampHexByteIndex hexdump byteIndex,
            hexdump.Selection with
      | true, Some byteIndex, Some selection ->
        { hexdump with
            Selection = Some { selection with Caret = byteIndex } }
      | true, Some byteIndex, None ->
        { hexdump with
            Selection = Some { Anchor = byteIndex; Caret = byteIndex } }
      | _ ->
        hexdump), Cmd.none
  | EndSelection ->
    let updateState =
      updateHexdumpState arbiter model (fun hexdump ->
        { hexdump with View = { hexdump.View with IsSelecting = false } })
    updateState, Cmd.none
  | SetHoveredByte byteIndex ->
    updateHexViewState arbiter model (fun viewState ->
      let hovered =
        match model.Hexdump with
        | Some hexdump -> byteIndex |> Option.bind (clampHexByteIndex hexdump)
        | _ -> None
      { viewState with HoveredByte = hovered })
  | _ ->
    model, Cmd.none

/// Starts a press at the given position that may drag the linear view.
let private startLinearDrag (model: Model) y =
  match model.LinearViewState with
  | Some state ->
    let drag =
      { StartY = y
        StartOffsetY = state.ScrollOffsetY
        IsDragging = false }
    { model with LinearDrag = Some drag }
  | None ->
    model

let [<Literal>] private LinearDragThreshold = 4.0

/// Drags the linear view along with the pointer at the given position, once
/// it has gone far enough from where the press started.
let private moveLinearDrag arbiter (model: Model) y =
  match model.LinearDrag with
  | Some drag
    when drag.IsDragging || abs (y - drag.StartY) >= LinearDragThreshold ->
    let model = { model with LinearDrag = Some { drag with IsDragging = true } }
    updateLinearViewState arbiter model (fun _ viewState ->
      { viewState with ScrollOffsetY = drag.StartOffsetY - (y - drag.StartY) })
  | _ ->
    model

let updateLinear arbiter (model: Model) msg =
  match msg with
  | LinearPaneMessage.HandleScrollChanged(offsetY, _) ->
    updateLinearViewState arbiter model (fun _ viewState ->
      { viewState with ScrollOffsetY = offsetY }), Cmd.none
  | LinearPaneMessage.SetScrollOffset offsetY ->
    updateLinearViewState arbiter model (fun _ viewState ->
      { viewState with ScrollOffsetY = offsetY }), Cmd.none
  | LinearPaneMessage.ChangeFontSize delta when abs delta > 0.0 ->
    updateLinearViewState arbiter model (fun doc linearViewState ->
      let topIndex, _ = LinearViewState.findVisibleRange 0.0 linearViewState
      let topItemOffset =
        linearViewState.ScrollOffsetY
        - LinearViewState.itemTop linearViewState topIndex
      let fontSize = clampLinearFontSize (linearViewState.FontSize + delta)
      let charWidth, rowHeight = measureMaxCharSizeWithFontSize model fontSize
      let nextState =
        { linearViewState with
            FontSize = fontSize
            CharWidth = charWidth
            RowHeight = rowHeight }
        |> LinearViewState.rebuildUniformLayout rowHeight doc
      { nextState with
          ScrollOffsetY =
            LinearViewState.itemTop nextState topIndex
            + max 0.0 topItemOffset }), Cmd.none
  | LinearPaneMessage.UpdateFontMetrics(charWidth, rowHeight)
    when charWidth > 0.0 && rowHeight > 0.0 ->
    updateLinearViewState arbiter model (fun doc linearViewState ->
      { linearViewState with
          CharWidth = charWidth
          RowHeight = rowHeight }
      |> LinearViewState.rebuildUniformLayout rowHeight doc), Cmd.none
  | LinearPaneMessage.SelectToken token ->
    updateLinearViewState arbiter model (fun _ viewState ->
      { viewState with TokenSelection = token }), Cmd.none
  | LinearPaneMessage.StartDrag y ->
    startLinearDrag model y, Cmd.none
  | LinearPaneMessage.MoveDrag y ->
    moveLinearDrag arbiter model y, Cmd.none
  | LinearPaneMessage.EndDrag ->
    { model with LinearDrag = None }, Cmd.none
  | _ ->
    model, Cmd.none

let private getCFG source (request: CFGRequest) (cw, ch) =
  match request.Kind with
  | CFGKind.Disasm -> API.getDisasmCFG source request.Address cw ch
  | CFGKind.LowUIR -> API.getLowUIRCFG source request.Address cw ch
  | CFGKind.SSA -> API.getSSACFG source request.Address cw ch
  | _ -> API.getCallCFG source

let private loadCFGCmd arbiter request charSize =
  let source = (arbiter: Arbiter<_, _>).ForBinary request.Analysis.BinaryID
  cmdOfSub (fun dispatch ->
    Async.Start(async {
      try
        match getCFG source request charSize with
        | Ok cfg ->
          dispatchOnUi dispatch (CFGLoadMsg(LoadCompleted(request, cfg)))
        | Error e ->
          dispatchOnUi dispatch (CFGLoadMsg(LoadFailed(request, e)))
      with ex ->
        dispatchOnUi dispatch (CFGLoadMsg(LoadFailed(request, ex.Message)))
    }))

let private startCFGLoad arbiter model tab kind =
  match tab.Content with
  | CFGContent(fn, _) ->
    let request =
      { Analysis = AnalysisRequest.create tab.BinaryID
        TabID = tab.ID
        Address = fn.Address
        Kind = kind }
    let tab = mapCFGTabState (Loading request.Analysis) tab
    let model = replaceTabReferences model tab
    model, loadCFGCmd arbiter request (measureMaxCharSize model)
  | _ ->
    model, Cmd.none

let private startLoadIfNeeded arbiter tab (model: Model) =
  match tab.Content with
  | CFGContent(_, NotLoaded) ->
    startCFGLoad arbiter model tab CFGKind.Disasm
  | _ ->
    let tab = refreshCFGTabMinimap model tab
    let model =
      replaceTabReferences model tab |> syncOffsetSnapshotWithActiveTab arbiter
    model, Cmd.none

let private openCFGTabForBinary arbiter model fnItem id =
  let tab = Tab.ofFunctionItem id fnItem
  let model =
    match Model.tryFindBinaryTab id (Tab.isFunction fnItem) model with
    | Some(paneID, _, tab, _) ->
      Model.mapPaneByID paneID
        (fun pane -> { pane with ActiveTab = Some tab })
        (Model.forPane paneID model)
    | None ->
      Model.mapFocusedPane
        (fun pane -> { pane with ActiveTab = Some tab; PreviewTab = Some tab })
        model
    |> Model.followFocusedTab
  let tab = model.ActiveTab.Value
  let model, cmd = startLoadIfNeeded arbiter tab model
  syncViewsWithActiveCFGIfEnabled arbiter model, cmd

let openCFGTab arbiter (model: Model) fnItem =
  match model.SelectedBinaryID with
  | Some id -> openCFGTabForBinary arbiter model fnItem id
  | None -> model, Cmd.none

let private pinCFGTabForBinary arbiter model fnItem id =
  let tab = Tab.ofFunctionItem id fnItem
  let paneID, newOpenTabs, tab =
    match Model.tryFindBinaryTab id (Tab.isFunction fnItem) model with
    | Some(paneID, paneState, tab, isPreview) ->
      if isPreview then paneID, tab :: paneState.OpenTabs, tab
      else paneID, paneState.OpenTabs, tab
    | None ->
      let paneID = Model.getFocusedPaneID model
      paneID, tab :: model.OpenTabs, tab
  let model =
    Model.mapPaneByID paneID (fun pane ->
      { pane with
          ActiveTab = Some tab
          OpenTabs = newOpenTabs
          PreviewTab = None }) (Model.forPane paneID model)
    |> Model.followFocusedTab
  let model, cmd = startLoadIfNeeded arbiter tab model
  syncViewsWithActiveCFGIfEnabled arbiter model, cmd

let pinCFGTab arbiter (model: Model) fnItem =
  match model.SelectedBinaryID with
  | Some id -> pinCFGTabForBinary arbiter model fnItem id
  | None -> model, Cmd.none

let private isPaneEmpty pane =
  pane.ActiveTab.IsNone
  && pane.PreviewTab.IsNone
  && List.isEmpty pane.OpenTabs

let rec private collapseEmptyPanes = function
  | Leaf(_, paneState) when isPaneEmpty paneState ->
    None
  | Leaf _ as leaf ->
    Some leaf
  | Split(_, axis, first, second) ->
    match collapseEmptyPanes first, collapseEmptyPanes second with
    | Some first, Some second ->
      Some(Split(Guid.NewGuid(), axis, first, second))
    | Some only, None
    | None, Some only ->
      Some only
    | None, None ->
      None

let private normalizePaneModel model =
  let rootPane =
    collapseEmptyPanes model.RootPane
    |> Option.defaultValue model.RootPane
  let focusedPaneID =
    match model.FocusedPaneID with
    | Some paneID when Pane.tryFindLeaf paneID rootPane |> Option.isSome ->
      Some paneID
    | _ ->
      Model.tryFindFirstLeaf rootPane |> Option.map fst
  { model with RootPane = rootPane; FocusedPaneID = focusedPaneID }

let closeTab arbiter (model: Model) paneID tabID =
  match Pane.tryFindLeaf paneID model.RootPane with
  | Some pane ->
    let openTabs = pane.OpenTabs |> List.filter (fun t -> t.ID <> tabID)
    let preview = pane.PreviewTab |> Option.filter (fun t -> t.ID <> tabID)
    let dragging =
      model.DraggingTab |> Option.filter (fun drag -> drag.Tab.ID <> tabID)
    let active =
      match pane.ActiveTab with
      | Some t when t.ID = tabID ->
        openTabs |> List.tryHead |> Option.orElse preview
      | _ ->
        pane.ActiveTab
    Model.mapPaneByID paneID
      (fun pane ->
        { pane with
            ActiveTab = active
            OpenTabs = openTabs
            PreviewTab = preview })
      { model with
          FocusedPaneID = Some paneID
          DraggingTab = dragging }
    |> normalizePaneModel
    |> Model.followFocusedTab
    |> syncOffsetSnapshotWithActiveTab arbiter, Cmd.none
  | None ->
    model, Cmd.none

let switchTab arbiter (model: Model) paneID tabID =
  let model = { model with FocusedPaneID = Some paneID }
  match Model.tryFindVisibleTab model tabID with
  | Some tab ->
    let model = { model with SelectedBinaryID = Some tab.BinaryID }
    let model =
      if Tab.isHexdump tab then
        match model.Hexdump with
        | Some hexdump ->
          Model.mapSelectedBinary (fun binary ->
            { binary with
                Hexdump = Some(prepareHexdumpViewForActivation hexdump) }) model
        | None ->
          model
      else
        model
    let tab =
      if Tab.isHexdump tab then tab else refreshCFGTabMinimap model tab
    replaceTabReferences (Model.mapFocusedPane
      (fun pane -> { pane with ActiveTab = Some tab }) model) tab
    |> Model.followFocusedTab
    |> syncOffsetSnapshotWithActiveTab arbiter
    |> syncViewsWithActiveCFGIfEnabled arbiter, Cmd.none
  | None ->
    model, Cmd.none

let setSyncEnabled (arbiter: Arbiter<_, _>) (model: Model) enabled =
  let model =
    Model.mapSelectedBinary (fun b -> { b with SyncEnabled = enabled }) model
  if enabled then syncViewsWithActiveCFGIfEnabled arbiter model, Cmd.none
  else model, Cmd.none

let selectBinary arbiter (model: Model) id =
  if Map.containsKey id model.Binaries then
    let model, cmd = activateLoadedBinary arbiter model id
    match model.ActiveTab with
    | Some tab when tab.BinaryID = id ->
      let paneID = Model.getFocusedPaneID model
      let model, switchCmd = switchTab arbiter model paneID tab.ID
      model, Cmd.batch [ cmd; switchCmd ]
    | _ ->
      model, cmd
  else
    model, Cmd.none

let setBinaryListExpanded model expanded =
  { model with BinaryListExpanded = expanded }, Cmd.none

let setBinaryListHeight model height =
  if Double.IsFinite height then
    let model =
      { model with BinaryListHeight = Some(max 56.0 (min 300.0 height)) }
    model, Cmd.none
  else
    model, Cmd.none

let startTabDrag (model: Model) paneID tabID =
  let model = { model with FocusedPaneID = Some paneID }
  match Model.tryFindVisibleTab model tabID with
  | Some tab ->
    let updatedModel =
      { model with DraggingTab = Some { SourcePaneID = paneID; Tab = tab } }
    updatedModel, Cmd.none
  | None ->
    model, Cmd.none

let private findTwoTabs (model: Model) paneID tabID1 tabID2 =
  let tabs =
    Pane.tryFindLeaf paneID model.RootPane
    |> Option.map Model.getVisibleTabsFromPane
    |> Option.defaultValue []
  let tab1 = tabs |> List.tryFind (fun t -> t.ID = tabID1)
  let tab2 = tabs |> List.tryFind (fun t -> t.ID = tabID2)
  tab1, tab2

let private reorderOpenTabs (model: Model) paneID draggedTabID targetTabID =
  match findTwoTabs model paneID draggedTabID targetTabID with
  | Some draggedTab, Some targetTab ->
    if draggedTab = targetTab then
      None
    else
      match List.tryFindIndex (fun t -> t = targetTab) model.OpenTabs with
      | Some targetIdx ->
        let filtered = model.OpenTabs |> List.filter ((<>) draggedTab)
        Some(filtered |> List.insertAt targetIdx draggedTab, draggedTab)
      | _ ->
        None
  | _ ->
    None

let reorderTab (model: Model) paneID draggedTabID targetTabID =
  let model = { model with FocusedPaneID = Some paneID }
  match reorderOpenTabs model paneID draggedTabID targetTabID with
  | Some(reorderedTabs, draggedTab) ->
    let focus =
      Model.mapFocusedPane
        (fun pane -> { pane with OpenTabs = reorderedTabs })
        { model with
            DraggingTab = Some { SourcePaneID = paneID; Tab = draggedTab } }
    focus, Cmd.none
  | None ->
    model, Cmd.none

let endTabDrag (model: Model) =
  if model.DraggingTab.IsSome then
    { model with DraggingTab = None }, Cmd.none
  else
    model, Cmd.none

let registerCustomTheme model themeId theme =
  let customThemes = model.CustomThemes |> Map.add themeId theme
  let currentTheme =
    match model.ThemeMode with
    | Custom selected when selected = themeId -> theme
    | _ -> model.Theme
  { model with
      CustomThemes = customThemes
      Theme = currentTheme }, Cmd.none

let private applyThemeVariant (window: Window) mode =
  match mode with
  | Builtin Light -> window.RequestedThemeVariant <- ThemeVariant.Light
  | Builtin Dark -> window.RequestedThemeVariant <- ThemeVariant.Dark
  | Custom _ -> ()

let setThemeMode window arbiter model mode =
  let arbiter: Arbiter<_, _> = arbiter
  applyThemeVariant window mode
  UserPreferences.saveTheme preferencePath mode
  let theme = Theme.resolve mode model.CustomThemes
  let binaries =
    model.Binaries
    |> Map.map (fun id binary ->
      match binary.Hexdump, API.getFile (arbiter.ForBinary id) with
      | Some hexdump, Ok file ->
        { binary with Hexdump = Some(buildHexAnnotations theme file hexdump) }
      | _ ->
        binary)
  { model with
      ThemeMode = mode
      Theme = theme
      Binaries = binaries }, Cmd.none

let updateFunctionFilter model text =
  let model =
    Model.mapSelectedBinary (fun b -> { b with FunctionFilter = text }) model
  model, Cmd.none

let private findInHexdump (model: Model) text =
  match model.Hexdump with
  | Some hexdump -> SearchResult.findInHexdump hexdump.Document text
  | None -> [||]

/// Returns the function that reads an instruction of the given document as
/// the linear view shows it, along the cross references that have come.
let private instructionReaderOf (model: Model) doc =
  let xrefs = CrossReferenceState.tryGetCrossReferences model.CrossReferences
  InstructionComment.readerOf doc xrefs

let private findInLinearView (model: Model) text =
  match model.LinearDocument with
  | Some doc ->
    SearchResult.findInLinearView doc (instructionReaderOf model doc) text
  | None ->
    [||]

let private findSearchResults (model: Model) text =
  if String.IsNullOrWhiteSpace text then
    [||]
  else
    match Model.tryGetFocusedActiveTab model with
    | Some { Content = CFGContent(_, Loaded loaded) } ->
      SearchResult.findInGraph loaded.Graph text
    | Some { Content = HexContent } ->
      findInHexdump model text
    | Some { Content = LinearContent } ->
      findInLinearView model text
    | _ ->
      [||]

let setSearchText (model: Model) context text =
  let search =
    { Query = text
      IsOpen = not (String.IsNullOrWhiteSpace text)
      SelectedIndex = -1
      Context = context
      Results = findSearchResults model text
      LastMatch = None }
  { model with SearchBox = search }, Cmd.none

let selectSearchResult (model: Model) index =
  let search = { model.SearchBox with SelectedIndex = index }
  { model with SearchBox = search }, Cmd.none

let private tryGetCrossReferencesOf id (model: Model) =
  Map.tryFind id model.Binaries
  |> Option.bind (fun binary ->
    CrossReferenceState.tryGetCrossReferences binary.CrossReferences)

let private isSameReferences before after =
  match before, after with
  | Some before, Some after -> obj.ReferenceEquals(before, after)
  | None, None -> true
  | _ -> false

let private searchAgain (model: Model) =
  let search = SearchContext.getSearch model
  if String.IsNullOrWhiteSpace search.Query then
    model
  else
    let results = findSearchResults model search.Query
    { model with SearchBox = { search with Results = results } }

(* The linear view tells of the cross references in the comments that the
   search reads. They come in two steps, those of the calls and then all of
   them, and a search in view runs again as each comes, though not as the
   count of the functions done goes up in between. *)
let crossReferencesUpdated model id state =
  let before = tryGetCrossReferencesOf id model
  let model = setCrossReferenceState id state model
  let after = tryGetCrossReferencesOf id model
  let isSelected = model.SelectedBinaryID = Some id
  if isSelected && not (isSameReferences before after) then
    searchAgain model, Cmd.none
  else
    model, Cmd.none

let private jumpMessageOf target =
  match target with
  | CFGPoint(cx, cy) ->
    CFGPaneMsg(JumpPan(cx, cy))
  | FileRange(byteIndex, length) ->
    HexdumpPaneMsg(JumpToRange(byteIndex, length))

/// Goes to the given search result, which later steps go on from, and closes
/// the list of results. Going back returns from there.
let goToSearchResult update (model: Model) target =
  let model, cmd = update (Navigate(jumpMessageOf target)) model
  let search =
    { model.SearchBox with
        IsOpen = false
        SelectedIndex = -1
        LastMatch = Some target }
  { model with SearchBox = search }, cmd

let private tryGetLastOffset (search: SearchState) =
  match search.LastMatch with
  | Some(FileRange(byteIndex, _)) -> Some byteIndex
  | _ -> None

(* A step from a place takes a match that starts right there as the first. *)
let private originAt place forward =
  if forward then place - 1L else place

(* A step goes on from the last match while it is in view, and otherwise from
   the top of the view. *)
let private getStepOrigin search visible forward =
  match tryGetLastOffset search, visible with
  | Some last, Some(top, bottom) when top <= last && last <= bottom -> last
  | _, Some(top, _) -> originAt top forward
  | _, None -> originAt 0L forward

let private tryStepInLinearView (model: Model) search forward =
  match model.LinearDocument, model.LinearViewState with
  | Some doc, Some state ->
    let visible =
      LinearProjection.tryGetVisibleFileOffsetRange doc state
      |> Option.map (fun (top, bottom) -> int64 top, int64 bottom)
    let origin = getStepOrigin search visible forward
    let readText = instructionReaderOf model doc
    SearchResult.tryStepInLinearView doc readText search.Query forward origin
  | _ ->
    None

(* A jump clears the selection of the hexdump, so a selection was made after
   the last match, and the step starts from it. *)
let private getHexdumpOrigin search (hexdump: HexdumpState) forward =
  match hexdump.Selection with
  | Some selection ->
    originAt (min selection.Anchor selection.Caret) forward
  | None ->
    let visible = HexdumpState.tryGetVisibleByteRange hexdump
    getStepOrigin search visible forward

let private tryStepInHexdump (model: Model) search forward =
  match model.Hexdump with
  | Some hexdump ->
    let origin = getHexdumpOrigin search hexdump forward
    SearchResult.tryStepInHexdump hexdump.Document search.Query forward origin
  | None ->
    None

let private tryFindSearchStep (model: Model) search forward =
  match Model.tryGetFocusedActiveTab model with
  | Some { Content = CFGContent(_, Loaded loaded) } ->
    let lastMatch = search.LastMatch
    SearchResult.tryStepInGraph loaded.Graph search.Query forward lastMatch
  | Some { Content = HexContent } ->
    tryStepInHexdump model search forward
  | Some { Content = LinearContent } ->
    tryStepInLinearView model search forward
  | _ ->
    None

let private wrapMessage forward =
  if forward then "Search wrapped around to the start"
  else "Search wrapped around to the end"

/// Goes to the next match of the search in view, or unless forward the
/// previous one, wrapping around the end, and tells in the status bar when it
/// wraps or finds none. A search typed for another tab is left alone.
let stepSearch update (model: Model) forward =
  let search = SearchContext.getSearch model
  if String.IsNullOrWhiteSpace search.Query then
    model, Cmd.none
  else
    match tryFindSearchStep model search forward with
    | Some(result, wrapped) ->
      let model, cmd = goToSearchResult update model result.Target
      if wrapped then
        let model, statusCmd = tellStatus model (wrapMessage forward)
        model, Cmd.batch [ cmd; statusCmd ]
      else
        { model with StatusMessage = None }, cmd
    | None ->
      tellStatus model $"No match for \"{search.Query.Trim()}\""

let closeSearch (model: Model) =
  let search = { model.SearchBox with IsOpen = false; SelectedIndex = -1 }
  { model with SearchBox = search }, Cmd.none

let clearSearch (model: Model) =
  { model with SearchBox = SearchState.empty }, Cmd.none

let toggleSection model index =
  let toggle expanded =
    if Set.contains index expanded then Set.remove index expanded
    else Set.add index expanded
  let model =
    Model.mapSelectedBinary
      (fun b -> { b with ExpandedSections = toggle b.ExpandedSections }) model
  model, Cmd.none

let private mapImportList update model =
  let mapOf (binary: BinaryModel) =
    { binary with ImportList = update binary.ImportList }
  Model.mapSelectedBinary mapOf model, Cmd.none

/// Shows only the imports whose names or libraries contain the given text.
let setImportFilter model text =
  mapImportList (ImportListState.filter text) model

/// Selects the given row of the list of imports.
let selectImportRow model row = mapImportList (ImportListState.select row) model

/// Opens the library or the import of the given row, or closes it if it is
/// open.
let toggleImportRow model row = mapImportList (ImportListState.toggle row) model

let selectWorkspacePanel model panel =
  let model =
    Model.mapSelectedBinary (fun b -> { b with WorkspacePanel = panel }) model
  model, Cmd.none

let private findTopNodeAndBounds (cfg: VisGraph) =
  let vs = cfg.Vertices
  let mutable topNode = vs[0]
  let mutable minX = vs[0].VData.Coordinate.X
  let mutable minY = vs[0].VData.Coordinate.Y
  let mutable maxX = vs[0].VData.Coordinate.X + vs[0].VData.Width
  let mutable maxY = vs[0].VData.Coordinate.Y + vs[0].VData.Height
  for v in vs do
    if v.VData.Coordinate.Y < topNode.VData.Coordinate.Y then topNode <- v
    else ()
    let x = v.VData.Coordinate.X
    let y = v.VData.Coordinate.Y
    let right = x + v.VData.Width
    let bottom = y + v.VData.Height
    minX <- min minX x
    minY <- min minY y
    maxX <- max maxX right
    maxY <- max maxY bottom
  for e in cfg.Edges do
    for p in e.Label.Points do
      minX <- min minX p.X
      minY <- min minY p.Y
      maxX <- max maxX p.X
      maxY <- max maxY p.Y
  struct (topNode, minX, minY, maxX, maxY)

let private computeInitialCFGViewState cfgKind (cfg: VisGraph) (model: Model) =
  let vs = cfg.Vertices
  if vs.Length = 0 then
    CFGViewState.init
  else
    let struct (topNode, minX, minY, maxX, maxY) = findTopNodeAndBounds cfg
    let graphWidth = maxX - minX
    let graphHeight = maxY - minY
    let rootCenterX = topNode.VData.Coordinate.X + topNode.VData.Width / 2.0
    let rootCenterY = topNode.VData.Coordinate.Y + topNode.VData.Height / 2.0
    let viewportWidth, viewportHeight = model.ContentViewportSize
    let minZoomW = min (viewportWidth * 0.9 / graphWidth) 1.0
    let minZoomH = min (viewportHeight * 0.9 / graphHeight) 1.0
    let minZoom = min minZoomW minZoomH
    { CFGViewState.init with
        PanX = viewportWidth / 2.0 - rootCenterX
        PanY = viewportHeight / 2.0 - rootCenterY
        CFGKind = cfgKind
        MinimumZoom = minZoom
        GraphWidth = graphWidth
        GraphHeight = graphHeight
        GraphMinX = minX
        GraphMinY = minY
        GraphMaxX = maxX
        GraphMaxY = maxY }

let private updateCFGViewState target update =
  match target.Content with
  | CFGContent(fn, Loaded loaded) ->
    let viewState = update loaded.ViewState
    let loaded = { loaded with ViewState = viewState }
    { target with Content = CFGContent(fn, Loaded loaded) }
  | _ ->
    target

/// Returns the point of the graph that is at the center of the view when it is
/// panned by the given offsets.
let private cameraCenterOf panX panY viewState (model: Model) =
  let viewportWidth, viewportHeight = model.ContentViewportSize
  let cameraCenterX = (viewportWidth / 2.0 - panX) / viewState.Zoom
  let cameraCenterY = (viewportHeight / 2.0 - panY) / viewState.Zoom
  cameraCenterX, cameraCenterY

let private clampPanToGraphBounds panX panY viewState (model: Model) =
  let viewportWidth, viewportHeight = model.ContentViewportSize
  let cameraCenterX, cameraCenterY = cameraCenterOf panX panY viewState model
  let clampedCenterX =
    max viewState.GraphMinX (min viewState.GraphMaxX cameraCenterX)
  let clampedCenterY =
    max viewState.GraphMinY (min viewState.GraphMaxY cameraCenterY)
  let clampedPanX = viewportWidth / 2.0 - clampedCenterX * viewState.Zoom
  let clampedPanY = viewportHeight / 2.0 - clampedCenterY * viewState.Zoom
  clampedPanX, clampedPanY

let private panCFGViewTo (model: Model) gx gy viewState =
  let viewportWidth, viewportHeight = model.ContentViewportSize
  let panX = viewportWidth / 2.0 - gx * viewState.Zoom
  let panY = viewportHeight / 2.0 - gy * viewState.Zoom
  let clampedPanX, clampedPanY =
    clampPanToGraphBounds panX panY viewState model
  { viewState with PanX = clampedPanX; PanY = clampedPanY }

/// Finds the node of the given CFG that shows the instruction at the given
/// address, along with the line of the node that shows it.
let private tryFindCFGLineByAddr loaded addr =
  loaded.Graph.Vertices
  |> Array.indexed
  |> Array.tryPick (fun (nodeID, v) ->
    if v.VData.IsDummy then
      None
    else
      (v.VData :> IVisualizable).LineAddrRanges
      |> Array.tryFindIndex (fun range -> range.IsIncluding addr)
      |> Option.map (fun line -> nodeID, line))

/// Pans the view of the given CFG to the given line of the given node, and
/// selects the first token of the line.
let private focusCFGLine model loaded nodeID line viewState =
  let vData = loaded.Graph.Vertices[nodeID].VData
  let ranges = (vData :> IVisualizable).LineAddrRanges
  let gx = vData.Coordinate.X + vData.Width / 2.0
  let lineY = vData.Height * (float line + 0.5) / float ranges.Length
  let token =
    { NodeID = nodeID
      LineIndex = line
      WordIndex = 0
      Range = Some ranges[line] }
  let viewState = panCFGViewTo model gx (vData.Coordinate.Y + lineY) viewState
  { viewState with SelectedToken = Some token }

/// Selects the instruction at the given address in the given CFG and pans the
/// view to it, if the CFG shows it, or else leaves the view as it is.
let private focusCFGAddress model loaded addr =
  match tryFindCFGLineByAddr loaded addr with
  | Some(nodeID, line) ->
    focusCFGLine model loaded nodeID line loaded.ViewState
  | None ->
    loaded.ViewState

/// Returns the view of the given CFG at the given spot. A center taken from a
/// CFG of another kind is of another graph, so the view does not go there.
let private viewCFGAt model loaded spot =
  let viewState =
    match spot.SelectedAddress with
    | Some addr -> focusCFGAddress model loaded addr
    | None -> { loaded.ViewState with SelectedToken = None }
  match spot.Center with
  | Some(kind, gx, gy) when kind = viewState.CFGKind ->
    panCFGViewTo model gx gy viewState
  | _ ->
    viewState

/// Focuses the CFG of the given tab on the given spot, if the CFG has come.
let private focusCFGTabAt model (tab: Tab) spot =
  match tab.Content with
  | CFGContent(fn, Loaded loaded) ->
    let loaded = { loaded with ViewState = viewCFGAt model loaded spot }
    { tab with Content = CFGContent(fn, Loaded loaded) }
  | _ ->
    tab

/// Focuses the given tab, whose CFG has just come, on the spot that a request
/// left for it, if any.
let private takeCFGFocusRequest context (tab: Tab) (model: Model) =
  match Map.tryFind tab.ID model.CFGFocusRequests with
  | Some spot ->
    let requests = Map.remove tab.ID model.CFGFocusRequests
    focusCFGTabAt context tab spot, { model with CFGFocusRequests = requests }
  | None ->
    tab, model

let private isPendingCFG request (tab: Tab) =
  tab.BinaryID = request.Analysis.BinaryID
  && match tab.Content with
     | CFGContent(_, Loading pending) -> pending = request.Analysis
     | _ -> false

let loadCFGCompleted arbiter model request cfg =
  match Model.tryFindTab model request.TabID with
  | Some(paneID, _, tab, _) when isPendingCFG request tab ->
    let context = Model.forPane paneID model
    let viewState = computeInitialCFGViewState request.Kind cfg context
    let loaded =
      { Graph = cfg
        FunctionAddress = request.Address
        ViewState = viewState
        Minimap = createMinimapCache context viewState cfg
        RenderCache = CFGRenderCache.create cfg }
    let tab = mapCFGTabState (Loaded loaded) tab
    let tab, model = takeCFGFocusRequest context tab model
    let model = replaceTabReferences model tab
    let model =
      match model.ActiveTab with
      | Some active when active.ID = tab.ID ->
        syncOffsetSnapshotWithActiveTab arbiter model
        |> syncViewsWithActiveCFGIfEnabled arbiter
      | _ ->
        model
    model, Cmd.none
  | _ ->
    model, Cmd.none

let loadCFGFailed (model: Model) request _reason =
  match Model.tryFindTab model request.TabID with
  | Some(_, _, tab, _) when isPendingCFG request tab ->
    let tab = mapCFGTabState NotLoaded tab
    let requests = Map.remove tab.ID model.CFGFocusRequests
    let model = { model with CFGFocusRequests = requests }
    replaceTabReferences model tab, Cmd.none
  | _ ->
    model, Cmd.none

let setCFGZoom (model: Model) delta mouseX mouseY =
  match model.ActiveTab with
  | Some tab ->
    let update viewState =
      let oldZoom = viewState.Zoom
      let newZoom = min (max (oldZoom + delta) viewState.MinimumZoom) 2.0
      let graphX = (mouseX - viewState.PanX) / oldZoom
      let graphY = (mouseY - viewState.PanY) / oldZoom
      let newPanX = mouseX - graphX * newZoom
      let newPanY = mouseY - graphY * newZoom
      let clampedPanX, clampedPanY =
        clampPanToGraphBounds newPanX
          newPanY
          { viewState with Zoom = newZoom }
          model
      { viewState with
          Zoom = newZoom
          PanX = clampedPanX
          PanY = clampedPanY }
    let tab = updateCFGViewState tab update
    replaceTabReferences model tab, Cmd.none
  | _ ->
    model, Cmd.none

let [<Literal>] private CFGPanStartThresholdSquared = 16.0

let startCFGPan (model: Model) x y =
  { model with
      CFGIsPanning = false
      CFGPressedPointer = Some(x, y)
      CFGPanPointer = None }, Cmd.none

let moveCFGPan (model: Model) x y space =
  match model.CFGPressedPointer, model.ActiveTab with
  | Some(pressedX, pressedY), Some tab when not model.CFGIsPanning ->
    let dx = x - pressedX
    let dy = y - pressedY
    if dx * dx + dy * dy < CFGPanStartThresholdSquared then
      model, Cmd.none
    else
      { model with
          CFGIsPanning = true
          CFGPanPointer = Some(x, y) }, Cmd.none
  | Some _, Some tab ->
    match model.CFGPanPointer with
    | Some(prevX, prevY) ->
      let update viewState =
        let dx = x - prevX
        let dy = y - prevY
        let dx, dy =
          match space with
          | ViewportSpace ->
            dx, dy
          | MinimapSpace minimapScale when minimapScale > 0.0 ->
            let factor = viewState.Zoom / -minimapScale
            dx * factor, dy * factor
          | MinimapSpace _ ->
            0.0, 0.0
        let newPanX = viewState.PanX + dx
        let newPanY = viewState.PanY + dy
        let clampedPanX, clampedPanY =
          clampPanToGraphBounds newPanX newPanY viewState model
        { viewState with
            PanX = clampedPanX
            PanY = clampedPanY }
      let tab = updateCFGViewState tab update
      let updated =
        { replaceTabReferences model tab with CFGPanPointer = Some(x, y) }
      updated, Cmd.none
    | None ->
      { model with CFGPanPointer = Some(x, y) }, Cmd.none
  | _ ->
    model, Cmd.none

let endCFGPan (model: Model) =
  { model with
      CFGIsPanning = false
      CFGPressedPointer = None
      CFGPanPointer = None }, Cmd.none

let jumpCFGPan (model: Model) gx gy =
  match model.ActiveTab with
  | Some tab ->
    let tab = updateCFGViewState tab (panCFGViewTo model gx gy)
    replaceTabReferences model tab, Cmd.none
  | None ->
    model, Cmd.none

/// Jumps the active CFG to the instruction at the given address, which it
/// selects, as a jump within the function lands on it.
let jumpCFGPanToAddr (model: Model) addr =
  match model.ActiveTab with
  | Some({ Content = CFGContent(_, Loaded _) } as tab) ->
    let tab = focusCFGTabAt model tab (CFGSpot.ofAddress addr)
    replaceTabReferences model tab, Cmd.none
  | _ ->
    model, Cmd.none

/// Opens the CFG of the given function, focused on the given spot, which waits
/// for the CFG if it has yet to come.
let private openCFGTabAtSpot arbiter (model: Model) fnItem spot =
  let model, cmd = openCFGTab arbiter model fnItem
  match model.ActiveTab with
  | Some({ Content = CFGContent(_, Loaded _) } as tab) ->
    replaceTabReferences model (focusCFGTabAt model tab spot)
    |> syncOffsetSnapshotWithActiveTab arbiter
    |> syncViewsWithActiveCFGIfEnabled arbiter, cmd
  | Some tab ->
    let requests = Map.add tab.ID spot model.CFGFocusRequests
    { model with CFGFocusRequests = requests }, cmd
  | None ->
    model, cmd

/// Opens the CFG of the given function, focused on the instruction at the
/// given address, which waits for the CFG if it has yet to come.
let openCFGTabAt arbiter model fnItem addr =
  openCFGTabAtSpot arbiter model fnItem (CFGSpot.ofAddress addr)

let private spotOfLoadedCFG model loaded =
  let view = loaded.ViewState
  let gx, gy = cameraCenterOf view.PanX view.PanY view model
  { SelectedAddress =
      view.SelectedToken
      |> Option.bind (fun token -> token.Range)
      |> Option.map (fun range -> range.Min)
    Center = Some(view.CFGKind, gx, gy) }

/// Returns the place that the linear view shows. It is the top of the view
/// before its document comes, unless the view then goes to an offset that a
/// request left for it.
let private tryLinearPlace (model: Model) =
  match model.LinearViewState, model.SelectedBinary with
  | Some state, _ ->
    let top, _ = LinearViewState.findVisibleRange 0.0 state
    Some(LinearPlace(top, state.TokenSelection))
  | None, Some { LinearFocusOffset = None } ->
    Some(LinearPlace(0, None))
  | _ ->
    None

let private hexdumpPlaceOf (hexdump: HexdumpState) =
  let view = hexdump.View
  let topByte = view.ScrollRow * int64 (max 1 view.BytesPerRow)
  HexdumpPlace(topByte, hexdump.Selection, hexdump.HighlightSpans)

/// Returns the place that the focused tab shows, if it is a view that going
/// back returns to. A CFG that has yet to come is at the spot that it is to
/// open at.
let private tryCurrentPlace (model: Model) =
  match model.ActiveTab with
  | Some { Content = CFGContent(fn, Loaded loaded) } ->
    Some(CFGPlace(fn.Address, spotOfLoadedCFG model loaded))
  | Some { ID = id; Content = CFGContent(fn, _) } ->
    let spot = Map.tryFind id model.CFGFocusRequests
    Some(CFGPlace(fn.Address, Option.defaultValue CFGSpot.start spot))
  | Some { Content = LinearContent } ->
    tryLinearPlace model
  | Some { Content = HexContent } ->
    Option.map hexdumpPlaceOf model.Hexdump
  | _ ->
    None

let private mapHistory update (model: Model) =
  Model.mapSelectedBinary (fun binary ->
    { binary with History = update binary.History }) model

/// Goes where the given message goes, along the given update, and records the
/// place that it leaves, unless it goes nowhere. Each binary has a history of
/// its own, so going to another binary records nothing.
let navigate update (model: Model) message =
  let before = tryCurrentPlace model
  let updated, cmd = update message model
  match before with
  | Some place when updated.SelectedBinaryID = model.SelectedBinaryID
                    && tryCurrentPlace updated <> before ->
    mapHistory (NavigationHistory.record place) updated, cmd
  | _ ->
    updated, cmd

/// Opens the hexdump with the given byte in its top row, and the given bytes
/// selected and marked. The linear view follows, as it does when the hexdump
/// jumps.
let private openHexdumpTabAt arbiter model topByte selection marks =
  let model, cmd = openHexdumpTab arbiter model
  let model = syncLinearWithByte model (int topByte)
  updateHexdumpState arbiter model (fun hexdump ->
    let view = hexdump.View
    let row = topByte / int64 (max 1 view.BytesPerRow)
    let offsetY = float row * max view.RowHeight 1.0
    let hexdump =
      { hexdump with Selection = selection; HighlightSpans = marks }
    syncHexScrollOffset hexdump offsetY NoScrollGuard
    |> prepareHexdumpViewForActivation), cmd

/// Goes to the given place, as going back or forward does.
let private goTo arbiter (model: Model) place =
  match place with
  | CFGPlace(entry, spot) ->
    match Map.tryFind entry model.FunctionsByAddress with
    | Some fn -> openCFGTabAtSpot arbiter model fn spot
    | None -> model, Cmd.none
  | HexdumpPlace(topByte, selection, marks) ->
    openHexdumpTabAt arbiter model topByte selection marks
  | LinearPlace(top, selection) ->
    let model, cmd = openLinearViewTab arbiter model
    let model =
      updateLinearViewState arbiter model (fun _ state ->
        { state with
            ScrollOffsetY = LinearViewState.itemTop state top
            TokenSelection = selection })
    model, cmd

/// Goes to the place that the given function takes from the history, leaving
/// the place that the views show in the history in turn.
let private travel arbiter tryTravel (model: Model) =
  match tryTravel (tryCurrentPlace model) model.History with
  | Some(place, history) ->
    goTo arbiter (mapHistory (fun _ -> history) model) place
  | None ->
    model, Cmd.none

/// Opens the list of all the references to the given address under the given
/// title, each row telling of its instruction by the disassembly that the
/// linear view has once it has come, or else by its address.
let openReferenceList (model: Model) title addr =
  let functions = model.FunctionsByAddress
  let instructionOf (source: Addr) =
    model.LinearDocument
    |> Option.bind (fun doc -> AddressPreview.tryInstructionLine doc source)
    |> Option.defaultValue $"0x{source:X}"
  let rows =
    CrossReferenceItem.listAllTo functions model.CrossReferences addr
    |> Array.map (fun (location, xref) ->
      { Location = location
        Instruction = instructionOf xref.Source
        Reference = xref })
  let note = CrossReferenceItem.progressNote model.CrossReferences
  let list = ReferenceListState.create title rows note
  { model with ReferenceList = Some list }, Cmd.none

let private mapReferenceList update (model: Model) =
  { model with ReferenceList = Option.map update model.ReferenceList },
  Cmd.none

/// Shows only the references in the list whose rows contain the given text.
let setReferenceFilter model text =
  mapReferenceList (ReferenceListState.filter text) model

/// Selects the row of the list of references at the given index.
let selectReferenceRow model index =
  mapReferenceList (ReferenceListState.select index) model

/// Closes the list of references.
let closeReferenceList (model: Model) =
  { model with ReferenceList = None }, Cmd.none

/// Returns the tab in focus, if it shows the selected binary.
let private tryFocusedTab (model: Model) =
  model.ActiveTab
  |> Option.filter (fun tab -> Some tab.BinaryID = model.SelectedBinaryID)

/// Checks whether a window over the views takes the keys, which are then not
/// for the views under it.
let private isUnderWindow (model: Model) =
  model.ReferenceList.IsSome || model.GoTo.IsSome

/// Follows what the token selected in the focused view refers to, along the
/// given update, as a double click on it does. The given function returns the
/// provider of the context of the tokens of a binary.
let followSelection providerOf update (model: Model) =
  if isUnderWindow model then
    model, Cmd.none
  else
    let message =
      match tryFocusedTab model with
      | Some { BinaryID = id; Content = CFGContent(_, Loaded loaded) } ->
        CFGContent.tryFollowSelection (providerOf id) model loaded
      | Some { Content = LinearContent } ->
        LinearContent.tryFollowSelection model
      | _ ->
        None
    match message with
    | Some message -> update message { model with StatusMessage = None }
    | None -> tellStatus model "Nothing is selected that refers anywhere."

let private tryReferredAddress (model: Model) =
  match tryFocusedTab model with
  | Some { Content = CFGContent(_, Loaded loaded) } ->
    Some(CFGContent.referredAddress model loaded)
  | Some { Content = CFGContent(fn, _) } ->
    Some fn.Address
  | Some { Content = LinearContent } ->
    LinearContent.tryReferredAddress model
  | _ ->
    None

let private listReferencesTo (model: Model) addr =
  let name = TokenMenu.functionName model addr
  let state = model.CrossReferences
  if Array.isEmpty (CrossReferenceItem.listAllTo Map.empty state addr) then
    CrossReferenceItem.progressNote state
    |> Option.defaultValue $"No references to {name}."
    |> tellStatus model
  else
    let model = { model with StatusMessage = None }
    openReferenceList model $"References to {name}" addr

/// Opens the list of the references to what the token selected in the focused
/// view stands for, or to the function of a CFG in which nothing is selected.
/// The status bar tells if there is none to list.
let listSelectionReferences (model: Model) =
  if isUnderWindow model then
    model, Cmd.none
  else
    match tryReferredAddress model with
    | Some addr -> listReferencesTo model addr
    | None -> tellStatus model "Select an address to list its references."

/// Opens the window that goes to what the user types, in place of the list of
/// references, if a binary is there to go around in.
let openGoTo (model: Model) =
  match model.SelectedBinary, model.GoTo with
  | Some _, None ->
    { model with ReferenceList = None; GoTo = Some GoToState.empty }, Cmd.none
  | _ ->
    model, Cmd.none

/// Looks the given text up for the window that goes to it, if it is open.
let setGoToText arbiter (model: Model) text =
  match model.GoTo with
  | Some state when state.Typed <> text ->
    let isMapped addr =
      match API.getFile (getBinarySource arbiter model) with
      | Ok file -> file.IsValidAddr addr
      | Error _ -> false
    let state = GoToState.ofText model.FunctionNames isMapped text
    { model with GoTo = Some state }, Cmd.none
  | _ ->
    model, Cmd.none

/// Picks the choice at the given index in the window that goes to it.
let pickGoToChoice (model: Model) index =
  { model with GoTo = Option.map (GoToState.pick index) model.GoTo }, Cmd.none

/// Closes the window that goes to what the user types.
let closeGoTo (model: Model) = { model with GoTo = None }, Cmd.none

let private messageToAddress arbiter providerOf (model: Model) addr =
  match tryFocusedTab model with
  | Some { BinaryID = id; Content = CFGContent(fn, Loaded _) } ->
    CFGContent.goToAddress (providerOf id) model fn.Address addr
  | Some { Content = CFGContent _ } ->
    CFGContent.goToFunction model addr
  | Some { Content = HexContent } ->
    match tryGetFileOffsetOfAddr (getBinarySource arbiter model) addr with
    | Some offset -> Navigate(HexdumpPaneMsg(JumpToRange(offset, 1L)))
    | None -> Navigate(OpenLinearViewAt addr)
  | _ ->
    Navigate(OpenLinearViewAt addr)

/// Goes to the given address, along the given update, and closes the window
/// that goes there. The view in focus shows it, unless it is a CFG and no
/// function starts there, nor has it. The given function returns the provider
/// of the context of the tokens of a binary.
let goToAddress arbiter providerOf update (model: Model) addr =
  let model = { model with GoTo = None; StatusMessage = None }
  update (messageToAddress arbiter providerOf model addr) model

/// Goes back to the place that the last navigation left.
let goBack arbiter model = travel arbiter NavigationHistory.tryBack model

/// Goes forward to the place that the last going back left.
let goForward arbiter model = travel arbiter NavigationHistory.tryForward model

let setCFGSelectedToken arbiter (model: Model) selectedToken =
  match model.ActiveTab with
  | Some tab ->
    let update viewState = { viewState with SelectedToken = selectedToken }
    let tab = updateCFGViewState tab update
    replaceTabReferences model tab
    |> syncOffsetSnapshotWithActiveTab arbiter
    |> syncViewsWithActiveCFGIfEnabled arbiter, Cmd.none
  | None ->
    model, Cmd.none

let setHoveredCFGEdge (model: Model) edgeID =
  match model.ActiveTab with
  | Some tab ->
    let update viewState = { viewState with CFGViewState.HoveredEdge = edgeID }
    let tab = updateCFGViewState tab update
    replaceTabReferences model tab, Cmd.none
  | None ->
    model, Cmd.none

let private resizePaneDocuments arbiter model paneID size =
  match Pane.tryFindLeaf paneID model.RootPane with
  | Some pane ->
    Model.getVisibleTabsFromPane pane
    |> List.distinctBy (fun tab -> tab.BinaryID)
    |> List.fold (fun model tab ->
      let context =
        { model with
            SelectedBinaryID = Some tab.BinaryID
            FocusedPaneID = Some paneID }
      let width, height = size
      let updated = resizeOpenedHexdumpTab arbiter context paneID width height
      let updated = resizeOpenedLinearTab arbiter updated paneID width height
      Model.restoreContext model updated) model
  | None ->
    model

let updateCFGViewportSize arbiter (model: Model) paneID width height =
  if width <= 0.0 || height <= 0.0 then
    model, Cmd.none
  else
    match Pane.tryFindLeaf paneID model.RootPane with
    | None ->
      model, Cmd.none
    | Some pane ->
      let currentWidth, currentHeight = pane.ContentViewportSize
      let viewportSize = (width, height)
      let model =
        Model.mapPaneByID paneID
          (fun pane -> { pane with ContentViewportSize = viewportSize })
          model
      let model = resizePaneDocuments arbiter model paneID viewportSize
      match pane.ActiveTab with
      | Some { Content = CFGContent _ } as activeTab ->
        let tab = activeTab.Value
        let deltaX = width / 2.0 - currentWidth / 2.0
        let deltaY = height / 2.0 - currentHeight / 2.0
        let update viewState =
          { viewState with
              PanX = viewState.PanX + deltaX
              PanY = viewState.PanY + deltaY }
        let tab =
          updateCFGViewState tab update
          |> refreshCFGTabMinimapForViewport viewportSize
        replaceTabReferences model tab, Cmd.none
      | Some _ ->
        model, Cmd.none
      | None ->
        model, Cmd.none

let changeCFGKind (arbiter: Arbiter<_, _>) (model: Model) kind =
  match model.ActiveTab with
  | Some { Content = CFGContent(_, Loaded { ViewState = view }) }
    when view.CFGKind = kind ->
    model, Cmd.none
  | Some({ Content = CFGContent _ } as tab) ->
    startCFGLoad arbiter model tab kind
  | _ ->
    model, Cmd.none

let toggleMinimap (model: Model) tabID activate =
  match model.ActiveTab with
  | Some { ID = activeID; Content = CFGContent(fn, Loaded loaded) }
    when activeID = tabID && loaded.ViewState.ShowMinimap <> activate ->
    let newViewState = { loaded.ViewState with ShowMinimap = activate }
    let content = { loaded with ViewState = newViewState }
    let tab =
      { model.ActiveTab.Value with Content = CFGContent(fn, Loaded content) }
    replaceTabReferences model tab, Cmd.none
  | _ ->
    model, Cmd.none

let focusPane (arbiter: Arbiter<_, _>) (model: Model) paneID =
  if model.FocusedPaneID = Some paneID then
    model, Cmd.none
  elif Pane.tryFindLeaf paneID model.RootPane |> Option.isSome then
    Model.forPane paneID model
    |> Model.followFocusedTab
    |> syncOffsetSnapshotWithActiveTab arbiter, Cmd.none
  else
    model, Cmd.none

let private removeTabFromPane tabID pane =
  match Model.getVisibleTabsFromPane pane with
  | [] | [ _ ] ->
    pane, None, false
  | visibleTabs ->
    match List.tryFind (fun t -> t.ID = tabID) visibleTabs, pane.PreviewTab with
    | Some _, Some preview when preview.ID = tabID ->
      let active =
        match pane.ActiveTab with
        | Some active when active.ID = tabID -> pane.OpenTabs |> List.tryHead
        | _ -> pane.ActiveTab
      { pane with
          ActiveTab = active
          PreviewTab = None }, Some preview, true
    | Some tab, _ ->
      let openTabs = pane.OpenTabs |> List.filter (fun t -> t.ID <> tabID)
      let active =
        match pane.ActiveTab with
        | Some active when active.ID = tabID ->
          openTabs |> List.tryHead |> Option.orElse pane.PreviewTab
        | _ ->
          pane.ActiveTab
      { pane with
          ActiveTab = active
          OpenTabs = openTabs }, Some tab, false
    | None, _ ->
      pane, None, false

let private insertMovedTabToPane tab wasPreview pane =
  let openTabs = pane.OpenTabs |> List.filter (fun t -> t.ID <> tab.ID)
  let preview =
    match pane.PreviewTab with
    | Some existing when existing.ID = tab.ID -> None
    | existing -> existing
  if wasPreview && preview.IsNone then
    { pane with
        ActiveTab = Some tab
        OpenTabs = openTabs
        PreviewTab = Some tab }
  else
    { pane with
        ActiveTab = Some tab
        OpenTabs = tab :: openTabs
        PreviewTab = preview }

let rec private replacePane paneID replacement = function
  | Leaf(id, _) when id = paneID ->
    replacement
  | Leaf _ as leaf ->
    leaf
  | Split(id, axis, first, second) ->
    Split(
      id,
      axis,
      replacePane paneID replacement first,
      replacePane paneID replacement second
    )

let private finalizeMovedTab arbiter model =
  model
  |> Model.followFocusedTab
  |> syncOffsetSnapshotWithActiveTab arbiter
  |> syncViewsWithActiveCFGIfEnabled arbiter

let private moveTabBetweenPanes arbiter model sourcePaneID targetPaneID tabID =
  match Pane.tryFindLeaf sourcePaneID model.RootPane,
        Pane.tryFindLeaf targetPaneID model.RootPane with
  | Some sourcePane, Some targetPane when sourcePaneID <> targetPaneID ->
    let sourcePane, tabOpt, wasPreview = removeTabFromPane tabID sourcePane
    match tabOpt with
    | Some tab ->
      let targetPane = insertMovedTabToPane tab wasPreview targetPane
      let nextRoot =
        model.RootPane
        |> replacePane sourcePaneID (Leaf(sourcePaneID, sourcePane))
        |> replacePane targetPaneID (Leaf(targetPaneID, targetPane))
      { model with
          RootPane = nextRoot
          FocusedPaneID = Some targetPaneID
          DraggingTab = None }
      |> normalizePaneModel
      |> finalizeMovedTab arbiter, Cmd.none
    | None ->
      model, Cmd.none
  | _ ->
    model, Cmd.none

let private decomposePlacement = function
  | LeftOf srcID -> srcID, LeftRight, fun src dst -> dst, src
  | RightOf srcID -> srcID, LeftRight, fun src dst -> src, dst
  | Above srcID -> srcID, TopBottom, fun src dst -> dst, src
  | Below srcID -> srcID, TopBottom, fun src dst -> src, dst

let private moveTabToNewSibling arbiter model placement tabID =
  let sourcePaneID, axis, swapChildren = decomposePlacement placement
  match Pane.tryFindLeaf sourcePaneID model.RootPane with
  | Some sourcePane ->
    let sourcePane, tabOpt, wasPreview = removeTabFromPane tabID sourcePane
    match tabOpt with
    | Some tab ->
      match Pane.createLeaf () with
      | Leaf(targetPaneID, targetPane) ->
        let targetPane =
          { targetPane with
              ContentViewportSize = sourcePane.ContentViewportSize }
        let targetPane = insertMovedTabToPane tab wasPreview targetPane
        let src = Leaf(sourcePaneID, sourcePane)
        let dst = Leaf(targetPaneID, targetPane)
        let left, right = swapChildren src dst
        let replacement = Split(Guid.NewGuid(), axis, left, right)
        let nextRoot = replacePane sourcePaneID replacement model.RootPane
        { model with
            RootPane = nextRoot
            FocusedPaneID = Some targetPaneID
            DraggingTab = None }
        |> normalizePaneModel
        |> finalizeMovedTab arbiter, Cmd.none
      | Split _ ->
        model, Cmd.none
    | None ->
      model, Cmd.none
  | None ->
    model, Cmd.none

let moveTabToPane arbiter model sourcePaneID targetPaneID tabID =
  moveTabBetweenPanes arbiter model sourcePaneID targetPaneID tabID

let rec private tryFindParentSplitOfLeaf paneID = function
  | Split(_, _, Leaf(id, _), _) as split when id = paneID ->
    Some split
  | Split(_, _, _, Leaf(id, _)) as split when id = paneID ->
    Some split
  | Split(_, _, first, second) ->
    tryFindParentSplitOfLeaf paneID first
    |> Option.orElse (tryFindParentSplitOfLeaf paneID second)
  | Leaf _ ->
    None

let rec private tryFindEdgeLeafID pickChild = function
  | Leaf(id, _) ->
    Some id
  | Split(_, _, first, second) ->
    tryFindEdgeLeafID pickChild (pickChild first second)

let private tryResolveAdjacentPaneIDs model = function
  | LeftOf srcID ->
    match tryFindParentSplitOfLeaf srcID model.RootPane with
    | Some(Split(_, LeftRight, left, Leaf(id, _))) when id = srcID ->
      tryFindEdgeLeafID (fun _ r -> r) left
      |> Option.map (fun dstID -> srcID, dstID)
    | _ ->
      None
  | RightOf srcID ->
    match tryFindParentSplitOfLeaf srcID model.RootPane with
    | Some(Split(_, LeftRight, Leaf(id, _), right)) when id = srcID ->
      tryFindEdgeLeafID (fun l _ -> l) right
      |> Option.map (fun dstID -> srcID, dstID)
    | _ ->
      None
  | Above srcID ->
    match tryFindParentSplitOfLeaf srcID model.RootPane with
    | Some(Split(_, TopBottom, above, Leaf(id, _))) when id = srcID ->
      tryFindEdgeLeafID (fun _ r -> r) above
      |> Option.map (fun dstID -> srcID, dstID)
    | _ ->
      None
  | Below srcID ->
    match tryFindParentSplitOfLeaf srcID model.RootPane with
    | Some(Split(_, TopBottom, Leaf(id, _), below)) when id = srcID ->
      tryFindEdgeLeafID (fun l _ -> l) below
      |> Option.map (fun dstID -> srcID, dstID)
    | _ ->
      None

let moveTabRelative arbiter model placement tabID =
  match tryResolveAdjacentPaneIDs model placement with
  | Some(srcID, dstID) -> moveTabBetweenPanes arbiter model srcID dstID tabID
  | _ -> moveTabToNewSibling arbiter model placement tabID

let updateViewportSize arbiter (model: Model) paneID width height =
  updateCFGViewportSize arbiter model paneID width height

let updateCFGLoad arbiter (model: Model) msg =
  match msg with
  | LoadCompleted(request, cfg) ->
    loadCFGCompleted arbiter model request cfg
  | LoadFailed(request, reason) ->
    loadCFGFailed model request reason

let updateCFG arbiter (model: Model) msg =
  match msg with
  | SetZoom(delta, mouseX, mouseY) -> setCFGZoom model delta mouseX mouseY
  | StartPan(x, y) -> startCFGPan model x y
  | MovePan(x, y, space) -> moveCFGPan model x y space
  | EndPan -> endCFGPan model
  | JumpPan(gx, gy) -> jumpCFGPan model gx gy
  | JumpPanToAddr addr -> jumpCFGPanToAddr model addr
  | SetSelectedToken token -> setCFGSelectedToken arbiter model token
  | SetHoveredEdge edgeID -> setHoveredCFGEdge model edgeID
  | ChangeKind kind -> changeCFGKind arbiter model kind
  | ToggleMinimap(tabID, activate) -> toggleMinimap model tabID activate

let updateStatusMsg model msg = tellStatus model msg

let clearStatusMsg (model: Model) =
  { model with StatusMessage = None }, Cmd.none

/// Drops the status message of the given identity, whose time is up. Another
/// one that has taken its place stays until its own time is up.
let expireStatusMsg (model: Model) messageID =
  match model.StatusMessage with
  | Some status when status.MessageID = messageID -> clearStatusMsg model
  | _ -> model, Cmd.none

let updateStatusOffsetCtx (model: Model) sOff eOff sections =
  let selection = Some(mkOffsetRangeInfo sOff eOff sections)
  let model =
    Model.mapSelectedBinary (fun binary ->
      { binary with
          OffsetSnapshot =
            { binary.OffsetSnapshot with Selection = selection } }) model
  model, Cmd.none

let routeTabMessage update model tabID message =
  match Model.tryFindTab model tabID with
  | Some(paneID, pane, tab, _)
    when pane.ActiveTab |> Option.exists (fun active -> active.ID = tabID)
      && Map.containsKey tab.BinaryID model.Binaries ->
    let updated, cmd = update message (Model.forPane paneID model)
    let updated =
      match message with
      | OpenCFGTab _ | OpenCFGTabAt _ | PinCFGTab _ | Navigate _
      | OpenHexdumpTab | OpenLinearViewTab | OpenLinearViewAt _ ->
        updated
      | _ ->
        Model.restoreContext model updated
    updated, cmd
  | _ ->
    model, Cmd.none
