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

open B2R2
open B2R2.FrontEnd.BinFile
open B2R2.RearEnd.Visualization
open B2R2.RearEnd.BinExplore

/// Represents messages that can be sent to the main view.
type Message =
  /// Opens all selected or dropped files without replacing the session.
  | OpenBinaries of string list
  /// Opens a binary opened lately, at the slice of it opened then.
  | OpenRecentBinary of RecentBinary
  /// Retries a failed file with a fresh request identity.
  | RetryBinaryLoad of System.Guid
  /// Cancels a queued or active file load.
  | CancelBinaryLoad of System.Guid
  /// Removes a failed file from the opened-binary list.
  | DismissBinaryLoad of System.Guid
  /// Message emitted when what opening a requested file comes to is told.
  | BinaryTargetResolved of requestID: System.Guid * TargetResolution
  /// Opens the given slice of a universal binary whose slice is to choose.
  | ChooseSlice of requestID: System.Guid * FatSlice
  /// Message emitted when binary loading has finished.
  | OpenBinaryCompleted of requestID: System.Guid * BinaryInfo
  /// Message emitted when binary loading failed.
  | OpenBinaryFailed of requestID: System.Guid * reason: string
  /// Message emitted when linear-view analysis has finished.
  | LinearAnalysisCompleted of
    AnalysisRequest * LinearDocument * LinearViewState
  /// Message emitted when linear-view analysis failed.
  | LinearAnalysisFailed of AnalysisRequest * reason: string
  /// Message emitted as the collection of the cross references of a binary
  /// goes on, carrying how far it has gone.
  | CrossReferencesUpdated of BinaryID * CrossReferenceState
  /// Routes a view event through its originating tab's binary and pane.
  | TabMsg of tabID: string * Message
  /// Selects an opened binary and restores its last active tab.
  | SelectBinary of BinaryID
  /// Expands or collapses the opened-binary list.
  | SetBinaryListExpanded of bool
  /// Remembers the height chosen by dragging the navigation splitter.
  | SetBinaryListHeight of float
  /// Message to close the current workspace.
  | CloseWorkspace
  /// Message to focus a specific pane by its ID.
  | FocusPane of paneID: PaneID
  /// Message to open a new tab for a specific function.
  | OpenCFGTab of fn: FunctionItem
  /// Message to open the tab of the given function, focused on the
  /// instruction at the given address.
  | OpenCFGTabAt of fn: FunctionItem * addr: Addr
  /// Message to open the shared linear view at the given address.
  | OpenLinearViewAt of addr: Addr
  /// Message to open the shared linear view at the start of the given section.
  | OpenLinearViewAtSection of section: SectionItem
  /// Message to go where the given message goes, remembering the place that it
  /// leaves so that going back returns there. Whatever takes a view elsewhere
  /// at once goes through this, while scrolling and dragging do not, nor do the
  /// minimap of a CFG and the overview of the file, which scroll as well.
  | Navigate of Message
  /// Message to go back to the place that the last navigation left.
  | GoBack
  /// Message to go forward to the place that the last going back left.
  | GoForward
  /// Message to open the list of all the references to the given address,
  /// under the given title, for which a menu has no room.
  | OpenReferenceList of title: string * addr: Addr
  /// Message to show only the references in the list whose rows contain the
  /// given text.
  | SetReferenceFilter of text: string
  /// Message to select the row of the list of references at the given index
  /// among those shown.
  | SelectReferenceRow of index: int
  /// Message to close the list of references.
  | CloseReferenceList
  /// Message to follow what the token selected in the focused view refers to,
  /// as a double click on it does.
  | FollowSelection
  /// Message to open the list of the references to what the token selected in
  /// the focused view stands for.
  | ListSelectionReferences
  /// Message to open the window that goes to what the user types.
  | OpenGoTo
  /// Message to set the text typed in the window that goes to it.
  | SetGoToText of text: string
  /// Message to pick the choice at the given index in the window that goes to
  /// what the user types.
  | PickGoToChoice of index: int
  /// Message to go to the given address in the focused view, closing the
  /// window that goes to what the user types.
  | GoToAddress of addr: Addr
  /// Message to close the window that goes to what the user types.
  | CloseGoTo
  /// Message to open the shared hexdump in a tab, or activate it if already
  /// open.
  | OpenHexdumpTab
  /// Message to open the shared linear view in a tab, or activate it if already
  /// open.
  | OpenLinearViewTab
  /// Message to pin a tab, making it persist.
  | PinCFGTab of fn: FunctionItem
  /// Message to close a specific tab.
  | CloseTab of paneID: PaneID * tabID: string
  /// Message to switch to a specific tab, making it active.
  | SwitchTab of paneID: PaneID * tabID: string
  /// Message to start dragging a tab for reordering.
  | StartTabDrag of paneID: PaneID * tabID: string
  /// Message to reorder tabs using explicit dragged/target tab names.
  | ReorderTab of paneID: PaneID * draggedTabID: string * targetTabID: string
  /// Message to move a tab from a source pane to a target pane.
  | MoveTabToPane of sourcePaneID: PaneID * targetPaneID: PaneID * tabID: string
  /// Message to move a tab relative to another tab. This may involve creating a
  /// new pane if there is no existing pane that can accommodate the new tab in
  /// the desired position.
  | MoveTabRelative of placement: PanePlacement * tabID: string
  /// Message to end dragging of a tab.
  | EndTabDrag
  /// Message to update the size of the viewport, carrying the new width and
  /// height.
  | UpdateViewportSize of paneID: PaneID * width: float * height: float
  /// Message to route CFG loading completion/failure updates to the active CFG
  /// tab.
  | CFGLoadMsg of CFGLoadMessage
  /// Message to route CFG view updates (e.g., zoom, pan, token selection) to
  /// the current active CFG tab.
  | CFGPaneMsg of CFGPaneMessage
  /// Message to route linear-view-specific updates to the shared linear state.
  | LinearPaneMsg of LinearPaneMessage
  /// Message to route hexdump-specific updates to the shared hexdump state.
  | HexdumpPaneMsg of HexdumpPaneMessage
  /// Message to set the top visible file offset for synchronized view
  /// navigation.
  | SetTopFileOffset of offset: int64
  /// Message to register a custom theme.
  | RegisterCustomTheme of ThemeId * Theme
  /// Message to set the current UI theme mode.
  | SetThemeMode of ThemeMode
  /// Message to update function filter text.
  | UpdateFunctionFilter of string
  /// Message to switch the visible workspace panel.
  | SelectWorkspacePanel of WorkspacePanel
  /// Message to show or hide the details of the section of the given index.
  | ToggleSection of index: int
  /// Message to show only the imports whose names or libraries contain the
  /// given text.
  | SetImportFilter of text: string
  /// Message to select the given row of the list of imports.
  | SelectImportRow of ImportRow
  /// Message to open the library or the import of the given row, or to close it
  /// if it is open.
  | ToggleImportRow of ImportRow
  /// Message to search for the text that the user typed, in the given context.
  | SetSearchText of context: string * text: string
  /// Message to pick the search result at the index.
  | SelectSearchResult of index: int
  /// Message to go to the given search result, which later steps go on from.
  | GoToSearchResult of SearchTarget
  /// Message to go to the next match of the search, or unless forward the
  /// previous one, from the last match while it is in view, or else from the
  /// place in view.
  | StepSearch of forward: bool
  /// Message to close the list of search results.
  | CloseSearch
  /// Message to empty the search box.
  | ClearSearch
  /// Message to enable or disable CFG-to-views synchronization.
  | SetSyncEnabled of bool
  /// Message to show the given status message in the status bar for a while.
  | UpdateStatusMsg of string
  /// Message to drop the current status message, restoring the status bar to
  /// the information of the loaded binary.
  | ClearStatusMsg
  /// Message to drop the status message of the given identity, whose time is
  /// up, unless another one has taken its place.
  | ExpireStatusMsg of messageID: System.Guid
  /// Message to update the file offset context (range and section) shown in the
  /// status bar.
  | UpdateStatusOffsetCtx of sOff: uint32 * eOff: uint32 * sects: string list
  /// Message to exit the application.
  | ExitApplication

/// Represents the target location for dropping a tab during drag-and-drop
/// operations.
and TabDropTarget =
  | OnPane of paneID: PaneID
  | BeforeTab of paneID: PaneID * tabID: string

and CFGPanSpace =
  | ViewportSpace
  | MinimapSpace of minimapScale: float

/// Represents messages related to CFG loading results, carrying necessary
/// information to update the corresponding CFG tab state.
and CFGLoadMessage =
  /// Message emitted when CFG loading has completed.
  | LoadCompleted of CFGRequest * cfg: VisGraph
  /// Message emitted when CFG loading failed.
  | LoadFailed of CFGRequest * reason: string

/// Identifies one CFG request, including its target tab and graph kind.
and CFGRequest =
  { Analysis: AnalysisRequest
    TabID: string
    Address: Addr
    Kind: CFGKind }

/// Represents messages related to user interactions in the current active CFG
/// tab.
and CFGPaneMessage =
  /// Message to update CFG zoom factor, carrying the zoom delta and the mouse
  /// position.
  | SetZoom of delta: float * x: float * y: float
  /// Message to start panning the CFG view, carrying the initial mouse
  /// position.
  | StartPan of x: float * y: float
  /// Message to update the CFG pan offset, carrying the current mouse position
  /// and its coordinate space.
  | MovePan of x: float * y: float * space: CFGPanSpace
  /// Message to end panning the CFG view.
  | EndPan
  /// Message to jump the CFG view to a specific graph coordinate.
  | JumpPan of gx: float * gy: float
  /// Message to jump the CFG view to the instruction at the given address,
  /// which it selects.
  | JumpPanToAddr of addr: Addr
  /// Message to update the currently selected disassembly token in the CFG.
  | SetSelectedToken of token: SelectedToken option
  /// Message to set the currently hovered edge in the CFG, carrying the edge
  /// ID or None if edge is not hovered anymore.
  | SetHoveredEdge of edgeID: int option
  /// Message to update the kind of CFG being displayed (e.g., Disassembly, IR,
  /// SSA, Call).
  | ChangeKind of CFGKind
  /// Message to toggle the minimap visibility in the CFG view, carrying the tab
  /// ID and the desired activation state.
  | ToggleMinimap of tabID: string * activate: bool

/// Represents messages that affect the active linear view tab.
and LinearPaneMessage =
  /// Handles a scroll change emitted by the UI scroll viewer, carrying the
  /// current absolute offset and the raw delta.
  | HandleScrollChanged of offsetY: float * deltaY: float
  /// Sets the vertical scroll offset of the linear view in pixels.
  | SetScrollOffset of offsetY: float
  /// Changes the linear view font size by the given delta.
  | ChangeFontSize of delta: float
  /// Updates the measured font metrics of the linear view.
  | UpdateFontMetrics of charWidth: float * rowHeight: float
  /// Selects the given token of the linear view, or none.
  | SelectToken of LinearSelection option
  /// Starts a press that may drag the view, at the given vertical position
  /// of the pointer in the coordinates of the window.
  | StartDrag of y: float
  /// Drags the view along with the pointer, now at the given vertical
  /// position, once it has gone far enough from where the press started.
  | MoveDrag of y: float
  /// Ends the press that may drag the view.
  | EndDrag

/// Represents messages that affect the active hexdump tab.
and HexdumpPaneMessage =
  /// Replaces the current hexdump highlight spans.
  | SetHighlightSpans of HexSpanStyle list
  /// Changes the hexdump font size by the given delta.
  | ChangeFontSize of delta: float
  /// Updates the measured font metrics of a specific hexdump view.
  | UpdateFontMetrics of charWidth: float * rowHeight: float
  /// Jumps the hexdump view to a specific byte range.
  | JumpToRange of byteIndex: int64 * length: int64
  /// Handles a scroll change emitted by the UI scroll viewer, carrying the
  /// current absolute offset and the raw delta.
  | HandleScrollChanged of offsetY: float * deltaY: float
  /// Sets the vertical scroll offset of a specific hexdump view in pixels.
  /// Use this for programmatic jumps such as "go to address".
  | SetScrollOffset of offsetY: float
  /// Scrolls a specific hexdump view by a row delta.
  | ScrollRows of delta: int64
  /// Sets whether the address column is shown for a specific hexdump view.
  | SetShowAddress of showAddress: bool
  /// Sets whether the ASCII column is shown for a specific hexdump view.
  | SetShowAscii of showAscii: bool
  /// Replaces the shared hexdump selection.
  | SetSelection of HexSelection option
  /// Starts a new selection anchored at the given byte index.
  | StartSelection of byteIndex: int64
  /// Extends the current selection to the given byte index.
  | UpdateSelection of byteIndex: int64
  /// Ends the current selection gesture.
  | EndSelection
  /// Sets the byte currently hovered in a specific hexdump view.
  | SetHoveredByte of byteIndex: int64 option
