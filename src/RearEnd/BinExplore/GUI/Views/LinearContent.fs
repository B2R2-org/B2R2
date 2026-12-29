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
module B2R2.RearEnd.BinExplore.GUI.LinearContent

open System
open System.Collections.Generic
open System.Globalization
open Avalonia
open Avalonia.Controls
open Avalonia.Controls.Primitives
open B2R2
open B2R2.RearEnd.BinExplore.GUI.MVU
open B2R2.RearEnd.BinExplore.GUI.MVU.DSL
open Avalonia.Input
open Avalonia.Media
open B2R2.FrontEnd
open B2R2.FrontEnd.BinFile
open B2R2.FrontEnd.BinLifter
open B2R2.MiddleEnd

let [<Literal>] private OverscanPixels = 240.0
let [<Literal>] private HeaderTopGap = 8.0

let private onScrollChanged dispatch (args: ScrollChangedEventArgs) =
  let currentOffsetY =
    match args.Source with
    | :? ScrollViewer as scrollViewer -> scrollViewer.Offset.Y
    | _ -> System.Double.NaN
  if not (System.Double.IsNaN currentOffsetY)
     && abs args.OffsetDelta.Y > 0.0 then
    dispatch (
      LinearPaneMsg(LinearPaneMessage.HandleScrollChanged(
        currentOffsetY, args.OffsetDelta.Y
      ))
    )
  else
    ()

let private scrollLinearTo dispatch offsetY =
  dispatch (LinearPaneMsg(LinearPaneMessage.SetScrollOffset offsetY))

let private pageScrollDelta (state: LinearViewState) =
  let lineHeight = max state.RowHeight 1.0
  max lineHeight (state.ViewportHeight - lineHeight)

let private onNavigationKeyDown dispatch (state: LinearViewState) e =
  let lineHeight = max state.RowHeight 1.0
  let targetOffset =
    match (e: KeyEventArgs).Key with
    | Key.Home ->
      Some 0.0
    | Key.End ->
      Some(max 0.0 (LinearViewState.totalHeight state - state.ViewportHeight))
    | Key.Up ->
      Some(state.ScrollOffsetY - lineHeight)
    | Key.Down ->
      Some(state.ScrollOffsetY + lineHeight)
    | Key.PageUp ->
      Some(state.ScrollOffsetY - pageScrollDelta state)
    | Key.PageDown ->
      Some(state.ScrollOffsetY + pageScrollDelta state)
    | _ ->
      None
  match targetOffset with
  | Some offsetY ->
    scrollLinearTo dispatch offsetY
    e.Handled <- true
  | None ->
    ()

let private onPointerWheelChanged dispatch (e: PointerWheelEventArgs) =
  if e.KeyModifiers.HasFlag KeyModifiers.Control then
    let delta =
      if e.Delta.Y > 0.0 then
        1.0
      elif e.Delta.Y < 0.0 then
        -1.0
      else
        0.0
    if abs delta > 0.0 then
      dispatch (LinearPaneMsg(LinearPaneMessage.ChangeFontSize delta))
      e.Handled <- true
    else
      ()
  else
    ()

let private focusPointerSource (e: PointerPressedEventArgs) =
  match e.Source with
  | :? Control as ctrl -> ctrl.Focus() |> ignore
  | _ -> ()

type private LinearCommonLayout =
  { PaddingX: float
    OffsetX: float
    AddressX: float
    KindX: float
    ValueX: float
    DisasmX: float
    ContentWidth: float
    CharWidth: float }

type private LinearRowKind =
  | RawByteRow
  | DisassemblyRow
  | LinkageRow

type private LinearRowLayout =
  | RawByteLayout of asciiX: float
  | DisassemblyLayout of disasmX: float
  | LinkageLayout of disasmX: float * symbolX: float

type private LinearCellKind =
  | OffsetCell
  | AddressCell
  | KindCell
  | ValueCell
  | DisasmCell
  | RawAsciiCell
  | LinkageNameCell
  | CommentCell
  | TitleCell

type private LinearTextRole =
  | PrimaryText
  | SecondaryText
  | DimText
  | TokenText of AsmWordKind

/// Represents a piece of text of a row, which may be a token that the user
/// selects, and may lead where a double click on it goes, or stand for the
/// references to the row, which a right click on it lists.
type private LinearTextSegment =
  { Text: string
    Role: LinearTextRole
    IsToken: bool
    Link: Addr option
    ListsReferences: bool }

type private LinearCell =
  { Kind: LinearCellKind
    Segments: LinearTextSegment list
    Line: int }

type private LinearHeaderKind =
  | SectionHeaderVisual
  | FunctionHeaderVisual
  | LinkageTableHeaderVisual

type private LinearRowVisualModel =
  | Cells of LinearRowKind * LinearCell list
  | FullWidthHeader of LinearHeaderKind * title: LinearTextSegment list

/// Represents a segment of text along with the text formatted to draw it.
type private FormattedSegment = LinearTextSegment * FormattedText

type private CachedRowVisual =
  | CellRowVisual of
      LinearRowKind * cells: (LinearCellKind * int * FormattedSegment list) list
  | FullWidthHeaderVisual of LinearHeaderKind * title: FormattedSegment list

/// Represents a cell of a row as laid out, segment by segment, which a search
/// reads as one run of text. A header is one cell of its title.
type private LaidCell =
  { CellKind: LinearCellKind
    CellLine: int
    Pieces: (LinearTextSegment * Rect) list }

/// The text that the title of the header of a section opens with.
let [<Literal>] private SectionTitlePrefix = "Section "

let private offsetDigits (doc: LinearDocument) =
  let maxOffset =
    if doc.LinearTotalLength <= 0L then 0L else doc.LinearTotalLength - 1L
  max 1 (maxOffset.ToString("X").Length)

let private valueColumnChars () =
  max 2 (LinearViewState.ValueColumnByteCapacity * 3 - 1)

/// The width, in characters, that comments on cross references may take
/// beyond the longest disassembly.
let [<Literal>] private CommentColumnChars =
  CrossReferenceItem.MaxCommentLength + 4

let private computeCommonLayout doc (state: LinearViewState) hasComments =
  let charWidth = max state.CharWidth 1.0
  let paddingX = 10.0
  let offsetWidth = charWidth * float (offsetDigits doc + 6)
  let addrWidth = charWidth * float (doc.Metrics.AddressDigits + 2)
  let offsetX = paddingX
  let addressX = offsetX + offsetWidth + charWidth * 2.0
  let kindX = addressX + addrWidth + charWidth * 2.0
  let kindWidth = charWidth * 3.0
  let valueX = kindX + kindWidth + charWidth * 2.0
  let valueWidth = charWidth * float (valueColumnChars ())
  let disasmX = valueX + valueWidth + charWidth * 4.0
  let commentChars = if hasComments then CommentColumnChars else 0
  let textChars = doc.Metrics.MaxTextChars + commentChars
  let contentWidth = disasmX + float textChars * charWidth + paddingX
  { PaddingX = paddingX
    OffsetX = offsetX
    AddressX = addressX
    KindX = kindX
    ValueX = valueX
    DisasmX = disasmX
    ContentWidth = max state.ViewportWidth contentWidth
    CharWidth = charWidth }

let private formattedTextWidthOf kind cells =
  cells
  |> List.choose (fun (cellKind, _, texts: FormattedSegment list) ->
    if cellKind = kind then
      texts
      |> List.sumBy (fun (_, txt) -> txt.WidthIncludingTrailingWhitespace)
      |> Some
    else
      None)
  |> List.fold max 0.0

let private rowLayoutOf common rowKind cells =
  let valueWidth = formattedTextWidthOf ValueCell cells
  let disasmWidth = formattedTextWidthOf DisasmCell cells
  match rowKind with
  | RawByteRow ->
    RawByteLayout(common.ValueX + valueWidth + common.CharWidth * 2.0)
  | DisassemblyRow ->
    DisassemblyLayout common.DisasmX
  | LinkageRow ->
    let disasmX = common.DisasmX
    let fixedSymbolX = common.DisasmX + common.CharWidth * 32.0
    let symbolX = disasmX + disasmWidth + common.CharWidth * 4.0
    LinkageLayout(disasmX, max fixedSymbolX symbolX)

let private cellX common rowLayout = function
  | OffsetCell ->
    common.OffsetX
  | AddressCell ->
    common.AddressX
  | KindCell ->
    common.KindX
  | ValueCell ->
    common.ValueX
  | DisasmCell ->
    match rowLayout with
    | DisassemblyLayout disasmX -> disasmX
    | LinkageLayout(disasmX, _) -> disasmX
    | _ -> common.ValueX
  | RawAsciiCell ->
    match rowLayout with
    | RawByteLayout asciiX -> asciiX
    | _ -> common.ValueX
  | LinkageNameCell ->
    match rowLayout with
    | LinkageLayout(_, symbolX) -> symbolX
    | _ -> common.ValueX
  | CommentCell ->
    common.DisasmX
  | TitleCell ->
    common.PaddingX

let private asciiOfByte value =
  if value >= 0x20uy && value <= 0x7Euy then string (char value) else "."

let private segment text role =
  { Text = text
    Role = role
    IsToken = false
    Link = None
    ListsReferences = false }

/// Makes a cell of the given text, the address of a row being a token.
let private linearCell kind text role =
  { Kind = kind
    Segments = [ { segment text role with IsToken = (kind = AddressCell) } ]
    Line = 0 }

let private linearCellAt line kind text role =
  { Kind = kind
    Segments = [ segment text role ]
    Line = line }

let private isTokenWord word =
  match word.AsmWordKind with
  | AsmWordKind.String
  | AsmWordKind.CommentDelimiter
  | AsmWordKind.InstructionDelimiter -> false
  | _ -> true

let private disasmCellFromWords fallback words =
  let segments =
    words
    |> Array.toList
    |> List.map (fun word ->
      let role = TokenText word.AsmWordKind
      { segment word.AsmWordValue role with IsToken = isTokenWord word })
  if List.isEmpty segments then
    linearCell DisasmCell fallback PrimaryText
  else
    { Kind = DisasmCell
      Segments = segments
      Line = 0 }

let private delimiterSegment text =
  segment text (TokenText AsmWordKind.CommentDelimiter)

/// Makes the segment of the given piece of a comment, which is a token if it
/// leads somewhere or stands for references.
let private segmentOf (piece: CommentPiece) =
  { Text = piece.Phrase
    Role = if piece.IsDim then DimText else TokenText AsmWordKind.Comment
    IsToken = piece.Destination.IsSome || piece.ListsReferences
    Link = piece.Destination
    ListsReferences = piece.ListsReferences }

/// Writes the parts of the comments of a listing: the one beside the
/// instruction at an address, given the words of the comment that its
/// disassembly has, and the one that tells what refers to an address.
type private Annotator =
  { Instruction: Addr -> AsmWord[] -> (string * CommentPiece list) option
    To: Addr -> CommentPiece list option }

/// Makes the cell of the given words of the disassembly of the instruction at
/// the given address, with the one comment that the given annotator writes in
/// place of the one that the disassembly has.
let private mergedDisasmCell annotator addr fallback words =
  let body, comment = LinearDocument.splitComment words
  let cell = disasmCellFromWords fallback body
  match annotator.Instruction addr comment with
  | Some(delimiter, pieces) ->
    let segments = delimiterSegment delimiter :: List.map segmentOf pieces
    { cell with Segments = cell.Segments @ segments }
  | None ->
    cell

/// Makes the cell of the disassembly of the instruction at the given address
/// of the given document, along with its one comment.
let private disasmCellAt doc annotator address fallback =
  try
    let words = LinearDocument.tryDecompose doc address
    mergedDisasmCell annotator address fallback words
  with _ ->
    linearCell DisasmCell fallback PrimaryText

let private bytesText (bytes: byte[]) =
  bytes |> Array.map (fun b -> $"{b:X2}") |> String.concat " "

let private readItemBytes (hdl: BinHandle) (loc: ILinearItemLocation) =
  let rawBytes = hdl.File.RawBytes.ToArray()
  if loc.Offset < 0 || loc.Offset >= rawBytes.Length || loc.ItemLength <= 0 then
    [||]
  else
    let length = min loc.ItemLength (rawBytes.Length - loc.Offset)
    Array.sub rawBytes loc.Offset length

let private valueCellsOfBytes (bytes: byte[]) =
  let capacity = LinearViewState.ValueColumnByteCapacity
  if bytes.Length <= capacity then
    [ linearCell ValueCell (bytesText bytes) PrimaryText ]
  else
    [ linearCell ValueCell
        (bytes |> Array.take capacity |> bytesText)
        PrimaryText
      linearCellAt 1 ValueCell
        (bytes |> Array.skip capacity |> bytesText)
        PrimaryText ]

let private commentCells parts =
  match CrossReferenceItem.joinCommentPieces parts with
  | Some pieces ->
    [ { Kind = CommentCell
        Segments = delimiterSegment "; " :: List.map segmentOf pieces
        Line = 0 } ]
  | None ->
    []

/// Returns the segments of a header of the given title, followed by the
/// pieces of the given comment, if any.
let private headerSegments title comment =
  match comment with
  | Some pieces ->
    segment title PrimaryText
    :: delimiterSegment "    ; "
    :: List.map segmentOf pieces
  | None ->
    [ segment title PrimaryText ]

/// Returns the segments of the header of a function, whose title is a token
/// that stands for the entry of the function.
let private functionTitle annotator (loc: ILinearItemLocation) name =
  match
    CrossReferenceItem.joinCommentPieces [ annotator.To loc.Address ]
    |> headerSegments $"Function {name}"
  with
  | title :: rest -> { title with IsToken = true } :: rest
  | [] -> []

/// Makes the cell of the disassembly of an instruction, whose comment tells
/// what it refers to, and what refers to it unless it starts a function, whose
/// header tells of that.
let private instructionCell doc annotator loc disasm =
  disasmCellAt doc annotator (loc: ILinearItemLocation).Address disasm

/// Makes what a row of the given item shows, along with the comments that
/// the given annotator writes on the cross references of its address.
let private toRowVisualModel doc annotator item =
  let hdl = doc.BinHandle
  match item with
  | RawByte(loc, value) ->
    Cells(RawByteRow, [
      linearCell OffsetCell $"off+0x{loc.Offset:X}" SecondaryText
      linearCell AddressCell $"0x{loc.Address:X}" PrimaryText
      linearCell KindCell "(b)" SecondaryText
      linearCell ValueCell $"{value:X2}" PrimaryText
      linearCell RawAsciiCell (asciiOfByte value) SecondaryText
      yield! commentCells [ annotator.To loc.Address ]
    ])
  | SectionHeader(_, name, _, _) ->
    let title = [ segment (SectionTitlePrefix + name) PrimaryText ]
    FullWidthHeader(SectionHeaderVisual, title)
  | FunctionHeader(loc, name) ->
    FullWidthHeader(FunctionHeaderVisual, functionTitle annotator loc name)
  | Disassembly(loc, disasm) ->
    let bytes = readItemBytes hdl loc
    Cells(
      DisassemblyRow,
      [ linearCell OffsetCell $"off+0x{loc.Offset:X}" SecondaryText
        linearCell AddressCell $"0x{loc.Address:X}" PrimaryText
        linearCell KindCell "(i)" SecondaryText
        yield! valueCellsOfBytes bytes
        instructionCell doc annotator loc disasm ]
    )
  | LinkageTableHeader(_, name) ->
    FullWidthHeader(LinkageTableHeaderVisual, [ segment name PrimaryText ])
  | LinkageTableEntry(loc, disasm) ->
    let bytes = readItemBytes hdl loc
    Cells(LinkageRow, [
      linearCell OffsetCell $"off+0x{loc.Offset:X}" SecondaryText
      linearCell AddressCell $"0x{loc.Address:X}" PrimaryText
      linearCell KindCell "(l)" SecondaryText
      yield! valueCellsOfBytes bytes
      instructionCell doc annotator loc disasm
    ])

/// Returns the annotator of the rows of the given document along the given
/// cross references, which writes nothing of them before they have come. The
/// comment of an instruction is the one that the search reads as well.
let private annotatorOf doc xrefs =
  let tellTo =
    match xrefs with
    | Some xrefs -> CrossReferenceItem.tellTo xrefs
    | None -> fun _ -> None
  { Instruction = InstructionComment.tryTell doc xrefs
    To = tellTo }

/// Lays the given segments out one after another from the given point, each
/// with the rectangle that its text takes.
let private layOut x0 y (texts: FormattedSegment list) =
  texts
  |> List.mapFold (fun x (seg, txt: FormattedText) ->
    let width = txt.WidthIncludingTrailingWhitespace
    (seg, txt, Rect(x, y, width, txt.Height)), x + width) x0
  |> fst

let private numbered laid =
  laid |> List.mapi (fun ordinal (seg, txt, rect) -> ordinal, rect, seg, txt)

let private maxHeight (texts: FormattedSegment list) =
  texts |> List.map (fun (_, txt) -> txt.Height) |> List.fold max 0.0

/// Lays out the segments of a row of cells, whose cells may sit on several
/// lines, numbering them in order.
let private layOutCells common rowKind rowTop rowHeight cells =
  let textHeight =
    cells |> List.collect (fun (_, _, texts) -> texts) |> maxHeight
  let lineCount =
    cells |> List.map (fun (_, line, _) -> line) |> List.fold max 0 |> (+) 1
  let lineStep = if lineCount <= 1 then 0.0 else rowHeight / float lineCount
  let blockHeight =
    if lineCount <= 1 then textHeight
    else lineStep * float (lineCount - 1) + textHeight
  let firstTextY = rowTop + max 0.0 ((rowHeight - blockHeight) / 2.0)
  let rowLayout = rowLayoutOf common rowKind cells
  cells
  |> List.map (fun (kind, line, texts) ->
    let y = firstTextY + lineStep * float line
    kind, line, layOut (cellX common rowLayout kind) y texts)

/// Returns where the background of a header starts, below the gap above it,
/// and how high it is.
let private headerArea rowTop rowHeight =
  let topGap = min HeaderTopGap (max 0.0 rowHeight)
  rowTop + topGap, max 0.0 (rowHeight - topGap)

let private layOutHeader common rowTop rowHeight texts =
  let headerTop, headerHeight = headerArea rowTop rowHeight
  let y = headerTop + max 0.0 ((headerHeight - maxHeight texts) / 2.0)
  [ TitleCell, 0, layOut common.PaddingX y texts ]

/// Lays out the segments of the given row, cell by cell.
let private layOutRow common rowTop rowHeight = function
  | CellRowVisual(rowKind, cells) ->
    layOutCells common rowKind rowTop rowHeight cells
  | FullWidthHeaderVisual(_, texts) ->
    layOutHeader common rowTop rowHeight texts

/// Returns the segments of the given laid out row, each numbered by its order.
let private tokensOf laidRow =
  laidRow |> List.collect (fun (_, _, laid) -> laid) |> numbered

let private laidCellsOf laidRow =
  laidRow
  |> List.map (fun (kind, line, laid) ->
    { CellKind = kind
      CellLine = line
      Pieces = laid |> List.map (fun (seg, _, rect) -> seg, rect) })

/// Returns the ordinal of the token among the given ones of the row at the
/// given index that the given selection selects, if any. A jump selects the
/// first token of the row it lands on, which is its address.
let private selectedOrdinal selection index tokens =
  match selection with
  | Some(TokenAt(i, ordinal)) when i = index ->
    Some ordinal
  | Some(AddressOf i) when i = index ->
    tokens
    |> List.tryPick (fun (ordinal, _, seg: LinearTextSegment, _) ->
      if seg.IsToken then Some ordinal else None)
  | _ ->
    None

/// Represents a row that the layer has made ready to draw: what it shows, and
/// its tokens laid out as if the row stood at the top of the layer, which
/// stay where they are as the view scrolls.
type private CachedRow =
  { Visual: CachedRowVisual
    Tokens: (int * Rect * LinearTextSegment * FormattedText) list
    Cells: LaidCell list }

/// Returns where the character at the given index of the given pieces of a
/// cell starts, or where the last one ends.
let private charX (pieces: (LinearTextSegment * Rect) list) index =
  let rec loop start = function
    | (seg: LinearTextSegment, rect: Rect) :: rest ->
      let length = seg.Text.Length
      if length > 0 && index <= start + length then
        Some(rect.X + float (index - start) * rect.Width / float length)
      else
        loop (start + length) rest
    | [] ->
      None
  loop 0 pieces

/// Returns the rectangle that the given characters of a cell take, as its
/// start and length.
let private rectOfChars (cell: LaidCell) (start, length) =
  let pieces = cell.Pieces
  match pieces, charX pieces start, charX pieces (start + length) with
  | (_, rect) :: _, Some left, Some right when right > left ->
    Some(Rect(left, rect.Y, right - left, rect.Height))
  | _ ->
    None

let private cellText (cell: LaidCell) =
  cell.Pieces |> List.map (fun (seg, _) -> seg.Text) |> String.concat ""

/// Returns the marks on the cells of the given kind where the given function
/// finds what the search looks for in their text, each with whether it is the
/// current match.
let private textMarks spansOf isCurrent kind (cells: LaidCell list) =
  [ for cell in cells do
      if cell.CellKind = kind then
        for span in spansOf (cellText cell) do
          match rectOfChars cell span with
          | Some rect -> yield rect, isCurrent
          | None -> ()
      else
        () ]

let private bytesFound highlight (loc: ILinearItemLocation) =
  SearchHighlight.bytesIn highlight (int64 loc.Offset, int64 loc.ItemLength)

/// Returns the marks on the value column of a row over the bytes found in its
/// item.
let private valueMarks highlight loc cells =
  [ for first, count, isCurrent in bytesFound highlight loc do
      for line, column, length in LinearViewState.valueColumnsOf first count do
        let inLine = cells |> List.filter (fun cell -> cell.CellLine = line)
        let spans _ = [ column, length ]
        yield! textMarks spans isCurrent ValueCell inLine ]

/// Returns the marks on the ASCII column of the row of a byte, if it was
/// found.
let private asciiMarks highlight loc cells =
  [ for first, count, isCurrent in bytesFound highlight loc do
      let spans _ = [ first, count ]
      yield! textMarks spans isCurrent RawAsciiCell cells ]

let private findName highlight text =
  SearchHighlight.findText highlight text
  |> List.filter (fun (start, _) -> start >= SectionTitlePrefix.Length)

/// Returns the marks that the search puts on the given row of the given item,
/// each with whether it is the current match, where the search reads it:
/// the bytes of a row, the address and the disassembly of an instruction,
/// comment included, and the names of a section and of an external function.
let private searchMarksOf highlight item cells =
  let isCurrentAt offset length =
    SearchHighlight.isCurrent highlight (FileRange(int64 offset, length))
  match item with
  | RawByte(loc, _) ->
    valueMarks highlight loc cells @ asciiMarks highlight loc cells
  | Disassembly(loc, _) ->
    let isCurrent = isCurrentAt loc.Offset (int64 loc.ItemLength)
    let findDigits = SearchHighlight.findDigits highlight
    let findText = SearchHighlight.findText highlight
    valueMarks highlight loc cells
    @ textMarks findDigits isCurrent AddressCell cells
    @ textMarks findText isCurrent DisasmCell cells
  | LinkageTableEntry(loc, _) ->
    valueMarks highlight loc cells
  | SectionHeader(loc, _, _, false) ->
    let isCurrent = isCurrentAt loc.Offset 1L
    textMarks (findName highlight) isCurrent TitleCell cells
  | LinkageTableHeader(loc, _) ->
    let isCurrent = isCurrentAt loc.Offset 1L
    let findText = SearchHighlight.findText highlight
    textMarks findText isCurrent TitleCell cells
  | _ ->
    []

/// The number of rows that the layer keeps ready to draw before it drops the
/// ones far from those it draws.
let [<Literal>] private MaxCachedRows = 2048

/// The number of rows on either side of those that the layer draws that it
/// keeps when it drops the others, few enough that the cache, once trimmed,
/// takes a while to fill up again.
let [<Literal>] private KeptRowsAround = MaxCachedRows / 4

type private LinearRenderLayer() =
  inherit Control()

  let textCache = Dictionary<int, CachedRow>()
  let mutable lastFontFamily = ""
  let mutable lastFontSize = 0.0
  let mutable lastForeground = ""
  let mutable lastSecondary = ""
  let mutable lastAddress = ""
  let mutable lastMnemonic = ""
  let mutable lastVariable = ""
  let mutable lastValue = ""
  let mutable lastDim = ""
  let mutable lastCharWidth = 0.0
  let mutable lastRowHeight = 0.0

  let clearCache () = textCache.Clear()

  /// Drops the rows far from the given range of those that the layer draws,
  /// once the cache holds more than it keeps, so that scrolling through a
  /// large binary leaves only a few screens of rows in memory.
  let trimCache startIndex endIndex =
    if textCache.Count > MaxCachedRows then
      let keepFrom = startIndex - KeptRowsAround
      let keepTo = endIndex + KeptRowsAround
      textCache.Keys
      |> Seq.filter (fun index -> index < keepFrom || index >= keepTo)
      |> Seq.toArray
      |> Array.iter (textCache.Remove >> ignore)
    else
      ()

  let makeFormattedText fontFamily fontSize foreground text =
    FormattedText(
      text,
      CultureInfo.CurrentCulture,
      FlowDirection.LeftToRight,
      Typeface(FontFamily fontFamily),
      fontSize,
      Brush.Parse foreground
    )

  let ensureCacheSignature (state: LinearViewState) (theme: Theme) =
    let fontFamily = theme.Font.Monospace.FontFamily
    let fontSize = state.FontSize
    let foreground = theme.Text.Primary
    let secondary = theme.Text.Secondary
    if lastFontFamily <> fontFamily
       || lastFontSize <> fontSize
       || lastForeground <> foreground
       || lastSecondary <> secondary
       || lastAddress <> theme.Text.Address
       || lastMnemonic <> theme.Text.Mnemonic
       || lastVariable <> theme.Text.Variable
       || lastValue <> theme.Text.Value
       || lastDim <> theme.Linear.UnreachableText
       || lastCharWidth <> state.CharWidth
       || lastRowHeight <> state.RowHeight then
      clearCache ()
      lastFontFamily <- fontFamily
      lastFontSize <- fontSize
      lastForeground <- foreground
      lastSecondary <- secondary
      lastAddress <- theme.Text.Address
      lastMnemonic <- theme.Text.Mnemonic
      lastVariable <- theme.Text.Variable
      lastValue <- theme.Text.Value
      lastDim <- theme.Linear.UnreachableText
      lastCharWidth <- state.CharWidth
      lastRowHeight <- state.RowHeight
    else
      ()
    fontFamily, fontSize, foreground, secondary

  let textColor (theme: Theme) foreground secondary = function
    | PrimaryText -> foreground
    | SecondaryText -> secondary
    | DimText -> theme.Linear.UnreachableText
    | TokenText AsmWordKind.CommentDelimiter -> secondary
    | TokenText AsmWordKind.Comment -> secondary
    | TokenText AsmWordKind.Address -> theme.Text.Address
    | TokenText AsmWordKind.Mnemonic -> theme.Text.Mnemonic
    | TokenText AsmWordKind.Variable -> theme.Text.Variable
    | TokenText AsmWordKind.Value -> theme.Text.Value
    | TokenText _ -> foreground

  let getOrCreateRow doc annotator common state theme index =
    let fontFamily, fontSize, foreground, secondary =
      ensureCacheSignature state theme
    match textCache.TryGetValue index with
    | true, row ->
      row
    | _ ->
      let item = doc.LinearItems[index]
      let visual =
        match toRowVisualModel doc annotator item with
        | Cells(rowKind, cells) ->
          cells
          |> List.map (fun cell ->
            let texts =
              cell.Segments
              |> List.map (fun seg ->
                let color = textColor theme foreground secondary seg.Role
                seg, makeFormattedText fontFamily fontSize color seg.Text)
            cell.Kind, cell.Line, texts)
          |> fun cells -> CellRowVisual(rowKind, cells)
        | FullWidthHeader(headerKind, title) ->
          let headerFontSize =
            match headerKind with
            | SectionHeaderVisual ->
              LinearViewState.sectionHeaderFontSize fontSize
            | FunctionHeaderVisual ->
              fontSize
            | LinkageTableHeaderVisual ->
              fontSize
          let texts =
            title
            |> List.map (fun seg ->
              let color = textColor theme foreground secondary seg.Role
              seg, makeFormattedText fontFamily headerFontSize color seg.Text)
          FullWidthHeaderVisual(headerKind, texts)
      let rowHeight = LinearViewState.itemHeight state index
      let laid = layOutRow common 0.0 rowHeight visual
      let row =
        { Visual = visual
          Tokens = tokensOf laid
          Cells = laidCellsOf laid }
      textCache[index] <- row
      row

  static let docProperty =
    AvaloniaProperty.Register<LinearRenderLayer, LinearDocument option>(
      nameof Unchecked.defaultof<LinearRenderLayer>.CurrentDocument, None
    )

  static let stateProperty =
    AvaloniaProperty.Register<LinearRenderLayer, LinearViewState option>(
      nameof Unchecked.defaultof<LinearRenderLayer>.CurrentState, None
    )

  static let themeProperty =
    AvaloniaProperty.Register<LinearRenderLayer, Theme>(
      nameof Unchecked.defaultof<LinearRenderLayer>.CurrentTheme,
      Unchecked.defaultof<Theme>
    )

  static let startIndexProperty =
    AvaloniaProperty.Register<LinearRenderLayer, int>(
      nameof Unchecked.defaultof<LinearRenderLayer>.RenderStartIndex, 0
    )

  static let endIndexProperty =
    AvaloniaProperty.Register<LinearRenderLayer, int>(
      nameof Unchecked.defaultof<LinearRenderLayer>.RenderEndIndex, 0
    )

  static let xrefsProperty =
    AvaloniaProperty.Register<LinearRenderLayer, CrossReferences option>(
      nameof Unchecked.defaultof<LinearRenderLayer>.CurrentXRefs, None
    )

  static let selectionProperty =
    AvaloniaProperty.Register<LinearRenderLayer, LinearSelection option>(
      nameof Unchecked.defaultof<LinearRenderLayer>.Selection, None
    )

  static let highlightProperty =
    AvaloniaProperty.Register<LinearRenderLayer, SearchHighlight option>(
      nameof Unchecked.defaultof<LinearRenderLayer>.Highlight, None
    )

  static member DocumentProperty = docProperty
  static member StateProperty = stateProperty
  static member ThemeProperty = themeProperty
  static member StartIndexProperty = startIndexProperty
  static member EndIndexProperty = endIndexProperty
  static member XRefsProperty = xrefsProperty
  static member SelectionProperty = selectionProperty
  static member HighlightProperty = highlightProperty

  member this.CurrentDocument
    with get() = this.GetValue docProperty
    and set value = this.SetValue(docProperty, value) |> ignore

  member this.CurrentState
    with get() = this.GetValue stateProperty
    and set value = this.SetValue(stateProperty, value) |> ignore

  member this.CurrentTheme
    with get() = this.GetValue themeProperty
    and set value = this.SetValue(themeProperty, value) |> ignore

  member this.RenderStartIndex
    with get() = this.GetValue startIndexProperty
    and set value = this.SetValue(startIndexProperty, value) |> ignore

  member this.RenderEndIndex
    with get() = this.GetValue endIndexProperty
    and set value = this.SetValue(endIndexProperty, value) |> ignore

  member this.CurrentXRefs
    with get() = this.GetValue xrefsProperty
    and set value = this.SetValue(xrefsProperty, value) |> ignore

  member this.Selection
    with get() = this.GetValue selectionProperty
    and set value = this.SetValue(selectionProperty, value) |> ignore

  member this.Highlight
    with get() = this.GetValue highlightProperty
    and set value = this.SetValue(highlightProperty, value) |> ignore

  static member Document value =
    AttrBuilder<'t>.CreateProperty<LinearDocument option>(
      LinearRenderLayer.DocumentProperty, value, ValueNone
    )

  static member State value =
    AttrBuilder<'t>.CreateProperty<LinearViewState option>(
      LinearRenderLayer.StateProperty, value, ValueNone
    )

  static member Theme value =
    AttrBuilder<'t>.CreateProperty<Theme>(
      LinearRenderLayer.ThemeProperty, value, ValueNone
    )

  static member StartIndex value =
    AttrBuilder<'t>.CreateProperty<int>(
      LinearRenderLayer.StartIndexProperty, value, ValueNone
    )

  static member EndIndex value =
    AttrBuilder<'t>.CreateProperty<int>(
      LinearRenderLayer.EndIndexProperty, value, ValueNone
    )

  static member XRefs value =
    AttrBuilder<'t>.CreateProperty<CrossReferences option>(
      LinearRenderLayer.XRefsProperty, value, ValueNone
    )

  static member Selected value =
    AttrBuilder<'t>.CreateProperty<LinearSelection option>(
      LinearRenderLayer.SelectionProperty, value, ValueNone
    )

  static member Highlighted value =
    AttrBuilder<'t>.CreateProperty<SearchHighlight option>(
      LinearRenderLayer.HighlightProperty, value, ValueNone
    )

  /// Draws the marks of the search on the row of the item at the given index,
  /// under its text: the current match as a selected token is, and the other
  /// matches in a color of their own.
  member this.DrawSearchMarks(ctx: DrawingContext, index, rowTop, cells) =
    match this.Highlight, this.CurrentDocument with
    | Some highlight, Some doc ->
      let search = this.CurrentTheme.Search
      let item = doc.LinearItems[index]
      for rect: Rect, isCurrent in searchMarksOf highlight item cells do
        let color =
          if isCurrent then search.SelectedBackground
          else search.MatchBackground
        let shown = rect.Translate(Vector(0.0, rowTop))
        ctx.FillRectangle(Brush.Parse color, shown)
    | _ ->
      ()

  /// Draws the given tokens of a row, the selected one, if any, on the
  /// background that marks a selected token, as the CFG view does.
  member this.DrawTokens(ctx: DrawingContext, tokens, rowTop, selected) =
    let brush = Brush.Parse this.CurrentTheme.Search.SelectedBackground
    for ordinal, rect: Rect, _, txt in tokens do
      let rect = rect.Translate(Vector(0.0, rowTop))
      if selected = Some ordinal then
        ctx.DrawRectangle(brush, null, rect, 2.0, 2.0)
      else
        ()
      ctx.DrawText(txt, rect.TopLeft)

  member this.DrawHeaderBackground(ctx, common, rowTop, rowHeight, kind) =
    let theme = this.CurrentTheme
    let headerTop, headerHeight = headerArea rowTop rowHeight
    let bounds = this.Bounds
    let headerBg =
      match kind with
      | SectionHeaderVisual ->
        Brush.Parse theme.Linear.SectionHeaderBackground
      | FunctionHeaderVisual ->
        Brush.Parse theme.Linear.FunctionHeaderBackground
      | LinkageTableHeaderVisual ->
        Brush.Parse theme.Linear.LinkageTableHeaderBackground
    let borderBrush = Brush.Parse theme.Linear.HeaderBorder
    let borderPen = Pen(borderBrush, 1.0)
    (ctx: DrawingContext).FillRectangle(
      headerBg,
      Rect(0.0, headerTop, bounds.Width, headerHeight)
    )
    (* a section header is ruled off above as well, since it opens a region
       rather than sitting inside one *)
    match kind with
    | SectionHeaderVisual ->
      ctx.DrawLine(
        borderPen,
        Point(common.PaddingX, headerTop),
        Point(bounds.Width - common.PaddingX, headerTop)
      )
    | FunctionHeaderVisual | LinkageTableHeaderVisual ->
      ()
    ctx.DrawLine(
      borderPen,
      Point(common.PaddingX, headerTop + headerHeight - 1.0),
      Point(bounds.Width - common.PaddingX, headerTop + headerHeight - 1.0)
    )

  /// Calls the given function with each row that the layer draws: the
  /// common layout, the index, the top and the height of the row, and the
  /// row made ready to draw.
  member this.IterRows(f) =
    match this.CurrentDocument, this.CurrentState with
    | Some doc, Some state when not (isNull (box this.CurrentTheme))
                             && this.RenderEndIndex > this.RenderStartIndex ->
      let theme = this.CurrentTheme
      let xrefs = this.CurrentXRefs
      let common = computeCommonLayout doc state xrefs.IsSome
      let annotator = annotatorOf doc xrefs
      let renderTop = LinearViewState.itemTop state this.RenderStartIndex
      for i in this.RenderStartIndex .. this.RenderEndIndex - 1 do
        let rowTop = LinearViewState.itemTop state i - renderTop
        let rowHeight = LinearViewState.itemHeight state i
        let row = getOrCreateRow doc annotator common state theme i
        f common i rowTop rowHeight row
    | _ ->
      ()

  /// Finds the token at the given point of the layer, along with the index
  /// of its row, its ordinal in the row, and its segment.
  member this.TryFindToken(p: Point) =
    let found = ref None
    let isIn (rect: Rect) = p.X >= rect.Left && p.X < rect.Right
    this.IterRows(fun _ i rowTop rowHeight row ->
      if found.Value.IsNone && p.Y >= rowTop && p.Y < rowTop + rowHeight then
        found.Value <-
          row.Tokens
          |> List.tryPick (fun (ordinal, rect, seg, _) ->
            if seg.IsToken && isIn rect then Some(i, ordinal, seg) else None)
      else
        ())
    found.Value

  override this.OnPropertyChanged change =
    base.OnPropertyChanged change
    if change.Property = docProperty
       || change.Property = stateProperty
       || change.Property = themeProperty
       || change.Property = startIndexProperty
       || change.Property = endIndexProperty
       || change.Property = xrefsProperty
       || change.Property = selectionProperty
       || change.Property = highlightProperty then
      if change.Property = docProperty || change.Property = xrefsProperty then
        clearCache ()
      else
        ()
      this.InvalidateVisual()
    else
      ()

  override this.Render(ctx: DrawingContext) =
    base.Render ctx
    trimCache this.RenderStartIndex this.RenderEndIndex
    let selection = this.Selection
    this.IterRows(fun common i rowTop rowHeight row ->
      match row.Visual with
      | FullWidthHeaderVisual(kind, _) ->
        this.DrawHeaderBackground(ctx, common, rowTop, rowHeight, kind)
      | CellRowVisual _ ->
        ()
      this.DrawSearchMarks(ctx, i, rowTop, row.Cells)
      let selected = selectedOrdinal selection i row.Tokens
      this.DrawTokens(ctx, row.Tokens, rowTop, selected))

[<RequireQualifiedAccess>]
module private LinearRenderLayer =
  let create (attrs: IAttr<LinearRenderLayer> list) =
    View.createGeneric LinearRenderLayer attrs

let private tryLayerOf (canvas: Canvas) =
  canvas.Children
  |> Seq.tryPick (function
    | :? LinearRenderLayer as layer -> Some layer
    | _ -> None)

/// Finds the token at the point of the given canvas that the given function
/// returns in the coordinates of a control.
let private tryTokenAt canvas (positionIn: Control -> Point) =
  tryLayerOf canvas
  |> Option.bind (fun layer -> layer.TryFindToken(positionIn layer))

/// Selects the token at the point of the given canvas that the given function
/// returns in the coordinates of a control, or none.
let private selectTokenAt dispatch canvas positionIn =
  let selection =
    tryTokenAt canvas positionIn
    |> Option.map (fun (index, ordinal, _) -> TokenAt(index, ordinal))
  dispatch (LinearPaneMsg(LinearPaneMessage.SelectToken selection))

/// Focuses the view, as a press of any button does. A right press selects the
/// token under the pointer, so that its menu is of that token, while a left
/// press may drag the view, which leaves the token to the click that it may
/// turn out to be.
let private onPressed dispatch (e: PointerPressedEventArgs) =
  focusPointerSource e
  let point = e.GetCurrentPoint null
  match e.Source with
  | :? Canvas as canvas when point.Properties.IsRightButtonPressed ->
    selectTokenAt dispatch canvas (fun visual -> e.GetPosition visual)
  | :? Canvas when point.Properties.IsLeftButtonPressed ->
    dispatch (LinearPaneMsg(LinearPaneMessage.StartDrag point.Position.Y))
  | _ ->
    ()

/// Drags the view as the pointer moves with the left button down, or ends a
/// press whose release never came, as when a double click takes the view
/// away before the button goes up.
let private onMoved drag dispatch (e: PointerEventArgs) =
  let point = e.GetCurrentPoint null
  match drag with
  | Some _ when not point.Properties.IsLeftButtonPressed ->
    dispatch (LinearPaneMsg LinearPaneMessage.EndDrag)
  | Some drag ->
    dispatch (LinearPaneMsg(LinearPaneMessage.MoveDrag point.Position.Y))
    e.Handled <- drag.IsDragging
  | None ->
    ()

/// Ends the press that may drag the view, whose release is the drag's if it
/// dragged.
let private onReleased (drag: LinearDrag option) dispatch e =
  match drag with
  | Some drag ->
    dispatch (LinearPaneMsg LinearPaneMessage.EndDrag)
    (e: PointerReleasedEventArgs).Handled <- drag.IsDragging
  | None ->
    ()

/// Selects the token under a click, or none. A press that dragged the view
/// makes no click.
let private onTapped dispatch (e: TappedEventArgs) =
  match e.Source with
  | :? Canvas as canvas ->
    selectTokenAt dispatch canvas (fun visual -> e.GetPosition visual)
  | _ ->
    ()

/// Returns the ways that the token menu of the linear view goes: within the
/// linear view, wherever it leads, which going back returns from.
let private navigationOf dispatch =
  let go addr = dispatch (Navigate(OpenLinearViewAt addr))
  { TokenMenu.ToSource = fun xref -> go xref.Source
    TokenMenu.ToTarget = fun xref -> go xref.Target
    TokenMenu.ToAddress = go }

let private tryWordsAt doc addr =
  try LinearDocument.tryDecompose doc addr with _ -> [||]

/// Returns what the menu of the given token of the given item is of, as the
/// CFG view tells it: its word, the line that it is in, and where it leads.
let private subjectOf (doc: LinearDocument) item (seg: LinearTextSegment) =
  let loc = LinearItem.location item
  let addr = loc.Address
  let entry = if doc.FunctionNames.ContainsKey addr then Some addr else None
  let addressWord =
    { AsmWordKind = AsmWordKind.Address; AsmWordValue = $"0x{addr:X}" }
  let word, words =
    match item, seg.Role with
    | FunctionHeader _, _ ->
      addressWord, [||]
    | _, TokenText kind ->
      { AsmWordKind = kind; AsmWordValue = seg.Text }, tryWordsAt doc addr
    | (Disassembly _ | LinkageTableEntry _), _ ->
      addressWord, tryWordsAt doc addr
    | _ ->
      addressWord, [||]
  { TokenMenu.Word = word
    TokenMenu.Words = words
    TokenMenu.Address = addr
    TokenMenu.FunctionEntry = entry
    TokenMenu.Link = seg.Link }

let private openMenu menu (target: Control) =
  (VirtualDom.create menu :?> ContextMenu).Open target

/// Opens the token menu of the given subject, which the CFG view shares.
let private openTokenMenu provider model dispatch subject target =
  let nav = navigationOf dispatch
  openMenu (TokenMenu.create provider model dispatch nav subject) target

/// Opens the menu that lists the references to the given address alone.
let private openReferenceMenu model dispatch addr target =
  let nav = navigationOf dispatch
  openMenu (TokenMenu.createReferences model dispatch nav addr) target

/// Opens the menu of the given token of the item at the given index, which is
/// the list of the references to the item if the token stands for them.
let private openSegmentMenu provider model dispatch doc index seg canvas =
  let item = (doc: LinearDocument).LinearItems[index]
  if (seg: LinearTextSegment).ListsReferences then
    let addr = (LinearItem.location item).Address
    openReferenceMenu model dispatch addr canvas
  else
    openTokenMenu provider model dispatch (subjectOf doc item seg) canvas

let private tryAddressAt doc state y =
  LinearViewState.tryFindItemAt state y
  |> Option.map (fun index ->
    (LinearItem.location (doc: LinearDocument).LinearItems[index]).Address)

/// Opens the menu of the token under the pointer, if any, as the CFG view
/// opens that of one of its tokens.
let private onContextRequested provider model dispatch doc e =
  match (e: ContextRequestedEventArgs).Source with
  | :? Canvas as canvas ->
    let positionIn visual =
      match e.TryGetPosition visual with
      | true, p -> p
      | false, _ -> Point(-1.0, -1.0)
    match tryTokenAt canvas positionIn with
    | Some(index, _, seg) ->
      openSegmentMenu provider model dispatch doc index seg canvas
      e.Handled <- true
    | None ->
      ()
  | _ ->
    ()

/// Returns the menu subject of the address of a row at the given address.
let private addressSubject doc addr =
  let entry =
    if (doc: LinearDocument).FunctionNames.ContainsKey addr then Some addr
    else None
  { TokenMenu.Word =
      { AsmWordKind = AsmWordKind.Address; AsmWordValue = $"0x{addr:X}" }
    TokenMenu.Words = [||]
    TokenMenu.Address = addr
    TokenMenu.FunctionEntry = entry
    TokenMenu.Link = None }

/// Represents where following a token leads: to an address, or to all the
/// references to an address, if there is no one of them to take.
type private Lead =
  | ToPlace of Addr
  | ToReferences of Addr

/// Returns where following the given token, if any, of the row of the given
/// address leads: where the token does, or back to what refers to the row if
/// the token stands for that, or else along the cross reference of the row.
let private tryLead (model: Model) addr (seg: LinearTextSegment option) =
  match seg,
        CrossReferenceState.tryGetCrossReferences model.CrossReferences with
  | Some { Link = Some destination }, _ ->
    Some(ToPlace destination)
  | Some { ListsReferences = true }, Some xrefs ->
    match CrossReferenceItem.trySoleSource xrefs addr with
    | Some source -> Some(ToPlace source)
    | None -> Some(ToReferences addr)
  | _, Some xrefs ->
    match CrossReferenceItem.tryDefaultDestination xrefs addr with
    | Some destination -> Some(ToPlace destination)
    | None when xrefs.To(addr).Length > 1 -> Some(ToReferences addr)
    | None -> None
  | _, None ->
    None

/// Opens the menu that lists the references to the given address, which the
/// given token of its row, if any, leads to.
let private openLeadMenu provider model dispatch doc addr seg canvas =
  match seg with
  | Some { ListsReferences = true } ->
    openReferenceMenu model dispatch addr canvas
  | _ ->
    openTokenMenu provider model dispatch (addressSubject doc addr) canvas

/// Follows the token under the pointer, or else its row, where it leads.
let private onDoubleTapped provider model dispatch doc state e =
  match (e: TappedEventArgs).Source with
  | :? Canvas as canvas ->
    let seg =
      tryTokenAt canvas (fun visual -> e.GetPosition visual)
      |> Option.map (fun (_, _, seg) -> seg)
    match tryAddressAt doc state (e.GetPosition canvas).Y with
    | Some addr ->
      match tryLead model addr seg with
      | Some(ToPlace destination) ->
        dispatch (Navigate(OpenLinearViewAt destination))
      | Some(ToReferences addr) ->
        openLeadMenu provider model dispatch doc addr seg canvas
      | None ->
        ()
      e.Handled <- true
    | None ->
      ()
  | _ ->
    ()

let private segmentsOf = function
  | Cells(_, cells) -> cells |> List.collect (fun cell -> cell.Segments)
  | FullWidthHeader(_, title) -> title

/// Returns the token that the given selection selects among those of the given
/// item, as the view draws them.
let private trySegment (model: Model) doc item selection =
  let xrefs = CrossReferenceState.tryGetCrossReferences model.CrossReferences
  let segments = toRowVisualModel doc (annotatorOf doc xrefs) item |> segmentsOf
  match selection with
  | TokenAt(_, ordinal) -> List.tryItem ordinal segments
  | AddressOf _ -> segments |> List.tryFind (fun seg -> seg.IsToken)

/// Returns the token that is selected in the linear view, if any, along with
/// the document and the item that it is of.
let private trySelected (model: Model) =
  match model.LinearDocument, model.LinearViewState with
  | Some doc, Some { TokenSelection = Some selection } ->
    let index =
      match selection with
      | TokenAt(index, _) | AddressOf index -> index
    LinearDocument.tryGetItem doc index
    |> Option.bind (fun item ->
      trySegment model doc item selection
      |> Option.map (fun seg -> doc, item, seg))
  | _ ->
    None

/// Returns the message that follows the token selected in the linear view as a
/// double click on it does, if it leads anywhere. The references that it leads
/// to come in a window, not in a menu, as there is no pointer to open one at.
let tryFollowSelection (model: Model) =
  trySelected model
  |> Option.bind (fun (_, item, seg) ->
    tryLead model (LinearItem.location item).Address (Some seg))
  |> Option.map (function
    | ToPlace destination ->
      Navigate(OpenLinearViewAt destination)
    | ToReferences addr ->
      let title = $"References to {TokenMenu.functionName model addr}"
      OpenReferenceList(title, addr))

/// Returns the address that the references to the token selected in the linear
/// view are to, if one is selected.
let tryReferredAddress (model: Model) =
  trySelected model
  |> Option.map (fun (doc, item, seg) ->
    let subject = subjectOf doc item seg
    if seg.ListsReferences then
      subject.Address
    else
      CrossReferenceItem.referredAddress
        model.CrossReferences subject.Word subject.Link subject.Address)

/// Returns the file offsets of the first and the last byte of the items in
/// the given range of indices.
let private byteRangeOf doc startIndex endIndex =
  let locationAt index =
    LinearDocument.tryGetItem doc index |> Option.map LinearItem.location
  match locationAt startIndex, locationAt (endIndex - 1) with
  | Some first, Some last ->
    int64 first.Offset, int64 (last.Offset + max 0 (last.ItemLength - 1))
  | _ ->
    0L, -1L

let private visibleItemsView provider model dispatch doc state highlight =
  let state: LinearViewState = state
  let xrefState = (model: Model).CrossReferences
  let xrefs = CrossReferenceState.tryGetCrossReferences xrefState
  let common = computeCommonLayout doc state xrefs.IsSome
  let startIdx, endIdxExclusive =
    LinearProjection.findVisibleRange OverscanPixels doc state
  let renderTop =
    if startIdx < endIdxExclusive then LinearViewState.itemTop state startIdx
    else 0.0
  let renderBottom =
    if startIdx < endIdxExclusive then
      let lastIndex = endIdxExclusive - 1
      LinearViewState.itemTop state lastIndex +
      LinearViewState.itemHeight state lastIndex
    else
      0.0
  let renderHeight = max 0.0 (renderBottom - renderTop)
  let bytes = doc.BinHandle.File.RawBytes
  let range = byteRangeOf doc startIdx endIdxExclusive
  let highlight =
    highlight |> Option.map (SearchHighlight.withBytesIn bytes range)
  Canvas.create [
    Canvas.width common.ContentWidth
    Canvas.height (LinearViewState.totalHeight state)
    Canvas.background model.Theme.Linear.Background
    Control.focusable true
    Tunnel.OnPointerPressed(onPressed dispatch)
    Tunnel.OnPointerMoved(onMoved model.LinearDrag dispatch)
    Tunnel.OnPointerReleased(onReleased model.LinearDrag dispatch)
    Control.onTapped (onTapped dispatch)
    Tunnel.OnKeyDown(onNavigationKeyDown dispatch state)
    Tunnel.OnContextRequested(onContextRequested provider model dispatch doc)
    InputElement.onDoubleTapped (
      onDoubleTapped provider model dispatch doc state
    )
    Canvas.children [
      LinearRenderLayer.create [
        Canvas.left 0.0
        Canvas.top renderTop
        Control.width common.ContentWidth
        Control.height renderHeight
        Control.isHitTestVisible false
        LinearRenderLayer.Document(Some doc)
        LinearRenderLayer.State(Some state)
        LinearRenderLayer.Theme model.Theme
        LinearRenderLayer.StartIndex startIdx
        LinearRenderLayer.EndIndex endIdxExclusive
        LinearRenderLayer.XRefs xrefs
        LinearRenderLayer.Selected state.TokenSelection
        LinearRenderLayer.Highlighted highlight
      ]
    ]
  ]

let private bodyView provider model dispatch doc state highlight =
  let state: LinearViewState = state
  ScrollViewer.create [
    Control.focusable true
    Tunnel.OnKeyDown(onNavigationKeyDown dispatch state)
    Tunnel.OnPointerWheelChanged(onPointerWheelChanged dispatch)
    ScrollViewer.horizontalScrollBarVisibility ScrollBarVisibility.Auto
    ScrollViewer.onScrollChanged (onScrollChanged dispatch)
    ScrollViewer.offset (Vector(0.0, state.ScrollOffsetY))
    ScrollViewer.content (
      visibleItemsView provider model dispatch doc state highlight
    )
  ] :> IView

let private emptyStateView model text =
  Border.create [
    Border.background model.Theme.Linear.Background
    Border.borderThickness 0.0
    Border.child (
      TextBlock.create [
        TextBlock.text text
        TextBlock.foreground model.Theme.Text.Muted
        TextBlock.fontSize model.Theme.Font.Scale.Normal
        TextBlock.margin 10.0
      ]
    )
  ] :> IView

let view provider pane (model: Model) dispatch =
  match pane.ActiveTab, model.LinearDocument, model.LinearViewState with
  | Some({ Content = LinearContent } as tab), Some doc, Some state ->
    let highlight = SearchContext.tryGetHighlight model tab
    bodyView provider model dispatch doc state highlight
  | Some { Content = LinearContent }, _, _ when model.LoadedBinary.IsSome ->
    let message =
      model.SelectedBinary
      |> Option.bind (fun binary -> binary.LinearError)
      |> Option.defaultValue "Analyzing linear view..."
    emptyStateView model message
  | _ ->
    emptyStateView model "No linear items loaded."
