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

/// Provides the window over the views that lists all the references to an
/// address, which a menu that has no room for them opens.
[<RequireQualifiedAccess>]
module B2R2.RearEnd.BinExplore.GUI.ReferenceList

open Avalonia
open Avalonia.Controls
open Avalonia.Input
open Avalonia.Layout
open Avalonia.Threading
open B2R2.RearEnd.BinExplore.GUI.MVU
open B2R2.RearEnd.BinExplore.GUI.MVU.DSL

let [<Literal>] private LocationWidth = 32

let [<Literal>] private PageRows = 10

let private backdrop dispatch =
  Border.create [
    Border.background "#99000000"
    Tunnel.OnPointerPressed(fun e ->
      dispatch CloseReferenceList
      e.Handled <- true)
  ]

/// Closes the list and goes to the instruction of the given row, which going
/// back returns from.
let private goTo (model: Model) dispatch (row: ReferenceRow) =
  dispatch CloseReferenceList
  let functions = model.FunctionsByAddress
  dispatch (CrossReferenceItem.goToSource functions row.Reference)

/// Moves the selection, goes to the selected row, or closes the list, as the
/// keys that the window takes, whichever of its controls has the focus.
let private onKeyDown model dispatch list (shown: ReferenceRow[]) e =
  let selected = (list: ReferenceListState).Selected
  let select offset () = dispatch (SelectReferenceRow(selected + offset))
  let goToSelected () =
    Array.tryItem selected shown |> Option.iter (goTo model dispatch)
  let action =
    match (e: KeyEventArgs).Key with
    | Key.Escape -> Some(fun () -> dispatch CloseReferenceList)
    | Key.Enter -> Some goToSelected
    | Key.Up -> Some(select -1)
    | Key.Down -> Some(select 1)
    | Key.PageUp -> Some(select -PageRows)
    | Key.PageDown -> Some(select PageRows)
    | _ -> None
  match action with
  | Some act ->
    act ()
    e.Handled <- true
  | None ->
    ()

let private header model dispatch list (shown: ReferenceRow[]) =
  let total = (list: ReferenceListState).Rows.Length
  let count =
    if shown.Length = total then $"{total}" else $"{shown.Length} of {total}"
  DockPanel.create [
    DockPanel.dock Dock.Top
    Layoutable.margin (Thickness(0.0, 0.0, 0.0, 8.0))
    DockPanel.children [
      Button.create [
        DockPanel.dock Dock.Right
        Button.content "x"
        Button.padding (8.0, 0.0)
        Button.background model.Theme.Common.Transparent
        Button.borderThickness 0.0
        Button.onClick (fun _ -> dispatch CloseReferenceList)
        ToolTip.tip "Close (Esc)"
      ]
      TextBlock.create [
        TextBlock.text $"{list.Title} ({count})"
        TextBlock.foreground model.Theme.Text.Primary
        TextBlock.fontSize model.Theme.Font.Scale.Medium
        TextBlock.verticalAlignment VerticalAlignment.Center
      ]
    ]
  ]

let private focusOnceMade (box: TextBox) =
  Dispatcher.UIThread.Post(fun () -> box.Focus() |> ignore)

let private filterBox model dispatch (list: ReferenceListState) =
  TextBox.create [
    DockPanel.dock Dock.Top
    TextBox.text list.Filter
    TextBox.placeHolderText "Filter by function or instruction..."
    TextBox.fontSize model.Theme.Font.Scale.Normal
    TextBox.foreground model.Theme.Text.Primary
    TextBox.onTextChanged (fun text -> dispatch (SetReferenceFilter text))
  ]
  |> View.withOutlet focusOnceMade

let private footer model (list: ReferenceListState) =
  let hint = "Enter or double click to go there, Esc to close"
  TextBlock.create [
    DockPanel.dock Dock.Bottom
    TextBlock.text (Option.defaultValue hint list.Note)
    TextBlock.foreground model.Theme.Text.Muted
    TextBlock.fontSize model.Theme.Font.Scale.Small
    TextBlock.margin (Thickness(0.0, 8.0, 0.0, 0.0))
  ]

let private monoText model color (text: string) =
  TextBlock.create [
    TextBlock.text text
    TextBlock.foreground color
    TextBlock.fontFamily model.Theme.Font.Monospace.FontFamily
    TextBlock.fontSize model.Theme.Font.Scale.Small
  ]

/// Previews the code where the given row, if any, refers from, as a menu
/// does.
let private preview (model: Model) (row: ReferenceRow option) =
  let lines =
    match model.LinearDocument, row with
    | Some doc, Some row ->
      let source = row.Reference.Source
      let title = AddressPreview.title doc source
      let code = AddressPreview.lines doc source |> String.concat "\n"
      [ monoText model model.Theme.Text.Secondary title :> IView
        monoText model model.Theme.Text.Primary code ]
    | _ ->
      []
  Border.create [
    DockPanel.dock Dock.Bottom
    Border.margin (Thickness(0.0, 8.0, 0.0, 0.0))
    Border.padding 8.0
    Border.minHeight 140.0
    Border.background model.Theme.Panel.AltBackground
    Border.child (StackPanel.create [ StackPanel.children lines ])
  ]

let private rowTemplate model =
  DataTemplateView.create (fun (row: ReferenceRow) ->
    let location = row.Location.PadRight LocationWidth
    monoText model model.Theme.Text.Primary $"{location}  {row.Instruction}")

let private onSelectedItemChanged dispatch list shown (item: obj) =
  match item with
  | :? ReferenceRow as row ->
    match Array.tryFindIndex ((=) row) shown with
    | Some index when index <> (list: ReferenceListState).Selected ->
      dispatch (SelectReferenceRow index)
    | _ ->
      ()
  | _ ->
    ()

let private onDoubleTapped model dispatch (e: TappedEventArgs) =
  match e.Source with
  | :? StyledElement as element ->
    match element.DataContext with
    | :? ReferenceRow as row ->
      goTo model dispatch row
      e.Handled <- true
    | _ ->
      ()
  | _ ->
    ()

let private rowList model dispatch list (shown: ReferenceRow[]) =
  let selected =
    match Array.tryItem (list: ReferenceListState).Selected shown with
    | Some row -> box row
    | None -> null
  ListBox.create [
    ListBox.background model.Theme.Panel.Background
    ListBox.foreground model.Theme.Text.Primary
    ListBox.dataItems shown
    ItemsControl.itemTemplate (rowTemplate model)
    ListBox.selectedItem selected
    ListBox.autoScrollToSelectedItem true
    ListBox.onSelectedItemChanged (onSelectedItemChanged dispatch list shown)
    ListBox.onDoubleTapped (onDoubleTapped model dispatch)
  ]
  |> View.withKey $"reference-rows-{list.Filter}"

let private dialog (model: Model) dispatch list shown =
  let selected = Array.tryItem (list: ReferenceListState).Selected shown
  Border.create [
    Border.maxWidth 900.0
    Border.margin (Thickness(40.0, 60.0))
    Border.horizontalAlignment HorizontalAlignment.Stretch
    Border.verticalAlignment VerticalAlignment.Stretch
    Border.background model.Theme.Panel.Background
    Border.borderBrush model.Theme.Panel.Border
    Border.borderThickness 1.0
    Border.cornerRadius 6.0
    Border.padding 12.0
    Tunnel.OnKeyDown(onKeyDown model dispatch list shown)
    Border.child (
      DockPanel.create [
        DockPanel.children [
          header model dispatch list shown
          filterBox model dispatch list
          footer model list
          preview model selected
          rowList model dispatch list shown
        ]
      ]
    )
  ]

/// Returns the window over the views that lists the references to an
/// address, if one is open.
let tryView (model: Model) dispatch =
  model.ReferenceList
  |> Option.map (fun list ->
    let shown = ReferenceListState.shownRows list
    Grid.create [
      Grid.children [ backdrop dispatch; dialog model dispatch list shown ]
    ] :> IView)
