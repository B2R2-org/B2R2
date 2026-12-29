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
/// Provides the panel that lists the imports of the selected binary by
/// library, and under each import what refers to it.
[<RequireQualifiedAccess>]
module B2R2.RearEnd.BinExplore.GUI.ImportList

open Avalonia
open Avalonia.Controls
open Avalonia.Input
open Avalonia.Layout
open Avalonia.Media
open Avalonia.Threading
open Avalonia.VisualTree
open B2R2
open B2R2.RearEnd.BinExplore.GUI.MVU
open B2R2.RearEnd.BinExplore.GUI.MVU.DSL

let [<Literal>] private IndentWidth = 14.0

let private filterBox (model: Model) dispatch =
  Border.create [
    Border.dock Dock.Top
    Border.background model.Theme.Panel.AltBackground
    Border.padding 5.0
    Border.child (
      TextBox.create [
        TextBox.text model.ImportList.Filter
        TextBox.placeHolderText "Filter imports..."
        TextBox.fontSize model.Theme.Font.Scale.Normal
        TextBox.foreground model.Theme.Text.Primary
        TextBox.onTextChanged (fun text -> dispatch (SetImportFilter text))
      ]
    )
  ]

let private goToItem dispatch place addr =
  MenuItem.create [
    MenuItem.header $"Go to {place} (0x{(addr: Addr):X})"
    MenuItem.onClick (fun _ -> dispatch (Navigate(OpenLinearViewAt addr)))
  ] :> IView

let private copyNameItem dispatch name =
  let reportError message = dispatch (UpdateStatusMsg message)
  MenuItem.create [
    MenuItem.header "Copy Name"
    MenuItem.onClick (fun e -> Clipboard.setText reportError e.Source name)
  ]

(* An import may have many slots, as each table that names it takes one, so the
   menu leads to the first, and the references tell which one code reads. *)
let private importMenu dispatch item =
  ContextMenu.create [
    ContextMenu.viewItems [
      match Array.tryHead item.Stubs with
      | Some addr -> goToItem dispatch "Stub" addr
      | None -> ()
      match Array.tryHead item.Slots with
      | Some addr -> goToItem dispatch "Slot" addr
      | None -> ()
      copyNameItem dispatch item.Name
    ]
  ]

(* The arrow is in the default font, as the monospace one lacks it, and small
   enough not to make its row taller than one without it. *)
let private arrowBlock (model: Model) arrow =
  TextBlock.create [
    TextBlock.text arrow
    TextBlock.width IndentWidth
    TextBlock.foreground model.Theme.Text.Muted
    TextBlock.fontSize model.Theme.Font.Scale.XSmall
    TextBlock.verticalAlignment VerticalAlignment.Center
  ]

let private textBlock model attrs =
  TextBlock.create [
    TextBlock.fontFamily (model: Model).Theme.Font.Monospace.FontFamily
    TextBlock.fontSize model.Theme.Font.Scale.Small
    TextBlock.textTrimming TextTrimming.CharacterEllipsis
    yield! attrs
  ]

(* A row is transparent rather than bare, so that it takes the pointer all over,
   and not on its text alone. *)
let private rowView model depth arrow label (count: string) =
  Grid.create [
    Grid.background Brushes.Transparent
    Grid.columnDefinitions "Auto,*,Auto"
    Grid.margin (IndentWidth * float (depth: int), 0.0, 0.0, 0.0)
    Grid.children [
      arrowBlock model arrow
      textBlock model [ Grid.column 1; label ]
      textBlock model [
        Grid.column 2
        TextBlock.text count
        TextBlock.margin (6.0, 0.0, 0.0, 0.0)
        TextBlock.foreground model.Theme.Text.Muted
      ]
    ]
  ]

let private arrowOf isOpen = if isOpen then "\u25BC" else "\u25B6"

let private plainLabel model color text =
  HighlightedText.inlines model color "" text

(* The tip goes beside the row, as below the pointer, where a tip goes by
   default, it would cover the next row and take the press meant for it. *)
let private withTip (tip: string) child =
  Border.create [
    Border.background Brushes.Transparent
    ToolTip.tip tip
    ToolTip.placement PlacementMode.Right
    Border.child (child: IView<Grid>)
  ]

let private libraryView model library count isOpen =
  let title = ImportItem.libraryTitle library
  let color = model.Theme.Text.Secondary
  let label = HighlightedText.inlines model color model.ImportList.Filter title
  let tip =
    if library = "" then "The binary does not tell which library has these"
    else library
  rowView model 0 (arrowOf isOpen) label $"{(count: int)}" |> withTip tip

let private importTip item =
  let places name (addrs: Addr[]) =
    match addrs with
    | [||] -> []
    | [| addr |] -> [ $"{name}: 0x{addr:X}" ]
    | _ -> [ $"{name}: 0x{addrs[0]:X} (+{addrs.Length - 1})" ]
  let library =
    if item.Library = "" then [] else [ $"Library: {item.Library}" ]
  item.Name :: library @ places "Stub" item.Stubs @ places "Slot" item.Slots
  |> String.concat "\n"

let private importView model dispatch item count isOpen =
  let color = model.Theme.Text.Primary
  let filter = model.ImportList.Filter
  let label = HighlightedText.inlines model color filter item.Name
  Border.create [
    Control.contextMenu (importMenu dispatch item)
    Border.child (
      rowView model 1 (arrowOf isOpen) label count |> withTip (importTip item))
  ]

(* The template of an item stays the one that it was first shown with, so all
   that changes in a row comes with the row, and the key of the list changes
   along with the rest. *)
let private rowTemplate model dispatch =
  DataTemplateView.create (fun row ->
    match row with
    | ImportRow.Library(library, count, isOpen) ->
      libraryView model library count isOpen
    | ImportRow.Import(item, count, isOpen) ->
      importView model dispatch item count isOpen
    | ImportRow.Reference(location, _) ->
      let label = plainLabel model model.Theme.Text.Secondary location
      rowView model 2 "" label "" |> withTip location
    | ImportRow.Note text ->
      let label = plainLabel model model.Theme.Text.Muted text
      rowView model 2 "" label "" |> withTip text)

/// Focuses the selected row of the given list, once the list has laid it out.
let private focusSelection (list: ListBox) =
  Dispatcher.UIThread.Post(fun () ->
    match list.ContainerFromIndex list.SelectedIndex with
    | null -> ()
    | row -> row.Focus() |> ignore)

/// Goes to the instruction of the given row if it is a reference, which going
/// back returns from, or else opens or closes what the row stands for. That
/// makes the rows anew, so the focus, which the list that holds the source of
/// the event loses with the old ones, comes back to the selected one.
let private activate (model: Model) dispatch (source: obj) row =
  match row with
  | ImportRow.Reference(_, xref) ->
    dispatch (CrossReferenceItem.goToSource model.FunctionsByAddress xref)
  | _ ->
    let list = (source :?> Visual).FindAncestorOfType<ListBox>()
    dispatch (ToggleImportRow row)
    if isNull list then () else focusSelection list

let private onTapped model dispatch (e: TappedEventArgs) =
  match e.Source with
  | :? StyledElement as element ->
    match element.DataContext with
    | :? ImportRow as row -> activate model dispatch element row
    | _ -> ()
  | _ ->
    ()

let private onKeyDown (model: Model) dispatch (e: KeyEventArgs) =
  match e.Key, model.ImportList.Selected with
  | Key.Enter, Some row ->
    activate model dispatch e.Source row
    e.Handled <- true
  | _ ->
    ()

let private onSelectedItemChanged (model: Model) dispatch (item: obj) =
  match item with
  | :? ImportRow as row when model.ImportList.Selected <> Some row ->
    dispatch (SelectImportRow row)
  | _ ->
    ()

let private rowList (model: Model) dispatch =
  let list = model.ImportList
  let selected =
    match list.Selected with
    | Some row -> box row
    | None -> null
  ListBox.create [
    ListBox.background model.Theme.Panel.Background
    ListBox.foreground model.Theme.Text.Primary
    ListBox.dataItems list.Rows
    ItemsControl.itemTemplate (rowTemplate model dispatch)
    ListBox.selectedItem selected
    ListBox.autoScrollToSelectedItem false
    ListBox.onSelectedItemChanged (onSelectedItemChanged model dispatch)
    Control.onTapped (onTapped model dispatch)
    Tunnel.OnKeyDown(onKeyDown model dispatch)
  ]
  |> View.withKey $"imports-{ThemeMode.viewKey model.ThemeMode}-{list.Filter}"

let private emptyView (model: Model) =
  let list = model.ImportList
  TextBlock.create [
    TextBlock.text (
      if Array.isEmpty list.Imports then "No imports."
      else "No import matches the filter.")
    TextBlock.margin 10.0
    TextBlock.foreground model.Theme.Text.Muted
    TextBlock.fontSize model.Theme.Font.Scale.Normal
  ]

(* The key keeps the filter box apart from that of the functions. Otherwise the
   panel would turn the one into the other, whose text would then change, and
   change the filter of the functions along with it. *)
let view (model: Model) dispatch =
  Border.create [
    Border.background model.Theme.Panel.Background
    Border.borderThickness 1.0
    Border.borderBrush model.Theme.Panel.Border
    Border.child (
      DockPanel.create [
        DockPanel.children [
          filterBox model dispatch
          if Array.isEmpty model.ImportList.Rows then emptyView model
          else rowList model dispatch
        ]
      ]
    )
  ]
  |> View.withKey "imports"
