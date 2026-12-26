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

/// Provides the window over the views that goes to the address, or to the
/// function, that the user types.
[<RequireQualifiedAccess>]
module B2R2.RearEnd.BinExplore.GUI.GoToBox

open Avalonia
open Avalonia.Controls
open Avalonia.Input
open Avalonia.Layout
open B2R2.RearEnd.BinExplore.GUI.MVU
open B2R2.RearEnd.BinExplore.GUI.MVU.DSL

let [<Literal>] private PageRows = 10

/// Moves the pick, goes to it, or closes the window, as the keys that the
/// window takes, whichever of its controls has the focus.
let private onKeyDown dispatch (state: GoToState) (e: KeyEventArgs) =
  let pick offset = Some(PickGoToChoice(state.Picked + offset))
  let message =
    match e.Key with
    | Key.Escape ->
      Some CloseGoTo
    | Key.Enter ->
      Array.tryItem state.Picked state.Choices
      |> Option.map (fun choice -> GoToAddress choice.Place)
    | Key.Up ->
      pick -1
    | Key.Down ->
      pick 1
    | Key.PageUp ->
      pick -PageRows
    | Key.PageDown ->
      pick PageRows
    | _ ->
      None
  match message with
  | Some message ->
    dispatch message
    e.Handled <- true
  | None ->
    ()

let private inputBox model dispatch (state: GoToState) =
  TextBox.create [
    DockPanel.dock Dock.Top
    TextBox.text state.Typed
    TextBox.placeHolderText "Address or function name..."
    TextBox.fontSize model.Theme.Font.Scale.Normal
    TextBox.foreground model.Theme.Text.Primary
    TextBox.onTextChanged (fun text -> dispatch (SetGoToText text))
  ]
  |> View.withOutlet Overlay.focusOnceMade

let private footer model (state: GoToState) =
  let isMissing = state.Typed.Trim() <> "" && Array.isEmpty state.Choices
  TextBlock.create [
    DockPanel.dock Dock.Bottom
    TextBlock.text (
      if isMissing then "No such address or function"
      else "Enter or click to go there, Esc to close"
    )
    TextBlock.foreground model.Theme.Text.Muted
    TextBlock.fontSize model.Theme.Font.Scale.Small
    TextBlock.margin (Thickness(0.0, 8.0, 0.0, 0.0))
  ]

let private choiceTemplate model =
  DataTemplateView.create (fun (choice: GoToChoice) ->
    let symbol = Option.defaultValue "" choice.Symbol
    let text = $"0x{choice.Place:X}  {symbol}"
    Overlay.monoText model model.Theme.Text.Primary text)

let private onTapped dispatch (e: TappedEventArgs) =
  match e.Source with
  | :? StyledElement as element ->
    match element.DataContext with
    | :? GoToChoice as choice ->
      dispatch (GoToAddress choice.Place)
      e.Handled <- true
    | _ ->
      ()
  | _ ->
    ()

let private choiceList model dispatch (state: GoToState) =
  let picked =
    match Array.tryItem state.Picked state.Choices with
    | Some choice -> box choice
    | None -> null
  ListBox.create [
    Layoutable.maxHeight 300.0
    Layoutable.margin (Thickness(0.0, 8.0, 0.0, 0.0))
    ListBox.background model.Theme.Panel.Background
    ListBox.foreground model.Theme.Text.Primary
    ListBox.dataItems state.Choices
    ItemsControl.itemTemplate (choiceTemplate model)
    ListBox.selectedItem picked
    ListBox.autoScrollToSelectedItem true
    InputElement.onTapped (onTapped dispatch)
  ]
  |> View.withKey $"go-to-choices-{state.Typed}"

let private dialog (model: Model) dispatch (state: GoToState) =
  Border.create [
    Border.width 520.0
    Border.margin (Thickness(40.0, 60.0))
    Border.horizontalAlignment HorizontalAlignment.Center
    Border.verticalAlignment VerticalAlignment.Top
    Border.background model.Theme.Panel.Background
    Border.borderBrush model.Theme.Panel.Border
    Border.borderThickness 1.0
    Border.cornerRadius 6.0
    Border.padding 12.0
    Tunnel.OnKeyDown(onKeyDown dispatch state)
    Border.child (
      DockPanel.create [
        DockPanel.children [
          inputBox model dispatch state
          footer model state
          if Array.isEmpty state.Choices then ()
          else choiceList model dispatch state
        ]
      ]
    )
  ]

/// Returns the window over the views that goes to what the user types, if it
/// is open.
let tryView (model: Model) dispatch =
  model.GoTo
  |> Option.map (fun state ->
    Grid.create [
      Grid.children [
        Overlay.backdrop (fun () -> dispatch CloseGoTo)
        dialog model dispatch state
      ]
    ] :> IView)
