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
module B2R2.RearEnd.BinExplore.GUI.SectionList

open Avalonia.Controls
open Avalonia.Layout
open Avalonia.Media
open B2R2
open B2R2.FrontEnd.BinFile
open B2R2.RearEnd.BinExplore.GUI.MVU
open B2R2.RearEnd.BinExplore.GUI.MVU.DSL

let private panelHeaderView model =
  Border.create [
    Border.dock Dock.Top
    Border.background model.Theme.Panel.AltBackground
    Border.padding 8.0
    Border.child (
      Grid.create [
        Grid.columnDefinitions "*,Auto"
        Grid.children [
          TextBlock.create [
            TextBlock.text "Sections"
            TextBlock.fontSize model.Theme.Font.Scale.Normal
            TextBlock.foreground model.Theme.Text.Secondary
          ]
          TextBlock.create [
            Grid.column 1
            TextBlock.text $"({List.length model.Sections})"
            TextBlock.fontSize model.Theme.Font.Scale.Small
            TextBlock.foreground model.Theme.Text.Muted
            TextBlock.verticalAlignment VerticalAlignment.Center
          ]
        ]
      ]
    )
  ]

let private emptyStateView model =
  TextBlock.create [
    TextBlock.text "No sections loaded."
    TextBlock.margin 10.0
    TextBlock.foreground model.Theme.Text.Muted
    TextBlock.fontSize model.Theme.Font.Scale.Normal
  ]

let private sectionAddressText (section: SectionItem) = $"0x{section.Address:X}"

let private sectionItemHeaderText model (section: SectionItem) =
  Grid.create [
    Grid.columnDefinitions "*,Auto"
    Grid.margin (4.0, 0.0)
    Grid.children [
      TextBlock.create [
        TextBlock.text section.Name
        TextBlock.foreground model.Theme.Text.Primary
        TextBlock.fontFamily model.Theme.Font.Monospace.FontFamily
        TextBlock.fontSize model.Theme.Font.Scale.Normal
        TextBlock.fontWeight FontWeight.SemiBold
      ]
      TextBlock.create [
        Grid.column 1
        TextBlock.margin (4.0, 0.0, 0.0, 0.0)
        TextBlock.text (sectionAddressText section)
        TextBlock.foreground model.Theme.Text.Muted
        TextBlock.fontFamily model.Theme.Font.Monospace.FontFamily
        TextBlock.fontSize model.Theme.Font.Scale.Small
        TextBlock.verticalAlignment VerticalAlignment.Center
      ]
    ]
  ]

/// Returns the button that shows or hides the details of the given section.
let private toggleButton model dispatch (section: SectionItem) isExpanded =
  Button.create [
    Button.background model.Theme.Common.Transparent
    Button.borderThickness 0.0
    Button.padding (8.0, 6.0)
    Control.verticalAlignment VerticalAlignment.Stretch
    Button.content (
      TextBlock.create [
        TextBlock.text (if isExpanded then "▼" else "▶")
        TextBlock.foreground model.Theme.Text.Muted
        TextBlock.fontSize model.Theme.Font.Scale.XSmall
        TextBlock.verticalAlignment VerticalAlignment.Center
      ]
    )
    Button.onClick (fun _ -> dispatch (ToggleSection section.Index))
  ]

let private sectionItemHeaderView model dispatch section isExpanded =
  Grid.create [
    Grid.columnDefinitions "Auto,*"
    Grid.children [
      toggleButton model dispatch section isExpanded
      Button.create [
        Grid.column 1
        Button.background model.Theme.Common.Transparent
        Button.foreground model.Theme.Text.Primary
        Button.borderThickness 0.0
        Button.padding (0.0, 6.0, 8.0, 6.0)
        Button.horizontalAlignment HorizontalAlignment.Stretch
        Button.horizontalContentAlignment HorizontalAlignment.Stretch
        Button.content (sectionItemHeaderText model section)
        Button.onClick (fun _ ->
          dispatch (Navigate(OpenLinearViewAtSection section)))
      ]
    ]
  ]

let private detailRow model label value =
  DockPanel.create
    [
      DockPanel.lastChildFill true
      DockPanel.children
        [
          TextBlock.create [
            TextBlock.dock Dock.Left
            TextBlock.width 72.0
            TextBlock.text label
            TextBlock.foreground model.Theme.Text.Secondary
            TextBlock.fontSize model.Theme.Font.Scale.Small
          ]
          TextBlock.create [
            TextBlock.text value
            TextBlock.foreground model.Theme.Text.Primary
            TextBlock.fontFamily model.Theme.Font.Monospace.FontFamily
            TextBlock.fontSize model.Theme.Font.Scale.Small
          ]
        ]
    ]

let private detailContent model (sec: BinSection) =
  let offset =
    match sec.Offset with
    | Some o -> $"0x{o:x}"
    | None -> "(none)"
  [ detailRow model "Offset" offset :> IView
    detailRow model "Size" $"0x{sec.Size:x}"
    detailRow model "File Size" $"0x{sec.FileSize:x}"
    detailRow model "Permission" (Permission.toString sec.Permission)
    detailRow model "Kind" (string sec.Kind) ]

let private sectionItemDetailView (model: Model) (section: SectionItem) =
  Border.create [
    Border.margin (18.0, 6.0, 4.0, 10.0)
    Border.padding 10.0
    Border.background model.Theme.Panel.AltBackground
    Border.borderThickness 1.0
    Border.borderBrush model.Theme.Panel.Border
    Border.cornerRadius 4.0
    Border.child (
      StackPanel.create [
        StackPanel.spacing 4.0
        StackPanel.children [
          detailRow model "Name" section.Name
          detailRow model "Address" (sectionAddressText section)
          yield! detailContent model section.Section
        ]
      ]
    )
  ]

let private sectionItemView (model: Model) dispatch (section: SectionItem) =
  let isExpanded = Set.contains section.Index model.ExpandedSections
  Border.create [
    Border.borderThickness (0.0, 0.0, 0.0, 1.0)
    Border.borderBrush model.Theme.Panel.Border
    Border.padding (4.0, 0.0)
    Border.child (
      StackPanel.create [
        StackPanel.children [
          sectionItemHeaderView model dispatch section isExpanded
          if isExpanded then sectionItemDetailView model section
          else ()
        ]
      ]
    )
  ]
  |> View.withKey $"section-item-{section.Index}"

let private listBodyView (model: Model) dispatch =
  ScrollViewer.create [
    ScrollViewer.content (
      if List.isEmpty model.Sections then
        emptyStateView model :> IView
      else
        StackPanel.create [
          StackPanel.children (
            model.Sections
            |> List.map (fun section ->
              sectionItemView model dispatch section :> IView)
          )
        ]
    )
  ]

let view model dispatch =
  Border.create [
    Border.background model.Theme.Panel.Background
    Border.borderThickness 1.0
    Border.borderBrush model.Theme.Panel.Border
    Border.child (
      DockPanel.create [
        DockPanel.children [
          panelHeaderView model
          listBodyView model dispatch
        ]
      ]
    )
  ]
