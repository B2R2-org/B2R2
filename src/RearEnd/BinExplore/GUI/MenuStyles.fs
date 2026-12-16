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

/// Provides the styles that BinExplore lays over the menus of the Fluent
/// theme.
[<RequireQualifiedAccess>]
module B2R2.RearEnd.BinExplore.GUI.MenuStyles

open Avalonia.Controls
open Avalonia.Controls.Shapes
open Avalonia.Layout
open Avalonia.Media
open Avalonia.Styling

/// The triangle that marks a menu item that opens a submenu.
let private triangle = Geometry.Parse "M 0,0 L 7,4 L 0,8 Z"

/// Makes the style that marks a menu item that opens a submenu with a
/// triangle rather than the chevron of the theme. It matches only the items
/// that have one, so that it outranks what the template of an item sets.
let submenuTriangle () =
  let style =
    Style(fun x ->
      x.OfType<MenuItem>()
        .Not(fun y -> y.Class ":empty")
        .Template()
        .OfType<Path>()
        .Name "PART_ChevronPath")
  style.Setters.Add(Setter(Path.DataProperty, triangle))
  style.Setters.Add(Setter(Layoutable.WidthProperty, 7.0))
  style.Setters.Add(Setter(Layoutable.HeightProperty, 8.0))
  style
