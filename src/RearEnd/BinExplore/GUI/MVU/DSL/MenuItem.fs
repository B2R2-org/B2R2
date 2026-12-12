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

namespace B2R2.RearEnd.BinExplore.GUI.MVU.DSL

open Avalonia.Controls
open Avalonia.Controls.Primitives
open B2R2.RearEnd.BinExplore.GUI.MVU

/// Provides the views of menu items and their attributes.
[<RequireQualifiedAccess>]
module MenuItem =
  /// Makes a view of a menu item.
  let create attrs = View.createGeneric MenuItem attrs

  /// Sets the header, given as an object or as a view.
  let inline header value =
    Attr.content HeaderedSelectingItemsControl.HeaderProperty
      (Conversion.content value)

  /// Sets the items of the submenu.
  let viewItems views = ItemsControl.viewItems views

  /// Sets how the item toggles.
  let toggleType value = Attr.property MenuItem.ToggleTypeProperty value

  /// Sets whether the item is checked.
  let isChecked (value: bool) = Attr.property MenuItem.IsCheckedProperty value

  /// Sets whether the item is enabled.
  let isEnabled value = InputElement.isEnabled value

  /// Sets the background.
  let inline background value = TemplatedControl.background value

  /// Sets the foreground.
  let inline foreground value = TemplatedControl.foreground value

  /// Calls the function when the item is clicked.
  let onClick func = Attr.routedEvent MenuItem.ClickEvent func
