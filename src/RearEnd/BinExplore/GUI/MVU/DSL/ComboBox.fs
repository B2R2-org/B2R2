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

/// Provides the views of combo boxes and their attributes.
[<RequireQualifiedAccess>]
module ComboBox =
  /// Makes a view of a combo box.
  let create attrs = View.createGeneric ComboBox attrs

  /// Sets the items to choose from.
  let dataItems items = ItemsControl.dataItems items

  /// Selects the given item.
  let selectedItem (item: obj) =
    Attr.property SelectingItemsControl.SelectedItemProperty item

  /// Calls the function with the item whenever the selection changes.
  let onSelectedItemChanged func =
    Attr.changed SelectingItemsControl.SelectedItemProperty func

  /// Sets whether the combo box is enabled.
  let isEnabled value = InputElement.isEnabled value

  /// Sets the width.
  let width value = Layoutable.width value

  /// Sets the height.
  let height value = Layoutable.height value

  /// Sets the largest height.
  let maxHeight value = Layoutable.maxHeight value

  /// Sets the background.
  let inline background value = TemplatedControl.background value

  /// Sets the foreground.
  let inline foreground value = TemplatedControl.foreground value

  /// Sets the border brush.
  let inline borderBrush value = TemplatedControl.borderBrush value

  /// Sets the border thickness.
  let inline borderThickness value = TemplatedControl.borderThickness value
