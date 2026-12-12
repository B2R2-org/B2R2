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

open System
open Avalonia.Controls.Primitives
open B2R2.RearEnd.BinExplore.GUI.MVU

/// Provides the views of toggle buttons and their attributes.
[<RequireQualifiedAccess>]
module ToggleButton =
  /// Makes a view of a toggle button.
  let create attrs = View.createGeneric ToggleButton attrs

  /// Sets whether the button is checked.
  let isChecked (value: bool) =
    Attr.property ToggleButton.IsCheckedProperty (Nullable value)

  /// Calls the function whenever the button is checked or unchecked.
  let onIsCheckedChanged func =
    Attr.routedEvent ToggleButton.IsCheckedChangedEvent func

  /// Sets the content.
  let inline content value = ContentControl.content value

  /// Sets whether the button is enabled.
  let isEnabled value = InputElement.isEnabled value

  /// Sets the width.
  let width value = Layoutable.width value

  /// Sets the height.
  let height value = Layoutable.height value

  /// Sets the padding.
  let inline padding value = TemplatedControl.padding value

  /// Sets the background.
  let inline background value = TemplatedControl.background value

  /// Sets the foreground.
  let inline foreground value = TemplatedControl.foreground value

  /// Sets the border brush.
  let inline borderBrush value = TemplatedControl.borderBrush value

  /// Sets the border thickness.
  let inline borderThickness value = TemplatedControl.borderThickness value

  /// Sets the corner radius.
  let inline cornerRadius value = TemplatedControl.cornerRadius value
