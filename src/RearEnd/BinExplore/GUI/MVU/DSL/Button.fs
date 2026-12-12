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
open B2R2.RearEnd.BinExplore.GUI.MVU

/// Provides the views of buttons and their attributes.
[<RequireQualifiedAccess>]
module Button =
  /// Makes a view of a button.
  let create attrs = View.createGeneric Button attrs

  /// Sets the content.
  let inline content value = ContentControl.content value

  /// Sets the background.
  let inline background value = TemplatedControl.background value

  /// Sets the foreground.
  let inline foreground value = TemplatedControl.foreground value

  /// Sets the border thickness.
  let inline borderThickness value = TemplatedControl.borderThickness value

  /// Sets the padding.
  let inline padding value = TemplatedControl.padding value

  /// Sets the font size.
  let fontSize value = TemplatedControl.fontSize value

  /// Calls the function when the button is clicked.
  let onClick func = Attr.routedEvent Button.ClickEvent func

  /// Sets the flyout to the object of the view.
  let flyout view = Attr.child Button.FlyoutProperty view

  /// Sets the height.
  let height value = Layoutable.height value

  /// Sets the horizontal alignment.
  let horizontalAlignment value = Layoutable.horizontalAlignment value

  /// Sets the horizontal alignment of the content.
  let horizontalContentAlignment value =
    ContentControl.horizontalContentAlignment value

  /// Sets the border brush.
  let inline borderBrush value = TemplatedControl.borderBrush value

  /// Sets the font weight.
  let fontWeight value = TemplatedControl.fontWeight value

  /// Docks the button in its dock panel.
  let dock value = DockPanel.dock value

  /// Sets the width.
  let width value = Layoutable.width value

  /// Sets the margin.
  let inline margin value = Layoutable.margin value

  /// Sets the corner radius.
  let inline cornerRadius value = TemplatedControl.cornerRadius value

  /// Sets the vertical alignment of the content.
  let verticalContentAlignment value =
    ContentControl.verticalContentAlignment value

  /// Sets whether the button can take the focus.
  let focusable value = InputElement.focusable value

  /// Sets whether the button takes part in hit testing.
  let isHitTestVisible value = InputElement.isHitTestVisible value
