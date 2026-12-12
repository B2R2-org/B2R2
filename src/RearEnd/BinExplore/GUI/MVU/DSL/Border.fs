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

/// Provides the views of borders and their attributes.
[<RequireQualifiedAccess>]
module Border =
  /// Makes a view of a border.
  let create attrs = View.createGeneric Border attrs

  /// Sets the background, given as a brush or as a color.
  let inline background value =
    Attr.property Border.BackgroundProperty (Conversion.brush value)

  /// Sets the child.
  let child view = Decorator.child view

  /// Sets the padding.
  let inline padding value = Decorator.padding value

  /// Sets the margin.
  let inline margin value = Layoutable.margin value

  /// Sets the width.
  let width value = Layoutable.width value

  /// Docks the border in its dock panel.
  let dock value = DockPanel.dock value

  /// Sets the border thickness, given as one, two or four widths, or as a
  /// thickness.
  let inline borderThickness value =
    Attr.property Border.BorderThicknessProperty (Conversion.thickness value)

  /// Sets the border brush, given as a brush or as a color.
  let inline borderBrush value =
    Attr.property Border.BorderBrushProperty (Conversion.brush value)

  /// Sets the largest width.
  let maxWidth value = Layoutable.maxWidth value

  /// Sets the horizontal alignment.
  let horizontalAlignment value = Layoutable.horizontalAlignment value

  /// Sets the vertical alignment.
  let verticalAlignment value = Layoutable.verticalAlignment value

  /// Sets the corner radius, given as one radius or as a corner radius.
  let inline cornerRadius value =
    Attr.property Border.CornerRadiusProperty (Conversion.cornerRadius value)

  /// Sets the smallest height.
  let minHeight value = Layoutable.minHeight value

  /// Sets the height.
  let height value = Layoutable.height value

  /// Sets whether the border clips its child to its bounds.
  let clipToBounds value = Visual.clipToBounds value

  /// Sets the cursor shown over the border.
  let cursor value = InputElement.cursor value
