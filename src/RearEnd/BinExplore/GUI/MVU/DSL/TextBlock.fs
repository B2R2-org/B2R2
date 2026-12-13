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

/// Provides the views of text blocks and their attributes.
[<RequireQualifiedAccess>]
module TextBlock =
  /// Makes a view of a text block.
  let create attrs = View.createGeneric TextBlock attrs

  /// Sets the text.
  let text (value: string) = Attr.property TextBlock.TextProperty value

  /// Sets the font size.
  let fontSize (value: float) = Attr.property TextBlock.FontSizeProperty value

  /// Sets the font weight.
  let fontWeight value = Attr.property TextBlock.FontWeightProperty value

  /// Sets the font family, given by its name or as a family.
  let inline fontFamily value =
    Attr.property TextBlock.FontFamilyProperty (Conversion.fontFamily value)

  /// Sets the foreground, given as a brush or as a color.
  let inline foreground value =
    Attr.property TextBlock.ForegroundProperty (Conversion.brush value)

  /// Sets how the text wraps.
  let textWrapping value = Attr.property TextBlock.TextWrappingProperty value

  /// Sets how the text aligns.
  let textAlignment value = Attr.property TextBlock.TextAlignmentProperty value

  /// Sets the margin.
  let inline margin value = Layoutable.margin value

  /// Sets the width.
  let width value = Layoutable.width value

  /// Sets the horizontal alignment.
  let horizontalAlignment value = Layoutable.horizontalAlignment value

  /// Sets the vertical alignment.
  let verticalAlignment value = Layoutable.verticalAlignment value

  /// Sets whether the text block clips its text to its bounds.
  let clipToBounds value = Visual.clipToBounds value

  /// Docks the text block in its dock panel.
  let dock value = DockPanel.dock value

  /// Sets the background, given as a brush or as a color.
  let inline background value =
    Attr.property TextBlock.BackgroundProperty (Conversion.brush value)

  /// Sets the padding, given as one, two or four widths, or as a thickness.
  let inline padding value =
    Attr.property TextBlock.PaddingProperty (Conversion.thickness value)

  /// Sets the font style.
  let fontStyle value = Attr.property TextBlock.FontStyleProperty value

  /// Sets how the text is trimmed when it does not fit.
  let textTrimming value = Attr.property TextBlock.TextTrimmingProperty value

  /// Sets the largest width.
  let maxWidth value = Layoutable.maxWidth value
