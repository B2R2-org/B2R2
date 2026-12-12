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

open Avalonia.Controls.Primitives
open B2R2.RearEnd.BinExplore.GUI.MVU

/// Provides the attributes of templated controls.
[<RequireQualifiedAccess>]
module TemplatedControl =
  /// Sets the background, given as a brush or as a color.
  let inline background value: IAttr<#TemplatedControl> =
    Attr.property TemplatedControl.BackgroundProperty (Conversion.brush value)

  /// Sets the foreground, given as a brush or as a color.
  let inline foreground value: IAttr<#TemplatedControl> =
    Attr.property TemplatedControl.ForegroundProperty (Conversion.brush value)

  /// Sets the border thickness, given as one, two or four widths, or as a
  /// thickness.
  let inline borderThickness value: IAttr<#TemplatedControl> =
    Attr.property TemplatedControl.BorderThicknessProperty
      (Conversion.thickness value)

  /// Sets the padding, given as one, two or four widths, or as a thickness.
  let inline padding value: IAttr<#TemplatedControl> =
    Attr.property TemplatedControl.PaddingProperty (Conversion.thickness value)

  /// Sets the font size.
  let fontSize (value: float): IAttr<#TemplatedControl> =
    Attr.property TemplatedControl.FontSizeProperty value

  /// Sets the font weight.
  let fontWeight value: IAttr<#TemplatedControl> =
    Attr.property TemplatedControl.FontWeightProperty value

  /// Sets the border brush, given as a brush or as a color.
  let inline borderBrush value: IAttr<#TemplatedControl> =
    Attr.property TemplatedControl.BorderBrushProperty (Conversion.brush value)

  /// Sets the corner radius, given as one radius or as a corner radius.
  let inline cornerRadius value: IAttr<#TemplatedControl> =
    Attr.property TemplatedControl.CornerRadiusProperty
      (Conversion.cornerRadius value)
