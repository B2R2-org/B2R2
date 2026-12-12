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

open Avalonia.Layout
open B2R2.RearEnd.BinExplore.GUI.MVU

/// Provides the attributes of layoutable objects.
[<RequireQualifiedAccess>]
module Layoutable =
  /// Sets the width.
  let width (value: float): IAttr<#Layoutable> =
    Attr.property Layoutable.WidthProperty value

  /// Sets the height.
  let height (value: float): IAttr<#Layoutable> =
    Attr.property Layoutable.HeightProperty value

  /// Sets the margin, given as one, two or four widths, or as a thickness.
  let inline margin value: IAttr<#Layoutable> =
    Attr.property Layoutable.MarginProperty (Conversion.thickness value)

  /// Sets the horizontal alignment.
  let horizontalAlignment value: IAttr<#Layoutable> =
    Attr.property Layoutable.HorizontalAlignmentProperty value

  /// Sets the vertical alignment.
  let verticalAlignment value: IAttr<#Layoutable> =
    Attr.property Layoutable.VerticalAlignmentProperty value

  /// Sets the largest width.
  let maxWidth (value: float): IAttr<#Layoutable> =
    Attr.property Layoutable.MaxWidthProperty value

  /// Sets the smallest width.
  let minWidth (value: float): IAttr<#Layoutable> =
    Attr.property Layoutable.MinWidthProperty value

  /// Sets the smallest height.
  let minHeight (value: float): IAttr<#Layoutable> =
    Attr.property Layoutable.MinHeightProperty value

  /// Sets the largest height.
  let maxHeight (value: float): IAttr<#Layoutable> =
    Attr.property Layoutable.MaxHeightProperty value
