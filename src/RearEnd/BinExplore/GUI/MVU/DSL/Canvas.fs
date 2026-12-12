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

/// Provides the views of canvases and their attributes.
[<RequireQualifiedAccess>]
module Canvas =
  /// Makes a view of a canvas.
  let create attrs = View.createGeneric Canvas attrs

  /// Sets the children.
  let children views = Panel.children views

  /// Sets the background.
  let inline background value = Panel.background value

  /// Places a control, a child of a canvas, at the given distance from its
  /// left edge.
  let left (value: float): IAttr<#Control> =
    Attr.property Canvas.LeftProperty value

  /// Places a control, a child of a canvas, at the given distance from its
  /// top edge.
  let top (value: float): IAttr<#Control> =
    Attr.property Canvas.TopProperty value

  /// Sets the width.
  let width value = Layoutable.width value

  /// Sets the height.
  let height value = Layoutable.height value

  /// Sets the opacity.
  let opacity value = Visual.opacity value

  /// Sets whether the canvas clips its children to its bounds.
  let clipToBounds value = Visual.clipToBounds value
