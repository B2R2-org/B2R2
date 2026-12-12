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

open Avalonia
open Avalonia.Controls
open Avalonia.Controls.Primitives
open B2R2.RearEnd.BinExplore.GUI.MVU

/// Provides the views of scroll viewers and their attributes.
[<RequireQualifiedAccess>]
module ScrollViewer =
  /// Makes a view of a scroll viewer.
  let create attrs = View.createGeneric ScrollViewer attrs

  /// Sets the content.
  let inline content value = ContentControl.content value

  /// Sets when the horizontal scroll bar shows.
  let horizontalScrollBarVisibility (value: ScrollBarVisibility) =
    Attr.property ScrollViewer.HorizontalScrollBarVisibilityProperty value

  /// Sets when the vertical scroll bar shows.
  let verticalScrollBarVisibility (value: ScrollBarVisibility) =
    Attr.property ScrollViewer.VerticalScrollBarVisibilityProperty value

  /// Sets the largest height.
  let maxHeight value = Layoutable.maxHeight value

  /// Scrolls to the given offset.
  let offset (value: Vector) = Attr.property ScrollViewer.OffsetProperty value

  /// Calls the function whenever the viewer scrolls.
  let onScrollChanged func =
    Attr.routedEvent ScrollViewer.ScrollChangedEvent func
