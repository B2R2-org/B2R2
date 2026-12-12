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

open Avalonia.Input
open B2R2.RearEnd.BinExplore.GUI.MVU

/// Provides the attributes of input elements.
[<RequireQualifiedAccess>]
module InputElement =
  /// Sets whether the element is enabled.
  let isEnabled (value: bool): IAttr<#InputElement> =
    Attr.property InputElement.IsEnabledProperty value

  /// Sets whether the element can take the focus.
  let focusable (value: bool): IAttr<#InputElement> =
    Attr.property InputElement.FocusableProperty value

  /// Sets whether the element takes part in hit testing.
  let isHitTestVisible (value: bool): IAttr<#InputElement> =
    Attr.property InputElement.IsHitTestVisibleProperty value

  /// Calls the function when the element is tapped twice.
  let onDoubleTapped func: IAttr<#InputElement> =
    Attr.routedEvent InputElement.DoubleTappedEvent func

  /// Calls the function when the element is tapped.
  let onTapped func: IAttr<#InputElement> =
    Attr.routedEvent InputElement.TappedEvent func

  /// Sets the cursor shown over the element.
  let cursor (value: Cursor): IAttr<#InputElement> =
    Attr.property InputElement.CursorProperty value
