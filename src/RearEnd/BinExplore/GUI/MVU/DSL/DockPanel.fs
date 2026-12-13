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

/// Provides the views of dock panels and their attributes.
[<RequireQualifiedAccess>]
module DockPanel =
  /// Makes a view of a dock panel.
  let create attrs = View.createGeneric DockPanel attrs

  /// Sets the children.
  let children views = Panel.children views

  /// Docks a control, a child of a dock panel, on the given side.
  let dock (value: Dock): IAttr<#Control> =
    Attr.property DockPanel.DockProperty value

  /// Sets the background.
  let inline background value = Panel.background value

  /// Sets whether the last child fills the space left.
  let lastChildFill (value: bool) =
    Attr.property DockPanel.LastChildFillProperty value
