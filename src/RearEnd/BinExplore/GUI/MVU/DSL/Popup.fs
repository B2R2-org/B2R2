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
open System.Threading
open Avalonia
open Avalonia.Controls
open Avalonia.Controls.Primitives
open B2R2.RearEnd.BinExplore.GUI.MVU

/// Provides the views of popups and their attributes.
[<RequireQualifiedAccess>]
module Popup =
  /// Makes a view of a popup.
  let create attrs = View.createGeneric Popup attrs

  /// Sets the child to the object of the view.
  let child view = Attr.child Popup.ChildProperty view

  /// Sets whether the popup is open.
  let isOpen (value: bool) = Attr.property Popup.IsOpenProperty value

  /// Sets where the popup is placed.
  let placement (value: PlacementMode) =
    Attr.property Popup.PlacementProperty value

  /// Sets how far down from its place the popup sits.
  let verticalOffset (value: float) =
    Attr.property Popup.VerticalOffsetProperty value

  /// Sets whether a press outside the popup closes it.
  let isLightDismissEnabled (value: bool) =
    Attr.property Popup.IsLightDismissEnabledProperty value

  /// Calls the function with the popup when it closes.
  let onClosed (func: Popup -> unit) =
    let subscribe (target: AvaloniaObject, call, token: CancellationToken) =
      let popup = target :?> Popup
      let handler = EventHandler<EventArgs>(fun _ _ -> call popup)
      popup.Closed.AddHandler handler
      token.Register(fun () -> popup.Closed.RemoveHandler handler) |> ignore
    AttrBuilder<Popup>.CreateSubscription("Closed", subscribe, func)

  /// Sets the width.
  let width value = Layoutable.width value

  /// Sets the smallest width.
  let minWidth value = Layoutable.minWidth value

  /// Sets the largest width.
  let maxWidth value = Layoutable.maxWidth value

  /// Sets whether the popup takes part in hit testing.
  let isHitTestVisible value = InputElement.isHitTestVisible value
