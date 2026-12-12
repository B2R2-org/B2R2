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
open Avalonia.Input
open Avalonia.Interactivity
open B2R2.RearEnd.BinExplore.GUI.MVU

module private TunnelSubscription =
  let create (routedEvent: RoutedEvent<'Arg>) func: IAttr<'View> =
    let subscribe (target: AvaloniaObject, call, token: CancellationToken) =
      let element = target :?> Interactive
      let handler = EventHandler<'Arg>(fun _ e -> call e)
      let routes = RoutingStrategies.Tunnel
      let sub = element.AddDisposableHandler(routedEvent, handler, routes)
      token.Register(fun () -> sub.Dispose()) |> ignore
    AttrBuilder<'View>.CreateSubscription(routedEvent.Name, subscribe, func)

/// Subscribes to routed events that both tunnel and bubble, in the tunnel
/// phase only. A routed event attribute subscribes its handler to every route
/// its event takes, as FuncUI did, so such a handler would run twice for each
/// event: once on the way down, and again on the way back up unless the first
/// run had handled the event. The views rely on the first run, which reaches
/// an element before its descendants do: a pane takes the focus before the
/// hexdump inside it handles the press, say. That is the run kept here; the
/// second one only repeated the first.
[<AbstractClass; Sealed>]
type Tunnel =
  /// Listens to PointerPressed in its tunnel phase.
  static member OnPointerPressed(func) =
    TunnelSubscription.create InputElement.PointerPressedEvent func

  /// Listens to PointerMoved in its tunnel phase.
  static member OnPointerMoved(func) =
    TunnelSubscription.create InputElement.PointerMovedEvent func

  /// Listens to PointerReleased in its tunnel phase.
  static member OnPointerReleased(func) =
    TunnelSubscription.create InputElement.PointerReleasedEvent func

  /// Listens to PointerWheelChanged in its tunnel phase.
  static member OnPointerWheelChanged(func) =
    TunnelSubscription.create InputElement.PointerWheelChangedEvent func

  /// Listens to KeyDown in its tunnel phase.
  static member OnKeyDown(func) =
    TunnelSubscription.create InputElement.KeyDownEvent func

  /// Listens to ContextRequested in its tunnel phase.
  static member OnContextRequested(func) =
    TunnelSubscription.create InputElement.ContextRequestedEvent func
