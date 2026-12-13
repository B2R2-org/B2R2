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

namespace B2R2.RearEnd.BinExplore.GUI.MVU

open System
open System.Collections
open System.Collections.Generic
open System.Runtime.CompilerServices
open System.Threading
open Avalonia
open Avalonia.Interactivity

/// Gives a value to a property of the object, which the setter sets and the
/// reset function takes back. The value is set again only if the comparer, or
/// equality if there is none, finds that it changed.
type private PropertyAttr<'View, 'Value>
  (key: obj, value: 'Value, set, reset: AvaloniaObject -> unit, comparer) =
  let isSame (a: 'Value) b =
    match comparer with
    | ValueSome comparer -> comparer (a, b)
    | ValueNone -> box a = box b

  member _.Value = value

  interface IAttr<'View> with
    member _.Key = key

    member _.Apply target = set target value

    member _.Update(target, last) =
      match last with
      | :? PropertyAttr<'View, 'Value> as last when isSame last.Value value ->
        ()
      | _ ->
        set target value

    member _.Reset target = reset target

/// Gives the object of a view to an Avalonia property of the object, as its
/// one piece of content.
type private ContentAttr<'View>
  (property: AvaloniaProperty, view: IView option) =
  member _.View = view

  interface IAttr<'View> with
    member _.Key = property

    member this.Apply target = (this :> IAttr).Update(target, this)

    member _.Update(target, last) =
      match view with
      | Some view ->
        let lastView =
          match last with
          | :? ContentAttr<'View> as last -> last.View
          | _ -> None
        let current = target.GetValue property
        let updated = VirtualDom.reconcile current lastView view
        if Object.ReferenceEquals(current, updated) then ()
        else target.SetValue(property, updated) |> ignore
      | None ->
        target.ClearValue property

    member _.Reset target = target.ClearValue property

/// Fills a list of the object, such as the children of a panel, with the
/// objects of the views.
type private ChildrenAttr<'View>
  (name: string, getList: AvaloniaObject -> IList, views: IView list) =
  member _.Views = views

  interface IAttr<'View> with
    member _.Key = name

    member _.Apply target = VirtualDom.patchChildren (getList target) [] views

    member _.Update(target, last) =
      let lastViews =
        match last with
        | :? ChildrenAttr<'View> as last -> last.Views
        | _ -> []
      VirtualDom.patchChildren (getList target) lastViews views

    member _.Reset target = (getList target).Clear()

/// Holds the handler that a subscription calls, which an update swaps for the
/// handler of the next view.
type private HandlerSlot<'Arg>(handler: 'Arg -> unit) =
  member val Handler = handler with get, set

/// Remembers the subscriptions that attributes made on each object, along with
/// their handler slots.
module private Subscriptions =
  let private table =
    ConditionalWeakTable<AvaloniaObject, Dictionary<obj, obj * IDisposable>>()

  /// Returns the subscriptions of the given object.
  let ofObject target =
    table.GetValue(target, fun _ -> Dictionary<obj, obj * IDisposable>())

/// Subscribes to an event of the object. The subscription is made once, and
/// calls the handler of whichever view is the latest.
type private SubscriptionAttr<'View, 'Arg>(key: obj, subscribe, handler) =
  member _.Subscribe(target: AvaloniaObject) =
    let slot = HandlerSlot<'Arg>(handler)
    let call arg = slot.Handler arg
    let subscription: IDisposable = subscribe target call
    (Subscriptions.ofObject target)[key] <- (box slot, subscription)

  member _.Unsubscribe(target: AvaloniaObject) =
    let subscriptions = Subscriptions.ofObject target
    match subscriptions.TryGetValue key with
    | true, (_, subscription) ->
      subscription.Dispose()
      subscriptions.Remove key |> ignore
    | false, _ ->
      ()

  interface IAttr<'View> with
    member _.Key = key

    member this.Apply target = this.Subscribe target

    member this.Update(target, _) =
      match (Subscriptions.ofObject target).TryGetValue key with
      | true, ((:? HandlerSlot<'Arg> as slot), _) ->
        slot.Handler <- handler
      | _ ->
        this.Unsubscribe target
        this.Subscribe target

    member this.Reset target = this.Unsubscribe target

/// Provides the functions that build the attributes of views of objects of
/// type 'View.
[<AbstractClass; Sealed>]
type AttrBuilder<'View> =
  /// Gives the value to the Avalonia property. The value is set again only if
  /// the comparer, or equality if there is none, finds that it changed.
  static member CreateProperty<'Value>(property, value: 'Value, comparer) =
    let property: AvaloniaProperty = property
    let set (target: AvaloniaObject) value =
      target.SetValue(property, box value) |> ignore
    let reset (target: AvaloniaObject) = target.ClearValue property
    let key = property :> obj
    PropertyAttr<'View, 'Value>(key, value, set, reset, comparer)
    :> IAttr<'View>

  /// Gives the value to the instance property of the given name, through the
  /// setter, and the value that the factory makes once the next view drops it.
  static member CreateProperty(name: string, value, setter, factory, comparer) =
    let set (target: AvaloniaObject) value =
      setter (box target :?> 'View, value)
    let reset target = set target (factory ())
    PropertyAttr<'View, _>(name, value, set, reset, comparer) :> IAttr<'View>

  /// Gives the object of the view, if any, to the Avalonia property.
  static member CreateContentSingle(property, view) =
    ContentAttr<'View>(property, view) :> IAttr<'View>

  /// Fills the list that the getter returns with the objects of the views. The
  /// name tells the list apart from other ones.
  static member CreateContentMultiple(name, getter: 'View -> IList, views) =
    let getList (target: AvaloniaObject) = getter (box target :?> 'View)
    ChildrenAttr<'View>(name, getList, views) :> IAttr<'View>

  /// Calls the function with each new value of the Avalonia property, but not
  /// with the value it has when the subscription starts.
  static member CreateSubscription(property: AvaloniaProperty<'Arg>, func) =
    let subscribe (target: AvaloniaObject) call =
      let isFirst = ref true
      target.GetObservable(property)
      |> Observable.subscribe (fun value ->
        if isFirst.Value then isFirst.Value <- false else call value)
    let key = property.Name + ".PropertySub"
    SubscriptionAttr<'View, 'Arg>(key, subscribe, func) :> IAttr<'View>

  /// Calls the function with each occurrence of the routed event, on every
  /// route that the event takes.
  static member CreateSubscription(routedEvent: RoutedEvent<'Arg>, func) =
    let subscribe (target: AvaloniaObject) call =
      let handler = EventHandler<'Arg>(fun _ args -> call args)
      let routes = routedEvent.RoutingStrategies
      let target = target :?> Interactive
      target.AddDisposableHandler(routedEvent, handler, routes)
    let key = routedEvent.Name + ".RoutedEventSub"
    SubscriptionAttr<'View, 'Arg>(key, subscribe, func) :> IAttr<'View>

  /// Has the factory subscribe the function to an event of its own, until the
  /// token is canceled. The name tells the subscription apart.
  static member CreateSubscription(name: string, factory, func) =
    let subscribe target call =
      let source = new CancellationTokenSource()
      factory (target, call, source.Token)
      { new IDisposable with
          member _.Dispose() =
            source.Cancel()
            source.Dispose() }
    let key = name + ".EventSub"
    SubscriptionAttr<'View, _>(key, subscribe, func) :> IAttr<'View>
