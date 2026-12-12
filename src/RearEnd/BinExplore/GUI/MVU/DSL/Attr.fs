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

open System.Collections
open Avalonia
open Avalonia.Interactivity
open B2R2.RearEnd.BinExplore.GUI.MVU

/// Provides the builders that the DSL modules define their attributes with.
[<RequireQualifiedAccess>]
module Attr =
  /// Gives the value to the Avalonia property.
  let property (prop: AvaloniaProperty<'Value>) (value: 'Value): IAttr<'View> =
    AttrBuilder<'View>.CreateProperty(prop, value, ValueNone)

  /// Gives the content, an object or the object of a view, to the Avalonia
  /// property.
  let content (prop: AvaloniaProperty<obj>) value: IAttr<'View> =
    match value with
    | ContentValue.Object value ->
      AttrBuilder<'View>.CreateProperty(prop, value, ValueNone)
    | ContentValue.View view ->
      AttrBuilder<'View>.CreateContentSingle(prop, Some view)

  /// Gives the object of the view to the Avalonia property.
  let child (prop: AvaloniaProperty) (view: IView): IAttr<'View> =
    AttrBuilder<'View>.CreateContentSingle(prop, Some view)

  /// Fills the list that the getter returns, which the name tells apart, with
  /// the objects of the views.
  let children name (getter: 'View -> IList) views: IAttr<'View> =
    AttrBuilder<'View>.CreateContentMultiple(name, getter, views)

  /// Calls the function with each occurrence of the routed event.
  let routedEvent (event: RoutedEvent<'Arg>) func: IAttr<'View> =
    AttrBuilder<'View>.CreateSubscription(event, func)

  /// Calls the function with each new value of the Avalonia property, but not
  /// with the value it has when the subscription starts.
  let changed (prop: AvaloniaProperty<'Value>) func: IAttr<'View> =
    AttrBuilder<'View>.CreateSubscription(prop, func)
