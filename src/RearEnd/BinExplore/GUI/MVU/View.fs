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
open Avalonia

/// Represents a view of objects of type 'View.
type private ViewOf<'View>(viewType: Type, key, attrs, create, outlet) =
  interface IView<'View> with
    member _.Type = viewType
    member _.Key = key
    member _.Attrs = attrs
    member _.Outlet = outlet
    member _.Create() = create ()

/// Provides the functions that build views.
[<RequireQualifiedAccess>]
module View =
  /// Makes a view whose objects the given function makes, typically the
  /// constructor of the objects, with the given attributes.
  let createGeneric (create: unit -> 'View) attrs: IView<'View> =
    let attrs = attrs |> List.map (fun (attr: IAttr<'View>) -> attr :> IAttr)
    let create () = create () :> AvaloniaObject
    ViewOf<'View>(typeof<'View>, ValueNone, attrs, create, ValueNone)

  /// Gives the view a key, so that its object is made anew whenever the key
  /// changes.
  let withKey key (view: IView<'View>): IView<'View> =
    ViewOf<'View>(
      view.Type, ValueSome key, view.Attrs, view.Create, view.Outlet
    )

  /// Has the given function called with the object of the view as soon as it
  /// is made, which lets the caller keep the object.
  let withOutlet outlet (view: IView<'View>): IView<'View> =
    let outlet (target: AvaloniaObject) = outlet (target :?> 'View)
    ViewOf<'View>(
      view.Type, view.Key, view.Attrs, view.Create, ValueSome outlet
    )
