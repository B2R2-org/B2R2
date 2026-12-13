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
open Avalonia

/// Makes objects out of views, and patches them as the views change.
[<RequireQualifiedAccess>]
module VirtualDom =
  /// Makes the object of the given view.
  let create (view: IView) =
    let target = view.Create()
    match view.Outlet with
    | ValueSome outlet -> outlet target
    | ValueNone -> ()
    for attr in view.Attrs do
      attr.Apply target
    target

  let private hasKey key (attr: IAttr) = attr.Key.Equals key

  /// Patches the object made for the last view into the next view. Each
  /// attribute of the last view is either updated by the one of the same key
  /// in the next view or reset, and then the new attributes are applied.
  let patch (target: AvaloniaObject) (last: IView) (next: IView) =
    for lastAttr in last.Attrs do
      match List.tryFind (hasKey lastAttr.Key) next.Attrs with
      | Some nextAttr -> nextAttr.Update(target, lastAttr)
      | None -> lastAttr.Reset target
    for nextAttr in next.Attrs do
      if List.exists (hasKey nextAttr.Key) last.Attrs then ()
      else nextAttr.Apply target

  let private canPatch (target: obj) (last: IView) (next: IView) =
    not (isNull target)
    && target.GetType() = next.Type
    && last.Type = next.Type
    && last.Key = next.Key

  /// Returns the object for the next view: the given object of the last view,
  /// patched, if the two views match, and a new object otherwise.
  let reconcile (target: obj) (last: IView option) (next: IView) =
    match last with
    | Some last when canPatch target last next ->
      let target = target :?> AvaloniaObject
      patch target last next
      target
    | _ ->
      create next

  let private reconcileAt (children: IList) (last: IView[]) index next =
    let lastView = if index < last.Length then Some last[index] else None
    let current = children[index]
    let updated = reconcile current lastView next
    if Object.ReferenceEquals(current, updated) then ()
    else children[index] <- updated

  /// Patches the given children, made for the last views, into the next views.
  /// A child is matched with the view at its position; the ones past the next
  /// views are removed, and the ones they lack are added.
  let patchChildren (children: IList) (last: IView list) (next: IView list) =
    let last = Array.ofList last
    next
    |> List.iteri (fun index view ->
      if index < children.Count then reconcileAt children last index view
      else children.Add(create view) |> ignore)
    while children.Count > List.length next do
      children.RemoveAt(children.Count - 1)
