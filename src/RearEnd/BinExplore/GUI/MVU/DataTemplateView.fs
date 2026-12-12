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

open Avalonia
open Avalonia.Controls
open Avalonia.Controls.Templates

/// Represents a data template that shows each item of type 'Data with the view
/// that the function builds for it. Each item gets a host control, which shows
/// the view of whatever item it holds as its data context. Two templates are
/// equal if their functions are of the same type, as FuncUI had it, so that a
/// view rebuilt with a new closure keeps the template that its items use.
type DataTemplateView<'Data>(viewOf: 'Data -> IView) =
  member _.ViewOf = viewOf

  override _.Equals(other: obj) =
    match other with
    | :? DataTemplateView<'Data> as other ->
      other.ViewOf.GetType() = viewOf.GetType()
    | _ ->
      false

  override _.GetHashCode() = viewOf.GetType().GetHashCode()

  interface IDataTemplate with
    member _.Match data = data :? 'Data

    member _.Build _ =
      let host = HostControl()
      host.GetObservable(Control.DataContextProperty)
      |> Observable.subscribe (function
        | :? 'Data as data -> host.Update(Some(viewOf data))
        | _ -> ())
      |> ignore
      host

/// Provides the function that builds data templates.
[<RequireQualifiedAccess>]
module DataTemplateView =
  /// Makes a data template that shows each item with the view of the function.
  let create (viewOf: 'Data -> #IView) =
    DataTemplateView<'Data>(fun data -> viewOf data :> IView)
