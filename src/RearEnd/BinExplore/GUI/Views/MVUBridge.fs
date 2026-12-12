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

/// Shows the views of the MVU runtime inside the FuncUI views, while the views
/// move from FuncUI to the runtime one at a time. A host takes the place of
/// the view in its FuncUI parent, so the attached properties that the view
/// sets on its object, such as its dock, have to be set on the host too.
module B2R2.RearEnd.BinExplore.GUI.MVUBridge

open Avalonia.FuncUI.Builder
open Avalonia.FuncUI.DSL
open Avalonia.FuncUI.Types

/// Makes a FuncUI view of a host of an MVU view.
let create (attrs: IAttr<MVU.HostControl> list) =
  ViewBuilder.Create<MVU.HostControl> attrs

/// Shows the given MVU view in the host, patching its object on every update.
let view (view: MVU.IView) =
  let update (host: MVU.HostControl, view) = host.Update(Some view)
  AttrBuilder<MVU.HostControl>.CreateProperty<MVU.IView>(
    "MVUView", view, ValueNone, ValueSome update, ValueSome(fun _ -> false)
  )
