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
open Avalonia.Controls
open Avalonia.Controls.Templates
open B2R2.RearEnd.BinExplore.GUI.MVU

/// Provides the attributes of items controls.
[<RequireQualifiedAccess>]
module ItemsControl =
  /// Sets the items to the objects of the views.
  let viewItems views: IAttr<#ItemsControl> =
    Attr.children "Items" (fun control -> control.Items :> IList) views

  /// Sets the items to show through the item template.
  let dataItems (items: IEnumerable): IAttr<#ItemsControl> =
    Attr.property ItemsControl.ItemsSourceProperty items

  /// Sets the template that shows each item.
  let itemTemplate (template: IDataTemplate): IAttr<#ItemsControl> =
    Attr.property ItemsControl.ItemTemplateProperty template
