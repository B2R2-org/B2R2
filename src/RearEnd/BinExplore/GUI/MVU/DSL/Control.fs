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
open Avalonia.Input
open B2R2.RearEnd.BinExplore.GUI.MVU

/// Provides the attributes of controls.
[<RequireQualifiedAccess>]
module Control =
  /// Sets whether the control takes dropped data.
  let allowDrop (value: bool): IAttr<#Control> =
    Attr.property DragDrop.AllowDropProperty value

  /// Calls the function as data is dragged over the control.
  let onDragOver func: IAttr<#Control> =
    Attr.routedEvent DragDrop.DragOverEvent func

  /// Calls the function as data is dropped on the control.
  let onDrop func: IAttr<#Control> = Attr.routedEvent DragDrop.DropEvent func

  /// Sets the context menu to the object of the view.
  let contextMenu view: IAttr<#Control> =
    Attr.child Control.ContextMenuProperty view

  /// Sets whether the control can take the focus.
  let focusable value: IAttr<#Control> = InputElement.focusable value

  /// Sets whether the control takes part in hit testing.
  let isHitTestVisible value: IAttr<#Control> =
    InputElement.isHitTestVisible value

  /// Sets the horizontal alignment.
  let horizontalAlignment value: IAttr<#Control> =
    Layoutable.horizontalAlignment value

  /// Sets the vertical alignment.
  let verticalAlignment value: IAttr<#Control> =
    Layoutable.verticalAlignment value

  /// Sets the width.
  let width value: IAttr<#Control> = Layoutable.width value

  /// Sets the height.
  let height value: IAttr<#Control> = Layoutable.height value

  /// Calls the function when the control is tapped.
  let onTapped func: IAttr<#Control> = InputElement.onTapped func

  /// Calls the function whenever the size of the control changes.
  let onSizeChanged func: IAttr<#Control> =
    Attr.routedEvent Control.SizeChangedEvent func
