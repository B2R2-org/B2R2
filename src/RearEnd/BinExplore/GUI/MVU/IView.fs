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

/// Represents a view: the object to make and the attributes to give it. The
/// object made for one view is patched into the next one if both views have
/// the same type and key, and made anew otherwise.
type IView =
  /// Gets the type of the object.
  abstract Type: Type

  /// Gets the key, if any.
  abstract Key: string voption

  /// Gets the attributes.
  abstract Attrs: IAttr list

  /// Gets the function to call with the object as soon as it is made, if any.
  abstract Outlet: (AvaloniaObject -> unit) voption

  /// Makes a new object, without any attribute yet.
  abstract Create: unit -> AvaloniaObject

/// Represents a view of objects of type 'View.
and IView<'View> =
  inherit IView
