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

/// Represents an attribute of a view, such as a property value, a piece of
/// content or an event handler. It gives itself to the object of the view,
/// changes what the attribute it replaces gave, and takes back what it gave.
type IAttr =
  /// Gets the key that pairs this attribute with the one it replaces, the one
  /// of the same key in the last view.
  abstract Key: obj

  /// Gives this attribute to a new object.
  abstract Apply: target: AvaloniaObject -> unit

  /// Changes what the given attribute of the last view gave to the object into
  /// what this one gives.
  abstract Update: target: AvaloniaObject * last: IAttr -> unit

  /// Takes back what this attribute gave to the object, as the next view no
  /// longer has it.
  abstract Reset: target: AvaloniaObject -> unit

/// Represents an attribute that a view of objects of type 'View can have.
and IAttr<'View> =
  inherit IAttr
