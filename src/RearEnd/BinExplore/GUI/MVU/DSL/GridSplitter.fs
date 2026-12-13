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
open B2R2.RearEnd.BinExplore.GUI.MVU

/// Provides the views of grid splitters and their attributes.
[<RequireQualifiedAccess>]
module GridSplitter =
  /// Makes a view of a grid splitter.
  let create attrs = View.createGeneric GridSplitter attrs

  /// Sets the direction in which the splitter resizes.
  let resizeDirection (value: GridResizeDirection) =
    Attr.property GridSplitter.ResizeDirectionProperty value

  /// Sets the background.
  let inline background value = TemplatedControl.background value

  /// Places the splitter in the given column of its grid.
  let column value = Grid.column value

  /// Places the splitter in the given row of its grid.
  let row value = Grid.row value

  /// Sets whether the splitter is shown.
  let isVisible value = Visual.isVisible value
