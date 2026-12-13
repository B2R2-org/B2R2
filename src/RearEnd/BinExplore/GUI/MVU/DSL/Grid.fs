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

/// Provides the views of grids and their attributes.
[<RequireQualifiedAccess>]
module Grid =
  /// Makes a view of a grid.
  let create attrs = View.createGeneric Grid attrs

  /// Sets the children.
  let children views = Panel.children views

  /// Sets the background.
  let inline background value = Panel.background value

  /// Sets the columns, given as a definition such as "Auto,*" or as column
  /// definitions.
  let inline columnDefinitions value =
    GridDefinitions.columns (Conversion.columnDefinitions value)

  /// Sets the rows, given as a definition such as "Auto,*" or as row
  /// definitions.
  let inline rowDefinitions value =
    GridDefinitions.rows (Conversion.rowDefinitions value)

  /// Places a control, a child of a grid, in the given column.
  let column (value: int): IAttr<#Control> =
    Attr.property Grid.ColumnProperty value

  /// Places a control, a child of a grid, in the given row.
  let row (value: int): IAttr<#Control> = Attr.property Grid.RowProperty value

  /// Sets the height.
  let height value = Layoutable.height value

  /// Sets the margin.
  let inline margin value = Layoutable.margin value

  /// Sets the width.
  let width value = Layoutable.width value
