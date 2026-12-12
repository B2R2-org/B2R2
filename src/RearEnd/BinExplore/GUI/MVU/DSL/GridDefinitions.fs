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

/// Provides the attributes that give a grid its columns and rows. They are
/// instance properties, which the attributes set again only if the next
/// definitions differ in size from the last ones, as FuncUI had it, so that
/// the size that a splitter gave a row lives through updates.
[<RequireQualifiedAccess>]
module GridDefinitions =
  /// Tells whether the two column definitions have the same sizes.
  let sameColumns (a: ColumnDefinitions, b: ColumnDefinitions) =
    a.Count = b.Count
    && Seq.forall2 (fun (x: ColumnDefinition) (y: ColumnDefinition) ->
      x.Width = y.Width && x.MinWidth = y.MinWidth && x.MaxWidth = y.MaxWidth
      && x.SharedSizeGroup = y.SharedSizeGroup) a b

  /// Tells whether the two row definitions have the same sizes.
  let sameRows (a: RowDefinitions, b: RowDefinitions) =
    a.Count = b.Count
    && Seq.forall2 (fun (x: RowDefinition) (y: RowDefinition) ->
      x.Height = y.Height && x.MinHeight = y.MinHeight
      && x.MaxHeight = y.MaxHeight && x.SharedSizeGroup = y.SharedSizeGroup) a b

  /// Sets the column definitions.
  let columns (defs: ColumnDefinitions): IAttr<#Grid> =
    let setter (grid: #Grid, defs) = grid.ColumnDefinitions <- defs
    let same = ValueSome sameColumns
    AttrBuilder<_>.CreateProperty(
      "ColumnDefinitions", defs, setter, ColumnDefinitions, same
    )

  /// Sets the row definitions.
  let rows (defs: RowDefinitions): IAttr<#Grid> =
    let setter (grid: #Grid, defs) = grid.RowDefinitions <- defs
    let same = ValueSome sameRows
    AttrBuilder<_>.CreateProperty(
      "RowDefinitions", defs, setter, RowDefinitions, same
    )
