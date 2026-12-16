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

namespace B2R2.RearEnd.BinExplore.GUI

open System
open B2R2.MiddleEnd

/// Represents the list of all the references to an address, which a window
/// over the views shows when a menu has no room for them.
type ReferenceListState =
  { /// What the list is of, as the menu that opened it titles it.
    Title: string
    /// The references, one row each.
    Rows: ReferenceRow[]
    /// What the list may leave out while the references are being collected.
    Note: string option
    /// The text that the rows that the list shows contain.
    Filter: string
    /// The index of the selected row among those that the list shows.
    Selected: int }

/// Represents a row of the list of the references to an address.
and ReferenceRow =
  { /// Where the instruction that refers is, as its function and offset,
    /// along with how it accesses the memory, if it reads or writes.
    Location: string
    /// The disassembly of the instruction, after its address.
    Instruction: string
    /// The reference that the instruction makes.
    Reference: CrossReference }

[<RequireQualifiedAccess>]
module ReferenceListState =
  /// Makes the list of the given rows under the given title, along with the
  /// given note on what it may leave out.
  let create title rows note =
    { Title = title
      Rows = rows
      Note = note
      Filter = ""
      Selected = 0 }

  let private contains (text: string) (row: ReferenceRow) =
    row.Location.Contains(text, StringComparison.OrdinalIgnoreCase)
    || row.Instruction.Contains(text, StringComparison.OrdinalIgnoreCase)

  /// Returns the rows that the given list shows: those that contain its
  /// filter.
  let shownRows list =
    if String.IsNullOrWhiteSpace list.Filter then list.Rows
    else Array.filter (contains (list.Filter.Trim())) list.Rows

  /// Shows only the rows that contain the given text, selecting the first.
  let filter text list =
    if text = list.Filter then list
    else { list with Filter = text; Selected = 0 }

  /// Selects the row at the given index among those that the list shows, or
  /// the nearest one there is.
  let select index list =
    let last = (shownRows list).Length - 1
    { list with Selected = max 0 (min index last) }
