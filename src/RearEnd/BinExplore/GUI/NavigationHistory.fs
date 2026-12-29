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

open B2R2
open B2R2.RearEnd.BinExplore

/// Represents the places that the user left by going elsewhere in the views of
/// a binary, which going back returns to, and those that going back left,
/// which going forward returns to, the latest of each first.
type NavigationHistory =
  { Back: NavigationPlace list
    Forward: NavigationPlace list }

/// Represents a place in the views of a binary.
and NavigationPlace =
  /// The CFG of the function at the given entry, at the given spot of it.
  | CFGPlace of entry: Addr * spot: CFGSpot
  /// The linear view, with the item at the given index at its top and the
  /// given token selected, if any.
  | LinearPlace of topIndex: int * selection: LinearSelection option
  /// The hexdump, with the given byte in its top row, the given bytes
  /// selected, if any, and the given ones marked, as where a jump landed.
  | HexdumpPlace of
    topByte: int64 * selection: HexSelection option * marks: HexSpanStyle list

/// Represents where the view of a CFG is.
and CFGSpot =
  { /// The address of the instruction that is selected, if any.
    SelectedAddress: Addr option
    /// The point of the graph at the center of the view, along with the kind
    /// of the CFG, as each kind has a graph of its own. The spot is where the
    /// selected instruction is if this is None.
    Center: (CFGKind * float * float) option }

[<RequireQualifiedAccess>]
module CFGSpot =
  /// The spot of a CFG that opens where it starts.
  let start = { SelectedAddress = None; Center = None }

  /// Returns the spot of the instruction at the given address.
  let ofAddress addr = { SelectedAddress = Some addr; Center = None }

[<RequireQualifiedAccess>]
module NavigationHistory =
  let [<Literal>] private MaxPlaces = 100

  /// The history of a binary whose views have yet to go anywhere.
  let empty = { Back = []; Forward = [] }

  /// Records the given place, which the user leaves by going elsewhere, so that
  /// going back returns there. What going back left is forgotten.
  let record place history =
    match history.Back with
    | last :: _ when last = place ->
      { history with Forward = [] }
    | back ->
      { Back = List.truncate MaxPlaces (place :: back)
        Forward = [] }

  let private push place places =
    match place with
    | Some place -> List.truncate MaxPlaces (place :: places)
    | None -> places

  /// Returns the place that going back returns to, along with the history
  /// that going back from the given place, if any, leaves.
  let tryBack current history =
    match history.Back with
    | place :: back ->
      Some(place, { Back = back; Forward = push current history.Forward })
    | [] ->
      None

  /// Returns the place that going forward returns to, along with the history
  /// that going forward from the given place, if any, leaves.
  let tryForward current history =
    match history.Forward with
    | place :: forward ->
      Some(place, { Back = push current history.Back; Forward = forward })
    | [] ->
      None
