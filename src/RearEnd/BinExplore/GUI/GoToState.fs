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
open B2R2

/// Represents the window over the views that goes to the address, or to the
/// function, that the user types.
type GoToState =
  { /// The text that the user typed.
    Typed: string
    /// The places that the text may stand for, the likeliest first.
    Choices: GoToChoice[]
    /// The index of the choice that is picked.
    Picked: int }

/// Represents a place that the text that the user typed may stand for.
and GoToChoice =
  { Place: Addr
    /// The name of the function that starts there, if any.
    Symbol: string option }

[<RequireQualifiedAccess>]
module GoToState =
  /// The most choices that a text gives.
  let [<Literal>] private MaxChoices = 50

  /// The state of a window in which nothing has been typed.
  let empty = { Typed = ""; Choices = [||]; Picked = 0 }

  let private tryAddressChoice names isMapped (text: string) =
    let isPrefixed = text.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
    SearchResult.tryParseHexAddress text
    |> Option.filter (fun addr -> isPrefixed || isMapped addr)
    |> Option.map (fun addr ->
      { Place = addr; Symbol = Map.tryFind addr names })

  (* A name that is the text comes before the address that the text spells, as
     some names, such as add, read as hex. *)
  let private tryRankName (text: string) (name: string) =
    let ignoreCase = StringComparison.OrdinalIgnoreCase
    if name.Equals(text, ignoreCase) then Some 0
    elif name.StartsWith(text, ignoreCase) then Some 2
    elif name.Contains(text, ignoreCase) then Some 3
    else None

  let private namedChoices names text =
    names
    |> Map.toSeq
    |> Seq.choose (fun (addr, name) ->
      tryRankName text name
      |> Option.map (fun rank ->
        let choice = { Place = addr; Symbol = Some name }
        (rank, name.Length, addr), choice))

  let private findChoices names isMapped text =
    let address =
      tryAddressChoice names isMapped text
      |> Option.map (fun choice -> (1, 0, choice.Place), choice)
    Seq.append (Option.toList address) (namedChoices names text)
    |> Seq.sortBy fst
    |> Seq.map snd
    |> Seq.distinctBy (fun choice -> choice.Place)
    |> Seq.truncate MaxChoices
    |> Array.ofSeq

  /// Returns the state of a window in which the given text has been typed,
  /// given the names of the functions by address, and whether the binary has
  /// an address. A text without 0x stands for an address only if the binary
  /// has it.
  let ofText names isMapped (typed: string) =
    let text = typed.Trim()
    let choices = if text = "" then [||] else findChoices names isMapped text
    { Typed = typed; Choices = choices; Picked = 0 }

  /// Picks the choice at the given index, or the nearest one there is.
  let pick index state =
    { state with Picked = max 0 (min index (state.Choices.Length - 1)) }
