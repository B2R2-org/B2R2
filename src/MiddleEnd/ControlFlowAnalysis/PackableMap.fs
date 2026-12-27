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

namespace B2R2.MiddleEnd.ControlFlowAnalysis

open System.Collections.Generic

/// Represents a map from each key to a collection of values that packs into one
/// array once nothing asks for it any longer, and unpacks into a hash table
/// again as soon as something does, with everything in the order in which it
/// came. The recovery of a big binary holds such maps for every function at
/// once, nearly all of them for functions that it is done with, for which the
/// tables would take many times the room of what they hold.
type internal PackableMap<'K, 'V, 'Values
  when 'K: equality
  and 'K: not null
  and 'Values :> ICollection<'V>
  and 'Values: (new: unit -> 'Values)>() =

  /// The hash table, or null while the map is packed or empty.
  let mutable table: Dictionary<'K, 'Values> | null = null

  /// The pairs of a key and each of its values while the map is packed. They
  /// stay once it is not, so that two threads that ask for the table at once
  /// both find them there.
  let mutable packed: struct ('K * 'V)[] = [||]

  let unpack () =
    let unpacked = Dictionary<'K, 'Values>()
    for struct (key, value) in packed do
      match unpacked.TryGetValue key with
      | true, values ->
        values.Add value
      | false, _ ->
        let values = new 'Values()
        values.Add value
        unpacked[key] <- values
    table <- unpacked
    unpacked

  /// Gets the hash table, which the map keeps until it packs again.
  member _.Table with get(): Dictionary<'K, 'Values> =
    match table with
    | null -> unpack ()
    | table -> table

  /// Packs the map, which any use of the table undoes.
  member _.Pack() =
    match table with
    | null ->
      ()
    | unpacked when unpacked.Count = 0 ->
      packed <- [||]
      table <- null
    | unpacked ->
      let count = unpacked.Values |> Seq.sumBy (fun values -> values.Count)
      let pairs = Array.zeroCreate count
      let mutable i = 0
      for KeyValue(key, values) in unpacked do
        for value in values do
          pairs[i] <- struct (key, value)
          i <- i + 1
      packed <- pairs
      table <- null

  /// Forgets everything in the map.
  member _.Clear() =
    table <- null
    packed <- [||]
