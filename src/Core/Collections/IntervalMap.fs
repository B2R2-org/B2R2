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

namespace B2R2.Collections

open System.Collections.Generic
open B2R2

/// <summary>
/// Represents an interval map, which is a map based on an interval tree. This
/// maps an interval (i.e., <see cref='T:B2R2.AddrRange'/>) to a value of type
/// 'V. Intervals in this map are not necessarily disjoint and can overlap. To
/// disallow overlapping intervals, consider using NoOverlapIntervalMap instead.
/// The intervals are ordered by their lower bound, and of two intervals
/// sharing it the wider comes first.
/// </summary>
type IntervalMap<'V> =
  private
    IntervalMap of AddrIntervalTree<'V>

/// <summary>
/// Provides functions for creating or manipulating interval maps.
/// </summary>
[<RequireQualifiedAccess>]
module IntervalMap =

  type private Ops<'V> = AddrIntervalTreeOps<'V>

  /// Empty interval tree.
  [<CompiledName("Empty")>]
  let empty: IntervalMap<'V> = IntervalMap Leaf

  /// Checks if the given interval tree is empty.
  [<CompiledName("IsEmpty")>]
  let isEmpty (IntervalMap m) = Ops.Count m = 0

  /// Returns the number of mappings in the interval map.
  [<CompiledName("Count")>]
  let count (IntervalMap m) = Ops.Count m

  /// Adds a mapping to the interval map. Overlapping intervals are allowed, but
  /// an exact duplicate range is not.
  [<CompiledName("Add")>]
  let add (i: AddrRange) v (IntervalMap m) = IntervalMap(Ops.Add(i, v, m))

  /// Returns the value of the narrowest interval containing the address,
  /// or None if no interval contains it. Ties favor the earlier start.
  [<CompiledName("TryFindNarrowest")>]
  let tryFindNarrowest addr (IntervalMap m) = Ops.TryFindNarrowest(addr, m)

  /// Finds all values whose intervals overlap with the given range, in the
  /// order of the map.
  [<CompiledName("FindAll")>]
  let findAll (range: AddrRange) (IntervalMap m) =
    Ops.FindAll(range, m) |> List.map snd

  /// Finds the value whose interval exactly matches the given range only when
  /// there is exactly one matching interval.
  [<CompiledName("TryFindExactlyOne")>]
  let tryFindExactlyOne (range: AddrRange) (IntervalMap m) =
    Ops.TryFind(range, m)

  /// Finds the value whose interval exactly matches the given range when there
  /// is exactly one matching interval; raises KeyNotFoundException otherwise.
  [<CompiledName("FindExactlyOne")>]
  let findExactlyOne range m =
    match tryFindExactlyOne range m with
    | Some v -> v
    | None -> raise (KeyNotFoundException())

  /// Finds the value whose interval has the same low bound (Min) as the given
  /// address only when there is exactly one matching interval.
  [<CompiledName("TryFindExactlyOneByMin")>]
  let tryFindExactlyOneByMin (addr: Addr) (IntervalMap m) =
    match Ops.FindByMin(addr, m) with
    | [ _, v ] -> Some v
    | _ -> None

  /// Finds the value whose interval has the same low bound (Min) as the given
  /// address when there is exactly one such interval; raises
  /// KeyNotFoundException otherwise.
  [<CompiledName("FindExactlyOneByMin")>]
  let findExactlyOneByMin addr m =
    match tryFindExactlyOneByMin addr m with
    | Some v -> v
    | None -> raise (KeyNotFoundException())

  /// Finds the value whose interval overlaps with the given range only when
  /// there is exactly one such interval.
  [<CompiledName("TryFindOverlappingOne")>]
  let tryFindOverlappingOne range m =
    findAll range m
    |> function
      | [ v ] -> Some v
      | _ -> None

  /// Finds the value whose interval overlaps with the given range when there is
  /// exactly one such interval; raises KeyNotFoundException otherwise.
  [<CompiledName("FindOverlappingOne")>]
  let findOverlappingOne range m =
    match tryFindOverlappingOne range m with
    | Some v -> v
    | None -> raise (KeyNotFoundException())

  /// Finds the value whose interval contains the given address only when there
  /// is exactly one such interval.
  [<CompiledName("TryFindOverlappingOneByAddr")>]
  let tryFindOverlappingOneByAddr addr m =
    tryFindOverlappingOne (AddrRange.singleton addr) m

  /// Finds the value whose interval contains the given address when there is
  /// exactly one such interval; raises KeyNotFoundException otherwise.
  [<CompiledName("FindOverlappingOneByAddr")>]
  let findOverlappingOneByAddr addr m =
    match tryFindOverlappingOneByAddr addr m with
    | Some v -> v
    | None -> raise (KeyNotFoundException())

  /// Checks whether the given address interval overlaps with any of the
  /// intervals in the interval map.
  [<CompiledName("OverlapsRange")>]
  let overlapsRange (range: AddrRange) (IntervalMap m) = Ops.Overlaps(range, m)

  /// Checks whether the given address exists in the interval tree.
  [<CompiledName("ContainsAddr")>]
  let containsAddr addr m = overlapsRange (AddrRange.singleton addr) m

  /// Checks whether the exact range exists in the interval tree.
  [<CompiledName("ContainsRange")>]
  let containsRange (range: AddrRange) (m: IntervalMap<'V>) =
    match tryFindExactlyOne range m with
    | None -> false
    | _ -> true

  /// Replaces the value for the interval that exactly matches the given range.
  /// Raises InvalidAddrRangeException if there is no such interval.
  [<CompiledName("Replace")>]
  let replace (i: AddrRange) (v: 'V) (IntervalMap m) =
    IntervalMap(Ops.Replace(i, v, m))

  /// Adds a new mapping to the IntervalMap in case there is no exactly matching
  /// interval. If there is a matching interval, this function will replace the
  /// existing mapping with the new one.
  [<CompiledName("AddOrReplace")>]
  let addOrReplace (i: AddrRange) (v: 'V) (IntervalMap m) =
    IntervalMap(Ops.AddOrReplace(i, v, m))

  /// Removes the interval that exactly matches the given range. Raises
  /// InvalidAddrRangeException if there is no such interval.
  [<CompiledName("Remove")>]
  let remove (i: AddrRange) (IntervalMap m) = IntervalMap(Ops.Remove(i, m))

  /// Folds the elements of the interval map.
  [<CompiledName("Fold")>]
  let fold fn acc (IntervalMap m) = Ops.Fold(fn, acc, m)

  /// Iterates the elements of the interval map.
  [<CompiledName("Iter")>]
  let iter fn m = fold (fun _ range elt -> fn range elt) () m
