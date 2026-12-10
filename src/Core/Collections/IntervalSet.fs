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
/// Represents an interval-tree-based set, which stores intervals (<see
/// cref='T:B2R2.AddrRange'/>) that can overlap unlike NoOverlapIntervalMap.
/// The intervals are ordered by their lower bound, and of two intervals
/// sharing it the wider comes first.
/// </summary>
type IntervalSet =
  private
    IntervalSet of AddrIntervalTree<unit>

/// Provides functions for creating or manipulating interval sets.
[<RequireQualifiedAccess>]
module IntervalSet =

  type private Ops = AddrIntervalTreeOps<unit>

  /// Empty interval tree.
  [<CompiledName("Empty")>]
  let empty: IntervalSet = IntervalSet Ops.Empty

  /// Checks if the given interval tree is empty.
  [<CompiledName("IsEmpty")>]
  let isEmpty (IntervalSet s) = Ops.Count s = 0

  /// Returns the number of intervals in the interval set.
  [<CompiledName("Count")>]
  let count (IntervalSet s) = Ops.Count s

  /// Adds an interval to the interval set. Overlapping intervals are allowed,
  /// but an exact duplicate range is not.
  [<CompiledName("Add")>]
  let add (i: AddrRange) (IntervalSet s) = IntervalSet(Ops.Add(i, (), s))

  /// Builds an interval set out of the given intervals at once, rather than
  /// adding them one by one. An exact duplicate range is not allowed, as in
  /// add.
  [<CompiledName("OfSeq")>]
  let ofSeq (intervals: seq<AddrRange>) =
    intervals
    |> Seq.map (fun i -> i, ())
    |> Ops.OfSeq
    |> IntervalSet

  /// Checks whether the given address interval overlaps with any of the
  /// intervals in the interval set.
  [<CompiledName("OverlapsRange")>]
  let overlapsRange (range: AddrRange) (IntervalSet s) = Ops.Overlaps(range, s)

  /// Finds all intervals that overlap with the given range. The returned list
  /// follows the order of the set.
  [<CompiledName("FindAll")>]
  let findAll (range: AddrRange) (IntervalSet s) =
    Ops.FindAll(range, s) |> List.map fst

  /// Finds the interval that overlaps with the given range only when there is
  /// exactly one such interval.
  [<CompiledName("TryFindOverlappingOne")>]
  let tryFindOverlappingOne range s =
    findAll range s
    |> function
      | [ v ] -> Some v
      | _ -> None

  /// Finds the interval that overlaps with the given range when there is
  /// exactly one such interval; raises KeyNotFoundException otherwise.
  [<CompiledName("FindOverlappingOne")>]
  let findOverlappingOne range s =
    match tryFindOverlappingOne range s with
    | Some v -> v
    | None -> raise (KeyNotFoundException())

  /// Finds the interval that contains the given address only when there is
  /// exactly one such interval.
  [<CompiledName("TryFindOverlappingOneByAddr")>]
  let tryFindOverlappingOneByAddr addr s =
    tryFindOverlappingOne (AddrRange.singleton addr) s

  /// Finds the interval that contains the given address when there is exactly
  /// one such interval; raises KeyNotFoundException otherwise.
  [<CompiledName("FindOverlappingOneByAddr")>]
  let findOverlappingOneByAddr addr s =
    match tryFindOverlappingOneByAddr addr s with
    | Some v -> v
    | None -> raise (KeyNotFoundException())

  /// Finds the interval whose low bound (Min) equals the given address only
  /// when there is exactly one such interval.
  [<CompiledName("TryFindExactlyOneByMin")>]
  let tryFindExactlyOneByMin (addr: Addr) (IntervalSet s) =
    match Ops.FindByMin(addr, s) with
    | [ i, () ] -> Some i
    | _ -> None

  /// Finds the interval whose low bound (Min) equals the given address when
  /// there is exactly one such interval; raises KeyNotFoundException otherwise.
  [<CompiledName("FindExactlyOneByMin")>]
  let findExactlyOneByMin addr s =
    match tryFindExactlyOneByMin addr s with
    | Some v -> v
    | None -> raise (KeyNotFoundException())

  /// Checks whether the given address exists in the interval set.
  [<CompiledName("ContainsAddr")>]
  let containsAddr addr s = overlapsRange (AddrRange.singleton addr) s

  /// Checks whether the exact interval exists in the interval set.
  [<CompiledName("ContainsRange")>]
  let containsRange (i: AddrRange) (IntervalSet s) =
    Ops.TryFind(i, s) |> Option.isSome

  /// Removes the interval that exactly matches the given range. Raises
  /// InvalidAddrRangeException if there is no such interval.
  [<CompiledName("Remove")>]
  let remove (range: AddrRange) (IntervalSet s) =
    IntervalSet(Ops.Remove(range, s))

  /// Folds the elements in the interval set.
  [<CompiledName("Fold")>]
  let fold fn acc (IntervalSet s) =
    Ops.Fold((fun acc i () -> fn acc i), acc, s)

  /// Iterates the elements in the interval set.
  [<CompiledName("Iter")>]
  let iter fn s = fold (fun _ elt -> fn elt) () s
