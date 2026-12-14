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

open B2R2

/// <summary>
/// Represents a persistent interval tree that maps address ranges to values.
/// It is an AVL tree whose nodes also keep the largest upper bound found in
/// their subtree, so that an overlap query skips every subtree ending below
/// the queried range. Ranges are ordered by their lower bound, and of two
/// ranges sharing it the wider comes first, so a range always precedes the
/// ranges nested inside it. Unlike FingerTree, the type is regular: every
/// subtree has the type of the tree itself, which lets Native AOT compile it
/// for any depth.
/// </summary>
type internal AddrIntervalTree<'V> =
  | Leaf
  | Node of left: AddrIntervalTree<'V>
          * range: AddrRange
          * value: 'V
          * right: AddrIntervalTree<'V>
          * height: int
          * count: int
          * maxHigh: Addr

/// <summary>
/// Implements the operations on AddrIntervalTree. They are static members of
/// a generic class rather than functions of a module, since ReadyToRun
/// precompiles the former but not a module function generic over a reference
/// type.
/// </summary>
and internal AddrIntervalTreeOps<'V> private() =
  static let compareRanges (a: AddrRange) (b: AddrRange) =
    if a.Min < b.Min then -1
    elif a.Min > b.Min then 1
    elif a.Max > b.Max then -1
    elif a.Max < b.Max then 1
    else 0

  static let height tree =
    match tree with
    | Leaf -> 0
    | Node(height = h) -> h

  static let count tree =
    match tree with
    | Leaf -> 0
    | Node(count = c) -> c

  static let maxHigh tree =
    match tree with
    | Leaf -> 0UL
    | Node(maxHigh = m) -> m

  static let create l (range: AddrRange) v r =
    let h = 1 + max (height l) (height r)
    let c = count l + count r + 1
    let m = max range.Max (max (maxHigh l) (maxHigh r))
    Node(l, range, v, r, h, c, m)

  /// Rotates a left subtree that grew two levels taller than its sibling.
  static let rotateRight l range v r =
    match l with
    | Node(ll, lk, lv, lr, _, _, _) when height ll >= height lr ->
      create ll lk lv (create lr range v r)
    | Node(ll, lk, lv, Node(lrl, lrk, lrv, lrr, _, _, _), _, _, _) ->
      create (create ll lk lv lrl) lrk lrv (create lrr range v r)
    | _ ->
      Terminator.impossible ()

  /// Rotates a right subtree that grew two levels taller than its sibling.
  static let rotateLeft l range v r =
    match r with
    | Node(rl, rk, rv, rr, _, _, _) when height rr >= height rl ->
      create (create l range v rl) rk rv rr
    | Node(Node(rll, rlk, rlv, rlr, _, _, _), rk, rv, rr, _, _, _) ->
      create (create l range v rll) rlk rlv (create rlr rk rv rr)
    | _ ->
      Terminator.impossible ()

  static let balance l range v r =
    let hl = height l
    let hr = height r
    if hl > hr + 1 then rotateRight l range v r
    elif hr > hl + 1 then rotateLeft l range v r
    else create l range v r

  /// Inserts the range, or replaces its value when the tree already holds
  /// the range and isReplace is set.
  static let rec insert (range: AddrRange) v isReplace tree =
    match tree with
    | Leaf ->
      create Leaf range v Leaf
    | Node(l, k, kv, r, _, _, _) ->
      let c = compareRanges range k
      if c < 0 then balance (insert range v isReplace l) k kv r
      elif c > 0 then balance l k kv (insert range v isReplace r)
      elif isReplace then create l k v r
      else raise InvalidAddrRangeException

  static let rec replace (range: AddrRange) v tree =
    match tree with
    | Leaf ->
      raise InvalidAddrRangeException
    | Node(l, k, kv, r, _, _, _) ->
      let c = compareRanges range k
      if c < 0 then create (replace range v l) k kv r
      elif c > 0 then create l k kv (replace range v r)
      else create l k v r

  static let rec removeMin tree =
    match tree with
    | Leaf ->
      Terminator.impossible ()
    | Node(Leaf, k, v, r, _, _, _) ->
      struct (k, v, r)
    | Node(l, k, v, r, _, _, _) ->
      let struct (minK, minV, rest) = removeMin l
      struct (minK, minV, balance rest k v r)

  /// Joins the two subtrees of a removed node, which differ in height by one
  /// at most.
  static let join l r =
    match l, r with
    | Leaf, _ ->
      r
    | _, Leaf ->
      l
    | _ ->
      let struct (k, v, rest) = removeMin r
      balance l k v rest

  static let rec remove (range: AddrRange) tree =
    match tree with
    | Leaf ->
      raise InvalidAddrRangeException
    | Node(l, k, v, r, _, _, _) ->
      let c = compareRanges range k
      if c < 0 then balance (remove range l) k v r
      elif c > 0 then balance l k v (remove range r)
      else join l r

  static let rec tryFind (range: AddrRange) tree =
    match tree with
    | Leaf ->
      None
    | Node(l, k, v, r, _, _, _) ->
      let c = compareRanges range k
      if c < 0 then tryFind range l
      elif c > 0 then tryFind range r
      else Some v

  static let rec overlaps (lo: Addr) (hi: Addr) tree =
    match tree with
    | Leaf ->
      false
    | Node(l, k, _, r, _, _, m) ->
      if m < lo then false
      elif k.Min <= hi && k.Max >= lo then true
      elif overlaps lo hi l then true
      elif k.Min > hi then false
      else overlaps lo hi r

  /// Keep the best node so far, using Leaf for no match. Visiting ranges
  /// in tree order lets the earlier start win ties without a second pass.
  static let rec narrowest (addr: Addr) tree best =
    match tree with
    | Leaf ->
      best
    | Node(l, k, _, r, _, _, m) ->
      if m < addr then
        best
      elif k.Min > addr then
        narrowest addr l best
      else
        let best = narrowest addr l best
        let best =
          match best with
          | _ when k.Max < addr -> best
          | Node(range = w) when w.Max - w.Min <= k.Max - k.Min -> best
          | _ -> tree
        narrowest addr r best

  /// Collects the entries overlapping [lo, hi] in front of acc, in order.
  /// Visiting the right subtree first lets each entry be consed in place.
  static let rec collect (lo: Addr) (hi: Addr) tree acc =
    match tree with
    | Leaf ->
      acc
    | Node(l, k, v, r, _, _, m) ->
      if m < lo then
        acc
      else
        let acc = if k.Min > hi then acc else collect lo hi r acc
        let acc = if k.Min <= hi && k.Max >= lo then (k, v) :: acc else acc
        collect lo hi l acc

  static let rec collectByMin (addr: Addr) tree acc =
    match tree with
    | Leaf ->
      acc
    | Node(l, k, v, r, _, _, _) ->
      if k.Min < addr then collectByMin addr r acc
      elif k.Min > addr then collectByMin addr l acc
      else collectByMin addr l ((k, v) :: collectByMin addr r acc)

  static let rec fold fn acc tree =
    match tree with
    | Leaf ->
      acc
    | Node(l, k, v, r, _, _, _) ->
      let acc = fold fn acc l
      fold fn (fn acc k v) r

  static let rec build (entries: (AddrRange * 'V)[]) lo hi =
    if lo > hi then
      Leaf
    else
      let mid = lo + (hi - lo) / 2
      let k, v = entries[mid]
      create (build entries lo (mid - 1)) k v (build entries (mid + 1) hi)

  static let hasDuplicate (entries: (AddrRange * 'V)[]) =
    Array.pairwise entries
    |> Array.exists (fun ((a, _), (b, _)) -> compareRanges a b = 0)

  /// Returns an empty tree.
  static member Empty: AddrIntervalTree<'V> = Leaf

  /// Counts the entries of the tree in constant time.
  static member Count(tree: AddrIntervalTree<'V>) = count tree

  /// Adds a mapping from the range, raising InvalidAddrRangeException when the
  /// tree already holds the exact range.
  static member Add(range, v, tree: AddrIntervalTree<'V>) =
    insert range v false tree

  /// Adds a mapping from the range, replacing the value of the exact range
  /// when the tree already holds it.
  static member AddOrReplace(range, v, tree: AddrIntervalTree<'V>) =
    insert range v true tree

  /// Replaces the value of the exact range, raising InvalidAddrRangeException
  /// when the tree does not hold it.
  static member Replace(range, v, tree: AddrIntervalTree<'V>) =
    replace range v tree

  /// Removes the exact range, raising InvalidAddrRangeException when the tree
  /// does not hold it.
  static member Remove(range, tree: AddrIntervalTree<'V>) = remove range tree

  /// Finds the value of the exact range.
  static member TryFind(range, tree: AddrIntervalTree<'V>) = tryFind range tree

  /// Checks whether any range of the tree overlaps the given one.
  static member Overlaps(range: AddrRange, tree: AddrIntervalTree<'V>) =
    overlaps range.Min range.Max tree

  /// Finds the value of the narrowest range containing the address.
  static member TryFindNarrowest(addr, tree: AddrIntervalTree<'V>) =
    match narrowest addr tree Leaf with
    | Leaf -> None
    | Node(value = v) -> Some v

  /// Finds every entry whose range overlaps the given one, in tree order.
  static member FindAll(range: AddrRange, tree: AddrIntervalTree<'V>) =
    collect range.Min range.Max tree []

  /// Finds every entry whose range starts at the given address, in tree
  /// order.
  static member FindByMin(addr, tree: AddrIntervalTree<'V>) =
    collectByMin addr tree []

  /// Folds the entries of the tree in tree order.
  static member Fold(fn, acc, tree: AddrIntervalTree<'V>) = fold fn acc tree

  /// Builds a tree out of the given entries at once, raising
  /// InvalidAddrRangeException when two of them have the exact same range.
  static member OfSeq(entries: seq<AddrRange * 'V>) =
    let sorted =
      entries
      |> Seq.toArray
      |> Array.sortWith (fun (a, _) (b, _) -> compareRanges a b)
    if hasDuplicate sorted then raise InvalidAddrRangeException
    else build sorted 0 (sorted.Length - 1)
