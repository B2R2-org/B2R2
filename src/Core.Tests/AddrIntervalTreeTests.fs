(*
  B2R2 - the Next-Generation Reversing Platform

  Copyright (c) SoftSec Lab. @ KAIST, since 2016

  Permission is hereby granted, free of charge, to any person obtaining a copy
  of this software and associated documentation files (the "Software"), to deal
  in the Software without restriction, including without limitation the rights
  to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
  copies of the Software, and to permit persons to whom the Software is
  furnished to do so, subject to the following conditions:

  The above copyright notice and this permission notice shall be included in
  all copies or substantial portions of the Software.

  THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
  IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
  FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
  AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
  LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
  OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
  THE SOFTWARE.
*)

namespace B2R2.Core.Tests

open System
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.Collections

[<AutoOpen>]
module private AddrIntervalTreeTestHelpers =
  type Ops = AddrIntervalTreeOps<int>

  /// Creates an AddrRange spanning [lo, hi].
  let inline (--) lo hi = AddrRange.create lo hi

  /// Keys the model so that it iterates in the order of the tree: by lower
  /// bound, and the wider of two ranges sharing it first.
  let keyOf (r: AddrRange) = r.Min, UInt64.MaxValue - r.Max

  let toList tree =
    Ops.Fold((fun acc k v -> (k, v) :: acc), [], tree) |> List.rev

  let addAll ranges =
    List.fold (fun tree r -> Ops.Add(r, 0, tree)) Ops.Empty ranges

  /// Checks the AVL balance and the fields each node caches, and returns the
  /// height, the count, and the largest upper bound of the tree.
  let rec checkNode tree =
    match tree with
    | Leaf ->
      struct (0, 0, 0UL)
    | Node(l, k, _, r, h, c, m) ->
      let struct (hl, cl, ml) = checkNode l
      let struct (hr, cr, mr) = checkNode r
      Assert.AreEqual<bool>(true, abs (hl - hr) <= 1)
      Assert.AreEqual<int>(1 + max hl hr, h)
      Assert.AreEqual<int>(cl + cr + 1, c)
      Assert.AreEqual<Addr>(max k.Max (max ml mr), m)
      struct (h, c, m)

  let apply op r i tree =
    match op with
    | 0 -> Ops.Add(r, i, tree)
    | 1 -> Ops.AddOrReplace(r, i, tree)
    | 2 -> Ops.Replace(r, i, tree)
    | _ -> Ops.Remove(r, tree)

  /// Tells whether the tree must reject the operation: adding a range it
  /// holds, or replacing or removing one it does not.
  let isRejected op exists =
    match op with
    | 0 -> exists
    | 1 -> false
    | _ -> not exists

  let applyToModel op r i model =
    if op = 3 then Map.remove (keyOf r) model
    else Map.add (keyOf r) (r, i) model

  /// Applies one random operation to both the tree and the model.
  let step (rnd: Random) (tree, model) i =
    let lo = uint64 (rnd.Next 64)
    let r = lo -- (lo + uint64 (rnd.Next 8))
    let op = rnd.Next 4
    if isRejected op (Map.containsKey (keyOf r) model) then
      Assert.Throws<InvalidAddrRangeException>(fun () ->
        apply op r i tree |> ignore)
      |> ignore
      tree, model
    else
      apply op r i tree, applyToModel op r i model

  let overlapsWith (q: AddrRange) (r: AddrRange, _) =
    r.Min <= q.Max && r.Max >= q.Min

  /// Compares the tree with the model, including a random overlap query and
  /// a query by lower bound.
  let check (rnd: Random) (tree, model: Map<_, AddrRange * int>) =
    let entries = List.ofSeq model.Values
    checkNode tree |> ignore
    Assert.AreEqual<(AddrRange * int) list>(entries, toList tree)
    Assert.AreEqual<int>(model.Count, Ops.Count tree)
    let lo = uint64 (rnd.Next 72)
    let q = lo -- (lo + uint64 (rnd.Next 4))
    let found = List.filter (overlapsWith q) entries
    Assert.AreEqual<(AddrRange * int) list>(found, Ops.FindAll(q, tree))
    Assert.AreEqual<bool>(not found.IsEmpty, Ops.Overlaps(q, tree))
    let byMin = List.filter (fun (r: AddrRange, _) -> r.Min = lo) entries
    Assert.AreEqual<(AddrRange * int) list>(byMin, Ops.FindByMin(lo, tree))

[<TestClass>]
type AddrIntervalTreeTests() =

  [<TestMethod>]
  member _.``Wider Range Comes First Among Equal Starts``() =
    let tree =
      addAll
        [ 0x10UL -- 0x20UL
          0x10UL -- 0x30UL
          0x10UL -- 0x18UL
          0x8UL -- 0x40UL ]
    let expected =
      [ 0x8UL -- 0x40UL
        0x10UL -- 0x30UL
        0x10UL -- 0x20UL
        0x10UL -- 0x18UL ]
    Assert.AreEqual<AddrRange list>(expected, toList tree |> List.map fst)

  [<TestMethod>]
  member _.``Random Operations Match A Sorted Model``() =
    let rnd = Random 42
    let mutable state = Ops.Empty, Map.empty
    for i in 1 .. 3000 do
      state <- step rnd state i
      check rnd state

  [<TestMethod>]
  member _.``OfSeq Matches Repeated Adds``() =
    let ranges =
      [ 0x300UL -- 0x3FFUL
        0x100UL -- 0x200UL
        0x50UL -- 0x300UL
        0x100UL -- 0x150UL
        0x120UL -- 0x130UL ]
    let built = Ops.OfSeq(List.map (fun r -> r, 0) ranges)
    let added = addAll ranges
    checkNode built |> ignore
    Assert.AreEqual<(AddrRange * int) list>(toList added, toList built)
    Assert.Throws<InvalidAddrRangeException>(fun () ->
      Ops.OfSeq([ 0x1UL -- 0x2UL, 0; 0x1UL -- 0x2UL, 1 ]) |> ignore)
    |> ignore

  [<TestMethod>]
  member _.``Sequential Adds Stay Balanced``() =
    let n = 100000
    let tree =
      Seq.init n (fun i -> uint64 i * 0x10UL -- (uint64 i * 0x10UL + 0xFUL))
      |> Seq.fold (fun tree r -> Ops.Add(r, 0, tree)) Ops.Empty
    let last = uint64 n * 0x10UL - 1UL
    let struct (h, c, m) = checkNode tree
    Assert.AreEqual<int>(n, c)
    Assert.AreEqual<Addr>(last, m)
    Assert.AreEqual<bool>(true, h <= 24)
    Assert.AreEqual<bool>(true, Ops.Overlaps(0x5UL -- 0x5UL, tree))
    let beyond = last + 1UL -- UInt64.MaxValue
    Assert.AreEqual<bool>(false, Ops.Overlaps(beyond, tree))
