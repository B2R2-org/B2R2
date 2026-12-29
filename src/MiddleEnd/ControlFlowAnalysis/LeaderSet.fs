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
open B2R2

/// Keep small sets of leaders contiguous. Bound the cost of inserting
/// out-of-order addresses by switching large functions to an ordered tree.
type internal LeaderSet() =
  let mutable items = ResizeArray<Addr>()
  let mutable tree: SortedSet<Addr> | null = null

  let bounds lo hi =
    let l = items.BinarySearch lo
    let h = items.BinarySearch hi
    let first = if l < 0 then ~~~l else l
    let last = if h < 0 then ~~~h - 1 else h
    struct (first, last)

  /// Creates a set of the given leaders.
  new(leaders: Addr[]) as this =
    LeaderSet()
    then for addr in Array.sort leaders do this.Add addr |> ignore

  member _.Contains addr =
    match tree with
    | null -> items.BinarySearch addr >= 0
    | set -> set.Contains addr

  member _.Add(addr: Addr) =
    match tree with
    | null ->
      let i = items.BinarySearch addr
      if i >= 0 then
        false
      elif items.Count < 1024 then
        items.Insert(~~~i, addr)
        true
      else
        let set = SortedSet<Addr>(items)
        tree <- set
        items <- ResizeArray()
        set.Add addr
    | set ->
      set.Add addr

  member _.CopyRangeTo(lo, hi, target: SortedSet<Addr>) =
    match tree with
    | null ->
      let struct (first, last) = bounds lo hi
      for i = first to last do target.Add items[i] |> ignore
    | set ->
      target.UnionWith(set.GetViewBetween(lo, hi))

  member _.TryPick(lo, hi, backwards, pick) =
    match tree with
    | null ->
      let struct (first, last) = bounds lo hi
      let mutable i = if backwards then last else first
      let step = if backwards then -1 else 1
      let mutable result = None
      while i >= first && i <= last && Option.isNone result do
        result <- pick items[i]
        i <- i + step
      result
    | set ->
      let view = set.GetViewBetween(lo, hi)
      if backwards then Seq.tryPick pick (view.Reverse())
      else Seq.tryPick pick view
