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

/// Provides which functions lie wholly within another one, which no function
/// does: such a one is a part that a compiler split off the other, which only a
/// jump table of the other leads to, so that nothing told so before the code of
/// the other was built.
module internal B2R2.MiddleEnd.ControlFlowAnalysis.FunctionContainment

open System
open System.Collections.Generic
open B2R2

let private blockStartsOf (fn: Function) =
  fn.CFG.Vertices
  |> Array.choose (fun v ->
    let bbl = v.VData.Internals
    if bbl.IsAbstract then None else Some bbl.PPoint)

/// Checks if every block of the second function is one of the first, but not
/// the other way around, as the entry of the first is none of the second. A
/// function enters its part by a jump, so both have the same blocks there,
/// while code that merely runs on over a function, such as data taken for code,
/// has no block that starts where the function does.
let private holds (outer: Function) inner =
  let outerStarts = blockStartsOf outer |> HashSet
  let innerStarts = blockStartsOf inner
  innerStarts.Length > 0
  && Array.forall outerStarts.Contains innerStarts
  && not (Array.contains (ProgramPoint(outer.EntryPoint, 0)) innerStarts)

/// Finds the functions, given in the order of their entries, that start within
/// a fragment of the given one, which is where a function holds code out of
/// its range.
let private findStartingWithin (fns: Function[]) (entries: Addr[]) outer =
  let found = List<Function>()
  for range in (outer: Function).Fragments do
    let i = Array.BinarySearch(entries, range.Min)
    let mutable i = if i < 0 then ~~~i else i
    while i < fns.Length && entries[i] <= range.Max do
      if entries[i] <> outer.EntryPoint then found.Add fns[i] else ()
      i <- i + 1
  found

/// Drops the functions that lie wholly within another one from the given ones,
/// which are in the order of their entries.
let dropContained (fns: Function[]) =
  let entries = fns |> Array.map _.EntryPoint
  let contained = HashSet<Addr>()
  for outer in fns do
    for inner in findStartingWithin fns entries outer do
      if holds outer inner then contained.Add inner.EntryPoint |> ignore
      else ()
  if contained.Count = 0 then fns
  else fns |> Array.filter (fun fn -> not (contained.Contains fn.EntryPoint))
