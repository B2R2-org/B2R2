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

/// Finds where the fragments that the recovery builds on their own overlap. A
/// fragment ends where another one starts, but two may reach the same code
/// past the entries of both, which both would hold from there on. Once a
/// fragment starts there, this tells as well whether it still has to.
module internal B2R2.MiddleEnd.ControlFlowAnalysis.FragmentOverlap

open System.Collections.Generic
open System.Linq
open B2R2
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph

let private codeOf (cfg: LowUIRCFG) =
  cfg.Vertices |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)

/// Checks if any two of the given CFGs hold a block in the same range of code.
let private overlaps (cfgs: LowUIRCFG[]) =
  let ranges =
    cfgs
    |> Array.mapi (fun i cfg ->
      codeOf cfg |> Array.map (fun v -> i, v.VData.Internals.Range))
    |> Array.concat
    |> Array.sortBy (fun (_, range) -> range.Min)
  let last = Array.create cfgs.Length None
  ranges
  |> Array.exists (fun (i, range) ->
    let isHeldByOther =
      last
      |> Array.indexed
      |> Array.exists (fun (j, hi) ->
        j <> i && Option.exists (fun hi -> range.Min <= hi) hi)
    last[i] <- Some(max range.Max (Option.defaultValue 0UL last[i]))
    isHeldByOther)

/// Maps the address of each instruction that the given CFGs hold to those that
/// hold it, by their indices.
let private findHolders (cfgs: LowUIRCFG[]) =
  let holders = Dictionary<Addr, HashSet<int>>()
  cfgs
  |> Array.iteri (fun i cfg ->
    for v in codeOf cfg do
      for ins in v.VData.Internals.Instructions do
        match holders.TryGetValue ins.Address with
        | true, indices -> indices.Add i |> ignore
        | false, _ -> holders[ins.Address] <- HashSet [ i ])
  holders

/// Returns the addresses of the instructions that run right before the given
/// block in the given CFG: those that end the blocks before it, and the calls
/// that return there.
let private findPrevious (cfg: LowUIRCFG) v =
  cfg.GetPreds v
  |> Array.choose (fun (pred: IVertex<LowUIRBasicBlock>) ->
    let bbl = pred.VData.Internals
    if not bbl.IsAbstract then Some bbl.LastInstruction.Address
    else bbl.PPoint.CallSite |> Option.map _.CallSiteAddress)

/// Returns the pairs of instructions of the given CFG that run one after the
/// other, by their addresses.
let private findSteps (cfg: LowUIRCFG) =
  codeOf cfg
  |> Array.collect (fun v ->
    let addrs =
      v.VData.Internals.Instructions |> Seq.map _.Address |> Seq.toArray
    findPrevious cfg v
    |> Array.map (fun previous -> previous, addrs[0])
    |> Array.append (Array.pairwise addrs))

/// Returns where the given CFGs, each of a fragment, start to overlap, in
/// order: the first instruction that a step from code of one takes it into
/// code that another one holds, too, but that did not hold the code before the
/// step. The code from there on is in both of them, up to where they meet a
/// third.
let findStarts (cfgs: LowUIRCFG[]) =
  if not (overlaps cfgs) then
    [||]
  else
    let holders = findHolders cfgs
    let holdersOf addr =
      match holders.TryGetValue addr with
      | true, indices -> indices
      | false, _ -> HashSet()
    cfgs
    |> Array.collect findSteps
    |> Array.filter (fun (previous, addr) ->
      not ((holdersOf addr).IsSubsetOf(holdersOf previous)))
    |> Array.map snd
    |> Array.distinct
    |> Array.sort

/// Maps each of the given fragments to the needed ones that hold its code if
/// only those are there: such a one goes on into the code past its entry, as
/// the given callees tell, up to where another needed one starts.
let private findRoots entries (callees: ILookup<Addr, Addr>) needed =
  let roots = Dictionary<Addr, HashSet<Addr>>()
  for entry in entries do roots[entry] <- HashSet()
  let pending = Stack<struct (Addr * Addr)>()
  for root in needed do pending.Push(struct (root, root))
  while pending.Count > 0 do
    let struct (root, entry) = pending.Pop()
    if roots[entry].Add root then
      for callee in callees[entry] do
        if callee > root && not ((needed: HashSet<Addr>).Contains callee) then
          pending.Push(struct (root, callee))
        else
          ()
    else
      ()
  roots

/// Returns those of the given fragments, all within the range of one function,
/// that have to start where they do, as the callers of each among them tell,
/// and whether code around them enters it: those that code around them enters,
/// those that a needed one reaches below its entry, where it holds no code, and
/// those where needed ones meet. A needed one holds the code of the others on
/// its own, however they lead to each other.
let findNeeded (entries: Addr[]) (callersOf: Addr -> Addr[]) isEntered =
  let needed = entries |> Array.filter isEntered |> HashSet
  let ways =
    entries
    |> Array.collect (fun entry ->
      callersOf entry |> Array.map (fun caller -> struct (caller, entry)))
  let callees =
    ways.ToLookup((fun struct (caller, _) -> caller), fun struct (_, e) -> e)
  let mutable isGrowing = needed.Count > 0
  while isGrowing do
    let roots = findRoots entries callees needed
    let startsAnew struct (caller, entry) =
      let before = roots[caller]
      before.Count > 0
      && (Seq.exists (fun root -> entry < root) before
          || not (roots[entry].IsSubsetOf before))
    let count = needed.Count
    for struct (_, entry) in Array.filter startsAnew ways do
      needed.Add entry |> ignore
    isGrowing <- needed.Count > count
  needed
