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
open B2R2.FrontEnd
open B2R2.FrontEnd.BinFile
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph

/// Represents addresses that a part of a function takes up: a block, along with
/// the delay slot of its last instruction, which runs with it, or a jump table,
/// which has no vertex.
[<Struct>]
type private CodeRange =
  { Range: AddrRange
    Vertex: IVertex<LowUIRBasicBlock> | null }
with
  override this.ToString() = this.Range.ToString()

[<AutoOpen>]
module private GapSearch =
  let ofBlock (v: IVertex<LowUIRBasicBlock>) =
    let last = v.VData.Internals.LastInstruction
    let lastAddr = last.Address + uint64 last.Extent - 1UL
    { Range = AddrRange.create v.VData.Internals.Range.Min lastAddr
      Vertex = v }

  let overlaps (r1: AddrRange) (r2: AddrRange) =
    r1.Min <= r2.Max && r2.Min <= r1.Max

/// Finds the gaps of a function: code within its range that neither a block nor
/// a jump table of the function takes up. A function may have thousands of
/// gaps, and as many blocks, while gap analysis builds the code of one gap
/// after another. So this keeps what takes up the code in the order of its
/// addresses, taking in and dropping each block as the CFG does, rather than
/// sort all of them at every gap.
type internal GapSearch(hdl: BinHandle, entryPoint: Addr, factory: BBLFactory) =
  let ranges = List<CodeRange>()

  /// The jump tables among the ranges.
  let mutable tables: AddrRange list = []

  /// Whether the ranges are what sorting them anew would give, as long as the
  /// jump tables stay the same.
  let mutable isCurrent = false

  /// How many addresses the longest of the ranges that there have been takes.
  let mutable longest = 0UL

  /// Where the gaps start that the factory has scanned already.
  let scanned = HashSet<Addr>()

  /// Finds the first range that starts at the given address or past it.
  let findFrom (addr: Addr) =
    let mutable lo = 0
    let mutable hi = ranges.Count
    while lo < hi do
      let mid = (lo + hi) / 2
      if ranges[mid].Range.Min < addr then lo <- mid + 1 else hi <- mid
    lo

  let startsAt i addr = i < ranges.Count && ranges[i].Range.Min = addr

  /// Gets the addresses that the given jump tables take up from the entry up to
  /// the given end, within the section that the function starts in: data that
  /// its code reads rather than a gap, as a compiler may keep a table among
  /// the code, as MSVC does.
  let findTables (jmptbls: IReadOnlyDictionary<Addr, JmpTableInfo>) fnEnd =
    let lastAddr =
      match BinFileOps.tryFindSectionByAddr hdl.File entryPoint with
      | Ok sec -> min fnEnd (sec.Address + sec.Size - 1UL)
      | Error _ -> fnEnd
    jmptbls.Values
    |> Seq.filter (fun t ->
      t.NumEntries > 0
      && entryPoint <= t.TableAddress
      && t.TableAddress <= lastAddr)
    |> Seq.map (fun t ->
      let size = uint64 (t.NumEntries * t.EntrySize)
      AddrRange.create t.TableAddress (t.TableAddress + size - 1UL))
    |> Seq.toList

  /// Sorts what takes up the code anew: every block, and the tables where no
  /// block lies. Blocks that start at the same address, as those that one
  /// instruction makes do, come in the reverse order of their vertices.
  let sort (cfg: LowUIRCFG) allTables =
    let blocks =
      cfg.Vertices
      |> Array.fold (fun acc v ->
        if v.VData.Internals.IsAbstract then acc else ofBlock v :: acc) []
    let isClear table =
      blocks |> List.forall (fun blk -> not (overlaps blk.Range table))
    let clear = allTables |> List.filter isClear
    let ofTable table = { Range = table; Vertex = null }
    let sorted =
      blocks @ List.map ofTable clear |> List.sortBy (fun r -> r.Range.Min)
    struct (sorted, clear)

  /// Sorts what takes up the code anew if the ranges are not current, given
  /// every jump table. They stay current from then on, unless a block lies
  /// where a table does, which is a range only once no block does.
  let update cfg allTables =
    if isCurrent && tables = allTables then
      ()
    else
      let struct (sorted, clear) = sort cfg allTables
      ranges.Clear()
      ranges.AddRange sorted
      longest <- sorted |> List.fold (fun n r -> max n r.Range.Count) 0UL
      tables <- clear
      isCurrent <- (List.length clear = List.length allTables)

  /// Checks if code lies in the gap from the first to the second of the given
  /// addresses: a block that starts the gap parses, and ends within it.
  let holdsCode scan gapStart gapEnd =
    let isScanned =
      scanned.Contains gapStart
      || (scan gapStart && scanned.Add gapStart)
    isScanned
    && (let bbl = factory.Find(ProgramPoint(gapStart, 0))
        bbl.Internals.Range.Max <= gapEnd)

  /// Finds the blocks that take up the given address, going back over the
  /// ranges that are long enough to reach it.
  let findBlocksAt addr =
    let found = List<IVertex<LowUIRBasicBlock>>()
    let mutable i = findFrom (addr + 1UL) - 1
    while i >= 0 && ranges[i].Range.Min + longest > addr do
      match ranges[i].Vertex with
      | null -> ()
      | v -> if ranges[i].Range.IsIncluding addr then found.Add v else ()
      i <- i - 1
    found

  /// Takes in a block that the CFG has taken in.
  member _.Add(v: IVertex<LowUIRBasicBlock>) =
    if isCurrent then
      let added = ofBlock v
      let i = findFrom added.Range.Min
      if startsAt i added.Range.Min
         || tables |> List.exists (overlaps added.Range) then
        isCurrent <- false
      else
        ranges.Insert(i, added)
        longest <- max longest added.Range.Count
    else
      ()

  /// Drops a block that the CFG drops.
  member _.Remove(v: IVertex<LowUIRBasicBlock>) =
    if isCurrent then
      let start = v.VData.Internals.Range.Min
      let i = findFrom start
      if startsAt i start && not (startsAt (i + 1) start) then ranges.RemoveAt i
      else isCurrent <- false
    else
      ()

  /// Finds every gap between the entry of the function and the given one of the
  /// next function, in the order of their addresses, given the CFG and the
  /// jump tables of the function, and how to scan the code at an address, which
  /// tells whether all of it parses. A fragment may have blocks past that end,
  /// where the next fragment starts, but no gaps, as other fragments may hold
  /// the code there. Code between two blocks of a function is its own instead,
  /// even past a fragment, which may start where a far part of the function
  /// jumps back into it.
  member _.FindGaps(cfg, jmptbls, nextFnAddr, isFragment, scan) =
    let fnEnd = nextFnAddr - 1UL
    let limit = if isFragment then nextFnAddr else System.UInt64.MaxValue
    let allTables = findTables jmptbls fnEnd
    update cfg allTables
#if DEBUG
    let struct (sorted, _) = sort cfg allTables
    assert (List.map _.Range sorted = [ for r in ranges -> r.Range ])
#endif
    let gaps = List<AddrRange>()
    let check gapStart gapEnd =
      if holdsCode scan gapStart gapEnd then
        gaps.Add(AddrRange.create gapStart gapEnd)
      else
        ()
    let mutable addr = entryPoint
    for r in ranges do
      let gapEnd = min r.Range.Min limit
      if addr < gapEnd then check addr (gapEnd - 1UL) else ()
      addr <- max addr (r.Range.Max + 1UL)
    if addr < fnEnd then check addr fnEnd else ()
    gaps.ToArray()

  /// Finds the block that the gap at the given address starts right past, if
  /// a block rather than a jump table does: the one that takes up the address
  /// before the gap, delay slot and all.
  member _.TryFindBlockBefore(cfg: LowUIRCFG, gapAddr: Addr) =
    let addr = gapAddr - 1UL
    let blocks = if isCurrent then findBlocksAt addr else List()
    if isCurrent && blocks.Count < 2 then
      Seq.tryHead blocks
    else
      cfg.Vertices
      |> Array.tryFind (fun v ->
        not v.VData.Internals.IsAbstract
        && (ofBlock v).Range.IsIncluding addr)
