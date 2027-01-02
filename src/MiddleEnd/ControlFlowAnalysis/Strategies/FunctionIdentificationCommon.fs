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

namespace B2R2.MiddleEnd.ControlFlowAnalysis.Strategies

open System.Collections.Generic
open System.Runtime.CompilerServices
open B2R2
open B2R2.BinIR
open B2R2.BinIR.LowUIR
open B2R2.FrontEnd.BinFile
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis

/// Provides what the function identifications of binaries without call frame
/// information for every function read, whatever the architecture: where code
/// lies, what the loader writes, and where the functions that the recovery
/// has built jump to others.
module internal FunctionIdentificationCommon =
  /// Returns the values that the loader writes where it relocates the binary.
  let relocatedValues (file: IBinFile) =
    match file.Relocations with
    | Some relocs ->
      relocs.Relocations
      |> Seq.choose (fun reloc ->
        relocs.TryComputeRelocationValue reloc.Address |> Result.toOption)
    | None ->
      Seq.empty

  /// Splits the given pointers, each with where it lies, in order, into runs of
  /// those that lie next to each other, given the size of one.
  let splitIntoRuns pointerSize (pointers: (Addr * Addr)[]) =
    let runs = List<List<Addr>>()
    let mutable lastSlot = None
    for slot, v in pointers do
      match lastSlot with
      | Some last when slot = last + pointerSize -> runs[runs.Count - 1].Add v
      | _ -> runs.Add(List [ v ])
      lastSlot <- Some slot
    runs

  /// Tells whether the section holds code that a function may start in: it is
  /// executable, and it does not link the binary to others, as a PLT does,
  /// which serves imports.
  let private isCodeSection (s: BinSection) =
    s.Permission.HasFlag Permission.Executable
    && s.Kind <> DynamicLinkageSection
    && s.Size > 0UL

  /// Lists the address ranges of the sections that hold code that a function
  /// may start in, or of the executable segments of a file without sections,
  /// such as a raw image.
  let findCodeRanges (file: IBinFile) =
    let rangeOf (addr: Addr) size = AddrRange.create addr (addr + size - 1UL)
    let sections = BinFileOps.getSections file
    if sections.IsEmpty then
      BinFileOps.getSegments file
      |> Seq.filter (fun s -> s.Permission.HasFlag Permission.Executable)
      |> Seq.map (fun s -> rangeOf s.Address s.Size)
      |> Seq.toArray
    else
      sections
      |> Seq.filter isCodeSection
      |> Seq.map (fun s -> rangeOf s.Address s.Size)
      |> Seq.toArray

  /// Returns where the executable sections start, which no code runs into from
  /// above.
  let findSectionStarts (file: IBinFile) =
    BinFileOps.getSections file
    |> Seq.filter (fun s -> s.Permission.HasFlag Permission.Executable)
    |> Seq.map (fun s -> s.Address)
    |> Set.ofSeq

  /// Returns, for each of the given entries in order, the entry of the next
  /// one past it that bounds it, as the given flags tell which do not.
  let private findNextBoundingEntries (entries: Addr[]) (isPassed: bool[]) =
    let nexts = Array.zeroCreate entries.Length
    let mutable next = System.UInt64.MaxValue
    for i = entries.Length - 1 downto 0 do
      nexts[i] <- next
      if isPassed[i] then () else next <- entries[i]
    nexts

  /// Pairs each of the given functions, in the order of their entries, with
  /// the entry of the next one that the given check does not pass over, in
  /// struct tuples, as each round of identification pairs all of the functions
  /// anew. The functions are read in parallel, as reading those of a large
  /// binary one after another takes long, as they lie all over the heap.
  let private withNextEntriesBut isPassed (fns: Function[]) =
    let entries = fns |> ParallelArray.map (fun fn -> fn.EntryPoint)
    let sorted = Array.copy fns
    System.Array.Sort(entries, sorted)
    let nexts =
      sorted |> ParallelArray.map isPassed |> findNextBoundingEntries entries
    sorted |> ParallelArray.mapi (fun i fn -> struct (fn, nexts[i]))

  /// Pairs each of the given functions, in the order of their entries, with
  /// the entry of the next one that is no fragment, as no function starts at
  /// a fragment.
  let withNextEntries fns = withNextEntriesBut _.IsFragment fns

  /// Pairs each of the given functions, in the order of their entries, with
  /// the entry of the next one that is proved to be a function, as what lies
  /// past a function may prove a presumed one there.
  let withNextProvenEntries fns = withNextEntriesBut _.IsUnproven fns

  /// Returns where the direct jump that ends the vertex goes, if it ends with
  /// one.
  let private tryDirectJumpTarget (v: IVertex<LowUIRBasicBlock>) =
    match v.VData.Exit with
    | JumpsTo target -> Some target
    | _ -> None

  /// Finds the direct jumps of the function that leave the span from its entry
  /// up to the given next entry, from within the span, each as the vertex
  /// that it ends and where it goes. Only a jump to another function leaves,
  /// as a compiler that emits no call frame information for a function keeps
  /// it in one piece, while code that the function has taken in past the
  /// span, as a call that never returns may run it into the next function,
  /// tells nothing.
  let private findLeavingJumps (fn: Function, next) =
    let isWithin addr = fn.EntryPoint <= addr && addr < next
    fn.CFG.Vertices
    |> Array.filter (fun v ->
      let blk = v.VData.Internals
      not blk.IsAbstract && isWithin blk.LastInstruction.Address)
    |> Array.choose (fun v ->
      match tryDirectJumpTarget v with
      | Some target when not (isWithin target) -> Some(v, target)
      | _ -> None)

  /// Collects what the blocks cover that the function reaches from its roots
  /// without leaving it through the given vertices, as it takes in the code
  /// of a function that it jumps to before the recovery knows of that one.
  let private collectHomeRanges (fn: Function) (exits: HashSet<_>) =
    let cfg = fn.CFG
    let visited = HashSet<IVertex<LowUIRBasicBlock>>()
    let work = Queue<IVertex<LowUIRBasicBlock>>(cfg.Roots)
    let ranges = List<AddrRange>()
    while work.Count > 0 do
      let v = work.Dequeue()
      let blk = v.VData.Internals
      if visited.Add v then
        if blk.IsAbstract then () else ranges.Add blk.Range
        if exits.Contains v then ()
        else for succ in cfg.GetSuccs v do work.Enqueue succ
      else
        ()
    ranges.ToArray()

  /// Returns what reading the given CFG gives, which the given table keeps with
  /// the counts of its vertices and edges, so that a function is read anew only
  /// once it has changed, while most stay the same from round to round of
  /// identification. The counts are compared one by one, so that a function
  /// that stays the same costs no allocation.
  let readCFGOnce (table: ConditionalWeakTable<_, _>) read (cfg: LowUIRCFG) =
    match table.TryGetValue cfg with
    | true, (vertexCount, edgeCount, value)
      when vertexCount = cfg.VertexCount && edgeCount = cfg.EdgeCount ->
      value
    | _ ->
      let value = read cfg
      table.AddOrUpdate(cfg, (cfg.VertexCount, cfg.EdgeCount, value))
      value

  /// Returns what reading the given function gives, which the given table
  /// keeps by its CFG, as readCFGOnce does.
  let readOnce table read (fn: Function) =
    readCFGOnce table (fun _ -> read fn) fn.CFG

  /// Returns what reading the given function up to the given next entry
  /// gives, which the given table keeps by its CFG, with the counts of its
  /// vertices and edges and the next entry, so that a function is read anew
  /// only once it or the next entry has changed. Those are compared one by
  /// one, so that a function that stays the same costs no allocation.
  let readOnceUpTo table read (struct (fn: Function, next: Addr)) =
    let cfg = fn.CFG
    match (table: ConditionalWeakTable<LowUIRCFG, _>).TryGetValue cfg with
    | true, (vertexCount, edgeCount, nextOfCache, value)
      when vertexCount = cfg.VertexCount
           && edgeCount = cfg.EdgeCount
           && nextOfCache = next ->
      value
    | _ ->
      let value = read (fn, next)
      table.AddOrUpdate(cfg, (cfg.VertexCount, cfg.EdgeCount, next, value))
      value

  /// Finds where the jumps that leave the given function, up to the given next
  /// entry, go, and what it covers but for what it reaches only through them.
  let private readLeaving (fn: Function, next) =
    let jumps = findLeavingJumps (fn, next)
    let home =
      collectHomeRanges fn (HashSet(Array.map fst jumps))
      |> AddrRangeUnion.ofArray
    Array.map snd jumps, home.Ranges

  /// Where the jumps that leave each recovered function go, and what it covers
  /// but for what it reaches only through them, by its CFG, with the counts of
  /// its vertices and edges and the next entry that they hold for, as finding
  /// them takes walking the whole CFG, while most functions stay the same from
  /// round to round of identification.
  let private leavingByCFG = ConditionalWeakTable<LowUIRCFG, _>()

  /// Returns where the jumps that leave the given function, up to the given
  /// next entry, go, and what it covers but for what it reaches only through
  /// them, reading the function anew only once it or the entry has changed.
  let private findLeavingOnce withNext =
    readOnceUpTo leavingByCFG readLeaving withNext

  /// Returns where jumps leave the given functions for code that none of them
  /// covers but through such jumps, as a jump into the middle of a function
  /// that the recovery has built calls no function.
  let findTailCallTargets internals =
    let leaving = withNextProvenEntries internals |> Array.map findLeavingOnce
    let home = leaving |> Array.collect snd |> AddrRangeUnion.ofArray
    leaving
    |> Array.collect fst
    |> Array.filter (fun t -> not (AddrRangeUnion.containsAddr t home))

  /// Reads what the code of the given CFG covers, merged.
  let private readCover (cfg: LowUIRCFG) =
    let covered =
      cfg.Vertices
      |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)
      |> Array.map (fun v -> v.VData.Internals.Range)
      |> AddrRangeUnion.ofArray
    covered.Ranges

  /// What the code of each recovered function covers, by its CFG, with the
  /// counts of its vertices and edges, as reading it takes every block of the
  /// function, while most functions stay the same from round to round of
  /// identification.
  let private coverByCFG = ConditionalWeakTable<LowUIRCFG, _>()

  /// Returns what the code of the given CFG covers, merged, reading it anew
  /// only once it has changed.
  let coverRangesOfCFG cfg = readCFGOnce coverByCFG readCover cfg

  /// Returns what the code that the recovery has built for the function
  /// covers, merged, reading the function anew only once it has changed.
  let coverRangesOf (fn: Function) = coverRangesOfCFG fn.CFG

  /// Tells whether the given range holds any of the given places, which are in
  /// order.
  let holdsPlaceIn (places: Addr[]) (range: AddrRange) =
    let idx = System.Array.BinarySearch(places, range.Min)
    let idx = if idx < 0 then ~~~idx else idx
    idx < places.Length && places[idx] <= range.Max

  /// Tells whether the code of the given CFG holds any of the given places,
  /// which are in order.
  let holdsAnyOf places cfg =
    coverRangesOfCFG cfg |> Array.exists (holdsPlaceIn places)

  /// Returns what the code that the recovery has built for the functions
  /// covers, reading the functions in parallel, as reading one reads only its
  /// own CFG.
  let coverOf (fns: Function[]) =
    fns |> ParallelArray.collect coverRangesOf |> AddrRangeUnion.ofArray

  /// Tells whether the code that the recovery has built for the function ends
  /// at the given address with a call that returns nowhere in it, as the
  /// recovery takes the callee never to return there.
  let endsInCallAt (fn: Function) codeEnd =
    fn.CFG.Vertices
    |> Array.exists (fun v ->
      let bbl = v.VData.Internals
      not bbl.IsAbstract
      && bbl.Range.Max + 1UL = codeEnd
      && bbl.LastInstruction.IsCall
      && fn.CFG.GetSuccs v
         |> Array.forall (fun w ->
           w.VData.Internals.IsAbstract && Array.isEmpty (fn.CFG.GetSuccs w)))
