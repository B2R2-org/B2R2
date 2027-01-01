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
open B2R2.FrontEnd
open B2R2.FrontEnd.BinFile
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies.FunctionIdentificationCommon

/// Represents the function identification for m68k. It takes what the binary
/// tells, as FunctionIdentification does, and then finds the functions that
/// the data of the binary points to, as GCC emits no call frame information
/// for C code that would tell every function up front, and nothing calls a
/// function that only a pointer leads to, such as one in a table of
/// callbacks. A word of data may name code that starts no function, as a
/// number does that happens to look like a code address, so it starts one
/// only where the code shows a function starting, as M68KCode tells, which
/// the code alone tells, so that the recovery knows every such function
/// before it starts, as it bounds a table by the next function. The same goes
/// for an address that recovered code takes as a constant, as code does that
/// passes a callback or stores a function pointer, unless recovered code calls
/// through the variable that holds the pointer, and for where a recovered
/// function jumps past the next function or before its own entry, as it calls
/// another as its tail, which the identification finds in what the recovery
/// builds, along with where code resumes past a recovered function, as GCC
/// keeps each function in one piece, one after another. Where the function
/// ends with a call that the recovery takes never to return, a function
/// starts there only on a guess, as the recovery may yet find the callee to
/// return, which runs the caller on into the code there.
type M68KFunctionIdentification(hdl: BinHandle, exnInfo: ExceptionInfo) =
  let metadata = FunctionIdentification(hdl, exnInfo) :> IFunctionIdentifiable

  let file = hdl.File

  /// The address ranges of the code that a function may start in.
  let codeRanges = findCodeRanges file

  /// Tells whether the value names code of this binary that a function may
  /// start at: an even address, as every instruction of m68k starts at one,
  /// in a section of such code, where no entry of the import table lies. The
  /// loader maps more than the sections, such as the headers of the file and
  /// read-only data, along with code, so a number that names an address there
  /// names no code.
  let isCodePointer (v: uint64) =
    v % 2UL = 0UL
    && codeRanges |> Array.exists (fun r -> r.IsIncluding v)
    && not (BinFileOps.isInImportTable file v)

  /// Names the sections whose every word that names code is a pointer: those
  /// that hold nothing but pointers, and .data, whose variables code sets as
  /// it runs, where a number seldom looks like a code address, while a lone
  /// function pointer is a variable such as a hook.
  let pointerSectionNames =
    set [ ".data"
          ".fini_array"
          ".got"
          ".init_array"
          ".preinit_array" ]

  /// Names the sections that hold pointers among constants, some of which
  /// look like code addresses.
  let dataSectionNames =
    set [ ".data.rel.ro"
          ".rodata" ]

  /// Returns the words of the section that name code, each with where it
  /// lies, reading one at every halfword, as m68k aligns a pointer to two
  /// bytes.
  let readCodeWords (section: BinSection) =
    if section.Size < 4UL then
      [||]
    else
      [| section.Address .. 2UL .. section.Address + section.Size - 4UL |]
      |> Array.choose (fun addr ->
        match hdl.TryReadUInt(addr, 4) with
        | Ok v when isCodePointer v -> Some(addr, v)
        | _ -> None)

  /// The farthest that another word naming code lies from a pointer among
  /// other data, as pointers sit together, in tables and in structures.
  let [<Literal>] NeighborDistance = 32UL

  /// Tells whether another of the given slots, which are in order, lies near
  /// the one of the given index.
  let hasNeighbor (slots: Addr[]) idx =
    let slot = slots[idx]
    (idx > 0 && slot - slots[idx - 1] <= NeighborDistance)
    || (idx + 1 < slots.Length && slots[idx + 1] - slot <= NeighborDistance)

  /// Returns the code addresses that the words naming code hold: every one in
  /// a section of pointers or variables, and in a section of constants only
  /// one that another word naming code lies near, as a number that happens to
  /// look like a code address sits among numbers.
  let keepPointers (words: (string * Addr * uint64)[]) =
    let slots = words |> Array.map (fun (_, slot, _) -> slot)
    words
    |> Array.indexed
    |> Array.choose (fun (idx, (name, _, v)) ->
      if pointerSectionNames.Contains name || hasNeighbor slots idx then Some v
      else None)

  /// Returns the code addresses that the data sections of the binary hold as
  /// they are.
  let storedValues () =
    BinFileOps.getSections file
    |> Seq.filter (fun s ->
      pointerSectionNames.Contains s.Name || dataSectionNames.Contains s.Name)
    |> Seq.collect (fun s ->
      readCodeWords s |> Array.map (fun (slot, v) -> s.Name, slot, v))
    |> Seq.sortBy (fun (_, slot, _) -> slot)
    |> Seq.toArray
    |> keepPointers

  /// Lists the code addresses that the data of the binary holds. A binary that
  /// the loader relocates has one wherever a relocation writes one, and
  /// nowhere else, while one that stays where it is linked has its pointers in
  /// its data sections as they are.
  let dataPointers () =
    if file.IsBaseRelative then
      relocatedValues file
      |> Seq.map (fun v -> v &&& 0xFFFFFFFFUL)
      |> Seq.filter isCodePointer
      |> Seq.toArray
    else
      storedValues ()

  /// Where the executable sections start, which no code runs into from above.
  let sectionStarts = findSectionStarts file

  let lu = hdl.NewLiftingUnit()

  /// What the code at each address shows of a function starting there, as
  /// telling it takes decoding, while rounds of identification ask again.
  let entryEvidence = Dictionary<Addr, bool>()

  /// Tells whether the code at the address shows a function starting there.
  let showsEntry addr =
    match entryEvidence.TryGetValue addr with
    | true, shows ->
      shows
    | false, _ ->
      let shows = M68KCode.showsEntry lu (sectionStarts.Contains addr) addr
      entryEvidence[addr] <- shows
      shows

  /// Returns the code addresses in data at which the code shows a function
  /// starting.
  let findLikelyEntries () =
    dataPointers () |> Array.distinct |> Array.filter showsEntry

  /// Reads the addresses that the code that the recovery has built for the
  /// function takes as constants.
  let readTakenAddresses (fn: Function) =
    let isFixedBase = not file.IsBaseRelative
    fn.CFG.Vertices
    |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)
    |> Array.collect (fun v -> v.VData.Internals.Instructions)
    |> Array.choose (fun ins ->
      M68KCode.tryTakenAddress isFixedBase (ins :?> M68K.Instruction))

  /// The addresses that the code of each recovered function takes as
  /// constants, by its CFG, with the counts of its vertices and edges, as
  /// reading them takes every instruction of the function, while most
  /// functions stay the same from round to round of identification.
  let takenByCFG = ConditionalWeakTable<LowUIRCFG, _>()

  /// Returns the addresses that the code that the recovery has built for the
  /// function takes as constants, reading them anew only once the function has
  /// changed.
  let addressesTakenBy fn = readOnce takenByCFG readTakenAddresses fn

  /// Skips the nops that pad the code from the address on, returning where
  /// code resumes.
  let rec skipNops (addr: Addr) =
    match lu.TryParseInstruction(addr) with
    | Ok ins when ins.IsNop -> skipNops (addr + uint64 ins.Length)
    | _ -> addr

  /// Reads where the code that the function has built before the given next
  /// entry ends, along with the instruction that it ends with, if the function
  /// has built any there.
  let readCodeEnd (fn: Function, next) =
    let isOwn (v: IVertex<LowUIRBasicBlock>) =
      let blk = v.VData.Internals
      not blk.IsAbstract
      && fn.EntryPoint <= blk.Range.Min
      && blk.Range.Min < next
    match fn.CFG.Vertices |> Array.filter isOwn with
    | [||] ->
      None
    | own ->
      let last = own |> Array.maxBy (fun v -> v.VData.Internals.Range.Max)
      let blk = last.VData.Internals
      Some(blk.Range.Max + 1UL, blk.LastInstruction :?> M68K.Instruction)

  /// Where the code of each recovered function ends before the next entry, by
  /// its CFG, with the counts of its vertices and edges and the next entry, as
  /// finding it takes every block of the function, while most functions stay
  /// the same from round to round of identification.
  let codeEndByCFG = ConditionalWeakTable<LowUIRCFG, _>()

  /// Finds where the code that the function has built before the given next
  /// entry ends, along with the instruction that it ends with, if the function
  /// has built any there, reading it anew only once the function or the next
  /// entry has changed.
  let tryFindCodeEnd (struct (fn: Function, next)) =
    readOnceUpTo codeEndByCFG readCodeEnd (struct (fn, next))
    |> Option.map (fun (codeEnd, above) -> fn, codeEnd, above, next)

  /// Returns the instruction right above where code resumes past the nops from
  /// the given end on, given the instruction that the code ends with: the nop
  /// that pads the code up to a long word, as GCC aligns a function so, or
  /// else that instruction, as a nop elsewhere stands for a label.
  let findAbove start codeEnd (last: M68K.Instruction) =
    if start > codeEnd && start % 4UL = 0UL then
      match lu.TryParseInstruction(start - 2UL) with
      | Ok nop -> nop :?> M68K.Instruction
      | Error _ -> last
    else
      last

  /// Finds where the function that follows the given one starts, if one does
  /// where code resumes past the code that the given one has built, past the
  /// nops that pad it, before the next entry, in code that no function covers:
  /// the code there has to show a function starting right below the code that
  /// the given one ends with, and no code of the given one may branch to where
  /// the code resumes, as the recovery may have yet to build what branches
  /// there, such as code past a call that it takes never to return.
  let tryFindStartPast covered (fn: Function, codeEnd, last, next) =
    let start = skipNops codeEnd
    let above = findAbove start codeEnd last
    let isStart =
      start < next
      && not (AddrRangeUnion.containsAddr start covered)
      && M68KCode.startsPastCode lu above start
      && not (M68KCode.jumpsInto lu fn.EntryPoint start codeEnd start)
    if isStart then Some start else None

  /// Finds where the functions that follow the given ones start, which covers
  /// functions that nothing calls or points to, such as dead code that a
  /// linker keeps.
  let findNextStarts internals =
    let covered = coverOf internals
    withNextProvenEntries internals
    |> Array.choose tryFindCodeEnd
    |> Array.choose (tryFindStartPast covered)

  /// Guesses where the function that follows the given one starts, where code
  /// resumes past the code that the given one has built, as tryFindStartPast
  /// finds, if the given one ends with a call that the recovery takes never to
  /// return: the code there has to start a function on its own, as it has to
  /// past a jump, and no code of the given one may branch there. The recovery
  /// may yet find the callee to return, which runs the given one on into the
  /// code there.
  let tryGuessStartPast covered (fn: Function, codeEnd, _, next) =
    let start = skipNops codeEnd
    let isGuess =
      start < next
      && not (AddrRangeUnion.containsAddr start covered)
      && endsInCallAt fn codeEnd
      && M68KCode.showsEntryPastFlowEnd lu start
      && not (M68KCode.jumpsInto lu fn.EntryPoint start codeEnd start)
    if isGuess then Some start else None

  /// Guesses where the functions that follow the given ones start past a call
  /// that never returns, as GCC lays nothing past a call that it knows never
  /// returns, such as one of error with a status other than zero.
  let guessNextStarts internals =
    let covered = coverOf internals
    withNextProvenEntries internals
    |> Array.choose tryFindCodeEnd
    |> Array.choose (tryGuessStartPast covered)

  interface IIncrementalFunctionIdentifiable with
    member _.Identify() =
      Array.append (metadata.Identify()) (findLikelyEntries ())
      |> Array.distinct

    member _.IdentifyMore recovered =
      let internals = recovered |> Array.filter (fun fn -> not fn.IsExternal)
      let taken = Array.collect addressesTakenBy internals
      let led =
        Array.append taken (findTailCallTargets internals)
        |> Array.filter (fun addr -> isCodePointer addr && showsEntry addr)
      Array.concat
        [ led
          findNextStarts internals |> Array.filter isCodePointer
          (PointedCalls.findFunctions hdl internals).Entries
          |> Array.filter isCodePointer ]
      |> Array.distinct

  /// Reads the addresses that the code of a function takes, which a round
  /// reads of every function, while its blocks still hold their instructions.
  interface IEagerFunctionIdentifiable with
    member _.ReadBuilt built = addressesTakenBy built |> ignore

  interface IGuessingFunctionIdentifiable with
    member _.GuessMore recovered =
      recovered
      |> Array.filter (fun fn -> not fn.IsExternal)
      |> guessNextStarts
      |> Array.filter isCodePointer
