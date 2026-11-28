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
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies.FunctionIdentificationCommon

/// Represents the function identification for SH4. It takes what the binary
/// tells, as FunctionIdentification does, and then finds the functions that
/// the data of the binary points to, as GCC emits no call frame information
/// for C code of SH4 that would tell every function up front, and nothing
/// calls a function that only a pointer leads to, such as one in a table of
/// callbacks. A word of data may name code that starts no function, so it
/// starts one only where the code starts cleanly, as SH4Code tells, which the
/// code alone tells, so that the recovery knows every such function before it
/// starts. A binary that the loader relocates has its pointers wherever a
/// relocation writes one, and one that stays where it is linked has them in
/// its sections of pointers and variables, while its read-only data holds
/// numbers and text that may look like code addresses. The same goes for an
/// address that recovered code of a binary that stays where it is linked loads
/// from a literal pool, as main loads one that it passes to
/// __libc_start_main, along with the callbacks that code passes, where the
/// code has to show a function starting, as SH4Code tells, since GCC loads the
/// address of a block of its own function to jump there from afar. Code of a
/// binary that the loader may place anywhere loads offsets from a literal
/// pool, rather than addresses.
type SH4FunctionIdentification(hdl: BinHandle, exnInfo: ExceptionInfo) =
  let metadata = FunctionIdentification(hdl, exnInfo) :> IFunctionIdentifiable

  let file = hdl.File

  /// The address ranges of the code that a function may start in.
  let codeRanges = findCodeRanges file

  /// Tells whether the value names code of this binary that a function may
  /// start at: an even address, as every instruction of SH4 starts at one, in
  /// a section of such code, where no entry of the import table lies.
  let isCodePointer (v: uint64) =
    v % 2UL = 0UL
    && codeRanges |> Array.exists (fun r -> r.IsIncluding v)
    && not (BinFileOps.isInImportTable file v)

  /// Names the sections that hold nothing but pointers and variables, whose
  /// every word that names code is a pointer.
  let pointerSectionNames =
    set [ ".data"
          ".data.rel.ro"
          ".fini_array"
          ".got"
          ".init_array"
          ".preinit_array" ]

  /// Returns the code addresses that the words of the section hold, reading
  /// one at every long word, to which SH4 aligns a pointer.
  let readCodeWords (section: BinSection) =
    if section.Size < 4UL then
      [||]
    else
      [| section.Address .. 4UL .. section.Address + section.Size - 4UL |]
      |> Array.choose (fun addr ->
        match hdl.TryReadUInt(addr, 4) with
        | Ok v when isCodePointer v -> Some v
        | _ -> None)

  /// Lists the code addresses that the data of the binary holds. A binary that
  /// the loader relocates has one wherever a relocation writes one, and
  /// nowhere else, while one that stays where it is linked has its pointers in
  /// its sections of pointers and variables as they are.
  let dataPointers () =
    if file.IsBaseRelative then
      relocatedValues file
      |> Seq.map (fun v -> v &&& 0xFFFFFFFFUL)
      |> Seq.filter isCodePointer
      |> Seq.toArray
    else
      BinFileOps.getSections file
      |> Seq.filter (fun s -> pointerSectionNames.Contains s.Name)
      |> Seq.collect readCodeWords
      |> Seq.toArray

  /// Where the executable sections start, which no code runs into from above.
  let sectionStarts = findSectionStarts file

  let lu = hdl.NewLiftingUnit()

  /// Whether the code at each address starts cleanly, as telling it takes
  /// lifting, while rounds of identification ask again.
  let cleanStarts = Dictionary<Addr, bool>()

  /// Tells whether the code at the address starts cleanly.
  let startsCleanly addr =
    match cleanStarts.TryGetValue addr with
    | true, clean ->
      clean
    | false, _ ->
      let clean = SH4Code.startsCleanly lu addr
      cleanStarts[addr] <- clean
      clean

  /// Whether the code at each address shows a function starting there.
  let entryEvidence = Dictionary<Addr, bool>()

  /// Tells whether the code at the address shows a function starting there.
  let showsEntry addr =
    match entryEvidence.TryGetValue addr with
    | true, shows ->
      shows
    | false, _ ->
      let shows = SH4Code.showsEntry lu (sectionStarts.Contains addr) addr
      entryEvidence[addr] <- shows
      shows

  /// Returns the code addresses in data at which the code starts cleanly.
  let findLikelyEntries () =
    dataPointers () |> Array.distinct |> Array.filter startsCleanly

  /// Returns the code addresses that the code that the recovery has built for
  /// the function loads from literal pools.
  let readLoadedAddresses (fn: Function) =
    fn.CFG.Vertices
    |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)
    |> Array.collect (fun v -> v.VData.Internals.LiftedInstructions)
    |> Array.choose (SH4Code.tryLoadedLiteral hdl)
    |> Array.filter isCodePointer
    |> Array.distinct

  /// The code addresses that each recovered function loads, by its CFG, with
  /// the counts of its vertices and edges, as reading them takes every block
  /// of the function, while most functions stay the same from round to round
  /// of identification.
  let loadedByCFG = ConditionalWeakTable<LowUIRCFG, _>()

  /// Returns the code addresses that the given recovered functions load from
  /// literal pools, where the code shows a function starting, if the binary
  /// stays where it is linked.
  let findLoadedEntries internals =
    if file.IsBaseRelative then
      [||]
    else
      internals
      |> Array.collect (readOnce loadedByCFG readLoadedAddresses)
      |> Array.distinct
      |> Array.filter showsEntry

  interface IIncrementalFunctionIdentifiable with
    member _.Identify() =
      Array.append (metadata.Identify()) (findLikelyEntries ())
      |> Array.distinct

    member _.IdentifyMore recovered =
      recovered
      |> Array.filter (fun fn -> not fn.IsExternal)
      |> findLoadedEntries
