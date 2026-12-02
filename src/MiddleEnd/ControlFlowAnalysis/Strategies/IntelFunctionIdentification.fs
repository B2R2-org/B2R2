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

/// Represents the function identification for Intel code that call frame
/// information leaves uncovered: the 32-bit code of a PE image, which carries
/// none, the leaf functions of a 64-bit one, whose .pdata names only the
/// functions that touch the stack, and an ELF image built without unwind
/// tables. It takes what the binary tells, as FunctionIdentification does,
/// and then the code that pointers lead to, where its code starts cleanly, as
/// IntelCode tells, and no frame that the binary tells of covers it. The
/// pointers are those that the relocations of the binary write in its data,
/// and the code addresses that recovered code takes, never those that a sweep
/// of the code reads, as a word of a jump table reads as one too.
type IntelFunctionIdentification(hdl: BinHandle, exnInfo: ExceptionInfo) =
  let metadata = FunctionIdentification(hdl, exnInfo) :> IFunctionIdentifiable

  let file = hdl.File

  /// The address ranges of the code that a function may start in.
  let codeRanges = findCodeRanges file

  /// The ranges of the frames that the binary tells of, each the whole of a
  /// function or of a part of one.
  let frames =
    BinFileOps.getExceptionFrames file
    |> Seq.filter (fun f -> f.FunctionStart <= f.FunctionEnd)
    |> Seq.map (fun f -> AddrRange.create f.FunctionStart f.FunctionEnd)
    |> Seq.toArray
    |> AddrRangeUnion.ofArray

  /// Where the frames start.
  let frameStarts =
    BinFileOps.getExceptionFrames file
    |> Seq.map (fun f -> f.FunctionStart)
    |> HashSet

  /// Tells whether the value names code of this binary that a function may
  /// start at: no frame covers it, unless it starts one.
  let isCodePointer (v: uint64) =
    codeRanges |> Array.exists (fun r -> r.IsIncluding v)
    && not (BinFileOps.isInImportTable file v)
    && (frameStarts.Contains v || not (AddrRangeUnion.containsAddr v frames))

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
      let clean = IntelCode.startsCleanly hdl lu addr
      cleanStarts[addr] <- clean
      clean

  /// Tells whether the relocation that the given address holds lies in data,
  /// rather than in code, where it is part of an instruction or of a jump
  /// table that sits among the code, as MSVC lays those of 32-bit code.
  let isInData (addr: Addr) =
    codeRanges |> Array.exists (fun r -> r.IsIncluding addr) |> not

  /// Returns the code addresses that the relocations of the binary write in
  /// its data, where the code starts cleanly.
  let findDataPointers () =
    match file.Relocations with
    | Some relocs ->
      relocs.Relocations
      |> Seq.filter (fun reloc -> isInData reloc.Address)
      |> Seq.choose (fun reloc ->
        relocs.TryComputeRelocationValue reloc.Address |> Result.toOption)
      |> Seq.filter isCodePointer
      |> Seq.distinct
      |> Seq.filter startsCleanly
      |> Seq.toArray
    | None ->
      [||]

  /// Returns the code addresses that the code that the recovery has built for
  /// the function takes.
  let readTakenAddresses (fn: Function) =
    fn.CFG.Vertices
    |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)
    |> Array.collect (fun v -> v.VData.Internals.Instructions)
    |> Array.choose (IntelCode.tryTakenAddress file)
    |> Array.filter isCodePointer
    |> Array.distinct

  /// The code addresses that each recovered function takes, by its CFG.
  let takenByCFG = ConditionalWeakTable<LowUIRCFG, _>()

  /// Returns the code addresses that the given recovered functions take, where
  /// the code starts cleanly and no recovered function covers it.
  let findTakenEntries internals covered =
    internals
    |> Array.collect (readOnce takenByCFG readTakenAddresses)
    |> Array.distinct
    |> Array.filter (fun addr ->
      not (AddrRangeUnion.containsAddr addr covered) && startsCleanly addr)

  /// Checks if the Intel code of the given binary needs this identification:
  /// that of a PE image, whose frames, if any, leave leaf functions out, and
  /// that of an ELF image whose frames leave code uncovered, as one built
  /// without unwind tables does. Every other binary keeps the identification
  /// that its frames and symbols give.
  static member IsNeededFor(hdl: BinHandle) =
    match hdl.File.Format with
    | FileFormat.PEBinary -> true
    | FileFormat.ELFBinary -> not (FrameCoverage.coversCode hdl)
    | _ -> false

  interface IIncrementalFunctionIdentifiable with
    member _.Identify() =
      Array.append (metadata.Identify()) (findDataPointers ())
      |> Array.distinct

    member _.IdentifyMore recovered =
      let internals = recovered |> Array.filter (fun fn -> not fn.IsExternal)
      let covered = coverOf internals
      findTakenEntries internals covered
