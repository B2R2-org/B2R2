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

open B2R2
open B2R2.FrontEnd
open B2R2.FrontEnd.BinFile

/// <namespacedoc>
///   <summary>
///   Contains the CFG recovery engine of B2R2's middle-end, which builds the
///   control-flow graphs of <c>B2R2.MiddleEnd.ControlFlowGraph</c> from a
///   binary. A task manager runs one builder per function in parallel; each
///   builder grows its function's CFG by processing CFG actions, and leaves
///   every decision along the way to a pluggable building strategy. The
///   namespace offers the builders, their contexts, and the interfaces a
///   strategy implements, while the strategies themselves live one level down,
///   in <c>B2R2.MiddleEnd.ControlFlowAnalysis.Strategies</c>.
///   </summary>
/// </namespacedoc>
///
/// <summary>
/// Represents jump table information.
/// </summary>
type JmpTableInfo =
  { /// The address of the indirect branch instruction corresponding to the jump
    /// table.
    InsAddr: Addr
    /// The base address to be added to compute the final jump target.
    JumpBase: Addr
    /// The address of the jump table.
    TableAddress: Addr
    /// The size of each entry in the jump table (in bytes).
    EntrySize: int
    /// The number of bits by which the code shifts an entry to the left before
    /// adding it to the base, e.g., two for GCC on ARM, whose entries count
    /// instructions rather than bytes.
    EntryShift: int
    /// Indicates whether the load that reads an entry sign-extends it, rather
    /// than zero-extends it.
    IsSignedEntry: bool
    /// The number of entries in the jump table.
    mutable NumEntries: int
    /// Indirect branch instructions that share this table and should receive
    /// the same recovered outgoing edges as the original instruction.
    mutable WaitingInstructions: Addr list
    /// Indicates whether the jump table has only a single entry. We use this
    /// information when the jump table is accessed via a constant address
    /// without any index computation (e.g., jmp qword ptr [constant_address]).
    /// If so, we do not expand the entries during jump table analysis.
    IsSingleEntry: bool
    /// The number of consecutive entries from the first that the range check
    /// admits, when known. Recovery can use this count as a read limit.
    AdmittedEntryCount: int option
    /// The entry count used to reserve space during overlap checks, when a
    /// range check bounds the entries or the table consists of a single slot.
    GuardBoundedEntryCount: int option
    /// The number of entries, from the first, that a constant mask on the
    /// index lets it select, or None if no mask bounds the table within its
    /// section. Unlike a range check, a mask may let the index select more
    /// entries than the table has.
    MaskedEntries: int option
    /// The number of entries, from the first, that fit before the next data
    /// past the start of the table whose address the code computes on its own,
    /// or None if the code computes no such address. A table runs into no
    /// other data, though it may end well before.
    EntriesBeforeData: int option
    /// Indicates whether the table starts past the address that the code
    /// computes, as far as what lies there tells rather than the code: the code
    /// has folded the smallest index into the address. Of two tables that one
    /// function starts at the same place, the one of the lower jump does start
    /// there then, as GCC lays out the tables of a function in the order of
    /// their jumps, each right past the one before it.
    IsStartInferred: bool
    /// Indicates whether the jump table is accessed via a function pointer
    /// table.
    mutable IsFunctionPointerTable: bool }

/// Provides functions to read the entries of a jump table.
[<RequireQualifiedAccess>]
module JmpTableInfo =
  /// Returns the given table with the lowest of the jumps that share it as the
  /// one that it belongs to, and the others waiting for it, in order. The
  /// recovery leaves the table to the jump that it reads first, which hangs on
  /// when the calls on the way to each turn out to return.
  let internal leadByLowestJump jmptbl =
    match List.sort (jmptbl.InsAddr :: jmptbl.WaitingInstructions) with
    | lowest :: (_ :: _ as others) ->
      { jmptbl with InsAddr = lowest; WaitingInstructions = others }
    | _ ->
      jmptbl

  /// Tells whether the given index lies past the entries that the range check
  /// of the given table admits, or that a mask on its index lets it select,
  /// when the code shifts its entries. Whatever a shifted entry holds sends the
  /// jump close by, so the bytes after such a table pass for more of its
  /// entries, and only the check or the mask keeps them out.
  let private isPastIndexBound jmptbl idx =
    let isPast = Option.exists (fun n -> idx >= n)
    jmptbl.EntryShift > 0
    && (isPast jmptbl.AdmittedEntryCount || isPast jmptbl.MaskedEntries)

  /// Tells whether the slot of the given index runs into the data that comes
  /// next past the start of the given table, which the code addresses on its
  /// own.
  let private runsIntoData jmptbl idx =
    jmptbl.EntriesBeforeData |> Option.exists (fun n -> idx >= n)

  /// Tells whether the entries of the given table are addresses of their own,
  /// as wide as a pointer, in an ELF binary, where a relocation of a slot says
  /// what the loader writes into it.
  let private isRelocatable (file: IBinFile) jmptbl =
    file.Format = FileFormat.ELFBinary
    && jmptbl.JumpBase = 0UL
    && jmptbl.EntrySize = WordSize.toByteWidth file.ISA.WordSize

  /// Tells whether the loader rebases the given binary as a whole, in which
  /// case every address that the binary holds has a relocation.
  let private isRebased (file: IBinFile) =
    file.IsBaseRelative && file.Kind <> BinFileKind.Object

  /// Reads the target of the entry at the given address, which the entry
  /// offsets from the base once extended and shifted as the code reading it
  /// does.
  let private tryReadEntry (hdl: BinHandle) jmptbl (addr: Addr) =
    let value =
      if jmptbl.IsSignedEntry then
        hdl.TryReadInt(addr, jmptbl.EntrySize) |> Result.map uint64
      else
        hdl.TryReadUInt(addr, jmptbl.EntrySize)
    match value with
    | Ok value -> Some(jmptbl.JumpBase + (value <<< jmptbl.EntryShift))
    | Error _ -> None

  /// Reads the target of the entry at the given index of the given table, or
  /// returns None if its slot holds no entry. An entry that is an address
  /// holds what the relocation of its slot writes, which the file may leave
  /// out, and in a binary that the loader rebases, a slot without one holds no
  /// address. A slot that lies past the bytes of the binary holds no entry
  /// either, nor does one of shifted entries past what the range check, or a
  /// mask on the index, admits, nor one that runs into the data that follows.
  let tryReadTarget (hdl: BinHandle) jmptbl idx =
    let file = hdl.File
    let addr = jmptbl.TableAddress + uint64 (idx * jmptbl.EntrySize)
    if isPastIndexBound jmptbl idx || runsIntoData jmptbl idx then
      None
    elif isRelocatable file jmptbl then
      match BinFileOps.tryComputeRelocationValue file addr with
      | Ok target -> Some target
      | Error _ when isRebased file -> None
      | Error _ -> tryReadEntry hdl jmptbl addr
    else
      tryReadEntry hdl jmptbl addr

  /// Returns the given table without the given number of its first entries, for
  /// a table that turns out to start past them.
  let startPast count (jmptbl: JmpTableInfo) =
    let countRest = Option.map (fun n -> max 0 (n - count))
    { jmptbl with
        TableAddress = jmptbl.TableAddress + uint64 (count * jmptbl.EntrySize)
        AdmittedEntryCount = countRest jmptbl.AdmittedEntryCount
        GuardBoundedEntryCount = countRest jmptbl.GuardBoundedEntryCount
        MaskedEntries = countRest jmptbl.MaskedEntries
        EntriesBeforeData = countRest jmptbl.EntriesBeforeData }
