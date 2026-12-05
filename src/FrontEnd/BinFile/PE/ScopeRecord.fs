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

namespace B2R2.FrontEnd.BinFile.PE

open B2R2
open B2R2.FrontEnd.BinFile.PE.Helper
open B2R2.FrontEnd.BinFile.PE.PEUtils

/// Represents a record of the scope table that the SEH of 32-bit Windows code
/// (EH4) keeps for a function, one for each __try block of it, which the try
/// level of the function picks as the block runs.
type ScopeRecord =
  { /// The try level of the block that encloses this one, or none for an
    /// outermost block.
    EnclosingLevel: int option
    /// The filter of an __except block, which the runtime calls to tell
    /// whether the block handles an exception, or none for a __finally block.
    Filter: Addr option
    /// The __except block, which the runtime jumps to once its filter takes
    /// an exception, or the __finally block, which it calls as it unwinds.
    Handler: Addr }

/// Reads the scope tables of the SEH of 32-bit Windows code.
[<RequireQualifiedAccess>]
module internal ScopeRecord =
  /// The size of the header that opens a table: the frame offsets of the GS
  /// cookie and the EH cookie, each followed by the offset that its value is
  /// XORed with.
  let [<Literal>] private HeaderSize = 16

  /// The size of a record.
  let [<Literal>] private RecordSize = 12

  /// The offset of the GS cookie of a function that keeps none.
  let [<Literal>] private NoGSCookie = -2

  /// The try level outside every __try block.
  let [<Literal>] private NoLevel = -2

  /// Returns the file offset at which the given number of bytes from the RVA
  /// read, or -1 where no one section holds them all.
  let private tryGetOffset pe rva size =
    let secs = pe.SectionHeaders
    let idx = findMappedSectionIndex secs rva
    if idx >= 0 && findMappedSectionIndex secs (rva + size - 1) = idx then
      tryGetRawOffset secs rva
    else
      -1

  /// Tells whether the header at the given file offset holds cookie offsets:
  /// that of the GS cookie, or -2 for none, and that of the EH cookie, each a
  /// multiple of 4, as an offset of a slot of the frame is.
  let private isHeader (bytes: byte[]) pe offset =
    let gs = pe.BinReader.ReadInt32(bytes, offset)
    let eh = pe.BinReader.ReadInt32(bytes, offset + 8)
    (gs = NoGSCookie || gs % 4 = 0) && eh % 4 = 0

  /// Returns the code address that the given address, as the code of the
  /// image names it, stands for, or none where no code is there.
  let private tryGetCodeAddr pe (va: uint32) =
    let imageBase = getImageBase pe
    let addr = pe.BaseAddr + (uint64 va - imageBase)
    if uint64 va > imageBase && isExecutableAddr pe addr then
      Some addr
    else
      None

  /// Tells whether the record of the given level may name the other level as
  /// the one enclosing it: no level, or an earlier one, as an outer __try
  /// block opens before the blocks within it.
  let private isEnclosingLevel level enclosing =
    enclosing = NoLevel || (enclosing >= 0 && enclosing < level)

  /// Returns the level that the given one names, or none for no level.
  let private toLevel enclosing =
    if enclosing = NoLevel then None else Some enclosing

  /// Makes the record of the given level out of what it holds: the level
  /// enclosing it, the filter, which is 0 for a __finally block, and the
  /// block, both of which are code. Returns none where any of them is not.
  let private toRecord pe level enclosing filter handler =
    match tryGetCodeAddr pe filter, tryGetCodeAddr pe handler with
    | filterAddr, Some handlerAddr
      when isEnclosingLevel level enclosing
           && (filter = 0u || Option.isSome filterAddr) ->
      Some
        { EnclosingLevel = toLevel enclosing
          Filter = filterAddr
          Handler = handlerAddr }
    | _ ->
      None

  /// Reads the record of the given level at the given file offset.
  let private readRecord (bytes: byte[]) pe offset level =
    let enclosing = pe.BinReader.ReadInt32(bytes, offset)
    let filter = pe.BinReader.ReadUInt32(bytes, offset + 4)
    let handler = pe.BinReader.ReadUInt32(bytes, offset + 8)
    toRecord pe level enclosing filter handler

  /// Reads the records from the given RVA on, up to the first that does not
  /// hold together, a table keeping no count of them.
  let rec private readRecords bytes pe rva level acc =
    let offset = tryGetOffset pe rva RecordSize
    let record = if offset < 0 then None else readRecord bytes pe offset level
    match record with
    | Some r -> readRecords bytes pe (rva + RecordSize) (level + 1) (r :: acc)
    | None -> List.rev acc

  /// Reads the table whose header is at the given RVA.
  let private readTable bytes pe rva =
    let offset = tryGetOffset pe rva HeaderSize
    if offset >= 0 && isHeader bytes pe offset then
      readRecords bytes pe (rva + HeaderSize) 0 [] |> Array.ofList
    else
      [||]

  /// Reads the scope table at the given address, as the code of the image
  /// names it, and returns its records in the order of their try levels, or
  /// an empty array where no such table is there. Only an x86 image keeps
  /// one.
  let read bytes pe (addr: Addr) =
    let rva = addr - getImageBase pe
    if pe.Header.CoffHeader.Machine <> Machine.I386 || rva >= 0x80000000UL then
      [||]
    else
      readTable bytes pe (int rva)
