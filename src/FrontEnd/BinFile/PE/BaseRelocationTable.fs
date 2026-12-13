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

[<RequireQualifiedAccess>]
module internal B2R2.FrontEnd.BinFile.PE.BaseRelocationTable

open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.BinFile.PE.PEUtils

/// Reads the size that the relocation block at the given offset declares, if
/// the block can be read at all: it has to hold its own 8-byte header and to
/// end within the file. Past one that cannot, such as a block of size zero,
/// nothing tells where the next block starts, so the table ends there.
let private tryReadBlockSize (bytes: byte[]) (reader: IBinReader) offset =
  if bytes.Length - offset < 8 then
    None
  else
    let blockSize = reader.ReadInt32(bytes, offset + 4)
    if blockSize < 8 || blockSize > bytes.Length - offset then
      None
    else
      Some blockSize

/// Reads the relocation block of the given size at the given offset. An entry
/// takes 2 bytes, so the odd byte that ends a block of odd size is no entry.
let private buildRelocBlock (bytes: byte[]) (reader: IBinReader) offset size =
  let upperBound = offset + size
  let rec parseBlock pos entries =
    if pos + 2 <= upperBound then
      let buffer = reader.ReadUInt16(bytes, pos)
      { Type = buffer >>> 12 |> int32 |> LanguagePrimitives.EnumOfValue
        Offset = buffer &&& 0xFFFus } :: entries
      |> parseBlock (pos + 2)
    else
      entries |> List.toArray
  { PageRVA = reader.ReadUInt32(bytes, offset)
    BlockSize = size
    Entries = parseBlock (offset + 8) List.empty }

let parse bytes (reader: IBinReader) (hdr: OptionalHeader) secs =
  let dir = hdr.Directory DirectoryKind.BaseRelocationTable
  match dir.RVA with
  | 0 ->
    List.empty
  | rva ->
    let hdrOffset = getRawOffset secs rva
    let upperBound = hdrOffset + dir.Size
    let rec parseRelocDirectory offset blks =
      if offset < upperBound then
        match tryReadBlockSize bytes reader offset with
        | Some size ->
          let relocBlk = buildRelocBlock bytes reader offset size
          parseRelocDirectory (offset + size) (relocBlk :: blks)
        | None ->
          blks
      else
        blks
    parseRelocDirectory hdrOffset List.empty

