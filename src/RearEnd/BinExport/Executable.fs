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

/// Provides what an export says about the binary itself: what it is, and
/// where its sections lie.
[<RequireQualifiedAccess>]
module internal B2R2.RearEnd.BinExport.Executable

open System
open System.IO
open System.Security.Cryptography
open B2R2
open B2R2.FrontEnd.BinFile
open B2R2.RearEnd.BinExport.BinExport2

/// Returns the name of the architecture of the given ISA, followed by a dash
/// and the word size, as in "x86-64". The four architectures that the IDA
/// exporter knows go by its names, and the others by B2R2's. BinDiff reads the
/// word size from whether the name ends with "64".
let architectureName (isa: ISA) =
  let name =
    match isa.Arch with
    | Architecture.Intel -> "x86"
    | Architecture.ARMv7 | Architecture.ARMv8 -> "ARM"
    | Architecture.MIPS -> "MIPS"
    | Architecture.PPC -> "PowerPC"
    | arch -> string arch
  name + "-" + WordSize.toString isa.WordSize

let private hashOf (file: IBinFile) =
  Convert.ToHexStringLower(SHA256.HashData(file.RawBytes.Span))

/// Returns what the given file is, as of the given time in seconds since the
/// Unix epoch. The binary goes by the SHA-256 of the bytes that B2R2 has
/// loaded, which for a universal binary are those of one slice.
let meta (file: IBinFile) timestamp =
  { ExecutableName = Path.GetFileName file.Path
    ExecutableId = hashOf file
    ArchitectureName = architectureName file.ISA
    Timestamp = timestamp }

let private toSection addr size (perm: Permission) =
  { Address = addr
    Size = size
    IsReadable = perm.HasFlag Permission.Readable
    IsWritable = perm.HasFlag Permission.Writable
    IsExecutable = perm.HasFlag Permission.Executable }

let private takesMemory (sec: BinSection) =
  sec.Size <> 0UL && sec.Permission <> enum 0

/// Returns the given sections that take memory, which are those with a size
/// and a permission.
let toSections (secs: seq<BinSection>) =
  secs
  |> Seq.filter takesMemory
  |> Seq.map (fun sec -> toSection sec.Address sec.Size sec.Permission)
  |> Seq.toArray

/// Returns the sections of the given file, or its segments if it has no
/// sections, as a raw image does.
let sections (file: IBinFile) =
  match file.Structure, file.MemoryLayout with
  | Some structure, _ ->
    toSections structure.Sections
  | None, Some layout ->
    layout.Segments
    |> Seq.map (fun seg -> toSection seg.Address seg.Size seg.Permission)
    |> Seq.toArray
  | None, None ->
    [||]
