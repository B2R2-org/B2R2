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


/// Builds universal (FAT) Mach-O binaries out of bare Mach-O headers with no
/// load commands, so that no fixture is needed.
module B2R2.RearEnd.BinExplore.Tests.FatImage

open System
open System.Buffers.Binary

let [<Literal>] private SliceSize = 0x100

/// The CPU type of x86-64.
let [<Literal>] X64 = 0x01000007u

/// The CPU type of 32-bit PowerPC, which B2R2 has no ISA for.
let [<Literal>] PPC = 0x00000012u

let private writeBE (bytes: byte[]) offset (v: uint32) =
  BinaryPrimitives.WriteUInt32BigEndian(Span(bytes, offset, 4), v)

let private writeLE (bytes: byte[]) offset (v: uint32) =
  BinaryPrimitives.WriteUInt32LittleEndian(Span(bytes, offset, 4), v)

let private writeEntry bytes i offset (cputype, subtype) =
  let entry = 8 + 20 * i
  writeBE bytes entry cputype
  writeBE bytes (entry + 4) subtype
  writeBE bytes (entry + 8) (uint32 offset)
  writeBE bytes (entry + 12) 32u

let private writeHeader bytes offset (cputype, subtype) =
  writeLE bytes offset 0xfeedfacfu
  writeLE bytes (offset + 4) cputype
  writeLE bytes (offset + 8) subtype
  writeLE bytes (offset + 12) 2u (* MH_EXECUTE *)

let private writeSlice bytes i slice =
  let offset = SliceSize * (i + 1)
  writeEntry bytes i offset slice
  writeHeader bytes offset slice

/// Returns the bytes of a universal binary whose slices are of the given CPU
/// types and subtypes, the one at index i sitting at (i + 1) * 0x100.
let ofSlices (slices: (uint32 * uint32)[]) =
  let bytes = Array.zeroCreate (SliceSize * (slices.Length + 1))
  writeBE bytes 0 0xcafebabeu
  writeBE bytes 4 (uint32 slices.Length)
  slices |> Array.iteri (writeSlice bytes)
  bytes
