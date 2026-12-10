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

namespace B2R2.FrontEnd.Tests

open System
open System.Buffers.Binary
open B2R2
open B2R2.FrontEnd
open B2R2.FrontEnd.BinFile
open Microsoft.VisualStudio.TestTools.UnitTesting

/// Builds universal binaries of x86-64 slices, each a bare Mach-O header of a
/// given CPU subtype with no load commands, so that no fixture is needed.
module private FatImage =
  let [<Literal>] SliceSize = 0x100

  let [<Literal>] X64 = 0x01000007u

  let writeBE (bytes: byte[]) offset (v: uint32) =
    BinaryPrimitives.WriteUInt32BigEndian(Span(bytes, offset, 4), v)

  let writeLE (bytes: byte[]) offset (v: uint32) =
    BinaryPrimitives.WriteUInt32LittleEndian(Span(bytes, offset, 4), v)

  let writeEntry bytes i offset subtype =
    let entry = 8 + 20 * i
    writeBE bytes entry X64
    writeBE bytes (entry + 4) subtype
    writeBE bytes (entry + 8) (uint32 offset)
    writeBE bytes (entry + 12) 32u

  let writeHeader bytes offset subtype =
    writeLE bytes offset 0xfeedfacfu
    writeLE bytes (offset + 4) X64
    writeLE bytes (offset + 8) subtype
    writeLE bytes (offset + 12) 2u (* MH_EXECUTE *)

  let writeSlice bytes i subtype =
    let offset = SliceSize * (i + 1)
    writeEntry bytes i offset subtype
    writeHeader bytes offset subtype

  /// Returns the bytes of a universal binary whose slices are of the given
  /// subtypes, the one at index i sitting at (i + 1) * 0x100.
  let ofSubtypes (subtypes: uint32[]) =
    let bytes = Array.zeroCreate (SliceSize * (subtypes.Length + 1))
    writeBE bytes 0 0xcafebabeu
    writeBE bytes 4 (uint32 subtypes.Length)
    subtypes |> Array.iteri (writeSlice bytes)
    bytes

[<TestClass>]
type BinHandleTests() =
  static let isa = ISA(Architecture.Intel, WordSize.Bit64)

  /// A 16-byte raw image whose byte at each address equals the address.
  static let hdl = BinHandle.LoadRawImage([| for i in 0 .. 15 -> byte i |], isa)

  /// An image with no content at all, which cannot serve any read.
  static let emptyHdl = BinHandle.LoadEmpty isa

  /// An address outside the image, for which the file hands out a null pointer.
  static let unmapped = 0x9999UL

  /// A pointer whose address range (33 bytes) outruns its file offset range
  /// (11 bytes). Reads through it must never report success with a truncated
  /// result.
  static let skewed = BinFilePointer.CreateFileBacked(0UL, 0x20UL, 0, 10)

  /// A pointer to a region mapped to VM only, as in a .bss section.
  static let vmOnly = BinFilePointer.CreateVirtual(0x1000UL, 0x1fffUL)

  /// An image holding "hi", a NUL, and then an unterminated "ab".
  static let strHdl =
    BinHandle.LoadRawImage([| 0x68uy; 0x69uy; 0x00uy; 0x61uy; 0x62uy |], isa)

  (* A debug file a caller names is the file the reader is sent to, and being
     told it is not there is what tells such a file apart from one merely
     looked for beside the binary, which is passed over in silence. This test
     assembly is itself a PE, so it is a binary to name one for. *)
  [<TestMethod>]
  member _.``[BinHandle] a named debug file reaches the reader test``() =
    let path = Reflection.Assembly.GetExecutingAssembly().Location
    let hdl = BinHandle.LoadFile(path, isa, None, path + ".nosuch.pdb")
    Assert.AreEqual(FileFormat.PEBinary, hdl.File.Format)
    let thrown =
      try
        hdl.File.SymbolTable.Value.Symbols |> ignore
        false
      with :? IO.FileNotFoundException ->
        true
    Assert.AreEqual<bool>(true, thrown)

  (* The handle must report the ISA the file settled on, not a copy of the one
     it was constructed with, since format detection can resolve a different
     one. Holding the same instance is what pins that. *)
  [<TestMethod>]
  member _.``[BinHandle] raw image ISA and OS test``() =
    Assert.AreEqual<Architecture>(Architecture.Intel, hdl.ISA.Arch)
    Assert.AreSame(hdl.File.ISA, hdl.ISA)
    Assert.AreEqual<OS>(OS.UnknownOS, hdl.OS)

  [<TestMethod>]
  member _.``[BinHandle] OS injected into a raw image test``() =
    let hdl = BinHandle.LoadRawImage([| 0x90uy |], isa, OS.Linux)
    Assert.AreEqual<OS>(OS.Linux, hdl.OS)

  (* Shellcode at a non-zero base on a known OS had no construction path: the
     base-address overload pinned the OS to None and the OS overload pinned the
     base to None, so such an image always fell back to UnknownOS. *)
  [<TestMethod>]
  member _.``[BinHandle] raw image with a base address and an OS test``() =
    let code = [| 0x90uy; 0xc3uy |]
    let hdl = BinHandle.LoadRawImage(code, isa, 0x400000UL, OS.Linux)
    Assert.AreEqual<OS>(OS.Linux, hdl.OS)
    Assert.AreEqual<Addr>(0x400000UL, hdl.File.BaseAddress)
    let read = hdl.ReadBytes(0x400000UL, 2)
    CollectionAssert.AreEqual([| 0x90uy; 0xc3uy |], read)

  (* The byte-array constructors take the array as a raw image; LoadFileBytes is
     the path that runs format detection over it. Hex text is the one format
     needing no fixture, so it is what pins the difference. The detection is not
     visible through Format, since a hex image still loads as a RawBinFile and
     so reports RawBinary; the parsed content is what tells the two apart. *)
  [<TestMethod>]
  member _.``[BinHandle] LoadFileBytes detects the format test``() =
    let hexText = System.Text.Encoding.ASCII.GetBytes "90c3"
    let raw = BinHandle.LoadRawImage(hexText, isa)
    Assert.AreEqual<int>(4, raw.File.Length)
    CollectionAssert.AreEqual(hexText, raw.ReadBytes(0UL, 4))
    let detected = BinHandle.LoadFileBytes(hexText, isa)
    Assert.AreEqual<int>(2, detected.File.Length)
    CollectionAssert.AreEqual([| 0x90uy; 0xc3uy |], detected.ReadBytes(0UL, 2))

  (* A hex image is decoded on load, so the handle holds decoded bytes and hex
     is spent as an input notation. Handing those bytes back to LoadFileBytes,
     which is how an edited image is reloaded, must not decode them again. *)
  [<TestMethod>]
  member _.``[BinHandle] reloading a decoded hex image test``() =
    let hexText = System.Text.Encoding.ASCII.GetBytes "90c3"
    let hdl = BinHandle.LoadFileBytes(hexText, isa)
    let again = BinHandle.LoadFileBytes(hdl.File.RawBytes.ToArray(), isa)
    Assert.AreEqual<int>(2, again.File.Length)
    CollectionAssert.AreEqual([| 0x90uy; 0xc3uy |], again.ReadBytes(0UL, 2))

  (* A fragment of a structured file is not one itself, so it can only be taken
     as a raw image, carrying over the ISA and the OS the file settled on. An
     8-byte WASM header is the smallest structured file needing no fixture,
     which is what makes this testable without one. *)
  [<TestMethod>]
  member _.``[BinHandle] fragment of a structured file test``() =
    let wasm =
      [| 0x00uy; 0x61uy; 0x73uy; 0x6duy; 0x01uy; 0x00uy; 0x00uy; 0x00uy |]
    let hdl = BinHandle.LoadFileBytes(wasm, isa)
    Assert.AreEqual<FileFormat>(FileFormat.WasmBinary, hdl.File.Format)
    let fragment = [| 0x90uy; 0xc3uy |]
    let raw = BinHandle.LoadRawImage(fragment, hdl.ISA, 0x1000UL, hdl.OS)
    Assert.AreEqual<FileFormat>(FileFormat.RawBinary, raw.File.Format)
    Assert.AreEqual<Addr>(0x1000UL, raw.File.BaseAddress)
    CollectionAssert.AreEqual(fragment, raw.ReadBytes(0x1000UL, 2))

  (* Two slices may share an ISA, as x86_64 and x86_64h (subtype 8) do. Looking
     a slice up by ISA lands on the first of them, so only its index picks out
     the second. *)
  [<TestMethod>]
  member _.``[BinHandle] FAT slice loads by its index test``() =
    let path = IO.Path.GetTempFileName()
    try
      IO.File.WriteAllBytes(path, FatImage.ofSubtypes [| 3u; 8u |])
      let byISA = BinHandle.LoadFile(path, isa)
      let byIndex = BinHandle.LoadFatSlice(path, 1)
      Assert.AreEqual<uint64>(0x100UL, byISA.File.RawBytesOffset)
      Assert.AreEqual<uint64>(0x200UL, byIndex.File.RawBytesOffset)
      Assert.AreEqual<string>(path, byIndex.File.Path)
    finally
      IO.File.Delete path

  [<TestMethod>]
  member _.``[BinHandle] read bytes within the image test``() =
    CollectionAssert.AreEqual([| 4uy; 5uy; 6uy; 7uy |], hdl.ReadBytes(4UL, 4))
    Assert.AreEqual<int>(16, hdl.ReadBytes(0UL, 16).Length)

  [<TestMethod>]
  member _.``[BinHandle] try read bytes within the image test``() =
    Assert.AreEqual(Ok [| 4uy; 5uy; 6uy; 7uy |], hdl.TryReadBytes(4UL, 4))
    let whole = hdl.TryReadBytes(0UL, 16) |> Result.map Array.length
    Assert.AreEqual(Ok 16, whole)

  [<TestMethod>]
  member _.``[BinHandle] try read bytes past the end test``() =
    Assert.AreEqual(Error ErrorCase.InvalidMemoryRead,
                    hdl.TryReadBytes(12UL, 8))

  (* A null pointer used to slip through the size-1 check, which turned this
     into a span-level exception instead of an error. *)
  [<TestMethod>]
  member _.``[BinHandle] try read bytes at an unmapped address test``() =
    Assert.AreEqual(Error ErrorCase.InvalidMemoryRead,
                    hdl.TryReadBytes(unmapped, 4))
    Assert.AreEqual(Error ErrorCase.InvalidMemoryRead,
                    hdl.TryReadBytes(unmapped, 1))
    Assert.AreEqual(Error ErrorCase.InvalidMemoryRead,
                    emptyHdl.TryReadBytes(0UL, 4))

  [<TestMethod>]
  member _.``[BinHandle] try read bytes of a non-positive size test``() =
    Assert.AreEqual(Error ErrorCase.InvalidMemoryRead, hdl.TryReadBytes(0UL, 0))

  [<TestMethod>]
  member _.``[BinHandle] try read bytes through a skewed pointer test``() =
    Assert.AreEqual(Error ErrorCase.InvalidMemoryRead,
                    hdl.TryReadBytes(skewed, 32))

  [<TestMethod>]
  member _.``[BinHandle] try read bytes of a VM-only region test``() =
    let expected: Result<byte[], ErrorCase> = Ok(Array.zeroCreate 8)
    Assert.AreEqual(expected, hdl.TryReadBytes(vmOnly, 8))

  [<TestMethod>]
  member _.``[BinHandle] read integers within the image test``() =
    Assert.AreEqual<int64>(0x0706050403020100L, hdl.ReadInt(0UL, 8))
    Assert.AreEqual<uint64>(0x0706050403020100UL, hdl.ReadUInt(0UL, 8))
    Assert.AreEqual<int64>(0x03020100L, hdl.ReadInt(0UL, 4))

  [<TestMethod>]
  member _.``[BinHandle] try read integers at an unmapped address test``() =
    Assert.AreEqual(Error ErrorCase.InvalidMemoryRead,
                    hdl.TryReadInt(unmapped, 4))
    Assert.AreEqual(Error ErrorCase.InvalidMemoryRead,
                    hdl.TryReadUInt(unmapped, 4))

  [<TestMethod>]
  member _.``[BinHandle] try read an integer of an unsupported size test``() =
    Assert.AreEqual(Error ErrorCase.InvalidMemoryRead, hdl.TryReadInt(0UL, 3))

  [<TestMethod>]
  member _.``[BinHandle] read a NUL-terminated string test``() =
    Assert.AreEqual<string>("hi", strHdl.ReadASCII 0UL)
    Assert.AreEqual<string>("i", strHdl.ReadASCII 1UL)
    Assert.AreEqual<string>("", strHdl.ReadASCII 2UL)
    Assert.AreEqual(Ok "hi", strHdl.TryReadASCII 0UL)

  (* A string that runs to the end of the pointed region without a NUL yields
     what was read; only an unreadable start is an error. *)
  [<TestMethod>]
  member _.``[BinHandle] read an unterminated string test``() =
    Assert.AreEqual<string>("ab", strHdl.ReadASCII 3UL)
    Assert.AreEqual(Ok "ab", strHdl.TryReadASCII 3UL)

  (* This used to hand back an empty string, making an unmapped address
     indistinguishable from a genuinely empty one. *)
  [<TestMethod>]
  member _.``[BinHandle] try read a string at a bad pointer test``() =
    Assert.AreEqual(Error ErrorCase.InvalidMemoryRead,
                    hdl.TryReadASCII unmapped)
    Assert.AreEqual(Error ErrorCase.InvalidMemoryRead,
                    hdl.TryReadASCII BinFilePointer.Null)
    Assert.AreEqual(Error ErrorCase.InvalidMemoryRead, hdl.TryReadASCII vmOnly)
    Assert.AreEqual(Error ErrorCase.InvalidMemoryRead,
                    emptyHdl.TryReadASCII 0UL)

  (* Every failing read must surface the same exception type. A span-level
     ArgumentOutOfRangeException would fail these, since it derives from
     ArgumentException and ThrowsExactly rejects derived types. *)
  [<TestMethod>]
  member _.``[BinHandle] read bytes past the end raises test``() =
    Assert.ThrowsExactly<System.ArgumentException>(fun () ->
      hdl.ReadBytes(12UL, 8) |> ignore) |> ignore

  [<TestMethod>]
  member _.``[BinHandle] read bytes at an unmapped address raises test``() =
    Assert.ThrowsExactly<System.ArgumentException>(fun () ->
      hdl.ReadBytes(unmapped, 4) |> ignore) |> ignore

  [<TestMethod>]
  member _.``[BinHandle] read bytes through a skewed pointer raises test``() =
    Assert.ThrowsExactly<System.ArgumentException>(fun () ->
      hdl.ReadBytes(skewed, 32) |> ignore) |> ignore

  [<TestMethod>]
  member _.``[BinHandle] read an integer of a bad size raises test``() =
    Assert.ThrowsExactly<System.ArgumentException>(fun () ->
      hdl.ReadInt(0UL, 3) |> ignore) |> ignore

  [<TestMethod>]
  member _.``[BinHandle] read a string at a bad pointer raises test``() =
    Assert.ThrowsExactly<System.ArgumentException>(fun () ->
      hdl.ReadASCII unmapped |> ignore) |> ignore
    Assert.ThrowsExactly<System.ArgumentException>(fun () ->
      hdl.ReadASCII BinFilePointer.Null |> ignore) |> ignore
    Assert.ThrowsExactly<System.ArgumentException>(fun () ->
      hdl.ReadASCII vmOnly |> ignore) |> ignore
