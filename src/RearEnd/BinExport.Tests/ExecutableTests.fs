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

namespace B2R2.RearEnd.BinExport.Tests

open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd
open B2R2.FrontEnd.BinFile
open B2R2.RearEnd.BinExport
open B2R2.RearEnd.BinExport.BinExport2

[<TestClass>]
type ExecutableTests() =
  static let section name addr size perm =
    { Name = name
      Address = addr
      Size = size
      Offset = None
      FileSize = size
      Permission = perm
      Kind = UnknownSection }

  static let nameOf isaName = Executable.architectureName (ISA(isaName: string))

  [<TestMethod>]
  member _.``Executable names the architecture along with the word size``() =
    let cases =
      [| "x86", "x86-32"
         "x64", "x86-64"
         "armv7", "ARM-32"
         "thumb", "ARM-32"
         "aarch64", "ARM-64"
         "mips64", "MIPS-64"
         "ppc32", "PowerPC-32" |]
    let names = cases |> Array.map (fst >> nameOf)
    CollectionAssert.AreEqual(Array.map snd cases, names)

  [<TestMethod>]
  member _.``Executable names other architectures as B2R2 does``() =
    let names =
      [| "riscv64"; "sparc32"; "s390x" |] |> Array.map nameOf
    CollectionAssert.AreEqual([| "RISCV-64"; "SPARC-32"; "S390-64" |], names)

  [<TestMethod>]
  member _.``Executable identifies the binary by the SHA-256 of its bytes``() =
    let hdl = BinHandle.LoadRawImage("abc"B, ISA "x64")
    let meta = Executable.meta hdl.File 42L
    Assert.AreEqual<string>("", meta.ExecutableName)
    let sha256 =
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    Assert.AreEqual<string>(sha256, meta.ExecutableId)
    Assert.AreEqual<string>("x86-64", meta.ArchitectureName)
    Assert.AreEqual<int64>(42L, meta.Timestamp)

  [<TestMethod>]
  member _.``Executable leaves out sections that take no memory``() =
    let rx = Permission.Readable ||| Permission.Executable
    let rw = Permission.Readable ||| Permission.Writable
    let sections =
      [ section ".text" 0x1000UL 0x20UL rx
        section ".comment" 0UL 0x10UL (enum 0)
        section ".tm_clone_table" 0x2000UL 0UL rw
        section ".data" 0x2000UL 0x8UL rw ]
      |> Executable.toSections
    let expected =
      [| { Address = 0x1000UL
           Size = 0x20UL
           IsReadable = true
           IsWritable = false
           IsExecutable = true }
         { Address = 0x2000UL
           Size = 0x8UL
           IsReadable = true
           IsWritable = true
           IsExecutable = false } |]
    CollectionAssert.AreEqual(expected, sections)

  [<TestMethod>]
  member _.``Executable takes the segment of a binary with no sections``() =
    let hdl = BinHandle.LoadRawImage("abc"B, ISA "x64")
    let expected =
      [| { Address = 0UL
           Size = 3UL
           IsReadable = true
           IsWritable = true
           IsExecutable = true } |]
    CollectionAssert.AreEqual(expected, Executable.sections hdl.File)
