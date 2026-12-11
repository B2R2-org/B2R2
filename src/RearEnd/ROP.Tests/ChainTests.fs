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

namespace B2R2.RearEnd.ROP.Tests

open System
open System.IO
open System.IO.Compression
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd
open B2R2.RearEnd.ROP

[<TestClass>]
type ChainTests() =
  /// Reads the named binary out of its zip among the ELF fixtures, which live
  /// next to the BinFile tests and are reused here.
  static let readELFFixture name =
    let path =
      AppDomain.CurrentDomain.BaseDirectory
      + "../../../../../FrontEnd/BinFile.Tests/ELF/" + name + ".zip"
    use archive = ZipFile.OpenRead path
    use stream = archive.GetEntry(name).Open()
    use ms = new MemoryStream()
    stream.CopyTo ms
    ms.ToArray()

  /// A chain reuses "/bin/sh" when the binary holds it, which is looked for in
  /// every readable segment. The last one of elf_x86 ends in four bytes of
  /// .bss the file does not hold, and reading them raised, so a binary without
  /// the string got an error rather than an answer. This one has no gadgets
  /// for a shell either.
  [<TestMethod>]
  member _.``Shell chain looks for its string only in file bytes test``() =
    let hdl = BinHandle.LoadFileBytes(readELFFixture "elf_x86", ISA "x86")
    let rop = ROPHandle.init hdl 0UL
    Assert.AreEqual<ROPValue[] option>(None, ROPHandle.execShell rop)
