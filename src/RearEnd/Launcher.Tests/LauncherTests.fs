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

namespace B2R2.RearEnd.Launcher.Tests

open System
open System.IO
open System.IO.Compression
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2.RearEnd

[<TestClass>]
type LauncherTests() =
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

  /// Writes the given bytes to a file of their own, hands its path to the given
  /// function, and removes the file afterwards.
  static let withFile (bytes: byte[]) f =
    let path = Path.GetTempFileName()
    try
      File.WriteAllBytes(path, bytes)
      f path
    finally
      File.Delete path

  /// An app name the launcher does not know is most likely a typo, yet it used
  /// to end in NotImplementedException and a stack trace.
  [<TestMethod>]
  member _.``An unknown app name fails without raising``() =
    Assert.AreEqual<int>(1, Launcher.handleCommands "assemble" [||])

  /// Transformer tells users to run it as `b2r2 transformer`, so the launcher
  /// has to know that name.
  [<TestMethod>]
  member _.``The transformer app is reachable by name``() =
    let exitCode = Launcher.handleCommands "transformer" [| "--help" |]
    Assert.AreEqual<int>(0, exitCode)

  /// Saying that a NOBITS section has no bytes used to leave the table in two
  /// columns, so the instructions of any later section failed to print. A
  /// .tbss sits ahead of the PLT on SPARC, PA-RISC and PowerPC; here the
  /// .interp of elf_x64_exec, retyped as NOBITS, sits ahead of .init instead.
  [<TestMethod>]
  member _.``Disasm prints code after a NOBITS section``() =
    let bytes = readELFFixture "elf_x64_exec"
    let shoff = int (BitConverter.ToUInt64(bytes, 0x28))
    let shentsize = int (BitConverter.ToUInt16(bytes, 0x3a))
    let interp = shoff + shentsize (* section 1 *)
    BitConverter.GetBytes(8u).CopyTo(bytes, interp + 4) (* SHT_NOBITS *)
    withFile bytes (fun path ->
      Assert.AreEqual<int>(0, Launcher.handleCommands "disasm" [| path |]))

  [<TestMethod>]
  member _.``Binexport writes the export beside the binary``() =
    withFile (readELFFixture "elf_x64_exec") (fun path ->
      let output = path + ".BinExport"
      try
        let exitCode = Launcher.handleCommands "binexport" [| path |]
        Assert.AreEqual<int>(0, exitCode)
        Assert.AreEqual<byte>(0x0auy, (File.ReadAllBytes output)[0])
      finally
        File.Delete output)

  [<TestMethod>]
  member _.``Binexport writes the export where -o says``() =
    withFile (readELFFixture "elf_x64_exec") (fun path ->
      let output = Path.GetTempFileName()
      try
        let args = [| "-o"; output; path |]
        Assert.AreEqual<int>(0, Launcher.handleCommands "binexport" args)
        Assert.AreEqual<byte>(0x0auy, (File.ReadAllBytes output)[0])
        Assert.AreEqual<bool>(false, File.Exists(path + ".BinExport"))
      finally
        File.Delete output)

  /// One output path cannot hold the exports of two binaries.
  [<TestMethod>]
  member _.``Binexport takes -o only along with a single binary``() =
    withFile [| 0xc3uy |] (fun a ->
      withFile [| 0xc3uy |] (fun b ->
        let args = [| "-o"; "a.BinExport"; a; b |]
        Assert.AreEqual<int>(1, Launcher.handleCommands "binexport" args)))
