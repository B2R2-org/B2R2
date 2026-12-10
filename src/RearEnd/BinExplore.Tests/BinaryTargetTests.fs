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


namespace B2R2.RearEnd.BinExplore.Tests

open System.IO
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd.BinFile
open B2R2.RearEnd.BinExplore

[<TestClass>]
type BinaryTargetTests() =
  static let x64 = ISA(Architecture.Intel, WordSize.Bit64)

  static let arm64 = ISA(Architecture.ARMv8, WordSize.Bit64)

  /// A universal binary of x86_64 and x86_64h, two slices of one ISA.
  static let twinX64 =
    FatImage.ofSlices [| FatImage.X64, 3u; FatImage.X64, 8u |]

  /// Writes the given bytes to a file of their own, hands its path to the given
  /// function, and removes the file afterwards.
  static let withFile (bytes: byte[]) f =
    let path = Path.GetTempFileName()
    try
      File.WriteAllBytes(path, bytes)
      f path
    finally
      File.Delete path

  static let sliceIndexOf = function
    | Resolved target -> target.Slice |> Option.map (fun s -> s.Index)
    | resolution -> failwith $"Unresolved: {resolution}"

  [<TestMethod>]
  member _.``A file other than a universal binary needs no slice``() =
    withFile [| 0x90uy; 0xc3uy |] (fun path ->
      Assert.AreEqual(None, BinaryTarget.resolve None path |> sliceIndexOf))

  (* No slice of a universal binary is picked unasked, since what the reader
     sees at an address depends on which one was. *)
  [<TestMethod>]
  member _.``Slices of a universal binary are asked about``() =
    withFile twinX64 (fun path ->
      match BinaryTarget.resolve None path with
      | Ambiguous slices ->
        let names = slices |> Array.map (fun s -> s.ArchName)
        CollectionAssert.AreEqual([| "x86_64"; "x86_64h" |], names)
      | resolution ->
        Assert.Fail $"Not asked about: {resolution}")

  [<TestMethod>]
  member _.``An ISA given picks the first slice of it``() =
    withFile twinX64 (fun path ->
      let resolution = BinaryTarget.resolve (Some x64) path
      Assert.AreEqual(Some 0, sliceIndexOf resolution))

  [<TestMethod>]
  member _.``The only supported slice needs no asking``() =
    let bytes = FatImage.ofSlices [| FatImage.PPC, 0u; FatImage.X64, 3u |]
    withFile bytes (fun path ->
      Assert.AreEqual(Some 1, BinaryTarget.resolve None path |> sliceIndexOf))

  [<TestMethod>]
  member _.``A universal binary without a slice of the ISA is not opened``() =
    let bytes = FatImage.ofSlices [| FatImage.X64, 3u |]
    withFile bytes (fun path ->
      match BinaryTarget.resolve (Some arm64) path with
      | Unresolvable _ -> ()
      | resolution -> Assert.Fail $"Resolved: {resolution}")

  [<TestMethod>]
  member _.``A slice is chosen by its name or by its index``() =
    withFile twinX64 (fun path ->
      let indexOf spec = BinaryTarget.choose path spec |> sliceIndexOf
      Assert.AreEqual(Some 1, indexOf "x86_64h")
      Assert.AreEqual(Some 1, indexOf "1")
      match BinaryTarget.choose path "arm64" with
      | Unresolvable _ -> ()
      | resolution -> Assert.Fail $"Chosen: {resolution}")

  (* Several slices of one file may be open at once, each a binary of its own,
     while opening the same slice again finds the one already open. *)
  [<TestMethod>]
  member _.``Two slices of one file are two binaries``() =
    let slices = FatSlice.parseAll twinX64
    let target i = { Path = "/a/b"; Slice = Some slices[i] }
    let comparer = BinaryTarget.comparer
    Assert.AreEqual<bool>(false, comparer.Equals(target 0, target 1))
    Assert.AreEqual<bool>(true, comparer.Equals(target 1, target 1))
    let hash i = comparer.GetHashCode(target i)
    Assert.AreEqual<int>(hash 1, hash 1)
