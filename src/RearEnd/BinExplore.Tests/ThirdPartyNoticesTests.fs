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
open System.Text.Json
open Microsoft.VisualStudio.TestTools.UnitTesting

[<TestClass>]
type ThirdPartyNoticesTests() =
  static let projectDir = Path.Combine(__SOURCE_DIRECTORY__, "..", "BinExplore")

  /// Tells whether the given files of a package include one that ships,
  /// rather than only the placeholder that stands for none.
  static let hasShippedFile (files: JsonElement) =
    files.EnumerateObject()
    |> Seq.exists (fun file -> not (file.Name.EndsWith "/_._"))

  /// Tells whether the given assets of a package hold a file that ships.
  static let ships (assets: JsonElement) =
    [ "runtime"; "native"; "runtimeTargets"; "resource" ]
    |> List.exists (fun kind ->
      match assets.TryGetProperty kind with
      | true, files -> hasShippedFile files
      | _ -> false)

  /// Tells whether the given library of the assets file is a package that
  /// BinExplore ships files of.
  static let isShippedPackage (library: JsonProperty) =
    library.Value.GetProperty("type").GetString() = "package"
    && ships library.Value

  /// Returns the IDs of the packages that BinExplore ships files of, from the
  /// assets file that its restore writes. A target without a runtime
  /// identifier lists the files of every runtime.
  static let shippedPackages () =
    let path = Path.Combine(projectDir, "obj", "project.assets.json")
    use document = JsonDocument.Parse(File.ReadAllText path)
    document.RootElement.GetProperty("targets").EnumerateObject()
    |> Seq.filter (fun target -> not (target.Name.Contains '/'))
    |> Seq.collect (fun target -> target.Value.EnumerateObject())
    |> Seq.filter isShippedPackage
    |> Seq.map (fun library -> library.Name.Split('/')[0])
    |> Set.ofSeq

  /// Returns the IDs of the packages that the notices list.
  static let listedPackages () =
    Path.Combine(projectDir, "Packaging", "THIRD-PARTY-NOTICES.txt")
    |> File.ReadLines
    |> Seq.filter (fun line -> line.StartsWith "  - ")
    |> Seq.map (fun line -> line.Substring 4)
    |> Set.ofSeq

  [<TestMethod>]
  member _.``The notices list every package that BinExplore ships``() =
    let shipped = shippedPackages ()
    let listed = listedPackages ()
    let missing = String.concat ", " (shipped - listed)
    let stale = String.concat ", " (listed - shipped)
    Assert.AreEqual("", missing, "Shipped but not in the notices")
    Assert.AreEqual("", stale, "In the notices but not shipped")
