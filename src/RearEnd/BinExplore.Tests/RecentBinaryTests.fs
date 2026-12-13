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

open System.Text.Json
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2.RearEnd.BinExplore

[<TestClass>]
type RecentBinaryTests() =
  static let whole = { FilePath = "/bin/ls"; SliceName = None }

  static let slice = { FilePath = "/bin/ls"; SliceName = Some "arm64e" }

  static let write recent =
    JsonText.ofWriter (fun writer -> RecentBinary.write writer recent)

  static let read (json: string) =
    use doc = JsonDocument.Parse json
    RecentBinary.read doc.RootElement

  (* A file opened whole is written as its path alone, which is all an older
     BinExplore wrote of any file, and so all it can read back. *)
  [<TestMethod>]
  member _.``A file opened whole is remembered by its path``() =
    Assert.AreEqual<string>("\"/bin/ls\"", write whole)

  [<TestMethod>]
  member _.``A path written by an older version is a file opened whole``() =
    Assert.AreEqual(whole, read "\"/bin/ls\"")

  [<TestMethod>]
  member _.``A slice is remembered by the name of its architecture``() =
    Assert.AreEqual(slice, read (write slice))

  [<TestMethod>]
  member _.``A slice remembered without its name is unreadable``() =
    Assert.ThrowsExactly<JsonException>(fun () ->
      read "{ \"path\": \"/bin/ls\" }" |> ignore) |> ignore
