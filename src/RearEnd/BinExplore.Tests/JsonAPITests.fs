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
open B2R2
open B2R2.FrontEnd
open B2R2.MiddleEnd
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies
open B2R2.RearEnd.BinExplore

[<TestClass>]
type JsonAPITests() =
  (* push rbp; mov rbp, rsp; pop rbp; ret *)
  static let code = [| 0x55uy; 0x48uy; 0x89uy; 0xe5uy; 0x5duy; 0xc3uy |]

  static let isa = ISA(Architecture.Intel, WordSize.Bit64)

  static let brew = lazy BinaryBrew(BinHandle.LoadRawImage(code, isa))

  static let loaded =
    { new IBinarySource<DummyContext, DummyContext> with
        member _.GetBinaryBrew() = Ok(brew.Value :> BinaryBrew<_, _>) }

  static let unloaded =
    { new IBinarySource<DummyContext, DummyContext> with
        member _.GetBinaryBrew() = Error "No binary is loaded." }

  /// Returns the status of the given answer and its result.
  static let parse (answer: string) =
    use doc = JsonDocument.Parse answer
    let root = doc.RootElement
    root.GetProperty("status").GetInt32(), root.GetProperty("result").Clone()

  [<TestMethod>]
  member _.``A failed request is answered with why it failed``() =
    let expected = """{"status":1,"result":"No binary is loaded."}"""
    Assert.AreEqual<string>(expected, JsonAPI.getFilePath unloaded)
    Assert.AreEqual<string>(expected, JsonAPI.getFunctions unloaded true)

  (* The path used to be quoted before it was serialized, which left a client
     with a string holding a quoted string. *)
  [<TestMethod>]
  member _.``A file path is answered as a string``() =
    let status, result = parse (JsonAPI.getFilePath loaded)
    Assert.AreEqual<int>(0, status)
    Assert.AreEqual<string>(brew.Value.BinHandle.File.Path, result.GetString())

  [<TestMethod>]
  member _.``Bytes are answered in Base64``() =
    let status, result = parse (JsonAPI.getBytes loaded "0" "4")
    Assert.AreEqual<int>(0, status)
    Assert.AreEqual<string>("VUiJ5Q==", result.GetString())

  [<TestMethod>]
  member _.``Functions are answered by their IDs and names``() =
    let fn = brew.Value.Functions[0UL]
    let status, result = parse (JsonAPI.getFunctions loaded true)
    Assert.AreEqual<int>(0, status)
    Assert.AreEqual<int>(1, result.GetArrayLength())
    let answered = result[0]
    Assert.AreEqual<string>(fn.ID, answered.GetProperty("id").GetString())
    Assert.AreEqual<string>(fn.Name, answered.GetProperty("name").GetString())

  (* A graph used to be answered as a string of its JSON, which a client had
     to parse a second time. *)
  [<TestMethod>]
  member _.``A CFG is answered as an object``() =
    let status, result = parse (JsonAPI.getDisasmCFG loaded "0" "7.5" "14")
    Assert.AreEqual<int>(0, status)
    Assert.AreEqual(JsonValueKind.Object, result.ValueKind)
    Assert.AreEqual<int>(1, result.GetProperty("nodes").GetArrayLength())

  (* A chain used to be answered as a result nested in the result. *)
  [<TestMethod>]
  member _.``A data-flow chain is answered as an array``() =
    let answer = JsonAPI.getImmediateDataflowChain loaded "0" "1" "RBP"
    let status, result = parse answer
    Assert.AreEqual<int>(0, status)
    Assert.AreEqual(JsonValueKind.Array, result.ValueKind)
    for point in result.EnumerateArray() do
      Assert.AreEqual(JsonValueKind.Number, point.GetProperty("addr").ValueKind)
      Assert.AreEqual(JsonValueKind.Array, point.GetProperty("name").ValueKind)
