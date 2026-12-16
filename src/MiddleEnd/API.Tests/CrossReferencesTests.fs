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

namespace B2R2.MiddleEnd.Tests

open System.Threading
open System.Threading.Tasks
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd
open B2R2.MiddleEnd
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies

[<TestClass>]
type CrossReferencesTests() =
  (* The function at 0x18 is one that only a jump reaches, which takes it for a
     tail call as the identification knows a function to start there. *)
  static let code =
    [ "e80b000000" (* 00: call 0x10 *)
      "890525000000" (* 05: mov [rip+0x25], eax *)
      "e908000000" (* 0b: jmp 0x18 *)
      "8b051a000000" (* 10: mov eax, [rip+0x1a] *)
      "c3" (* 16: ret *)
      "cc" (* 17: int3 *)
      "e8f3ffffff" (* 18: call 0x10 *)
      "c3" (* 1d: ret *)
      String.replicate 0x16 "00" ]

  static let brew =
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let hdl = BinHandle.LoadRawImage(bytes, ISA "x64")
    let funcId =
      { new IFunctionIdentifiable with
          member _.Identify() = [| 0x0UL; 0x18UL |] }
    BinaryBrew(hdl, funcId, CFGRecovery())

  static let xref source fn target kind =
    { Source = source; FunctionEntry = fn; Target = target; Kind = kind }

  static let xrefs = CrossReferences.create brew (ParallelOptions()) ignore

  [<TestMethod>]
  member _.``A call is a cross reference to its callee``() =
    let expected =
      [| xref 0x00UL 0x00UL 0x10UL CrossReferenceKind.Call
         xref 0x18UL 0x18UL 0x10UL CrossReferenceKind.Call |]
    CollectionAssert.AreEqual(expected, xrefs.To(0x10UL))

  [<TestMethod>]
  member _.``A tail call is a jump to its callee``() =
    let expected = [| xref 0x0bUL 0x00UL 0x18UL CrossReferenceKind.Jump |]
    CollectionAssert.AreEqual(expected, xrefs.To(0x18UL))

  [<TestMethod>]
  member _.``The globals that instructions access are cross references``() =
    let expected =
      [| xref 0x05UL 0x00UL 0x30UL CrossReferenceKind.Write
         xref 0x10UL 0x10UL 0x30UL CrossReferenceKind.Read |]
    CollectionAssert.AreEqual(expected, xrefs.To(0x30UL))

  [<TestMethod>]
  member _.``An instruction refers to what it calls``() =
    let expected = [| xref 0x00UL 0x00UL 0x10UL CrossReferenceKind.Call |]
    CollectionAssert.AreEqual(expected, xrefs.From(0x00UL))

  [<TestMethod>]
  member _.``What nothing refers to has no cross references``() =
    Assert.AreEqual(0, xrefs.To(0x16UL).Length)
    Assert.AreEqual(0, xrefs.From(0x16UL).Length)

  [<TestMethod>]
  member _.``The cross references of calls leave the data out``() =
    let calls = CrossReferences.ofCalls brew
    Assert.AreEqual(2, calls.To(0x10UL).Length)
    Assert.AreEqual(0, calls.To(0x30UL).Length)

  [<TestMethod>]
  member _.``Collecting tells as each function is done``() =
    let finished = ref 0
    let onDone () = Interlocked.Increment(&finished.contents) |> ignore
    CrossReferences.create brew (ParallelOptions()) onDone |> ignore
    Assert.AreEqual(brew.Functions.Count, finished.Value)

  [<TestMethod>]
  member _.``The cross references of a function are its own``() =
    let fn = brew.Functions[0x10UL]
    let expected = [| xref 0x10UL 0x10UL 0x30UL CrossReferenceKind.Read |]
    let file = brew.BinHandle.File
    CollectionAssert.AreEqual(expected, CrossReferences.ofFunction file fn)
