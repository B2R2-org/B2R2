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

open System
open System.Collections.Generic
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd
open B2R2.MiddleEnd
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.RearEnd.BinExport
open B2R2.RearEnd.BinExport.BinExport2

[<TestClass>]
type CallsTests() =
  /// Returns the functions that B2R2 recovers from the given x86-64 code.
  static let functionsOf code =
    let bytes = Convert.FromHexString(String.concat "" code)
    let hdl = BinHandle.LoadRawImage(bytes, ISA "x64")
    (BinaryBrew hdl).Functions.Sequence |> Seq.toArray

  /// Returns an imported function at the given address with the given name.
  static let imported addr name =
    Function(addr, name, UnknownNoRet, HashSet(), [||], true)

  [<TestMethod>]
  member _.``Calls links a call site to its callee``() =
    let calls =
      [ "e801000000" (* 00: call 0x6 *)
        "c3" (* 05: ret *)
        "c3" (* 06: ret *) ]
      |> functionsOf
      |> Calls.build
    let vertex addr =
      { Address = addr
        Type = CallGraphVertexType.Normal
        MangledName = None
        DemangledName = None }
    let expected =
      { Vertices = [| vertex 0UL; vertex 6UL |]
        Edges = [| { SourceVertex = 0; TargetVertex = 1 } |] }
    Assert.AreEqual<CallGraph>(expected, calls.CallGraph)
    CollectionAssert.AreEqual([| 6UL |], calls.CallTargets[0UL])

  [<TestMethod>]
  member _.``Calls gives every call site an edge of its own``() =
    let calls =
      [ "e807000000" (* 00: call 0xc *)
        "e802000000" (* 05: call 0xc *)
        "c3" (* 0a: ret *)
        "90" (* 0b: nop *)
        "c3" (* 0c: ret *) ]
      |> functionsOf
      |> Calls.build
    let edge = { SourceVertex = 0; TargetVertex = 1 }
    CollectionAssert.AreEqual([| edge; edge |], calls.CallGraph.Edges)

  [<TestMethod>]
  member _.``Calls names a function only by a name of its own``() =
    let fns =
      [| imported 0x10UL (Addr.toFuncName 0x10UL)
         imported 0x20UL "printf"
         imported 0x30UL "_Z3foov" |]
    let names =
      (Calls.build fns).CallGraph.Vertices
      |> Array.map (fun v -> v.Type, v.MangledName, v.DemangledName)
    let imports = CallGraphVertexType.Imported
    let expected =
      [| imports, None, None
         imports, Some "printf", None
         imports, Some "_Z3foov", Some "foo()" |]
    CollectionAssert.AreEqual(expected, names)
