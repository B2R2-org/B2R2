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
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd
open B2R2.MiddleEnd
open B2R2.RearEnd.BinExport
open B2R2.RearEnd.BinExport.BinExport2

[<TestClass>]
type BinExporterTests() =
  /// A function at zero that counts down edi in a loop, and then calls the
  /// function at 0x12.
  static let loopAndCall =
    [ "31c0" (* 00: xor eax, eax *)
      "85ff" (* 02: test edi, edi *)
      "7406" (* 04: jz 0xc *)
      "ffc0" (* 06: inc eax *)
      "ffcf" (* 08: dec edi *)
      "75fa" (* 0a: jnz 0x6 *)
      "e801000000" (* 0c: call 0x12 *)
      "c3" (* 11: ret *)
      "c3" (* 12: ret *) ]

  static let exportOf code =
    let bytes = Convert.FromHexString(String.concat "" code)
    let hdl = BinHandle.LoadRawImage(bytes, ISA "x64")
    BinExporter.build (BinaryBrew hdl)

  [<TestMethod>]
  member _.``BinExporter writes the address of a function entry``() =
    let addrs =
      (exportOf loopAndCall).Instructions |> Array.map (fun ins -> ins.Address)
    let none = None
    let expected =
      [| Some 0UL; none; none; none; none; none; none; none; Some 0x12UL |]
    CollectionAssert.AreEqual(expected, addrs)

  [<TestMethod>]
  member _.``BinExporter writes the address past a gap``() =
    let code =
      [ "eb01" (* 00: jmp 0x3 *)
        "cc" (* 02: int3, which nothing runs *)
        "c3" (* 03: ret *) ]
    let addrs =
      (exportOf code).Instructions |> Array.map (fun ins -> ins.Address)
    CollectionAssert.AreEqual([| Some 0UL; Some 3UL |], addrs)

  [<TestMethod>]
  member _.``BinExporter ranks the mnemonics by how often they occur``() =
    let export = exportOf loopAndCall
    let mnemonics =
      export.Instructions
      |> Array.map (fun ins -> export.Mnemonics[ins.MnemonicIndex])
    let expected =
      [| "xor"; "test"; "jz"; "inc"; "dec"; "jnz"; "call"; "ret"; "ret" |]
    CollectionAssert.AreEqual(expected, mnemonics)
    Assert.AreEqual<string>("ret", export.Mnemonics[0])

  [<TestMethod>]
  member _.``BinExporter lets a call end no basic block``() =
    let blocks =
      (exportOf loopAndCall).BasicBlocks
      |> Array.map (fun bbl -> bbl.InstructionRanges)
    let expected =
      [| [| { Begin = 0; End = 3 } |]
         [| { Begin = 3; End = 6 } |]
         [| { Begin = 6; End = 8 } |]
         [| { Begin = 8; End = 9 } |] |]
    CollectionAssert.AreEqual(expected, blocks)

  [<TestMethod>]
  member _.``BinExporter marks the kind of each edge and the back edges``() =
    let edge src dst kind isBack =
      { SourceBlock = src; TargetBlock = dst; Type = kind; IsBackEdge = isBack }
    let expected =
      [| { BasicBlockIndices = [| 0; 1; 2 |]
           EntryBasicBlockIndex = 0
           Edges =
             [| edge 0 1 FlowGraphEdgeType.ConditionFalse false
                edge 0 2 FlowGraphEdgeType.ConditionTrue false
                edge 1 1 FlowGraphEdgeType.ConditionTrue true
                edge 1 2 FlowGraphEdgeType.ConditionFalse false |] }
         { BasicBlockIndices = [| 3 |]
           EntryBasicBlockIndex = 3
           Edges = [||] } |]
    CollectionAssert.AreEqual(expected, (exportOf loopAndCall).FlowGraphs)

  [<TestMethod>]
  member _.``BinExporter writes the call graph and the targets of a call``() =
    let export = exportOf loopAndCall
    let targets =
      export.Instructions
      |> Array.choose (fun ins ->
        if Array.isEmpty ins.CallTargets then None else Some ins.CallTargets)
    CollectionAssert.AreEqual([| [| 0x12UL |] |], targets)
    let edges = [| { SourceVertex = 0; TargetVertex = 1 } |]
    CollectionAssert.AreEqual(edges, export.CallGraph.Edges)

  [<TestMethod>]
  member _.``BinExporter writes what the binary is and its sections``() =
    let before = DateTimeOffset.UtcNow.ToUnixTimeSeconds()
    let export = exportOf loopAndCall
    let after = DateTimeOffset.UtcNow.ToUnixTimeSeconds()
    Assert.AreEqual<string>("x86-64", export.Meta.ArchitectureName)
    Assert.IsInRange(before, after, export.Meta.Timestamp)
    let expected =
      [| { Address = 0UL
           Size = 0x13UL
           IsReadable = true
           IsWritable = true
           IsExecutable = true } |]
    CollectionAssert.AreEqual(expected, export.Sections)

  [<TestMethod>]
  member _.``BinExporter writes the globals that instructions access``() =
    let code =
      [ "8b051a000000" (* 00: mov eax, [rip+0x1a] *)
        "890518000000" (* 06: mov [rip+0x18], eax *)
        "83051500000001" (* 0c: add dword [rip+0x15], 1 *)
        "8b042500100000" (* 13: mov eax, [0x1000], which nothing maps *)
        "c3" (* 1a: ret *)
        String.replicate 0x15 "00" ]
    let expected =
      [| { InstructionIndex = 0; Address = 0x20UL }
         { InstructionIndex = 1; Address = 0x24UL }
         { InstructionIndex = 2; Address = 0x28UL } |]
    CollectionAssert.AreEqual(expected, (exportOf code).DataReferences)
