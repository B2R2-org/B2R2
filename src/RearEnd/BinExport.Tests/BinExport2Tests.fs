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
open B2R2.RearEnd.BinExport
open B2R2.RearEnd.BinExport.BinExport2

[<TestClass>]
type BinExport2Tests() =
  static let meta =
    { ExecutableName = "ls"
      ExecutableId = "ab"
      ArchitectureName = "x86-64"
      Timestamp = 1L }

  /// The meta information above as written.
  static let metaHex = "0a120a026c73120261621a067838362d36342001"

  /// An empty call graph as written.
  static let callGraphHex = "4200"

  /// Returns the bytes of the given export.
  static let bytesOf export =
    let writer = ProtobufWriter()
    BinExport2.write writer export
    writer.ToArray()

  /// Asserts that the given export is written as the given hex strings in a
  /// row.
  static let assertWritten hexes export =
    let expected = Convert.FromHexString(String.concat "" hexes)
    CollectionAssert.AreEqual(expected, bytesOf export)

  [<TestMethod>]
  member _.``BinExport2 writes the meta information and the call graph``() =
    BinExport2.empty meta |> assertWritten [ metaHex; callGraphHex ]

  [<TestMethod>]
  member _.``BinExport2 leaves out the default type of an expression``() =
    let imm =
      { Type = ExpressionType.ImmediateInt
        Symbol = None
        Immediate = Some 16UL
        ParentIndex = None }
    { BinExport2.empty meta with Expressions = [| imm |] }
    |> assertWritten [ metaHex; "12021810"; callGraphHex ]

  [<TestMethod>]
  member _.``BinExport2 writes an expression under its parent``() =
    let reg =
      { Type = ExpressionType.Register
        Symbol = Some "rax"
        Immediate = None
        ParentIndex = Some 0 }
    { BinExport2.empty meta with Expressions = [| reg |] }
    |> assertWritten [ metaHex; "1209080512037261782000"; callGraphHex ]

  [<TestMethod>]
  member _.``BinExport2 writes operands and mnemonics``() =
    { BinExport2.empty meta with
        Operands = [| { ExpressionIndices = [| 0; 1 |] } |]
        Mnemonics = [| "mov" |] }
    |> assertWritten [ metaHex; "1a0408000801"; "22050a036d6f76"; callGraphHex ]

  [<TestMethod>]
  member _.``BinExport2 leaves out an address and a zero mnemonic index``() =
    let first =
      { Address = Some 0x1000UL
        CallTargets = [| 0x2000UL |]
        MnemonicIndex = 0
        OperandIndices = [| 0 |]
        RawBytes = [| 0xc3uy |] }
    let second =
      { Address = None
        CallTargets = [||]
        MnemonicIndex = 1
        OperandIndices = [||]
        RawBytes = [| 0x90uy |] }
    { BinExport2.empty meta with Instructions = [| first; second |] }
    |> assertWritten
         [ metaHex
           "2a0b08802010804020002a01c3"
           "2a0518012a0190"
           callGraphHex ]

  [<TestMethod>]
  member _.``BinExport2 leaves out the end of a range of one instruction``() =
    let ranges = [| { Begin = 0; End = 3 }; { Begin = 5; End = 6 } |]
    { BinExport2.empty meta with
        BasicBlocks = [| { InstructionRanges = ranges } |] }
    |> assertWritten [ metaHex; "320a0a04080010030a020805"; callGraphHex ]

  [<TestMethod>]
  member _.``BinExport2 writes a flow graph with its entry last``() =
    let edges =
      [| { SourceBlock = 0
           TargetBlock = 1
           Type = FlowGraphEdgeType.ConditionTrue
           IsBackEdge = false }
         { SourceBlock = 1
           TargetBlock = 0
           Type = FlowGraphEdgeType.Unconditional
           IsBackEdge = true } |]
    let flowGraph =
      { BasicBlockIndices = [| 0; 1 |]
        EntryBasicBlockIndex = 0
        Edges = edges }
    { BinExport2.empty meta with FlowGraphs = [| flowGraph |] }
    |> assertWritten
         [ metaHex
           "3a1608000801120608001001180112060801100020011800"
           callGraphHex ]

  [<TestMethod>]
  member _.``BinExport2 writes the names and the type of a function``() =
    let main =
      { Address = 0x1000UL
        Type = CallGraphVertexType.Normal
        MangledName = Some "main"
        DemangledName = None }
    let foo =
      { Address = 0x2000UL
        Type = CallGraphVertexType.Imported
        MangledName = Some "_Z3foov"
        DemangledName = Some "foo()" }
    let callGraph =
      { Vertices = [| main; foo |]
        Edges = [| { SourceVertex = 0; TargetVertex = 1 } |] }
    { BinExport2.empty meta with CallGraph = callGraph }
    |> assertWritten
         [ metaHex
           "42280a090880201a046d61696e0a1508804010021a075f5a33666f6f76"
           "2205666f6f2829120408001001" ]

  [<TestMethod>]
  member _.``BinExport2 writes sections and data references last``() =
    let section =
      { Address = 0x1000UL
        Size = 0x20UL
        IsReadable = true
        IsWritable = false
        IsExecutable = true }
    { BinExport2.empty meta with
        Sections = [| section |]
        DataReferences = [| { InstructionIndex = 3; Address = 0x4000UL } |] }
    |> assertWritten
         [ metaHex
           callGraphHex
           "6a0b0880201020180120002801"
           "7a06080310808001" ]
