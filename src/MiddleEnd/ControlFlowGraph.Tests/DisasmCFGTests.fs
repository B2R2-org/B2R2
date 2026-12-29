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

namespace B2R2.MiddleEnd.ControlFlowGraph.Tests

open System.Collections.Generic
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd.BinLifter
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph

/// Represents a stand-in instruction, which answers the address and the length
/// that building a DisasmCFG reads, and nothing else.
type private FakeInstruction(addr: Addr, len: uint32) =
  interface IInstruction with
    member _.Address = addr
    member _.Length = len
    member _.Extent = len
    member _.IsBranch = false
    member _.IsModeChanging = false
    member _.IsDirectBranch = false
    member _.IsIndirectBranch = false
    member _.IsCondBranch = false
    member _.IsCJmpOnTrue = false
    member _.IsCall = false
    member _.IsRET = false
    member _.IsPush = false
    member _.IsPop = false
    member _.IsInterrupt = false
    member _.IsExit = false
    member _.IsNop = false
    member _.IsInlinedAssembly = false
    member _.IsTerminator _ = false
    member _.DirectBranchTarget(_: byref<Addr>) = false
    member _.IndirectTrampolineAddr(_: byref<Addr>) = false
    member _.MemoryDereferences(_: byref<Addr[]>) = false
    member _.Immediate(_: byref<int64>) = false
    member _.GetNextInstrAddrs() = [||]
    member _.InterruptNum(_: byref<int64>) = false
    member _.Translate _ = [||]
    member _.TranslateToList _ = List()
    member _.Disasm(_: IDisasmBuilder) = ""
    member _.Disasm() = ""
    member _.Decompose _ = [||]

[<TestClass>]
type DisasmCFGTests() =
  let disasmBuilder =
    StringDisasmBuilder(false, null, WordSize.Bit64) :> IDisasmBuilder

  let liftedIns addr len =
    { Original = FakeInstruction(addr, len) :> IInstruction
      Stmts = [||]
      BBLAddr = addr }

  let addBlock (g: LowUIRCFG) addr idx inss =
    g.AddVertex(LowUIRBasicBlock.CreateRegular(inss, ProgramPoint(addr, idx)))

  let addCallee (g: LowUIRCFG) addr =
    let rundown: BinIR.LowUIR.Stmt[] = [||]
    let summary = FunctionSummary(addr, 0, rundown, false, UnknownNoRet)
    g.AddVertex(LowUIRBasicBlock.CreateAbstract(ProgramPoint(addr, 0), summary))

  let addrOf (v: IVertex<DisasmBasicBlock>) = v.VData.Internals.PPoint.Address

  let edgeAddrs (g: DisasmCFG) =
    g.Edges
    |> Array.map (fun e -> addrOf e.First, addrOf e.Second)
    |> Array.sort

  (* An instruction carrying an intra-jump has its block cut in two, and the
     cut halves share the one address. A path leading from the second half back
     to the first is a path that reaches the first block twice, and the block
     it falls through to is a block the traversal must still take in hand once,
     lest the merged block come to hold an edge onto itself. *)
  [<TestMethod>]
  member _.``DisasmCFG Intra Jump Loop Test``() =
    let g = LowUIRCFG.create Mutable
    let head = liftedIns 0x1000UL 2u
    let v1 = addBlock g 0x1000UL 0 [| head |]
    let v2 = addBlock g 0x1000UL 1 [| head |]
    let v3 = addBlock g 0x3000UL 0 [| liftedIns 0x3000UL 2u |]
    let v4 = addBlock g 0x1002UL 0 [| liftedIns 0x1002UL 2u |]
    g.AddEdge(v1, v2, IntraJmpEdge)
    g.AddEdge(v2, v3, InterJmpEdge)
    g.AddEdge(v3, v1, InterJmpEdge)
    g.AddEdge(v1, v4, FallThroughEdge)
    g.SetRoots [ v1 ]
    let dcfg = DisasmCFG.create disasmBuilder g
    let merged = dcfg.FindVertexBy(fun v -> addrOf v = 0x1000UL)
    Assert.AreEqual<int>(2, dcfg.VertexCount)
    Assert.AreEqual<int>(2, merged.VData.Internals.Instructions.Length)
    let expected = [| 0x1000UL, 0x3000UL; 0x3000UL, 0x1000UL |]
    CollectionAssert.AreEqual(expected, edgeAddrs dcfg)

  (* An instruction carrying an intra-jump in the middle of its block, such as
     a DIV checking its divisor, leaves its first half in that block, while the
     halves past the cut sit at the address of the instruction. They all belong
     to the one block, which then runs on through the block that the last half
     falls through to, rather than leaving a block that nothing enters. *)
  [<TestMethod>]
  member _.``DisasmCFG Mid-Block Intra Jump Test``() =
    let g = LowUIRCFG.create Mutable
    let div = liftedIns 0x1002UL 3u
    let v1 = addBlock g 0x1000UL 0 [| liftedIns 0x1000UL 2u; div |]
    let v2 = addBlock g 0x1002UL 2 [| div |]
    let v3 = addBlock g 0x1002UL 4 [| div |]
    let v4 = addBlock g 0x1005UL 0 [| liftedIns 0x1005UL 2u |]
    let v5 = addBlock g 0x3000UL 0 [| liftedIns 0x3000UL 2u |]
    g.AddEdge(v1, v2, IntraCJmpTrueEdge)
    g.AddEdge(v1, v3, IntraCJmpFalseEdge)
    g.AddEdge(v3, v2, IntraCJmpFalseEdge)
    g.AddEdge(v3, v4, FallThroughEdge)
    g.AddEdge(v4, v5, InterJmpEdge)
    g.SetRoots [ v1 ]
    let dcfg = DisasmCFG.create disasmBuilder g
    let merged = dcfg.FindVertexBy(fun v -> addrOf v = 0x1000UL)
    Assert.AreEqual<int>(2, dcfg.VertexCount)
    Assert.AreEqual<int>(3, merged.VData.Internals.Instructions.Length)
    let expected = [| 0x1000UL, 0x3000UL |]
    CollectionAssert.AreEqual(expected, edgeAddrs dcfg)

  (* A call that an exception filter guards returns to the code after it and
     to the filter, both through the vertex of the callee. The call block gets
     an edge to each, and it takes in neither, as the exception would leave
     from the middle of a merged block rather than from its end. *)
  [<TestMethod>]
  member _.``DisasmCFG Call Returning Along Two Edges Test``() =
    let g = LowUIRCFG.create Mutable
    let v1 = addBlock g 0x1000UL 0 [| liftedIns 0x1000UL 2u |]
    let callee = addCallee g 0x5000UL
    let v2 = addBlock g 0x1002UL 0 [| liftedIns 0x1002UL 2u |]
    let v3 = addBlock g 0x2000UL 0 [| liftedIns 0x2000UL 2u |]
    g.AddEdge(v1, callee, CallEdge)
    g.AddEdge(callee, v2, ExceptionFallThroughEdge)
    g.AddEdge(callee, v3, ExceptionFilterEdge)
    g.SetRoots [ v1 ]
    let dcfg = DisasmCFG.create disasmBuilder g
    Assert.AreEqual<int>(3, dcfg.VertexCount)
    let expected = [| 0x1000UL, 0x1002UL; 0x1000UL, 0x2000UL |]
    CollectionAssert.AreEqual(expected, edgeAddrs dcfg)

  [<TestMethod>]
  member _.``A released block reparses only the requested last instruction``() =
    let stmts = [| BinIR.LowUIR.AST.ismark 1u; BinIR.LowUIR.AST.iemark 1u |]
    let reads = ResizeArray<Addr * int>()
    let rows =
      [| for addr, len in [ 100UL, 2u; 102UL, 3u ] do
           { liftedIns addr len with Stmts = stmts; BBLAddr = 100UL } |]
    let make canReparse =
      let replay =
        { new ILiftingReplayable with
            member _.CanReparse = canReparse
            member _.Reparse(addr, n) =
              reads.Add(addr, n)
              let offset = if addr = 100UL then 0 else 1
              Array.init n (fun i -> rows[i + offset].Original)
            member _.Replay(ins, _) = Array.create ins.Length stmts }
      let labels = System.Collections.Immutable.ImmutableDictionary.Empty
      let pp = ProgramPoint(100UL, 0)
      let counters = Array.create 2 { TempVars = 0; Labels = 0 }
      LowUIRBasicBlock.CreateRegular(rows, pp, labels, replay, counters)
    let block = make true
    block.ReleaseStatements()
    reads.Clear()
    Assert.AreEqual(true, block.ContainsInstructionAddress 100UL)
    Assert.AreEqual(true, block.ContainsInstructionAddress 102UL)
    Assert.AreEqual(false, block.ContainsInstructionAddress 99UL)
    Assert.AreEqual(false, block.ContainsInstructionAddress 103UL)
    Assert.AreEqual(false, block.ContainsInstructionAddress 105UL)
    Assert.AreEqual(0, reads.Count)
    Assert.AreEqual(false, block.ContainsInstructionAddress 101UL)
    Assert.AreEqual(1, reads.Count)
    Assert.AreEqual((100UL, 2), reads[0])
    reads.Clear()
    Assert.AreEqual(104UL, block.Internals.Range.Max)
    Assert.AreEqual(0, reads.Count)
    Assert.AreEqual(102UL, block.Internals.LastInstruction.Address)
    Assert.AreEqual(1, reads.Count)
    Assert.AreEqual((102UL, 1), reads[0])
    let lifted = block.Internals.LiftedInstructions
    reads.Clear()
    Assert.AreSame(lifted[1].Original, block.Internals.LastInstruction)
    let fixedBlock = make false
    fixedBlock.ReleaseStatements()
    Assert.AreSame(rows[1].Original, fixedBlock.Internals.LastInstruction)
    Assert.AreEqual(0, reads.Count)
