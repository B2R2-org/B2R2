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

open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd
open B2R2.MiddleEnd.ControlFlowAnalysis

[<TestClass>]
type DataReadsTests() =
  /// Represents a raw x64 image of four returns, each a block of its own.
  let hdl = BinHandle.LoadRawImage(Array.create 4 0xc3uy, ISA "x64")

  let instrs = InstructionCollection(LinearSweepInstructionCollector hdl)

  let factory = BBLFactory(hdl, instrs)

  let blockAt addr =
    factory.ScanBBLs [ addr ] |> ignore
    factory.Find(ProgramPoint(addr, 0))

  let mutable count = 0

  /// Has each block read the address 0x100 past its own.
  let reads =
    DataReads(fun addrs bbl ->
      count <- count + 1
      addrs.Add(bbl.Internals.BlockAddress + 0x100UL) |> ignore)

  let check expected =
    let actual = reads.Addresses |> Seq.sort |> Seq.toList
    Assert.AreEqual<Addr list>(expected, actual)

  /// Checks that each block is read once for its data, however often something
  /// asks for the data.
  [<TestMethod>]
  member _.``Each block is read once``() =
    reads.Add(blockAt 0x0UL)
    check [ 0x100UL ]
    reads.Add(blockAt 0x1UL)
    for _ in 1 .. 2 do check [ 0x100UL; 0x101UL ]
    Assert.AreEqual<int>(2, count)

  /// Checks that a block counts for nothing if the CFG drops it before anything
  /// asks for the data, as it drops a block that only a jump to another
  /// function led to.
  [<TestMethod>]
  member _.``A block dropped at once reads nothing``() =
    reads.Add(blockAt 0x0UL)
    reads.Add(blockAt 0x1UL)
    reads.Remove(blockAt 0x1UL)
    check [ 0x100UL ]
    Assert.AreEqual<int>(1, count)
