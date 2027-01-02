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

open System.Collections.Generic
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowGraph

[<TestClass>]
type GapSearchTests() =
  /// Represents a raw x64 image of sixteen returns, each of which is a block of
  /// its own, so that any set of them may be the blocks of a function.
  let hdl = BinHandle.LoadRawImage(Array.create 16 0xc3uy, ISA "x64")

  let instrs = InstructionCollection(LinearSweepInstructionCollector hdl)

  let factory = BBLFactory(hdl, instrs)

  let cfg = LowUIRCFG.create Mutable

  let search = GapSearch(hdl, 0x0UL, factory)

  let jmptbls = Dictionary<Addr, JmpTableInfo>()

  let mutable scans = 0

  let scan addr =
    scans <- scans + 1
    Result.isOk (factory.ScanBBLs [ addr ])

  /// Has both the CFG and the search take in the block at the given address.
  let add addr =
    factory.ScanBBLs [ addr ] |> ignore
    let v = cfg.AddVertex(factory.Find(ProgramPoint(addr, 0)))
    search.Add v
    v

  /// Has both the CFG and the search drop the given vertex.
  let remove v =
    search.Remove v
    cfg.RemoveVertex v

  /// Finds the gaps up to the end of the image, as pairs of addresses.
  let findGaps () =
    search.FindGaps(cfg, jmptbls, 0x10UL, false, scan)
    |> Array.map _.ToTuple()
    |> Array.toList

  /// Adds a jump table of the given number of bytes at the given address.
  let addTable addr size =
    jmptbls[addr] <-
      { InsAddr = 0x0UL
        JumpBase = 0x0UL
        TableAddress = addr
        EntrySize = 1
        EntryShift = 0
        IsSignedEntry = true
        NumEntries = size
        WaitingInstructions = []
        IsSingleEntry = false
        AdmittedEntryCount = None
        GuardBoundedEntryCount = None
        MaskedEntries = None
        EntriesBeforeData = None
        IsStartInferred = false
        IsFunctionPointerTable = false }

  let check expected =
    Assert.AreEqual<(Addr * Addr) list>(expected, findGaps ())

  /// Checks that the gaps follow the blocks as the CFG takes them in and drops
  /// them, in whichever order.
  [<TestMethod>]
  member _.``Gaps follow the blocks as they come and go``() =
    add 0x0UL |> ignore
    check [ 0x1UL, 0xfUL ]
    let fifth = add 0x5UL
    check [ 0x1UL, 0x4UL; 0x6UL, 0xfUL ]
    add 0x1UL |> ignore
    let last = add 0xfUL
    check [ 0x2UL, 0x4UL; 0x6UL, 0xeUL ]
    remove fifth
    check [ 0x2UL, 0xeUL ]
    remove last
    add 0x2UL |> ignore
    check [ 0x3UL, 0xfUL ]

  /// Checks that the factory scans each gap once, however often the search
  /// comes across it.
  [<TestMethod>]
  member _.``A gap is scanned once``() =
    add 0x0UL |> ignore
    add 0x5UL |> ignore
    for _ in 1 .. 3 do check [ 0x1UL, 0x4UL; 0x6UL, 0xfUL ]
    Assert.AreEqual<int>(2, scans)

  /// Checks that a jump table of the function is no gap, unless a block of the
  /// function turns out to lie in it, whether the table comes to light before
  /// the block or after it.
  [<TestMethod>]
  member _.``A jump table is no gap unless a block lies in it``() =
    add 0x0UL |> ignore
    check [ 0x1UL, 0xfUL ]
    addTable 0x4UL 4
    check [ 0x1UL, 0x3UL; 0x8UL, 0xfUL ]
    add 0x5UL |> ignore
    check [ 0x1UL, 0x4UL; 0x6UL, 0xfUL ]
    addTable 0x8UL 8
    check [ 0x1UL, 0x4UL; 0x6UL, 0x7UL ]

  /// Checks that the search goes on past the blocks that lie within the ones
  /// before them, as those that one instruction makes do: here a div, which
  /// checks its divisor and its quotient.
  [<TestMethod>]
  member _.``Blocks within one instruction do not end the search``() =
    let code = ByteArray.ofHexString "9048f7f1c390c3c3" (* nop; div rcx; ... *)
    let hdl = BinHandle.LoadRawImage(code, ISA "x64")
    let instrs = InstructionCollection(LinearSweepInstructionCollector hdl)
    let factory = BBLFactory(hdl, instrs)
    let cfg = LowUIRCFG.create Mutable
    let scan addr = Result.isOk (factory.ScanBBLs [ addr ])
    factory.ScanBBLs [ 0x0UL; 0x7UL ] |> ignore
    [ for addr in 0x0UL .. 0x7UL do
        for pos in 0 .. 0x10 -> ProgramPoint(addr, pos) ]
    |> List.filter factory.Contains
    |> List.iter (fun pp -> cfg.AddVertex(factory.Find pp) |> ignore)
    let search = GapSearch(hdl, 0x0UL, factory)
    let gaps = search.FindGaps(cfg, jmptbls, 0x8UL, false, scan)
    Assert.AreEqual<bool>(true, cfg.Vertices.Length > 3)
    CollectionAssert.AreEqual([| AddrRange.create 0x5UL 0x6UL |], gaps)

  /// Checks that the search goes on past a block that lies ahead of the entry
  /// of the function, as a part that a compiler splits off the function may.
  [<TestMethod>]
  member _.``A block ahead of the entry does not end the search``() =
    for addr in [ 0x0UL; 0x4UL; 0x8UL ] do add addr |> ignore
    let search = GapSearch(hdl, 0x4UL, factory)
    let gaps = search.FindGaps(cfg, jmptbls, 0x10UL, false, scan)
    let expected = [| 0x5UL, 0x7UL; 0x9UL, 0xfUL |]
    CollectionAssert.AreEqual(expected, gaps |> Array.map _.ToTuple())

  /// Checks that no gap of a fragment lies past the end of the search, whether
  /// a block starts there or past it, as another fragment may hold the code
  /// there, while a function has every gap between its blocks.
  [<TestMethod>]
  member _.``Gaps of a fragment end where the search does``() =
    for addr in [ 0x0UL; 0x4UL; 0x8UL; 0xcUL ] do add addr |> ignore
    let check addr isFragment expected =
      let gaps = search.FindGaps(cfg, jmptbls, addr, isFragment, scan)
      CollectionAssert.AreEqual(expected, gaps |> Array.map _.ToTuple())
    check 0x8UL true [| 0x1UL, 0x3UL; 0x5UL, 0x7UL |]
    check 0x6UL true [| 0x1UL, 0x3UL; 0x5UL, 0x5UL |]
    check 0x6UL false [| 0x1UL, 0x3UL; 0x5UL, 0x7UL; 0x9UL, 0xbUL |]

  /// Checks that the block before a gap is the one that takes up the address
  /// right before it.
  [<TestMethod>]
  member _.``The block before a gap ends right before it``() =
    let first = add 0x0UL
    let fifth = add 0x5UL
    let before addr = search.TryFindBlockBefore(cfg, addr)
    for _ in 1 .. 2 do
      Assert.AreEqual<bool>(true, (before 0x1UL = Some first))
      Assert.AreEqual<bool>(true, (before 0x6UL = Some fifth))
      Assert.AreEqual<bool>(true, (before 0x5UL = None))
      findGaps () |> ignore
