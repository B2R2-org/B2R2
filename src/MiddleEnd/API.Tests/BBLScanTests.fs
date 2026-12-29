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
open B2R2.BinIR.LowUIR
open B2R2.FrontEnd
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowGraph

[<TestClass>]
type BBLScanTests() =
  /// Represents a raw x86 binary of `nop; ret`, which is two instructions
  /// that always parse, so that the only way a scan of it can fail is the one
  /// this fixture arranges.
  let binary = [| 0x90uy; 0xc3uy |]

  let isa = ISA(Architecture.Intel, WordSize.Bit32)
  let hdl = BinHandle.LoadRawImage(binary, isa)
  let instrs = InstructionCollection(LinearSweepInstructionCollector hdl)

  (* A scan walks its entry points in order, so an entry point that cannot be
     parsed is reached with earlier ones already collected. Those are lifted
     and kept: the factory is shared across the scans of one function, and
     throwing away what parsed would lose blocks that a later scan then has no
     way to ask for again. The scan still reports the failure. *)
  [<TestMethod>]
  member _.``Scan Keeps What Parsed When A Later Entry Point Fails``() =
    let bblFactory = BBLFactory(hdl, instrs)
    let outOfRange = 0x1000UL
    match bblFactory.ScanBBLs [| 0x0UL; outOfRange |] with
    | Ok _ -> Assert.Fail "Expected the scan of an unmapped address to fail"
    | Error e -> Assert.AreEqual<ErrorCase>(ErrorCase.ParsingFailure, e)
    Assert.AreEqual<bool>(true, bblFactory.Contains(ProgramPoint(0x0UL, 0)))
    Assert.AreEqual<int>(1, bblFactory.Count)

  [<TestMethod>]
  member _.``Scan Of Only Parsable Entry Points Succeeds``() =
    let bblFactory = BBLFactory(hdl, instrs)
    match bblFactory.ScanBBLs [| 0x0UL |] with
    | Ok _ -> Assert.AreEqual<int>(1, bblFactory.Count)
    | Error e -> Assert.Fail $"Unexpected failure: {e}"

  [<TestMethod>]
  member _.``Scan Keeps What It Parsed Until A Release``() =
    let bblFactory = BBLFactory(hdl, instrs)
    bblFactory.ScanBBLs [| 0x0UL |] |> ignore
    Assert.AreEqual<int>(2, bblFactory.ParsedInstructionCount)
    bblFactory.ReleaseInstructions()
    Assert.AreEqual<int>(0, bblFactory.ParsedInstructionCount)
    Assert.AreEqual<int>(1, bblFactory.Count)

  (* A failed scan leaves no block where it could not parse, so a later scan
     of that address has to fail as well. Passing it would tell the caller
     that a block is there, and the caller then looks the block up. *)
  [<TestMethod>]
  member _.``Scan Of An Unparsable Address Fails Every Time``() =
    let bblFactory = BBLFactory(hdl, instrs)
    let outOfRange = 0x1000UL
    bblFactory.ScanBBLs [| outOfRange |] |> ignore
    match bblFactory.ScanBBLs [| outOfRange |] with
    | Ok _ -> Assert.Fail "Expected the scan to fail again"
    | Error e -> Assert.AreEqual<ErrorCase>(ErrorCase.ParsingFailure, e)

  (* The same goes for a block that parses but cannot be lifted. *)
  [<TestMethod>]
  member _.``Scan Of An Unliftable Block Fails Every Time``() =
    let failing =
      { new BinLifter.IIRBlockOptimizable with
          member _.Optimize _ = raise (System.InvalidOperationException()) }
    let bblFactory = BBLFactory(hdl, instrs, failing)
    bblFactory.ScanBBLs [| 0x0UL |] |> ignore
    match bblFactory.ScanBBLs [| 0x0UL |] with
    | Ok _ -> Assert.Fail "Expected the scan to fail again"
    | Error e -> Assert.AreEqual<ErrorCase>(ErrorCase.ParsingFailure, e)

  [<TestMethod>]
  member _.``Separate Scans Keep Temporary Definitions Distinct``() =
    (* Two independent blocks, each containing ADD EAX, EBX; RET. *)
    let code = [| 0x01uy; 0xd8uy; 0xc3uy; 0x01uy; 0xd8uy; 0xc3uy |]
    let hdl = BinHandle.LoadRawImage(code, isa)
    let instrs = InstructionCollection(LinearSweepInstructionCollector hdl)
    let factory = BBLFactory(hdl, instrs)
    let scan addr =
      match factory.ScanBBLs [| addr |] with
      | Ok _ -> ()
      | Error e -> Assert.Fail $"Unexpected failure: {e}"
    let definitions addr =
      let bbl = factory.Find(ProgramPoint(addr, 0))
      bbl.Internals.LiftedInstructions
      |> Array.collect (fun ins -> ins.Stmts)
      |> Array.choose (function
        | Put(Dst = TempVar(Index = id)) -> Some id
        | _ -> None)
      |> Set.ofArray
    scan 0UL
    let first = definitions 0UL
    scan 3UL
    let second = definitions 3UL
    Assert.AreEqual<bool>(false, Set.isEmpty first)
    Assert.AreEqual<bool>(false, Set.isEmpty second)
    Assert.AreEqual<bool>(true, Set.isEmpty (Set.intersect first second))
    Assert.AreEqual(first, definitions 0UL)

  [<TestMethod>]
  member _.``Intel scan evictions preserve blocks and read only peeks``() =
    let code = Array.create 65 0x90uy
    code[64] <- 0xc3uy
    let hdl = BinHandle.LoadRawImage(code, isa)
    let unit = hdl.NewLiftingUnit()
    let mutable parses = 0
    let parse (addr: Addr) =
      parses <- parses + 1
      unit.TryParseInstruction addr
    let factory = BBLFactory(hdl, parse, null)
    factory.ScanBBLs [| 0UL |] |> ignore
    Assert.AreEqual(32, factory.ParsedInstructionCount)
    let peek addr =
      match factory.PeekInstruction addr with
      | Ok ins -> Assert.AreEqual(addr, ins.Address)
      | Error _ -> Assert.Fail "Missing instruction"
    let before = parses
    peek 0UL
    peek 0UL
    peek 64UL
    Assert.AreEqual(before + 2, parses)
    factory.ReleaseInstructions()
    Assert.AreEqual(0, factory.ParsedInstructionCount)
    peek 64UL
    Assert.AreEqual(before + 3, parses)
    let bbl = factory.Find(ProgramPoint(0UL, 0))
    Assert.AreEqual(65, bbl.Internals.Instructions.Length)

  [<TestMethod>]
  member _.``Single AArch64 instruction keeps compact IR across reads``() =
    let code = ByteArray.ofHexString "c0035fd6"
    let hdl = BinHandle.LoadRawImage(code, ISA "aarch64")
    let instrs = InstructionCollection(LinearSweepInstructionCollector hdl)
    let factory = BBLFactory(hdl, instrs)
    factory.ScanBBLs [| 0UL |] |> ignore
    let block = factory.Find(ProgramPoint(0UL, 0))
    let ir = block.IR
    Assert.AreEqual(1, ir.InstructionCount)
    let lifted = block.Internals.LiftedInstructions
    Assert.AreSame(ir, block.IR)
    CollectionAssert.AreEqual(lifted[0].Stmts, ir.Statements.ToArray())
    block.ReleaseStatements()
    let again = block.IR
    let actual = again.Statements.ToArray()
    CollectionAssert.AreEqual(ir.Statements.ToArray(), actual)

  [<TestMethod>]
  member _.``Compact lifting preserves optimizer output after replay``() =
    let code = ByteArray.ofHexString "4889d84801c14883e901c3"
    let hdl = BinHandle.LoadRawImage(code, ISA "x64")
    let instrs = InstructionCollection(LinearSweepInstructionCollector hdl)
    let mutable calls = 0
    let identity =
      { new BinLifter.IIRBlockOptimizable with
          member _.Optimize stmts =
            calls <- calls + 1
            stmts }
    let scan (factory: BBLFactory) =
      match factory.ScanBBLs [| 0UL |] with
      | Ok _ -> factory.Find(ProgramPoint(0UL, 0))
      | Error e -> failwith $"Unexpected failure: {e}"
    let expected = scan (BBLFactory(hdl, instrs, identity))
    let block = scan (BBLFactory(hdl, instrs))
    Assert.AreEqual(4, calls)
    let ir = block.IR
    Assert.AreEqual(4, ir.InstructionCount)
    for i = 0 to ir.InstructionCount - 1 do
      let stmts = expected.Internals.LiftedInstructions[i].Stmts
      CollectionAssert.AreEqual(stmts, ir.GetStatements(i).ToArray())
    let rows = expected.GetStatementRows()
    CollectionAssert.AreEqual(rows, block.GetStatementRows())
    Assert.AreEqual(expected.Internals.Terminator, block.Internals.Terminator)
    let before = scan (BBLFactory(hdl, instrs))
    let left, right = before.Cut 6UL
    Assert.AreEqual(2, left.IR.InstructionCount)
    Assert.AreEqual(2, right.IR.InstructionCount)
    block.ReleaseStatements()
    Assert.AreEqual<bool>(false, block.HoldsStatements)
    let replayed = block.IR.Statements.ToArray()
    CollectionAssert.AreEqual(ir.Statements.ToArray(), replayed)
    CollectionAssert.AreEqual(rows, block.GetStatementRows())
    let left, right = block.Cut 6UL
    Assert.AreEqual(2, left.Internals.LiftedInstructions.Length)
    Assert.AreEqual(2, right.Internals.LiftedInstructions.Length)

  [<TestMethod>]
  member _.``Scan Preserves Blocks Across Growth And Reset``() =
    let bytes = Array.create 128 0xc3uy
    let hdl = BinHandle.LoadRawImage(bytes, isa)
    let instrs = InstructionCollection(LinearSweepInstructionCollector hdl)
    let factory = BBLFactory(hdl, instrs)
    let entries = [| 0UL .. 127UL |]
    factory.ScanBBLs entries |> ignore
    factory.ScanBBLs entries |> ignore
    Assert.AreEqual<int>(entries.Length, factory.Count)
    for addr in entries do
      let pp = ProgramPoint(addr, 0)
      Assert.AreEqual<ProgramPoint>(pp, factory.Find(pp).Internals.PPoint)
      Assert.AreEqual<bool>(false, factory.Contains(ProgramPoint(addr, 1)))
    factory.Reset()
    Assert.AreEqual<int>(0, factory.Count)
    Assert.AreEqual<bool>(false, factory.Contains(ProgramPoint(0UL, 0)))

  [<TestMethod>]
  member _.``Leader Ranges Survive Promotion To A Tree``() =
    let leaders = LeaderSet()
    let checkRange () =
      let first = leaders.TryPick(1UL, 7UL, false, Some)
      let last = leaders.TryPick(1UL, 7UL, true, Some)
      Assert.AreEqual<Addr option>(Some 2UL, first)
      Assert.AreEqual<Addr option>(Some 6UL, last)
      let exact = leaders.TryPick(4UL, 4UL, false, Some)
      Assert.AreEqual<Addr option>(Some 4UL, exact)
      let gap = leaders.TryPick(3UL, 3UL, true, Some)
      Assert.AreEqual<Addr option>(None, gap)
      Assert.AreEqual<bool>(false, leaders.Add 2UL)
    for i = 1023 downto 0 do leaders.Add(uint64 i * 2UL) |> ignore
    checkRange ()
    Assert.AreEqual<bool>(true, leaders.Add 2048UL)
    checkRange ()
    for i = 0 to 1024 do
      Assert.AreEqual<bool>(true, leaders.Contains(uint64 i * 2UL))

  [<TestMethod>]
  member _.``Lifting counters round trip at packing boundaries``() =
    let counter temp labels = { TempVars = temp; Labels = labels }
    let check isPacked (counters: LiftingCounters[]) =
      let packed = PackedCounters.pack counters
      Assert.AreEqual<bool>(isPacked, (packed <> 0UL))
      if isPacked then
        let baseTemp = counters[counters.Length - 1].TempVars
        Assert.AreEqual<int>(counters.Length, PackedCounters.count packed)
        CollectionAssert.AreEqual(counters,
                                  PackedCounters.unpack packed baseTemp)
      else
        ()
      let encoded = PackedCounters.encode counters
      CollectionAssert.AreEqual(counters, PackedCounters.decode encoded)
    check true [| counter 123 0 |]
    check true (Array.init 12 (fun i -> counter (200 - i * 15) 65535))
    check false (Array.create 13 (counter 0 0))
    check false [| counter 0 65536 |]
    check false [| counter 1 1; counter 1 0 |]
    check false [| counter 16 0; counter 0 0 |]
    check false [| counter 0 0; counter 1 0 |]
    check false [| counter 100000 70000; counter 99000 3; counter 7 3 |]

  [<TestMethod>]
  member _.``Waiting blocks report register writes without lifting again``() =
    let code = ByteArray.ofHexString "4889d84801c14883e901c3"
    let hdl = BinHandle.LoadRawImage(code, ISA "x64")
    let instrs = InstructionCollection(LinearSweepInstructionCollector hdl)
    let factory = BBLFactory(hdl, instrs)
    factory.ScanBBLs [| 0UL |] |> ignore
    let block = factory.Find(ProgramPoint(0UL, 0))
    let expected = System.Collections.Generic.HashSet<RegisterID>()
    block.IterStatements(function
      | Put(Dst = Var(RegisterID = rid)) -> expected.Add rid |> ignore
      | _ -> ())
    Assert.AreEqual<bool>(true, expected.Count > 0)
    let check () =
      let actual = System.Collections.Generic.HashSet<RegisterID>()
      block.CollectWrittenRegisters actual
      Assert.AreEqual<bool>(true, expected.SetEquals actual)
    check ()
    factory.ReleaseWhileWaiting()
    factory.ReleaseWhileWaiting()
    check ()
    Assert.AreEqual<bool>(false, block.HoldsStatements)
    block.ReleaseStatements()
    check ()
    Assert.AreEqual<bool>(true, block.HoldsStatements)

  /// Checks that a block tells how it ends without lifting its instructions
  /// again once it has released them, as the recovery asks every block of
  /// every function that is done, and that it still gives its terminator.
  [<TestMethod>]
  member _.``Released blocks tell how they end without lifting again``() =
    let code =
      [ "85c0" (* 0x00: test eax,eax *)
        "7404" (* je 0x08 *)
        "90" (* 0x04: nop *)
        "eb01" (* jmp 0x08 *)
        "90" (* nop *)
        "ffe0" (* 0x08: jmp rax *)
        "c3" ] (* 0x0a: ret *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let hdl = BinHandle.LoadRawImage(bytes, ISA "x64")
    let instrs = InstructionCollection(LinearSweepInstructionCollector hdl)
    let factory = BBLFactory(hdl, instrs)
    factory.ScanBBLs [| 0x0UL; 0xaUL |] |> ignore
    let blocks =
      [ 0x0UL; 0x4UL; 0x8UL; 0xaUL ]
      |> List.map (fun addr -> factory.Find(ProgramPoint(addr, 0)))
    let expected = [ JumpsOnCondition; JumpsTo 0x8UL; JumpsSomewhere; Leaves ]
    let terminators = blocks |> List.map _.Internals.Terminator
    Assert.AreEqual<BlockExit list>(expected, blocks |> List.map _.Exit)
    factory.ReleaseStatements()
    Assert.AreEqual<BlockExit list>(expected, blocks |> List.map _.Exit)
    Assert.AreEqual<Stmt list>(terminators,
                               blocks |> List.map _.Internals.Terminator)
    Assert.AreEqual<bool>(false, blocks |> List.exists _.HoldsStatements)

  /// Checks that a factory that packs as its function reports keeps what the
  /// function misses if it goes on, and lets go of it once the function is
  /// done: the BBLs that the CFG has no vertex for, and the parsed instructions
  /// of 32-bit ARM code, as one within an IT block does not parse alike on its
  /// own.
  [<TestMethod>]
  member _.``Packed factories keep what a function may go on with``() =
    let code = ByteArray.ofHexString "feffffeafeffffea" (* b .; b . *)
    let hdl = BinHandle.LoadRawImage(code, ISA "armv7")
    let instrs = InstructionCollection(LinearSweepInstructionCollector hdl)
    let factory = BBLFactory(hdl, instrs)
    factory.ScanBBLs [| 0x0UL; 0x4UL |] |> ignore
    let cfg = LowUIRCFG.create Mutable
    cfg.AddVertex(factory.Find(ProgramPoint(0x0UL, 0))) |> ignore
    factory.Pack cfg
    Assert.AreEqual<int>(2, factory.Count)
    Assert.AreEqual<int>(2, factory.ParsedInstructionCount)
    factory.PackRest false
    Assert.AreEqual<int>(1, factory.Count)
    Assert.AreEqual<int>(0, factory.ParsedInstructionCount)

  /// Checks that a factory that has packed finds the BBLs as the scans have cut
  /// them, although the CFG still holds one whole, as gap analysis leaves the
  /// vertices that it finds the function to reach.
  [<TestMethod>]
  member _.``Packed factories find blocks as the scans have cut them``() =
    let code = ByteArray.ofHexString "9090c3" (* nop; nop; ret *)
    let hdl = BinHandle.LoadRawImage(code, ISA "x64")
    let instrs = InstructionCollection(LinearSweepInstructionCollector hdl)
    let factory = BBLFactory(hdl, instrs)
    let endOf addr = factory.Find(ProgramPoint(addr, 0)).Internals.Range.Max
    factory.ScanBBLs [| 0x0UL |] |> ignore
    let cfg = LowUIRCFG.create Mutable
    cfg.AddVertex(factory.Find(ProgramPoint(0x0UL, 0))) |> ignore
    factory.ScanBBLs [| 0x1UL |] |> ignore
    for _ in 1 .. 2 do
      factory.Pack cfg
      factory.PackRest true
      Assert.AreEqual<int>(2, factory.Count)
      Assert.AreEqual<Addr>(0x0UL, endOf 0x0UL)
      Assert.AreEqual<Addr>(0x2UL, endOf 0x1UL)
