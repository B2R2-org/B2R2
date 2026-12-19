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
open B2R2.MiddleEnd.ControlFlowAnalysis

[<TestClass>]
type BBLCutTests() =
  /// Represents a raw x86 binary of `nop; fptan; ret`. Lifting `fptan` yields
  /// intra-instruction control flow, and unlike the `rep`-prefixed ones, it
  /// never jumps to itself, so it does not start a BBL of its own. A BBL can
  /// thus end at `fptan` while starting from the `nop` before it, which is the
  /// only shape that carries a label map into a cut.
  let binary = [| 0x90uy; 0xd9uy; 0xf2uy; 0xc3uy |]

  let isa = ISA(Architecture.Intel, WordSize.Bit32)
  let hdl = BinHandle.LoadRawImage(binary, isa)
  let instrs = InstructionCollection(LinearSweepInstructionCollector hdl)

  (* Labels only ever come from the terminator of the last instruction of a
     BBL, and a cut keeps that instruction in the latter block, so the latter
     block takes the whole label map and the former one is left with none. *)
  [<TestMethod>]
  member _.``BBL Cut Label Map Test``() =
    let bblFactory = BBLFactory(hdl, instrs)
    scanBBLs bblFactory [| 0x0UL; 0x1UL |]
    let former = bblFactory.Find(ProgramPoint(0x0UL, 0))
    let latter = bblFactory.Find(ProgramPoint(0x1UL, 0))
    Assert.AreEqual<int>(1, former.Internals.LiftedInstructions.Length)
    Assert.AreEqual<int>(0, former.LabelMap.Count)
    Assert.AreEqual<int>(2, latter.LabelMap.Count)
    let latterInss = latter.Internals.LiftedInstructions
    Assert.AreEqual<int>(1, latterInss.Length)
    Assert.AreEqual<uint64>(0x1UL, latterInss[0].BBLAddr)
    let labelAddrs =
      latter.LabelMap.Values |> Seq.map (fun pp -> pp.Address) |> Seq.distinct
    Assert.AreEqual<uint64>(0x1UL, Seq.exactlyOne labelAddrs)
    match latter.Internals.Terminator with
    | CJmp(TrueTarget = JmpDest(Target = tLbl)
           FalseTarget = JmpDest(Target = fLbl)) ->
      Assert.AreEqual<bool>(true, latter.LabelMap.ContainsKey tLbl)
      Assert.AreEqual<bool>(true, latter.LabelMap.ContainsKey fLbl)
    | terminator ->
      Assert.Fail $"Unexpected terminator: {terminator}"

  /// Checks that a factory gives back the statements of its blocks once it
  /// drops them, by lifting their instructions again: here a cut leaves the
  /// nop alone, and the labels of fptan split it into blocks of its own.
  [<TestMethod>]
  member _.``BBL Statements After Release Test``() =
    let bblFactory = BBLFactory(hdl, instrs)
    scanBBLs bblFactory [| 0x0UL |]
    scanBBLs bblFactory [| 0x1UL |]
    let latter = bblFactory.Find(ProgramPoint(0x1UL, 0))
    let pps =
      [ ProgramPoint(0x0UL, 0); ProgramPoint(0x1UL, 0) ]
      @ List.ofSeq latter.LabelMap.Values
    let stmtsOf pp =
      (bblFactory.Find pp).Internals.LiftedInstructions |> Array.map _.Stmts
    let before = List.map stmtsOf pps
    bblFactory.ReleaseStatements()
    Assert.AreEqual<bool>(false, latter.HoldsStatements)
    Assert.AreEqual<bool>(true, (before = List.map stmtsOf pps))
    Assert.AreEqual<bool>(true, latter.HoldsStatements)

  /// Checks that a released block tells its terminator without lifting its
  /// instructions again, as the recovery asks every block of every function
  /// for it once all of them are done.
  [<TestMethod>]
  member _.``BBL Terminator After Release Test``() =
    let bblFactory = BBLFactory(hdl, instrs)
    scanBBLs bblFactory [| 0x0UL; 0x1UL |]
    let pps = [ ProgramPoint(0x0UL, 0); ProgramPoint(0x1UL, 0) ]
    let bbls = pps |> List.map bblFactory.Find
    let before = bbls |> List.map _.Internals.Terminator
    bblFactory.ReleaseStatements()
    let after = bbls |> List.map _.Internals.Terminator
    Assert.AreEqual<Stmt list>(before, after)
    Assert.AreEqual<bool>(false, bbls |> List.exists _.HoldsStatements)

  /// Checks that a released block lets go of its instructions along with their
  /// statements, but the last, which it keeps, and gives back those that it
  /// had by parsing them again, without lifting them again for it.
  [<TestMethod>]
  member _.``BBL Instructions After Release Test``() =
    let parses = ref 0
    let parse addr =
      parses.Value <- parses.Value + 1
      instrs.TryFind addr
    let bblFactory = BBLFactory(hdl, parse, null)
    scanBBLs bblFactory [| 0x0UL; 0x1UL |]
    let pps = [ ProgramPoint(0x0UL, 0); ProgramPoint(0x1UL, 0) ]
    let bbls = pps |> List.map bblFactory.Find
    let instrsOf (pp: ProgramPoint) =
      (bblFactory.Find pp).Internals.Instructions
      |> Array.map (fun ins -> ins.Address, ins.Length)
    let before = List.map instrsOf pps
    let lasts = bbls |> List.map _.Internals.LastInstruction
    bblFactory.ReleaseStatements()
    let parsed = parses.Value
    Assert.AreEqual<bool>(true, (before = List.map instrsOf pps))
    Assert.AreEqual<int>(parsed + List.sumBy Array.length before, parses.Value)
    for bbl, last in List.zip bbls lasts do
      Assert.AreSame(last, bbl.Internals.LastInstruction)
    Assert.AreEqual<bool>(false, bbls |> List.exists _.HoldsStatements)

  /// Checks that a released block gets back the labels that it had. The s390
  /// lifter makes those of MOVE LONG EXTENDED before it marks where the
  /// instruction starts, so they took the address of the instruction lifted
  /// before it, which lifting it alone again did not know.
  [<TestMethod>]
  member _.``BBL Labels After Release Test``() =
    (* mvcle %r2, %r4, 0; br %r14 *)
    let code = [| 0xa8uy; 0x24uy; 0x00uy; 0x00uy; 0x07uy; 0xfeuy |]
    let isa = ISA(Architecture.S390, Endian.Big, WordSize.Bit32)
    let hdl = BinHandle.LoadRawImage(code, isa)
    let instrs = InstructionCollection(LinearSweepInstructionCollector hdl)
    let bblFactory = BBLFactory(hdl, instrs)
    scanBBLs bblFactory [| 0x0UL |]
    let entry = bblFactory.Find(ProgramPoint(0x0UL, 0))
    let pps = ProgramPoint(0x0UL, 0) :: List.ofSeq entry.LabelMap.Values
    let stmtsOf pp =
      (bblFactory.Find pp).Internals.LiftedInstructions |> Array.map _.Stmts
    let before = List.map stmtsOf pps
    bblFactory.ReleaseStatements()
    Assert.AreEqual<bool>(true, (before = List.map stmtsOf pps))
