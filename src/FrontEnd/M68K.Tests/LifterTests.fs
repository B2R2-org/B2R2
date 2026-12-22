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

namespace B2R2.FrontEnd.BinLifter.Tests

open B2R2
open B2R2.BinIR
open B2R2.BinIR.LowUIR
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.M68K
open Microsoft.VisualStudio.TestTools.UnitTesting

/// Pins the lifting the CFG recovery leans on: it reads a call to a number as
/// a call to that address, and a call to anything else as an indirect one,
/// it reads where an instruction leaves for from the jump it ends with, and
/// it cuts an instruction into blocks at its labels, each of which has to
/// mark code. The encodings come from GCC builds of binutils and coreutils
/// for the 68020 without PIE, whose calls are JSR to an absolute address or
/// to one the program counter displaces.
[<TestClass>]
type LifterTests() =
  static let lift addr hex =
    let isa = ISA Architecture.M68K
    let parser = Parser(isa, BinReader.Init Endian.Big) :> IInstructionParsable
    let ins = parser.Parse(ByteArray.ofHexString hex, addr)
    let regs = RegisterFactory isa
    ins.Translate(ILowUIRBuilder.Default(isa, regs, LowUIRStream()))

  /// Finds where an instruction at an address jumps to, if it names the
  /// place, and the kind of the jump.
  static let jumpOf addr hex =
    lift addr hex
    |> Array.pick (function
      | InterJmp(Target = Num(Value = bv); Kind = kind) ->
        Some(Some(bv.ToUInt64()), kind)
      | InterJmp(Kind = kind) ->
        Some(None, kind)
      | _ ->
        None)

  /// Tells whether the lifted instruction ends with a jump, which leaves no
  /// way for the flow to run past it but the jump.
  static let endsInJump addr hex =
    match Array.last (lift addr hex) with
    | Jmp _ | CJmp _ | InterJmp _ | InterCJmp _ -> true
    | _ -> false

  /// Tells whether a label of the lifted instruction marks nothing but the
  /// label right past it, which leaves a block of the label alone.
  static let hasBareLabel addr hex =
    lift addr hex
    |> Array.pairwise
    |> Array.exists (function
      | LMark _, LMark _ -> true
      | _ -> false)

  [<TestMethod>]
  member _.``[M68K] a call to an address lifts as a call to it``() =
    let calls =
      [ 0x80002dd0UL, "4eb9800165a0", 0x800165a0UL (* jsr 0x800165a0 *)
        0x800034f4UL, "4ebaff9e", 0x80003494UL (* jsr (-0x62,pc) *)
        0x4e46UL, "61fffffffc60", 0x4aa8UL (* bsr.l 0x4aa8 *) ]
    for addr, hex, target in calls do
      let lifted, kind = jumpOf addr hex
      Assert.AreEqual<uint64 option>(Some target, lifted, hex)
      Assert.AreEqual<InterJmpKind>(InterJmpKind.IsCall, kind, hex)

  [<TestMethod>]
  member _.``[M68K] a call through a register lifts as an indirect call``() =
    let target, kind = jumpOf 0x80002e60UL "4e94" (* jsr (a4) *)
    Assert.AreEqual<uint64 option>(None, target)
    Assert.AreEqual<InterJmpKind>(InterJmpKind.IsCall, kind)

  [<TestMethod>]
  member _.``[M68K] a jump through a table lifts as an indirect jump``() =
    let target, kind = jumpOf 0x80002e82UL "4efb0002" (* jmp (2,pc,d0.w) *)
    Assert.AreEqual<uint64 option>(None, target)
    Assert.AreEqual<InterJmpKind>(InterJmpKind.Base, kind)

  [<TestMethod>]
  member _.``[M68K] a decrement and branch lifts as ending in a jump``() =
    let branches =
      [ 0x800022c4UL, "51cafff2" (* dbf d2,0x800022b8 *)
        0x80001000UL, "f2490000fffc" ] (* fdbf d1, encoded by hand *)
    for addr, hex in branches do
      Assert.AreEqual<bool>(true, endsInJump addr hex, hex)

  [<TestMethod>]
  member _.``[M68K] a divide lifts with no label that marks nothing``() =
    let divides =
      [ 0x8001d66eUL, "84c1" (* divu.w d1,d2 *)
        0x8000949eUL, "4c430401" (* divu.l d3,d1:d0 *)
        0x800022faUL, "4c403802" ] (* divsl.l d0,d2:d3 *)
    for addr, hex in divides do
      Assert.AreEqual<bool>(false, hasBareLabel addr hex, hex)
