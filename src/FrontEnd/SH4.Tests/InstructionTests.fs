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


namespace B2R2.FrontEnd.SH4.Tests

open B2R2
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.SH4
open Microsoft.VisualStudio.TestTools.UnitTesting

/// The encodings come from a gcc -O2 PIE build of coreutils ls for SH4, at
/// the addresses they have there, each delayed branch with the delay slot that
/// follows it, unless a test says otherwise.
[<TestClass>]
type InstructionTests() =
  static let parser =
    Parser(BinReader.Init Endian.Little) :> IInstructionParsable

  static let parse addr hex =
    parser.Parse(ByteArray.ofHexString hex, addr)

  static let nexts (ins: IInstruction) = ins.GetNextInstrAddrs()

  [<TestMethod>]
  member _.``[SH4] A Conditional Branch Goes On Past Itself Test``() =
    for addr, hex, target in
      [| 0x3fa0UL, "028b", 0x3fa8UL (* bf *)
         0x4a40UL, "8989", 0x4956UL (* bt *) |] do
      let ins = parse addr hex
      Assert.AreEqual<bool>(true, ins.IsCondBranch)
      Assert.AreEqual<bool>(true, ins.IsCJmpOnTrue)
      Assert.AreEqual<bool>(true, ins.IsDirectBranch)
      CollectionAssert.AreEqual([| addr + 2UL; target |], nexts ins)

  [<TestMethod>]
  member _.``[SH4] A Delayed Conditional Branch Goes On Past Its Slot Test``() =
    for addr, hex, target in
      [| 0x3f94UL, "028f0361", 0x3f9cUL (* bf/s; mov r0, r1 *)
         0x2d92UL, "038df36e", 0x2d9cUL (* bt/s; mov r15, r14 *) |] do
      let ins = parse addr hex
      Assert.AreEqual<bool>(true, ins.IsCondBranch)
      Assert.AreEqual<uint32>(4u, ins.Extent)
      CollectionAssert.AreEqual([| addr + 4UL; target |], nexts ins)

  [<TestMethod>]
  member _.``[SH4] A Branch Always Goes To Its Target Only Test``() =
    let ins = parse 0x3f98UL "62a10900" (* bra 0x4260; nop *)
    Assert.AreEqual<bool>(true, ins.IsBranch)
    Assert.AreEqual<bool>(false, ins.IsCondBranch)
    Assert.AreEqual<bool>(false, ins.IsCall)
    CollectionAssert.AreEqual([| 0x4260UL |], nexts ins)

  [<TestMethod>]
  member _.``[SH4] A Call Returns Past Its Delay Slot Test``() =
    let ins = parse 0x1000UL "02b00900" (* bsr 0x1008; nop *)
    Assert.AreEqual<bool>(true, ins.IsCall)
    Assert.AreEqual<bool>(true, ins.IsDirectBranch)
    CollectionAssert.AreEqual([| 0x1004UL; 0x1008UL |], nexts ins)

  [<TestMethod>]
  member _.``[SH4] An Indirect Call Returns Past Its Delay Slot Test``() =
    for addr, hex in [| 0x3f8eUL, "0301822f" (* bsrf r1; mov.l r8, @r15 *)
                        0x3ba0UL, "0b473075" (* jsr @r7; add #48, r5 *) |] do
      let ins = parse addr hex
      Assert.AreEqual<bool>(true, ins.IsCall)
      Assert.AreEqual<bool>(true, ins.IsIndirectBranch)
      CollectionAssert.AreEqual([| addr + 4UL |], nexts ins)

  [<TestMethod>]
  member _.``[SH4] A Jump Through A Register Goes Nowhere Known Test``() =
    for addr, hex in [| 0x3faeUL, "23010900" (* braf r1; nop *)
                        0x2dd6UL, "2b40f660" (* jmp @r0; mov.l @r15+ *) |] do
      let ins = parse addr hex
      Assert.AreEqual<bool>(true, ins.IsIndirectBranch)
      Assert.AreEqual<bool>(false, ins.IsCall)
      Assert.AreEqual<bool>(false, ins.IsRET)
      Assert.AreEqual<int>(0, (nexts ins).Length)

  [<TestMethod>]
  member _.``[SH4] A Function Returns Through PR Test``() =
    let ins = parse 0x3b56UL "0b00f66c" (* rts; mov.l @r15+, r12 *)
    Assert.AreEqual<bool>(true, ins.IsRET)
    Assert.AreEqual<bool>(true, ins.IsIndirectBranch)
    Assert.AreEqual<bool>(false, ins.IsCall)
    Assert.AreEqual<int>(0, (nexts ins).Length)

  (* The processor meets a branch in a delay slot, or bytes there that hold no
     instruction, with a slot illegal instruction exception, and runs
     neither. *)
  [<TestMethod>]
  member _.``[SH4] A Branch With An Illegal Slot Goes Nowhere Test``() =
    for hex in [| "01a0028b" (* bra; bf *)
                  "02b013c7" (* bsr; mova *)
                  "028f0b00" (* bf/s; rts *)
                  "01a0ffff" (* bra; no instruction *) |] do
      let ins = parse 0x1000UL hex
      Assert.AreEqual<bool>(true, ins.IsExit, hex)
      Assert.AreEqual<bool>(false, ins.IsBranch, hex)
      Assert.AreEqual<bool>(false, ins.IsCall, hex)
      Assert.AreEqual<int>(0, (nexts ins).Length, hex)

  [<TestMethod>]
  member _.``[SH4] A Trap Goes On Past Itself Test``() =
    let ins = parse 0x1000UL "17c3" (* trapa #0x17 *)
    Assert.AreEqual<bool>(true, ins.IsInterrupt)
    Assert.AreEqual<bool>(false, ins.IsBranch)
    CollectionAssert.AreEqual([| 0x1002UL |], nexts ins)

  [<TestMethod>]
  member _.``[SH4] Other Instructions Go On To The Next Test``() =
    for hex in [| "0900" (* nop *)
                  "1c31" (* add r1, r1 *) |] do
      let ins = parse 0x3faaUL hex
      Assert.AreEqual<bool>(false, ins.IsBranch, hex)
      CollectionAssert.AreEqual([| 0x3facUL |], nexts ins, hex)
    Assert.AreEqual<bool>(true, (parse 0UL "0900").IsNop)

  (* MOV, ADD, and CMP/EQ sign-extend their immediate, and AND does not. *)
  [<TestMethod>]
  member _.``[SH4] An Immediate Is What The Instruction Reads Test``() =
    for hex, expected in [| "ffe1", -1L (* mov #-1, r1 *)
                            "ff88", -1L (* cmp/eq #-1, r0 *)
                            "fdc9", 253L (* and #253, r0 *) |] do
      match (parse 0UL hex).Immediate() with
      | true, v -> Assert.AreEqual<int64>(expected, v, hex)
      | false, _ -> Assert.Fail hex
    Assert.AreEqual<bool>(false, (parse 0UL "62a10900").Immediate() |> fst)
