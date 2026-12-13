(*
  B2R2 - the Next-Generation Reversing Platform

  Copyright (c) SoftSec Lab. @ KAIST, since 2016

  Permission is hereby granted, free of charge, to any person obtaining a copy
  of this software and associated documentation files (the "Software"), to deal
  in the Software without restriction, including without limitation the rights
  to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
  copies of the Software, and to permit persons to whom the Software is
  furnished to do so, subject to the following conditions:

  The above copyright notice and this permission notice shall be included in
  all copies or substantial portions of the Software.

  THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
  IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
  FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
  AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
  LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
  OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
  THE SOFTWARE.
*)

namespace B2R2.MiddleEnd.Tests

open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd
open B2R2.MiddleEnd
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowGraph

/// Tests the recovery of AArch64 binaries.
[<TestClass>]
type AArch64BinaryBrewTests() =
  /// Recovers the functions of the given AArch64 code, which starts at address
  /// zero with the entry of the binary. A raw image has no section to hold a
  /// table, so a test on one reads its table as one of labels, which has to
  /// point into its function, before the next one: the code starts by calling
  /// a function that lies past its table.
  static let recoverCode (code: string list) =
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "aarch64")).Functions

  /// Returns where the indirect jumps of the function go, in order.
  static let indirectJumpTargetsOf (fn: Function) =
    fn.CFG.Edges
    |> Array.filter (fun e -> e.Label = IndirectJmpEdge)
    |> Array.map (fun e -> e.Second.VData.Internals.BlockAddress)
    |> Array.sort

  /// Returns how many entries each jump table of main has, once main becomes
  /// the given code and .rodata starts with the given bytes. Main is at
  /// 0x400580 with room for sixteen instructions, and .rodata at 0x400710 with
  /// room for twelve bytes. Unlike a raw image, the binary has a section for
  /// tables, within which a range check can end one.
  static let countEntriesInPatchedMain code rodata =
    let bytes = readZippedBinary "elf_aarch64"
    let patch (offset: int) (hex: string) =
      (ByteArray.ofHexString hex).CopyTo(bytes, offset)
    patch 0x580 (String.concat "" code)
    patch 0x710 rodata
    let hdl = BinHandle.LoadFileBytes(bytes, ISA "aarch64")
    BinaryBrew(hdl).Functions[0x400580UL].JumpTables
    |> Array.map _.NumEntries

  (* Clang adds a byte of the table, shifted, to the address of the first case.
     LDRB writes the byte to W11, which X11 holds zero-extended, so the byte is
     extended twice before the shift. *)
  [<TestMethod>]
  member _.``A clang table of bytes is shifted by the add to a case``() =
    let fns =
      recoverCode
        [ "13000094" (* bl 0x4c *)
          "1f0c0071" (* cmp w0, #3 *)
          "c8010054" (* b.hi 0x40 *)
          "e803002a" (* mov w8, w0 *)
          "09000090" (* adrp x9, 0x0 *)
          "29210191" (* add x9, x9, #0x48 *)
          "8a000010" (* adr x10, 0x28 *)
          "2b696838" (* ldrb w11, [x9, x8] *)
          "4a090b8b" (* add x10, x10, x11, lsl #2 *)
          "40011fd6" (* br x10 *)
          "00008052" (* mov w0, #0 *)
          "c0035fd6" (* ret *)
          "20008052" (* mov w0, #1 *)
          "c0035fd6" (* ret *)
          "40008052" (* mov w0, #2 *)
          "c0035fd6" (* ret *)
          "60008052" (* mov w0, #3 *)
          "c0035fd6" (* ret *)
          "00020406" (* .byte 0, 2, 4, 6 *)
          "c0035fd6" (* ret *) ]
    let targets = indirectJumpTargetsOf fns[0x0UL]
    CollectionAssert.AreEqual([| 0x28UL; 0x30UL; 0x38UL; 0x40UL |], targets)

  (* Clang switches on the lowest set bit of a mask, whose position RBIT and
     CLZ count. The lifted CLZ reads each of its twelve steps twice, so the
     index unfolds into millions of nodes, which the analysis has to leave
     folded to read the table in time. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A clang table switches on the lowest set bit in time``() =
    let fns =
      recoverCode
        [ "14000094" (* bl 0x50 *)
          "0800c0da" (* rbit x8, x0 *)
          "0811c0da" (* clz x8, x8 *)
          "1f0d00f1" (* cmp x8, #3 *)
          "a8010054" (* b.hi 0x44 *)
          "09000090" (* adrp x9, 0x0 *)
          "29310191" (* add x9, x9, #0x4c *)
          "8a000010" (* adr x10, 0x2c *)
          "2b696838" (* ldrb w11, [x9, x8] *)
          "4a090b8b" (* add x10, x10, x11, lsl #2 *)
          "40011fd6" (* br x10 *)
          "00008052" (* mov w0, #0 *)
          "c0035fd6" (* ret *)
          "20008052" (* mov w0, #1 *)
          "c0035fd6" (* ret *)
          "40008052" (* mov w0, #2 *)
          "c0035fd6" (* ret *)
          "60008052" (* mov w0, #3 *)
          "c0035fd6" (* ret *)
          "00020406" (* .byte 0, 2, 4, 6 *)
          "c0035fd6" (* ret *) ]
    let targets = indirectJumpTargetsOf fns[0x0UL]
    CollectionAssert.AreEqual([| 0x2cUL; 0x34UL; 0x3cUL; 0x44UL |], targets)

  (* GCC extends a byte of the table by its sign as it adds it, shifted, to the
     address past the jump, so a case can lie before the jump: here the last
     entry, -8, goes back to the case at 0x10. The byte that SXTB extends is
     the low one of W0, to which LDRB wrote it zero-extended, twice. *)
  [<TestMethod>]
  member _.``A GCC table of bytes reads its entries as signed``() =
    let fns =
      recoverCode
        [ "13000094" (* bl 0x4c *)
          "1f0c0071" (* cmp w0, #3 *)
          "c8010054" (* b.hi 0x40 *)
          "03000014" (* b 0x18 *)
          "20018052" (* mov w0, #9 *)
          "c0035fd6" (* ret *)
          "01000090" (* adrp x1, 0x0 *)
          "21200191" (* add x1, x1, #0x48 *)
          "20486038" (* ldrb w0, [x1, w0, uxtw] *)
          "61000010" (* adr x1, 0x30 *)
          "2088208b" (* add x0, x1, w0, sxtb #2 *)
          "00001fd6" (* br x0 *)
          "00008052" (* mov w0, #0 *)
          "c0035fd6" (* ret *)
          "20008052" (* mov w0, #1 *)
          "c0035fd6" (* ret *)
          "40008052" (* mov w0, #2 *)
          "c0035fd6" (* ret *)
          "000204f8" (* .byte 0, 2, 4, -8 *)
          "c0035fd6" (* ret *) ]
    let targets = indirectJumpTargetsOf fns[0x0UL]
    CollectionAssert.AreEqual([| 0x10UL; 0x30UL; 0x38UL; 0x40UL |], targets)

  (* As on ARM, GCC may switch on a halfword that a callee has written into a
     structure on the stack, a slot that the function itself never writes.
     LDRH copies the slot into a temporary, which X2 then holds extended, so
     the range check has to bound X2 rather than the slot, whose width the
     data flow does not know. Here main switches on a halfword that helper
     is to write, and the bytes past the table, 1 and 3, would send the jump
     to the RET of each case. *)
  [<TestMethod>]
  member _.``A GCC switch on a stack halfword ends at its range check``() =
    let code =
      [ "e0430091" (* add x0, sp, #16 *)
        "5b000094" (* bl helper *)
        "e2234079" (* ldrh w2, [sp, #16] *)
        "5f080071" (* cmp w2, #2 *)
        "68010054" (* b.hi 0x4005bc *)
        "00000090" (* adrp x0, 0x400000 *)
        "00401c91" (* add x0, x0, #0x710 *)
        "00486238" (* ldrb w0, [x0, w2, uxtw] *)
        "61000010" (* adr x1, 0x4005ac *)
        "2088208b" (* add x0, x1, w0, sxtb #2 *)
        "00001fd6" (* br x0 *)
        "00008052" (* mov w0, #0 *)
        "c0035fd6" (* ret *)
        "20008052" (* mov w0, #1 *)
        "c0035fd6" (* ret *)
        "c0035fd6" (* ret *) ]
    let rodata = "0002040103" (* .byte 0, 2, 4, then 1, 3 *)
    let actual = countEntriesInPatchedMain code rodata
    CollectionAssert.AreEqual([| 3 |], actual)

  (* Clang at -Oz outlines the allocation of a variable-length array into a
     function that lowers SP by a size its caller passes in X9, so SP is
     unknown where the function returns. RET returns through X30, which the
     function leaves alone, so the function still returns, and the code after
     the call to it belongs to main. *)
  [<TestMethod>]
  member _.``A function that moves SP returns through X30``() =
    let fns =
      recoverCode
        [ "e903002a" (* mov w9, w0 *)
          "03000094" (* bl 0x10 *)
          "20008052" (* mov w0, #1 *)
          "c0035fd6" (* ret *)
          "ea030091" (* mov x10, sp *)
          "29f17dd3" (* lsl x9, x9, #3 *)
          "293d0091" (* add x9, x9, #0xf *)
          "29ed7c92" (* and x9, x9, #0xfffffffffffffff0 *)
          "490109cb" (* sub x9, x10, x9 *)
          "3f010091" (* mov sp, x9 *)
          "c0035fd6" (* ret *) ]
    let afterCall =
      fns[0x0UL].CFG.TryFindVertexBy(fun v ->
        v.VData.Internals.BlockAddress = 0x8UL)
    let actual = fns[0x10UL].NoRet, Option.isSome afterCall
    Assert.AreEqual<NonReturningStatus * bool>((NotNoRet, true), actual)

  (* Clang may put a table last in .rodata, as here, where its twelve entries
     fill the section. The range check then lets the index select every entry
     up to the end of the section, and none past it, so the check still ends
     the table there. The first byte past the section, of .eh_frame_hdr,
     would send the jump to the RET of the first case. *)
  [<TestMethod>]
  member _.``A range check bounds a table that ends its section``() =
    let code =
      [ "1f2c0071" (* cmp w0, #11 *)
        "88010054" (* b.hi 0x4005b4 *)
        "e803002a" (* mov w8, w0 *)
        "09000090" (* adrp x9, 0x400000 *)
        "29411c91" (* add x9, x9, #0x710 *)
        "8a000010" (* adr x10, 0x4005a4 *)
        "2b696838" (* ldrb w11, [x9, x8] *)
        "4a090b8b" (* add x10, x10, x11, lsl #2 *)
        "40011fd6" (* br x10 *)
        "00008052" (* mov w0, #0 *)
        "c0035fd6" (* ret *)
        "20008052" (* mov w0, #1 *)
        "c0035fd6" (* ret *)
        "20018052" (* mov w0, #9 *)
        "c0035fd6" (* ret *) ]
    let rodata = String.replicate 6 "0002" (* .byte 0, 2, six times over *)
    let actual = countEntriesInPatchedMain code rodata
    CollectionAssert.AreEqual([| 12 |], actual)

  (* Clang folds `if (a == 1 && x >= 2)` into CMP and CCMP, and may then
     switch on x where the condition fails, as objdump does on the number of
     registers in a list. CCMP compares x only when a is 1, so the guard on the
     edge into the dispatch cannot tell whether an x of 2 or 3 gets there. The
     range check before it, which every path to the dispatch passes, bounds x
     to four entries. The bytes past them, 1 and 3, would send the jump to the
     RET of each case. *)
  [<TestMethod>]
  member _.``A range check before a conditional compare bounds a table``() =
    let code =
      [ "1f0c0071" (* cmp w0, #3 *)
        "c8010054" (* b.hi 0x4005bc *)
        "3f040071" (* cmp w1, #1 *)
        "0008427a" (* ccmp w0, #2, #0, eq *)
        "62010054" (* b.hs 0x4005bc *)
        "09000090" (* adrp x9, 0x400000 *)
        "29411c91" (* add x9, x9, #0x710 *)
        "8a000010" (* adr x10, 0x4005ac *)
        "2b496038" (* ldrb w11, [x9, w0, uxtw] *)
        "4a090b8b" (* add x10, x10, x11, lsl #2 *)
        "40011fd6" (* br x10 *)
        "00008052" (* mov w0, #0 *)
        "c0035fd6" (* ret *)
        "20008052" (* mov w0, #1 *)
        "c0035fd6" (* ret *)
        "c0035fd6" (* ret *) ]
    let rodata = "000202000103" (* .byte 0, 2, 2, 0, then 1, 3 *)
    let actual = countEntriesInPatchedMain code rodata
    CollectionAssert.AreEqual([| 4 |], actual)

  (* At -O0, clang adds an entry of four bytes to the address of an ADR that
     names itself, in the middle of the code that dispatches the switch. The
     zero that follows the table here would send the jump back to that ADR,
     where no case starts, so the table ends before it. *)
  [<TestMethod>]
  member _.``A clang table ends at an entry to its own ADR``() =
    let fns =
      recoverCode
        [ "13000094" (* bl 0x4c *)
          "1f040071" (* cmp w0, #1 *)
          "88010054" (* b.hi 0x38 *)
          "e903002a" (* mov w9, w0 *)
          "0a000090" (* adrp x10, 0x0 *)
          "4a010191" (* add x10, x10, #0x40 *)
          "08000010" (* adr x8, 0x18 *)
          "4979a9b8" (* ldrsw x9, [x10, x9, lsl #2] *)
          "0801098b" (* add x8, x8, x9 *)
          "00011fd6" (* br x8 *)
          "00008052" (* mov w0, #0 *)
          "c0035fd6" (* ret *)
          "20008052" (* mov w0, #1 *)
          "c0035fd6" (* ret *)
          "20018052" (* mov w0, #9 *)
          "c0035fd6" (* ret *)
          "10000000" (* .word 0x10 *)
          "18000000" (* .word 0x18 *)
          "00000000" (* .word 0 *)
          "c0035fd6" (* ret *) ]
    let targets = indirectJumpTargetsOf fns[0x0UL]
    CollectionAssert.AreEqual([| 0x28UL; 0x30UL |], targets)

  (* Clang checks no range when the switch covers every value that the bits
     of the index can take, as zlib's does on the two bits that give the type
     of a block, so only the mask that UBFX applies tells where the table
     ends. Here the two bits take four values, and the bytes past the table,
     1 and 3, would send the jump to the RET of the first two cases. UBFX
     writes W8, which X8 holds zero-extended. *)
  [<TestMethod>]
  member _.``A clang table ends at the mask of its index``() =
    let code =
      [ "08080153" (* ubfx w8, w0, #1, #2 *)
        "09000090" (* adrp x9, 0x400000 *)
        "29411c91" (* add x9, x9, #0x710 *)
        "8a000010" (* adr x10, 0x40059c *)
        "2b696838" (* ldrb w11, [x9, x8] *)
        "4a090b8b" (* add x10, x10, x11, lsl #2 *)
        "40011fd6" (* br x10 *)
        "00008052" (* mov w0, #0 *)
        "c0035fd6" (* ret *)
        "20008052" (* mov w0, #1 *)
        "c0035fd6" (* ret *)
        "40008052" (* mov w0, #2 *)
        "c0035fd6" (* ret *)
        "60008052" (* mov w0, #3 *)
        "c0035fd6" (* ret *) ]
    let rodata = "000204060103" (* .byte 0, 2, 4, 6, then 1, 3 *)
    let actual = countEntriesInPatchedMain code rodata
    CollectionAssert.AreEqual([| 4 |], actual)

  (* A table may run up to other data, such as a string, whose address the
     code computes on its own: here the last case returns the address of the
     bytes right past the table, which no table runs into. Clang checks no
     range of an index whose every value has a case, as of an enum, so
     nothing else ends the table, and the bytes, 1 and 3, would send the jump
     to the RET of the first two cases. *)
  [<TestMethod>]
  member _.``A clang table ends at data that the code addresses``() =
    let code =
      [ "09000090" (* adrp x9, 0x400000 *)
        "29411c91" (* add x9, x9, #0x710 *)
        "8a000010" (* adr x10, 0x400598 *)
        "2b496038" (* ldrb w11, [x9, w0, uxtw] *)
        "4a090b8b" (* add x10, x10, x11, lsl #2 *)
        "40011fd6" (* br x10 *)
        "00008052" (* mov w0, #0 *)
        "c0035fd6" (* ret *)
        "20008052" (* mov w0, #1 *)
        "c0035fd6" (* ret *)
        "40008052" (* mov w0, #2 *)
        "c0035fd6" (* ret *)
        "00000090" (* adrp x0, 0x400000 *)
        "00501c91" (* add x0, x0, #0x714 *)
        "c0035fd6" (* ret *) ]
    let rodata = "000204060103" (* .byte 0, 2, 4, 6, then 1, 3 *)
    let actual = countEntriesInPatchedMain code rodata
    CollectionAssert.AreEqual([| 4 |], actual)

  (* ADRP leaves a page in X0, which the constant propagation carries into the
     load and the store that reach memory past it. *)
  [<TestMethod>]
  member _.``A load and a store past ADRP refer to their globals``() =
    let fns =
      recoverCode
        [ "00000090" (* 00: adrp x0, 0x0 *)
          "011040b9" (* 04: ldr w1, [x0, #0x10] *)
          "011400b9" (* 08: str w1, [x0, #0x14] *)
          "c0035fd6" (* 0c: ret *)
          "0000000000000000" ]
    let reference ins target kind =
      { Instruction = ins; Target = target; Kind = kind }
    let expected =
      [| reference 0x4UL 0x10UL ReferenceKind.Read
         reference 0x8UL 0x14UL ReferenceKind.Write |]
    CollectionAssert.AreEqual(expected, fns[0x0UL].References)
