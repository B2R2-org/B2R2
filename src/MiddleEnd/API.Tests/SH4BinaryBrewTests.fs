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
open B2R2.MiddleEnd
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies
open B2R2.MiddleEnd.ControlFlowGraph

/// Tests the recovery of SH4 binaries.
[<TestClass>]
type SH4BinaryBrewTests() =
  /// Recovers the functions of the given SH4 code, which starts at address
  /// zero with the entry of the binary.
  static let recoverCode (code: string list) =
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let isa = ISA(Architecture.SH4, Endian.Little)
    BinaryBrew(BinHandle.LoadRawImage(bytes, isa)).Functions

  /// Recovers the functions of the given SH4 code, which starts at address
  /// zero, with an identification that knows every function up front, which
  /// starts at one of the given addresses.
  static let recoverKnownCode (entries: Addr[]) (code: string list) =
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let isa = ISA(Architecture.SH4, Endian.Little)
    let funcId =
      { new IExhaustiveFunctionIdentifiable with
          member _.Identify() = entries }
    let strategy = CFGRecovery() :> ICFGBuildingStrategy<_, _>
    BinaryBrew(BinHandle.LoadRawImage(bytes, isa), funcId, strategy).Functions

  /// Returns the kinds of the edges that leave the block that ends with the
  /// instruction at the given address.
  static let edgeKindsFrom (fn: Function) insAddr =
    let v =
      fn.CFG.FindVertexBy(fun v ->
        not v.VData.Internals.IsAbstract
        && v.VData.Internals.LastInstruction.Address = insAddr)
    fn.CFG.GetSuccEdges v |> Array.map _.Label

  /// Recovers the functions of the given bytes of elf_sh4_so with get, at
  /// 0x49c, made the given code, which has room for 38 halfwords before .text
  /// ends.
  static let recoverGetIn (bytes: byte[]) (code: string list) =
    (ByteArray.ofHexString(String.concat "" code)).CopyTo(bytes, 0x49c)
    let isa = ISA(Architecture.SH4, Endian.Little)
    BinaryBrew(BinHandle.LoadFileBytes(bytes, isa)).Functions

  /// Recovers the functions of elf_sh4_so with get, at 0x49c, made the given
  /// code.
  static let recoverPatchedGet code =
    recoverGetIn (readZippedBinary "elf_sh4_so") code

  /// Returns where the functions that the recovery finds in elf_sh4_so start,
  /// once each of the given hex strings is written at its offset. Its symbol
  /// table is hidden, so that only its dynamic symbols and its data tell of
  /// functions, and frame_dummy returns right away, so that nothing leads to
  /// register_tm_clones, at 0x3f4. deregister_tm_clones, right above it, sets
  /// r0 to the last word of its literal pool by itself, so that the pool
  /// seems to end short of register_tm_clones, as a function past a pool
  /// starts where code resumes.
  static let findEntriesInSo (patches: (int * string) list) =
    let bytes = readZippedBinary "elf_sh4_so"
    let patch (offset: int, hex: string) =
      (ByteArray.ofHexString hex).CopyTo(bytes, offset)
    patch (0x108cc, "00000000") (* the type of .symtab: SHT_NULL *)
    patch (0x490, "0b000900") (* frame_dummy: rts; nop *)
    patch (0x3d2, "20e0") (* deregister_tm_clones: mov #32, r0 *)
    List.iter patch patches
    let isa = ISA(Architecture.SH4, Endian.Little)
    let hdl = BinHandle.LoadFileBytes(bytes, isa)
    Seq.toArray (BinaryBrew hdl).Functions.Addresses

  /// Returns the patches that make the first word of .data.rel.ro, which a
  /// relocation sets, hold the given little-endian word: the addend of the
  /// relocation and the word itself.
  static let relocatedPointerTo (word: string) = [ 0x290, word; 0xff30, word ]

  /// Returns the patches that make elf_sh4_so an executable that stays where
  /// it is linked, with .data, whose first word holds its own address, named
  /// .rodata and holding the given little-endian words after it.
  static let readOnlyWords (second: string) (third: string) =
    [ 0x10, "0200" (* e_type: ET_EXEC *)
      0x1054e, "2e726f6461746100" (* ".data.rel.ro" made ".rodata" *)
      0x10828, "90000000" (* the name of .data: ".rodata" *)
      0x10004, second
      0x10008, third ]

  (* GCC jumps through a table of byte offsets from four past BRAF, which it
     reads unsigned with EXTU.B where an offset needs all eight bits, and
     signed where none does, and the table is read as the code reads it. A
     raw image has no section to hold a table, so the table is one of labels,
     which point into its function, before the next one: the code starts by
     calling a function that lies past its table. *)
  [<TestMethod>]
  member _.``A table of byte offsets is read``() =
    let unsigned =
      [ "10b0" (* 0x00: bsr 0x24 *)
        "0900" (* nop *)
        "01e1" (* mov #1, r1 *)
        "1634" (* cmp/hi r1, r4 *)
        "0889" (* bt 0x1c *)
        "05c7" (* mova 0x20, r0 *)
        "4c04" (* mov.b @(r0,r4), r4 *)
        "4c64" (* extu.b r4, r4 *)
        "2304" (* braf r4 *)
        "0900" (* nop *)
        "0b00" (* 0x14: rts *)
        "0ae0" (* mov #10, r0 *)
        "0b00" (* 0x18: rts *)
        "0be0" (* mov #11, r0 *)
        "0b00" (* 0x1c: rts *)
        "00e0" (* mov #0, r0 *)
        "0004" (* 0x20: .byte 0, 4 *)
        "0900" (* nop *)
        "0b00" (* 0x24: rts *)
        "0900" (* nop *) ]
    let signed =
      [ "10b0" (* 0x00: bsr 0x24 *)
        "0900" (* nop *)
        "01e1" (* mov #1, r1 *)
        "1634" (* cmp/hi r1, r4 *)
        "0789" (* bt 0x1a *)
        "05c7" (* mova 0x20, r0 *)
        "4c04" (* mov.b @(r0,r4), r4 *)
        "2304" (* braf r4 *)
        "0900" (* nop *)
        "0b00" (* 0x12: rts *)
        "0ae0" (* mov #10, r0 *)
        "0b00" (* 0x16: rts *)
        "0be0" (* mov #11, r0 *)
        "0b00" (* 0x1a: rts *)
        "00e0" (* mov #0, r0 *)
        "0900" (* nop *)
        "0004" (* 0x20: .byte 0, 4 *)
        "0900" (* nop *)
        "0b00" (* 0x24: rts *)
        "0900" (* nop *) ]
    for code, isSigned in [ unsigned, false; signed, true ] do
      let fns = recoverCode code
      let tables = fns[0UL].JumpTables
      let entries = tables |> Array.map _.NumEntries
      CollectionAssert.AreEqual([| 2 |], entries)
      Assert.AreEqual<bool>(isSigned, tables[0].IsSignedEntry)

  (* GCC places a table in the code, where the halfwords past it read as more
     of its entries, which send its jump into the code of the function all
     the same. The range check right before the jump says where the table
     ends. *)
  [<TestMethod>]
  member _.``A table ends where its range check says``() =
    let fns =
      recoverPatchedGet
        [ "01e1" (* 0x49c: mov #1, r1 *)
          "1634" (* cmp/hi r1, r4 *)
          "0889" (* bt 0x4b4 *)
          "05c7" (* mova 0x4b8, r0 *)
          "4c34" (* add r4, r4 *)
          "4d04" (* mov.w @(r0,r4), r4 *)
          "2304" (* braf r4 *)
          "0900" (* nop *)
          "0b00" (* 0x4ac: rts *)
          "0ae0" (* mov #10, r0 *)
          "0b00" (* 0x4b0: rts *)
          "0be0" (* mov #11, r0 *)
          "0b00" (* 0x4b4: rts *)
          "00e0" (* mov #0, r0 *)
          "0000" (* 0x4b8: .word 0x4ac - 0x4ac *)
          "0400" (* .word 0x4b0 - 0x4ac *)
          "0800" (* past the table, 0x4b4 here *)
          "0900" (* nop *) ]
    let entries = fns[0x49cUL].JumpTables |> Array.map _.NumEntries
    CollectionAssert.AreEqual([| 2 |], entries)

  (* GCC lays out each function, with its switches, in one piece from its
     entry on, so no entry of its table sends the jump below the function:
     here the first entry reads as one to the epilogue of
     __do_global_dtors_aux, as an entry of a table of handlers that the code
     jumps through does, and the table ends before it. *)
  [<TestMethod>]
  member _.``A table ends before an entry below its function``() =
    let fns =
      recoverPatchedGet
        [ "01e1" (* 0x49c: mov #1, r1 *)
          "1634" (* cmp/hi r1, r4 *)
          "0889" (* bt 0x4b4 *)
          "05c7" (* mova 0x4b8, r0 *)
          "4c34" (* add r4, r4 *)
          "4d04" (* mov.w @(r0,r4), r4 *)
          "2304" (* braf r4 *)
          "0900" (* nop *)
          "0b00" (* 0x4ac: rts *)
          "0ae0" (* mov #10, r0 *)
          "0b00" (* 0x4b0: rts *)
          "0be0" (* mov #11, r0 *)
          "0b00" (* 0x4b4: rts *)
          "00e0" (* mov #0, r0 *)
          "c2ff" (* 0x4b8: .word 0x46e - 0x4ac *)
          "0400" (* .word 0x4b0 - 0x4ac *)
          "0900" (* nop *) ]
    let blocks =
      fns[0x49cUL].CFG.Vertices
      |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)
      |> Array.map (fun v -> v.VData.Internals.BlockAddress)
    CollectionAssert.DoesNotContain(blocks, 0x46eUL)

  (* SH4 has no call with a displacement that reaches far, so GCC calls with
     BSRF by an offset from four past it, or with JSR to an address, which it
     loads from a literal pool, where only the loader writes. *)
  [<TestMethod>]
  member _.``A call through a literal pool reaches its callee``() =
    let call hex lit =
      [ "02d1" (* 0x00: mov.l 0xc, r1 *)
        hex (* bsrf r1, or jsr @r1 *)
        "0900" (* nop *)
        "0b00" (* 0x06: rts *)
        "00e0" (* mov #0, r0 *)
        "0900" (* nop *)
        lit (* 0x0c: .long *)
        "0b00" (* 0x10: rts *)
        "05e0" (* mov #5, r0 *) ]
    for code in [ call "0301" "0a000000"; call "0b41" "10000000" ] do
      let fns = recoverCode code
      let entries = fns.Sequence |> Seq.map _.EntryPoint |> Seq.sort
      CollectionAssert.AreEqual([| 0x0UL; 0x10UL |], Seq.toArray entries)

  (* The identification reads the literals that the code of every function
     loads, which takes the statements of its blocks, so it reads them while
     the blocks still hold them, and no round lifts them again once the
     function has let them go. *)
  [<TestMethod>]
  member _.``Identification leaves done functions without statements``() =
    let fns =
      recoverCode
        [ "02d1" (* 0x00: mov.l 0xc, r1 *)
          "0b41" (* jsr @r1 *)
          "0900" (* nop *)
          "0b00" (* 0x06: rts *)
          "00e0" (* mov #0, r0 *)
          "0900" (* nop *)
          "10000000" (* 0x0c: .long 0x10 *)
          "0b00" (* 0x10: rts *)
          "05e0" (* mov #5, r0 *) ]
    let blocks =
      fns.Sequence
      |> Seq.filter (fun fn -> not fn.IsExternal)
      |> Seq.collect (fun fn -> fn.CFG.Vertices)
      |> Seq.filter (fun v -> not v.VData.Internals.IsAbstract)
      |> Seq.toList
    Assert.AreNotEqual<int>(0, blocks.Length)
    Assert.AreEqual<bool>(false, blocks |> List.exists _.VData.HoldsStatements)

  (* Nothing tells what the function that r4 points to is, so R0, where it
     returns its value, holds what it returns as the call returns rather than
     the address that MOVA left there, and the call through R0 then reaches
     no callee that the code tells, rather than the words at that address. *)
  [<TestMethod>]
  member _.``A call through what a call returns has no callee``() =
    let code =
      [ "224f" (* 0x00: sts.l pr, @-r15 *)
        "04c7" (* mova 0x14, r0 *)
        "0b44" (* jsr @r4 *)
        "0900" (* nop *)
        "0b40" (* jsr @r0 *)
        "0900" (* nop *)
        "264f" (* lds.l @r15+, pr *)
        "0b00" (* rts *)
        "0900" (* nop *)
        "0900" (* nop *)
        "0b00" (* 0x14: words that read as rts *)
        "0900" (* and nop *) ]
    let entries = (recoverCode code).Sequence |> Seq.map _.EntryPoint
    CollectionAssert.AreEqual([| 0x0UL |], Seq.toArray entries)

  (* GCC places a literal pool right past a call through a pointer to a
     function that never returns, such as the fatal callback of binutils, so
     the call returns onto data that the function reads, which reads as a
     call here, rather than onto code: the call never returns. *)
  [<TestMethod>]
  member _.``An indirect call right before a literal pool never returns``() =
    let code =
      [ "224f" (* 0x00: sts.l pr, @-r15 *)
        "01d1" (* mov.l 0x08, r1 *)
        "0b44" (* jsr @r4 *)
        "1364" (* mov r1, r4 *)
        "04b0" (* 0x08: .long 0x0009b004, bsr 0x14 *)
        "0900" (* and nop *)
        "0b00" (* 0x0c: rts *)
        "0900" (* nop *)
        "0900" (* nop *)
        "0900" (* nop *)
        "0b00" (* 0x14: rts *)
        "0900" (* nop *) ]
    let entries = (recoverCode code).Sequence |> Seq.map _.EntryPoint
    CollectionAssert.AreEqual([| 0x0UL |], Seq.toArray entries)

  (* GCC places a literal pool right past a call to a function that returns
     only for some arguments, as error returns for a status of zero, which the
     recovery takes to return, so the call returns onto data that the function
     reads, past the nops that align it, which reads as a call here: the call
     never returns. *)
  [<TestMethod>]
  member _.``A call right before a literal pool never returns``() =
    let code =
      [ "224f" (* 0x00: sts.l pr, @-r15 *)
        "03d4" (* mov.l 0x10, r4 *)
        "06b0" (* bsr 0x14 *)
        "0900" (* nop *)
        "0900" (* 0x08: nop *)
        "0900" (* nop *)
        "0900" (* nop *)
        "0900" (* nop *)
        "04b0" (* 0x10: .long 0x0009b004, bsr 0x1c *)
        "0900" (* and nop *)
        "0b00" (* 0x14: rts *)
        "0900" (* nop *)
        "0900" (* nop *)
        "0900" (* nop *)
        "0b00" (* 0x1c: rts *)
        "0900" (* nop *) ]
    let entries = (recoverCode code).Sequence |> Seq.map _.EntryPoint
    CollectionAssert.DoesNotContain(Seq.toArray entries, 0x1cUL)

  (* A function tests a callback that may be absent before it calls through
     it, so the register holds zero on the path where the callback is absent,
     which is all the data flow sees until the paths that put a function there
     are built. A call through zero reaches no function, although the first
     segment of elf_sh4_so, which an interpreter loads here, as its GNU_STACK
     header is made PT_INTERP, maps the ELF header at zero as code. *)
  [<TestMethod>]
  member _.``A call through a null pointer reaches no function``() =
    let bytes = readZippedBinary "elf_sh4_so"
    (ByteArray.ofHexString "03000000").CopyTo(bytes, 0xb4)
    let fns =
      recoverGetIn
        bytes
        [ "224f" (* 0x49c: sts.l pr, @-r15 *)
          "00e1" (* mov #0, r1 *)
          "1821" (* tst r1, r1 *)
          "0189" (* bt 0x4a8 *)
          "0b41" (* jsr @r1 *)
          "0900" (* nop *)
          "264f" (* 0x4a8: lds.l @r15+, pr *)
          "0b00" (* rts *)
          "0900" (* nop *) ]
    let entries = fns.Sequence |> Seq.map _.EntryPoint |> Seq.toArray
    CollectionAssert.Contains(entries, 0x49cUL)
    CollectionAssert.DoesNotContain(entries, 0x0UL)

  (* No instruction of SH4 starts at an odd address, so no function does, and
     a call that reads as one there, as the words of a literal pool read as
     code often do, refutes itself rather than starting a function there. *)
  [<TestMethod>]
  member _.``A call to an odd address starts no function``() =
    let code =
      [ "02d1" (* 0x00: mov.l 0xc, r1 *)
        "0301" (* bsrf r1 *)
        "0900" (* nop *)
        "0b00" (* 0x06: rts *)
        "00e0" (* mov #0, r0 *)
        "0900" (* nop *)
        "0b000000" (* 0x0c: .long 0x11 - 0x06 *)
        "0b00" (* 0x10: rts *)
        "05e0" (* mov #5, r0 *) ]
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let isa = ISA(Architecture.SH4, Endian.Little)
    let brew = BinaryBrew(BinHandle.LoadRawImage(bytes, isa))
    let entries = brew.Builders.Values |> Seq.map _.EntryPoint |> Seq.toArray
    let isOdd e = e % 2UL = 1UL
    Assert.AreEqual<bool>(false, Array.exists isOdd entries)

  (* GCC loads a bound that MOV takes no immediate for from the literal pool
     of the function, with MOV.W where it fits in a halfword, and the range
     check with it ends the table all the same, as the pool holds the same
     bound on every path. *)
  [<TestMethod>]
  member _.``A range check on a bound from a literal pool ends its table``() =
    let fns =
      recoverPatchedGet
        [ "0691" (* 0x49c: mov.w 0x4ac, r1 *)
          "1634" (* cmp/hi r1, r4 *)
          "0989" (* bt 0x4b6 *)
          "06c7" (* mova 0x4bc, r0 *)
          "4c34" (* add r4, r4 *)
          "4d04" (* mov.w @(r0,r4), r4 *)
          "2304" (* braf r4 *)
          "0900" (* nop *)
          "0100" (* 0x4ac: .word 1 *)
          "0b00" (* 0x4ae: rts *)
          "0ae0" (* mov #10, r0 *)
          "0b00" (* 0x4b2: rts *)
          "0be0" (* mov #11, r0 *)
          "0b00" (* 0x4b6: rts *)
          "00e0" (* mov #0, r0 *)
          "0900" (* nop *)
          "0200" (* 0x4bc: .word 0x4ae - 0x4ac *)
          "0600" (* .word 0x4b2 - 0x4ac *)
          "0a00" (* past the table, 0x4b6 here *)
          "0900" (* nop *) ]
    let entries = fns[0x49cUL].JumpTables |> Array.map _.NumEntries
    CollectionAssert.AreEqual([| 2 |], entries)

  (* SH4 has no branch with a displacement that reaches far, so GCC jumps
     farther than BRA reaches with BRAF by an offset that it loads from the
     literal pool of its function, which is no jump through a table. *)
  [<TestMethod>]
  member _.``A jump by an offset from a literal pool reaches its target``() =
    let code =
      [ "4824" (* 0x00: tst r4, r4 *)
        "0389" (* bt 0xc *)
        "0191" (* mov.w 0xa, r1 *)
        "2301" (* braf r1 *)
        "0900" (* nop *)
        "0600" (* 0x0a: .word 0x10 - 0x0a *)
        "0b00" (* 0x0c: rts *)
        "00e0" (* mov #0, r0 *)
        "0b00" (* 0x10: rts *)
        "01e0" (* mov #1, r0 *) ]
    let fn = (recoverCode code)[0UL]
    let blocks =
      fn.CFG.Vertices
      |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)
      |> Array.map (fun v -> v.VData.Internals.BlockAddress)
    CollectionAssert.Contains(blocks, 0x10UL)
    Assert.AreEqual<int>(0, fn.JumpTables.Length)

  (* g jumps to f through the address of f that it loads from its literal
     pool, as GCC calls a function as its tail from afar, while nothing else
     leads to f yet. f lies below the entry of g, where no code of g lies, as
     GCC lays out each function in one piece from its entry on, so the jump
     leaves g for f, which saves r8 first, as a function does. *)
  [<TestMethod>]
  member _.``A jump below its function calls a function as its tail``() =
    let code =
      [ "06b0" (* 0x00: bsr 0x10 *)
        "0900" (* nop *)
        "0b00" (* rts *)
        "0900" (* nop *)
        "862f" (* 0x08: f: mov.l r8, @-r15 *)
        "0b00" (* rts *)
        "f668" (* mov.l @r15+, r8 *)
        "0900" (* nop *)
        "01d1" (* 0x10: g: mov.l 0x18, r1 *)
        "2b41" (* jmp @r1 *)
        "0900" (* nop *)
        "0900" (* nop *)
        "08000000" (* 0x18: .long 0x08 *) ]
    let fn = (recoverCode code)[0x10UL]
    let blocks =
      fn.CFG.Vertices
      |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)
      |> Array.map (fun v -> v.VData.Internals.BlockAddress)
    CollectionAssert.DoesNotContain(blocks, 0x8UL)

  (* frame_dummy jumps by the offset that it loads from its literal pool past
     get, the entry of the next function, to code that saves r8 first, as a
     function does, which nothing else leads to: the jump leaves frame_dummy
     for a function there. The symbol table is hidden, its type at 0x108cc
     becoming SHT_NULL, as no function starts there that no symbol names. *)
  [<TestMethod>]
  member _.``A jump past the next function calls a function as its tail``() =
    let bytes = readZippedBinary "elf_sh4_so"
    (Array.zeroCreate<byte> 4).CopyTo(bytes, 0x108cc)
    (ByteArray.ofHexString "0a000000").CopyTo(bytes, 0x498)
    let fns =
      recoverGetIn
        bytes
        [ "0b00" (* 0x49c: get: rts *)
          "0900" (* nop *)
          "862f" (* 0x4a0: mov.l r8, @-r15 *)
          "0b00" (* rts *)
          "f668" (* mov.l @r15+, r8 *) ]
    CollectionAssert.Contains(Seq.toArray fns.Addresses, 0x4a0UL)

  (* GCC places a literal pool or a table right past code that goes elsewhere,
     which no code reaches, and which reads as code: here the table reads as
     the start of a block that ends with what the pool holds, a BSR into the
     middle of deregister_tm_clones, at 0x3bc. *)
  [<TestMethod>]
  member _.``A gap of data starts no function``() =
    let fns =
      recoverPatchedGet
        [ "07d2" (* 0x49c: mov.l 0x4bc, r2 *)
          "01e1" (* mov #1, r1 *)
          "1634" (* cmp/hi r1, r4 *)
          "0789" (* bt 0x4b4 *)
          "04c7" (* mova 0x4b8, r0 *)
          "4c04" (* mov.b @(r0,r4), r4 *)
          "2304" (* braf r4 *)
          "0900" (* nop *)
          "0b00" (* 0x4ac: rts *)
          "0ae0" (* mov #10, r0 *)
          "0b00" (* 0x4b0: rts *)
          "0be0" (* mov #11, r0 *)
          "0b00" (* 0x4b4: rts *)
          "00e0" (* mov #0, r0 *)
          "0400" (* 0x4b8: .byte 4, 0 *)
          "0900" (* nop *)
          "7fbf0900" (* 0x4bc: .long 0x0009bf7f, bsr 0x3be; nop *) ]
    let entries = fns.Sequence |> Seq.map _.EntryPoint |> Seq.toArray
    CollectionAssert.DoesNotContain(entries, 0x3beUL)

  (* The literal pool that starts the gap holds words that only code yet to be
     built reads, as code that a table reaches, ahead of the one that the
     function reads, and the first of them reads as a call to the end of get.
     GCC aligns a literal pool to a long word, so a gap that starts at one
     right before a word that the function reads starts with the pool. *)
  [<TestMethod>]
  member _.``A pool whose first words are unread starts no function``() =
    let fns =
      recoverPatchedGet
        [ "04d5" (* 0x49c: mov.l 0x4b0, r5 *)
          "01e1" (* mov #1, r1 *)
          "1634" (* cmp/hi r1, r4 *)
          "1089" (* bt 0x4c6 *)
          "06a0" (* bra 0x4b4 *)
          "0900" (* nop *)
          "0fb00900" (* 0x4a8: .long 0x0009b00f, bsr 0x4ca; nop *)
          "09000900" (* 0x4ac: .long 0x00090009 *)
          "78563412" (* 0x4b0: .long 0x12345678 *)
          "01c7" (* 0x4b4: mova 0x4bc, r0 *)
          "4c04" (* mov.b @(r0,r4), r4 *)
          "2304" (* braf r4 *)
          "0900" (* nop *)
          "0206" (* 0x4bc: .byte 0x4be - 0x4bc, 0x4c2 - 0x4bc *)
          "0b00" (* 0x4be: rts *)
          "0ae0" (* mov #10, r0 *)
          "0b00" (* 0x4c2: rts *)
          "0be0" (* mov #11, r0 *)
          "0b00" (* 0x4c6: rts *)
          "00e0" (* mov #0, r0 *)
          "0b00" (* 0x4ca: rts *)
          "01e0" (* mov #1, r0 *) ]
    let entries = fns.Sequence |> Seq.map _.EntryPoint |> Seq.toArray
    CollectionAssert.DoesNotContain(entries, 0x4caUL)

  (* GCC jumps far with BRAF past the range check of a table to the code that
     reads the table, where the check still ends the table, as nothing but
     the check leads to the jump. *)
  [<TestMethod>]
  member _.``A range check before a jump ends the table past it``() =
    let fns =
      recoverPatchedGet
        [ "01e1" (* 0x49c: mov #1, r1 *)
          "1634" (* cmp/hi r1, r4 *)
          "0389" (* bt 0x4aa *)
          "0190" (* mov.w 0x4a8, r0 *)
          "2300" (* braf r0 *)
          "0900" (* nop *)
          "0600" (* 0x4a8: .word 0x4ae - 0x4a8 *)
          "0b00" (* 0x4aa: rts *)
          "00e0" (* mov #0, r0 *)
          "04c7" (* 0x4ae: mova 0x4c0, r0 *)
          "4c34" (* add r4, r4 *)
          "4d04" (* mov.w @(r0,r4), r4 *)
          "2304" (* braf r4 *)
          "0900" (* nop *)
          "0b00" (* 0x4b8: rts *)
          "0ae0" (* mov #10, r0 *)
          "0b00" (* 0x4bc: rts *)
          "0be0" (* mov #11, r0 *)
          "0000" (* 0x4c0: .word 0x4b8 - 0x4b8 *)
          "0400" (* .word 0x4bc - 0x4b8 *)
          "f2ff" (* past the table, 0x4aa here *)
          "0900" (* nop *) ]
    let entries = fns[0x49cUL].JumpTables |> Array.map _.NumEntries
    CollectionAssert.AreEqual([| 2 |], entries)

  (* The index of the second table derives from what only the cases of the
     first one set, as truncate switches on the mode that its options set, so
     the paths that give it its values are built only once the recovery
     follows the entries of the first table. Until then the data flow sees
     the index as a constant, -2, which the range check keeps out, so that
     constant tells nothing of the table. *)
  [<TestMethod>]
  member _.``A table waits for the paths that give its index values``() =
    let fns =
      recoverPatchedGet
        [ "00e5" (* 0x49c: mov #0, r5 *)
          "01e1" (* mov #1, r1 *)
          "1634" (* cmp/hi r1, r4 *)
          "0889" (* bt 0x4b6 *)
          "01c7" (* mova 0x4ac, r0 *)
          "4c04" (* mov.b @(r0,r4), r4 *)
          "2304" (* braf r4 *)
          "0900" (* nop *)
          "0206" (* 0x4ac: .byte 0x4ae - 0x4ac, 0x4b2 - 0x4ac *)
          "02a0" (* 0x4ae: bra 0x4b6 *)
          "02e5" (* mov #2, r5 *)
          "00a0" (* 0x4b2: bra 0x4b6 *)
          "03e5" (* mov #3, r5 *)
          "fe75" (* 0x4b6: add #-2, r5 *)
          "01e1" (* mov #1, r1 *)
          "1635" (* cmp/hi r1, r5 *)
          "0989" (* bt 0x4d2 *)
          "02c7" (* mova 0x4c8, r0 *)
          "5c05" (* mov.b @(r0,r5), r5 *)
          "2305" (* braf r5 *)
          "0900" (* nop *)
          "0900" (* nop *)
          "0408" (* 0x4c8: .byte 0x4ca - 0x4c6, 0x4ce - 0x4c6 *)
          "0b00" (* 0x4ca: rts *)
          "0ae0" (* mov #10, r0 *)
          "0b00" (* 0x4ce: rts *)
          "0be0" (* mov #11, r0 *)
          "0b00" (* 0x4d2: rts *)
          "00e0" (* mov #0, r0 *) ]
    let tables =
      fns[0x49cUL].JumpTables
      |> Array.map (fun t -> t.TableAddress, t.NumEntries)
      |> Array.sort
    CollectionAssert.AreEqual([| (0x4acUL, 2); (0x4c8UL, 2) |], tables)

  (* GCC loads the bound of a range check that paths meet at on each of them,
     as in the delay slot of a branch there, and the check ends the table all
     the same, as every path loads the same bound. *)
  [<TestMethod>]
  member _.``A range check on a bound from each path ends its table``() =
    let fns =
      recoverPatchedGet
        [ "5825" (* 0x49c: tst r5, r5 *)
          "0289" (* bt 0x4a6 *)
          "0175" (* add #1, r5 *)
          "01a0" (* bra 0x4a8 *)
          "01e1" (* mov #1, r1 *)
          "01e1" (* 0x4a6: mov #1, r1 *)
          "1634" (* 0x4a8: cmp/hi r1, r4 *)
          "0889" (* bt 0x4be *)
          "05c7" (* mova 0x4c4, r0 *)
          "4c34" (* add r4, r4 *)
          "4d04" (* mov.w @(r0,r4), r4 *)
          "2304" (* braf r4 *)
          "0900" (* nop *)
          "0b00" (* 0x4b6: rts *)
          "0ae0" (* mov #10, r0 *)
          "0b00" (* 0x4ba: rts *)
          "0be0" (* mov #11, r0 *)
          "0b00" (* 0x4be: rts *)
          "00e0" (* mov #0, r0 *)
          "0900" (* nop *)
          "0000" (* 0x4c4: .word 0x4b6 - 0x4b6 *)
          "0400" (* .word 0x4ba - 0x4b6 *)
          "0800" (* past the table, 0x4be here *)
          "0900" (* nop *) ]
    let entries = fns[0x49cUL].JumpTables |> Array.map _.NumEntries
    CollectionAssert.AreEqual([| 2 |], entries)

  (* SH4 masks only R0 by an immediate, so GCC masks the index of a table in
     another register by a constant that it moves into a register first, and
     the mask ends the table all the same. *)
  [<TestMethod>]
  member _.``A mask by a constant in a register ends its table``() =
    let fns =
      recoverPatchedGet
        [ "03e1" (* 0x49c: mov #3, r1 *)
          "1924" (* and r1, r4 *)
          "06c7" (* mova 0x4bc, r0 *)
          "4c34" (* add r4, r4 *)
          "4d04" (* mov.w @(r0,r4), r4 *)
          "2304" (* braf r4 *)
          "0900" (* nop *)
          "0b00" (* 0x4aa: rts *)
          "0ae0" (* mov #10, r0 *)
          "0b00" (* 0x4ae: rts *)
          "0be0" (* mov #11, r0 *)
          "0b00" (* 0x4b2: rts *)
          "0ce0" (* mov #12, r0 *)
          "0b00" (* 0x4b6: rts *)
          "0de0" (* mov #13, r0 *)
          "0900" (* nop *)
          "0000" (* 0x4bc: .word 0x4aa - 0x4aa *)
          "0400" (* .word 0x4ae - 0x4aa *)
          "0800" (* .word 0x4b2 - 0x4aa *)
          "0c00" (* .word 0x4b6 - 0x4aa *)
          "0000" (* past the table, 0x4aa here *)
          "0900" (* nop *) ]
    let entries = fns[0x49cUL].JumpTables |> Array.map _.NumEntries
    CollectionAssert.AreEqual([| 4 |], entries)

  (* Only a relocated word of .data.rel.ro leads to register_tm_clones, which
     saves r12 first. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A relocated pointer to code saving registers is a function``() =
    let entries = findEntriesInSo (relocatedPointerTo "f4030000")
    CollectionAssert.Contains(entries, 0x3f4UL)

  (* The pointer names where __do_global_dtors_aux tests r1 this time, which
     the code above loads, as no function reads r1 before it writes it. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A pointer to code reading what code above left is no function``() =
    let entries = findEntriesInSo (relocatedPointerTo "4e040000")
    CollectionAssert.DoesNotContain(entries, 0x44eUL)

  (* main passes f to g, as qsort takes its comparison, with the address of f
     that it loads from its literal pool, and nothing calls f. *)
  [<TestMethod>]
  member _.``Code that passes the address of code passes a function``() =
    let code =
      [ "224f" (* 0x00: sts.l pr, @-r15 *)
        "05d4" (* mov.l 0x18, r4 *)
        "03b0" (* bsr 0x0e *)
        "0900" (* nop *)
        "264f" (* lds.l @r15+, pr *)
        "0b00" (* rts *)
        "0900" (* nop *)
        "0b00" (* 0x0e: g: rts *)
        "0900" (* nop *)
        "0b00" (* 0x12: f: rts *)
        "01e0" (* mov #1, r0 *)
        "0900" (* nop *)
        "12000000" (* 0x18: .long 0x12 *) ]
    CollectionAssert.Contains(Seq.toArray (recoverCode code).Addresses, 0x12UL)

  (* f ends with a call to what it gets, which never returns here, as a
     callback that reports a fatal error does not, so the literal pool of main
     lies right past the call, which reads as code that reads what it never
     wrote. Code past a call tells nothing of where f starts. *)
  [<TestMethod>]
  member _.``A function that ends with a call before data is found``() =
    let code =
      [ "224f" (* 0x00: sts.l pr, @-r15 *)
        "05d4" (* mov.l 0x18, r4 *)
        "03b0" (* bsr 0x0e *)
        "0900" (* nop *)
        "264f" (* lds.l @r15+, pr *)
        "0b00" (* rts *)
        "0900" (* nop *)
        "0b00" (* 0x0e: g: rts *)
        "0900" (* nop *)
        "224f" (* 0x12: f: sts.l pr, @-r15 *)
        "0b44" (* jsr @r4 *)
        "0900" (* nop *)
        "12000000" (* 0x18: .long 0x12 *) ]
    CollectionAssert.Contains(Seq.toArray (recoverCode code).Addresses, 0x12UL)

  (* Read-only data holds the address of register_tm_clones between the
     address of a variable and a null pointer, as a structure that holds a
     callback does. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A code address among pointers in .rodata is a function``() =
    let entries = findEntriesInSo (readOnlyWords "f4030000" "00000000")
    CollectionAssert.Contains(entries, 0x3f4UL)

  (* The address of register_tm_clones sits among small numbers this time, as
     a number that happens to look like a code address sits among constants,
     such as the opcodes of a table, or text. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A code address among numbers in .rodata is no function``() =
    let patches = (0x10000, "05000000") :: readOnlyWords "f4030000" "07000000"
    let entries = findEntriesInSo patches
    CollectionAssert.DoesNotContain(entries, 0x3f4UL)

  (* g lies right past the literal pool of main, which nothing calls or
     points to, as a function that a linker keeps does, and it saves r8
     first, as a function does: a function starts where code resumes past the
     code of another and the pool that it reads. *)
  [<TestMethod>]
  member _.``A function starts past the literal pool of another``() =
    let code =
      [ "224f" (* 0x00: sts.l pr, @-r15 *)
        "03d1" (* mov.l 0x10, r1 *)
        "0b41" (* jsr @r1 *)
        "0900" (* nop *)
        "264f" (* lds.l @r15+, pr *)
        "0b00" (* rts *)
        "0900" (* nop *)
        "0900" (* nop *)
        "20000000" (* 0x10: .long 0x20 *)
        "862f" (* 0x14: g: mov.l r8, @-r15 *)
        "0b00" (* rts *)
        "f668" (* mov.l @r15+, r8 *)
        "0900" (* nop *)
        "0900" (* nop *)
        "0900" (* nop *)
        "0b00" (* 0x20: h: rts *)
        "0900" (* nop *) ]
    CollectionAssert.Contains(Seq.toArray (recoverCode code).Addresses, 0x14UL)

  (* main restores pr in the delay slot of its rts, as optimized code fills
     the slot, so the code of main ends past the slot, and g starts past the
     pool that lies there. *)
  [<TestMethod>]
  member _.``A function starts past a pool behind a filled delay slot``() =
    let code =
      [ "224f" (* 0x00: sts.l pr, @-r15 *)
        "03d1" (* mov.l 0x10, r1 *)
        "0b41" (* jsr @r1 *)
        "0900" (* nop *)
        "0b00" (* rts *)
        "264f" (* lds.l @r15+, pr *)
        "0900" (* nop *)
        "0900" (* nop *)
        "20000000" (* 0x10: .long 0x20 *)
        "862f" (* 0x14: g: mov.l r8, @-r15 *)
        "0b00" (* rts *)
        "f668" (* mov.l @r15+, r8 *)
        "0900" (* nop *)
        "0900" (* nop *)
        "0900" (* nop *)
        "0b00" (* 0x20: h: rts *)
        "0900" (* nop *) ]
    CollectionAssert.Contains(Seq.toArray (recoverCode code).Addresses, 0x14UL)

  (* g lies past the literal pool of main again, but it is a leaf, which
     needs no frame. *)
  [<TestMethod>]
  member _.``A leaf starts past the literal pool of another``() =
    let code =
      [ "224f" (* 0x00: sts.l pr, @-r15 *)
        "03d1" (* mov.l 0x10, r1 *)
        "0b41" (* jsr @r1 *)
        "0900" (* nop *)
        "264f" (* lds.l @r15+, pr *)
        "0b00" (* rts *)
        "0900" (* nop *)
        "0900" (* nop *)
        "20000000" (* 0x10: .long 0x20 *)
        "4360" (* 0x14: g: mov r4, r0 *)
        "0b00" (* rts *)
        "0170" (* add #1, r0 *)
        "0900" (* nop *)
        "0900" (* nop *)
        "0900" (* nop *)
        "0b00" (* 0x20: h: rts *)
        "0900" (* nop *) ]
    CollectionAssert.Contains(Seq.toArray (recoverCode code).Addresses, 0x14UL)

  (* g saves fr12 first, which FMOV stores along with fr13, as a pair, when
     FPSCR says to move pairs. *)
  [<TestMethod>]
  member _.``A function that saves a register pair starts past a pool``() =
    let code =
      [ "224f" (* 0x00: sts.l pr, @-r15 *)
        "03d1" (* mov.l 0x10, r1 *)
        "0b41" (* jsr @r1 *)
        "0900" (* nop *)
        "264f" (* lds.l @r15+, pr *)
        "0b00" (* rts *)
        "0900" (* nop *)
        "0900" (* nop *)
        "20000000" (* 0x10: .long 0x20 *)
        "cbff" (* 0x14: g: fmov fr12, @-r15 *)
        "0b00" (* rts *)
        "f9fc" (* fmov @r15+, fr12 *)
        "0900" (* nop *)
        "0900" (* nop *)
        "0900" (* nop *)
        "0b00" (* 0x20: h: rts *)
        "0900" (* nop *) ]
    CollectionAssert.Contains(Seq.toArray (recoverCode code).Addresses, 0x14UL)

  (* g takes the negated T by subtracting r1 from itself with the borrow, which
     reads nothing of r1. *)
  [<TestMethod>]
  member _.``A function that negates T starts past a pool``() =
    let code =
      [ "224f" (* 0x00: sts.l pr, @-r15 *)
        "03d1" (* mov.l 0x10, r1 *)
        "0b41" (* jsr @r1 *)
        "0900" (* nop *)
        "264f" (* lds.l @r15+, pr *)
        "0b00" (* rts *)
        "0900" (* nop *)
        "0900" (* nop *)
        "20000000" (* 0x10: .long 0x20 *)
        "0044" (* 0x14: g: shll r4 *)
        "1a31" (* subc r1, r1 *)
        "0b00" (* rts *)
        "1360" (* mov r1, r0 *)
        "0900" (* nop *)
        "0900" (* nop *)
        "0b00" (* 0x20: h: rts *)
        "0900" (* nop *) ]
    CollectionAssert.Contains(Seq.toArray (recoverCode code).Addresses, 0x14UL)

  (* main loads a double from its pool through the address that MOVA takes,
     one half after the other, so the pool ends past both. *)
  [<TestMethod>]
  member _.``A function starts past a double in a pool``() =
    let code =
      [ "224f" (* 0x00: sts.l pr, @-r15 *)
        "04d1" (* mov.l 0x14, r1 *)
        "04c7" (* mova 0x18, r0 *)
        "09f5" (* fmov.s @r0+, fr5 *)
        "09f4" (* fmov.s @r0+, fr4 *)
        "0b41" (* jsr @r1 *)
        "0900" (* nop *)
        "264f" (* lds.l @r15+, pr *)
        "0b00" (* rts *)
        "0900" (* nop *)
        "28000000" (* 0x14: .long 0x28 *)
        "000000000000f03f" (* 0x18: .double 1.0 *)
        "4360" (* 0x20: g: mov r4, r0 *)
        "0b00" (* rts *)
        "0170" (* add #1, r0 *)
        "0900" (* nop *)
        "0b00" (* 0x28: h: rts *)
        "0900" (* nop *) ]
    CollectionAssert.Contains(Seq.toArray (recoverCode code).Addresses, 0x20UL)

  (* main loads two doubles from its pool through the address that MOVA takes,
     the second one past a branch on a condition, which leaves R0 as it is, so
     the pool ends past both. *)
  [<TestMethod>]
  member _.``A function starts past doubles read past a branch``() =
    let code =
      [ "224f" (* 0x00: sts.l pr, @-r15 *)
        "06d1" (* mov.l 0x1c, r1 *)
        "06c7" (* mova 0x20, r0 *)
        "09f5" (* fmov.s @r0+, fr5 *)
        "09f4" (* fmov.s @r0+, fr4 *)
        "4824" (* tst r4, r4 *)
        "0189" (* bt 0x12 *)
        "09f7" (* fmov.s @r0+, fr7 *)
        "09f6" (* fmov.s @r0+, fr6 *)
        "0b41" (* 0x12: jsr @r1 *)
        "0900" (* nop *)
        "264f" (* lds.l @r15+, pr *)
        "0b00" (* rts *)
        "0900" (* nop *)
        "38000000" (* 0x1c: .long 0x38 *)
        "000000000000f03f" (* 0x20: .double 1.0 *)
        "000000000000e03f" (* 0x28: .double 0.5 *)
        "4360" (* 0x30: g: mov r4, r0 *)
        "0b00" (* rts *)
        "0170" (* add #1, r0 *)
        "0900" (* nop *)
        "0b00" (* 0x38: h: rts *)
        "0900" (* nop *) ]
    CollectionAssert.Contains(Seq.toArray (recoverCode code).Addresses, 0x30UL)

  (* main returns a double from its pool, loading its second half in the delay
     slot of its return, which runs before the return leaves, so the pool ends
     past both halves. *)
  [<TestMethod>]
  member _.``A function starts past a double read in a delay slot``() =
    let code =
      [ "01c7" (* 0x00: mova 0x08, r0 *)
        "09f1" (* fmov.s @r0+, fr1 *)
        "0b00" (* rts *)
        "09f0" (* fmov.s @r0+, fr0 *)
        "000000000000f03f" (* 0x08: .double 1.0 *)
        "4360" (* 0x10: g: mov r4, r0 *)
        "0b00" (* rts *)
        "0170" (* add #1, r0 *)
        "0900" (* nop *) ]
    CollectionAssert.Contains(Seq.toArray (recoverCode code).Addresses, 0x10UL)

  (* g returns right away, setting its return value in the delay slot from
     what it receives, as an accessor does. *)
  [<TestMethod>]
  member _.``A function that returns at once starts past a pool``() =
    let code =
      [ "224f" (* 0x00: sts.l pr, @-r15 *)
        "03d1" (* mov.l 0x10, r1 *)
        "0b41" (* jsr @r1 *)
        "0900" (* nop *)
        "264f" (* lds.l @r15+, pr *)
        "0b00" (* rts *)
        "0900" (* nop *)
        "0900" (* nop *)
        "20000000" (* 0x10: .long 0x20 *)
        "0b00" (* 0x14: g: rts *)
        "4250" (* mov.l @(8, r4), r0 *)
        "0900" (* nop *)
        "0900" (* nop *)
        "0900" (* nop *)
        "0900" (* nop *)
        "0b00" (* 0x20: h: rts *)
        "0900" (* nop *) ]
    CollectionAssert.Contains(Seq.toArray (recoverCode code).Addresses, 0x14UL)

  (* The second word of the pool of main, which no code that the recovery
     builds reads, reads as rts; nop. *)
  [<TestMethod>]
  member _.``A pool word that reads as a return starts no function``() =
    let code =
      [ "224f" (* 0x00: sts.l pr, @-r15 *)
        "03d1" (* mov.l 0x10, r1 *)
        "0b41" (* jsr @r1 *)
        "0900" (* nop *)
        "264f" (* lds.l @r15+, pr *)
        "0b00" (* rts *)
        "0900" (* nop *)
        "0900" (* nop *)
        "18000000" (* 0x10: .long 0x18 *)
        "0b000900" (* .long 0x9000b *)
        "0b00" (* 0x18: h: rts *)
        "0900" (* nop *) ]
    let addrs = Seq.toArray (recoverCode code).Addresses
    CollectionAssert.DoesNotContain(addrs, 0x14UL)

  (* The second word of the pool of main, which no code that the recovery
     builds reads, reads as a call whose delay slot holds no instruction, as
     the address of code may read. *)
  [<TestMethod>]
  member _.``A pool word that reads as a faulting call starts no function``() =
    let code =
      [ "224f" (* 0x00: sts.l pr, @-r15 *)
        "03d1" (* mov.l 0x10, r1 *)
        "0b41" (* jsr @r1 *)
        "0900" (* nop *)
        "264f" (* lds.l @r15+, pr *)
        "0b00" (* rts *)
        "0900" (* nop *)
        "0900" (* nop *)
        "18000000" (* 0x10: .long 0x18 *)
        "30ba4000" (* .long 0x40ba30 *)
        "0b00" (* 0x18: h: rts *)
        "0900" (* nop *) ]
    let addrs = Seq.toArray (recoverCode code).Addresses
    CollectionAssert.DoesNotContain(addrs, 0x14UL)

  (* main calls h directly, so it has no literal pool, and g lies right past
     its code. *)
  [<TestMethod>]
  member _.``A function starts right past the code of another``() =
    let code =
      [ "224f" (* 0x00: sts.l pr, @-r15 *)
        "07b0" (* bsr 0x14 *)
        "0900" (* nop *)
        "264f" (* lds.l @r15+, pr *)
        "0b00" (* rts *)
        "0900" (* nop *)
        "4360" (* 0x0c: g: mov r4, r0 *)
        "0b00" (* rts *)
        "0170" (* add #1, r0 *)
        "0900" (* nop *)
        "0b00" (* 0x14: h: rts *)
        "0900" (* nop *) ]
    CollectionAssert.Contains(Seq.toArray (recoverCode code).Addresses, 0xcUL)

  (* main branches over a literal pool, whose second word, a negative offset
     that main loads as data, reads as a branch to the code of g. *)
  [<TestMethod>]
  member _.``A pool word that reads as a branch past a function is data``() =
    let code =
      [ "224f" (* 0x00: sts.l pr, @-r15 *)
        "02d1" (* mov.l 0x0c, r1 *)
        "02d4" (* mov.l 0x10, r4 *)
        "05a0" (* bra 0x14 *)
        "0900" (* nop *)
        "0900" (* nop *)
        "28000000" (* 0x0c: .long 0x28 *)
        "08a0fcff" (* 0x10: .long 0xfffca008, which reads as bra 0x24 *)
        "0b41" (* 0x14: jsr @r1 *)
        "0900" (* nop *)
        "264f" (* lds.l @r15+, pr *)
        "0b00" (* rts *)
        "0900" (* nop *)
        "0900" (* nop *)
        "862f" (* 0x20: g: mov.l r8, @-r15 *)
        "0b00" (* rts *)
        "f668" (* mov.l @r15+, r8 *)
        "0900" (* nop *)
        "0b00" (* 0x28: h: rts *)
        "0900" (* nop *) ]
    CollectionAssert.Contains(Seq.toArray (recoverCode code).Addresses, 0x20UL)

  (* f jumps to g, right past main, which may call g as its tail, but g calls
     f, so that each waits for the other, and the recovery gives up the guess
     and builds the code of g as part of f, below its entry. g still starts
     past main, as a function covers no code but its own. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A function starts past another where a jump below one leads``() =
    let fns =
      recoverCode
        [ "224f" (* 0x00: sts.l pr, @-r15 *)
          "0bb0" (* bsr 0x1c *)
          "0900" (* nop *)
          "264f" (* lds.l @r15+, pr *)
          "0b00" (* rts *)
          "0900" (* nop *)
          "862f" (* 0x0c: g: mov.l r8, @-r15 *)
          "224f" (* sts.l pr, @-r15 *)
          "04b0" (* bsr 0x1c *)
          "0900" (* nop *)
          "264f" (* lds.l @r15+, pr *)
          "0b00" (* rts *)
          "f668" (* mov.l @r15+, r8 *)
          "0900" (* nop *)
          "4824" (* 0x1c: f: tst r4, r4 *)
          "0189" (* bt 0x24 *)
          "f4af" (* bra 0x0c *)
          "0900" (* nop *)
          "0b00" (* 0x24: rts *)
          "0900" (* nop *) ]
    CollectionAssert.Contains(Seq.toArray fns.Addresses, 0xcUL)
    let kinds = edgeKindsFrom fns[0x1cUL] 0x20UL
    CollectionAssert.AreEqual([| TailCallEdge |], kinds)

  (* f jumps to x before anything tells that x is a function, so its building
     leaves out the code there as lying past h, which main has called, and x
     shows no function starting, as code that reads r0 lies right above it.
     g, which main calls next, calls x and so makes it a function, after which
     f is built again to call x as its tail. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A jump to a function that a later call proves calls it``() =
    let fns =
      recoverCode
        [ "224f" (* 0x00: main: sts.l pr, @-r15 *)
          "0db0" (* bsr h *)
          "0900" (* nop *)
          "05b0" (* bsr f *)
          "0900" (* nop *)
          "0bb0" (* bsr g *)
          "0900" (* nop *)
          "264f" (* lds.l @r15+, pr *)
          "0b00" (* rts *)
          "0900" (* nop *)
          "4824" (* 0x14: f: tst r4, r4 *)
          "0189" (* bt 0x1c *)
          "0ba0" (* 0x18: bra x *)
          "0900" (* nop *)
          "0b00" (* 0x1c: rts *)
          "0900" (* nop *)
          "0b00" (* 0x20: h: rts *)
          "0900" (* nop *)
          "224f" (* 0x24: g: sts.l pr, @-r15 *)
          "04b0" (* bsr x *)
          "0900" (* nop *)
          "264f" (* lds.l @r15+, pr *)
          "0b00" (* rts *)
          "0900" (* nop *)
          "0361" (* 0x30: mov r0, r1 *)
          "4360" (* 0x32: x: mov r4, r0 *)
          "0b00" (* rts *)
          "0170" (* add #1, r0 *) ]
    let kinds = edgeKindsFrom fns[0x14UL] 0x18UL
    CollectionAssert.AreEqual([| TailCallEdge |], kinds)

  (* f jumps to x by the address that it loads from its literal pool, before
     anything tells that x is a function, so its building leaves out the code
     there as lying past h, as it would for a direct jump, rather than fails.
     g, which main calls next, calls x, after which f is built again to call x
     as its tail. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A jump to a pool address that a later call proves calls it``() =
    let fns =
      recoverCode
        [ "224f" (* 0x00: main: sts.l pr, @-r15 *)
          "11b0" (* bsr h *)
          "0900" (* nop *)
          "05b0" (* bsr f *)
          "0900" (* nop *)
          "0fb0" (* bsr g *)
          "0900" (* nop *)
          "264f" (* lds.l @r15+, pr *)
          "0b00" (* rts *)
          "0900" (* nop *)
          "4824" (* 0x14: f: tst r4, r4 *)
          "0389" (* bt 0x20 *)
          "02d1" (* mov.l 0x24, r1 *)
          "2b41" (* 0x1a: jmp @r1 *)
          "0900" (* nop *)
          "0900" (* nop *)
          "0b00" (* 0x20: rts *)
          "0900" (* nop *)
          "3a000000" (* 0x24: .long 0x3a *)
          "0b00" (* 0x28: h: rts *)
          "0900" (* nop *)
          "224f" (* 0x2c: g: sts.l pr, @-r15 *)
          "04b0" (* bsr x *)
          "0900" (* nop *)
          "264f" (* lds.l @r15+, pr *)
          "0b00" (* rts *)
          "0900" (* nop *)
          "0361" (* 0x38: mov r0, r1 *)
          "4360" (* 0x3a: x: mov r4, r0 *)
          "0b00" (* rts *)
          "0170" (* add #1, r0 *) ]
    let kinds = edgeKindsFrom fns[0x14UL] 0x1aUL
    CollectionAssert.AreEqual([| TailCallEdge |], kinds)

  (* even jumps into the middle of odd, which main has called, as the two
     share the rest of their code, as libgcc lays out __movmem_i4_even and
     __movmem_i4_odd. Once odd is built, its code shows the jump to lead to
     code, so even is built again to run on into it and return, and main runs
     on past its call to even. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A jump into the middle of the next function shares its code``() =
    let fns =
      recoverCode
        [ "224f" (* 0x00: main: sts.l pr, @-r15 *)
          "08b0" (* bsr odd *)
          "0900" (* nop *)
          "03b0" (* bsr even *)
          "0900" (* nop *)
          "264f" (* 0x0a: lds.l @r15+, pr *)
          "0b00" (* rts *)
          "0900" (* nop *)
          "5660" (* 0x10: even: mov.l @r5+, r0 *)
          "02a0" (* bra 0x1a *)
          "5661" (* mov.l @r5+, r1 *)
          "5661" (* 0x16: odd: mov.l @r5+, r1 *)
          "fc74" (* add #-4, r4 *)
          "0224" (* 0x1a: mov.l r0, @r4 *)
          "0b00" (* rts *)
          "1114" (* mov.l r1, @(4, r4) *) ]
    let blocks =
      fns[0x0UL].CFG.Vertices
      |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)
      |> Array.map (fun v -> v.VData.Internals.BlockAddress)
    CollectionAssert.Contains(blocks, 0xaUL)

  (* Likewise, where every function is known up front, as symbols name them:
     even still shares the rest of the code of odd, as no function starts
     where it jumps. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A jump into the middle of a known function shares its code``() =
    let fns =
      recoverKnownCode
        [| 0x0UL; 0x10UL; 0x16UL |]
        [ "224f" (* 0x00: main: sts.l pr, @-r15 *)
          "08b0" (* bsr odd *)
          "0900" (* nop *)
          "03b0" (* bsr even *)
          "0900" (* nop *)
          "264f" (* 0x0a: lds.l @r15+, pr *)
          "0b00" (* rts *)
          "0900" (* nop *)
          "5660" (* 0x10: even: mov.l @r5+, r0 *)
          "02a0" (* bra 0x1a *)
          "5661" (* mov.l @r5+, r1 *)
          "5661" (* 0x16: odd: mov.l @r5+, r1 *)
          "fc74" (* add #-4, r4 *)
          "0224" (* 0x1a: mov.l r0, @r4 *)
          "0b00" (* rts *)
          "1114" (* mov.l r1, @(4, r4) *) ]
    let blocks =
      fns[0x0UL].CFG.Vertices
      |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)
      |> Array.map (fun v -> v.VData.Internals.BlockAddress)
    CollectionAssert.Contains(blocks, 0xaUL)
