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
open B2R2.ABI
open B2R2.FrontEnd
open B2R2.FrontEnd.BinFile
open B2R2.MiddleEnd
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies
open B2R2.MiddleEnd.ControlFlowGraph

/// Tests the recovery of 32-bit ARM binaries, whose functions each start in
/// one of two instruction sets.
[<TestClass>]
type ARMBinaryBrewTests() =
  /// GCC links the Thumb start-up code of glibc in front of a program it
  /// builds in ARM, so this binary holds functions of both instruction sets.
  static let mixedFunctions =
    let hdl = BinHandle.LoadFileBytes(readZippedBinary "elf_arm32", ISA "armv7")
    BinaryBrew(hdl).Functions

  /// Recovers the functions of the binary as if it were stripped: the
  /// identification for ARM knows only the entry point up front and finds the
  /// rest in what the recovery builds.
  static let recoverStripped (hdl: BinHandle) =
    let arm32 = ARM32FunctionIdentification(hdl, ExceptionInfo hdl)
    let incremental = arm32 :> IIncrementalFunctionIdentifiable
    let refuting = arm32 :> IRefutingFunctionIdentifiable
    let identification =
      { new IRefutingFunctionIdentifiable with
          member _.RefuteGuesses(proven, guesses) =
            refuting.RefuteGuesses(proven, guesses)
        interface IGuessingFunctionIdentifiable with
          member _.GuessMore recovered = refuting.GuessMore recovered
        interface IIncrementalFunctionIdentifiable with
          member _.Identify() = [| Option.get hdl.File.EntryPoint |]
          member _.IdentifyMore recovered = incremental.IdentifyMore recovered }
    BinaryBrew(hdl, identification, CFGRecovery()).Functions

  /// Returns which instruction sets the instructions of the function are in,
  /// telling Thumb by true.
  static let instructionSetsOf (fn: Function) =
    fn.CFG.Vertices
    |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)
    |> Array.collect (fun v -> v.VData.Internals.Instructions)
    |> Array.map (fun ins -> (ins :?> ARM32.Instruction).IsThumb)
    |> Array.distinct

  /// Returns where the indirect jumps of the function go, in order.
  static let indirectJumpTargetsOf (fn: Function) =
    fn.CFG.Edges
    |> Array.filter (fun e -> e.Label = IndirectJmpEdge)
    |> Array.map (fun e -> e.Second.VData.Internals.BlockAddress)
    |> Array.sort

  /// Returns how many entries each jump table of main has, once main becomes
  /// the given code and .rodata starts with the given bytes.
  static let countEntriesInPatchedMain code rodata =
    let bytes = readZippedBinary "elf_arm32"
    let patch (offset: int) (hex: string) =
      (ByteArray.ofHexString hex).CopyTo(bytes, offset)
    patch 0x330 (String.concat "" code)
    patch 0x428 rodata
    let hdl = BinHandle.LoadFileBytes(bytes, ISA "armv7")
    BinaryBrew(hdl).Functions[0x10330UL].JumpTables
    |> Array.map _.NumEntries

  /// Recovers the functions of the given code of 32-bit ARM, which starts at
  /// address zero with the entry of the binary.
  static let recoverCode (code: string list) =
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "armv7")).Functions

  /// Recovers the functions of the given code of Thumb, which starts at address
  /// zero with the entry of the binary.
  static let recoverThumbCode (code: string list) =
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "thumb")).Functions

  /// Returns where the blocks of the function start.
  static let blockAddressesOf (fn: Function) =
    fn.CFG.Vertices
    |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)
    |> Array.map (fun v -> v.VData.Internals.BlockAddress)

  /// Returns the kinds of the edges that leave the block of the function that
  /// ends at the given address.
  static let edgeKindsFrom (fn: Function) insAddr =
    let v =
      fn.CFG.FindVertexBy(fun v ->
        not v.VData.Internals.IsAbstract
        && v.VData.Internals.LastInstruction.Address = insAddr)
    fn.CFG.GetSuccEdges v |> Array.map _.Label

  [<TestMethod>]
  member _.``An ARM function is read in ARM``() =
    let main = mixedFunctions[0x10330UL]
    CollectionAssert.AreEqual([| false |], instructionSetsOf main)

  (* The file says _start is in Thumb by setting the lowest bit of the address
     it gives, while the function itself starts at the even address below. *)
  [<TestMethod>]
  member _.``A Thumb function is read in Thumb at its even address``() =
    let start = mixedFunctions[0x10354UL]
    CollectionAssert.AreEqual([| true |], instructionSetsOf start)

  (* The symbol of a Thumb function sets the lowest bit of its value, while the
     function starts at the even address below, where $t marks the encoding
     and names nothing. *)
  [<TestMethod>]
  member _.``A Thumb function takes the name of its symbol``() =
    Assert.AreEqual<string>("_start", mixedFunctions[0x10354UL].Name)

  (* A BLX with an immediate always switches instruction sets, so the function
     it calls starts in the other one: here an ARM function calls a Thumb one
     that only returns. *)
  [<TestMethod>]
  member _.``A BLX makes its callee start in the other instruction set``() =
    let code =
      [ "10402de9" (* push {r4, lr} *)
        "010000fa" (* blx 0x10 *)
        "1080bde8" (* pop {r4, pc} *)
        "00f020e3" (* nop *)
        "7047" (* bx lr, in Thumb *) ]
      |> String.concat ""
      |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(code, ISA "armv7")).Functions
    CollectionAssert.AreEqual([| false |], instructionSetsOf fns[0x0UL])
    CollectionAssert.AreEqual([| true |], instructionSetsOf fns[0x10UL])

  (* The Thumb function at 0x10 jumps past the ARM one at 0x14 to code that no
     call proves, which goes on in the instruction set of the jump, as a B
     never switches it. *)
  [<TestMethod>]
  member _.``Code that a Thumb jump enters past the next function is Thumb``() =
    let code =
      [ "10402de9" (* push {r4, lr} *)
        "020000eb" (* bl 0x14 *)
        "000000fa" (* blx 0x10 *)
        "1080bde8" (* pop {r4, pc} *)
        "00f002b8" (* 0x10: b.w 0x18, in Thumb *)
        "1eff2fe1" (* 0x14: bx lr *)
        "7047" (* 0x18: bx lr, in Thumb *)
        "00bf" (* nop, in Thumb *) ]
      |> String.concat ""
      |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(code, ISA "armv7")).Functions
    let sets =
      fns.Sequence
      |> Seq.collect _.CFG.Vertices
      |> Seq.filter (fun v ->
        let bbl = v.VData.Internals
        not bbl.IsAbstract && bbl.PPoint.Address = 0x18UL)
      |> Seq.collect _.VData.Internals.Instructions
      |> Seq.map (fun ins -> (ins :?> ARM32.Instruction).IsThumb)
      |> Seq.distinct
      |> Seq.toArray
    CollectionAssert.AreEqual([| true |], sets)

  (* A BLX through a register goes to the instruction set that the lowest bit
     of the register names, so it ends in a call for each of the two. Both are
     the one call, which returns to the instruction after the BLX. *)
  [<TestMethod>]
  member _.``Both ways of a BLX through a register make one call``() =
    let code =
      [ "10402de9" (* push {r4, lr} *)
        "33ff2fe1" (* blx r3 *)
        "1080bde8" (* pop {r4, pc} *) ]
      |> String.concat ""
      |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(code, ISA "armv7")).Functions
    let cfg = fns[0x0UL].CFG
    let callee = cfg.FindVertexBy(fun v -> v.VData.Internals.IsAbstract)
    let addrOfCall (v: IVertex<LowUIRBasicBlock>) =
      v.VData.Internals.LastInstruction.Address
    let addrOfBlock (v: IVertex<LowUIRBasicBlock>) =
      v.VData.Internals.BlockAddress
    let callers = cfg.GetPreds callee |> Array.map addrOfCall
    let returns = cfg.GetSuccs callee |> Array.map addrOfBlock
    CollectionAssert.AreEqual([| 0x4UL; 0x4UL |], callers)
    CollectionAssert.AreEqual([| 0x8UL |], returns)

  (* libbfd calls the fatal callback of the linker through a pointer, and GCC
     lays the literal pool that the code reads the message from right after
     the call, as the callback never returns. A compiler puts no pool where
     control comes, so the call does not return to the word it loads. *)
  [<TestMethod>]
  member _.``A BLX right before a literal it loads never returns``() =
    let code =
      [ "10402de9" (* push {r4, lr} *)
        "00009fe5" (* ldr r0, [pc, #0] *)
        "33ff2fe1" (* blx r3 *)
        "98890500" (* .word 0x58998, a muleq to decode *)
        "0100a0e3" (* mov r0, #1 *)
        "1eff2fe1" (* bx lr *) ]
      |> String.concat ""
      |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(code, ISA "armv7")).Functions
    let cfg = fns[0x0UL].CFG
    let callee = cfg.FindVertexBy(fun v -> v.VData.Internals.IsAbstract)
    CollectionAssert.AreEqual([||], cfg.GetSuccs callee)

  (* Clang keeps one pool for a whole function, so the literal right after a
     call may be one that another block loads, which the recovery may build
     only after it has connected the call. *)
  [<TestMethod>]
  member _.``A BLX right before a literal loaded elsewhere never returns``() =
    let code =
      [ "10402de9" (* push {r4, lr} *)
        "000050e3" (* cmp r0, #0 *)
        "0100000a" (* beq 0x14 *)
        "0c009fe5" (* ldr r0, [pc, #12] *)
        "1080bde8" (* pop {r4, pc} *)
        "08009fe5" (* ldr r0, [pc, #8] *)
        "003091e5" (* ldr r3, [r1] *)
        "33ff2fe1" (* blx r3 *)
        "98890500" (* .word 0x58998, loaded at 0xc *)
        "34120000" (* .word 0x1234, loaded at 0x14 *)
        "0100a0e3" (* mov r0, #1 *)
        "1eff2fe1" (* bx lr *) ]
      |> String.concat ""
      |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(code, ISA "armv7")).Functions
    let cfg = fns[0x0UL].CFG
    let callee = cfg.FindVertexBy(fun v -> v.VData.Internals.IsAbstract)
    CollectionAssert.AreEqual([||], cfg.GetSuccs callee)

  (* xalloc_die of gnulib passes exit_failure to error, which returns on zero,
     and calls abort after it. The variable holds one in .data, but the program
     may set it to anything before the call, so the call may return. Here main
     passes what .data holds to f, which returns on zero. *)
  [<TestMethod>]
  member _.``A call passing a variable may return``() =
    let bytes = readZippedBinary "elf_arm32"
    let code =
      [ "10402de9" (* main: push {r4, lr} *)
        "08009fe5" (* ldr r0, [pc, #8] *)
        "000090e5" (* ldr r0, [r0] *)
        "010000eb" (* bl f *)
        "1080bde8" (* pop {r4, pc} *)
        "24200100" (* .word 0x12024, a variable in .data *)
        "000050e3" (* f: cmp r0, #0 *)
        "1eff2f01" (* bxeq lr *)
        "f3ffffeb" (* bl abort *) ]
      |> String.concat ""
      |> ByteArray.ofHexString
    code.CopyTo(bytes, 0x330)
    System.BitConverter.GetBytes(1u).CopyTo(bytes, 0x1024)
    let fns = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "armv7")).Functions
    Assert.AreEqual<NonReturningStatus>(NotNoRet, fns[0x10330UL].NoRet)

  (* The error of gnulib returns only when its status is zero, and exits
     otherwise. ARM pops the PC on that condition within the instruction
     rather than branching around the pop, and compares the status with zero
     by adding the complement of zero and one. *)
  [<TestMethod>]
  member _.``A pop of the PC on a zero argument returns conditionally``() =
    let code =
      [ "10402de9" (* push {r4, lr} *)
        "0040a0e1" (* mov r4, r0 *)
        "000054e3" (* cmp r4, #0 *)
        "1080bd08" (* popeq {r4, pc} *)
        "000000eb" (* bl 0x18 *)
        "00000000" (* .word 0, which no path reaches *)
        "feffffea" (* b 0x18 *) ]
      |> String.concat ""
      |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(code, ISA "armv7")).Functions
    let r0 = ARM32.Register.toRegID ARM32.Register.R0
    let expected = ConditionalNoRet [ ArgLocation.Reg r0, OnNonZero ]
    Assert.AreEqual<NonReturningStatus>(expected, fns[0x0UL].NoRet)

  (* Clang frees the frame of error_tail on the same condition right before the
     pop, so the add that frees it parts the pop from the comparison: the pop
     reads a flag that a block before it sets. *)
  [<TestMethod>]
  member _.``A pop of the PC after a conditional add returns conditionally``() =
    let fns =
      recoverCode
        [ "10402de9" (* push {r4, lr} *)
          "01db4de2" (* sub sp, sp, #1024 *)
          "0040a0e1" (* mov r4, r0 *)
          "000054e3" (* cmp r4, #0 *)
          "01db8d02" (* addeq sp, sp, #1024 *)
          "1080bd08" (* popeq {r4, pc} *)
          "000000eb" (* bl 0x20 *)
          "00000000" (* .word 0, which no path reaches *)
          "feffffea" (* b 0x20 *) ]
    let r0 = ARM32.Register.toRegID ARM32.Register.R0
    let expected = ConditionalNoRet [ ArgLocation.Reg r0, OnNonZero ]
    Assert.AreEqual<NonReturningStatus>(expected, fns[0x0UL].NoRet)

  (* Thumb compares a register with zero and branches on the outcome in one
     instruction, whose IR tells CBNZ from CBZ by xoring the comparison with
     one rather than zero. Clang branches around the return of error_tail by
     CBNZ. *)
  [<TestMethod>]
  member _.``A return that CBNZ branches around returns conditionally``() =
    let fns =
      recoverThumbCode
        [ "10b5" (* push {r4, lr} *)
          "0446" (* mov r4, r0 *)
          "04b9" (* cbnz r4, 0x8 *)
          "10bd" (* pop {r4, pc} *)
          "2046" (* mov r0, r4 *)
          "00f001f8" (* bl 0x10 *)
          "00bf" (* nop, which no path reaches *)
          "fee7" (* b.n 0x10 *) ]
    let r0 = ARM32.Register.toRegID ARM32.Register.R0
    let expected = ConditionalNoRet [ ArgLocation.Reg r0, OnNonZero ]
    Assert.AreEqual<NonReturningStatus>(expected, fns[0x0UL].NoRet)

  (* GCC branches to the return of error_tail by CBZ instead. *)
  [<TestMethod>]
  member _.``A return that CBZ branches to returns conditionally``() =
    let fns =
      recoverThumbCode
        [ "10b5" (* push {r4, lr} *)
          "0446" (* mov r4, r0 *)
          "14b1" (* cbz r4, 0xc *)
          "2046" (* mov r0, r4 *)
          "00f002f8" (* bl 0x10 *)
          "10bd" (* pop {r4, pc} *)
          "00bf" (* nop, which no path reaches *)
          "fee7" (* b.n 0x10 *) ]
    let r0 = ARM32.Register.toRegID ARM32.Register.R0
    let expected = ConditionalNoRet [ ArgLocation.Reg r0, OnNonZero ]
    Assert.AreEqual<NonReturningStatus>(expected, fns[0x0UL].NoRet)

  (* Clang passes error the status err_exit ? err_exit : 1 by moving one into
     it when it is at most one. The call at 0xc thus passes no zero to the
     function at 0x12, which never returns then, nor does the caller. *)
  [<TestMethod>]
  member _.``A call passing at least one never returns``() =
    let fns =
      recoverThumbCode
        [ "10b5" (* push {r4, lr} *)
          "0446" (* mov r4, r0 *)
          "012c" (* cmp r4, #1 *)
          "98bf" (* it ls *)
          "0124" (* movls r4, #1 *)
          "2046" (* mov r0, r4 *)
          "00f001f8" (* bl 0x12 *)
          "10bd" (* pop {r4, pc} *)
          "10b5" (* push {r4, lr} *)
          "0446" (* mov r4, r0 *)
          "14b1" (* cbz r4, 0x1e *)
          "2046" (* mov r0, r4 *)
          "00f002f8" (* bl 0x22 *)
          "10bd" (* pop {r4, pc} *)
          "00bf" (* nop, which no path reaches *)
          "fee7" (* b.n 0x22 *) ]
    Assert.AreEqual<NonReturningStatus>(NoRet, fns[0x0UL].NoRet)

  (* The identification reads the calls of every function that the recovery
     builds, which takes the statements of its blocks, so it reads them while
     the blocks still hold them, and no round lifts them again once the
     function has let them go. *)
  [<TestMethod>]
  member _.``Identification leaves done functions without statements``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "010080e2" (* f: add r0, r0, #1 *)
          "1eff2fe1" (* bx lr *) ]
    let blocks =
      fns.Sequence
      |> Seq.filter (fun fn -> not fn.IsExternal)
      |> Seq.collect (fun fn -> fn.CFG.Vertices)
      |> Seq.filter (fun v -> not v.VData.Internals.IsAbstract)
      |> Seq.toList
    Assert.AreNotEqual<int>(0, blocks.Length)
    Assert.AreEqual<bool>(false, blocks |> List.exists _.VData.HoldsStatements)

  (* f jumps to x before anything tells that x is a function, so its building
     follows the jump within f. Only once f returns does main call g, which
     calls x and so makes it a function, after which f is built again to call
     x as its tail rather than keep a copy of it. *)
  [<TestMethod>]
  member _.``A jump to code that a later call proves calls it as a tail``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "010000eb" (* bl f *)
          "020000eb" (* bl g *)
          "1080bde8" (* pop {r4, pc} *)
          "0100a0e3" (* f: mov r0, #1 *)
          "020000ea" (* b x *)
          "10402de9" (* g: push {r4, lr} *)
          "000000eb" (* bl x *)
          "1080bde8" (* pop {r4, pc} *)
          "010080e2" (* x: add r0, r0, #1 *)
          "1eff2fe1" (* bx lr *) ]
    let kinds = edgeKindsFrom fns[0x10UL] 0x14UL
    CollectionAssert.AreEqual([| TailCallEdge |], kinds)

  (* f jumps to x before anything tells that x is a function, so its building
     leaves out the code there as lying past h, which main has called, and f
     seems never to return. g, found past h, calls x and so makes it a
     function, after which f is built again to call x as its tail. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A jump past the next function calls what a later call proves``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "040000eb" (* bl h *)
          "010000eb" (* bl f *)
          "030000eb" (* bl g *)
          "1080bde8" (* pop {r4, pc} *)
          "0100a0e3" (* f: mov r0, #1 *)
          "030000ea" (* b x *)
          "1eff2fe1" (* h: bx lr *)
          "10402de9" (* g: push {r4, lr} *)
          "000000eb" (* bl x *)
          "1080bde8" (* pop {r4, pc} *)
          "010080e2" (* x: add r0, r0, #1 *)
          "1eff2fe1" (* bx lr *) ]
    let kinds = edgeKindsFrom fns[0x14UL] 0x18UL
    CollectionAssert.AreEqual([| TailCallEdge |], kinds)

  (* f only jumps to g, as file_type of gnulib does to c_file_type. g saves no
     register and returns on a condition first, the way a leaf may, and the
     jump goes past h, which main calls first, with the stack pointer where f
     entered, so f calls g as its tail. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A jump past the next function calls a leaf there``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "020000eb" (* bl h *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "010000ea" (* f: b g *)
          "0200a0e3" (* h: mov r0, #2 *)
          "1eff2fe1" (* bx lr *)
          "000050e3" (* g: cmp r0, #0 *)
          "1eff2f01" (* bxeq lr *)
          "0100a0e3" (* mov r0, #1 *)
          "1eff2fe1" (* bx lr *) ]
    let entries = Seq.toArray fns.Addresses
    let kinds = edgeKindsFrom fns[0x10UL] 0x10UL
    CollectionAssert.AreEqual([| 0x0UL; 0x10UL; 0x14UL; 0x1cUL |], entries)
    CollectionAssert.AreEqual([| TailCallEdge |], kinds)

  (* f jumps past c, which main calls first, to l right past the first
     instruction of c, as __gedf2 of libgcc enters __cmpdf2. The code above l
     runs on into it, so l is the middle of c rather than a function. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A jump past the next function into its middle starts none``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "030000eb" (* bl c *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "00c0e0e3" (* f: mvn ip, #0 *)
          "000000ea" (* b l *)
          "01c0a0e3" (* c: mov ip, #1 *)
          "0c00a0e1" (* l: mov r0, ip *)
          "1eff2fe1" (* bx lr *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0x10UL; 0x18UL |], entries)

  (* f branches to h on a condition and otherwise runs on into g, both of
     which main calls. f takes g for its own until main calls g, and is then
     built again to call both as its tail from its one branch, which leaves
     nothing to build again. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``Building again ends where one branch calls two functions``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "070000eb" (* bl h *)
          "010000eb" (* bl f *)
          "020000eb" (* bl g *)
          "1080bde8" (* pop {r4, pc} *)
          "000050e3" (* f: cmp r0, #0 *)
          "0200000a" (* beq h *)
          "10402de9" (* g: push {r4, lr} *)
          "0100a0e3" (* mov r0, #1 *)
          "1080bde8" (* pop {r4, pc} *)
          "1eff2fe1" (* h: bx lr *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0x14UL; 0x1cUL; 0x28UL |], entries)

  (* f flips the sign of an argument and runs into g, as libgcc writes
     __subdf3 by hand to run into __adddf3. main calls g first, so g is a
     function before f is built, and f calls it as its tail rather than lose
     the code of g past its entry. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``Code that runs into another function calls it as its tail``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "020000eb" (* bl g *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "023123e2" (* f: eor r3, r3, #0x80000000 *)
          "10402de9" (* g: push {r4, lr} *)
          "000050e3" (* cmp r0, #0 *)
          "0000000a" (* beq 0x24 *)
          "0100a0e3" (* mov r0, #1 *)
          "1080bde8" (* pop {r4, pc} *) ]
    let kinds = edgeKindsFrom fns[0x10UL] 0x10UL
    CollectionAssert.AreEqual([| TailCallEdge |], kinds)

  (* Only f calls x, by jumping to it as its tail. x lies below the entry of
     f, and code of 32-bit ARM keeps each function in one piece, so the jump
     leaves f for another function, which x shows starting by saving the
     registers that its caller keeps. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A jump below its function proves the function it enters``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "030000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "10402de9" (* x: push {r4, lr} *)
          "0200a0e3" (* mov r0, #2 *)
          "1080bde8" (* pop {r4, pc} *)
          "0100a0e3" (* f: mov r0, #1 *)
          "faffffea" (* b x *) ]
    let entries = Seq.toArray fns.Addresses
    let kinds = edgeKindsFrom fns[0x18UL] 0x1cUL
    CollectionAssert.AreEqual([| 0x0UL; 0xcUL; 0x18UL |], entries)
    CollectionAssert.AreEqual([| TailCallEdge |], kinds)

  (* f jumps to t below its entry with its frame in use, so t is a fragment
     that f enters, which shows no function starting. Past the jump lies code
     that nothing reaches, which jumps to t as well, as hand-written code of
     libgcc that shares the code of another function does. A fragment is no
     function, so that code calls none as its tail, and starts no function. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A jump to a fragment starts no function past it``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "020000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "0200a0e3" (* t: mov r0, #2 *)
          "1080bde8" (* pop {r4, pc} *)
          "10402de9" (* f: push {r4, lr} *)
          "fbffffea" (* b t *)
          "06e085e1" (* orr lr, r5, r6 *)
          "f9ffffea" (* b t *) ]
    CollectionAssert.AreEqual([| 0x0UL; 0x14UL |], Seq.toArray fns.Addresses)

  (* As quotearg_colon of gnulib calls quotearg_char as its tail, which calls
     quotearg_char_mem as its tail, f, e and d each set an argument and jump
     to the function right below, and only f is called. The functions below
     f lie one after another, as parts that a compiler splits off functions
     do, but each is entered from the one right above it, among them, rather
     than from functions apart from them, so each is a function. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``Functions that call their neighbors as their tails are ones``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "060000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "010080e2" (* c: add r0, r0, #1 *)
          "1eff2fe1" (* bx lr *)
          "0110a0e3" (* d: mov r1, #1 *)
          "fbffffea" (* b c *)
          "0210a0e3" (* e: mov r1, #2 *)
          "fbffffea" (* b d *)
          "0310a0e3" (* f: mov r1, #3 *)
          "fbffffea" (* b e *) ]
    let expected = [| 0x0UL; 0xcUL; 0x14UL; 0x1cUL; 0x24UL |]
    CollectionAssert.AreEqual(expected, Seq.toArray fns.Addresses)

  (* x, which f calls as its tail past g, returns early on a condition by a
     conditional pop, as encode_ldmstm of binutils does, after it puts a
     constant in r4, which the pop restores. The way past the pop keeps the
     constant, but no return takes it, so x keeps the calling convention and
     is a function. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A conditional return restores the registers that it pops``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "010000eb" (* bl f *)
          "010000eb" (* bl g *)
          "1080bde8" (* pop {r4, pc} *)
          "000000ea" (* f: b x *)
          "1eff2fe1" (* g: bx lr *)
          "10402de9" (* x: push {r4, lr} *)
          "0540a0e3" (* mov r4, #5 *)
          "000050e3" (* cmp r0, #0 *)
          "1080bd08" (* popeq {r4, pc} *)
          "0400a0e1" (* mov r0, r4 *)
          "1080bde8" (* pop {r4, pc} *) ]
    CollectionAssert.Contains(Seq.toArray fns.Addresses, 0x18UL)

  (* As __udivsi3 of libgcc jumps to __aeabi_idiv0, and so does the error
     path that __divsi3 branches to past its range, h jumps to g, and so does
     l, a fragment that f branches to on a condition with no frame of its
     own. l runs on the stack as f got it, so its jump calls g as the tail of
     f, and g is a function, though l is none. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A frameless fragment calls as its function does``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "030000eb" (* bl f *)
          "050000eb" (* bl h *)
          "1080bde8" (* pop {r4, pc} *)
          "0100a0e3" (* g: mov r0, #1 *)
          "1eff2fe1" (* bx lr *)
          "000051e3" (* f: cmp r1, #0 *)
          "0100000a" (* beq l *)
          "1eff2fe1" (* bx lr *)
          "f9ffffea" (* h: b g *)
          "0000a0e3" (* l: mov r0, #0 *)
          "f7ffffea" (* b g *) ]
    let expected = [| 0x0UL; 0x10UL; 0x18UL; 0x24UL |]
    CollectionAssert.AreEqual(expected, Seq.toArray fns.Addresses)

  (* As __divsi3 of libgcc ends with an error path that jumps to
     __aeabi_idiv0, which __aeabi_idivmod branches to as well, past which
     __aeabi_idiv0 lies, d ends with l, which jumps to z, and m branches to
     l. l, a fragment of m, jumps to z within the range of m, yet the jump
     of d proves z a function, which l calls as the tail of m. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A frameless fragment calls what its function proves one``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "010000eb" (* bl d *)
          "050000eb" (* bl m *)
          "1080bde8" (* pop {r4, pc} *)
          "000051e3" (* d: cmp r1, #0 *)
          "0000000a" (* beq l *)
          "1eff2fe1" (* bx lr *)
          "0000a0e3" (* l: mov r0, #0 *)
          "020000ea" (* b z *)
          "000051e3" (* m: cmp r1, #0 *)
          "fbffff0a" (* beq l *)
          "1eff2fe1" (* bx lr *)
          "1eff2fe1" (* z: bx lr *) ]
    let expected = [| 0x0UL; 0x10UL; 0x24UL; 0x30UL |]
    CollectionAssert.AreEqual(expected, Seq.toArray fns.Addresses)

  (* a starts with a jump to the instruction right past it, which does
     nothing unless the code there is a function of its own, as a compiler
     lays the function that a function calls as its tail right past it. c
     lies within the range of a, as no other function is known there, yet
     the jump leaves a for it. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A function that jumps right past itself calls the code there``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "000000eb" (* bl a *)
          "1080bde8" (* pop {r4, pc} *)
          "ffffffea" (* a: b c *)
          "0100a0e3" (* c: mov r0, #1 *)
          "1eff2fe1" (* bx lr *) ]
    let expected = [| 0x0UL; 0xcUL; 0x10UL |]
    CollectionAssert.AreEqual(expected, Seq.toArray fns.Addresses)

  (* As setlocale_null_r of gnulib jumps to setlocale_null_r_unlocked, a jumps
     over code that nothing reaches to c, which saves the registers that its
     caller keeps, as a function starts, and which lies within the range of
     a, as no other function is known there. The jump leaves a for c. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A jump within a function to code that saves calls it``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "000000eb" (* bl a *)
          "1080bde8" (* pop {r4, pc} *)
          "000000ea" (* a: b c *)
          "1eff2fe1" (* bx lr *)
          "10402de9" (* c: push {r4, lr} *)
          "0100a0e3" (* mov r0, #1 *)
          "1080bde8" (* pop {r4, pc} *) ]
    let kinds = edgeKindsFrom fns[0xcUL] 0xcUL
    CollectionAssert.Contains(Seq.toArray fns.Addresses, 0x14UL)
    CollectionAssert.AreEqual([| TailCallEdge |], kinds)

  (* f branches on a condition to t below its entry with no frame of its own,
     as __aeabi_idivmod of libgcc branches to the error path that it shares
     with __divsi3. A conditional branch to code where no function is known
     to start is how code enters such a path, or a part split off its
     function, so t is a fragment of f, though 32-bit ARM lifts the branch as
     a jump that the condition guards. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A conditional branch below its function starts no function``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "020000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "0200a0e3" (* t: mov r0, #2 *)
          "1eff2fe1" (* bx lr *)
          "000050e3" (* f: cmp r0, #0 *)
          "fbffff0a" (* beq t *)
          "0100a0e3" (* mov r0, #1 *)
          "1eff2fe1" (* bx lr *) ]
    CollectionAssert.AreEqual([| 0x0UL; 0x14UL |], Seq.toArray fns.Addresses)

  (* The recovery reads a literal pool as code when the call before it is taken
     to return, as a Thumb call of error may be, and a literal may then decode
     as a jump out of its function. f runs into the literal that it loads, a
     word that reads as a jump to x. A literal that code loads is data, so the
     jump proves nothing, however x starts. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A jump that decodes from a loaded literal proves nothing``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "030000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "10402de9" (* x: push {r4, lr} *)
          "0200a0e3" (* mov r0, #2 *)
          "1080bde8" (* pop {r4, pc} *)
          "00109fe5" (* f: ldr r1, [pc, #0] *)
          "0100a0e3" (* mov r0, #1 *)
          "f9ffffea" (* .word 0xeafffff9, loaded at 0x18, as b x *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0x18UL |], entries)

  (* Only code that the recovery never builds loads the words at x, yet they
     are literals all the same, as in a pool amid a large switch whose cases
     the recovery has yet to reach, which jump back to where the cases meet.
     A literal is data whatever it decodes as, so the jump to it proves
     nothing, though the words read as a push and a pop. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A jump to a literal that unbuilt code loads proves nothing``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "050000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "04009fe5" (* ldr r0, [pc, #4], which nothing reaches *)
          "04109fe5" (* ldr r1, [pc, #4] *)
          "fbffffea" (* b 0x8 *)
          "10402de9" (* x: .word 0xe92d4010, loaded at 0xc *)
          "1080bde8" (* .word 0xe8bd8010, loaded at 0x10 *)
          "0100a0e3" (* f: mov r0, #1 *)
          "fbffffea" (* b x *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0x20UL |], entries)

  (* The floating-point code of libgcc jumps from one function into the middle
     of another, as __floatsidf does into __adddf3, which nothing may call. The
     code above the target falls through to it without saving any register on
     the way, so the target starts no function, while g, which returns right
     past main, does. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A jump into the middle of code proves nothing``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "030000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "010080e0" (* g: add r0, r0, r1 *)
          "010080e2" (* l: add r0, r0, #1 *)
          "1eff2fe1" (* bx lr *)
          "0100a0e3" (* f: mov r0, #1 *)
          "fbffffea" (* b l *) ]
    let entries = Seq.toArray fns.Addresses
    let kinds = edgeKindsFrom fns[0x18UL] 0x1cUL
    CollectionAssert.AreEqual([| 0x0UL; 0xcUL; 0x18UL |], entries)
    CollectionAssert.AreEqual([| InterJmpEdge |], kinds)

  (* A Cortex-A8 erratum makes GNU ld redirect a branch of Thumb code across
     a page to a veneer past the code, which branches back into the function.
     The jump to v leaves f past the next function, g, and v lies right below
     a literal that g loads, the way a function may start; yet v only
     branches on, and so starts no function. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A jump to a veneer that only branches on proves nothing``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "010000eb" (* bl f *)
          "040000eb" (* bl g *)
          "1080bde8" (* pop {r4, pc} *)
          "000050e3" (* f: cmp r0, #0 *)
          "040000ea" (* b v *)
          "0100a0e3" (* mov r0, #1 *)
          "1eff2fe1" (* bx lr *)
          "00009fe5" (* g: ldr r0, [pc, #0] *)
          "1eff2fe1" (* bx lr *)
          "34120000" (* .word 0x1234 *)
          "f9ffffea" (* v: b 0x18 *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0x10UL; 0x20UL |], entries)

  (* The same veneer as above, but main calls g first, so g is a function
     before f is built, and the jump to v is a guess from the start. Once v
     gives the guess up, f takes v in as its own, past g, as it would, had
     it been built before g came to light. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A veneer past a known function stays with its function``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "050000eb" (* bl g *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "000050e3" (* f: cmp r0, #0 *)
          "040000ea" (* b v *)
          "0100a0e3" (* mov r0, #1 *)
          "1eff2fe1" (* bx lr *)
          "00009fe5" (* g: ldr r0, [pc, #0] *)
          "1eff2fe1" (* bx lr *)
          "34120000" (* .word 0x1234 *)
          "f9ffffea" (* v: b 0x18 *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0x10UL; 0x20UL |], entries)

  (* Nothing calls g or takes its address, as with dead code that a linker
     keeps. Code of 32-bit ARM keeps each function in one piece, followed by
     the literals that it loads, so g follows the literal of f, and it saves
     the registers that its caller keeps first thing, as no code in the middle
     of a function does. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A function past the literals of another one is found``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "00009fe5" (* f: ldr r0, [pc, #0] *)
          "1eff2fe1" (* bx lr *)
          "34120000" (* .word 0x1234 *)
          "10402de9" (* g: push {r4, lr} *)
          "0200a0e3" (* mov r0, #2 *)
          "1080bde8" (* pop {r4, pc} *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0xcUL; 0x18UL |], entries)

  (* libgcc saves the link register with a store that moves the stack down by
     eight bytes, which keeps it aligned, rather than with a push. Nothing
     calls g, but g saves a register that its caller keeps first thing. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A function that saves a register with a store is found``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "0100a0e3" (* f: mov r0, #1 *)
          "1eff2fe1" (* bx lr *)
          "08e02de5" (* g: str lr, [sp, #-8]! *)
          "fbffffeb" (* bl f *)
          "0100a003" (* moveq r0, #1 *)
          "0000a013" (* movne r0, #0 *)
          "08f09de4" (* ldr pc, [sp], #8 *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0xcUL; 0x14UL |], entries)

  (* g tests its argument before it saves the registers that its caller keeps,
     returning at once on zero, as a compiler lays out a function that needs
     its frame only on some paths. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A function that saves registers after a test is found``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "0100a0e3" (* f: mov r0, #1 *)
          "1eff2fe1" (* bx lr *)
          "000050e3" (* g: cmp r0, #0 *)
          "1eff2f01" (* bxeq lr *)
          "10402de9" (* push {r4, lr} *)
          "0200a0e3" (* mov r0, #2 *)
          "1080bde8" (* pop {r4, pc} *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0xcUL; 0x14UL |], entries)

  (* g saves no register, as a function that calls none need not. f ends in a
     return, and the recovery knows where every jump of f goes, so no code of
     f lies past it, and g returns before anything else. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A function that returns past a whole function is found``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "0100a0e3" (* f: mov r0, #1 *)
          "1eff2fe1" (* bx lr *)
          "010080e2" (* g: add r0, r0, #1 *)
          "1eff2fe1" (* bx lr *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0xcUL; 0x14UL |], entries)

  (* g keeps the greater of its arguments with a move that runs on a
     condition, as a compiler writes a short if, which leads nowhere else. g
     thus returns first right past f, which ends in a jump. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A function that moves on a condition past a jump is found``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "0100a0e3" (* f: mov r0, #1 *)
          "1eff2fe1" (* bx lr *)
          "010050e1" (* g: cmp r0, r1 *)
          "0100a031" (* movcc r0, r1 *)
          "1eff2fe1" (* bx lr *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0xcUL; 0x14UL |], entries)

  (* libgcc returns on a condition in the middle of its functions, so code
     past a jump that returns so first may be a label of the function above.
     It starts none. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``Code that returns on a condition past a jump starts none``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "0100a0e3" (* f: mov r0, #1 *)
          "1eff2fe1" (* bx lr *)
          "000050e3" (* cmp r0, #0 *)
          "1eff2f11" (* bxne lr *)
          "0100a0e3" (* mov r0, #1 *)
          "1eff2fe1" (* bx lr *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0xcUL |], entries)

  (* g only sets an argument and jumps to f as its tail, saving nothing, the
     way a wrapper does. It follows the literal of f. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A function that calls its tail past literals is found``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "00009fe5" (* f: ldr r0, [pc, #0] *)
          "1eff2fe1" (* bx lr *)
          "34120000" (* .word 0x1234 *)
          "0010a0e3" (* g: mov r1, #0 *)
          "faffffea" (* b f *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0xcUL; 0x18UL |], entries)

  (* a jumps past f to x, which the recovery builds as a fragment, and which
     turns out a function only once the recovery is done, as a calls it as
     its tail. g, which nothing reaches, only sets an argument and jumps to x
     as its tail, the way a wrapper does, which shows no function starting
     while x is a fragment. Once x is a function, g calls it as its tail. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A function calling a promoted fragment as its tail is found``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "010000eb" (* bl a *)
          "010000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "020000ea" (* a: b x *)
          "00009fe5" (* f: ldr r0, [pc, #0] *)
          "1eff2fe1" (* bx lr *)
          "34120000" (* .word 0x1234 *)
          "0100a0e3" (* x: mov r0, #1 *)
          "1eff2fe1" (* bx lr *)
          "0010a0e3" (* g: mov r1, #0 *)
          "fbffffea" (* b x *) ]
    let entries = Seq.toArray fns.Addresses
    let expected = [| 0x0UL; 0x10UL; 0x14UL; 0x20UL; 0x28UL |]
    CollectionAssert.AreEqual(expected, entries)

  (* f jumps through a register that holds what it loads, which the recovery
     cannot follow, as Clang does for a computed goto with a BX, so the code
     past its literal may be a label of f, which saves no register and
     returns like a function does. It starts none. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``Code past a function with an unknown jump starts none``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "000090e5" (* f: ldr r0, [r0] *)
          "00109fe5" (* ldr r1, [pc, #0] *)
          "10ff2fe1" (* bx r0 *)
          "34120000" (* .word 0x1234 *)
          "0200a0e3" (* mov r0, #2 *)
          "1eff2fe1" (* bx lr *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0xcUL |], entries)

  (* An ADD to the PC in ARM splits into a jump for each instruction set, and
     the recovery reads the table of f through the one that stays in ARM, so
     it knows where every jump of f goes. g, which saves no register and
     returns, then starts right past f. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A function past a switch that the recovery reads is found``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "10402de9" (* f: push {r4, lr} *)
          "0e0000eb" (* bl h *)
          "030050e3" (* cmp r0, #3 *)
          "0900008a" (* bhi 0x44 *)
          "04108fe2" (* add r1, pc, #4 *)
          "000191e7" (* ldr r0, [r1, r0, lsl #2] *)
          "00f081e0" (* add pc, r1, r0 *)
          "10000000" (* .word 0x10 *)
          "14000000" (* .word 0x14 *)
          "18000000" (* .word 0x18 *)
          "1c000000" (* .word 0x1c *)
          "0000a0e3" (* mov r0, #0 *)
          "0100a0e3" (* mov r0, #1 *)
          "0200a0e3" (* mov r0, #2 *)
          "1080bde8" (* pop {r4, pc} *)
          "010080e2" (* g: add r0, r0, #1 *)
          "1eff2fe1" (* bx lr *)
          "1eff2fe1" (* h: bx lr *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0xcUL; 0x48UL; 0x50UL |], entries)

  (* Once f pops its frame, it calls its third argument as its tail, as
     `return cmp (a, b)` does through a pointer that f receives. No caller
     passes a label of f, so the BX leaves f, and g, which saves no register
     and returns, starts right past it. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A function past a tail call through an argument is found``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "10402de9" (* f: push {r4, lr} *)
          "1040bde8" (* pop {r4, lr} *)
          "12ff2fe1" (* bx r2 *)
          "010080e2" (* g: add r0, r0, #1 *)
          "1eff2fe1" (* bx lr *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0xcUL; 0x18UL |], entries)

  (* f ends in a call to h, which never returns, so the recovery builds
     nothing past the call, as it does past a jump. g, which saves no
     register and returns, then starts right past f. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A function past a call that never returns is found``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "10402de9" (* f: push {r4, lr} *)
          "010000eb" (* bl h *)
          "010080e2" (* g: add r0, r0, #1 *)
          "1eff2fe1" (* bx lr *)
          "feffffea" (* h: b h *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0xcUL; 0x14UL; 0x1cUL |], entries)

  (* f never returns, but the compiler of main need not know it, so main
     keeps its epilogue past the call. The epilogue returns to what main
     saved on the stack, which no function does as it starts. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``An epilogue past a call that never returns starts none``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "feffffea" (* f: b f *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0xcUL |], entries)

  (* Clang at -O0 keeps a jump past the call to h, which never returns, and
     the jump leads back into the loop of f. Nothing reaches the jump, but it
     lies within f past a call, not past a return or a jump, so it is code
     that the compiler keeps rather than a function that f jumps over. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A jump kept past a call that never returns starts none``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "10402de9" (* f: push {r4, lr} *)
          "010050e2" (* l: subs r0, r0, #1 *)
          "0500004a" (* bmi 0x30 *)
          "010010e3" (* tst r0, #1 *)
          "0100001a" (* bne 0x28 *)
          "030000eb" (* bl h *)
          "ffffffea" (* b 0x28 *)
          "011041e2" (* sub r1, r1, #1 *)
          "f7ffffea" (* b l *)
          "1080bde8" (* pop {r4, pc} *)
          "feffffea" (* h: b h *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0xcUL; 0x34UL |], entries)

  (* GCC puts a mov r0, r0 for a nop in ARMv5 code, here between f and the
     literal that it loads, and the word of the literal decodes as an andeq.
     Read on through them, the code at 0x14 would save registers with the
     push of g, but a literal is data, so 0x14 starts no function. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``Code that runs into a literal starts no function``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "04009fe5" (* f: ldr r0, [pc, #4] *)
          "1eff2fe1" (* bx lr *)
          "0000a0e1" (* mov r0, r0 *)
          "34120000" (* .word 0x1234, loaded at 0xc *)
          "10402de9" (* g: push {r4, lr} *)
          "0200a0e3" (* mov r0, #2 *)
          "1080bde8" (* pop {r4, pc} *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.DoesNotContain(entries, 0x14UL)

  (* No code that the recovery knows loads the word past f, so it may be a
     literal of code that the recovery has not built. It decodes as an
     instruction that runs on a condition, which no function starts with, so
     the push right after it does not make it a start either. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A word that no load reads before a push starts no function``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "0100a0e3" (* f: mov r0, #1 *)
          "1eff2fe1" (* bx lr *)
          "34120000" (* .word 0x1234, as andeq r1, r0, r4, lsr r2 *)
          "10402de9" (* push {r4, lr} *)
          "0200a0e3" (* mov r0, #2 *)
          "1080bde8" (* pop {r4, pc} *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0xcUL |], entries)

  (* main builds the address of g and stores it, as basenc of coreutils sets
     the function pointers of an encoding at run time, which no data section
     holds. Nothing calls g directly, and the word above g keeps the code past
     main from showing a start, but g saves registers as a function starts. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A function whose address code stores is found``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "183000e3" (* movw r3, #0x18 *)
          "003040e3" (* movt r3, #0 *)
          "003080e5" (* str r3, [r0] *)
          "1080bde8" (* pop {r4, pc} *)
          "34120000" (* .word 0x1234, as andeq r1, r0, r4, lsr r2 *)
          "10402de9" (* g: push {r4, lr} *)
          "0200a0e3" (* mov r0, #2 *)
          "1080bde8" (* pop {r4, pc} *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0x18UL |], entries)

  (* main stores the address of g as a halfword, as code writes two characters
     at once. A pointer of 32-bit ARM takes a word, so the halfword names no
     function. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A halfword that code stores names no function``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "183000e3" (* movw r3, #0x18 *)
          "b030c0e1" (* strh r3, [r0] *)
          "0000a0e1" (* mov r0, r0 *)
          "1080bde8" (* pop {r4, pc} *)
          "34120000" (* .word 0x1234, as andeq r1, r0, r4, lsr r2 *)
          "10402de9" (* g: push {r4, lr} *)
          "0200a0e3" (* mov r0, #2 *)
          "1080bde8" (* pop {r4, pc} *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL |], entries)

  (* With .fini_array cleared, main stores 0x6cd, which would name the Thumb
     __do_global_dtors_aux, as a plain number. Code that the loader may place
     anywhere computes an address from the PC or reads one where the loader
     writes it, so the number names no function. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A number that position-independent code stores is no pointer``() =
    let bytes = readZippedBinary "elf_arm32_exidx"
    System.BitConverter.GetBytes(0u).CopyTo(bytes, 0xea4)
    System.BitConverter.GetBytes(0xe30036cdu).CopyTo(bytes, 0x784)
    System.BitConverter.GetBytes(0xe3403000u).CopyTo(bytes, 0x788)
    System.BitConverter.GetBytes(0xe58d3000u).CopyTo(bytes, 0x78c)
    let fns = recoverStripped (BinHandle.LoadFileBytes(bytes, ISA "armv7"))
    CollectionAssert.DoesNotContain(Seq.toArray fns.Addresses, 0x6ccUL)

  (* main stores the address of its own label l, as GNU C lets a program take
     one. The code of main covers l, so l starts no function. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A label whose address its function stores starts none``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "143000e3" (* movw r3, #0x14 *)
          "003040e3" (* movt r3, #0 *)
          "003080e5" (* str r3, [r0] *)
          "0100a0e3" (* mov r0, #1 *)
          "1080bde8" (* l: pop {r4, pc} *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL |], entries)

  (* Clang keeps the jump with which f calls g as its tail, though g starts
     right past it. Nothing calls g, but g saves registers as a function
     starts, so the jump calls it as its tail rather than runs into it. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A function that a jump enters right past another is found``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "0120a0e1" (* f: mov r2, r1 *)
          "ffffffea" (* b g *)
          "10402de9" (* g: push {r4, lr} *)
          "0040a0e1" (* mov r4, r0 *)
          "1080bde8" (* pop {r4, pc} *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0xcUL; 0x14UL |], entries)

  (* f does nothing but jump to g, which a compiler lays right past f as f
     only calls g as its tail. No function starts with a jump that does
     nothing else, so g, which saves no register, is a function of its own. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A jump that starts a function calls the next one as its tail``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "ffffffea" (* f: b g *)
          "0010a0e3" (* g: mov r1, #0 *)
          "1eff2fe1" (* bx lr *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0xcUL; 0x10UL |], entries)

  (* f starts by jumping to the test of its loop, as GCC lays out a loop to
     save room. The jump passes the body of the loop, so it stays within f. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A jump that starts a function past its loop stays within``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "000000ea" (* f: b 0x14 *)
          "010080e2" (* add r0, r0, #1 *)
          "0a0050e3" (* cmp r0, #10 *)
          "fcffffba" (* blt 0x10 *)
          "1eff2fe1" (* bx lr *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0xcUL |], entries)

  (* f returns early, then jumps over the literal that it loads to where it
     saves registers late, as Clang lays out Thumb code. The code there looks
     like the start of a function, but a function lays its literal pool past
     its code, so the code past a pool that it jumps over is its own. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``Code past a pool that its function jumps over is its own``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "08109fe5" (* f: ldr r1, [pc, #8] *)
          "000050e3" (* cmp r0, #0 *)
          "1eff2f01" (* bxeq lr *)
          "000000ea" (* b 0x20 *)
          "34120000" (* .word 0x1234 *)
          "10402de9" (* push {r4, lr} *)
          "010080e0" (* add r0, r0, r1 *)
          "1080bde8" (* pop {r4, pc} *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0xcUL |], entries)

  (* As valid_digits of coreutils returns early in Thumb, then jumps over the
     literal that it loads to where it saves registers late, so does f. The
     code there looks like the start of a function, but a function lays its
     literal pool past its code, so the code past a pool that it jumps over
     is its own, in Thumb as in ARM. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``Thumb code past a pool that its function skips is its own``() =
    let fns =
      recoverThumbCode
        [ "10b5" (* 0x00: main: push {r4, lr} *)
          "00f001f8" (* bl f *)
          "10bd" (* pop {r4, pc} *)
          "024a" (* 0x08: f: ldr r2, [pc, #8] *)
          "0029" (* cmp r1, #0 *)
          "00d1" (* bne.n 0x10 *)
          "7047" (* bx lr *)
          "02e0" (* 0x10: b.n 0x18 *)
          "00bf" (* nop *)
          "34000000" (* 0x14: .word 0x34 *)
          "80b5" (* 0x18: push {r7, lr} *)
          "1046" (* mov r0, r2 *)
          "80bd" (* pop {r7, pc} *) ]
    CollectionAssert.AreEqual([| 0x0UL; 0x8UL |], Seq.toArray fns.Addresses)

  (* As quotearg_n of gnulib sets the arguments of quotearg_n_options and
     jumps to it, right past its own literal pool, n runs straight from its
     entry to a jump over the literal that it loads, to code that saves
     registers. The code before the jump has no way out but the jump, which
     no function jumps over its pool for, so the code past the pool is a
     function that n calls as its tail. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``Code that a function only jumps to past its pool is a callee``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "000000eb" (* bl n *)
          "1080bde8" (* pop {r4, pc} *)
          "04309fe5" (* n: ldr r3, [pc, #4] *)
          "0020e0e3" (* mvn r2, #0 *)
          "000000ea" (* b o *)
          "34120000" (* .word 0x1234 *)
          "10402de9" (* o: push {r4, lr} *)
          "0300a0e1" (* mov r0, r3 *)
          "1080bde8" (* pop {r4, pc} *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0xcUL; 0x1cUL |], entries)

  (* f jumps back to code that saves registers, which f also runs into. The
     code that a function runs into is its own, so the jump stays within. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``Code that its function runs into is its own``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "000050e3" (* f: cmp r0, #0 *)
          "0300000a" (* beq 0x24 *)
          "0100a0e3" (* mov r0, #1 *)
          "10402de9" (* push {r4, lr} *)
          "010080e2" (* add r0, r0, #1 *)
          "1080bde8" (* pop {r4, pc} *)
          "fbffffea" (* b 0x18 *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0xcUL |], entries)

  (* f jumps into its loop at the test, as GCC rotates a loop, and the test
     branches back to the body before f saves registers. The code at the test
     looks like the start of a function, but its code lies below where it
     would start, so it is f's own. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``Code that jumps back below itself starts no function``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "000052e3" (* f: cmp r2, #0 *)
          "1eff2f01" (* bxeq lr *)
          "020000ea" (* b 0x24 *)
          "010080e2" (* add r0, r0, #1 *)
          "012052e2" (* subs r2, r2, #1 *)
          "1eff2f01" (* bxeq lr *)
          "030010e3" (* tst r0, #3 *)
          "faffff1a" (* bne 0x18 *)
          "10402de9" (* push {r4, lr} *)
          "0000a0e3" (* mov r0, #0 *)
          "1080bde8" (* pop {r4, pc} *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0xcUL |], entries)

  (* f saves registers late, on its slow path, which a jump and a conditional
     branch of f both enter. A function that a branch enters on a condition is
     no function that the jump calls as its tail. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``Code that its function branches to on a condition is its own``() =
    let fns =
      recoverCode
        [ "10402de9" (* main: push {r4, lr} *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "000050e3" (* f: cmp r0, #0 *)
          "0200000a" (* beq 0x20 *)
          "000051e3" (* cmp r1, #0 *)
          "0100000a" (* beq 0x24 *)
          "1eff2fe1" (* bx lr *)
          "ffffffea" (* b 0x24 *)
          "10402de9" (* push {r4, lr} *)
          "0000a0e3" (* mov r0, #0 *)
          "1080bde8" (* pop {r4, pc} *) ]
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0xcUL |], entries)

  (* An ADD to the PC in ARM may switch to Thumb by the lowest bit of the sum,
     so it ends in a jump for each instruction set. A switch only ever jumps
     within its function, which stays in ARM, and the jump that does is the
     one to read the table from. Clang lays the table of offsets right after
     the jump. A raw image has no sections to tell where a table may lie, but
     one whose first target falls before the next function holds labels of
     its own function, so the function calls another one placed after it. *)
  [<TestMethod>]
  member _.``A jump table is read through the jump that stays in ARM``() =
    let code =
      [ "0c0000eb" (* bl 0x38 *)
        "030050e3" (* cmp r0, #3 *)
        "0800008a" (* bhi 0x30 *)
        "04108fe2" (* add r1, pc, #4 *)
        "000191e7" (* ldr r0, [r1, r0, lsl #2] *)
        "00f081e0" (* add pc, r1, r0 *)
        "10000000" (* .word 0x10 *)
        "14000000" (* .word 0x14 *)
        "18000000" (* .word 0x18 *)
        "1c000000" (* .word 0x1c *)
        "0000a0e3" (* mov r0, #0 *)
        "0100a0e3" (* mov r0, #1 *)
        "0200a0e3" (* mov r0, #2 *)
        "1eff2fe1" (* bx lr *)
        "1eff2fe1" (* bx lr *) ]
      |> String.concat ""
      |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(code, ISA "armv7")).Functions
    let targets = indirectJumpTargetsOf fns[0x0UL]
    CollectionAssert.AreEqual([| 0x28UL; 0x2cUL; 0x30UL; 0x34UL |], targets)

  (* The scan reaches the code at 0x18 through the jump at 0xc before it
     reaches 0x14, which runs on into it, so two of its blocks hold the add to
     the PC, which splits into a block for each instruction set. The blocks of
     the add have to come from one lifting of it, or the jump reads a target
     that no block defines. *)
  [<TestMethod>]
  member _.``A table is read where a block found later runs into it``() =
    let code =
      [ "0f0000eb" (* bl 0x44 *)
        "030050e3" (* cmp r0, #3 *)
        "0000008a" (* bhi 0x10 *)
        "010000ea" (* b 0x18 *)
        "ffffffea" (* b 0x14 *)
        "0000a0e3" (* mov r0, #0 *)
        "04108fe2" (* add r1, pc, #4 *)
        "000191e7" (* ldr r0, [r1, r0, lsl #2] *)
        "00f081e0" (* add pc, r1, r0 *)
        "10000000" (* .word 0x10 *)
        "14000000" (* .word 0x14 *)
        "18000000" (* .word 0x18 *)
        "1c000000" (* .word 0x1c *)
        "0000a0e3" (* mov r0, #0 *)
        "0100a0e3" (* mov r0, #1 *)
        "0200a0e3" (* mov r0, #2 *)
        "1eff2fe1" (* bx lr *)
        "1eff2fe1" (* bx lr *) ]
      |> String.concat ""
      |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(code, ISA "armv7")).Functions
    let targets = indirectJumpTargetsOf fns[0x0UL]
    CollectionAssert.AreEqual([| 0x34UL; 0x38UL; 0x3cUL; 0x40UL |], targets)

  (* Clang fills the entries of the cases that never come with the end of the
     function, which in 32-bit ARM is where its literal pool starts. The
     function loads the first literal of the pool, so no code lies there, and
     the entry is a hole that the table reads past. *)
  [<TestMethod>]
  member _.``A table entry to a literal that its function loads is a hole``() =
    let fns =
      recoverCode
        [ "28309fe5" (* ldr r3, [pc, #0x28] *)
          "0a0000eb" (* bl g *)
          "04108fe2" (* add r1, pc, #4 *)
          "000191e7" (* ldr r0, [r1, r0, lsl #2] *)
          "00f081e0" (* add pc, r1, r0 *)
          "0c000000" (* .word 0xc *)
          "1c000000" (* .word 0x1c, a hole *)
          "14000000" (* .word 0x14 *)
          "0000a0e3" (* mov r0, #0 *)
          "1eff2fe1" (* bx lr *)
          "0200a0e3" (* mov r0, #2 *)
          "1eff2fe1" (* bx lr *)
          "34120000" (* .word 0x1234, loaded at 0x0 *)
          "1eff2fe1" (* g: bx lr *) ]
    let entries = fns[0x0UL].JumpTables |> Array.map _.NumEntries
    let targets = indirectJumpTargetsOf fns[0x0UL]
    CollectionAssert.AreEqual([| 3 |], entries)
    CollectionAssert.AreEqual([| 0x20UL; 0x28UL |], targets)

  (* Only a case that the table reaches through an entry after the hole may
     load the literal, as in the regex code of gnulib, so the hole has to be
     told before the recovery builds that case. *)
  [<TestMethod>]
  member _.``A table entry to a literal that a later case loads is a hole``() =
    let fns =
      recoverCode
        [ "0a0000eb" (* bl g *)
          "04108fe2" (* add r1, pc, #4 *)
          "000191e7" (* ldr r0, [r1, r0, lsl #2] *)
          "00f081e0" (* add pc, r1, r0 *)
          "0c000000" (* .word 0xc *)
          "1c000000" (* .word 0x1c, a hole *)
          "14000000" (* .word 0x14 *)
          "0000a0e3" (* mov r0, #0 *)
          "1eff2fe1" (* bx lr *)
          "00009fe5" (* ldr r0, [pc, #0] *)
          "1eff2fe1" (* bx lr *)
          "34120000" (* .word 0x1234, loaded at 0x24 *)
          "1eff2fe1" (* g: bx lr *) ]
    let entries = fns[0x0UL].JumpTables |> Array.map _.NumEntries
    let targets = indirectJumpTargetsOf fns[0x0UL]
    CollectionAssert.AreEqual([| 3 |], entries)
    CollectionAssert.AreEqual([| 0x1cUL; 0x24UL |], targets)

  (* GCC copies `goto *tbl[i]` into the end of each label, so the code that an
     entry leads to dispatches through the same table again. That is the table
     itself rather than one starting inside it, so no entry is to blame, and
     both dispatches share the table. *)
  [<TestMethod>]
  member _.``Labels that dispatch through their own table share it``() =
    let fns =
      recoverCode
        [ "10402de9" (* push {r4, lr} *)
          "0b0000eb" (* bl g *)
          "0120d0e4" (* ldrb r2, [r0], #1 *)
          "20309fe5" (* ldr r3, [pc, #0x20] *)
          "022193e7" (* ldr r2, [r3, r2, lsl #2] *)
          "02f0a0e1" (* mov pc, r2 *)
          "011081e2" (* l0: add r1, r1, #1 *)
          "0120d0e4" (* ldrb r2, [r0], #1 *)
          "0c309fe5" (* ldr r3, [pc, #0xc] *)
          "022193e7" (* ldr r2, [r3, r2, lsl #2] *)
          "02f0a0e1" (* mov pc, r2 *)
          "0100a0e1" (* l1: mov r0, r1 *)
          "1080bde8" (* pop {r4, pc} *)
          "3c000000" (* .word 0x3c, the table *)
          "1eff2fe1" (* g: bx lr *)
          "18000000" (* .word l0 *)
          "2c000000" (* .word l1 *) ]
    let entries = fns[0x0UL].JumpTables |> Array.map _.NumEntries
    let targets = indirectJumpTargetsOf fns[0x0UL]
    CollectionAssert.AreEqual([| 2 |], entries)
    CollectionAssert.AreEqual([| 0x18UL; 0x18UL; 0x2cUL; 0x2cUL |], targets)

  (* GCC keeps the table away from the code and reads where it lies out of the
     literal pool of the function. The ADD to the PC that jumps scales each
     entry by four, so a byte counts the words from the instruction after the
     next one, and the index needs no scaling of its own. *)
  [<TestMethod>]
  member _.``A GCC table of bytes is scaled by the add to the PC``() =
    let code =
      [ "0e0000eb" (* bl 0x40 *)
        "2c309fe5" (* ldr r3, [pc, #0x2c] *)
        "03308fe0" (* add r3, pc, r3 *)
        "030050e3" (* cmp r0, #3 *)
        "0700008a" (* bhi 0x34 *)
        "0000d3e7" (* ldrb r0, [r3, r0] *)
        "00f18fe0" (* add pc, pc, r0, lsl #2 *)
        "00f020e3" (* nop *)
        "0000a0e3" (* mov r0, #0 *)
        "1eff2fe1" (* bx lr *)
        "0100a0e3" (* mov r0, #1 *)
        "1eff2fe1" (* bx lr *)
        "0200a0e3" (* mov r0, #2 *)
        "1eff2fe1" (* bx lr *)
        "2c000000" (* .word 0x2c, from the PC of the add to the table *)
        "00020405" (* .byte 0, 2, 4, 5 *)
        "1eff2fe1" (* bx lr *) ]
      |> String.concat ""
      |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(code, ISA "armv7")).Functions
    let targets = indirectJumpTargetsOf fns[0x0UL]
    CollectionAssert.AreEqual([| 0x20UL; 0x28UL; 0x30UL; 0x34UL |], targets)

  (* main switches through a table of bytes on an index that it sets to zero,
     or to what g returns, which it calls once h returns, before it jumps back
     to the switch. The recovery reads the switch once h returns, while it
     waits to learn whether g does, when only the zero reaches the switch, so
     the index looks constant and cannot be told from the table. The code
     past the call of g is built later, after which the switch is read again. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A switch is read again once the code past a call is built``() =
    let fns =
      recoverCode
        [ "10402de9" (* push {r4, lr} *)
          "0040a0e3" (* mov r4, #0 *)
          "000050e3" (* cmp r0, #0 *)
          "0e00001a" (* bne 0x4c *)
          "30309fe5" (* ldr r3, [pc, #0x30] *)
          "03308fe0" (* add r3, pc, r3 *)
          "030054e3" (* cmp r4, #3 *)
          "0600008a" (* bhi 0x3c *)
          "0400d3e7" (* ldrb r0, [r3, r4] *)
          "00f18fe0" (* add pc, pc, r0, lsl #2 *)
          "00f020e3" (* nop *)
          "0000a0e3" (* mov r0, #0 *)
          "1080bde8" (* pop {r4, pc} *)
          "0100a0e3" (* mov r0, #1 *)
          "1080bde8" (* pop {r4, pc} *)
          "0200a0e3" (* mov r0, #2 *)
          "1080bde8" (* pop {r4, pc} *)
          "00020405" (* .byte 0, 2, 4, 5 *)
          "28000000" (* .word 0x28, from the PC of the add to the table *)
          "020000eb" (* bl h *)
          "020000eb" (* bl g *)
          "0040a0e1" (* mov r4, r0 *)
          "ecffffea" (* b 0x10 *)
          "1eff2fe1" (* h: bx lr *)
          "1eff2fe1" (* g: bx lr *) ]
    let targets = indirectJumpTargetsOf fns[0x0UL]
    CollectionAssert.AreEqual([| 0x2cUL; 0x34UL; 0x3cUL; 0x40UL |], targets)

  (* A load of a halfword in ARM cannot scale its index, so GCC doubles the
     index with an ADD first. Here two cases lie before the jump, and their
     entries are negative, which ldrsh reads as such. *)
  [<TestMethod>]
  member _.``A GCC table of halfwords reads a doubled index``() =
    let code =
      [ "110000eb" (* bl 0x4c *)
        "030000ea" (* b 0x18 *)
        "0000a0e3" (* mov r0, #0 *)
        "1eff2fe1" (* bx lr *)
        "0100a0e3" (* mov r0, #1 *)
        "1eff2fe1" (* bx lr *)
        "20309fe5" (* ldr r3, [pc, #0x20] *)
        "03308fe0" (* add r3, pc, r3 *)
        "030050e3" (* cmp r0, #3 *)
        "0400008a" (* bhi 0x3c *)
        "000080e0" (* add r0, r0, r0 *)
        "f00093e1" (* ldrsh r0, [r3, r0] *)
        "00f18fe0" (* add pc, pc, r0, lsl #2 *)
        "00f020e3" (* nop *)
        "0200a0e3" (* mov r0, #2 *)
        "1eff2fe1" (* bx lr *)
        "20000000" (* .word 0x20, from the PC of the add to the table *)
        "f4fff6ff" (* .short -12, -10 *)
        "00000100" (* .short 0, 1 *)
        "1eff2fe1" (* bx lr *) ]
      |> String.concat ""
      |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(code, ISA "armv7")).Functions
    let targets = indirectJumpTargetsOf fns[0x0UL]
    CollectionAssert.AreEqual([| 0x8UL; 0x10UL; 0x38UL; 0x3cUL |], targets)

  (* GCC may also add the index to the table first and then load the halfword
     at the index past that, which doubles the index all the same. *)
  [<TestMethod>]
  member _.``A GCC table of halfwords reads an index added twice``() =
    let code =
      [ "110000eb" (* bl 0x4c *)
        "030000ea" (* b 0x18 *)
        "0000a0e3" (* mov r0, #0 *)
        "1eff2fe1" (* bx lr *)
        "0100a0e3" (* mov r0, #1 *)
        "1eff2fe1" (* bx lr *)
        "20309fe5" (* ldr r3, [pc, #0x20] *)
        "03308fe0" (* add r3, pc, r3 *)
        "030050e3" (* cmp r0, #3 *)
        "0400008a" (* bhi 0x3c *)
        "003083e0" (* add r3, r3, r0 *)
        "f00093e1" (* ldrsh r0, [r3, r0] *)
        "00f18fe0" (* add pc, pc, r0, lsl #2 *)
        "00f020e3" (* nop *)
        "0200a0e3" (* mov r0, #2 *)
        "1eff2fe1" (* bx lr *)
        "20000000" (* .word 0x20, from the PC of the add to the table *)
        "f4fff6ff" (* .short -12, -10 *)
        "00000100" (* .short 0, 1 *)
        "1eff2fe1" (* bx lr *) ]
      |> String.concat ""
      |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(code, ISA "armv7")).Functions
    let targets = indirectJumpTargetsOf fns[0x0UL]
    CollectionAssert.AreEqual([| 0x8UL; 0x10UL; 0x38UL; 0x3cUL |], targets)

  (* GCC moves code from past a branch above it, where it runs on the
     condition on which the branch falls through, as nm loads the address of
     a table of bytes there. The data flow merges the address with what the
     register held before, but only the address goes on past the branch to
     the switch. *)
  [<TestMethod>]
  member _.``A table loaded unless a branch leaves is read past the branch``() =
    let fns =
      recoverCode
        [ "110000eb" (* bl g *)
          "000051e3" (* cmp r1, #0 *)
          "34209f15" (* ldrne r2, [pc, #0x34] *)
          "0360a011" (* movne r6, r3 *)
          "0a00000a" (* beq out *)
          "030050e3" (* cmp r0, #3 *)
          "0800008a" (* bhi out *)
          "0000d2e7" (* ldrb r0, [r2, r0] *)
          "00f18fe0" (* add pc, pc, r0, lsl #2 *)
          "00f020e3" (* nop *)
          "0000a0e3" (* mov r0, #0 *)
          "1eff2fe1" (* bx lr *)
          "0100a0e3" (* mov r0, #1 *)
          "1eff2fe1" (* bx lr *)
          "0200a0e3" (* mov r0, #2 *)
          "1eff2fe1" (* bx lr *)
          "1eff2fe1" (* out: bx lr *)
          "48000000" (* .word 0x48, the table *)
          "00020406" (* .byte 0, 2, 4, 6 *)
          "1eff2fe1" (* g: bx lr *) ]
    let targets = indirectJumpTargetsOf fns[0x0UL]
    CollectionAssert.AreEqual([| 0x28UL; 0x30UL; 0x38UL; 0x40UL |], targets)

  (* sort loads the address of a table on the condition on which it branches
     to the switch, keeping the address of another table otherwise, which
     never reaches this switch. A raw image has no sections to bound a table
     by, so the other table comes first, where reading this one does not run
     on into it. *)
  [<TestMethod>]
  member _.``A table loaded as a branch goes to the switch is read there``() =
    let fns =
      recoverCode
        [ "140000eb" (* bl g *)
          "40209fe5" (* ldr r2, [pc, #0x40] *)
          "000051e3" (* cmp r1, #0 *)
          "34209f15" (* ldrne r2, [pc, #0x34] *)
          "0000001a" (* bne sw *)
          "1eff2fe1" (* bx lr *)
          "030050e3" (* sw: cmp r0, #3 *)
          "0800008a" (* bhi out *)
          "0000d2e7" (* ldrb r0, [r2, r0] *)
          "00f18fe0" (* add pc, pc, r0, lsl #2 *)
          "00f020e3" (* nop *)
          "0000a0e3" (* mov r0, #0 *)
          "1eff2fe1" (* bx lr *)
          "0100a0e3" (* mov r0, #1 *)
          "1eff2fe1" (* bx lr *)
          "0200a0e3" (* mov r0, #2 *)
          "1eff2fe1" (* bx lr *)
          "1eff2fe1" (* out: bx lr *)
          "54000000" (* .word 0x54, the table *)
          "50000000" (* .word 0x50, the other table *)
          "01010101" (* .byte 1, 1, 1, 1 *)
          "00020406" (* .byte 0, 2, 4, 6 *)
          "1eff2fe1" (* g: bx lr *) ]
    let targets = indirectJumpTargetsOf fns[0x0UL]
    CollectionAssert.AreEqual([| 0x2cUL; 0x34UL; 0x3cUL; 0x44UL |], targets)

  (* Once the code compares anew, the branch tells nothing of the condition
     on which it loaded the address of the table, so the switch may read
     either table. *)
  [<TestMethod>]
  member _.``A branch on flags set after a table load picks no table``() =
    let fns =
      recoverCode
        [ "140000eb" (* bl g *)
          "40209fe5" (* ldr r2, [pc, #0x40] *)
          "000051e3" (* cmp r1, #0 *)
          "34209f15" (* ldrne r2, [pc, #0x34] *)
          "090050e3" (* cmp r0, #9 *)
          "0a00000a" (* beq out *)
          "030050e3" (* cmp r0, #3 *)
          "0800008a" (* bhi out *)
          "0000d2e7" (* ldrb r0, [r2, r0] *)
          "00f18fe0" (* add pc, pc, r0, lsl #2 *)
          "00f020e3" (* nop *)
          "0000a0e3" (* mov r0, #0 *)
          "1eff2fe1" (* bx lr *)
          "0100a0e3" (* mov r0, #1 *)
          "1eff2fe1" (* bx lr *)
          "0200a0e3" (* mov r0, #2 *)
          "1eff2fe1" (* bx lr *)
          "1eff2fe1" (* out: bx lr *)
          "54000000" (* .word 0x54, the table *)
          "50000000" (* .word 0x50, the other table *)
          "01010101" (* .byte 1, 1, 1, 1 *)
          "00020406" (* .byte 0, 2, 4, 6 *)
          "1eff2fe1" (* g: bx lr *) ]
    CollectionAssert.AreEqual([||], indirectJumpTargetsOf fns[0x0UL])

  (* Both ways of the branch go on to the switch, which may then read either
     table. *)
  [<TestMethod>]
  member _.``A branch whose ways rejoin before a switch picks no table``() =
    let fns =
      recoverCode
        [ "140000eb" (* bl g *)
          "40209fe5" (* ldr r2, [pc, #0x40] *)
          "000051e3" (* cmp r1, #0 *)
          "34209f15" (* ldrne r2, [pc, #0x34] *)
          "0000000a" (* beq sw *)
          "0130a0e3" (* mov r3, #1 *)
          "030050e3" (* sw: cmp r0, #3 *)
          "0800008a" (* bhi out *)
          "0000d2e7" (* ldrb r0, [r2, r0] *)
          "00f18fe0" (* add pc, pc, r0, lsl #2 *)
          "00f020e3" (* nop *)
          "0000a0e3" (* mov r0, #0 *)
          "1eff2fe1" (* bx lr *)
          "0100a0e3" (* mov r0, #1 *)
          "1eff2fe1" (* bx lr *)
          "0200a0e3" (* mov r0, #2 *)
          "1eff2fe1" (* bx lr *)
          "1eff2fe1" (* out: bx lr *)
          "54000000" (* .word 0x54, the table *)
          "50000000" (* .word 0x50, the other table *)
          "01010101" (* .byte 1, 1, 1, 1 *)
          "00020406" (* .byte 0, 2, 4, 6 *)
          "1eff2fe1" (* g: bx lr *) ]
    CollectionAssert.AreEqual([||], indirectJumpTargetsOf fns[0x0UL])

  (* A TBB of Thumb jumps through a table of bytes right after it, each of
     which counts halfwords from the table. Like any branch of Thumb, the jump
     clears the lowest bit of its target. *)
  [<TestMethod>]
  member _.``A TBB jumps by the bytes of the table after it``() =
    let fns =
      recoverThumbCode
        [ "00f00ff8" (* bl 0x22 *)
          "0328" (* cmp r0, #3 *)
          "0ad8" (* bhi.n 0x1e *)
          "dfe800f0" (* tbb [pc, r0] *)
          "02030507" (* .byte 2, 3, 5, 7 *)
          "7047" (* bx lr *)
          "0120" (* movs r0, #1 *)
          "7047" (* bx lr *)
          "0220" (* movs r0, #2 *)
          "7047" (* bx lr *)
          "0320" (* movs r0, #3 *)
          "7047" (* bx lr *)
          "0420" (* movs r0, #4 *)
          "7047" (* bx lr *)
          "7047" (* bx lr *) ]
    let targets = indirectJumpTargetsOf fns[0x0UL]
    CollectionAssert.AreEqual([| 0x10UL; 0x12UL; 0x16UL; 0x1aUL |], targets)

  (* A TBH reads a table of halfwords instead, doubling the index within the
     load. *)
  [<TestMethod>]
  member _.``A TBH jumps by the halfwords of the table after it``() =
    let fns =
      recoverThumbCode
        [ "00f00ff8" (* bl 0x22 *)
          "0228" (* cmp r0, #2 *)
          "0ad8" (* bhi.n 0x1e *)
          "dfe810f0" (* tbh [pc, r0, lsl #1] *)
          "030005000700" (* .short 3, 5, 7 *)
          "0020" (* movs r0, #0 *)
          "7047" (* bx lr *)
          "0120" (* movs r0, #1 *)
          "7047" (* bx lr *)
          "0220" (* movs r0, #2 *)
          "7047" (* bx lr *)
          "0320" (* movs r0, #3 *)
          "7047" (* bx lr *)
          "7047" (* bx lr *) ]
    let targets = indirectJumpTargetsOf fns[0x0UL]
    CollectionAssert.AreEqual([| 0x12UL; 0x16UL; 0x1aUL |], targets)

  (* Whether a table entry points to a literal tells by reading the code below
     it from any halfword, which may be the middle of an instruction, as 0x2 is
     here, whose halfword reads as an IT. The read must leave no IT block for
     the code that the sweep of the binary skips and the recovery reads later,
     as x is, which the halfword before it swallows. x jumps on no condition,
     so it never runs on into the code past it. *)
  [<TestMethod>]
  member _.``Reading Thumb code for literals leaves no IT block``() =
    let fns =
      recoverThumbCode
        [ "d0f808bf" (* ldr.w fp, [r0, #3848], whose 0xbf08 reads as it eq *)
          "00f012f8" (* bl 0x2c *)
          "0328" (* cmp r0, #3 *)
          "00d9" (* bls.n 0xe *)
          "7047" (* bx lr *)
          "dfe800f0" (* tbb [pc, r0] *)
          "02030406" (* .byte 2, 3, 4, 6 *)
          "7047" (* bx lr *)
          "04e0" (* b.n 0x24 *)
          "0120" (* movs r0, #1 *)
          "7047" (* bx lr *)
          "0220" (* movs r0, #2 *)
          "7047" (* bx lr *)
          "00f0" (* .short 0xf000, which the sweep reads with x as a blx *)
          "00e0" (* x: b.n 0x28 *)
          "0920" (* movs r0, #9, which no path reaches *)
          "0020" (* movs r0, #0 *)
          "7047" (* bx lr *)
          "7047" (* bx lr *) ]
    let cfg = fns[0x0UL].CFG
    let x =
      cfg.FindVertexBy(fun v -> v.VData.Internals.PPoint.Address = 0x24UL)
    let targets =
      cfg.GetSuccs x |> Array.map (fun v -> v.VData.Internals.PPoint.Address)
    CollectionAssert.AreEqual([| 0x28UL |], targets)

  (* The first case returns, so nothing runs on into the mov past it, which
     gap analysis builds. The other case branches over the pool that holds what
     the code before the switch loads on a condition, which is a gap of the
     function as well, but one of data, though its words read as code. *)
  [<TestMethod>]
  member _.``A literal pool amid Thumb code is no gap to build``() =
    let fns =
      recoverThumbCode
        [ "00f010f8" (* bl 0x24 *)
          "0128" (* cmp r0, #1 *)
          "08bf" (* it eq *)
          "0449" (* ldreq r1, [pc, #16] *)
          "0ad8" (* bhi.n 0x22 *)
          "dfe800f0" (* tbb [pc, r0] *)
          "0103" (* .byte 1, 3 *)
          "7047" (* 0x12: bx lr *)
          "0920" (* 0x14: movs r0, #9, which no path reaches *)
          "0120" (* 0x16: movs r0, #1 *)
          "02e0" (* b.n 0x20 *)
          "00bf" (* 0x1a: nop *)
          "09210000" (* 0x1c: .word 0x2109 *)
          "0021" (* 0x20: movs r1, #0 *)
          "7047" (* 0x22: bx lr *)
          "7047" (* 0x24: bx lr *) ]
    let blocks = blockAddressesOf fns[0x0UL]
    let targets = indirectJumpTargetsOf fns[0x0UL]
    CollectionAssert.AreEqual([| 0x12UL; 0x16UL |], targets)
    CollectionAssert.Contains(blocks, 0x14UL)
    CollectionAssert.DoesNotContain(blocks, 0x1aUL)
    CollectionAssert.DoesNotContain(blocks, 0x1cUL)

  (* The code past main tests its argument first, which does not tell that a
     function starts there, and nothing leads to it. It may well be one, though,
     as the recovery finds functions as it goes, so main does not take it in. *)
  [<TestMethod>]
  member _.``Code past the last block of an ARM function is no gap of it``() =
    let fns =
      recoverThumbCode
        [ "00f00df8" (* main: bl g *)
          "0128" (* cmp r0, #1 *)
          "04d8" (* bhi.n 0x12 *)
          "dfe800f0" (* tbb [pc, r0] *)
          "0102" (* .byte 1, 2 *)
          "7047" (* 0x0e: bx lr *)
          "0120" (* 0x10: movs r0, #1 *)
          "7047" (* 0x12: bx lr *)
          "08b1" (* 0x14: cbz r0, 0x1a, which no path reaches *)
          "0130" (* adds r0, #1 *)
          "7047" (* bx lr *)
          "0220" (* 0x1a: movs r0, #2 *)
          "7047" (* bx lr *)
          "7047" (* 0x1e: g: bx lr *) ]
    let targets = indirectJumpTargetsOf fns[0x0UL]
    CollectionAssert.AreEqual([| 0xeUL; 0x10UL |], targets)
    CollectionAssert.AreEqual([| 0x0UL; 0x1eUL |], Seq.toArray fns.Addresses)
    CollectionAssert.DoesNotContain(blockAddressesOf fns[0x0UL], 0x14UL)

  (* f calls x as its tail past g, which only the end of the recovery finds, as
     it does no function but one that keeps the calling convention. The mov
     that no path of x reaches, which gap analysis builds, reads r4, which x
     never saves, but it tells nothing of what x does. *)
  [<TestMethod>]
  member _.``Code that no path reaches breaks no calling convention``() =
    let fns =
      recoverThumbCode
        [ "10b5" (* main: push {r4, lr} *)
          "00f005f8" (* bl f *)
          "00f004f8" (* bl g *)
          "00f00df8" (* bl h *)
          "10bd" (* pop {r4, pc} *)
          "00e0" (* 0x10: f: b.n x *)
          "7047" (* 0x12: g: bx lr *)
          "0128" (* 0x14: x: cmp r0, #1 *)
          "06d8" (* bhi.n 0x26 *)
          "dfe800f0" (* tbb [pc, r0] *)
          "0102" (* .byte 1, 2 *)
          "7047" (* 0x1e: bx lr *)
          "0220" (* 0x20: movs r0, #2 *)
          "7047" (* bx lr *)
          "2046" (* 0x24: mov r0, r4, which no path reaches *)
          "7047" (* 0x26: bx lr *)
          "7047" (* 0x28: h: bx lr *) ]
    let expected = [| 0x0UL; 0x10UL; 0x12UL; 0x14UL; 0x28UL |]
    CollectionAssert.AreEqual(expected, Seq.toArray fns.Addresses)
    CollectionAssert.Contains(blockAddressesOf fns[0x14UL], 0x24UL)

  (* Each entry of a GCC table counts words from the jump, so the bytes after
     the table in .rodata send the jump into its function as well, and only
     the range check ends the table. ARM branches on a condition within one
     instruction, and jumps out of one of its two ways, which the check then
     guards. Here main becomes a switch, and the start of .rodata its table,
     followed by four bytes that could be entries. *)
  [<TestMethod>]
  member _.``A range check ends the table of a GCC switch in ARM``() =
    let code =
      [ "10309fe5" (* ldr r3, [pc, #0x10] *)
        "03308fe0" (* add r3, pc, r3 *)
        "030050e3" (* cmp r0, #3 *)
        "0300008a" (* bhi 0x10350 *)
        "0000d3e7" (* ldrb r0, [r3, r0] *)
        "00f18fe0" (* add pc, pc, r0, lsl #2 *)
        "ec000000" (* .word 0xec, from the PC of the add to the table *)
        "1eff2fe1" (* bx lr *)
        "1eff2fe1" (* bx lr *) ]
    let rodata = "0001010001000100" (* .byte 0, 1, 1, 0, then 1, 0, 1, 0 *)
    let actual = countEntriesInPatchedMain code rodata
    CollectionAssert.AreEqual([| 4 |], actual)

  (* GCC may switch on a byte that a callee has written into a structure on
     the stack, a slot that the function itself never writes. The data flow
     knows neither what such a slot holds nor how wide it is, so the range
     check has to bound the index as the load extends the byte. Here main
     switches on a byte that its caller left on the stack. *)
  [<TestMethod>]
  member _.``A GCC switch on a stack byte ends at its range check``() =
    let code =
      [ "10309fe5" (* ldr r3, [pc, #0x10] *)
        "0400dde5" (* ldrb r0, [sp, #4] *)
        "030050e3" (* cmp r0, #3 *)
        "0300008a" (* bhi 0x10350 *)
        "0000d3e7" (* ldrb r0, [r3, r0] *)
        "00f18fe0" (* add pc, pc, r0, lsl #2 *)
        "28040100" (* .word 0x10428, the table *)
        "1eff2fe1" (* bx lr *)
        "1eff2fe1" (* bx lr *) ]
    let rodata = "0001010001000100" (* .byte 0, 1, 1, 0, then 1, 0, 1, 0 *)
    let actual = countEntriesInPatchedMain code rodata
    CollectionAssert.AreEqual([| 4 |], actual)

  (* Only a pointer leads to the second function, so the identification finds
     it in what the recovery has built rather than up front. It keeps naming
     the function once it is built, which must not keep the recovery going. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A function found in what the recovery built is recovered``() =
    let code =
      [ "0000a0e3" (* mov r0, #0 *)
        "1eff2fe1" (* bx lr *)
        "0100a0e3" (* mov r0, #1 *)
        "1eff2fe1" (* bx lr *) ]
      |> String.concat ""
      |> ByteArray.ofHexString
    let hdl = BinHandle.LoadRawImage(code, ISA "armv7")
    let identification =
      { new IIncrementalFunctionIdentifiable with
          member _.Identify() = [| 0x0UL |]
          member _.IdentifyMore _ = [| 0x8UL |] }
    let fns = BinaryBrew(hdl, identification, CFGRecovery()).Functions
    CollectionAssert.AreEqual([| 0x0UL; 0x8UL |], Seq.toArray fns.Addresses)

  (* The identification gives a Thumb function by its odd address, as the
     binary does, also when it finds the function after the recovery. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A Thumb function found after the recovery starts in Thumb``() =
    let hdl = BinHandle.LoadFileBytes(readZippedBinary "elf_arm32", ISA "armv7")
    let identification =
      { new IIncrementalFunctionIdentifiable with
          member _.Identify() = [| 0x10330UL |]
          member _.IdentifyMore _ = [| 0x10355UL |] }
    let fns = BinaryBrew(hdl, identification, CFGRecovery()).Functions
    CollectionAssert.AreEqual([| true |], instructionSetsOf fns[0x10354UL])

  (* Only the pointer that the call loads leads to the function at 0x14, and
     the call proves that a function starts there. *)
  [<TestMethod>]
  member _.``An indirect call proves its constant target a function``() =
    let code =
      [ "10402de9" (* push {r4, lr} *)
        "04309fe5" (* ldr r3, [pc, #4] *)
        "33ff2fe1" (* blx r3 *)
        "1080bde8" (* pop {r4, pc} *)
        "14000000" (* .word 0x14 *)
        "0100a0e3" (* mov r0, #1 *)
        "1eff2fe1" (* bx lr *) ]
      |> String.concat ""
      |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(code, ISA "armv7")).Functions
    CollectionAssert.AreEqual([| 0x0UL; 0x14UL |], Seq.toArray fns.Addresses)

  (* A call through the link register writes the return address there as it
     jumps, so what the call proves is what the register held before, not the
     address after the call. *)
  [<TestMethod>]
  member _.``A call through LR proves what LR held before the call``() =
    let code =
      [ "10402de9" (* push {r4, lr} *)
        "04e09fe5" (* ldr lr, [pc, #4] *)
        "3eff2fe1" (* blx lr *)
        "1080bde8" (* pop {r4, pc} *)
        "14000000" (* .word 0x14 *)
        "0100a0e3" (* mov r0, #1 *)
        "1eff2fe1" (* bx lr *) ]
      |> String.concat ""
      |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(code, ISA "armv7")).Functions
    CollectionAssert.AreEqual([| 0x0UL; 0x14UL |], Seq.toArray fns.Addresses)

  (* The function at 0x14 calls the argument that its caller passes in r2, so
     the pointer that the call at 0x8 passes there proves that a function
     starts at 0x24, which nothing else shows, as it returns past a move on a
     condition. *)
  [<TestMethod>]
  member _.``A call proves its argument a function if the callee calls it``() =
    let code =
      [ "10402de9" (* push {r4, lr} *)
        "04209fe5" (* ldr r2, [pc, #4] *)
        "010000eb" (* bl #0x14 *)
        "1080bde8" (* pop {r4, pc} *)
        "24000000" (* .word 0x24 *)
        "10402de9" (* push {r4, lr} *)
        "0240a0e1" (* mov r4, r2 *)
        "34ff2fe1" (* blx r4 *)
        "1080bde8" (* pop {r4, pc} *)
        "000050e3" (* cmp r0, #0 *)
        "0100a003" (* moveq r0, #1 *)
        "1eff2fe1" (* bx lr *) ]
      |> String.concat ""
      |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(code, ISA "armv7")).Functions
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0x14UL; 0x24UL |], entries)

  (* The function at 0x10 jumps to the one at 0x1c as its tail, which calls
     the argument in r2, so the pointer that the jump passes there proves that
     a function starts at 0x2c. The call at 0x4 makes 0x1c a function before
     the one at 0x10 is built. *)
  [<TestMethod>]
  member _.``A tail call passes its callee arguments as a call does``() =
    let code =
      [ "10402de9" (* push {r4, lr} *)
        "040000eb" (* bl #0x1c *)
        "000000eb" (* bl #0x10 *)
        "1080bde8" (* pop {r4, pc} *)
        "00209fe5" (* ldr r2, [pc] *)
        "000000ea" (* b #0x1c *)
        "2c000000" (* .word 0x2c *)
        "10402de9" (* push {r4, lr} *)
        "0240a0e1" (* mov r4, r2 *)
        "34ff2fe1" (* blx r4 *)
        "1080bde8" (* pop {r4, pc} *)
        "000050e3" (* cmp r0, #0 *)
        "0100a003" (* moveq r0, #1 *)
        "1eff2fe1" (* bx lr *) ]
      |> String.concat ""
      |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(code, ISA "armv7")).Functions
    let entries = Seq.toArray fns.Addresses
    CollectionAssert.AreEqual([| 0x0UL; 0x10UL; 0x1cUL; 0x2cUL |], entries)

  (* GNU C lets a program take the address of a label, which this code stores
     but never calls, so nothing proves that a function starts at 0xc, where
     the label dispatches on through a register. *)
  [<TestMethod>]
  member _.``A code address stored but never called proves nothing``() =
    let code =
      [ "04308fe2" (* add r3, pc, #4 *)
        "003080e5" (* str r3, [r0] *)
        "1eff2fe1" (* bx lr *)
        "010080e2" (* add r0, r0, #1 *)
        "01f0a0e1" (* mov pc, r1 *) ]
      |> String.concat ""
      |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(code, ISA "armv7")).Functions
    CollectionAssert.AreEqual([| 0x0UL |], Seq.toArray fns.Addresses)

  (* _start passes main to __libc_start_main, which calls it, while only a GOT
     slot refers to main otherwise. *)
  [<TestMethod>]
  member _.``__libc_start_main proves main a function``() =
    let hdl = BinHandle.LoadFileBytes(readZippedBinary "elf_arm32", ISA "armv7")
    let onlyStart =
      { new IFunctionIdentifiable with
          member _.Identify() = [| 0x10355UL |] }
    let recovered =
      BinaryBrew(hdl, onlyStart, CFGRecovery()).Functions.Sequence
      |> Seq.toArray
    let identification =
      ARM32FunctionIdentification(hdl, ExceptionInfo hdl)
      :> IIncrementalFunctionIdentifiable
    let found = identification.IdentifyMore recovered
    CollectionAssert.Contains(found, 0x10330UL)

  (* GNU ld starts the ARM PLT entry of qsort with a Thumb stub, which
     sort_tail tail-calls, and main calls 0x48c past the stub with a blx. The
     call is to the import all the same, not to a function at 0x48c. *)
  [<TestMethod>]
  member _.``A call past a Thumb PLT stub calls the import``() =
    let bytes = readZippedBinary "elf_thumb_pltstub"
    let fns = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "armv7")).Functions
    CollectionAssert.DoesNotContain(Seq.toArray fns.Addresses, 0x48cUL)
    let callee = fns[0x4a4UL].Callees[LeafCallSite 0x4ccUL]
    Assert.AreEqual<CalleeKind>(RegularCallee 0x488UL, callee)

  (* main passes cmp to qsort by the call that skips the stub, which proves
     cmp a function as much as a call to the stub would. *)
  [<TestMethod>]
  member _.``A call past a Thumb PLT stub proves its callback``() =
    let bytes = readZippedBinary "elf_thumb_pltstub"
    let hdl = BinHandle.LoadFileBytes(bytes, ISA "armv7")
    let onlyMain =
      { new IFunctionIdentifiable with
          member _.Identify() = [| 0x4a5UL |] }
    let recovered =
      BinaryBrew(hdl, onlyMain, CFGRecovery()).Functions.Sequence
      |> Seq.toArray
    let identification =
      ARM32FunctionIdentification(hdl, ExceptionInfo hdl)
      :> IIncrementalFunctionIdentifiable
    CollectionAssert.Contains(identification.IdentifyMore recovered, 0x609UL)

  (* Only .fini_array leads to __do_global_dtors_aux, by a pointer that the
     loader relocates, and the function saves the link register first. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A relocated pointer to code saving registers is a function``() =
    let bytes = readZippedBinary "elf_arm32_exidx"
    let fns = recoverStripped (BinHandle.LoadFileBytes(bytes, ISA "armv7"))
    CollectionAssert.Contains(Seq.toArray fns.Addresses, 0x6ccUL)

  (* frame_dummy only jumps to register_tm_clones, saving nothing, but it lies
     right below the literal pool of __do_global_dtors_aux, which a function
     ends with and a label does not. The pool is known once the recovery has
     built that function. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A relocated pointer to code below a literal is a function``() =
    let bytes = readZippedBinary "elf_arm32_exidx"
    let fns = recoverStripped (BinHandle.LoadFileBytes(bytes, ISA "armv7"))
    CollectionAssert.Contains(Seq.toArray fns.Addresses, 0x70cUL)

  (* main moves 3 into r2 before it pushes r4 and lr, as GCC moves what it
     can ahead of the push, so main runs on into the push. A word of .rodata
     holds the address of the push, next to one that holds main. A pointer
     only guesses that a function starts there, which the recovery gives up
     once the code of a function that it knows reaches the code there. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A pointer to code that a function reaches is no function``() =
    let bytes = readZippedBinary "elf_arm32"
    (ByteArray.ofHexString "3803010030030100").CopyTo(bytes, 0x428)
    let fns = recoverStripped (BinHandle.LoadFileBytes(bytes, ISA "armv7"))
    CollectionAssert.DoesNotContain(Seq.toArray fns.Addresses, 0x10338UL)

  (* main returns right away, past which lies code that returns what r3 holds,
     right above a function that saves r4 to r8 and lr, as in objdump of
     binutils. A word of .rodata holds the address of the bx with its lowest
     bit set, as a pointer to Thumb code does, where the bx and the push read
     in Thumb as a push too. A pointer only guesses that a function starts
     there, and the guess fails in Thumb, which tells nothing of the code, so
     the code above returns through the bx as a function of its own. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A Thumb guess that fails takes no code from what reaches it``() =
    let bytes = readZippedBinary "elf_arm32"
    let code =
      [ "10402de9" (* main: push {r4, lr} *)
        "1080bde8" (* pop {r4, pc} *)
        "0300a0e1" (* 0x10338: mov r0, r3 *)
        "1eff2fe1" (* 0x1033c: bx lr *)
        "f0412de9" (* 0x10340: push {r4, r5, r6, r7, r8, lr} *)
        "0050a0e1" (* mov r5, r0 *)
        "f081bde8" (* pop {r4, r5, r6, r7, r8, pc} *) ]
    (ByteArray.ofHexString(String.concat "" code)).CopyTo(bytes, 0x330)
    (ByteArray.ofHexString "3d03010030030100").CopyTo(bytes, 0x428)
    let fns = recoverStripped (BinHandle.LoadFileBytes(bytes, ISA "armv7"))
    CollectionAssert.Contains(Seq.toArray fns.Addresses, 0x10338UL)

  (* A binary that the loader leaves where it is linked relocates nothing, and
     .fini_array holds the address of __do_global_dtors_aux as it is. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A pointer that fixed-base data holds can name a function``() =
    let bytes = readZippedBinary "elf_arm32"
    let fns = recoverStripped (BinHandle.LoadFileBytes(bytes, ISA "armv7"))
    CollectionAssert.Contains(Seq.toArray fns.Addresses, 0x103fcUL)

  (* With main saving r4, r5, fp and lr instead, its push reads in Thumb as a
     load of a literal at __do_global_dtors_aux, as one halfword in 32 of any
     data or code does, so no such reading tells that the function that the
     pointer of .fini_array names is a literal. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A Thumb function that ARM code seems to load is found``() =
    let bytes = readZippedBinary "elf_arm32"
    System.BitConverter.GetBytes(0xe92d4830u).CopyTo(bytes, 0x338)
    System.BitConverter.GetBytes(0xe8bd8830u).CopyTo(bytes, 0x34c)
    let fns = recoverStripped (BinHandle.LoadFileBytes(bytes, ISA "armv7"))
    CollectionAssert.Contains(Seq.toArray fns.Addresses, 0x103fcUL)

  (* main loads two literals that lie right past it, and a word of .rodata
     holds the address of the second one with its lowest bit set, next to one
     that holds main, as a table of numbers may in a binary that has code
     there. The word reads as a function in Thumb, right past a literal, where
     functions start, but a literal that code loads is data. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A Thumb pointer to a loaded literal is no function``() =
    let bytes = readZippedBinary "elf_arm32"
    let code =
      [ "10402de9" (* main: push {r4, lr} *)
        "04009fe5" (* ldr r0, [pc, #4] *)
        "04109fe5" (* ldr r1, [pc, #4] *)
        "1080bde8" (* pop {r4, pc} *)
        "c12e0c00" (* .word 0xc2ec1, loaded at 0x10334 *)
        "a12e7047" (* 0x10344: .word 0x47702ea1, loaded at 0x10338 *) ]
    (ByteArray.ofHexString(String.concat "" code)).CopyTo(bytes, 0x330)
    (ByteArray.ofHexString "4503010030030100").CopyTo(bytes, 0x428)
    let fns = recoverStripped (BinHandle.LoadFileBytes(bytes, ISA "armv7"))
    CollectionAssert.DoesNotContain(Seq.toArray fns.Addresses, 0x10344UL)

  (* f loads a literal and jumps over it, and a word of .rodata holds the
     address of the literal with its lowest bit set, next to one that holds
     main. The literal reads in Thumb as a push and a pop, so a function is
     guessed there before main has led the recovery to f. Once f is built, the
     literal is known to be data, and f goes on past it, where the guess has
     cut it. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A guess at what a function built later loads is given up``() =
    let bytes = readZippedBinary "elf_arm32"
    let code =
      [ "10402de9" (* main: push {r4, lr} *)
        "000000eb" (* bl f *)
        "1080bde8" (* pop {r4, pc} *)
        "00009fe5" (* 0x1033c: f: ldr r0, [pc] *)
        "000000ea" (* b 0x10348 *)
        "10b510bd" (* 0x10344: .word 0xbd10b510, loaded at 0x1033c *)
        "0100a0e3" (* 0x10348: mov r0, #1 *)
        "1eff2fe1" (* bx lr *) ]
    (ByteArray.ofHexString(String.concat "" code)).CopyTo(bytes, 0x330)
    (ByteArray.ofHexString "4503010030030100").CopyTo(bytes, 0x428)
    let fns = recoverStripped (BinHandle.LoadFileBytes(bytes, ISA "armv7"))
    CollectionAssert.DoesNotContain(Seq.toArray fns.Addresses, 0x10344UL)
    CollectionAssert.Contains(blockAddressesOf fns[0x1033cUL], 0x10348UL)

  (* With .fini_array pointing at 0x685 instead, the pointer names the bx lr
     that follows a bx r3 in deregister_tm_clones, as Clang lays out a label
     that returns right after the dispatch of the one above it. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A pointer to code right after a dispatch is no function``() =
    let bytes = readZippedBinary "elf_arm32_exidx"
    System.BitConverter.GetBytes(0x685u).CopyTo(bytes, 0xea4)
    let fns = recoverStripped (BinHandle.LoadFileBytes(bytes, ISA "armv7"))
    CollectionAssert.DoesNotContain(Seq.toArray fns.Addresses, 0x684UL)

  (* Until the loader binds an import, its GOT slot holds the address of the
     code that binds it, which starts the PLT and is no function: the slots of
     this binary that hold 0x102ec. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``The code that binds imports is no function``() =
    let bytes = readZippedBinary "elf_arm32"
    let fns = recoverStripped (BinHandle.LoadFileBytes(bytes, ISA "armv7"))
    CollectionAssert.DoesNotContain(Seq.toArray fns.Addresses, 0x102ecUL)

  (* With .fini_array cleared, only .rodata holds the address of
     __do_global_dtors_aux, among small numbers rather than other addresses, as
     a number that happens to look like a code address sits. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A lone code address among fixed-base numbers is no pointer``() =
    let bytes = readZippedBinary "elf_arm32"
    System.BitConverter.GetBytes(0u).CopyTo(bytes, 0xf14)
    System.BitConverter.GetBytes(0x103fdu).CopyTo(bytes, 0x4b0)
    let fns = recoverStripped (BinHandle.LoadFileBytes(bytes, ISA "armv7"))
    CollectionAssert.DoesNotContain(Seq.toArray fns.Addresses, 0x103fcUL)

  (* The address of __do_global_dtors_aux sits next to that of a string this
     time, as a structure holds a function with its name. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A code address next to another address is a pointer``() =
    let bytes = readZippedBinary "elf_arm32"
    System.BitConverter.GetBytes(0u).CopyTo(bytes, 0xf14)
    System.BitConverter.GetBytes(0x103fdu).CopyTo(bytes, 0x4b0)
    System.BitConverter.GetBytes(0x104bcu).CopyTo(bytes, 0x4b4)
    let fns = recoverStripped (BinHandle.LoadFileBytes(bytes, ISA "armv7"))
    CollectionAssert.Contains(Seq.toArray fns.Addresses, 0x103fcUL)

  (* The address of __do_global_dtors_aux sits next to 0x10000 this time, where
     the loader maps the ELF header, which no section holds. That is a number
     that happens to name the header, as stat holds 0x10000 next to 0x20000,
     rather than an address. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A code address next to the header's address is no pointer``() =
    let bytes = readZippedBinary "elf_arm32"
    System.BitConverter.GetBytes(0u).CopyTo(bytes, 0xf14)
    System.BitConverter.GetBytes(0x103fdu).CopyTo(bytes, 0x4b0)
    System.BitConverter.GetBytes(0x10000u).CopyTo(bytes, 0x4b4)
    let fns = recoverStripped (BinHandle.LoadFileBytes(bytes, ISA "armv7"))
    CollectionAssert.DoesNotContain(Seq.toArray fns.Addresses, 0x103fcUL)

  /// Checks that the exception index of 32-bit ARM code rules out no function,
  /// as it tells where functions start, but not where they end: _fini has no
  /// entry of its own here, so the entry of main before it seems to cover it.
  [<TestMethod>]
  member _.``The exception index rules out no function``() =
    let bytes = readZippedBinary "elf_arm32_exidx"
    let entry = "7cffff7f01000000" (* past _fini, at 0x900; cannot unwind *)
    (ByteArray.ofHexString entry).CopyTo(bytes, 0x984)
    let hdl = BinHandle.LoadFileBytes(bytes, ISA "armv7")
    let elf = hdl.File :?> ELFBinFile
    let covering = elf.TryFindFDERange 0x800UL |> Option.map _.Min
    Assert.AreEqual<Addr option>(Some 0x778UL, covering)
    let around = FrameEvidence.tryFindFrameAround hdl 0x800UL
    Assert.AreEqual<AddrRange option>(None, around)
