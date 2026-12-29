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
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies

/// Tests the CFG recovery of PE images, which MSVC builds.
[<TestClass>]
type PEBinaryBrewTests() =
  let load name (isa: string) =
    BinHandle.LoadFileBytes(readZippedPE name, ISA isa)

  /// Recovers the functions of the given PE fixture.
  let recover name isa = BinaryBrew(load name isa).Functions

  /// Rewrites the leaf function at 0x140001680 of the x64 fixture, keeping
  /// its size, so that it goes on to the one at 0x1400015e0 unless ECX is
  /// zero: test ecx, ecx; jne 0x1400015e0; sete al; ret.
  let withCondTailCall (bytes: byte[]) =
    let code = "85c90f8558ffffff0f94c0c3" |> ByteArray.ofHexString
    let bytes = Array.copy bytes
    Array.blit code 0 bytes 0xa80 code.Length
    bytes

  /// Recovers the functions of the given fixture with the code at the given
  /// file offset rewritten to the given code.
  let recoverWith name (isa: string) (offset: int) (code: string list) =
    let bytes = readZippedPE name
    (ByteArray.ofHexString(String.concat "" code)).CopyTo(bytes, offset)
    BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA isa)).Functions

  /// Where the x64 fixture calls the leaf functions at 0x140001690 through
  /// 0x1400016c0.
  let leafCallSites =
    [ 0x1400010bcL
      0x1400010d0L
      0x1400011aeL
      0x1400011dbL
      0x14000126fL
      0x14000127aL
      0x1400013cdL ]

  /// Rewrites the leaf code at 0x140001680 of the x64 fixture, up to the
  /// function at 0x1400016d0, to the given code, which takes the place of the
  /// leaf functions there, sending the calls to the others to the first.
  let withLeafCode (code: string list) (bytes: byte[]) =
    let bytes = Array.copy bytes
    leafCallSites
    |> List.iter (fun site ->
      let rel = System.BitConverter.GetBytes(int32 (0x140001680L - site - 5L))
      rel.CopyTo(bytes, int (site - 0x140000bffL)))
    (ByteArray.ofHexString(String.concat "" code)).CopyTo(bytes, 0xa80)
    bytes

  /// Rewrites the code that sets up the SEH frame at 0x401100 of the x86
  /// fixture, which pushes the scope table at 0x4024b8, to call 0x401350
  /// within a __try block and to call its __finally block at 0x401130 as it
  /// leaves the block, and the record of the block to name it.
  let withFinally (bytes: byte[]) =
    let bytes = Array.copy bytes
    [ "8365fc00" (* 0x401116: and dword [ebp-4],0 *)
      "e831020000" (* call 0x401350 *)
      "c745fcfeffffff" (* mov dword [ebp-4],-2 *)
      "e805000000" (* call 0x401130 *)
      "8be5" (* mov esp,ebp *)
      "5d" (* pop ebp *)
      "c3" (* ret *)
      "cc" (* int3 *)
      "e81b020000" (* 0x401130: call 0x401350 *)
      "c3" ] (* ret *)
    |> String.concat ""
    |> ByteArray.ofHexString
    |> fun code -> code.CopyTo(bytes, 0x516)
    (ByteArray.ofHexString "0000000030114000").CopyTo(bytes, 0x16cc)
    bytes

  /// Lists the kinds of the edges that reach the code at the given address in
  /// any of the given functions.
  let edgeKindsTo (fns: FunctionCollection) addr =
    fns.Sequence
    |> Seq.collect _.CFG.Edges
    |> Seq.filter (fun e -> e.Second.VData.Internals.PPoint.Address = addr)
    |> Seq.map _.Label
    |> Seq.distinct
    |> Seq.toArray

  /// Lists the kinds of the edges that leave the block ending at insAddr.
  let edgeKindsFrom (fn: Function) insAddr =
    let v =
      fn.CFG.FindVertexBy(fun v ->
        not v.VData.Internals.IsAbstract
        && v.VData.Internals.LastInstruction.Address = insAddr)
    fn.CFG.GetSuccEdges v |> Array.map _.Label

  /// Lists where the runtime goes as the call at callAddr of the given
  /// function raises an exception: the code that the vertex standing for the
  /// callee leads to, but where the call returns to.
  let exceptionTargetsOf (fn: Function) callAddr =
    let v =
      fn.CFG.FindVertexBy(fun v ->
        not v.VData.Internals.IsAbstract
        && v.VData.Internals.LastInstruction.Address = callAddr)
    fn.CFG.GetSuccEdges v
    |> Array.filter (fun e -> e.Label = CallEdge)
    |> Array.collect (fun e -> fn.CFG.GetSuccEdges e.Second)
    |> Array.filter (fun e -> e.Label <> RetEdge)
    |> Array.map _.Second.VData.Internals.PPoint.Address
    |> Array.sort

  [<TestMethod>]
  member _.``A thunk through the IAT to exit never returns``() =
    (* jmp [rip+__imp_exit], which the linker makes for a call to exit that
       the code does not declare an import. *)
    let fns = recover "pe_x64" "x64"
    Assert.AreEqual<NonReturningStatus>(NoRet, fns[0x140001b42UL].NoRet)

  [<TestMethod>]
  member _.``A thunk through the IAT to terminate never returns``() =
    (* UCRT exports terminate, which no ELF library names so. *)
    let fns = recover "pe_x64" "x64"
    Assert.AreEqual<NonReturningStatus>(NoRet, fns[0x140001b96UL].NoRet)

  [<TestMethod>]
  member _.``A 32-bit thunk through the IAT to exit never returns``() =
    (* jmp [__imp_exit], which names its slot by an absolute address. *)
    let fns = recover "pe_x86" "x86"
    Assert.AreEqual<NonReturningStatus>(NoRet, fns[0x401cbaUL].NoRet)

  [<TestMethod>]
  member _.``A PE image takes the identification that finds more``() =
    let hdl = load "pe_x64" "x64"
    Assert.AreEqual<bool>(true, IntelFunctionIdentification.IsNeededFor hdl)

  [<TestMethod>]
  member _.``A function that only data points to starts there``() =
    (* .rdata of the 32-bit image points to 0x401020, which nothing calls,
       and a relocation writes the pointer. *)
    let hdl = load "pe_x86" "x86"
    let funcId =
      IntelFunctionIdentification(hdl, ExceptionInfo hdl)
      :> IFunctionIdentifiable
    Assert.AreEqual<bool>(true, Array.contains 0x401020UL (funcId.Identify()))

  [<TestMethod>]
  member _.``A function whose address code pushes starts there``() =
    (* The filter at 0x401830 is only pushed, for SetUnhandledExceptionFilter,
       as an immediate that a relocation writes. *)
    let fns = recover "pe_x86" "x86"
    Assert.AreEqual<bool>(true, Seq.contains 0x401830UL fns.Addresses)

  [<TestMethod>]
  member _.``A function past the padding of the one before it starts there``() =
    (* Only the unwind data of other functions names the thunk at 0x140001b00,
       which follows int3 padding. *)
    let fns = recover "pe_x64" "x64"
    Assert.AreEqual<bool>(true, Seq.contains 0x140001b00UL fns.Addresses)

  [<TestMethod>]
  member _.``A call to code that its function jumps to starts no function``() =
    (* As _dtol3 of the CRT of MSVC does with _dtol3_getbits, the function at
       0x401020 both jumps to and calls the code at 0x401027, a label within
       it rather than a function. *)
    let fns =
      [ "85c9" (* 0x401020: test ecx,ecx *)
        "7506" (* jne 0x40102a *)
        "33c0" (* xor eax,eax *)
        "c3" (* ret *)
        "d1e9" (* 0x401027: shr ecx,1 *)
        "c3" (* ret *)
        "7cfb" (* 0x40102a: jl 0x401027 *)
        "e8f6ffffff" (* call 0x401027 *)
        "8bc1" (* mov eax,ecx *)
        "c3" ] (* ret *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<bool>(false, Seq.contains 0x401027UL fns.Addresses)

  [<TestMethod>]
  member _.``A call to code its function runs into starts a function``() =
    (* The function at 0x401020 runs into the code at 0x401025 and calls it,
       but no jump of it goes there, which alone tells a label. *)
    let fns =
      [ "85c9" (* 0x401020: test ecx,ecx *)
        "7404" (* je 0x401028 *)
        "49" (* dec ecx *)
        "d1e9" (* 0x401025: shr ecx,1 *)
        "c3" (* ret *)
        "e8f8ffffff" (* 0x401028: call 0x401025 *)
        "8bc1" (* mov eax,ecx *)
        "c3" ] (* ret *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<bool>(true, Seq.contains 0x401025UL fns.Addresses)

  [<TestMethod>]
  member _.``A function that its caller also jumps to starts there``() =
    (* The function at 0x401020 calls the one at 0x401030, and jumps to it as
       well, as its tail, which takes it in as its own code first. *)
    let fns =
      [ "85c9" (* 0x401020: test ecx,ecx *)
        "7406" (* je 0x40102a *)
        "e807000000" (* call 0x401030 *)
        "c3" (* ret *)
        "e901000000" (* 0x40102a: jmp 0x401030 *)
        "cc" (* int3 *)
        "8bc1" (* 0x401030: mov eax,ecx *)
        "c3" ] (* ret *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<bool>(true, Seq.contains 0x401030UL fns.Addresses)

  [<TestMethod>]
  member _.``A function at the start of a code section starts there``() =
    (* With its only call at 0x40123c gone, nothing reaches the function at
       0x401000 but that it lies where .text starts, where the linker of MSVC
       lays a function, as no code runs into it from above. *)
    let fns =
      [ "9090909090" ] (* 0x40123c: nop, where call 0x401000 was *)
      |> recoverWith "pe_x86" "x86" 0x63c
    Assert.AreEqual<bool>(true, Seq.contains 0x401000UL fns.Addresses)

  [<TestMethod>]
  member _.``A function past sixteen bytes of int3 starts there``() =
    (* The code of the function at 0x401020 ends at a sixteen-byte boundary,
       and MSVC pads it with sixteen bytes of int3 all the same. *)
    let fns =
      [ "8b442404" (* 0x401020: mov eax,[esp+4] *)
        "0faf442408" (* imul eax,[esp+8] *)
        "0faf44240c" (* imul eax,[esp+12] *)
        "40" (* inc eax *)
        "c3" (* ret *)
        String.replicate 16 "cc" (* 0x401030: int3 *)
        "b801000000c3" ] (* 0x401040: mov eax,1; ret *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<bool>(true, Seq.contains 0x401040UL fns.Addresses)

  [<TestMethod>]
  member _.``A function right past a ret at a boundary starts there``() =
    (* The code of the function at 0x401020 ends with a ret at a sixteen-byte
       boundary, which MSVC lays the next function right past, with no
       padding, as it has nothing left to align. *)
    let fns =
      [ "8b442404" (* 0x401020: mov eax,[esp+4] *)
        "0faf442408" (* imul eax,[esp+8] *)
        "0faf44240c" (* imul eax,[esp+12] *)
        "40" (* inc eax *)
        "c3" (* ret *)
        "b801000000c3" ] (* 0x401030: mov eax,1; ret *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<bool>(true, Seq.contains 0x401030UL fns.Addresses)

  [<TestMethod>]
  member _.``A function right past a ret off a boundary starts there``() =
    (* As MSVC lays the functions that it builds for size, and those of the
       CRT, the function at 0x401026 starts right past the ret of the one at
       0x401020, at no boundary, with no padding. *)
    let fns =
      [ "8b442404" (* 0x401020: mov eax,[esp+4] *)
        "40" (* inc eax *)
        "c3" (* ret *)
        "b801000000c3" ] (* 0x401026: mov eax,1; ret *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<bool>(true, Seq.contains 0x401026UL fns.Addresses)

  [<TestMethod>]
  member _.``Code right past a ret before a jump table is its own``() =
    (* The function at 0x401020 keeps code that none of its code reaches right
       past its last ret, before the table of its switch, which MSVC lays past
       all the code of its function, as it keeps a call to abort that only an
       entry of the table leads to, which the recovery reads only once gap
       analysis runs, past the identification. *)
    let fns =
      [ "83f902" (* 0x401020: cmp ecx,2 *)
        "7713" (* ja 0x401038 *)
        "ff248d40104000" (* jmp [ecx*4+0x401040] *)
        "b80a000000c3" (* 0x40102c: mov eax,10; ret *)
        "b80b000000c3" (* 0x401032: mov eax,11; ret *)
        "8d44090ac3" (* 0x401038: lea eax,[ecx+ecx+10]; ret *)
        "33c0c3" (* 0x40103d: xor eax,eax; ret *)
        "2c1040003210400038104000" (* 0x401040: the cases *)
        "b801000000c3" ] (* 0x40104c: mov eax,1; ret *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<bool>(false, Seq.contains 0x40103dUL fns.Addresses)

  [<TestMethod>]
  member _.``A table in a fragment below the entry is read through``() =
    (* The function at 0x401028, which the one at 0x401000 calls, jumps below
       its entry with esi still pushed to the switch at 0x401007, which the
       caller jumps over, so the callee builds the switch as a fragment of its
       own, and owns its table, all of whose cases lie below its entry, where
       no call frame information of a PE image tells a fragment. *)
    let fns =
      [ "e823000000" (* 0x401000: call 0x401028 *)
        "eb15" (* jmp 0x40101c *)
        "83f902" (* 0x401007: cmp ecx,2 *)
        "7710" (* ja 0x40101c *)
        "ff248d34104000" (* jmp [ecx*4+0x401034] *)
        "b80a000000c3" (* 0x401013: mov eax,10; ret *)
        "b00bc3" (* 0x401019: mov al,11; ret *)
        "33c0c3" (* 0x40101c: xor eax,eax; ret *)
        String.replicate 9 "cc" (* int3 *)
        "56909090" (* 0x401028: push esi; nop; nop; nop *)
        "e9d6ffffff" (* jmp 0x401007 *)
        "cccccc" (* int3 *)
        "13104000191040001c104000" (* 0x401034: the cases *)
        String.replicate 0x90 "cc" ] (* int3, up to 0x4010d0 *)
      |> recoverWith "pe_x86" "x86" 0x400
    let jmptbl = Array.exactlyOne fns[0x401028UL].JumpTables
    Assert.AreEqual<bool>(false, Seq.contains 0x401007UL fns.Addresses)
    Assert.AreEqual<int>(3, jmptbl.NumEntries)

  [<TestMethod>]
  member _.``A function past the padding of a fragment starts there``() =
    (* The function at 0x401000 jumps past the one at 0x401020, which it
       calls, to the code at 0x401030, which the recovery builds as a
       fragment, and the int3 that pads the code there ends it, so a function
       that nothing calls starts at 0x401040. *)
    let fns =
      [ "55" (* 0x401000: push ebp *)
        "8bec" (* mov ebp,esp *)
        "e818000000" (* call 0x401020 *)
        "85c0" (* test eax,eax *)
        "0f8420000000" (* je 0x401030 *)
        "33c0" (* xor eax,eax *)
        "5dc3" (* pop ebp; ret *)
        String.replicate 12 "cc" (* int3 *)
        "b801000000c3" (* 0x401020: mov eax,1; ret *)
        String.replicate 10 "cc" (* int3 *)
        "b8020000005dc3" (* 0x401030: mov eax,2; pop ebp; ret *)
        String.replicate 9 "cc" (* int3 *)
        "b803000000c3" (* 0x401040: mov eax,3; ret *)
        String.replicate 0x8a "cc" ] (* int3, up to 0x4010d0 *)
      |> recoverWith "pe_x86" "x86" 0x400
    Assert.AreEqual<bool>(true, Seq.contains 0x401040UL fns.Addresses)

  [<TestMethod>]
  member _.``A function that enters a fragment where a guess failed fails``() =
    (* The identification guesses functions past the padding of those at
       0x401000 and 0x401040, the one at 0x401010 of which fails to build, as
       it calls where nothing is mapped, and then one past the padding of the
       one at 0x401060, which jumps below its entry to 0x401010. The jump
       enters a fragment there, which fails as well, and so does the function
       that enters it, as one that calls broken code does. *)
    let fns =
      [ "e83b000000" (* 0x401000: call 0x401040 *)
        "33c0c3" (* xor eax,eax; ret *)
        String.replicate 8 "cc" (* int3 *)
        "e80000ff7f" (* 0x401010: call 0x803f1015 *)
        "c3" (* ret *)
        String.replicate 0x2a "cc" (* int3 *)
        "b801000000c3" (* 0x401040: mov eax,1; ret *)
        String.replicate 0x1a "cc" (* int3 *)
        "b802000000c3" (* 0x401060: mov eax,2; ret *)
        String.replicate 0x1a "cc" (* int3 *)
        "55" (* 0x401080: push ebp *)
        "8bec" (* mov ebp,esp *)
        "e988ffffff" (* jmp 0x401010 *)
        String.replicate 0x48 "cc" ] (* int3, up to 0x4010d0 *)
      |> recoverWith "pe_x86" "x86" 0x400
    Assert.AreEqual<bool>(false, Seq.contains 0x401080UL fns.Addresses)

  [<TestMethod>]
  member _.``A function past a jump through the IAT starts there``() =
    (* The function at 0x401020 calls puts as its tail through its slot of
       the IAT, which tells where the jump goes, so it reaches none of the
       code past it, where a function that nothing calls starts. *)
    let fns =
      [ "ff259c204000" (* 0x401020: jmp [__imp_puts] *)
        String.replicate 10 "cc" (* int3 *)
        "b801000000c3" ] (* 0x401030: mov eax,1; ret *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<bool>(true, Seq.contains 0x401030UL fns.Addresses)

  [<TestMethod>]
  member _.``A function that first reads through FS starts there``() =
    (* As code that reads a variable local to its thread does, the function
       at 0x401030, which nothing calls, reads memory through FS as it starts,
       which the system sets to the block of the thread for all its code. *)
    let fns =
      [ "ff259c204000" (* 0x401020: jmp [__imp_puts] *)
        String.replicate 10 "cc" (* int3 *)
        "64a12c000000" (* 0x401030: mov eax,fs:[0x2c] *)
        "8b00" (* mov eax,[eax] *)
        "c3" ] (* ret *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<bool>(true, Seq.contains 0x401030UL fns.Addresses)

  [<TestMethod>]
  member _.``A function past code left after exit starts there``() =
    (* As MSVC does past a call to _bfd_abort, which only GCC knows to return
       never, the function at 0x401020 keeps code past its call to exit that
       never runs, before the int3 that pads it, past which a function that
       nothing calls starts. *)
    let fns =
      [ "85c9" (* 0x401020: test ecx,ecx *)
        "7403" (* je 0x401027 *)
        "33c0" (* xor eax,eax *)
        "c3" (* ret *)
        "ff1558204000" (* 0x401027: call [__imp_exit] *)
        "83c404" (* 0x40102d: add esp,4 *)
        "c3" (* ret *)
        String.replicate 15 "cc" (* 0x401031: int3 *)
        "b801000000c3" ] (* 0x401040: mov eax,1; ret *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<bool>(true, Seq.contains 0x401040UL fns.Addresses)

  [<TestMethod>]
  member _.``A function past code left after exit and a jump table starts``() =
    (* The code that the function at 0x401020 keeps past its call to exit,
       which never runs, goes on up to the table of its switch, which MSVC
       lays past all of the code of the function, and int3 pads the table up
       to a function that nothing calls. *)
    let fns =
      [ "83f902" (* 0x401020: cmp ecx,2 *)
        "7707" (* ja 0x40102c *)
        "ff248d54104000" (* jmp [ecx*4+0x401054] *)
        "b80a000000c3" (* 0x40102c: mov eax,10; ret *)
        "b80b000000c3" (* 0x401032: mov eax,11; ret *)
        "6a01" (* 0x401038: push 1 *)
        "ff1558204000" (* call [__imp_exit] *)
        "8b4c2450" (* 0x401040: mov ecx,[esp+0x50] *)
        "83c404" (* add esp,4 *)
        "32c0" (* xor al,al *)
        "5f5e5d5b" (* pop edi; pop esi; pop ebp; pop ebx *)
        "83c44c" (* add esp,0x4c *)
        "c3" (* ret *)
        "0f1f00" (* nop dword [eax] *)
        "2c1040003210400038104000" (* 0x401054: the cases *)
        String.replicate 16 "cc" (* int3 *)
        "b801000000c3" ] (* 0x401070: mov eax,1; ret *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<bool>(true, Seq.contains 0x401070UL fns.Addresses)

  [<TestMethod>]
  member _.``A function past a jump through a pointer starts there``() =
    (* As the functions of BFD call the methods of their target as their tail,
       the function at 0x401020 jumps through a pointer that it reads off its
       argument, which no jump table of MSVC does, as it reads its entry by a
       scaled index, so the jump reaches none of the code past it. *)
    let fns =
      [ "8b442404" (* 0x401020: mov eax,[esp+4] *)
        "8b4004" (* mov eax,[eax+4] *)
        "ffe0" (* jmp eax *)
        String.replicate 7 "cc" (* int3 *)
        "b801000000c3" ] (* 0x401030: mov eax,1; ret *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<bool>(true, Seq.contains 0x401030UL fns.Addresses)

  [<TestMethod>]
  member _.``A jump to an address that its code computes may reach on``() =
    (* The function at 0x401020 jumps to where its argument tells, off an
       address of its own, which reads no pointer to a function, so that the
       jump may yet reach the code past it, which starts no function. *)
    let fns =
      [ "8b442404" (* 0x401020: mov eax,[esp+4] *)
        "0500104000" (* add eax,0x401000 *)
        "ffe0" (* jmp eax *)
        String.replicate 5 "cc" (* int3 *)
        "b801000000c3" ] (* 0x401030: mov eax,1; ret *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<bool>(false, Seq.contains 0x401030UL fns.Addresses)

  [<TestMethod>]
  member _.``A jump below its function to padded code calls one``() =
    (* As mainCRTStartup of MSVC jumps to __scrt_common_main_seh, which lies
       below it, the function at 0x401040 jumps to the code at 0x401030, past
       the int3 that pads the function before it, which nothing calls, with
       the stack pointer where it entered, so it calls the code there as its
       tail. *)
    let fns =
      [ "e81b000000" (* 0x401020: call 0x401040 *)
        "c3" (* ret *)
        String.replicate 10 "cc" (* int3 *)
        "33c0c3" (* 0x401030: xor eax,eax; ret *)
        String.replicate 13 "cc" (* int3 *)
        "8b4c2404" (* 0x401040: mov ecx,[esp+4] *)
        "ebea" ] (* jmp 0x401030 *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<bool>(true, Seq.contains 0x401030UL fns.Addresses)

  [<TestMethod>]
  member _.``A function past a jump that REX.W marks starts there``() =
    (* MSVC marks an indirect jump that calls a function as its tail with a
       REX.W, which no jump to a case of a switch carries, so the jump at
       0x140001683 leaves its function, though nothing tells where to, and a
       function that nothing calls starts past it. *)
    let bytes =
      [ "488bc1" (* 0x140001680: mov rax,rcx *)
        "48ffe0" (* rex.W jmp rax *)
        String.replicate 10 "cc" (* int3 *)
        "b801000000c3" ] (* 0x140001690: mov eax,1; ret *)
      |> withLeafCode <| readZippedPE "pe_x64"
    let fns = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64")).Functions
    Assert.AreEqual<bool>(true, Seq.contains 0x140001690UL fns.Addresses)

  [<TestMethod>]
  member _.``An x64 function whose first instruction heads a loop starts``() =
    (* MSVC starts the function at 0x140001690, which nothing calls, with
       xchg ax,ax, as its first instruction heads a loop, so that a hot patch,
       which writes over the first two bytes of a function, leaves the loop
       alone. *)
    let bytes =
      [ "33c0c3" (* 0x140001680: xor eax,eax; ret *)
        String.replicate 13 "cc" (* int3 *)
        "6690" (* 0x140001690: xchg ax,ax *)
        "ffc9" (* 0x140001692: dec ecx *)
        "75fc" (* jne 0x140001692 *)
        "c3" ] (* ret *)
      |> withLeafCode <| readZippedPE "pe_x64"
    let fns = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64")).Functions
    Assert.AreEqual<bool>(true, Seq.contains 0x140001690UL fns.Addresses)

  [<TestMethod>]
  member _.``A function right where a frame ends starts there``() =
    (* The frame of the function at 0x140001660 ends right past its ret, at
       0x14000167b, where leaf code that nothing calls starts with no padding
       before it, as MSVC lays code that it does not align. *)
    let fns =
      [ "33c0c3" ] (* 0x14000167b: xor eax,eax; ret *)
      |> recoverWith "pe_x64" "x64" 0xa7b
    Assert.AreEqual<bool>(true, Seq.contains 0x14000167bUL fns.Addresses)

  [<TestMethod>]
  member _.``A jump from a frame to leaf code is a tail call``() =
    (* The function at 0x140001660 tears its frame down and jumps to the leaf
       code at 0x140001690, which nothing calls and no frame covers, so the
       jump leaves the code that its frame covers for another function. *)
    let bytes = withLeafCode [ "33c0c3" ] (readZippedPE "pe_x64")
    [ "4883c428" (* 0x140001672: add rsp,0x28 *)
      "e915000000" ] (* jmp 0x140001690 *)
    |> String.concat ""
    |> ByteArray.ofHexString
    |> fun code -> code.CopyTo(bytes, 0xa72)
    let fns = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64")).Functions
    let kinds = edgeKindsFrom fns[0x140001660UL] 0x140001676UL
    Assert.AreEqual<bool>(true, Array.contains TailCallEdge kinds)

  [<TestMethod>]
  member _.``A jump to an import thunk calls the import through it``() =
    (* As a function of coreutils sync jumps to the thunk of an import that
       nothing calls, the function at 0x401040 jumps to the thunk at 0x401030,
       which jumps through the slot of IsProcessorFeaturePresent. The linker
       makes the thunk, which starts no function of the image. *)
    let fns =
      [ "e81b000000" (* 0x401020: call 0x401040 *)
        "c3" (* ret *)
        String.replicate 10 "cc" (* int3 *)
        "ff251c204000" (* 0x401030: jmp [IsProcessorFeaturePresent] *)
        String.replicate 10 "cc" (* int3 *)
        "8b4c2404" (* 0x401040: mov ecx,[esp+4] *)
        "ebea" ] (* jmp 0x401030 *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<bool>(false, Seq.contains 0x401030UL fns.Addresses)

  [<TestMethod>]
  member _.``Code that passes an import an argument is a function``() =
    (* As xzalloc of gnulib passes calloc its second argument before it calls
       calloc as its tail, the code at 0x401030 that the function at 0x401040
       jumps to sets ecx before it jumps through the slot of an import, which
       no thunk of a linker does, so the jump calls a function there. *)
    let fns =
      [ "e81b000000" (* 0x401020: call 0x401040 *)
        "c3" (* ret *)
        String.replicate 10 "cc" (* int3 *)
        "b917000000" (* 0x401030: mov ecx,0x17 *)
        "ff251c204000" (* jmp [IsProcessorFeaturePresent] *)
        String.replicate 5 "cc" (* int3 *)
        "8b4c2404" (* 0x401040: mov ecx,[esp+4] *)
        "ebea" ] (* jmp 0x401030 *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<bool>(true, Seq.contains 0x401030UL fns.Addresses)

  [<TestMethod>]
  member _.``A jcc from leaf code to a function is a tail call``() =
    (* An x64 leaf function leaves RSP where its caller put it, so a jne from
       one to the entry of another returns through the other. *)
    let bytes = readZippedPE "pe_x64" |> withCondTailCall
    let fns = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64")).Functions
    let kinds = edgeKindsFrom fns[0x140001680UL] 0x140001682UL
    Assert.AreEqual<bool>(true, Array.contains TailCallEdge kinds)

  [<TestMethod>]
  member _.``A jcc from leaf code to code below it may be a tail call``() =
    (* As write_reloc of BFD jumps to bfd_putb24 on a condition, the leaf
       function at 0x140001680 jumps on a condition to the leaf code at
       0x14000167b, which lies below it, right past the ret of the function
       before it, and which nothing else reaches. *)
    let bytes =
      [ "85c9" (* 0x140001680: test ecx,ecx *)
        "74f7" (* je 0x14000167b *)
        "33c0c3" ] (* xor eax,eax; ret *)
      |> withLeafCode <| readZippedPE "pe_x64"
    (ByteArray.ofHexString "b001c3").CopyTo(bytes, 0xa7b) (* mov al,1; ret *)
    let fns = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64")).Functions
    Assert.AreEqual<bool>(true, Seq.contains 0x14000167bUL fns.Addresses)

  [<TestMethod>]
  member _.``An x86 jcc to a function with the stack as entered is a call``() =
    (* As get_openbsd_elfcore_note_type of readelf does get_note_type, the
       function at 0x401030 jumps on a condition to the entry of the one at
       0x401020, with the stack pointer where it entered, which no frame of an
       x86 image tells, so that the jump calls the other as its tail. *)
    let fns =
      [ "8bc1" (* 0x401020: mov eax,ecx *)
        "85c9" (* test ecx,ecx *)
        "7406" (* je 0x40102c *)
        "49" (* dec ecx *)
        "e804000000" (* call 0x401030 *)
        "c3" (* 0x40102c: ret *)
        "cccccc" (* int3 *)
        "8b442404" (* 0x401030: mov eax,[esp+4] *)
        "85c0" (* test eax,eax *)
        "75e8" (* jne 0x401020 *)
        "c3" ] (* ret *)
      |> recoverWith "pe_x86" "x86" 0x420
    let kinds = edgeKindsFrom fns[0x401030UL] 0x401036UL
    Assert.AreEqual<bool>(true, Array.contains TailCallEdge kinds)

  [<TestMethod>]
  member _.``A jump to a function found later calls it as its tail``() =
    (* The function at 0x401020 jumps to the code at 0x401029, which only the
       function at 0x401030 calls, and the identification finds that one only
       past the code of the first. *)
    let fns =
      [ "85c9" (* 0x401020: test ecx,ecx *)
        "7502" (* jne 0x401026 *)
        "eb03" (* 0x401024: jmp 0x401029 *)
        "33c0" (* 0x401026: xor eax,eax *)
        "c3" (* ret *)
        "8d4101" (* 0x401029: lea eax,[ecx+1] *)
        "c3" (* ret *)
        "cccccc" (* int3 *)
        "e8f4ffffff" (* 0x401030: call 0x401029 *)
        "40" (* inc eax *)
        "c3" ] (* ret *)
      |> recoverWith "pe_x86" "x86" 0x420
    let kinds = edgeKindsFrom fns[0x401020UL] 0x401024UL
    Assert.AreEqual<bool>(true, Array.contains TailCallEdge kinds)

  [<TestMethod>]
  member _.``A function found later within another ends the other there``() =
    (* The function at 0x401020 branches on a condition to the code at
       0x401027, which only the function at 0x401030 calls, and the
       identification finds that one only past the code of the first, which
       has taken the code for its own by then. The first ends where the
       function at 0x401027 starts, as it would, had the call come first. *)
    let fns =
      [ "85c9" (* 0x401020: test ecx,ecx *)
        "7503" (* jne 0x401027 *)
        "33c0" (* xor eax,eax *)
        "c3" (* ret *)
        "8d4101" (* 0x401027: lea eax,[ecx+1] *)
        "c3" (* ret *)
        "cccccccccc" (* int3 *)
        "e8f2ffffff" (* 0x401030: call 0x401027 *)
        "40" (* inc eax *)
        "c3" ] (* ret *)
      |> recoverWith "pe_x86" "x86" 0x420
    let starts =
      fns[0x401020UL].CFG.Vertices
      |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)
      |> Array.map _.VData.Internals.PPoint.Address
    Assert.AreEqual<bool>(true, Seq.contains 0x401027UL fns.Addresses)
    Assert.AreEqual<bool>(false, Array.contains 0x401027UL starts)

  [<TestMethod>]
  member _.``A jump over a function found later is a tail call``() =
    (* As __security_check_cookie of MSVC jumps to __report_gsfailure past
       __raise_securityfailure, the function at 0x401020 jumps to the code at
       0x40102d past the function at 0x40102a, which only that code calls,
       with the stack pointer where it entered, so it calls the code there as
       its tail. *)
    let fns =
      [ "85c9" (* 0x401020: test ecx,ecx *)
        "7501" (* jne 0x401025 *)
        "c3" (* ret *)
        "e903000000" (* 0x401025: jmp 0x40102d *)
        "33c0" (* 0x40102a: xor eax,eax *)
        "c3" (* ret *)
        "55" (* 0x40102d: push ebp *)
        "8bec" (* mov ebp,esp *)
        "e8f5ffffff" (* call 0x40102a *)
        "5d" (* pop ebp *)
        "c3" ] (* ret *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<bool>(true, Seq.contains 0x40102dUL fns.Addresses)

  [<TestMethod>]
  member _.``A table past a function found later is the callee's``() =
    (* As parse_datetime2 of gnulib jumps to parse_datetime_body, the function
       at 0x401020 jumps over the function at 0x401030 to the code at
       0x401040 with the stack pointer where it entered, so it calls the code
       there as its tail, switch and all, though the code calls the function
       at 0x401030 past a call to the one at 0x401090. The function there
       recovers the table of the switch. *)
    let fns =
      [ "e91b000000" (* 0x401020: jmp 0x401040 *)
        String.replicate 11 "cc" (* int3 *)
        "33c0c3" (* 0x401030: xor eax,eax; ret *)
        String.replicate 13 "cc" (* int3 *)
        "83f902" (* 0x401040: cmp ecx,2 *)
        "7707" (* ja 0x40104c *)
        "ff248d74104000" (* jmp [ecx*4+0x401074] *)
        "85d2" (* 0x40104c: test edx,edx *)
        "7406" (* je 0x401056 *)
        "b801000000c3" (* mov eax,1; ret *)
        "e835000000" (* 0x401056: call 0x401090 *)
        "e8d0ffffff" (* call 0x401030 *)
        "33c0c3" (* xor eax,eax; ret *)
        "b80a000000c3" (* 0x401063: mov eax,10; ret *)
        "b80b000000c3" (* 0x401069: mov eax,11; ret *)
        "8d410ac3" (* 0x40106f: lea eax,[ecx+10]; ret *)
        "90" (* nop *)
        "63104000691040006f104000" (* 0x401074: the cases *)
        String.replicate 16 "cc" (* int3 *)
        "33c0c3" ] (* 0x401090: xor eax,eax; ret *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<int>(1, fns[0x401040UL].JumpTables.Length)

  [<TestMethod>]
  member _.``A jcc past a function to padded code may be a tail call``() =
    (* As md_assemble of GAS jumps to a function far past it on a condition,
       the function at 0x401020 jumps on a condition past the function at
       0x401030 to the code at 0x401040, right past the int3 that pads the
       function before it, which starts a function as the identification
       tells, though the jump makes a fragment there first. *)
    let fns =
      [ "e80b000000" (* 0x401020: call 0x401030 *)
        "85c0" (* test eax,eax *)
        "7517" (* jne 0x401040 *)
        "c3" (* ret *)
        "cccccccccccc" (* int3 *)
        "8bc1" (* 0x401030: mov eax,ecx *)
        "c3" (* ret *)
        String.replicate 13 "cc" (* int3 *)
        "33c0" (* 0x401040: xor eax,eax *)
        "c3" ] (* ret *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<bool>(true, Seq.contains 0x401040UL fns.Addresses)

  [<TestMethod>]
  member _.``A near jump past nothing but int3 is a tail call``() =
    (* As coff_find_nearest_line of BFD does, the function at 0x401020 ends
       with a near jump past its padding to the code at 0x401030, which only
       the linker makes, as a compiler takes the short form for a jump that
       goes as near within its function. *)
    let fns =
      [ "85c9" (* 0x401020: test ecx,ecx *)
        "7401" (* je 0x401025 *)
        "49" (* dec ecx *)
        "e906000000" (* 0x401025: jmp 0x401030 *)
        "cccccccccccc" (* int3 *)
        "8bc1" (* 0x401030: mov eax,ecx *)
        "c3" ] (* ret *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<bool>(true, Seq.contains 0x401030UL fns.Addresses)

  [<TestMethod>]
  member _.``A call to a fail-fast routine of the CRT never returns``() =
    (* As __scrt_fastfail of the CRT of MSVC does, the routine at 0x401028
       issues __fastfail by int 0x29 when IsProcessorFeaturePresent tells that
       the system has it, and returns otherwise, although MSVC declares it to
       return never, so that the function at 0x401020 never returns either. *)
    let fns =
      [ "e803000000" (* 0x401020: call 0x401028 *)
        "33c0c3" (* xor eax,eax; ret *)
        "6a17" (* 0x401028: push 0x17 *)
        "ff151c204000" (* call [IsProcessorFeaturePresent] *)
        "85c0" (* test eax,eax *)
        "7406" (* je 0x40103a *)
        "8b4c2404" (* mov ecx,[esp+4] *)
        "cd29" (* int 0x29 *)
        "c3" ] (* 0x40103a: ret *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<NonReturningStatus>(NoRet, fns[0x401020UL].NoRet)

  [<TestMethod>]
  member _.``Code right past the jump table of a function starts one``() =
    (* As MSVC does, the function at 0x401020 keeps the table of its switch
       past its cases and a nop that aligns the table, and a function that
       nothing calls follows right past the table, with no padding. *)
    let fns =
      [ "83f902" (* 0x401020: cmp ecx,2 *)
        "7713" (* ja 0x401038 *)
        "ff248d40104000" (* jmp [ecx*4+0x401040] *)
        "b80a000000c3" (* 0x40102c: mov eax,10; ret *)
        "b80b000000c3" (* 0x401032: mov eax,11; ret *)
        "8d410ac3" (* 0x401038: lea eax,[ecx+10]; ret *)
        "0f1f4000" (* nop dword [eax] *)
        "2c1040003210400038104000" (* 0x401040: the cases *)
        "b801000000c3" ] (* 0x40104c: mov eax,1; ret *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<bool>(true, Seq.contains 0x40104cUL fns.Addresses)

  [<TestMethod>]
  member _.``Code right past an unaligned jump table starts a function``() =
    (* As MSVC does when it builds for size, the function at 0x401020 keeps
       the table of its switch right past its cases, with no nop to align it,
       and a function that nothing calls follows right past the table, at no
       word boundary either. *)
    let fns =
      [ "83f902" (* 0x401020: cmp ecx,2 *)
        "7713" (* ja 0x401038 *)
        "ff248d3d104000" (* jmp [ecx*4+0x40103d] *)
        "b80a000000c3" (* 0x40102c: mov eax,10; ret *)
        "b80b000000c3" (* 0x401032: mov eax,11; ret *)
        "8d44090ac3" (* 0x401038: lea eax,[ecx+ecx+10]; ret *)
        "2c1040003210400038104000" (* 0x40103d: the cases *)
        "b801000000c3" ] (* 0x401049: mov eax,1; ret *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<bool>(true, Seq.contains 0x401049UL fns.Addresses)

  [<TestMethod>]
  member _.``The table that indexes a jump table starts no function``() =
    (* As MSVC does, the switch of the function at 0x401020 picks its case by
       a byte of a table that it keeps right past the table of its cases. *)
    let fns =
      [ "83f91f" (* 0x401020: cmp ecx,31 *)
        "771a" (* ja 0x40103f *)
        "0fb68150104000" (* movzx eax,byte [ecx+0x401050] *)
        "ff248544104000" (* jmp [eax*4+0x401044] *)
        "b80a000000c3" (* 0x401033: mov eax,10; ret *)
        "b80b000000c3" (* 0x401039: mov eax,11; ret *)
        "8d44090ac3" (* 0x40103f: lea eax,[ecx+ecx+10]; ret *)
        "33104000391040003f104000" (* 0x401044: the cases *)
        "0001" + String.replicate 30 "02" (* 0x401050: the case of ECX *)
        String.replicate 16 "cc" ] (* int3 up to the next function *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<bool>(false, Seq.contains 0x401050UL fns.Addresses)

  [<TestMethod>]
  member _.``Code past the table that indexes a jump table starts one``() =
    (* As MSVC does, the function at 0x401020 keeps the bytes that pick the
       entry of its jump table right past the table, and int3 pads them up to
       a function that nothing calls. *)
    let fns =
      [ "83f91b" (* 0x401020: cmp ecx,27 *)
        "771a" (* ja 0x40103f *)
        "0fb68150104000" (* movzx eax,byte [ecx+0x401050] *)
        "ff248544104000" (* jmp [eax*4+0x401044] *)
        "b80a000000c3" (* 0x401033: mov eax,10; ret *)
        "b80b000000c3" (* 0x401039: mov eax,11; ret *)
        "8d44090ac3" (* 0x40103f: lea eax,[ecx+ecx+10]; ret *)
        "33104000391040003f104000" (* 0x401044: the cases *)
        "0001" + String.replicate 26 "02" (* 0x401050: the case of ECX *)
        "cccccccc" (* int3 *)
        "b801000000c3" ] (* 0x401070: mov eax,1; ret *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<bool>(true, Seq.contains 0x401070UL fns.Addresses)

  [<TestMethod>]
  member _.``A jump table goes on past its empty entries``() =
    (* The switch of the function at 0x401020 checks no range, as MSVC builds
       one whose index never leaves its table, and the entries of the cases
       that it never takes hold nothing. *)
    let fns =
      [ "8b442404" (* 0x401020: mov eax,[esp+4] *)
        "ff248540104000" (* jmp [eax*4+0x401040] *)
        "b80a000000c3" (* 0x40102b: mov eax,10; ret *)
        "b80b000000c3" (* 0x401031: mov eax,11; ret *)
        "b80c000000c3" (* 0x401037: mov eax,12; ret *)
        "0f1f00" (* nop dword [eax] *)
        "2b10400031104000" (* 0x401040: the cases *)
        "0000000000000000" (* the empty entries *)
        "37104000" (* the last case *)
        String.replicate 12 "cc" (* int3 *)
        "b801000000c3" ] (* 0x401060: mov eax,1; ret *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<int>(5, fns[0x401020UL].JumpTables[0].NumEntries)

  [<TestMethod>]
  member _.``The bytes indexing a table pick only its own entries``() =
    (* The bytes that pick the entry of the first table of the function at
       0x401020 pick one of two, so the nop that aligns the second table past
       them starts with no such byte, even though 0x0f picks one of the
       sixteen entries of the second. *)
    let fns =
      [ "83f902" (* 0x401020: cmp ecx,2 *)
        "7720" (* ja 0x401045 *)
        "0fb68154104000" (* movzx eax,byte [ecx+0x401054] *)
        "ff24854c104000" (* jmp [eax*4+0x40104c] *)
        "83fa0f" (* 0x401033: cmp edx,15 *)
        "7707" (* ja 0x40103f *)
        "ff24955c104000" (* jmp [edx*4+0x40105c] *)
        "b80a000000c3" (* 0x40103f: mov eax,10; ret *)
        "b80b000000c3" (* 0x401045: mov eax,11; ret *)
        "90" (* nop *)
        "3310400045104000" (* 0x40104c: the cases of ECX *)
        "000101" (* 0x401054: the case of ECX *)
        "0f1f440000" (* nop dword [eax+eax] *)
        String.replicate 16 "3f104000" (* 0x40105c: the cases of EDX *)
        "cccccccc" (* int3 *)
        "b801000000c3" ] (* 0x4010a0: mov eax,1; ret *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<bool>(true, Seq.contains 0x4010a0UL fns.Addresses)

  [<TestMethod>]
  member _.``The bytes indexing a table end where another starts``() =
    (* The bytes that pick the entry of the first table of the function at
       0x401480 end where its second table starts, whose first byte picks one
       of the three entries of the first too. *)
    let fns =
      [ "83f903" (* 0x401480: cmp ecx,3 *)
        "770e" (* ja 0x401493 *)
        "0fb68114154000" (* movzx eax,byte [ecx+0x401514] *)
        "ff248508154000" (* jmp [eax*4+0x401508] *)
        "b80b000000c3" (* 0x401493: mov eax,11; ret *)
        "83fa01" (* 0x401499: cmp edx,1 *)
        "77f5" (* ja 0x401493 *)
        "ff249518154000" (* jmp [edx*4+0x401518] *)
        String.replicate 0x5b "90" (* 0x4014a5: nop up to 0x401500 *)
        "b80a000000c3" (* 0x401500: mov eax,10; ret *)
        "6690" (* nop *)
        "9314400099144000a5144000" (* 0x401508: the cases of ECX *)
        "01020000" (* 0x401514: the case of ECX *)
        "00154000a5144000" (* 0x401518: the cases of EDX *)
        "cccccccc" (* int3 *)
        "b801000000c3" ] (* 0x401524: mov eax,1; ret *)
      |> recoverWith "pe_x86" "x86" 0x880
    Assert.AreEqual<bool>(true, Seq.contains 0x401524UL fns.Addresses)

  [<TestMethod>]
  member _.``The bytes indexing a table end at the nop aligning another``() =
    (* The bytes that pick the entry of the first table of the function at
       0x401020 end where the nop that aligns its second table starts, whose
       first byte, 0x0f, picks one of the sixteen entries of the first too. *)
    let fns =
      [ "83f910" (* 0x401020: cmp ecx,16 *)
        "7720" (* ja 0x401045 *)
        "0fb6818c104000" (* movzx eax,byte [ecx+0x40108c] *)
        "ff24854c104000" (* jmp [eax*4+0x40104c] *)
        "83fa01" (* 0x401033: cmp edx,1 *)
        "770d" (* ja 0x401045 *)
        "ff2495a0104000" (* jmp [edx*4+0x4010a0] *)
        "b80a000000c3" (* 0x40103f: mov eax,10; ret *)
        "b80b000000c3" (* 0x401045: mov eax,11; ret *)
        "90" (* nop *)
        "33104000" (* 0x40104c: the cases of ECX *)
        String.replicate 15 "3f104000"
        "000102030405060708090a0b0c0d0e0f01" (* 0x40108c: the case of ECX *)
        "0f1f00" (* nop dword [eax] *)
        "3f10400045104000" (* 0x4010a0: the cases of EDX *)
        String.replicate 8 "cc" (* int3 *)
        "b801000000c3" ] (* 0x4010b0: mov eax,1; ret *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<bool>(true, Seq.contains 0x4010b0UL fns.Addresses)

  [<TestMethod>]
  member _.``Bytes indexing a table for biased cases start no function``() =
    (* The cases of the switch of the function at 0x401020 start at five, and
       its movzx takes them out of the displacement, which then holds no
       address of the bytes that pick the entry of its table. *)
    let fns =
      [ "8d41fb" (* 0x401020: lea eax,[ecx-5] *)
        "83f802" (* cmp eax,2 *)
        "7714" (* ja 0x40103c *)
        "0fb68147104000" (* movzx eax,byte [ecx+0x401047] *)
        "ff248544104000" (* jmp [eax*4+0x401044] *)
        "b80a000000c3" (* 0x401036: mov eax,10; ret *)
        "b80b000000c3" (* 0x40103c: mov eax,11; ret *)
        "6690" (* nop *)
        "361040003c104000" (* 0x401044: the cases *)
        "000100" (* 0x40104c: the case of ECX *)
        "cc" (* int3 *)
        "b801000000c3" ] (* 0x401050: mov eax,1; ret *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<bool>(false, Seq.contains 0x40104cUL fns.Addresses)

  [<TestMethod>]
  member _.``A table whose first byte reads as padding is a table``() =
    (* The table of the switch of the function at 0x401020 lies right past
       its code, and its first entry, 0x401090, starts with 0x90, a nop. *)
    let fns =
      [ "83f902" (* 0x401020: cmp ecx,2 *)
        "776b" (* ja 0x401090 *)
        "ff248d94104000" (* jmp [ecx*4+0x401094] *)
        String.replicate 0x64 "90" (* 0x40102c: nop up to 0x401090 *)
        "8d410ac3" (* 0x401090: lea eax,[ecx+10]; ret *)
        "901040002c10400090104000" (* 0x401094: the cases *)
        "b801000000c3" ] (* 0x4010a0: mov eax,1; ret *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<bool>(true, Seq.contains 0x4010a0UL fns.Addresses)

  [<TestMethod>]
  member _.``The bytes that index a jump table are no code of a gap``() =
    (* The function at 0x401020 keeps the bytes that pick the entry of its
       jump table right past the table, and int3 pads them. *)
    let fns =
      [ "83f91b" (* 0x401020: cmp ecx,27 *)
        "771a" (* ja 0x40103f *)
        "0fb68150104000" (* movzx eax,byte [ecx+0x401050] *)
        "ff248544104000" (* jmp [eax*4+0x401044] *)
        "b80a000000c3" (* 0x401033: mov eax,10; ret *)
        "b80b000000c3" (* 0x401039: mov eax,11; ret *)
        "8d44090ac3" (* 0x40103f: lea eax,[ecx+ecx+10]; ret *)
        "33104000391040003f104000" (* 0x401044: the cases *)
        "0001" + String.replicate 26 "02" (* 0x401050: the case of ECX *)
        "cccccccc" (* int3 *)
        "b801000000c3" ] (* 0x401070: mov eax,1; ret *)
      |> recoverWith "pe_x86" "x86" 0x420
    let blocks =
      fns[0x401020UL].CFG.Vertices
      |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)
      |> Array.map (fun v -> v.VData.Internals.BlockAddress)
    Assert.AreEqual<bool>(true, Array.forall (fun a -> a < 0x401044UL) blocks)

  [<TestMethod>]
  member _.``Data that a function reads right past its code starts none``() =
    (* The function at 0x401020 has no jump table, and reads a word that it
       keeps right past its code. *)
    let fns =
      [ "8b0527104000" (* 0x401020: mov eax,[0x401027] *)
        "c3" (* ret *)
        "01000000" (* 0x401027: the word *)
        String.replicate 5 "cc" ] (* int3 *)
      |> recoverWith "pe_x86" "x86" 0x420
    Assert.AreEqual<bool>(false, Seq.contains 0x401027UL fns.Addresses)

  [<TestMethod>]
  member _.``The table that indexes a jump table of x64 starts no function``() =
    (* x64 code of MSVC reads the tables of a switch by their offsets from the
       image base, here in leaf code. *)
    let bytes =
      [ "83f90f" (* 0x140001680: cmp ecx,15 *)
        "7727" (* ja 0x1400016ac *)
        "488d1574e9ffff" (* lea rdx,[rip-0x168c], the image base *)
        "0fb6840ac0160000" (* movzx eax,byte [rdx+rcx+0x16c0] *)
        "8b8482b4160000" (* mov eax,[rdx+rax*4+0x16b4] *)
        "4803c2" (* add rax,rdx *)
        "ffe0" (* jmp rax *)
        "b80a000000c3" (* 0x1400016a0: mov eax,10; ret *)
        "b80b000000c3" (* 0x1400016a6: mov eax,11; ret *)
        "8d44090ac3" (* 0x1400016ac: lea eax,[rcx+rcx+10]; ret *)
        "0f1f00" (* nop dword [rax] *)
        "a0160000a6160000ac160000" (* 0x1400016b4: the cases *)
        "0001" + String.replicate 14 "02" ] (* 0x1400016c0: case of ECX *)
      |> withLeafCode <| readZippedPE "pe_x64"
    let fns = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64")).Functions
    Assert.AreEqual<bool>(false, Seq.contains 0x1400016c0UL fns.Addresses)

  [<TestMethod>]
  member _.``An SEH handler of x86 code joins the function it guards``() =
    (* The code at 0x401100, which the entry jumps to, pushes the scope table
       at 0x4024b8 as it sets up its SEH frame, and its one __try block calls
       0x401350, which may raise an exception that the filter at 0x401283
       picks the block at 0x401298 for. Only the runtime reaches either, from
       each call of the block. *)
    let fns = recover "pe_x86" "x86"
    let filterEdges = edgeKindsTo fns 0x401283UL
    let handlerEdges = edgeKindsTo fns 0x401298UL
    CollectionAssert.AreEqual([| ExceptionFilterEdge |], filterEdges)
    CollectionAssert.AreEqual([| ExceptionFallThroughEdge |], handlerEdges)

  [<TestMethod>]
  member _.``A filter that an x86 scope table names starts no function``() =
    (* The code at 0x401100 sets up its SEH frame with the scope table at
       0x4024b8, which names the filter at 0x40112a and the __except block at
       0x401130 of its one __try block. A relocation writes each into the
       table, and the filter starts as cleanly as a function does, yet only
       the runtime calls it, with EBP pointing to the frame. *)
    let bytes = readZippedPE "pe_x86"
    [ "8365fc00" (* 0x401116: and dword [ebp-4],0 *)
      "e831020000" (* call 0x401350 *)
      "c745fcfeffffff" (* mov dword [ebp-4],-2 *)
      "8be5" (* mov esp,ebp *)
      "5d" (* pop ebp *)
      "c3" (* ret *)
      "b801000000" (* 0x40112a: mov eax,1 *)
      "c3" (* ret *)
      "8b65e8" (* 0x401130: mov esp,[ebp-0x18] *)
      "c745fcfeffffff" (* mov dword [ebp-4],-2 *)
      "8be5" (* mov esp,ebp *)
      "5d" (* pop ebp *)
      "c3" ] (* ret *)
    |> String.concat ""
    |> ByteArray.ofHexString
    |> fun code -> code.CopyTo(bytes, 0x516)
    (ByteArray.ofHexString "2a11400030114000").CopyTo(bytes, 0x16cc)
    let fns = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x86")).Functions
    Assert.AreEqual<bool>(false, Seq.contains 0x40112aUL fns.Addresses)

  [<TestMethod>]
  member _.``A __finally block of x86 code joins the function it guards``() =
    (* The runtime calls the __finally block at 0x401130 as it unwinds the
       frame past the call to 0x401350, and only the runtime calls it so. *)
    let bytes = withFinally (readZippedPE "pe_x86")
    let fns = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x86")).Functions
    let kinds = edgeKindsTo fns 0x401130UL
    CollectionAssert.AreEqual([| TerminationHandlerEdge |], kinds)

  [<TestMethod>]
  member _.``A call to a __finally block of x86 code starts no function``() =
    (* The function calls its own __finally block at 0x401130 as it leaves
       the __try block, as MSVC makes x86 code do. *)
    let bytes = withFinally (readZippedPE "pe_x86")
    let fns = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x86")).Functions
    Assert.AreEqual<bool>(false, Seq.contains 0x401130UL fns.Addresses)

  [<TestMethod>]
  member _.``A call into an x86 __finally block starts no function``() =
    (* The function at 0x401030 leaves its inner __try block by calling its
       __finally block at 0x401067, past the load of EAX at 0x401064 that the
       runtime enters the block by as it unwinds the frame. *)
    let fns = recover "pe_x86_seh" "x86"
    Assert.AreEqual<bool>(false, Seq.contains 0x401067UL fns.Addresses)

  [<TestMethod>]
  member _.``An x86 SEH handler guarding no call joins its function``() =
    (* The __try block of the function at 0x40109e only reads memory, which
       may fault, and the filter at 0x4010b8 picks the __except block at
       0x4010cb for the fault. *)
    let fns = recover "pe_x86_seh" "x86"
    let filterEdges = edgeKindsTo fns 0x4010b8UL
    let handlerEdges = edgeKindsTo fns 0x4010cbUL
    CollectionAssert.AreEqual([| ExceptionFilterEdge |], filterEdges)
    CollectionAssert.AreEqual([| ExceptionFallThroughEdge |], handlerEdges)

  [<TestMethod>]
  member _.``An x86 __finally block guarding no call joins its function``() =
    (* The __try block of the function at 0x4010eb only writes memory, which
       may fault, and the runtime calls the __finally block at 0x401123 as it
       unwinds the frame past the fault. *)
    let fns = recover "pe_x86_seh" "x86"
    let kinds = edgeKindsTo fns 0x401123UL
    CollectionAssert.AreEqual([| TerminationHandlerEdge |], kinds)

  [<TestMethod>]
  member _.``A call reads an x86 try level written from a register``() =
    (* The function at 0x401030 clears ECX, enters its outer __try block by
       writing ECX to [EBP-4] and its inner one by writing 1, then leaves the
       inner one by writing ECX again before it calls 0x401067. The call runs
       within the outer block alone, so the runtime may go to its filter at
       0x401072 and its __except block at 0x401085, but not to the __finally
       block of the inner one at 0x401064. *)
    let fns = recover "pe_x86_seh" "x86"
    let targets = exceptionTargetsOf fns[0x401030UL] 0x401056UL
    CollectionAssert.AreEqual([| 0x401072UL; 0x401085UL |], targets)
