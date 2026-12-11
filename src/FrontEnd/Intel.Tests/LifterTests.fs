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

namespace B2R2.FrontEnd.Intel.Tests

open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.BinIR
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.Intel

#if !EMULATION
[<TestClass>]
type LifterTests() =
  let test builder wordSize (expectedStmts: string[]) (bytes: byte[]) =
    let reader = BinReader.Init Endian.Little
    let parser = Parser(wordSize, reader) :> IInstructionParsable
    let ins = parser.Parse(bytes, 0UL)
    let actual = ins.Translate builder |> Array.map PrettyPrinter.ToString
    CollectionAssert.AreEqual(expectedStmts, actual)

  let testX86 (hex: string) expectedStmts =
    let isa = ISA(Architecture.Intel, WordSize.Bit32)
    let regFactory = RegisterFactory isa
    let stream = LowUIRStream()
    let builder = ILowUIRBuilder.Default(isa, regFactory, stream)
    ByteArray.ofHexString hex
    |> test builder WordSize.Bit32 expectedStmts

  let testX64 (hex: string) expectedStmts =
    let isa = ISA(Architecture.Intel, WordSize.Bit64)
    let regFactory = RegisterFactory isa
    let stream = LowUIRStream()
    let builder = ILowUIRBuilder.Default(isa, regFactory, stream)
    ByteArray.ofHexString hex
    |> test builder WordSize.Bit64 expectedStmts

  [<TestMethod>]
  member _.``[X86] ADD instruction lift Test (1)``() =
    testX86 "0500000100"
    <| [| "(5) {"
          "T_1:I32 := EAX"
          "T_2:I32 := (T_1:I32 + 0x10000:I32)"
          "EAX := T_2:I32"
          "T_3:I1 := (T_1:I32[31:31])"
          "T_4:I1 := (T_2:I32[31:31])"
          "CF := (T_2:I32 < T_1:I32)"
          "OF := ((T_3:I1 = 0x0:I1) & (T_3:I1 ^ T_4:I1))"
          "AF := ((((T_2:I32 ^ T_1:I32) ^ 0x10000:I32) & 0x10:I32) = 0x10:I32)"
          "SF := T_4:I1"
          "ZF := (T_2:I32 = 0x0:I32)"
          "T_5:I32 := (T_2:I32 ^ (T_2:I32 >> 0x4:I32))"
          "T_6:I32 := (T_5:I32 ^ (T_5:I32 >> 0x2:I32))"
          "PF := (~ ((T_6:I32 ^ (T_6:I32 >> 0x1:I32))[0:0]))"
          "} // 5" |]

  [<TestMethod>]
  member _.``[X64] ADD instruction lift Test (1)``() =
    testX64 "0500000100"
    <| [| "(5) {"
          "T_1:I32 := (RAX[31:0])"
          "T_2:I32 := (T_1:I32 + 0x10000:I32)"
          "RAX := zext:I64(T_2:I32)"
          "T_3:I1 := (T_1:I32[31:31])"
          "T_4:I1 := (T_2:I32[31:31])"
          "CF := (T_2:I32 < T_1:I32)"
          "OF := ((T_3:I1 = 0x0:I1) & (T_3:I1 ^ T_4:I1))"
          "AF := ((((T_2:I32 ^ T_1:I32) ^ 0x10000:I32) & 0x10:I32) = 0x10:I32)"
          "SF := T_4:I1"
          "ZF := (T_2:I32 = 0x0:I32)"
          "T_5:I32 := (T_2:I32 ^ (T_2:I32 >> 0x4:I32))"
          "T_6:I32 := (T_5:I32 ^ (T_5:I32 >> 0x2:I32))"
          "PF := (~ ((T_6:I32 ^ (T_6:I32 >> 0x1:I32))[0:0]))"
          "} // 5" |]

  [<TestMethod>]
  member _.``[X86] MOV instruction lift Test (1)``() =
    testX86 "C6456400"
    <| [| "(4) {"
          "[(EBP + 0x64:I32)] := 0x0:I8"
          "} // 4" |]

  [<TestMethod>]
  member _.``[X86] CMPSB instruction lift Test (1)``() =
    testX86 "A6"
    <| [| "(1) {"
          "T_1:I8 := [ESI]:I8"
          "T_2:I8 := [EDI]:I8"
          "T_3:I8 := (T_1:I8 - T_2:I8)"
          "ESI := ((DF) ? ((ESI - 0x1:I32)) : ((ESI + 0x1:I32)))"
          "EDI := ((DF) ? ((EDI - 0x1:I32)) : ((EDI + 0x1:I32)))"
          "CF := (T_1:I8 < T_2:I8)"
          "OF := (((T_1:I8 ^ T_2:I8) & (T_1:I8 ^ T_3:I8))[7:7])"
          "AF := ((((T_3:I8 ^ T_1:I8) ^ T_2:I8) & 0x10:I8) = 0x10:I8)"
          "SF := (T_3:I8[7:7])"
          "ZF := (T_3:I8 = 0x0:I8)"
          "T_4:I8 := (T_3:I8 ^ (T_3:I8 >> 0x4:I8))"
          "T_5:I8 := (T_4:I8 ^ (T_4:I8 >> 0x2:I8))"
          "PF := (~ ((T_5:I8 ^ (T_5:I8 >> 0x1:I8))[0:0]))"
          "} // 1" |]

  (* The sign bits of the four singles gather in the 64-bit halves of XMM0
     that hold them, and ECX takes the low half of the mask. *)
  [<TestMethod>]
  member _.``[X86] MOVMSKPS fits its mask in a 32-bit register (1)``() =
    testX86 "0F50C8" (* movmskps ecx, xmm0 *)
    <| [| "(3) {"
          "ECX := ((((((ZMM0B >> 0x3c:I64) & 0x8:I64) | "
          + "((ZMM0B >> 0x1d:I64) & 0x4:I64)) | "
          + "((ZMM0A >> 0x3e:I64) & 0x2:I64)) | "
          + "((ZMM0A >> 0x1f:I64) & 0x1:I64))[31:0])"
          "} // 3" |]

  [<TestMethod>]
  member _.``[X64] MOV instruction lift Test (1)``() =
    testX64 "488EC1"
    <| [| "(3) {"
          "ES := (RCX[15:0])"
          "} // 3" |]

  [<TestMethod>]
  member _.``[X64] PUSH instruction lift Test (1)``() =
    testX64 "664850"
    <| [| "(3) {"
          "RSP := (RSP - 0x8:I64)"
          "[RSP] := RAX"
          "} // 3" |]

  [<TestMethod>]
  member _.``[X64] RET instruction lift Test (1)``() =
    testX64 "CB"
    <| [| "(1) {"
          "!!UnsupportedInstruction"
          "} // 1" |]

  (* An operand-size prefix makes RET pop a 16-bit address, which the jump
     takes for one of the word size, while the stack pointer stays 64 bits. *)
  [<TestMethod>]
  member _.``[X64] RET with an operand-size prefix lift Test (1)``() =
    testX64 "66C20500"
    <| [| "(4) {"
          "T_1:I16 := [RSP]:I16"
          "RSP := (RSP + 0x2:I64)"
          "RSP := (RSP + 0x5:I64)"
          "ijmp zext:I64(T_1:I16)" |]

  (* Intel reserves four encodings so that they always fault, and what they
     mean is the fault: an emulator has to raise it, and an analysis reading
     one has reached code that never runs. Only UD2 used to say so; the other
     three fell through to the catch-all and came back as an instruction
     merely awaiting implementation. *)
  [<TestMethod>]
  member _.``[X64] UD1 instruction lift Test (1)``() =
    testX64 "0FB9C0"
    <| [| "(3) {"
          "!!UndefinedInstruction"
          "} // 3" |]

  [<TestMethod>]
  member _.``[X64] UD2 instruction lift Test (1)``() =
    testX64 "0F0B"
    <| [| "(2) {"
          "!!UndefinedInstruction"
          "} // 2" |]

  (* AMD TBM: the source joined to its increment, CF set by the carry out of
     that increment alone, which only a source of all ones makes. *)
  [<TestMethod>]
  member _.``[X64] BLCFILL instruction lift Test (1)``() =
    testX64 "8fe96801cb" (* blcfill edx, ebx *)
    <| [| "(5) {"
          "T_1:I32 := (RBX[31:0])"
          "T_2:I32 := (T_1:I32 & (T_1:I32 + 0x1:I32))"
          "SF := (T_2:I32[31:31])"
          "ZF := (T_2:I32 = 0x0:I32)"
          "CF := (T_1:I32 = 0xffffffff:I32)"
          "RDX := zext:I64(T_2:I32)"
          "OF := 0x0:I1"
          "AF := ?? (AF is undefined.)"
          "PF := ?? (PF is undefined.)"
          "} // 5" |]

  (* A decrement borrows only from zero, and a source in memory is loaded
     once however many times the operation reads it. *)
  [<TestMethod>]
  member _.``[X64] TZMSK instruction lift Test (1)``() =
    testX64 "8fe9f80123" (* tzmsk rax, qword ptr [rbx] *)
    <| [| "(5) {"
          "T_1:I64 := [RBX]:I64"
          "T_2:I64 := ((~ T_1:I64) & (T_1:I64 - 0x1:I64))"
          "SF := (T_2:I64[63:63])"
          "ZF := (T_2:I64 = 0x0:I64)"
          "CF := (T_1:I64 = 0x0:I64)"
          "RAX := T_2:I64"
          "OF := 0x0:I1"
          "AF := ?? (AF is undefined.)"
          "PF := ?? (PF is undefined.)"
          "} // 5" |]

  (* The immediate form of BEXTR goes through the same lifter as the VEX one,
     the control word now a constant. *)
  [<TestMethod>]
  member _.``[X64] BEXTR immediate form lift Test (1)``() =
    testX64 "8fea7810cb04080000" (* bextr ecx, ebx, 0x804 *)
    <| [| "(9) {"
          "T_3:I32 := 0x4:I32"
          "T_4:I32 := 0x8:I32"
          "T_2:I32 := (0xffffffff:I32 << T_4:I32)"
          "T_1:I32 := (RBX[31:0])"
          "T_1:I32 := ((T_1:I32 >> T_3:I32) & (~ T_2:I32))"
          "RCX := zext:I64(T_1:I32)"
          "ZF := ((RCX[31:0]) = 0x0:I32)"
          "CF := 0x0:I1"
          "OF := 0x0:I1"
          "AF := ?? (AF is undefined.)"
          "SF := ?? (SF is undefined.)"
          "PF := ?? (PF is undefined.)"
          "} // 9" |]

  (* Intel APX. A new data destination takes the whole register whatever the
     operand size, and EVEX.NF leaves every status flag as it was. Intel APX
     spec 355828, 3.1.2.3 and 3.1.2.4. *)
  [<TestMethod>]
  member _.``[X64] APX ADD with NF writes no flag (1)``() =
    testX64 "62f4741c01d3" (* {nf} add ecx, ebx, edx *)
    <| [| "(6) {"
          "T_1:I32 := (RBX[31:0])"
          "T_2:I32 := (RDX[31:0])"
          "T_3:I32 := T_1:I32"
          "T_4:I32 := T_2:I32"
          "T_5:I32 := (T_3:I32 + T_4:I32)"
          "T_1:I32 := T_5:I32"
          "RCX := zext:I64(T_1:I32)"
          "} // 6" |]

  [<TestMethod>]
  member _.``[X64] APX INC zeroes above a byte destination (1)``() =
    testX64 "62f47c1cfec3" (* {nf} inc al, bl *)
    <| [| "(6) {"
          "T_1:I8 := (RBX[7:0])"
          "T_2:I8 := T_1:I8"
          "T_3:I8 := 0x1:I8"
          "T_4:I8 := (T_2:I8 + T_3:I8)"
          "T_1:I8 := T_4:I8"
          "RAX := zext:I64(T_1:I8)"
          "} // 6" |]

  (* Where the source condition fails, the flags take the default value:
     here OF alone set, PF following CF, and AF clear. *)
  [<TestMethod>]
  member _.``[X64] APX CCMPB falls back to its default flags (1)``() =
    testX64 "62f4440239c8" (* ccmpb {dfv=of} eax, ecx *)
    <| [| "(6) {"
          "T_1:I32 := (RAX[31:0])"
          "T_2:I32 := (RCX[31:0])"
          "if CF then jmp Compare else jmp NotCompare"
          ":Compare"
          "T_3:I32 := T_1:I32"
          "T_4:I32 := T_2:I32"
          "T_5:I32 := (T_3:I32 - T_4:I32)"
          "CF := (T_3:I32 < T_4:I32)"
          "OF := (((T_3:I32 ^ T_4:I32) & (T_3:I32 ^ T_5:I32))[31:31])"
          "AF := ((((T_5:I32 ^ T_3:I32) ^ T_4:I32) & 0x10:I32) = 0x10:I32)"
          "SF := (T_5:I32[31:31])"
          "ZF := (T_5:I32 = 0x0:I32)"
          "T_6:I32 := (T_5:I32 ^ (T_5:I32 >> 0x4:I32))"
          "T_7:I32 := (T_6:I32 ^ (T_6:I32 >> 0x2:I32))"
          "PF := (~ ((T_7:I32 ^ (T_7:I32 >> 0x1:I32))[0:0]))"
          "jmp CompareEnd"
          ":NotCompare"
          "OF := 0x1:I1"
          "SF := 0x0:I1"
          "ZF := 0x0:I1"
          "CF := 0x0:I1"
          "PF := 0x0:I1"
          "AF := 0x0:I1"
          ":CompareEnd"
          "} // 6" |]

  (* CFCMOVcc touches its memory operand only where the condition holds, so
     a fault the access would raise is suppressed otherwise. *)
  [<TestMethod>]
  member _.``[X64] APX CFCMOVB loads only when it moves (1)``() =
    testX64 "62f47c084203" (* cfcmovb eax, dword ptr [rbx] *)
    <| [| "(6) {"
          "T_1:I32 := 0x0:I32"
          "if CF then jmp Move else jmp MoveEnd"
          ":Move"
          "T_1:I32 := [RBX]:I32"
          ":MoveEnd"
          "RAX := zext:I64(T_1:I32)"
          "} // 6" |]

  [<TestMethod>]
  member _.``[X64] APX CFCMOVB stores only when it moves (1)``() =
    testX64 "62f47c0c4203" (* cfcmovb dword ptr [rbx], eax *)
    <| [| "(6) {"
          "if CF then jmp Store else jmp StoreEnd"
          ":Store"
          "[RBX] := (RAX[31:0])"
          ":StoreEnd"
          "} // 6" |]

  [<TestMethod>]
  member _.``[X64] APX CFCMOVB keeps its first source otherwise (1)``() =
    testX64 "62f46c1c42c1" (* cfcmovb edx, eax, ecx *)
    <| [| "(6) {"
          "T_1:I32 := (RAX[31:0])"
          "if CF then jmp Move else jmp MoveEnd"
          ":Move"
          "T_1:I32 := (RCX[31:0])"
          ":MoveEnd"
          "RDX := zext:I64(T_1:I32)"
          "} // 6" |]

  [<TestMethod>]
  member _.``[X64] APX CMOVB picks between its two sources (1)``() =
    testX64 "62f4741842c3" (* cmovb ecx, eax, ebx *)
    <| [| "(6) {"
          "RCX := zext:I64(((CF) ? ((RBX[31:0])) : ((RAX[31:0]))))"
          "} // 6" |]

  [<TestMethod>]
  member _.``[X64] APX SETZUB writes the whole register (1)``() =
    testX64 "62f47f1842c0" (* setzub al *)
    <| [| "(6) {"
          "RAX := zext:I64(CF)"
          "} // 6" |]

  [<TestMethod>]
  member _.``[X64] APX IMULZU zeroes above a word destination (1)``() =
    testX64 "62f47d186bc105" (* imulzu ax, cx, 0x5 *)
    <| [| "(7) {"
          "T_1:I32 := (sext:I32((RCX[15:0])) * 0x5:I32)"
          "RAX := zext:I64((T_1:I32[15:0]))"
          "CF := (sext:I32((RAX[15:0])) != T_1:I32)"
          "OF := (sext:I32((RAX[15:0])) != T_1:I32)"
          "SF := ?? (SF is undefined.)"
          "ZF := ?? (ZF is undefined.)"
          "AF := ?? (AF is undefined.)"
          "PF := ?? (PF is undefined.)"
          "} // 7" |]

  [<TestMethod>]
  member _.``[X64] APX POP2 pops its first operand first (1)``() =
    testX64 "62fc7c108fc1" (* pop2 r16, r17 *)
    <| [| "(6) {"
          "R16 := [RSP]:I64"
          "RSP := (RSP + 0x8:I64)"
          "R17 := [RSP]:I64"
          "RSP := (RSP + 0x8:I64)"
          "} // 6" |]

  [<TestMethod>]
  member _.``[X64] APX PUSH2P pushes its first operand first (1)``() =
    testX64 "62f4fc18fff3" (* push2p rax, rbx *)
    <| [| "(6) {"
          "RSP := (RSP - 0x8:I64)"
          "[RSP] := RAX"
          "RSP := (RSP - 0x8:I64)"
          "[RSP] := RBX"
          "} // 6" |]

  [<TestMethod>]
  member _.``[X64] APX JMPABS jumps to its immediate (1)``() =
    testX64 "d500a18877665544332211" (* jmpabs 0x1122334455667788 *)
    <| [| "(11) {"
          "ijmp 0x1122334455667788:I64" |]

  [<TestMethod>]
  member _.``[X64] NOTRACK JMP ignores the base of DS (1)``() =
    (* NOTRACK is the DS prefix, whose base 64-bit mode takes as zero, so the
       jump reads the same entry that a plain one does. *)
    testX64 "3eff24cd08604000" (* notrack jmp qword ptr [rcx*8+0x406008] *)
    <| [| "(8) {"
          "ijmp [((RCX << 0x3:I64) + 0x406008:I64)]:I64" |]

  [<TestMethod>]
  member _.``[X64] APX AADD adds atomically and sets no flag (1)``() =
    testX64 "62f47c08fc03" (* aadd dword ptr [rbx], eax *)
    <| [| "(6) {"
          "T_1:I32 := (RAX[31:0])"
          "!!AtomicBegin"
          "[RBX] := ([RBX]:I32 + T_1:I32)"
          "!!AtomicEnd"
          "} // 6" |]

  [<TestMethod>]
  member _.``[X86] INTO interrupts only when OF is set (1)``() =
    testX86 "ce" (* into *)
    <| [| "(1) {"
          "if OF then jmp Trap else jmp End"
          ":Trap"
          "!!Int4"
          ":End"
          "} // 1" |]

  [<TestMethod>]
  member _.``[X86] AAD without an operand uses base 10 (1)``() =
    testX86 "d50a" (* aad *)
    <| [| "(2) {"
          "EAX := ((EAX & 0xffffff00:I32) | zext:I32((((EAX[7:0]) + \
          ((EAX[15:8]) * 0xa:I8)) & 0xff:I8)))"
          "EAX := ((EAX & 0xffff00ff:I32) | 0x0:I32)"
          "SF := (EAX[7:7])"
          "ZF := ((EAX[7:0]) = 0x0:I8)"
          "T_1:I8 := ((EAX[7:0]) ^ ((EAX[7:0]) >> 0x4:I8))"
          "T_2:I8 := (T_1:I8 ^ (T_1:I8 >> 0x2:I8))"
          "PF := (~ ((T_2:I8 ^ (T_2:I8 >> 0x1:I8))[0:0]))"
          "OF := ?? (OF is undefined.)"
          "AF := ?? (AF is undefined.)"
          "CF := ?? (CF is undefined.)"
          "} // 2" |]

  [<TestMethod>]
  member _.``[X86] AAM without an operand uses base 10 (1)``() =
    testX86 "d40a" (* aam *)
    <| [| "(2) {"
          "EAX := ((EAX & 0xffff00ff:I32) | (zext:I32(((EAX[7:0]) / \
          0xa:I8)) << 0x8:I32))"
          "EAX := ((EAX & 0xffffff00:I32) | zext:I32(((EAX[7:0]) % 0xa:I8)))"
          "SF := (EAX[7:7])"
          "ZF := ((EAX[7:0]) = 0x0:I8)"
          "T_1:I8 := ((EAX[7:0]) ^ ((EAX[7:0]) >> 0x4:I8))"
          "T_2:I8 := (T_1:I8 ^ (T_1:I8 >> 0x2:I8))"
          "PF := (~ ((T_2:I8 ^ (T_2:I8 >> 0x1:I8))[0:0]))"
          "OF := ?? (OF is undefined.)"
          "AF := ?? (AF is undefined.)"
          "CF := ?? (CF is undefined.)"
          "} // 2" |]

  [<TestMethod>]
  member _.``[X86] REPNZ STOS repeats like REP (1)``() =
    testX86 "f2ab" (* repnz stosd *)
    <| [| "(2) {"
          "if (ECX = 0x0:I32) then jmp Exit else jmp Continue"
          ":Continue"
          "[EDI] := EAX"
          "EDI := ((DF) ? ((EDI - 0x4:I32)) : ((EDI + 0x4:I32)))"
          "ECX := (ECX - 0x1:I32)"
          "ijmp EIP"
          ":Exit"
          "ijmp (EIP + 0x2:I32)" |]

  [<TestMethod>]
  member _.``[X86] REPNZ LODS repeats like REP (1)``() =
    testX86 "f2ad" (* repnz lodsd *)
    <| [| "(2) {"
          "if (ECX = 0x0:I32) then jmp Exit else jmp Continue"
          ":Continue"
          "EAX := [ESI]:I32"
          "ESI := ((DF) ? ((ESI - 0x4:I32)) : ((ESI + 0x4:I32)))"
          "ECX := (ECX - 0x1:I32)"
          "ijmp EIP"
          ":Exit"
          "ijmp (EIP + 0x2:I32)" |]

  [<TestMethod>]
  member _.``[X86] REPNZ MOVS repeats like REP (1)``() =
    testX86 "f2a5" (* repnz movsd *)
    <| [| "(2) {"
          "if (ECX = 0x0:I32) then jmp Exit else jmp Continue"
          ":Continue"
          "[EDI] := [ESI]:I32"
          "ESI := ((DF) ? ((ESI - 0x4:I32)) : ((ESI + 0x4:I32)))"
          "EDI := ((DF) ? ((EDI - 0x4:I32)) : ((EDI + 0x4:I32)))"
          "ECX := (ECX - 0x1:I32)"
          "ijmp EIP"
          ":Exit"
          "ijmp (EIP + 0x2:I32)" |]

  [<TestMethod>]
  member _.``[X64] Debug registers take all 64 bits (1)``() =
    testX64 "0f23c0" (* mov DR0, RAX *)
    <| [| "(3) {"
          "DR0 := RAX"
          "} // 3" |]

  [<TestMethod>]
  member _.``[X64] Debug registers take all 64 bits (2)``() =
    testX64 "0f21f8" (* mov RAX, DR7 *)
    <| [| "(3) {"
          "RAX := DR7"
          "} // 3" |]

  [<TestMethod>]
  member _.``[X86] BNDMOV copies a whole bound register (1)``() =
    testX86 "660f1ac1" (* bndmov BND0, BND1 *)
    <| [| "(4) {"
          "BND0B := BND1B"
          "BND0A := BND1A"
          "} // 4" |]

  [<TestMethod>]
  member _.``[X64] EVEX zeroes the upper lanes of XMM16-31 too (1)``() =
    testX64 "62017c0810c1" (* vmovups XMM24, XMM25 *)
    <| [| "(6) {"
          "T_1:I32 := (ZMM25A[31:0])"
          "T_2:I32 := (ZMM25A[63:32])"
          "T_3:I32 := (ZMM25B[31:0])"
          "T_4:I32 := (ZMM25B[63:32])"
          "ZMM24A := (T_2:I32 ++ T_1:I32)"
          "ZMM24B := (T_4:I32 ++ T_3:I32)"
          "ZMM24C := 0x0:I64"
          "ZMM24D := 0x0:I64"
          "ZMM24E := 0x0:I64"
          "ZMM24F := 0x0:I64"
          "ZMM24G := 0x0:I64"
          "ZMM24H := 0x0:I64"
          "} // 6" |]

  [<TestMethod>]
  member _.``[X64] EVEX zeroes the upper lanes of YMM16-31 too (1)``() =
    testX64 "62017c2810c1" (* vmovups YMM24, YMM25 *)
    <| [| "(6) {"
          "T_1:I32 := (ZMM25A[31:0])"
          "T_2:I32 := (ZMM25A[63:32])"
          "T_3:I32 := (ZMM25B[31:0])"
          "T_4:I32 := (ZMM25B[63:32])"
          "T_5:I32 := (ZMM25C[31:0])"
          "T_6:I32 := (ZMM25C[63:32])"
          "T_7:I32 := (ZMM25D[31:0])"
          "T_8:I32 := (ZMM25D[63:32])"
          "ZMM24A := (T_2:I32 ++ T_1:I32)"
          "ZMM24B := (T_4:I32 ++ T_3:I32)"
          "ZMM24C := (T_6:I32 ++ T_5:I32)"
          "ZMM24D := (T_8:I32 ++ T_7:I32)"
          "ZMM24E := 0x0:I64"
          "ZMM24F := 0x0:I64"
          "ZMM24G := 0x0:I64"
          "ZMM24H := 0x0:I64"
          "} // 6" |]

  [<TestMethod>]
  member _.``[X64] XMM16-31 count as vector registers (1)``() =
    testX64 "6201fd086ec1" (* vmovq XMM24, R9 *)
    <| [| "(6) {"
          "ZMM24A := R9"
          "ZMM24B := 0x0:I64"
          "ZMM24C := 0x0:I64"
          "ZMM24D := 0x0:I64"
          "ZMM24E := 0x0:I64"
          "ZMM24F := 0x0:I64"
          "ZMM24G := 0x0:I64"
          "ZMM24H := 0x0:I64"
          "} // 6" |]

  [<TestMethod>]
  member _.``[X64] XMM16-31 count as vector registers (2)``() =
    testX64 "62027d0858c1" (* vpbroadcastd XMM24, XMM25 *)
    <| [| "(6) {"
          "T_1:I32 := (ZMM25A[31:0])"
          "T_2:I32 := T_1:I32"
          "T_3:I32 := T_1:I32"
          "T_4:I32 := T_1:I32"
          "T_5:I32 := T_1:I32"
          "ZMM24A := (T_3:I32 ++ T_2:I32)"
          "ZMM24B := (T_5:I32 ++ T_4:I32)"
          "ZMM24C := 0x0:I64"
          "ZMM24D := 0x0:I64"
          "ZMM24E := 0x0:I64"
          "ZMM24F := 0x0:I64"
          "ZMM24G := 0x0:I64"
          "ZMM24H := 0x0:I64"
          "} // 6" |]

  [<TestMethod>]
  member _.``[X64] XMM16-31 read whole as one variable (1)``() =
    testX64 "62017c085ac1" (* vcvtps2pd XMM24, XMM25 *)
    <| [| "(6) {"
          "T_1:I32 := ((ZMM25B ++ ZMM25A)[31:0])"
          "T_2:I32 := ((ZMM25B ++ ZMM25A)[63:32])"
          "ZMM24A := fext:I64(T_1:I32)"
          "ZMM24B := fext:I64(T_2:I32)"
          "ZMM24C := 0x0:I64"
          "ZMM24D := 0x0:I64"
          "ZMM24E := 0x0:I64"
          "ZMM24F := 0x0:I64"
          "ZMM24G := 0x0:I64"
          "ZMM24H := 0x0:I64"
          "} // 6" |]

  [<TestMethod>]
  member _.``[X64] EVEX.512 AES rounds call once per lane (1)``() =
    testX64 "62f27548dcc2" (* vaesenc ZMM0, ZMM1, ZMM2 *)
    <| [| "(6) {"
          "T_1:I128 := AESENC((ZMM1B ++ ZMM1A), (ZMM2B ++ ZMM2A)):I128"
          "T_2:I128 := AESENC((ZMM1D ++ ZMM1C), (ZMM2D ++ ZMM2C)):I128"
          "T_3:I128 := AESENC((ZMM1F ++ ZMM1E), (ZMM2F ++ ZMM2E)):I128"
          "T_4:I128 := AESENC((ZMM1H ++ ZMM1G), (ZMM2H ++ ZMM2G)):I128"
          "ZMM0A := (T_1:I128[63:0])"
          "ZMM0B := (T_1:I128[127:64])"
          "ZMM0C := (T_2:I128[63:0])"
          "ZMM0D := (T_2:I128[127:64])"
          "ZMM0E := (T_3:I128[63:0])"
          "ZMM0F := (T_3:I128[127:64])"
          "ZMM0G := (T_4:I128[63:0])"
          "ZMM0H := (T_4:I128[127:64])"
          "} // 6" |]

  [<TestMethod>]
  member _.``[X64] EVEX.512 GFNI affine calls once per lane (1)``() =
    testX64 "62f3f548cec211" (* vgf2p8affineqb ZMM0, ZMM1, ZMM2, 0x11 *)
    <| [| "(7) {"
          "T_1:I128 := GF2P8AFFINEQB((ZMM1B ++ ZMM1A), (ZMM2B ++ ZMM2A), \
                       0x11:I8):I128"
          "T_2:I128 := GF2P8AFFINEQB((ZMM1D ++ ZMM1C), (ZMM2D ++ ZMM2C), \
                       0x11:I8):I128"
          "T_3:I128 := GF2P8AFFINEQB((ZMM1F ++ ZMM1E), (ZMM2F ++ ZMM2E), \
                       0x11:I8):I128"
          "T_4:I128 := GF2P8AFFINEQB((ZMM1H ++ ZMM1G), (ZMM2H ++ ZMM2G), \
                       0x11:I8):I128"
          "ZMM0A := (T_1:I128[63:0])"
          "ZMM0B := (T_1:I128[127:64])"
          "ZMM0C := (T_2:I128[63:0])"
          "ZMM0D := (T_2:I128[127:64])"
          "ZMM0E := (T_3:I128[63:0])"
          "ZMM0F := (T_3:I128[127:64])"
          "ZMM0G := (T_4:I128[63:0])"
          "ZMM0H := (T_4:I128[127:64])"
          "} // 7" |]

  [<TestMethod>]
  member _.``[X64] EVEX GFNI affine broadcasts one matrix (1)``() =
    testX64 "62f3f518ce0211" (* vgf2p8affineqb XMM0, XMM1, [RDX]{1to2}, 0x11 *)
    <| [| "(7) {"
          "T_1:I64 := [RDX]:I64"
          "T_2:I128 := GF2P8AFFINEQB((ZMM1B ++ ZMM1A), (T_1:I64 ++ T_1:I64), \
                       0x11:I8):I128"
          "ZMM0A := (T_2:I128[63:0])"
          "ZMM0B := (T_2:I128[127:64])"
          "ZMM0C := 0x0:I64"
          "ZMM0D := 0x0:I64"
          "ZMM0E := 0x0:I64"
          "ZMM0F := 0x0:I64"
          "ZMM0G := 0x0:I64"
          "ZMM0H := 0x0:I64"
          "} // 7" |]

  [<TestMethod>]
  member _.``[X64] EVEX.512 VPMOVZXWQ reads both halves of an XMM (1)``() =
    testX64 "62f27d4834c1" (* vpmovzxwq ZMM0, XMM1 *)
    <| [| "(6) {"
          "ZMM0A := zext:I64((ZMM1A[15:0]))"
          "ZMM0B := zext:I64((ZMM1A[31:16]))"
          "ZMM0C := zext:I64((ZMM1A[47:32]))"
          "ZMM0D := zext:I64((ZMM1A[63:48]))"
          "ZMM0E := zext:I64((ZMM1B[15:0]))"
          "ZMM0F := zext:I64((ZMM1B[31:16]))"
          "ZMM0G := zext:I64((ZMM1B[47:32]))"
          "ZMM0H := zext:I64((ZMM1B[63:48]))"
          "} // 6" |]

  [<TestMethod>]
  member _.``[X64] EVEX VPDPWSSD splits a broadcast dword into words (1)``() =
    testX64 "62f275185201" (* vpdpwssd XMM0, XMM1, dword ptr [RCX]{1to4} *)
    <| [| "(6) {"
          "T_1:I32 := (ZMM0A[31:0])"
          "T_2:I32 := (ZMM0A[63:32])"
          "T_3:I32 := (ZMM0B[31:0])"
          "T_4:I32 := (ZMM0B[63:32])"
          "T_5:I32 := [RCX]:I32"
          "ZMM0A := ((((sext:I64(T_2:I32) + (sext:I64((ZMM1A[47:32])) * \
                     sext:I64((T_5:I32[15:0])))) + (sext:I64((ZMM1A[63:48])) \
                     * sext:I64((T_5:I32[31:16]))))[31:0]) ++ \
                     (((sext:I64(T_1:I32) + (sext:I64((ZMM1A[15:0])) * \
                     sext:I64((T_5:I32[15:0])))) + (sext:I64((ZMM1A[31:16])) \
                     * sext:I64((T_5:I32[31:16]))))[31:0]))"
          "ZMM0B := ((((sext:I64(T_4:I32) + (sext:I64((ZMM1B[47:32])) * \
                     sext:I64((T_5:I32[15:0])))) + (sext:I64((ZMM1B[63:48])) \
                     * sext:I64((T_5:I32[31:16]))))[31:0]) ++ \
                     (((sext:I64(T_3:I32) + (sext:I64((ZMM1B[15:0])) * \
                     sext:I64((T_5:I32[15:0])))) + (sext:I64((ZMM1B[31:16])) \
                     * sext:I64((T_5:I32[31:16]))))[31:0]))"
          "ZMM0C := 0x0:I64"
          "ZMM0D := 0x0:I64"
          "ZMM0E := 0x0:I64"
          "ZMM0F := 0x0:I64"
          "ZMM0G := 0x0:I64"
          "ZMM0H := 0x0:I64"
          "} // 6" |]

  [<TestMethod>]
  member _.``[X64] EVEX VCVTPH2PD reads two halves of a dword (1)``() =
    testX64 "62f57c085a01" (* vcvtph2pd XMM0, dword ptr [RCX] *)
    <| [| "(6) {"
          "T_1:I32 := [RCX]:I32"
          "T_2:I16 := (T_1:I32[15:0])"
          "T_3:I16 := (T_1:I32[31:16])"
          "ZMM0A := fext:I64((((zext:I32(T_2:I16) & 0x8000:I32) << 0x10:I32) | \
                     (((((zext:I32(T_2:I16) >> 0xa:I32) & 0x1f:I32) = \
                     0x1f:I32)) ? (((0x7f800000:I32 | ((zext:I32(T_2:I16) & \
                     0x3ff:I32) << 0xd:I32)) | ((((zext:I32(T_2:I16) & \
                     0x3ff:I32) = 0x0:I32)) ? (0x0:I32) : (0x400000:I32)))) : \
                     ((((((zext:I32(T_2:I16) >> 0xa:I32) & 0x1f:I32) = \
                     0x0:I32)) ? ((sfloat:I32((zext:I32(T_2:I16) & 0x3ff:I32)) \
                     *. 0x33800000:I32)) : ((((((zext:I32(T_2:I16) >> 0xa:I32) \
                     & 0x1f:I32) + 0x70:I32) << 0x17:I32) | \
                     ((zext:I32(T_2:I16) & 0x3ff:I32) << 0xd:I32))))))))"
          "ZMM0B := fext:I64((((zext:I32(T_3:I16) & 0x8000:I32) << 0x10:I32) | \
                     (((((zext:I32(T_3:I16) >> 0xa:I32) & 0x1f:I32) = \
                     0x1f:I32)) ? (((0x7f800000:I32 | ((zext:I32(T_3:I16) & \
                     0x3ff:I32) << 0xd:I32)) | ((((zext:I32(T_3:I16) & \
                     0x3ff:I32) = 0x0:I32)) ? (0x0:I32) : (0x400000:I32)))) : \
                     ((((((zext:I32(T_3:I16) >> 0xa:I32) & 0x1f:I32) = \
                     0x0:I32)) ? ((sfloat:I32((zext:I32(T_3:I16) & 0x3ff:I32)) \
                     *. 0x33800000:I32)) : ((((((zext:I32(T_3:I16) >> 0xa:I32) \
                     & 0x1f:I32) + 0x70:I32) << 0x17:I32) | \
                     ((zext:I32(T_3:I16) & 0x3ff:I32) << 0xd:I32))))))))"
          "ZMM0C := 0x0:I64"
          "ZMM0D := 0x0:I64"
          "ZMM0E := 0x0:I64"
          "ZMM0F := 0x0:I64"
          "ZMM0G := 0x0:I64"
          "ZMM0H := 0x0:I64"
          "} // 6" |]

  [<TestMethod>]
  member _.``[X64] VPSLLW reads its count from memory (1)``() =
    testX64 "c5f9f101" (* vpsllw XMM0, XMM0, xmmword ptr [RCX] *)
    <| [| "(4) {"
          "T_1:I16 := (ZMM0A[15:0])"
          "T_2:I16 := (ZMM0A[31:16])"
          "T_3:I16 := (ZMM0A[47:32])"
          "T_4:I16 := (ZMM0A[63:48])"
          "T_5:I16 := (ZMM0B[15:0])"
          "T_6:I16 := (ZMM0B[31:16])"
          "T_7:I16 := (ZMM0B[47:32])"
          "T_8:I16 := (ZMM0B[63:48])"
          "T_10:I1 := ([RCX]:I64 > 0xf:I64)"
          "T_9:I16 := ([RCX]:I64[15:0])"
          "ZMM0A := ((((T_10:I1) ? (0x0:I16) : ((T_4:I16 << T_9:I16))) ++ \
                     ((T_10:I1) ? (0x0:I16) : ((T_3:I16 << T_9:I16)))) ++ \
                     (((T_10:I1) ? (0x0:I16) : ((T_2:I16 << T_9:I16))) ++ \
                     ((T_10:I1) ? (0x0:I16) : ((T_1:I16 << T_9:I16)))))"
          "ZMM0B := ((((T_10:I1) ? (0x0:I16) : ((T_8:I16 << T_9:I16))) ++ \
                     ((T_10:I1) ? (0x0:I16) : ((T_7:I16 << T_9:I16)))) ++ \
                     (((T_10:I1) ? (0x0:I16) : ((T_6:I16 << T_9:I16))) ++ \
                     ((T_10:I1) ? (0x0:I16) : ((T_5:I16 << T_9:I16)))))"
          "ZMM0C := 0x0:I64"
          "ZMM0D := 0x0:I64"
          "ZMM0E := 0x0:I64"
          "ZMM0F := 0x0:I64"
          "ZMM0G := 0x0:I64"
          "ZMM0H := 0x0:I64"
          "} // 4" |]

  [<TestMethod>]
  member _.``[X64] EVEX.512 VSQRTPD keeps lanes the mask leaves (1)``() =
    testX64 "62f1fd4951c1" (* vsqrtpd ZMM0{K1}, ZMM1 *)
    <| [| "(6) {"
          "ZMM0A := (((K1[0:0])) ? ((sqrt (ZMM1A[63:0]))) : \
                     ((ZMM0A[63:0])))"
          "ZMM0B := (((K1[1:1])) ? ((sqrt (ZMM1B[63:0]))) : \
                     ((ZMM0B[63:0])))"
          "ZMM0C := (((K1[2:2])) ? ((sqrt (ZMM1C[63:0]))) : \
                     ((ZMM0C[63:0])))"
          "ZMM0D := (((K1[3:3])) ? ((sqrt (ZMM1D[63:0]))) : \
                     ((ZMM0D[63:0])))"
          "ZMM0E := (((K1[4:4])) ? ((sqrt (ZMM1E[63:0]))) : \
                     ((ZMM0E[63:0])))"
          "ZMM0F := (((K1[5:5])) ? ((sqrt (ZMM1F[63:0]))) : \
                     ((ZMM0F[63:0])))"
          "ZMM0G := (((K1[6:6])) ? ((sqrt (ZMM1G[63:0]))) : \
                     ((ZMM0G[63:0])))"
          "ZMM0H := (((K1[7:7])) ? ((sqrt (ZMM1H[63:0]))) : \
                     ((ZMM0H[63:0])))"
          "} // 6" |]

  [<TestMethod>]
  member _.``[X64] EVEX.512 VPCLMULQDQ calls once per lane (1)``() =
    testX64 "62f3754844c211" (* vpclmulqdq ZMM0, ZMM1, ZMM2, 0x11 *)
    <| [| "(7) {"
          "T_1:I128 := PCLMULQDQ((ZMM1B ++ ZMM1A), (ZMM2B ++ ZMM2A), \
                       0x11:I8):I128"
          "T_2:I128 := PCLMULQDQ((ZMM1D ++ ZMM1C), (ZMM2D ++ ZMM2C), \
                       0x11:I8):I128"
          "T_3:I128 := PCLMULQDQ((ZMM1F ++ ZMM1E), (ZMM2F ++ ZMM2E), \
                       0x11:I8):I128"
          "T_4:I128 := PCLMULQDQ((ZMM1H ++ ZMM1G), (ZMM2H ++ ZMM2G), \
                       0x11:I8):I128"
          "ZMM0A := (T_1:I128[63:0])"
          "ZMM0B := (T_1:I128[127:64])"
          "ZMM0C := (T_2:I128[63:0])"
          "ZMM0D := (T_2:I128[127:64])"
          "ZMM0E := (T_3:I128[63:0])"
          "ZMM0F := (T_3:I128[127:64])"
          "ZMM0G := (T_4:I128[63:0])"
          "ZMM0H := (T_4:I128[127:64])"
          "} // 7" |]

  [<TestMethod>]
  member _.``[X64] EVEX.512 VUNPCKLPD interleaves every lane (1)``() =
    testX64 "62f1f54814c2" (* vunpcklpd ZMM0, ZMM1, ZMM2 *)
    <| [| "(6) {"
          "T_1:I64 := (ZMM1A[63:0])"
          "T_2:I64 := (ZMM1B[63:0])"
          "T_3:I64 := (ZMM1C[63:0])"
          "T_4:I64 := (ZMM1D[63:0])"
          "T_5:I64 := (ZMM1E[63:0])"
          "T_6:I64 := (ZMM1F[63:0])"
          "T_7:I64 := (ZMM1G[63:0])"
          "T_8:I64 := (ZMM1H[63:0])"
          "T_9:I64 := (ZMM2A[63:0])"
          "T_10:I64 := (ZMM2B[63:0])"
          "T_11:I64 := (ZMM2C[63:0])"
          "T_12:I64 := (ZMM2D[63:0])"
          "T_13:I64 := (ZMM2E[63:0])"
          "T_14:I64 := (ZMM2F[63:0])"
          "T_15:I64 := (ZMM2G[63:0])"
          "T_16:I64 := (ZMM2H[63:0])"
          "ZMM0A := T_1:I64"
          "ZMM0B := T_9:I64"
          "ZMM0C := T_3:I64"
          "ZMM0D := T_11:I64"
          "ZMM0E := T_5:I64"
          "ZMM0F := T_13:I64"
          "ZMM0G := T_7:I64"
          "ZMM0H := T_15:I64"
          "} // 6" |]

  [<TestMethod>]
  member _.``[X64] EVEX.512 VSHUFPD picks within every lane (1)``() =
    testX64 "62f1f548c6c25a" (* vshufpd ZMM0, ZMM1, ZMM2, 0x5a *)
    <| [| "(7) {"
          "T_1:I64 := (ZMM1A[63:0])"
          "T_2:I64 := (ZMM1B[63:0])"
          "T_3:I64 := (ZMM1C[63:0])"
          "T_4:I64 := (ZMM1D[63:0])"
          "T_5:I64 := (ZMM1E[63:0])"
          "T_6:I64 := (ZMM1F[63:0])"
          "T_7:I64 := (ZMM1G[63:0])"
          "T_8:I64 := (ZMM1H[63:0])"
          "T_9:I64 := (ZMM2A[63:0])"
          "T_10:I64 := (ZMM2B[63:0])"
          "T_11:I64 := (ZMM2C[63:0])"
          "T_12:I64 := (ZMM2D[63:0])"
          "T_13:I64 := (ZMM2E[63:0])"
          "T_14:I64 := (ZMM2F[63:0])"
          "T_15:I64 := (ZMM2G[63:0])"
          "T_16:I64 := (ZMM2H[63:0])"
          "ZMM0A := T_1:I64"
          "ZMM0B := T_10:I64"
          "ZMM0C := T_3:I64"
          "ZMM0D := T_12:I64"
          "ZMM0E := T_6:I64"
          "ZMM0F := T_13:I64"
          "ZMM0G := T_8:I64"
          "ZMM0H := T_15:I64"
          "} // 7" |]

  [<TestMethod>]
  member _.``[X64] VUNPCKLPS reads a source it also writes (1)``() =
    testX64 "c5f814c0" (* vunpcklps XMM0, XMM0, XMM0 *)
    <| [| "(4) {"
          "T_1:I32 := (ZMM0A[31:0])"
          "T_2:I32 := (ZMM0A[63:32])"
          "T_3:I32 := (ZMM0B[31:0])"
          "T_4:I32 := (ZMM0B[63:32])"
          "T_5:I32 := (ZMM0A[31:0])"
          "T_6:I32 := (ZMM0A[63:32])"
          "T_7:I32 := (ZMM0B[31:0])"
          "T_8:I32 := (ZMM0B[63:32])"
          "ZMM0A := (T_5:I32 ++ T_1:I32)"
          "ZMM0B := (T_6:I32 ++ T_2:I32)"
          "ZMM0C := 0x0:I64"
          "ZMM0D := 0x0:I64"
          "ZMM0E := 0x0:I64"
          "ZMM0F := 0x0:I64"
          "ZMM0G := 0x0:I64"
          "ZMM0H := 0x0:I64"
          "} // 4" |]

  [<TestMethod>]
  member _.``[X64] EVEX.512 VMOVDDUP copies every even quadword (1)``() =
    testX64 "62f1ff4812c1" (* vmovddup ZMM0, ZMM1 *)
    <| [| "(6) {"
          "T_1:I64 := (ZMM1A[63:0])"
          "T_2:I64 := (ZMM1B[63:0])"
          "T_3:I64 := (ZMM1C[63:0])"
          "T_4:I64 := (ZMM1D[63:0])"
          "T_5:I64 := (ZMM1E[63:0])"
          "T_6:I64 := (ZMM1F[63:0])"
          "T_7:I64 := (ZMM1G[63:0])"
          "T_8:I64 := (ZMM1H[63:0])"
          "ZMM0A := T_1:I64"
          "ZMM0B := T_1:I64"
          "ZMM0C := T_3:I64"
          "ZMM0D := T_3:I64"
          "ZMM0E := T_5:I64"
          "ZMM0F := T_5:I64"
          "ZMM0G := T_7:I64"
          "ZMM0H := T_7:I64"
          "} // 6" |]

  [<TestMethod>]
  member _.``[X64] EVEX.512 VPSLLDQ shifts every lane (1)``() =
    testX64 "62f17d4873f903" (* vpslldq ZMM0, ZMM1, 0x3 *)
    <| [| "(7) {"
          "T_8:I64 := ZMM1A"
          "T_7:I64 := ZMM1B"
          "T_6:I64 := ZMM1C"
          "T_5:I64 := ZMM1D"
          "T_4:I64 := ZMM1E"
          "T_3:I64 := ZMM1F"
          "T_2:I64 := ZMM1G"
          "T_1:I64 := ZMM1H"
          "ZMM0A := (T_8:I64 << 0x18:I64)"
          "ZMM0B := ((T_7:I64 << 0x18:I64) | \
                     (T_8:I64 >> 0x28:I64))"
          "ZMM0C := (T_6:I64 << 0x18:I64)"
          "ZMM0D := ((T_5:I64 << 0x18:I64) | \
                     (T_6:I64 >> 0x28:I64))"
          "ZMM0E := (T_4:I64 << 0x18:I64)"
          "ZMM0F := ((T_3:I64 << 0x18:I64) | \
                     (T_4:I64 >> 0x28:I64))"
          "ZMM0G := (T_2:I64 << 0x18:I64)"
          "ZMM0H := ((T_1:I64 << 0x18:I64) | \
                     (T_2:I64 >> 0x28:I64))"
          "} // 7" |]

  [<TestMethod>]
  member _.``[X64] VDPPS takes a dot product per lane (1)``() =
    testX64 "c4e37540c211" (* vdpps YMM0, YMM1, YMM2, 0x11 *)
    <| [| "(6) {"
          "T_1:I32 := (ZMM1A[31:0])"
          "T_2:I32 := (ZMM1A[63:32])"
          "T_3:I32 := (ZMM1B[31:0])"
          "T_4:I32 := (ZMM1B[63:32])"
          "T_5:I32 := (ZMM1C[31:0])"
          "T_6:I32 := (ZMM1C[63:32])"
          "T_7:I32 := (ZMM1D[31:0])"
          "T_8:I32 := (ZMM1D[63:32])"
          "T_9:I32 := (ZMM2A[31:0])"
          "T_10:I32 := (ZMM2A[63:32])"
          "T_11:I32 := (ZMM2B[31:0])"
          "T_12:I32 := (ZMM2B[63:32])"
          "T_13:I32 := (ZMM2C[31:0])"
          "T_14:I32 := (ZMM2C[63:32])"
          "T_15:I32 := (ZMM2D[31:0])"
          "T_16:I32 := (ZMM2D[63:32])"
          "T_18:I32 := ((T_1:I32 *. T_9:I32) +. 0x0:I32)"
          "T_19:I32 := (0x0:I32 +. 0x0:I32)"
          "T_17:I32 := (T_18:I32 +. T_19:I32)"
          "T_21:I32 := ((T_5:I32 *. T_13:I32) +. 0x0:I32)"
          "T_22:I32 := (0x0:I32 +. 0x0:I32)"
          "T_20:I32 := (T_21:I32 +. T_22:I32)"
          "ZMM0A := (0x0:I32 ++ T_17:I32)"
          "ZMM0B := 0x0:I64"
          "ZMM0C := (0x0:I32 ++ T_20:I32)"
          "ZMM0D := 0x0:I64"
          "ZMM0E := 0x0:I64"
          "ZMM0F := 0x0:I64"
          "ZMM0G := 0x0:I64"
          "ZMM0H := 0x0:I64"
          "} // 6" |]

  (* The register field names an even-odd pair of mask registers with its
     low bit ignored, so K7 names the pair K6 does. *)
  [<TestMethod>]
  member _.``[X64] VP2INTERSECTQ writes the pair K7 belongs to (1)``() =
    testX64 "62f2ff0868f9" (* vp2intersectq K7, XMM0, XMM1 *)
    <| [| "(6) {"
          "T_1:I64 := (ZMM0A[63:0])"
          "T_2:I64 := (ZMM0B[63:0])"
          "T_3:I64 := (ZMM1A[63:0])"
          "T_4:I64 := (ZMM1B[63:0])"
          "K6 := zext:I64((((T_2:I64 = T_3:I64) | (T_2:I64 = T_4:I64)) ++ \
                           ((T_1:I64 = T_3:I64) | (T_1:I64 = T_4:I64))))"
          "K7 := zext:I64((((T_4:I64 = T_1:I64) | (T_4:I64 = T_2:I64)) ++ \
                           ((T_3:I64 = T_1:I64) | (T_3:I64 = T_2:I64))))"
          "} // 6" |]

  (* Outside 64-bit mode VEX.W does not widen the lengths and the index to 64
     bits: the W1 form reads EAX and EDX and writes ECX, as W0 does. *)
  [<TestMethod>]
  member _.``[X86] VPCMPESTRI ignores VEX.W outside 64-bit mode (1)``() =
    testX86 "c4e3f961c109" (* vpcmpestri XMM0, XMM1, 0x9 (VEX.W1) *)
    <| [| "(6) {"
          "T_1:I16 := (ZMM0A[15:0])"
          "T_2:I16 := (ZMM0A[31:16])"
          "T_3:I16 := (ZMM0A[47:32])"
          "T_4:I16 := (ZMM0A[63:48])"
          "T_5:I16 := (ZMM0B[15:0])"
          "T_6:I16 := (ZMM0B[31:16])"
          "T_7:I16 := (ZMM0B[47:32])"
          "T_8:I16 := (ZMM0B[63:48])"
          "T_9:I16 := (ZMM1A[15:0])"
          "T_10:I16 := (ZMM1A[31:16])"
          "T_11:I16 := (ZMM1A[47:32])"
          "T_12:I16 := (ZMM1A[63:48])"
          "T_13:I16 := (ZMM1B[15:0])"
          "T_14:I16 := (ZMM1B[31:16])"
          "T_15:I16 := (ZMM1B[47:32])"
          "T_16:I16 := (ZMM1B[63:48])"
          "T_17:I32 := (((EAX[31:31])) ? ((- EAX)) : (EAX))"
          "T_17:I32 := (((T_17:I32 > 0x8:I32)) ? (0x8:I32) : (T_17:I32))"
          "T_18:I32 := (((EDX[31:31])) ? ((- EDX)) : (EDX))"
          "T_18:I32 := (((T_18:I32 > 0x8:I32)) ? (0x8:I32) : (T_18:I32))"
          "T_19:I1 := (0x0:I32 < T_17:I32)"
          "T_20:I1 := (0x1:I32 < T_17:I32)"
          "T_21:I1 := (0x2:I32 < T_17:I32)"
          "T_22:I1 := (0x3:I32 < T_17:I32)"
          "T_23:I1 := (0x4:I32 < T_17:I32)"
          "T_24:I1 := (0x5:I32 < T_17:I32)"
          "T_25:I1 := (0x6:I32 < T_17:I32)"
          "T_26:I1 := (0x7:I32 < T_17:I32)"
          "T_27:I1 := (0x0:I32 < T_18:I32)"
          "T_28:I1 := (0x1:I32 < T_18:I32)"
          "T_29:I1 := (0x2:I32 < T_18:I32)"
          "T_30:I1 := (0x3:I32 < T_18:I32)"
          "T_31:I1 := (0x4:I32 < T_18:I32)"
          "T_32:I1 := (0x5:I32 < T_18:I32)"
          "T_33:I1 := (0x6:I32 < T_18:I32)"
          "T_34:I1 := (0x7:I32 < T_18:I32)"
          "T_35:I1 := ((T_19:I1) ? ((T_27:I1 & (T_1:I16 = T_9:I16))) : \
                      ((~ T_27:I1)))"
          "T_36:I1 := ((T_20:I1) ? ((T_28:I1 & (T_2:I16 = T_10:I16))) : \
                      ((~ T_28:I1)))"
          "T_37:I1 := ((T_21:I1) ? ((T_29:I1 & (T_3:I16 = T_11:I16))) : \
                      ((~ T_29:I1)))"
          "T_38:I1 := ((T_22:I1) ? ((T_30:I1 & (T_4:I16 = T_12:I16))) : \
                      ((~ T_30:I1)))"
          "T_39:I1 := ((T_23:I1) ? ((T_31:I1 & (T_5:I16 = T_13:I16))) : \
                      ((~ T_31:I1)))"
          "T_40:I1 := ((T_24:I1) ? ((T_32:I1 & (T_6:I16 = T_14:I16))) : \
                      ((~ T_32:I1)))"
          "T_41:I1 := ((T_25:I1) ? ((T_33:I1 & (T_7:I16 = T_15:I16))) : \
                      ((~ T_33:I1)))"
          "T_42:I1 := ((T_26:I1) ? ((T_34:I1 & (T_8:I16 = T_16:I16))) : \
                      ((~ T_34:I1)))"
          "T_43:I8 := (((T_42:I1 ++ T_41:I1) ++ (T_40:I1 ++ T_39:I1)) ++ \
                      ((T_38:I1 ++ T_37:I1) ++ (T_36:I1 ++ T_35:I1)))"
          "T_44:I32 := 0x8:I32"
          "T_44:I32 := ((T_42:I1) ? (0x7:I32) : (T_44:I32))"
          "T_44:I32 := ((T_41:I1) ? (0x6:I32) : (T_44:I32))"
          "T_44:I32 := ((T_40:I1) ? (0x5:I32) : (T_44:I32))"
          "T_44:I32 := ((T_39:I1) ? (0x4:I32) : (T_44:I32))"
          "T_44:I32 := ((T_38:I1) ? (0x3:I32) : (T_44:I32))"
          "T_44:I32 := ((T_37:I1) ? (0x2:I32) : (T_44:I32))"
          "T_44:I32 := ((T_36:I1) ? (0x1:I32) : (T_44:I32))"
          "T_44:I32 := ((T_35:I1) ? (0x0:I32) : (T_44:I32))"
          "ECX := T_44:I32"
          "CF := (T_43:I8 != 0x0:I8)"
          "ZF := (~ T_34:I1)"
          "SF := (~ T_26:I1)"
          "OF := T_35:I1"
          "AF := 0x0:I1"
          "PF := 0x0:I1"
          "} // 6" |]

  (* An EVEX GFNI form writes each byte under its opmask: a byte whose bit
     is clear keeps what the destination held. *)
  [<TestMethod>]
  member _.``[X64] VGF2P8MULB writes bytes under its opmask (1)``() =
    testX64 "62f27509cfc2" (* vgf2p8mulb XMM0{K1}, XMM1, XMM2 *)
    <| [| "(6) {"
          "T_1:I128 := GF2P8MULB((ZMM1B ++ ZMM1A), (ZMM2B ++ ZMM2A)):I128"
          "ZMM0A := ((((((K1[7:7])) ? ((T_1:I128[63:56])) : ((ZMM0A[63:56]))) \
                    ++ (((K1[6:6])) ? ((T_1:I128[55:48])) : \
                    ((ZMM0A[55:48])))) ++ ((((K1[5:5])) ? ((T_1:I128[47:40])) \
                    : ((ZMM0A[47:40]))) ++ (((K1[4:4])) ? ((T_1:I128[39:32])) \
                    : ((ZMM0A[39:32]))))) ++ (((((K1[3:3])) ? \
                    ((T_1:I128[31:24])) : ((ZMM0A[31:24]))) ++ (((K1[2:2])) ? \
                    ((T_1:I128[23:16])) : ((ZMM0A[23:16])))) ++ ((((K1[1:1])) \
                    ? ((T_1:I128[15:8])) : ((ZMM0A[15:8]))) ++ (((K1[0:0])) ? \
                    ((T_1:I128[7:0])) : ((ZMM0A[7:0]))))))"
          "ZMM0B := ((((((K1[15:15])) ? ((T_1:I128[127:120])) : \
                    ((ZMM0B[63:56]))) ++ (((K1[14:14])) ? \
                    ((T_1:I128[119:112])) : ((ZMM0B[55:48])))) ++ \
                    ((((K1[13:13])) ? ((T_1:I128[111:104])) : \
                    ((ZMM0B[47:40]))) ++ (((K1[12:12])) ? \
                    ((T_1:I128[103:96])) : ((ZMM0B[39:32]))))) ++ \
                    (((((K1[11:11])) ? ((T_1:I128[95:88])) : \
                    ((ZMM0B[31:24]))) ++ (((K1[10:10])) ? ((T_1:I128[87:80])) \
                    : ((ZMM0B[23:16])))) ++ ((((K1[9:9])) ? \
                    ((T_1:I128[79:72])) : ((ZMM0B[15:8]))) ++ (((K1[8:8])) ? \
                    ((T_1:I128[71:64])) : ((ZMM0B[7:0]))))))"
          "ZMM0C := 0x0:I64"
          "ZMM0D := 0x0:I64"
          "ZMM0E := 0x0:I64"
          "ZMM0F := 0x0:I64"
          "ZMM0G := 0x0:I64"
          "ZMM0H := 0x0:I64"
          "} // 6" |]

  (* A register form with EVEX.b set names its own rounding direction, which
     the arithmetic takes instead of the one MXCSR holds. *)
  [<TestMethod>]
  member _.``[X64] VADDSS rounds the way {rd-sae} names (1)``() =
    testX64 "62f17e3858c1" (* vaddss XMM0, XMM0, XMM1{rd-sae} *)
    <| [| "(6) {"
          "ZMM0A := rnd(0x1:I8, ((ZMM0A & 0xffffffff00000000:I64) | \
                    zext:I64(((ZMM0A[31:0]) +. (ZMM1A[31:0])))))"
          "ZMM0A := ((ZMM0A & 0xffffffff:I64) | \
                    (zext:I64((ZMM0A[63:32])) << 0x20:I64))"
          "ZMM0B := ZMM0B"
          "ZMM0C := 0x0:I64"
          "ZMM0D := 0x0:I64"
          "ZMM0E := 0x0:I64"
          "ZMM0F := 0x0:I64"
          "ZMM0G := 0x0:I64"
          "ZMM0H := 0x0:I64"
          "} // 6" |]

#endif

/// The lifter reads the EVEX decorations off the instruction rather than off
/// the operands, so these check what the operand list cannot say. They are
/// outside the guard above because nothing on this path is conditional on the
/// emulation build: no flag is written, and no operand is RIP-relative.
[<TestClass>]
type EVEXDecorationLifterTests() =
  let liftX64 (hex: string) =
    let isa = ISA(Architecture.Intel, WordSize.Bit64)
    let regFactory = RegisterFactory isa
    let builder = LowUIRBuilder(isa, regFactory, LowUIRStream())
    let reader = BinReader.Init Endian.Little
    let parser = Parser(WordSize.Bit64, reader) :> IInstructionParsable
    let ins = parser.Parse(ByteArray.ofHexString hex, 0UL)
    ins.Translate builder |> Array.map PrettyPrinter.ToString

  let testX64 (hex: string) (expectedStmts: string[]) =
    CollectionAssert.AreEqual(expectedStmts, liftX64 hex)

  (* One element read once and repeated, not a vector read and thrown away:
     the hardware reads four bytes here, and a lifter that read sixteen would
     fault on a broadcast from the last element of a page. *)
  [<TestMethod>]
  member _.``[X64] EVEX embedded broadcast reads one element (1)``() =
    testX64 "62f16d18fe08" (* vpaddd xmm1, xmm2, dword bcst [rax] *)
    <| [| "(6) {"
          "T_1:I32 := [RAX]:I32"
          "T_2:I32 := ((ZMM2A[31:0]) + T_1:I32)"
          "T_3:I32 := ((ZMM2A[63:32]) + T_1:I32)"
          "T_4:I32 := ((ZMM2B[31:0]) + T_1:I32)"
          "T_5:I32 := ((ZMM2B[63:32]) + T_1:I32)"
          "ZMM1A := (T_3:I32 ++ T_2:I32)"
          "ZMM1B := (T_5:I32 ++ T_4:I32)"
          "ZMM1C := 0x0:I64"
          "ZMM1D := 0x0:I64"
          "ZMM1E := 0x0:I64"
          "ZMM1F := 0x0:I64"
          "ZMM1G := 0x0:I64"
          "ZMM1H := 0x0:I64"
          "} // 6" |]

  [<TestMethod>]
  member _.``[X64] EVEX opmask with zeroing gates every lane (1)``() =
    testX64 "62f16d99fe08" (* vpaddd xmm1{k1}{z}, xmm2, dword bcst [rax] *)
    <| [| "(6) {"
          "T_1:I32 := [RAX]:I32"
          "T_2:I32 := (((K1[0:0])) ? (((ZMM2A[31:0]) + T_1:I32)) : (0x0:I32))"
          "T_3:I32 := (((K1[1:1])) ? (((ZMM2A[63:32]) + T_1:I32)) : (0x0:I32))"
          "T_4:I32 := (((K1[2:2])) ? (((ZMM2B[31:0]) + T_1:I32)) : (0x0:I32))"
          "T_5:I32 := (((K1[3:3])) ? (((ZMM2B[63:32]) + T_1:I32)) : (0x0:I32))"
          "ZMM1A := (T_3:I32 ++ T_2:I32)"
          "ZMM1B := (T_5:I32 ++ T_4:I32)"
          "ZMM1C := 0x0:I64"
          "ZMM1D := 0x0:I64"
          "ZMM1E := 0x0:I64"
          "ZMM1F := 0x0:I64"
          "ZMM1G := 0x0:I64"
          "ZMM1H := 0x0:I64"
          "} // 6" |]

  (* Without an opmask no lane is gated. EVEX.aaa of zero is not the register
     K0, so nothing here reads it to compare against a constant true. *)
  [<TestMethod>]
  member _.``[X64] EVEX without an opmask gates nothing (1)``() =
    testX64 "62f16d08fe08" (* vpaddd xmm1, xmm2, xmmword [rax] *)
    <| [| "(6) {"
          "T_2:I64 := [RAX]:I64"
          "T_1:I64 := [(RAX + 0x8:I64)]:I64"
          "T_3:I32 := ((ZMM2A[31:0]) + (T_2:I64[31:0]))"
          "T_4:I32 := ((ZMM2A[63:32]) + (T_2:I64[63:32]))"
          "T_5:I32 := ((ZMM2B[31:0]) + (T_1:I64[31:0]))"
          "T_6:I32 := ((ZMM2B[63:32]) + (T_1:I64[63:32]))"
          "ZMM1A := (T_4:I32 ++ T_3:I32)"
          "ZMM1B := (T_6:I32 ++ T_5:I32)"
          "ZMM1C := 0x0:I64"
          "ZMM1D := 0x0:I64"
          "ZMM1E := 0x0:I64"
          "ZMM1F := 0x0:I64"
          "ZMM1G := 0x0:I64"
          "ZMM1H := 0x0:I64"
          "} // 6" |]

  (* A rounding mode on a register form spends L'L, which reads 01 here: the
     form is 512 bits wide all the same, and rounds down. *)
  [<TestMethod>]
  member _.``[X64] EVEX static rounding keeps the full width (1)``() =
    testX64 "62f1fd387bc1" (* vcvtpd2qq zmm0, zmm1{rd-sae} *)
    <| [| "(6) {"
          "T_1:I64 := (ZMM1A[63:0])"
          "T_2:I64 := (ZMM1B[63:0])"
          "T_3:I64 := (ZMM1C[63:0])"
          "T_4:I64 := (ZMM1D[63:0])"
          "T_5:I64 := (ZMM1E[63:0])"
          "T_6:I64 := (ZMM1F[63:0])"
          "T_7:I64 := (ZMM1G[63:0])"
          "T_8:I64 := (ZMM1H[63:0])"
          "ZMM0A := rnd(0x1:I8, fsint:I64(T_1:I64))"
          "ZMM0B := rnd(0x1:I8, fsint:I64(T_2:I64))"
          "ZMM0C := rnd(0x1:I8, fsint:I64(T_3:I64))"
          "ZMM0D := rnd(0x1:I8, fsint:I64(T_4:I64))"
          "ZMM0E := rnd(0x1:I8, fsint:I64(T_5:I64))"
          "ZMM0F := rnd(0x1:I8, fsint:I64(T_6:I64))"
          "ZMM0G := rnd(0x1:I8, fsint:I64(T_7:I64))"
          "ZMM0H := rnd(0x1:I8, fsint:I64(T_8:I64))"
          "} // 6" |]

  (* A narrowing to a half and a fused multiply-add round in integer
     arithmetic, so they ask for the direction outright. Under {er} the
     encoding names it, and MXCSR is not read at all. *)
  [<TestMethod>]
  member _.``[X64] EVEX static rounding reads no MXCSR (1)``() =
    let forms =
      [| "62f57c381dc1" (* vcvtss2sh xmm0, xmm0, xmm1{rd-sae} *)
         "62f27d38b9c1" (* vfmadd231ss xmm0, xmm0, xmm1{rd-sae} *) |]
    let readsMXCSR hex =
      liftX64 hex |> Array.exists (fun s -> s.Contains "MXCSR")
    let readers = Array.filter readsMXCSR forms
    Assert.AreEqual<string>("", String.concat " " readers)

/// The AVX-512 opmask instructions. Each writes only its own width and clears
/// the rest of the 64-bit mask register, which is what the zext in almost
/// every expectation below is; the Q forms have nothing to clear and so have
/// no zext at all.
[<TestClass>]
type OpMaskLifterTests() =
  let test (hex: string) (expectedStmts: string[]) =
    let isa = ISA(Architecture.Intel, WordSize.Bit64)
    let regFactory = RegisterFactory isa
    let builder = LowUIRBuilder(isa, regFactory, LowUIRStream())
    let reader = BinReader.Init Endian.Little
    let parser = Parser(WordSize.Bit64, reader) :> IInstructionParsable
    let ins = parser.Parse(ByteArray.ofHexString hex, 0UL)
    let actual =
      ins.Translate builder
      |> Array.map PrettyPrinter.ToString
      |> Array.filter (fun l -> not (l.StartsWith "(" || l.StartsWith "}"))
    CollectionAssert.AreEqual(expectedStmts, actual)

  [<TestMethod>]
  member _.``[X64] KADDB adds the low byte and clears the rest (1)``() =
    test "c5ed4acb" (* kaddb k1, k2, k3 *)
    <| [| "K1 := zext:I64(((K2[7:0]) + (K3[7:0])))" |]

  (* The Q form fills the register, so nothing is cleared above it. *)
  [<TestMethod>]
  member _.``[X64] KADDQ writes the whole mask register (1)``() =
    test "c4e1ec4acb" (* kaddq k1, k2, k3 *)
    <| [| "K1 := (K2 + K3)" |]

  (* KANDN complements the operand VEX.vvvv names, which is the second one
     written, not the third. *)
  [<TestMethod>]
  member _.``[X64] KANDNW complements its first source (1)``() =
    test "c5ec42cb" (* kandnw k1, k2, k3 *)
    <| [| "K1 := zext:I64(((~ (K2[15:0])) & (K3[15:0])))" |]

  [<TestMethod>]
  member _.``[X64] KANDW ands the low word (1)``() =
    test "c5ec41cb" (* kandw k1, k2, k3 *)
    <| [| "K1 := zext:I64(((K2[15:0]) & (K3[15:0])))" |]

  [<TestMethod>]
  member _.``[X64] KORW ors the low word (1)``() =
    test "c5ec45cb" (* korw k1, k2, k3 *)
    <| [| "K1 := zext:I64(((K2[15:0]) | (K3[15:0])))" |]

  [<TestMethod>]
  member _.``[X64] KXORW xors the low word (1)``() =
    test "c5ec47cb" (* kxorw k1, k2, k3 *)
    <| [| "K1 := zext:I64(((K2[15:0]) ^ (K3[15:0])))" |]

  [<TestMethod>]
  member _.``[X64] KXNORW complements the xor (1)``() =
    test "c5ec46cb" (* kxnorw k1, k2, k3 *)
    <| [| "K1 := zext:I64((~ ((K2[15:0]) ^ (K3[15:0]))))" |]

  [<TestMethod>]
  member _.``[X64] KNOTW complements the low word (1)``() =
    test "c5f844ca" (* knotw k1, k2 *)
    <| [| "K1 := zext:I64((~ (K2[15:0])))" |]

  (* The low half of the result comes from the last operand and the high half
     from the one before it -- the opposite order to the way they are read. *)
  [<TestMethod>]
  member _.``[X64] KUNPCKBW takes its low half from the last source (1)``() =
    test "c5ed4bcb" (* kunpckbw k1, k2, k3 *)
    <| [| "K1 := zext:I64(((K2[7:0]) ++ (K3[7:0])))" |]

  [<TestMethod>]
  member _.``[X64] KMOVW between mask registers (1)``() =
    test "c5f890ca" (* kmovw k1, k2 *)
    <| [| "K1 := zext:I64((K2[15:0]))" |]

  (* A memory source is read at the mask's width and nothing wider: the parser
     sized the operand, and reading a whole quadword for a KMOVW would fault
     where the hardware does not. *)
  [<TestMethod>]
  member _.``[X64] KMOVW loads exactly a word (1)``() =
    test "c5f89008" (* kmovw k1, word ptr [rax] *)
    <| [| "K1 := zext:I64([RAX]:I16)" |]

  [<TestMethod>]
  member _.``[X64] KMOVW stores exactly a word (1)``() =
    test "c5f89108" (* kmovw word ptr [rax], k1 *)
    <| [| "[RAX] := (K1[15:0])" |]

  [<TestMethod>]
  member _.``[X64] KMOVW reads a general-purpose register (1)``() =
    test "c5f892cb" (* kmovw k1, ebx *)
    <| [| "K1 := zext:I64((RBX[15:0]))" |]

  (* Every KMOV but the Q form writes 32 bits of a general-purpose
     destination, which in 64-bit mode clears the upper half of the register. *)
  [<TestMethod>]
  member _.``[X64] KMOVW writes 32 bits of a GPR (1)``() =
    test "c5f893d9" (* kmovw ebx, k1 *)
    <| [| "RBX := zext:I64(zext:I32((K1[15:0])))" |]

  [<TestMethod>]
  member _.``[X64] KMOVQ writes a whole 64-bit GPR (1)``() =
    test "c4e1fb93d9" (* kmovq rbx, k1 *)
    <| [| "RBX := K1" |]

  [<TestMethod>]
  member _.``[X64] KSHIFTLB shifts by its immediate (1)``() =
    test "c4e37932ca05" (* kshiftlb k1, k2, 5 *)
    <| [| "K1 := zext:I64(((K2[7:0]) << 0x5:I8))" |]

  [<TestMethod>]
  member _.``[X64] KSHIFTRW shifts right, filling with zeros (1)``() =
    test "c4e3f930ca05" (* kshiftrw k1, k2, 5 *)
    <| [| "K1 := zext:I64(((K2[15:0]) >> 0x5:I16))" |]

  (* A count at or past the mask's width clears the destination outright. The
     count is an immediate, so that is settled while lifting rather than left
     to a comparison in the IR. *)
  [<TestMethod>]
  member _.``[X64] KSHIFTLB by the mask's width clears it (1)``() =
    test "c4e37932ca08" (* kshiftlb k1, k2, 8 *)
    <| [| "K1 := 0x0:I64" |]

  [<TestMethod>]
  member _.``[X64] KSHIFTRW by 255 clears it (1)``() =
    test "c4e3f930caff" (* kshiftrw k1, k2, 255 *)
    <| [| "K1 := 0x0:I64" |]

  (* KORTEST sets CF when every bit of the mask's own width is set, so the
     constant it compares against is as wide as the mask and no wider. *)
  [<TestMethod>]
  member _.``[X64] KORTESTW sets ZF and CF from the OR (1)``() =
    test "c5f898ca" (* kortestw k1, k2 *)
    <| [| "T_1:I16 := ((K1[15:0]) | (K2[15:0]))"
          "ZF := (T_1:I16 = 0x0:I16)"
          "CF := (T_1:I16 = 0xffff:I16)"
          "OF := 0x0:I1"
          "AF := 0x0:I1"
          "PF := 0x0:I1"
          "SF := 0x0:I1" |]

  [<TestMethod>]
  member _.``[X64] KTESTW sets ZF and CF from both tests (1)``() =
    test "c5f899ca" (* ktestw k1, k2 *)
    <| [| "ZF := (((K2[15:0]) & (K1[15:0])) = 0x0:I16)"
          "CF := (((K2[15:0]) & (~ (K1[15:0]))) = 0x0:I16)"
          "OF := 0x0:I1"
          "AF := 0x0:I1"
          "PF := 0x0:I1"
          "SF := 0x0:I1" |]

/// AMD's XOP instructions. Every one of them writes a 128-bit or a 256-bit
/// result and clears the register above it, which is the run of zeros that
/// closes each expectation; XOP.W only swaps which source ModRM names, and the
/// parser has already put the operands in the order the operation reads them.
[<TestClass>]
type XOPLifterTests() =
  let lift (hex: string) =
    let isa = ISA(Architecture.Intel, WordSize.Bit64)
    let regFactory = RegisterFactory isa
    let builder = LowUIRBuilder(isa, regFactory, LowUIRStream())
    let reader = BinReader.Init Endian.Little
    let parser = Parser(WordSize.Bit64, reader) :> IInstructionParsable
    let ins = parser.Parse(ByteArray.ofHexString hex, 0UL)
    ins.Translate builder
    |> Array.map PrettyPrinter.ToString
    |> Array.filter (fun l -> not (l.StartsWith "(" || l.StartsWith "}"))

  let test hex (expectedStmts: string[]) =
    CollectionAssert.AreEqual(expectedStmts, lift hex)

  let zeroAbove128 =
    [| "ZMM1C := 0x0:I64"
       "ZMM1D := 0x0:I64"
       "ZMM1E := 0x0:I64"
       "ZMM1F := 0x0:I64"
       "ZMM1G := 0x0:I64"
       "ZMM1H := 0x0:I64" |]

  let zeroAbove256 =
    [| "ZMM1E := 0x0:I64"
       "ZMM1F := 0x0:I64"
       "ZMM1G := 0x0:I64"
       "ZMM1H := 0x0:I64" |]

  [<TestMethod>]
  member _.``[X64] VPCMOV selects bitwise (1)``() =
    test "8fe868a20b40" (* vpcmov xmm1, xmm2, xmmword ptr [rbx], xmm4 *)
    <| Array.append
      [| "T_2:I64 := [RBX]:I64"
         "T_1:I64 := [(RBX + 0x8:I64)]:I64"
         "ZMM1A := (((ZMM2A[63:0]) & (ZMM4A[63:0]))"
         + " | ((T_2:I64[63:0]) & (~ (ZMM4A[63:0]))))"
         "ZMM1B := (((ZMM2B[63:0]) & (ZMM4B[63:0]))"
         + " | ((T_1:I64[63:0]) & (~ (ZMM4B[63:0]))))" |] zeroAbove128

  (* Only the low three bits of the immediate name the test: 0xfd is 5, NEQ. *)
  [<TestMethod>]
  member _.``[X64] VPCOMQ reads three bits of its immediate (1)``() =
    test "8fe868cfcbfd" (* vpcomq xmm1, xmm2, xmm3, 0xfd *)
    <| Array.append
      [| "ZMM1A := ((((ZMM2A[63:0]) != (ZMM3A[63:0])))"
         + " ? (0xffffffffffffffff:I64) : (0x0:I64))"
         "ZMM1B := ((((ZMM2B[63:0]) != (ZMM3B[63:0])))"
         + " ? (0xffffffffffffffff:I64) : (0x0:I64))" |] zeroAbove128

  [<TestMethod>]
  member _.``[X64] VPHADDWQ sums four sign-extended words (1)``() =
    test "8fe978c7ca" (* vphaddwq xmm1, xmm2 *)
    <| Array.append
      [| "ZMM1A := (((sext:I64((ZMM2A[15:0])) + sext:I64((ZMM2A[31:16])))"
         + " + sext:I64((ZMM2A[47:32]))) + sext:I64((ZMM2A[63:48])))"
         "ZMM1B := (((sext:I64((ZMM2B[15:0])) + sext:I64((ZMM2B[31:16])))"
         + " + sext:I64((ZMM2B[47:32]))) + sext:I64((ZMM2B[63:48])))" |]
      zeroAbove128

  (* The upper element of each pair is taken from the lower one. *)
  [<TestMethod>]
  member _.``[X64] VPHSUBDQ subtracts the upper element (1)``() =
    test "8fe978e3ca" (* vphsubdq xmm1, xmm2 *)
    <| Array.append
      [| "ZMM1A := (sext:I64((ZMM2A[31:0])) - sext:I64((ZMM2A[63:32])))"
         "ZMM1B := (sext:I64((ZMM2B[31:0])) - sext:I64((ZMM2B[63:32])))" |]
      zeroAbove128

  (* The H form multiplies the odd doublewords, and wraps. *)
  [<TestMethod>]
  member _.``[X64] VPMACSDQH accumulates the odd doublewords (1)``() =
    test "8fe8689fcb40" (* vpmacsdqh xmm1, xmm2, xmm3, xmm4 *)
    <| Array.append
      [| "ZMM1A := ((sext:I128((ZMM4A[63:0]))"
         + " + (sext:I128((ZMM2A[63:32])) * sext:I128((ZMM3A[63:32]))))"
         + "[63:0])"
         "ZMM1B := ((sext:I128((ZMM4B[63:0]))"
         + " + (sext:I128((ZMM2B[63:32])) * sext:I128((ZMM3B[63:32]))))"
         + "[63:0])" |] zeroAbove128

  (* The saturating form keeps the sum at twice the width and clamps it. *)
  [<TestMethod>]
  member _.``[X64] VPMACSSDQH saturates the sum (1)``() =
    test "8fe8688fcb40" (* vpmacssdqh xmm1, xmm2, xmm3, xmm4 *)
    <| Array.append
      [| "T_1:I128 := (sext:I128((ZMM4A[63:0]))"
         + " + (sext:I128((ZMM2A[63:32])) * sext:I128((ZMM3A[63:32]))))"
         "T_2:I128 := (sext:I128((ZMM4B[63:0]))"
         + " + (sext:I128((ZMM2B[63:32])) * sext:I128((ZMM3B[63:32]))))"
         "ZMM1A := (((sext:I128((T_1:I128[63:0])) = T_1:I128))"
         + " ? ((T_1:I128[63:0])) : ((((T_1:I128[127:127]))"
         + " ? (0x8000000000000000:I64) : (0x7fffffffffffffff:I64))))"
         "ZMM1B := (((sext:I128((T_2:I128[63:0])) = T_2:I128))"
         + " ? ((T_2:I128[63:0])) : ((((T_2:I128[127:127]))"
         + " ? (0x8000000000000000:I64) : (0x7fffffffffffffff:I64))))" |]
      zeroAbove128

  (* The selector's low five bits index the 32 bytes of the two sources, the
     first source's sixteen first. *)
  [<TestMethod>]
  member _.``[X64] VPPERM picks from both sources (1)``() =
    let stmts = lift "8fe868a3cb40" (* vpperm xmm1, xmm2, xmm3, xmm4 *)
    let expected =
      [| "T_1:I256 := (((ZMM3B[63:0]) ++ (ZMM3A[63:0]))"
         + " ++ ((ZMM2B[63:0]) ++ (ZMM2A[63:0])))"
         "T_2:I8 := ((T_1:I256 >> (zext:I256(((ZMM4A[7:0]) & 0x1f:I8))"
         + " << 0x3:I256))[7:0])"
         "T_17:I8 := ((T_1:I256 >> (zext:I256(((ZMM4B[63:56]) & 0x1f:I8))"
         + " << 0x3:I256))[7:0])" |]
      |> Array.append zeroAbove128
    Assert.AreEqual<int>(25, stmts.Length)
    CollectionAssert.IsSubsetOf(expected, stmts)

  [<TestMethod>]
  member _.``[X64] VPROTQ rotates by its immediate (1)``() =
    test "8fe878c3ca07" (* vprotq xmm1, xmm2, 7 *)
    <| Array.append
      [| "ZMM1A := (((ZMM2A[63:0]) << 0x7:I64)"
         + " | ((ZMM2A[63:0]) >> 0x39:I64))"
         "ZMM1B := (((ZMM2B[63:0]) << 0x7:I64)"
         + " | ((ZMM2B[63:0]) >> 0x39:I64))" |] zeroAbove128

  (* XOP.W set: the count is what ModRM names, and a negative one rotates
     right, which is a left rotate by the count modulo the width. *)
  [<TestMethod>]
  member _.``[X64] VPROTQ rotates by a signed count (1)``() =
    test "8fe9e893cb" (* vprotq xmm1, xmm2, xmm3 *)
    <| Array.append
      [| "ZMM1A := (((ZMM2A[63:0]) << zext:I64(((ZMM3A[7:0]) & 0x3f:I8)))"
         + " | ((ZMM2A[63:0]) >> zext:I64(((- (ZMM3A[7:0])) & 0x3f:I8))))"
         "ZMM1B := (((ZMM2B[63:0]) << zext:I64(((ZMM3B[7:0]) & 0x3f:I8)))"
         + " | ((ZMM2B[63:0]) >> zext:I64(((- (ZMM3B[7:0])) & 0x3f:I8))))" |]
      zeroAbove128

  (* A negative count shifts right, arithmetically for VPSHA. *)
  [<TestMethod>]
  member _.``[X64] VPSHAQ shifts by a signed count (1)``() =
    test "8fe9e89b0b" (* vpshaq xmm1, xmm2, xmmword ptr [rbx] *)
    <| Array.append
      [| "T_2:I64 := [RBX]:I64"
         "T_1:I64 := [(RBX + 0x8:I64)]:I64"
         "ZMM1A := (((T_2:I64[7:7]))"
         + " ? (((ZMM2A[63:0]) ?>> zext:I64(((- (T_2:I64[7:0])) & 0x3f:I8))))"
         + " : (((ZMM2A[63:0]) << zext:I64(((T_2:I64[7:0]) & 0x3f:I8)))))"
         "ZMM1B := (((T_1:I64[7:7]))"
         + " ? (((ZMM2B[63:0]) ?>> zext:I64(((- (T_1:I64[7:0])) & 0x3f:I8))))"
         + " : (((ZMM2B[63:0]) << zext:I64(((T_1:I64[7:0]) & 0x3f:I8)))))" |]
      zeroAbove128

  [<TestMethod>]
  member _.``[X64] VPSHLQ shifts logically (1)``() =
    test "8fe9e897cb" (* vpshlq xmm1, xmm2, xmm3 *)
    <| Array.append
      [| "ZMM1A := (((ZMM3A[7:7]))"
         + " ? (((ZMM2A[63:0]) >> zext:I64(((- (ZMM3A[7:0])) & 0x3f:I8))))"
         + " : (((ZMM2A[63:0]) << zext:I64(((ZMM3A[7:0]) & 0x3f:I8)))))"
         "ZMM1B := (((ZMM3B[7:7]))"
         + " ? (((ZMM2B[63:0]) >> zext:I64(((- (ZMM3B[7:0])) & 0x3f:I8))))"
         + " : (((ZMM2B[63:0]) << zext:I64(((ZMM3B[7:0]) & 0x3f:I8)))))" |]
      zeroAbove128

  [<TestMethod>]
  member _.``[X64] VFRCZPD takes away the truncated part (1)``() =
    test "8fe97c81ca" (* vfrczpd ymm1, ymm2 *)
    <| Array.append
      [| "ZMM1A := ((ZMM2A[63:0]) -. rnd(0x3:I8, rint:I64((ZMM2A[63:0]))))"
         "ZMM1B := ((ZMM2B[63:0]) -. rnd(0x3:I8, rint:I64((ZMM2B[63:0]))))"
         "ZMM1C := ((ZMM2C[63:0]) -. rnd(0x3:I8, rint:I64((ZMM2C[63:0]))))"
         "ZMM1D := ((ZMM2D[63:0]) -. rnd(0x3:I8, rint:I64((ZMM2D[63:0]))))" |]
      zeroAbove256

  (* The scalar form clears the rest of the low 128 bits too, and reads its
     memory operand once. *)
  [<TestMethod>]
  member _.``[X64] VFRCZSS clears the upper elements (1)``() =
    test "8fe978820b" (* vfrczss xmm1, dword ptr [rbx] *)
    <| Array.append
      [| "T_1:I32 := [RBX]:I32"
         "ZMM1A := zext:I64((T_1:I32 -. rnd(0x3:I8, rint:I32(T_1:I32))))"
         "ZMM1B := 0x0:I64" |] zeroAbove128

  (* LWP keeps its state in a facility this lifter does not model. *)
  [<TestMethod>]
  member _.``[X64] LWPVAL is unsupported (1)``() =
    test "8feae812cb78563412" (* lwpval rdx, ebx, 0x12345678 *)
    <| [| "!!UnsupportedInstruction" |]

/// Intel AMX. The tile state lives in TILECFG and the eight TMM registers;
/// what an instruction does with it depends on the shapes TILECFG holds at run
/// time, so these check the instructions whose IR does not loop over them.
[<TestClass>]
type AMXLifterTests() =
  let lift (hex: string) =
    let isa = ISA(Architecture.Intel, WordSize.Bit64)
    let regFactory = RegisterFactory isa
    let builder = LowUIRBuilder(isa, regFactory, LowUIRStream())
    let reader = BinReader.Init Endian.Little
    let parser = Parser(WordSize.Bit64, reader) :> IInstructionParsable
    let ins = parser.Parse(ByteArray.ofHexString hex, 0UL)
    ins.Translate builder
    |> Array.map PrettyPrinter.ToString
    |> Array.filter (fun l -> not (l.StartsWith "(" || l.StartsWith "}"))

  let test hex (expectedStmts: string[]) =
    CollectionAssert.AreEqual(expectedStmts, lift hex)

  [<TestMethod>]
  member _.``[X64] TILERELEASE clears the configuration and every tile (1)``() =
    test "c4e27849c0" (* tilerelease *)
    <| [| "TILECFG := 0x0:I512"
          "TMM0 := 0x0:I8192"
          "TMM1 := 0x0:I8192"
          "TMM2 := 0x0:I8192"
          "TMM3 := 0x0:I8192"
          "TMM4 := 0x0:I8192"
          "TMM5 := 0x0:I8192"
          "TMM6 := 0x0:I8192"
          "TMM7 := 0x0:I8192" |]

  [<TestMethod>]
  member _.``[X64] STTILECFG stores the configuration (1)``() =
    test "c4e2794900" (* sttilecfg [rax] *)
    <| [| "[RAX] := TILECFG" |]

  (* TILEZERO faults on a tile the configuration leaves unused: palette 0, or
     no rows, or no bytes per row (TMM1's are bytes 49 and 18-19). *)
  [<TestMethod>]
  member _.``[X64] TILEZERO faults on an unused tile (1)``() =
    let check =
      "if (((TILECFG[7:0]) = 0x0:I8) | ((zext:I32((TILECFG[399:392])) = "
      + "0x0:I32) | (zext:I32((TILECFG[159:144])) = 0x0:I32))) then jmp "
      + "BadTile else jmp BadTileEnd"
    let mask = "0x" + String.replicate 124 "f" + "00ff:I512"
    test "c4e27b49c8" (* tilezero tmm1 *)
    <| [| check
          ":BadTile"
          "!!UndefinedInstruction"
          ":BadTileEnd"
          "TMM1 := 0x0:I8192"
          "TILECFG := (TILECFG & " + mask + ")" |]

/// The x87 FPU keeps the index of its stack top, TOP, in bits 13:11 of the
/// status word: a push decrements it and a pop increments it, so the first
/// value loaded into an empty stack lands in physical register 7 (Intel SDM
/// Vol. 1, 8.1.2). Software reads TOP back through FNSTSW, FNSTENV, FNSAVE,
/// and FXSAVE. These look only at the statements that write TOP, which are the
/// same in both builds; the rest is not (the analysis build also moves the
/// exponent halves and marks C0, C2, and C3 undefined).
[<TestClass>]
type X87LifterTests() =
  let liftAt addr (hex: string) =
    let isa = ISA(Architecture.Intel, WordSize.Bit64)
    let regFactory = RegisterFactory isa
    let builder = LowUIRBuilder(isa, regFactory, LowUIRStream())
    let reader = BinReader.Init Endian.Little
    let parser = Parser(WordSize.Bit64, reader) :> IInstructionParsable
    let ins = parser.Parse(ByteArray.ofHexString hex, addr)
    ins.Translate builder
    |> Array.map PrettyPrinter.ToString
    |> Array.filter (fun l -> not (l.StartsWith "(" || l.StartsWith "}"))

  let lift hex = liftAt 0UL hex

  (* The writes to FIP of an instruction at 0x401000. *)
  let fipWrites hex =
    liftAt 0x401000UL hex |> Array.filter (fun l -> l.StartsWith "FIP :=")

  let test hex (expectedStmts: string[]) =
    CollectionAssert.AreEqual(expectedStmts, lift hex)

  (* A write to TOP first clears bits 13:11 of FSW, which nothing else does. *)
  let topWrites hex =
    lift hex
    |> Array.filter (fun l -> l.StartsWith "FSW := ((FSW & 0xc7ff:I16)")

  (* TOP moved one place by `op`, kept within its three bits. *)
  let testTop hex op =
    let expected =
      [| "FSW := ((FSW & 0xc7ff:I16) | ((zext:I16(((((FSW & 0x3800:I16) >> "
         + "0xb:I16)[7:0]) " + op + " 0x1:I8)) << 0xb:I16) & 0x3800:I16))" |]
    CollectionAssert.AreEqual(expected, topWrites hex)

  (* The writes to the tag word, and to C1, bit 9 of FSW. *)
  let tagWrites hex =
    lift hex
    |> Array.filter (fun l ->
      l.StartsWith "FTW :=" || l.StartsWith "FSW := ((FSW & 0xfdff:I16)")

  let testTags hex (expectedStmts: string[]) =
    CollectionAssert.AreEqual(expectedStmts, tagWrites hex)

  (* Twice TOP: how far the tag word, kept by stack register, turns to be the
     FPU's own, kept by physical register. *)
  let topTwice =
    "(zext:I16((((FSW & 0x3800:I16) >> 0xb:I16)[7:0])) << 0x1:I16)"

  [<TestMethod>]
  member _.``[X64] FLDZ pushes by moving TOP down (1)``() =
    testTop "d9ee" (* fldz *) "-"

  [<TestMethod>]
  member _.``[X64] FSTP pops by moving TOP up (1)``() =
    testTop "ddd8" (* fstp st(0) *) "+"

  [<TestMethod>]
  member _.``[X64] FDECSTP moves TOP down (1)``() =
    testTop "d9f6" (* fdecstp *) "-"

  [<TestMethod>]
  member _.``[X64] FINCSTP moves TOP up (1)``() =
    testTop "d9f7" (* fincstp *) "+"

  (* EMMS puts TOP at zero as it empties the stack, as every MMX instruction
     does. *)
  [<TestMethod>]
  member _.``[X64] EMMS puts TOP at zero (1)``() =
    test "0f77" (* emms *)
    <| [| "FSW := ((FSW & 0xc7ff:I16) | 0x0:I16)"; "FTW := 0xffff:I16" |]

  (* The tag word is kept by stack register, so ST(1)'s tag is bits 3:2
     wherever TOP has put ST(1). *)
  [<TestMethod>]
  member _.``[X64] FFREE empties the tag under ST(i) (1)``() =
    test "ddc1" (* ffree st(1) *)
    <| [| "FIP := 0x0:I64"; "FTW := (FTW | 0xc:I16)" |]

  (* The register a push takes over is ST(7), whose tag is the top two bits
     of the word: if it still held a value, the push overflowed the stack,
     which sets C1, SF, and IE. Every tag then moves down a register, ST(0)'s
     reading 00, a value. *)
  [<TestMethod>]
  member _.``[X64] FLDZ tags its new top and flags an overflow (1)``() =
    testTags "d9ee" (* fldz *)
    <| [| "FSW := ((FSW & 0xfdff:I16) | (zext:I16((FTW < 0xc000:I16)) * "
          + "0x241:I16))"
          "FTW := (FTW << 0x2:I16)" |]

  (* FNSTSW reads the status word out with ES and B summing up the flags the
     control word leaves unmasked, which a stack fault sets without them. *)
  [<TestMethod>]
  member _.``[X64] FNSTSW sums up the flags it reads out (1)``() =
    let actual =
      lift "dd38" (* fnstsw [rax] *)
      |> Array.filter (fun l -> l.StartsWith "[RAX] :=")
    let expected =
      "[RAX] := ((FSW & 0x7f7f:I16) | (((((FSW & 0x3f:I16) & "
      + "(~ (FCW & 0x3f:I16))) = 0x0:I16)) ? (0x0:I16) : (0x8080:I16)))"
    CollectionAssert.AreEqual([| expected |], actual)

  (* A pop moves every tag up a register, the one it leaves coming in as
     ST(7), empty, and C1 reads 0, as it does after any exact result. *)
  [<TestMethod>]
  member _.``[X64] FSTP empties the register it pops (1)``() =
    testTags "ddd8" (* fstp st(0) *)
    <| [| "FTW := ((FTW >> 0x2:I16) | 0xc000:I16)"
          "FSW := ((FSW & 0xfdff:I16) | 0x0:I16)" |]

  (* FINCSTP and FDECSTP turn the stack and leave each value in its register,
     so the tags turn with the values. *)
  [<TestMethod>]
  member _.``[X64] FINCSTP turns the tags with the stack (1)``() =
    testTags "d9f7" (* fincstp *)
    <| [| "FTW := ((FTW >> 0x2:I16) | (FTW << 0xe:I16))"
          "FSW := ((FSW & 0xfdff:I16) | 0x0:I16)" |]

  [<TestMethod>]
  member _.``[X64] FDECSTP turns the tags with the stack (1)``() =
    testTags "d9f6" (* fdecstp *)
    <| [| "FTW := ((FTW << 0x2:I16) | (FTW >> 0xe:I16))"
          "FSW := ((FSW & 0xfdff:I16) | 0x0:I16)" |]

  (* FSQRT sets C1 to say whether it rounded up: the analysis build, which
     computes in doubles, says it did not, and an emulator sets it as the
     X87Float operation that computes the root reports. *)
  [<TestMethod>]
  member _.``[X64] FSQRT sets C1 as it rounded (1)``() =
#if EMULATION
    let c1 = "(T_1:I128[95:80])"
#else
    let c1 = "0x0:I16"
#endif
    testTags "d9fa" (* fsqrt *)
    <| [| "FSW := ((FSW & 0xfdff:I16) | " + c1 + ")" |]

  (* FXSAVE keeps one bit per physical register, set unless its tag is 11,
     empty, in the byte at offset 4; the byte after it is reserved. The tag
     word turns by twice TOP to be kept by physical register. *)
  [<TestMethod>]
  member _.``[X64] FXSAVE stores the abridged tag byte (1)``() =
    let physical =
      "((FTW << " + topTwice + ") | (FTW >> (0x10:I16 - " + topTwice + ")))"
    let notEmpty p =
      let bits = 3 <<< (2 * p)
      let mask = $"0x{bits:x}:I16"
      $"(zext:I8((({physical} & {mask}) != {mask})) << 0x{p:x}:I8)"
    let abridged =
      [ for p in 0 .. 7 -> notEmpty p ]
      |> List.reduce (fun acc t -> "(" + acc + " | " + t + ")")
    let actual =
      lift "0fae00" (* fxsave [rax] *)
      |> Array.filter (fun l -> l.StartsWith "[(RAX + 0x4:I64)]")
    let expected = [| "[(RAX + 0x4:I64)] := zext:I16(" + abridged + ")" |]
    CollectionAssert.AreEqual(expected, actual)

  (* FXRSTOR reads that byte back: a clear bit is an empty register, 11, and a
     set one a register holding a value, 00. The word then turns back by
     twice the TOP read with it, to be kept by stack register. *)
  [<TestMethod>]
  member _.``[X64] FXRSTOR expands the abridged tag byte (1)``() =
    let tagOf p =
      let bits = 3 <<< (2 * p)
      $"(zext:I16((~ ([(RAX + 0x4:I64)]:I8[{p}:{p}]))) * 0x{bits:x}:I16)"
    let tags =
      [ for p in 0 .. 7 -> tagOf p ]
      |> List.reduce (fun acc t -> "(" + acc + " | " + t + ")")
    let turned =
      "FTW := ((FTW >> " + topTwice + ") | (FTW << (0x10:I16 - " + topTwice
      + ")))"
    let actual =
      lift "0fae08" (* fxrstor [rax] *)
      |> Array.filter (fun l -> l.StartsWith "FTW :=")
    CollectionAssert.AreEqual([| "FTW := " + tags; turned |], actual)

  (* XRSTOR puts the x87 state its header marks as not held back in its
     initial configuration, which has no selector for either pointer: those
     are zeroed there and nowhere else in it (Intel SDM Vol. 1, 13.6). *)
  [<TestMethod>]
  member _.``[X64] XRSTOR clears the selectors of an initial x87 state (1)``() =
    let actual =
      lift "0fae2c24" (* xrstor [rsp] *)
      |> Array.filter (fun l -> l.StartsWith "FCS :=" || l.StartsWith "FDS :=")
    CollectionAssert.AreEqual([| "FCS := 0x0:I16"; "FDS := 0x0:I16" |], actual)

  (* An x87 instruction other than a control one records where it was as the
     last instruction, which FNSTENV and FNSAVE report (Intel SDM Vol. 1,
     8.1.8). FNOP counts, as on the hardware. *)
  [<TestMethod>]
  member _.``[X64] FLD1 records itself as the last instruction (1)``() =
    let actual = fipWrites "d9e8" (* fld1 *)
    CollectionAssert.AreEqual([| "FIP := 0x401000:I64" |], actual)

  [<TestMethod>]
  member _.``[X64] FADD records itself as the last instruction (1)``() =
    let actual = fipWrites "d8c1" (* fadd st(0), st(1) *)
    CollectionAssert.AreEqual([| "FIP := 0x401000:I64" |], actual)

  [<TestMethod>]
  member _.``[X64] FNOP records itself as the last instruction (1)``() =
    let actual = fipWrites "d9d0" (* fnop *)
    CollectionAssert.AreEqual([| "FIP := 0x401000:I64" |], actual)

  (* A control instruction leaves the pointers to the one before it. *)
  [<TestMethod>]
  member _.``[X64] FNSTCW leaves the last instruction alone (1)``() =
    CollectionAssert.AreEqual([||], fipWrites "d938" (* fnstcw [rax] *))

  [<TestMethod>]
  member _.``[X64] FWAIT leaves the last instruction alone (1)``() =
    CollectionAssert.AreEqual([||], fipWrites "9b" (* fwait *))

  (* FNCLEX clears the exception flags, SF among them, and with nothing
     flagged neither summary bit, ES or B, has anything to say (Intel SDM
     Vol. 2A, FCLEX/FNCLEX). *)
  [<TestMethod>]
  member _.``[X64] FNCLEX clears the summary with the flags (1)``() =
    let actual =
      lift "dbe2" (* fnclex *)
      |> Array.filter (fun l ->
        l.StartsWith "FSW :=" && not (l.Contains "undefined"))
    CollectionAssert.AreEqual([| "FSW := (FSW & 0x7f00:I16)" |], actual)

  (* A control word that unmasks a flagged exception sets ES and B at once, and
     one that masks every flagged exception leaves them nothing to say. *)
  [<TestMethod>]
  member _.``[X64] FLDCW sums up the flags it unmasks (1)``() =
    let actual =
      lift "d928" (* fldcw [rax] *)
      |> Array.filter (fun l ->
        l.StartsWith "FSW :=" && not (l.Contains "undefined"))
    let expected =
      "FSW := ((FSW & 0x7f7f:I16) | (((((FSW & 0x3f:I16) & "
      + "(~ (FCW & 0x3f:I16))) = 0x0:I16)) ? (0x0:I16) : (0x8080:I16)))"
    CollectionAssert.AreEqual([| expected |], actual)

  (* Once the environment is out, FNSTENV masks every exception, which leaves
     ES and B nothing to sum up. *)
  [<TestMethod>]
  member _.``[X64] FNSTENV masks every exception after the store (1)``() =
    let actual =
      lift "d930" (* fnstenv [rax] *)
      |> Array.filter (fun l -> l.StartsWith "FCW :=" || l.StartsWith "FSW :=")
    let expected = [| "FCW := (FCW | 0x3f:I16)"; "FSW := (FSW & 0x7f7f:I16)" |]
    CollectionAssert.AreEqual(expected, actual)
