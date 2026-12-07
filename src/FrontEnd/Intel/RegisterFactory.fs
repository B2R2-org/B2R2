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

namespace B2R2.FrontEnd.Intel

open B2R2
open B2R2.BinIR.LowUIR
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.BinLifter.LiftingUtils
open type Register
open type WordSize

/// Represents a factory for accessing various Intel register variables.
type RegisterFactory(isa: ISA) =
  let wordSize = isa.WordSize

  let stackPointer =
    if WordSize.is32 wordSize then ESP |> Register.toRegID
    else RSP |> Register.toRegID
    |> Some

  let framePointer =
    if WordSize.is32 wordSize then EBP |> Register.toRegID
    else RBP |> Register.toRegID
    |> Some

  let reg64 wordSize t name =
    if wordSize = Bit32 then AST.undef 64<rt> name else AST.var 64<rt> t name

  let reg32 wordSize t name r64 =
    if wordSize = Bit32 then AST.var 32<rt> t name else AST.xtlo 32<rt> r64

  let reg32ext wordSize name r64 =
    if wordSize = Bit32 then AST.undef 32<rt> name else AST.xtlo 32<rt> r64

  let reg16 wordSize r32 r64 =
    AST.xtlo 16<rt> (if wordSize = Bit32 then r32 else r64)

  let reg16ext wordSize name r64 =
    if wordSize = Bit32 then AST.undef 16<rt> name else AST.xtlo 16<rt> r64

  let regL8 wordSize r32 r64 =
    AST.xtlo 8<rt> (if wordSize = Bit32 then r32 else r64)

  let regH8 wordSize r32 r64 =
    AST.extract (if wordSize = Bit32 then r32 else r64) 8<rt> 8

  let regL8ext wordSize name r64 =
    if wordSize = Bit32 then AST.undef 8<rt> name else AST.xtlo 8<rt> r64

  let regBasic reg regString =
    AST.var (WordSize.toRegType wordSize) reg regString

  let reg256 a b c d = AST.revConcat [| a; b; c; d |]

  let reg512 a b c d e f g h = AST.revConcat [| a; b; c; d; e; f; g; h |]

#if DEBUG
  let assert64Bit wordSize =
    if wordSize = Bit64 then () else raise InvalidRegisterException

  let assert32Bit wordSize =
    if wordSize = Bit32 then () else raise InvalidRegisterException
#endif

  (* Registers *)
  let rax = reg64 wordSize (Register.toRegID RAX) "RAX"
  let rbx = reg64 wordSize (Register.toRegID RBX) "RBX"
  let rcx = reg64 wordSize (Register.toRegID RCX) "RCX"
  let rdx = reg64 wordSize (Register.toRegID RDX) "RDX"
  let rsi = reg64 wordSize (Register.toRegID RSI) "RSI"
  let rdi = reg64 wordSize (Register.toRegID RDI) "RDI"
  let rsp = reg64 wordSize (Register.toRegID RSP) "RSP"
  let rbp = reg64 wordSize (Register.toRegID RBP) "RBP"
  let r8 = reg64 wordSize (Register.toRegID R8) "R8"
  let r9 = reg64 wordSize (Register.toRegID R9) "R9"
  let r10 = reg64 wordSize (Register.toRegID R10) "R10"
  let r11 = reg64 wordSize (Register.toRegID R11) "R11"
  let r12 = reg64 wordSize (Register.toRegID R12) "R12"
  let r13 = reg64 wordSize (Register.toRegID R13) "R13"
  let r14 = reg64 wordSize (Register.toRegID R14) "R14"
  let r15 = reg64 wordSize (Register.toRegID R15) "R15"
  let eax = reg32 wordSize (Register.toRegID EAX) "EAX" rax
  let ebx = reg32 wordSize (Register.toRegID EBX) "EBX" rbx
  let ecx = reg32 wordSize (Register.toRegID ECX) "ECX" rcx
  let edx = reg32 wordSize (Register.toRegID EDX) "EDX" rdx
  let esi = reg32 wordSize (Register.toRegID ESI) "ESI" rsi
  let edi = reg32 wordSize (Register.toRegID EDI) "EDI" rdi
  let esp = reg32 wordSize (Register.toRegID ESP) "ESP" rsp
  let ebp = reg32 wordSize (Register.toRegID EBP) "EBP" rbp
  let r8d = reg32ext wordSize "R8D" r8
  let r9d = reg32ext wordSize "R9D" r9
  let r10d = reg32ext wordSize "R10D" r10
  let r11d = reg32ext wordSize "R11D" r11
  let r12d = reg32ext wordSize "R12D" r12
  let r13d = reg32ext wordSize "R13D" r13
  let r14d = reg32ext wordSize "R14D" r14
  let r15d = reg32ext wordSize "R15D" r15
  let ax = reg16 wordSize eax rax
  let bx = reg16 wordSize ebx rbx
  let cx = reg16 wordSize ecx rcx
  let dx = reg16 wordSize edx rdx
  let si = reg16 wordSize esi rsi
  let di = reg16 wordSize edi rdi
  let sp = reg16 wordSize esp rsp
  let bp = reg16 wordSize ebp rbp
  let r8w = reg16ext wordSize "R8W" r8
  let r9w = reg16ext wordSize "R9W" r9
  let r10w = reg16ext wordSize "R10W" r10
  let r11w = reg16ext wordSize "R11W" r11
  let r12w = reg16ext wordSize "R12W" r12
  let r13w = reg16ext wordSize "R13W" r13
  let r14w = reg16ext wordSize "R14W" r14
  let r15w = reg16ext wordSize "R15W" r15
  let al = regL8 wordSize eax rax
  let ah = regH8 wordSize eax rax
  let bl = regL8 wordSize ebx rbx
  let bh = regH8 wordSize ebx rbx
  let cl = regL8 wordSize ecx rcx
  let ch = regH8 wordSize ecx rcx
  let dl = regL8 wordSize edx rdx
  let dh = regH8 wordSize edx rdx
  let r8b = regL8ext wordSize "R8B" r8
  let r9b = regL8ext wordSize "R9B" r9
  let r10b = regL8ext wordSize "R10B" r10
  let r11b = regL8ext wordSize "R11B" r11
  let r12b = regL8ext wordSize "R12B" r12
  let r13b = regL8ext wordSize "R13B" r13
  let r14b = regL8ext wordSize "R14B" r14
  let r15b = regL8ext wordSize "R15B" r15
  let r16 = reg64 wordSize (Register.toRegID R16) "R16"
  let r17 = reg64 wordSize (Register.toRegID R17) "R17"
  let r18 = reg64 wordSize (Register.toRegID R18) "R18"
  let r19 = reg64 wordSize (Register.toRegID R19) "R19"
  let r20 = reg64 wordSize (Register.toRegID R20) "R20"
  let r21 = reg64 wordSize (Register.toRegID R21) "R21"
  let r22 = reg64 wordSize (Register.toRegID R22) "R22"
  let r23 = reg64 wordSize (Register.toRegID R23) "R23"
  let r24 = reg64 wordSize (Register.toRegID R24) "R24"
  let r25 = reg64 wordSize (Register.toRegID R25) "R25"
  let r26 = reg64 wordSize (Register.toRegID R26) "R26"
  let r27 = reg64 wordSize (Register.toRegID R27) "R27"
  let r28 = reg64 wordSize (Register.toRegID R28) "R28"
  let r29 = reg64 wordSize (Register.toRegID R29) "R29"
  let r30 = reg64 wordSize (Register.toRegID R30) "R30"
  let r31 = reg64 wordSize (Register.toRegID R31) "R31"
  let r16d = reg32ext wordSize "R16D" r16
  let r17d = reg32ext wordSize "R17D" r17
  let r18d = reg32ext wordSize "R18D" r18
  let r19d = reg32ext wordSize "R19D" r19
  let r20d = reg32ext wordSize "R20D" r20
  let r21d = reg32ext wordSize "R21D" r21
  let r22d = reg32ext wordSize "R22D" r22
  let r23d = reg32ext wordSize "R23D" r23
  let r24d = reg32ext wordSize "R24D" r24
  let r25d = reg32ext wordSize "R25D" r25
  let r26d = reg32ext wordSize "R26D" r26
  let r27d = reg32ext wordSize "R27D" r27
  let r28d = reg32ext wordSize "R28D" r28
  let r29d = reg32ext wordSize "R29D" r29
  let r30d = reg32ext wordSize "R30D" r30
  let r31d = reg32ext wordSize "R31D" r31
  let r16w = reg16ext wordSize "R16W" r16
  let r17w = reg16ext wordSize "R17W" r17
  let r18w = reg16ext wordSize "R18W" r18
  let r19w = reg16ext wordSize "R19W" r19
  let r20w = reg16ext wordSize "R20W" r20
  let r21w = reg16ext wordSize "R21W" r21
  let r22w = reg16ext wordSize "R22W" r22
  let r23w = reg16ext wordSize "R23W" r23
  let r24w = reg16ext wordSize "R24W" r24
  let r25w = reg16ext wordSize "R25W" r25
  let r26w = reg16ext wordSize "R26W" r26
  let r27w = reg16ext wordSize "R27W" r27
  let r28w = reg16ext wordSize "R28W" r28
  let r29w = reg16ext wordSize "R29W" r29
  let r30w = reg16ext wordSize "R30W" r30
  let r31w = reg16ext wordSize "R31W" r31
  let r16b = regL8ext wordSize "R16B" r16
  let r17b = regL8ext wordSize "R17B" r17
  let r18b = regL8ext wordSize "R18B" r18
  let r19b = regL8ext wordSize "R19B" r19
  let r20b = regL8ext wordSize "R20B" r20
  let r21b = regL8ext wordSize "R21B" r21
  let r22b = regL8ext wordSize "R22B" r22
  let r23b = regL8ext wordSize "R23B" r23
  let r24b = regL8ext wordSize "R24B" r24
  let r25b = regL8ext wordSize "R25B" r25
  let r26b = regL8ext wordSize "R26B" r26
  let r27b = regL8ext wordSize "R27B" r27
  let r28b = regL8ext wordSize "R28B" r28
  let r29b = regL8ext wordSize "R29B" r29
  let r30b = regL8ext wordSize "R30B" r30
  let r31b = regL8ext wordSize "R31B" r31
  let spl = regL8ext wordSize "SPL" rsp
  let bpl = regL8ext wordSize "BPL" rbp
  let sil = regL8ext wordSize "SIL" rsi
  let dil = regL8ext wordSize "DIL" rdi
  let eip = AST.pcvar 32<rt> "EIP"
  let rip = AST.pcvar 64<rt> "RIP"
  let cs = AST.var 16<rt> (Register.toRegID CS) "CS"
  let ds = AST.var 16<rt> (Register.toRegID DS) "DS"
  let es = AST.var 16<rt> (Register.toRegID ES) "ES"
  let fs = AST.var 16<rt> (Register.toRegID FS) "FS"
  let gs = AST.var 16<rt> (Register.toRegID GS) "GS"
  let ss = AST.var 16<rt> (Register.toRegID SS) "SS"
  let csbase = regBasic (Register.toRegID CSBase) "CSBase"
  let dsbase = regBasic (Register.toRegID DSBase) "DSBase"
  let esbase = regBasic (Register.toRegID ESBase) "ESBase"
  let idtrbase = AST.var 64<rt> (Register.toRegID IDTRBase) "IDTRBase"
  let idtrlimit = AST.var 16<rt> (Register.toRegID IDTRLimit) "IDTRLimit"
  let gdtrbase = AST.var 64<rt> (Register.toRegID GDTRBase) "GDTRBase"
  let gdtrlimit = AST.var 16<rt> (Register.toRegID GDTRLimit) "GDTRLimit"
  let fsbase = regBasic (Register.toRegID FSBase) "FSBase"
  let gsbase = regBasic (Register.toRegID GSBase) "GSBase"
  let ssbase = regBasic (Register.toRegID SSBase) "SSBase"
  let cr0 = regBasic (Register.toRegID CR0) "CR0"
  let cr2 = regBasic (Register.toRegID CR2) "CR2"
  let cr3 = regBasic (Register.toRegID CR3) "CR3"
  let cr4 = regBasic (Register.toRegID CR4) "CR4"
  let cr8 = regBasic (Register.toRegID CR8) "CR8"
  let xcr0 = AST.var 64<rt> (Register.toRegID XCR0) "XCR0"
  let tmm0 = AST.var 8192<rt> (Register.toRegID TMM0) "TMM0"
  let tmm1 = AST.var 8192<rt> (Register.toRegID TMM1) "TMM1"
  let tmm2 = AST.var 8192<rt> (Register.toRegID TMM2) "TMM2"
  let tmm3 = AST.var 8192<rt> (Register.toRegID TMM3) "TMM3"
  let tmm4 = AST.var 8192<rt> (Register.toRegID TMM4) "TMM4"
  let tmm5 = AST.var 8192<rt> (Register.toRegID TMM5) "TMM5"
  let tmm6 = AST.var 8192<rt> (Register.toRegID TMM6) "TMM6"
  let tmm7 = AST.var 8192<rt> (Register.toRegID TMM7) "TMM7"
  let tilecfg = AST.var 512<rt> (Register.toRegID TILECFG) "TILECFG"
  let oFlag = AST.var 1<rt> (Register.toRegID OF) "OF"
  let dFlag = AST.var 1<rt> (Register.toRegID DF) "DF"
  let iFlag = AST.var 1<rt> (Register.toRegID IF) "IF"
  let tFlag = AST.var 1<rt> (Register.toRegID TF) "TF"
  let sFlag = AST.var 1<rt> (Register.toRegID SF) "SF"
  let zFlag = AST.var 1<rt> (Register.toRegID ZF) "ZF"
  let aFlag = AST.var 1<rt> (Register.toRegID AF) "AF"
  let pFlag = AST.var 1<rt> (Register.toRegID PF) "PF"
  let cFlag = AST.var 1<rt> (Register.toRegID CF) "CF"
  let fcw = AST.var 16<rt> (Register.toRegID FCW) "FCW"
  let fsw = AST.var 16<rt> (Register.toRegID FSW) "FSW"
  let ftw = AST.var 16<rt> (Register.toRegID FTW) "FTW"
  let fop = AST.var 16<rt> (Register.toRegID FOP) "FOP"
  let fip = AST.var 64<rt> (Register.toRegID FIP) "FIP"
  let fcs = AST.var 16<rt> (Register.toRegID FCS) "FCS"
  let fdp = AST.var 64<rt> (Register.toRegID FDP) "FDP"
  let fds = AST.var 16<rt> (Register.toRegID FDS) "FDS"
  let st0a = AST.var 64<rt> (Register.toRegID ST0A) "ST0A"
  let st0b = AST.var 16<rt> (Register.toRegID ST0B) "ST0B"
  let st1a = AST.var 64<rt> (Register.toRegID ST1A) "ST1A"
  let st1b = AST.var 16<rt> (Register.toRegID ST1B) "ST1B"
  let st2a = AST.var 64<rt> (Register.toRegID ST2A) "ST2A"
  let st2b = AST.var 16<rt> (Register.toRegID ST2B) "ST2B"
  let st3a = AST.var 64<rt> (Register.toRegID ST3A) "ST3A"
  let st3b = AST.var 16<rt> (Register.toRegID ST3B) "ST3B"
  let st4a = AST.var 64<rt> (Register.toRegID ST4A) "ST4A"
  let st4b = AST.var 16<rt> (Register.toRegID ST4B) "ST4B"
  let st5a = AST.var 64<rt> (Register.toRegID ST5A) "ST5A"
  let st5b = AST.var 16<rt> (Register.toRegID ST5B) "ST5B"
  let st6a = AST.var 64<rt> (Register.toRegID ST6A) "ST6A"
  let st6b = AST.var 16<rt> (Register.toRegID ST6B) "ST6B"
  let st7a = AST.var 64<rt> (Register.toRegID ST7A) "ST7A"
  let st7b = AST.var 16<rt> (Register.toRegID ST7B) "ST7B"
  let st0 = AST.concat st0b st0a
  let st1 = AST.concat st1b st1a
  let st2 = AST.concat st2b st2a
  let st3 = AST.concat st3b st3a
  let st4 = AST.concat st4b st4a
  let st5 = AST.concat st5b st5a
  let st6 = AST.concat st6b st6a
  let st7 = AST.concat st7b st7a
  let ftop =
    AST.shr (AST.``and`` fsw (numI32 0x3800 16<rt>)) (numI32 11 16<rt>)
    |> AST.xtlo 8<rt>
  let ftw0 =
    AST.shr (AST.``and`` ftw (numI32 0x3 16<rt>)) (numI32 0 16<rt>)
    |> AST.xtlo 8<rt>
  let ftw1 =
    AST.shr (AST.``and`` ftw (numI32 0xC 16<rt>)) (numI32 2 16<rt>)
    |> AST.xtlo 8<rt>
  let ftw2 =
    AST.shr (AST.``and`` ftw (numI32 0x30 16<rt>)) (numI32 4 16<rt>)
    |> AST.xtlo 8<rt>
  let ftw3 =
    AST.shr (AST.``and`` ftw (numI32 0xC0 16<rt>)) (numI32 6 16<rt>)
    |> AST.xtlo 8<rt>
  let ftw4 =
    AST.shr (AST.``and`` ftw (numI32 0x300 16<rt>)) (numI32 8 16<rt>)
    |> AST.xtlo 8<rt>
  let ftw5 =
    AST.shr (AST.``and`` ftw (numI32 0xC00 16<rt>)) (numI32 10 16<rt>)
    |> AST.xtlo 8<rt>
  let ftw6 =
    AST.shr (AST.``and`` ftw (numI32 0x3000 16<rt>)) (numI32 12 16<rt>)
    |> AST.xtlo 8<rt>
  let ftw7 =
    AST.shr (AST.``and`` ftw (numI32 0xC000 16<rt>)) (numI32 14 16<rt>)
    |> AST.xtlo 8<rt>
  let fswc0 = AST.extract fsw 1<rt> 8
  let fswc1 = AST.extract fsw 1<rt> 9
  let fswc2 = AST.extract fsw 1<rt> 10
  let fswc3 = AST.extract fsw 1<rt> 14
  let zmm0a = AST.var 64<rt> (Register.toRegID ZMM0A) "ZMM0A"
  let zmm0b = AST.var 64<rt> (Register.toRegID ZMM0B) "ZMM0B"
  let zmm0c = AST.var 64<rt> (Register.toRegID ZMM0C) "ZMM0C"
  let zmm0d = AST.var 64<rt> (Register.toRegID ZMM0D) "ZMM0D"
  let zmm0e = AST.var 64<rt> (Register.toRegID ZMM0E) "ZMM0E"
  let zmm0f = AST.var 64<rt> (Register.toRegID ZMM0F) "ZMM0F"
  let zmm0g = AST.var 64<rt> (Register.toRegID ZMM0G) "ZMM0G"
  let zmm0h = AST.var 64<rt> (Register.toRegID ZMM0H) "ZMM0H"
  let zmm1a = AST.var 64<rt> (Register.toRegID ZMM1A) "ZMM1A"
  let zmm1b = AST.var 64<rt> (Register.toRegID ZMM1B) "ZMM1B"
  let zmm1c = AST.var 64<rt> (Register.toRegID ZMM1C) "ZMM1C"
  let zmm1d = AST.var 64<rt> (Register.toRegID ZMM1D) "ZMM1D"
  let zmm1e = AST.var 64<rt> (Register.toRegID ZMM1E) "ZMM1E"
  let zmm1f = AST.var 64<rt> (Register.toRegID ZMM1F) "ZMM1F"
  let zmm1g = AST.var 64<rt> (Register.toRegID ZMM1G) "ZMM1G"
  let zmm1h = AST.var 64<rt> (Register.toRegID ZMM1H) "ZMM1H"
  let zmm2a = AST.var 64<rt> (Register.toRegID ZMM2A) "ZMM2A"
  let zmm2b = AST.var 64<rt> (Register.toRegID ZMM2B) "ZMM2B"
  let zmm2c = AST.var 64<rt> (Register.toRegID ZMM2C) "ZMM2C"
  let zmm2d = AST.var 64<rt> (Register.toRegID ZMM2D) "ZMM2D"
  let zmm2e = AST.var 64<rt> (Register.toRegID ZMM2E) "ZMM2E"
  let zmm2f = AST.var 64<rt> (Register.toRegID ZMM2F) "ZMM2F"
  let zmm2g = AST.var 64<rt> (Register.toRegID ZMM2G) "ZMM2G"
  let zmm2h = AST.var 64<rt> (Register.toRegID ZMM2H) "ZMM2H"
  let zmm3a = AST.var 64<rt> (Register.toRegID ZMM3A) "ZMM3A"
  let zmm3b = AST.var 64<rt> (Register.toRegID ZMM3B) "ZMM3B"
  let zmm3c = AST.var 64<rt> (Register.toRegID ZMM3C) "ZMM3C"
  let zmm3d = AST.var 64<rt> (Register.toRegID ZMM3D) "ZMM3D"
  let zmm3e = AST.var 64<rt> (Register.toRegID ZMM3E) "ZMM3E"
  let zmm3f = AST.var 64<rt> (Register.toRegID ZMM3F) "ZMM3F"
  let zmm3g = AST.var 64<rt> (Register.toRegID ZMM3G) "ZMM3G"
  let zmm3h = AST.var 64<rt> (Register.toRegID ZMM3H) "ZMM3H"
  let zmm4a = AST.var 64<rt> (Register.toRegID ZMM4A) "ZMM4A"
  let zmm4b = AST.var 64<rt> (Register.toRegID ZMM4B) "ZMM4B"
  let zmm4c = AST.var 64<rt> (Register.toRegID ZMM4C) "ZMM4C"
  let zmm4d = AST.var 64<rt> (Register.toRegID ZMM4D) "ZMM4D"
  let zmm4e = AST.var 64<rt> (Register.toRegID ZMM4E) "ZMM4E"
  let zmm4f = AST.var 64<rt> (Register.toRegID ZMM4F) "ZMM4F"
  let zmm4g = AST.var 64<rt> (Register.toRegID ZMM4G) "ZMM4G"
  let zmm4h = AST.var 64<rt> (Register.toRegID ZMM4H) "ZMM4H"
  let zmm5a = AST.var 64<rt> (Register.toRegID ZMM5A) "ZMM5A"
  let zmm5b = AST.var 64<rt> (Register.toRegID ZMM5B) "ZMM5B"
  let zmm5c = AST.var 64<rt> (Register.toRegID ZMM5C) "ZMM5C"
  let zmm5d = AST.var 64<rt> (Register.toRegID ZMM5D) "ZMM5D"
  let zmm5e = AST.var 64<rt> (Register.toRegID ZMM5E) "ZMM5E"
  let zmm5f = AST.var 64<rt> (Register.toRegID ZMM5F) "ZMM5F"
  let zmm5g = AST.var 64<rt> (Register.toRegID ZMM5G) "ZMM5G"
  let zmm5h = AST.var 64<rt> (Register.toRegID ZMM5H) "ZMM5H"
  let zmm6a = AST.var 64<rt> (Register.toRegID ZMM6A) "ZMM6A"
  let zmm6b = AST.var 64<rt> (Register.toRegID ZMM6B) "ZMM6B"
  let zmm6c = AST.var 64<rt> (Register.toRegID ZMM6C) "ZMM6C"
  let zmm6d = AST.var 64<rt> (Register.toRegID ZMM6D) "ZMM6D"
  let zmm6e = AST.var 64<rt> (Register.toRegID ZMM6E) "ZMM6E"
  let zmm6f = AST.var 64<rt> (Register.toRegID ZMM6F) "ZMM6F"
  let zmm6g = AST.var 64<rt> (Register.toRegID ZMM6G) "ZMM6G"
  let zmm6h = AST.var 64<rt> (Register.toRegID ZMM6H) "ZMM6H"
  let zmm7a = AST.var 64<rt> (Register.toRegID ZMM7A) "ZMM7A"
  let zmm7b = AST.var 64<rt> (Register.toRegID ZMM7B) "ZMM7B"
  let zmm7c = AST.var 64<rt> (Register.toRegID ZMM7C) "ZMM7C"
  let zmm7d = AST.var 64<rt> (Register.toRegID ZMM7D) "ZMM7D"
  let zmm7e = AST.var 64<rt> (Register.toRegID ZMM7E) "ZMM7E"
  let zmm7f = AST.var 64<rt> (Register.toRegID ZMM7F) "ZMM7F"
  let zmm7g = AST.var 64<rt> (Register.toRegID ZMM7G) "ZMM7G"
  let zmm7h = AST.var 64<rt> (Register.toRegID ZMM7H) "ZMM7H"
  let zmm8a = AST.var 64<rt> (Register.toRegID ZMM8A) "ZMM8A"
  let zmm8b = AST.var 64<rt> (Register.toRegID ZMM8B) "ZMM8B"
  let zmm8c = AST.var 64<rt> (Register.toRegID ZMM8C) "ZMM8C"
  let zmm8d = AST.var 64<rt> (Register.toRegID ZMM8D) "ZMM8D"
  let zmm8e = AST.var 64<rt> (Register.toRegID ZMM8E) "ZMM8E"
  let zmm8f = AST.var 64<rt> (Register.toRegID ZMM8F) "ZMM8F"
  let zmm8g = AST.var 64<rt> (Register.toRegID ZMM8G) "ZMM8G"
  let zmm8h = AST.var 64<rt> (Register.toRegID ZMM8H) "ZMM8H"
  let zmm9a = AST.var 64<rt> (Register.toRegID ZMM9A) "ZMM9A"
  let zmm9b = AST.var 64<rt> (Register.toRegID ZMM9B) "ZMM9B"
  let zmm9c = AST.var 64<rt> (Register.toRegID ZMM9C) "ZMM9C"
  let zmm9d = AST.var 64<rt> (Register.toRegID ZMM9D) "ZMM9D"
  let zmm9e = AST.var 64<rt> (Register.toRegID ZMM9E) "ZMM9E"
  let zmm9f = AST.var 64<rt> (Register.toRegID ZMM9F) "ZMM9F"
  let zmm9g = AST.var 64<rt> (Register.toRegID ZMM9G) "ZMM9G"
  let zmm9h = AST.var 64<rt> (Register.toRegID ZMM9H) "ZMM9H"
  let zmm10a = AST.var 64<rt> (Register.toRegID ZMM10A) "ZMM10A"
  let zmm10b = AST.var 64<rt> (Register.toRegID ZMM10B) "ZMM10B"
  let zmm10c = AST.var 64<rt> (Register.toRegID ZMM10C) "ZMM10C"
  let zmm10d = AST.var 64<rt> (Register.toRegID ZMM10D) "ZMM10D"
  let zmm10e = AST.var 64<rt> (Register.toRegID ZMM10E) "ZMM10E"
  let zmm10f = AST.var 64<rt> (Register.toRegID ZMM10F) "ZMM10F"
  let zmm10g = AST.var 64<rt> (Register.toRegID ZMM10G) "ZMM10G"
  let zmm10h = AST.var 64<rt> (Register.toRegID ZMM10H) "ZMM10H"
  let zmm11a = AST.var 64<rt> (Register.toRegID ZMM11A) "ZMM11A"
  let zmm11b = AST.var 64<rt> (Register.toRegID ZMM11B) "ZMM11B"
  let zmm11c = AST.var 64<rt> (Register.toRegID ZMM11C) "ZMM11C"
  let zmm11d = AST.var 64<rt> (Register.toRegID ZMM11D) "ZMM11D"
  let zmm11e = AST.var 64<rt> (Register.toRegID ZMM11E) "ZMM11E"
  let zmm11f = AST.var 64<rt> (Register.toRegID ZMM11F) "ZMM11F"
  let zmm11g = AST.var 64<rt> (Register.toRegID ZMM11G) "ZMM11G"
  let zmm11h = AST.var 64<rt> (Register.toRegID ZMM11H) "ZMM11H"
  let zmm12a = AST.var 64<rt> (Register.toRegID ZMM12A) "ZMM12A"
  let zmm12b = AST.var 64<rt> (Register.toRegID ZMM12B) "ZMM12B"
  let zmm12c = AST.var 64<rt> (Register.toRegID ZMM12C) "ZMM12C"
  let zmm12d = AST.var 64<rt> (Register.toRegID ZMM12D) "ZMM12D"
  let zmm12e = AST.var 64<rt> (Register.toRegID ZMM12E) "ZMM12E"
  let zmm12f = AST.var 64<rt> (Register.toRegID ZMM12F) "ZMM12F"
  let zmm12g = AST.var 64<rt> (Register.toRegID ZMM12G) "ZMM12G"
  let zmm12h = AST.var 64<rt> (Register.toRegID ZMM12H) "ZMM12H"
  let zmm13a = AST.var 64<rt> (Register.toRegID ZMM13A) "ZMM13A"
  let zmm13b = AST.var 64<rt> (Register.toRegID ZMM13B) "ZMM13B"
  let zmm13c = AST.var 64<rt> (Register.toRegID ZMM13C) "ZMM13C"
  let zmm13d = AST.var 64<rt> (Register.toRegID ZMM13D) "ZMM13D"
  let zmm13e = AST.var 64<rt> (Register.toRegID ZMM13E) "ZMM13E"
  let zmm13f = AST.var 64<rt> (Register.toRegID ZMM13F) "ZMM13F"
  let zmm13g = AST.var 64<rt> (Register.toRegID ZMM13G) "ZMM13G"
  let zmm13h = AST.var 64<rt> (Register.toRegID ZMM13H) "ZMM13H"
  let zmm14a = AST.var 64<rt> (Register.toRegID ZMM14A) "ZMM14A"
  let zmm14b = AST.var 64<rt> (Register.toRegID ZMM14B) "ZMM14B"
  let zmm14c = AST.var 64<rt> (Register.toRegID ZMM14C) "ZMM14C"
  let zmm14d = AST.var 64<rt> (Register.toRegID ZMM14D) "ZMM14D"
  let zmm14e = AST.var 64<rt> (Register.toRegID ZMM14E) "ZMM14E"
  let zmm14f = AST.var 64<rt> (Register.toRegID ZMM14F) "ZMM14F"
  let zmm14g = AST.var 64<rt> (Register.toRegID ZMM14G) "ZMM14G"
  let zmm14h = AST.var 64<rt> (Register.toRegID ZMM14H) "ZMM14H"
  let zmm15a = AST.var 64<rt> (Register.toRegID ZMM15A) "ZMM15A"
  let zmm15b = AST.var 64<rt> (Register.toRegID ZMM15B) "ZMM15B"
  let zmm15c = AST.var 64<rt> (Register.toRegID ZMM15C) "ZMM15C"
  let zmm15d = AST.var 64<rt> (Register.toRegID ZMM15D) "ZMM15D"
  let zmm15e = AST.var 64<rt> (Register.toRegID ZMM15E) "ZMM15E"
  let zmm15f = AST.var 64<rt> (Register.toRegID ZMM15F) "ZMM15F"
  let zmm15g = AST.var 64<rt> (Register.toRegID ZMM15G) "ZMM15G"
  let zmm15h = AST.var 64<rt> (Register.toRegID ZMM15H) "ZMM15H"
  let zmm16a = AST.var 64<rt> (Register.toRegID ZMM16A) "ZMM16A"
  let zmm16b = AST.var 64<rt> (Register.toRegID ZMM16B) "ZMM16B"
  let zmm16c = AST.var 64<rt> (Register.toRegID ZMM16C) "ZMM16C"
  let zmm16d = AST.var 64<rt> (Register.toRegID ZMM16D) "ZMM16D"
  let zmm16e = AST.var 64<rt> (Register.toRegID ZMM16E) "ZMM16E"
  let zmm16f = AST.var 64<rt> (Register.toRegID ZMM16F) "ZMM16F"
  let zmm16g = AST.var 64<rt> (Register.toRegID ZMM16G) "ZMM16G"
  let zmm16h = AST.var 64<rt> (Register.toRegID ZMM16H) "ZMM16H"
  let zmm17a = AST.var 64<rt> (Register.toRegID ZMM17A) "ZMM17A"
  let zmm17b = AST.var 64<rt> (Register.toRegID ZMM17B) "ZMM17B"
  let zmm17c = AST.var 64<rt> (Register.toRegID ZMM17C) "ZMM17C"
  let zmm17d = AST.var 64<rt> (Register.toRegID ZMM17D) "ZMM17D"
  let zmm17e = AST.var 64<rt> (Register.toRegID ZMM17E) "ZMM17E"
  let zmm17f = AST.var 64<rt> (Register.toRegID ZMM17F) "ZMM17F"
  let zmm17g = AST.var 64<rt> (Register.toRegID ZMM17G) "ZMM17G"
  let zmm17h = AST.var 64<rt> (Register.toRegID ZMM17H) "ZMM17H"
  let zmm18a = AST.var 64<rt> (Register.toRegID ZMM18A) "ZMM18A"
  let zmm18b = AST.var 64<rt> (Register.toRegID ZMM18B) "ZMM18B"
  let zmm18c = AST.var 64<rt> (Register.toRegID ZMM18C) "ZMM18C"
  let zmm18d = AST.var 64<rt> (Register.toRegID ZMM18D) "ZMM18D"
  let zmm18e = AST.var 64<rt> (Register.toRegID ZMM18E) "ZMM18E"
  let zmm18f = AST.var 64<rt> (Register.toRegID ZMM18F) "ZMM18F"
  let zmm18g = AST.var 64<rt> (Register.toRegID ZMM18G) "ZMM18G"
  let zmm18h = AST.var 64<rt> (Register.toRegID ZMM18H) "ZMM18H"
  let zmm19a = AST.var 64<rt> (Register.toRegID ZMM19A) "ZMM19A"
  let zmm19b = AST.var 64<rt> (Register.toRegID ZMM19B) "ZMM19B"
  let zmm19c = AST.var 64<rt> (Register.toRegID ZMM19C) "ZMM19C"
  let zmm19d = AST.var 64<rt> (Register.toRegID ZMM19D) "ZMM19D"
  let zmm19e = AST.var 64<rt> (Register.toRegID ZMM19E) "ZMM19E"
  let zmm19f = AST.var 64<rt> (Register.toRegID ZMM19F) "ZMM19F"
  let zmm19g = AST.var 64<rt> (Register.toRegID ZMM19G) "ZMM19G"
  let zmm19h = AST.var 64<rt> (Register.toRegID ZMM19H) "ZMM19H"
  let zmm20a = AST.var 64<rt> (Register.toRegID ZMM20A) "ZMM20A"
  let zmm20b = AST.var 64<rt> (Register.toRegID ZMM20B) "ZMM20B"
  let zmm20c = AST.var 64<rt> (Register.toRegID ZMM20C) "ZMM20C"
  let zmm20d = AST.var 64<rt> (Register.toRegID ZMM20D) "ZMM20D"
  let zmm20e = AST.var 64<rt> (Register.toRegID ZMM20E) "ZMM20E"
  let zmm20f = AST.var 64<rt> (Register.toRegID ZMM20F) "ZMM20F"
  let zmm20g = AST.var 64<rt> (Register.toRegID ZMM20G) "ZMM20G"
  let zmm20h = AST.var 64<rt> (Register.toRegID ZMM20H) "ZMM20H"
  let zmm21a = AST.var 64<rt> (Register.toRegID ZMM21A) "ZMM21A"
  let zmm21b = AST.var 64<rt> (Register.toRegID ZMM21B) "ZMM21B"
  let zmm21c = AST.var 64<rt> (Register.toRegID ZMM21C) "ZMM21C"
  let zmm21d = AST.var 64<rt> (Register.toRegID ZMM21D) "ZMM21D"
  let zmm21e = AST.var 64<rt> (Register.toRegID ZMM21E) "ZMM21E"
  let zmm21f = AST.var 64<rt> (Register.toRegID ZMM21F) "ZMM21F"
  let zmm21g = AST.var 64<rt> (Register.toRegID ZMM21G) "ZMM21G"
  let zmm21h = AST.var 64<rt> (Register.toRegID ZMM21H) "ZMM21H"
  let zmm22a = AST.var 64<rt> (Register.toRegID ZMM22A) "ZMM22A"
  let zmm22b = AST.var 64<rt> (Register.toRegID ZMM22B) "ZMM22B"
  let zmm22c = AST.var 64<rt> (Register.toRegID ZMM22C) "ZMM22C"
  let zmm22d = AST.var 64<rt> (Register.toRegID ZMM22D) "ZMM22D"
  let zmm22e = AST.var 64<rt> (Register.toRegID ZMM22E) "ZMM22E"
  let zmm22f = AST.var 64<rt> (Register.toRegID ZMM22F) "ZMM22F"
  let zmm22g = AST.var 64<rt> (Register.toRegID ZMM22G) "ZMM22G"
  let zmm22h = AST.var 64<rt> (Register.toRegID ZMM22H) "ZMM22H"
  let zmm23a = AST.var 64<rt> (Register.toRegID ZMM23A) "ZMM23A"
  let zmm23b = AST.var 64<rt> (Register.toRegID ZMM23B) "ZMM23B"
  let zmm23c = AST.var 64<rt> (Register.toRegID ZMM23C) "ZMM23C"
  let zmm23d = AST.var 64<rt> (Register.toRegID ZMM23D) "ZMM23D"
  let zmm23e = AST.var 64<rt> (Register.toRegID ZMM23E) "ZMM23E"
  let zmm23f = AST.var 64<rt> (Register.toRegID ZMM23F) "ZMM23F"
  let zmm23g = AST.var 64<rt> (Register.toRegID ZMM23G) "ZMM23G"
  let zmm23h = AST.var 64<rt> (Register.toRegID ZMM23H) "ZMM23H"
  let zmm24a = AST.var 64<rt> (Register.toRegID ZMM24A) "ZMM24A"
  let zmm24b = AST.var 64<rt> (Register.toRegID ZMM24B) "ZMM24B"
  let zmm24c = AST.var 64<rt> (Register.toRegID ZMM24C) "ZMM24C"
  let zmm24d = AST.var 64<rt> (Register.toRegID ZMM24D) "ZMM24D"
  let zmm24e = AST.var 64<rt> (Register.toRegID ZMM24E) "ZMM24E"
  let zmm24f = AST.var 64<rt> (Register.toRegID ZMM24F) "ZMM24F"
  let zmm24g = AST.var 64<rt> (Register.toRegID ZMM24G) "ZMM24G"
  let zmm24h = AST.var 64<rt> (Register.toRegID ZMM24H) "ZMM24H"
  let zmm25a = AST.var 64<rt> (Register.toRegID ZMM25A) "ZMM25A"
  let zmm25b = AST.var 64<rt> (Register.toRegID ZMM25B) "ZMM25B"
  let zmm25c = AST.var 64<rt> (Register.toRegID ZMM25C) "ZMM25C"
  let zmm25d = AST.var 64<rt> (Register.toRegID ZMM25D) "ZMM25D"
  let zmm25e = AST.var 64<rt> (Register.toRegID ZMM25E) "ZMM25E"
  let zmm25f = AST.var 64<rt> (Register.toRegID ZMM25F) "ZMM25F"
  let zmm25g = AST.var 64<rt> (Register.toRegID ZMM25G) "ZMM25G"
  let zmm25h = AST.var 64<rt> (Register.toRegID ZMM25H) "ZMM25H"
  let zmm26a = AST.var 64<rt> (Register.toRegID ZMM26A) "ZMM26A"
  let zmm26b = AST.var 64<rt> (Register.toRegID ZMM26B) "ZMM26B"
  let zmm26c = AST.var 64<rt> (Register.toRegID ZMM26C) "ZMM26C"
  let zmm26d = AST.var 64<rt> (Register.toRegID ZMM26D) "ZMM26D"
  let zmm26e = AST.var 64<rt> (Register.toRegID ZMM26E) "ZMM26E"
  let zmm26f = AST.var 64<rt> (Register.toRegID ZMM26F) "ZMM26F"
  let zmm26g = AST.var 64<rt> (Register.toRegID ZMM26G) "ZMM26G"
  let zmm26h = AST.var 64<rt> (Register.toRegID ZMM26H) "ZMM26H"
  let zmm27a = AST.var 64<rt> (Register.toRegID ZMM27A) "ZMM27A"
  let zmm27b = AST.var 64<rt> (Register.toRegID ZMM27B) "ZMM27B"
  let zmm27c = AST.var 64<rt> (Register.toRegID ZMM27C) "ZMM27C"
  let zmm27d = AST.var 64<rt> (Register.toRegID ZMM27D) "ZMM27D"
  let zmm27e = AST.var 64<rt> (Register.toRegID ZMM27E) "ZMM27E"
  let zmm27f = AST.var 64<rt> (Register.toRegID ZMM27F) "ZMM27F"
  let zmm27g = AST.var 64<rt> (Register.toRegID ZMM27G) "ZMM27G"
  let zmm27h = AST.var 64<rt> (Register.toRegID ZMM27H) "ZMM27H"
  let zmm28a = AST.var 64<rt> (Register.toRegID ZMM28A) "ZMM28A"
  let zmm28b = AST.var 64<rt> (Register.toRegID ZMM28B) "ZMM28B"
  let zmm28c = AST.var 64<rt> (Register.toRegID ZMM28C) "ZMM28C"
  let zmm28d = AST.var 64<rt> (Register.toRegID ZMM28D) "ZMM28D"
  let zmm28e = AST.var 64<rt> (Register.toRegID ZMM28E) "ZMM28E"
  let zmm28f = AST.var 64<rt> (Register.toRegID ZMM28F) "ZMM28F"
  let zmm28g = AST.var 64<rt> (Register.toRegID ZMM28G) "ZMM28G"
  let zmm28h = AST.var 64<rt> (Register.toRegID ZMM28H) "ZMM28H"
  let zmm29a = AST.var 64<rt> (Register.toRegID ZMM29A) "ZMM29A"
  let zmm29b = AST.var 64<rt> (Register.toRegID ZMM29B) "ZMM29B"
  let zmm29c = AST.var 64<rt> (Register.toRegID ZMM29C) "ZMM29C"
  let zmm29d = AST.var 64<rt> (Register.toRegID ZMM29D) "ZMM29D"
  let zmm29e = AST.var 64<rt> (Register.toRegID ZMM29E) "ZMM29E"
  let zmm29f = AST.var 64<rt> (Register.toRegID ZMM29F) "ZMM29F"
  let zmm29g = AST.var 64<rt> (Register.toRegID ZMM29G) "ZMM29G"
  let zmm29h = AST.var 64<rt> (Register.toRegID ZMM29H) "ZMM29H"
  let zmm30a = AST.var 64<rt> (Register.toRegID ZMM30A) "ZMM30A"
  let zmm30b = AST.var 64<rt> (Register.toRegID ZMM30B) "ZMM30B"
  let zmm30c = AST.var 64<rt> (Register.toRegID ZMM30C) "ZMM30C"
  let zmm30d = AST.var 64<rt> (Register.toRegID ZMM30D) "ZMM30D"
  let zmm30e = AST.var 64<rt> (Register.toRegID ZMM30E) "ZMM30E"
  let zmm30f = AST.var 64<rt> (Register.toRegID ZMM30F) "ZMM30F"
  let zmm30g = AST.var 64<rt> (Register.toRegID ZMM30G) "ZMM30G"
  let zmm30h = AST.var 64<rt> (Register.toRegID ZMM30H) "ZMM30H"
  let zmm31a = AST.var 64<rt> (Register.toRegID ZMM31A) "ZMM31A"
  let zmm31b = AST.var 64<rt> (Register.toRegID ZMM31B) "ZMM31B"
  let zmm31c = AST.var 64<rt> (Register.toRegID ZMM31C) "ZMM31C"
  let zmm31d = AST.var 64<rt> (Register.toRegID ZMM31D) "ZMM31D"
  let zmm31e = AST.var 64<rt> (Register.toRegID ZMM31E) "ZMM31E"
  let zmm31f = AST.var 64<rt> (Register.toRegID ZMM31F) "ZMM31F"
  let zmm31g = AST.var 64<rt> (Register.toRegID ZMM31G) "ZMM31G"
  let zmm31h = AST.var 64<rt> (Register.toRegID ZMM31H) "ZMM31H"
  let xmm0 = AST.concat zmm0b zmm0a
  let xmm1 = AST.concat zmm1b zmm1a
  let xmm2 = AST.concat zmm2b zmm2a
  let xmm3 = AST.concat zmm3b zmm3a
  let xmm4 = AST.concat zmm4b zmm4a
  let xmm5 = AST.concat zmm5b zmm5a
  let xmm6 = AST.concat zmm6b zmm6a
  let xmm7 = AST.concat zmm7b zmm7a
  let xmm8 = AST.concat zmm8b zmm8a
  let xmm9 = AST.concat zmm9b zmm9a
  let xmm10 = AST.concat zmm10b zmm10a
  let xmm11 = AST.concat zmm11b zmm11a
  let xmm12 = AST.concat zmm12b zmm12a
  let xmm13 = AST.concat zmm13b zmm13a
  let xmm14 = AST.concat zmm14b zmm14a
  let xmm15 = AST.concat zmm15b zmm15a
  let xmm16 = AST.concat zmm16b zmm16a
  let xmm17 = AST.concat zmm17b zmm17a
  let xmm18 = AST.concat zmm18b zmm18a
  let xmm19 = AST.concat zmm19b zmm19a
  let xmm20 = AST.concat zmm20b zmm20a
  let xmm21 = AST.concat zmm21b zmm21a
  let xmm22 = AST.concat zmm22b zmm22a
  let xmm23 = AST.concat zmm23b zmm23a
  let xmm24 = AST.concat zmm24b zmm24a
  let xmm25 = AST.concat zmm25b zmm25a
  let xmm26 = AST.concat zmm26b zmm26a
  let xmm27 = AST.concat zmm27b zmm27a
  let xmm28 = AST.concat zmm28b zmm28a
  let xmm29 = AST.concat zmm29b zmm29a
  let xmm30 = AST.concat zmm30b zmm30a
  let xmm31 = AST.concat zmm31b zmm31a
  let ymm0 = reg256 zmm0a zmm0b zmm0c zmm0d
  let ymm1 = reg256 zmm1a zmm1b zmm1c zmm1d
  let ymm2 = reg256 zmm2a zmm2b zmm2c zmm2d
  let ymm3 = reg256 zmm3a zmm3b zmm3c zmm3d
  let ymm4 = reg256 zmm4a zmm4b zmm4c zmm4d
  let ymm5 = reg256 zmm5a zmm5b zmm5c zmm5d
  let ymm6 = reg256 zmm6a zmm6b zmm6c zmm6d
  let ymm7 = reg256 zmm7a zmm7b zmm7c zmm7d
  let ymm8 = reg256 zmm8a zmm8b zmm8c zmm8d
  let ymm9 = reg256 zmm9a zmm9b zmm9c zmm9d
  let ymm10 = reg256 zmm10a zmm10b zmm10c zmm10d
  let ymm11 = reg256 zmm11a zmm11b zmm11c zmm11d
  let ymm12 = reg256 zmm12a zmm12b zmm12c zmm12d
  let ymm13 = reg256 zmm13a zmm13b zmm13c zmm13d
  let ymm14 = reg256 zmm14a zmm14b zmm14c zmm14d
  let ymm15 = reg256 zmm15a zmm15b zmm15c zmm15d
  let ymm16 = reg256 zmm16a zmm16b zmm16c zmm16d
  let ymm17 = reg256 zmm17a zmm17b zmm17c zmm17d
  let ymm18 = reg256 zmm18a zmm18b zmm18c zmm18d
  let ymm19 = reg256 zmm19a zmm19b zmm19c zmm19d
  let ymm20 = reg256 zmm20a zmm20b zmm20c zmm20d
  let ymm21 = reg256 zmm21a zmm21b zmm21c zmm21d
  let ymm22 = reg256 zmm22a zmm22b zmm22c zmm22d
  let ymm23 = reg256 zmm23a zmm23b zmm23c zmm23d
  let ymm24 = reg256 zmm24a zmm24b zmm24c zmm24d
  let ymm25 = reg256 zmm25a zmm25b zmm25c zmm25d
  let ymm26 = reg256 zmm26a zmm26b zmm26c zmm26d
  let ymm27 = reg256 zmm27a zmm27b zmm27c zmm27d
  let ymm28 = reg256 zmm28a zmm28b zmm28c zmm28d
  let ymm29 = reg256 zmm29a zmm29b zmm29c zmm29d
  let ymm30 = reg256 zmm30a zmm30b zmm30c zmm30d
  let ymm31 = reg256 zmm31a zmm31b zmm31c zmm31d
  let zmm0 = reg512 zmm0a zmm0b zmm0c zmm0d zmm0e zmm0f zmm0g zmm0h
  let zmm1 = reg512 zmm1a zmm1b zmm1c zmm1d zmm1e zmm1f zmm1g zmm1h
  let zmm2 = reg512 zmm2a zmm2b zmm2c zmm2d zmm2e zmm2f zmm2g zmm2h
  let zmm3 = reg512 zmm3a zmm3b zmm3c zmm3d zmm3e zmm3f zmm3g zmm3h
  let zmm4 = reg512 zmm4a zmm4b zmm4c zmm4d zmm4e zmm4f zmm4g zmm4h
  let zmm5 = reg512 zmm5a zmm5b zmm5c zmm5d zmm5e zmm5f zmm5g zmm5h
  let zmm6 = reg512 zmm6a zmm6b zmm6c zmm6d zmm6e zmm6f zmm6g zmm6h
  let zmm7 = reg512 zmm7a zmm7b zmm7c zmm7d zmm7e zmm7f zmm7g zmm7h
  let zmm8 = reg512 zmm8a zmm8b zmm8c zmm8d zmm8e zmm8f zmm8g zmm8h
  let zmm9 = reg512 zmm9a zmm9b zmm9c zmm9d zmm9e zmm9f zmm9g zmm9h
  let zmm10 = reg512 zmm10a zmm10b zmm10c zmm10d zmm10e zmm10f zmm10g zmm10h
  let zmm11 = reg512 zmm11a zmm11b zmm11c zmm11d zmm11e zmm11f zmm11g zmm11h
  let zmm12 = reg512 zmm12a zmm12b zmm12c zmm12d zmm12e zmm12f zmm12g zmm12h
  let zmm13 = reg512 zmm13a zmm13b zmm13c zmm13d zmm13e zmm13f zmm13g zmm13h
  let zmm14 = reg512 zmm14a zmm14b zmm14c zmm14d zmm14e zmm14f zmm14g zmm14h
  let zmm15 = reg512 zmm15a zmm15b zmm15c zmm15d zmm15e zmm15f zmm15g zmm15h
  let zmm16 = reg512 zmm16a zmm16b zmm16c zmm16d zmm16e zmm16f zmm16g zmm16h
  let zmm17 = reg512 zmm17a zmm17b zmm17c zmm17d zmm17e zmm17f zmm17g zmm17h
  let zmm18 = reg512 zmm18a zmm18b zmm18c zmm18d zmm18e zmm18f zmm18g zmm18h
  let zmm19 = reg512 zmm19a zmm19b zmm19c zmm19d zmm19e zmm19f zmm19g zmm19h
  let zmm20 = reg512 zmm20a zmm20b zmm20c zmm20d zmm20e zmm20f zmm20g zmm20h
  let zmm21 = reg512 zmm21a zmm21b zmm21c zmm21d zmm21e zmm21f zmm21g zmm21h
  let zmm22 = reg512 zmm22a zmm22b zmm22c zmm22d zmm22e zmm22f zmm22g zmm22h
  let zmm23 = reg512 zmm23a zmm23b zmm23c zmm23d zmm23e zmm23f zmm23g zmm23h
  let zmm24 = reg512 zmm24a zmm24b zmm24c zmm24d zmm24e zmm24f zmm24g zmm24h
  let zmm25 = reg512 zmm25a zmm25b zmm25c zmm25d zmm25e zmm25f zmm25g zmm25h
  let zmm26 = reg512 zmm26a zmm26b zmm26c zmm26d zmm26e zmm26f zmm26g zmm26h
  let zmm27 = reg512 zmm27a zmm27b zmm27c zmm27d zmm27e zmm27f zmm27g zmm27h
  let zmm28 = reg512 zmm28a zmm28b zmm28c zmm28d zmm28e zmm28f zmm28g zmm28h
  let zmm29 = reg512 zmm29a zmm29b zmm29c zmm29d zmm29e zmm29f zmm29g zmm29h
  let zmm30 = reg512 zmm30a zmm30b zmm30c zmm30d zmm30e zmm30f zmm30g zmm30h
  let zmm31 = reg512 zmm31a zmm31b zmm31c zmm31d zmm31e zmm31f zmm31g zmm31h
  let bnd0a = AST.var 64<rt> (Register.toRegID BND0A) "BND0A"
  let bnd0b = AST.var 64<rt> (Register.toRegID BND0B) "BND0B"
  let bnd1a = AST.var 64<rt> (Register.toRegID BND1A) "BND1A"
  let bnd1b = AST.var 64<rt> (Register.toRegID BND1B) "BND1B"
  let bnd2a = AST.var 64<rt> (Register.toRegID BND2A) "BND2A"
  let bnd2b = AST.var 64<rt> (Register.toRegID BND2B) "BND2B"
  let bnd3a = AST.var 64<rt> (Register.toRegID BND3A) "BND3A"
  let bnd3b = AST.var 64<rt> (Register.toRegID BND3B) "BND3B"
  let bnd0 = AST.concat bnd0b bnd0a
  let bnd1 = AST.concat bnd1b bnd1a
  let bnd2 = AST.concat bnd2b bnd2a
  let bnd3 = AST.concat bnd3b bnd3a
  let mxcsr = AST.var 32<rt> (Register.toRegID MXCSR) "MXCSR"
  let mxcsrmask = AST.var 32<rt> (Register.toRegID MXCSRMASK) "MXCSR_MASK"
  let pkru = AST.var 32<rt> (Register.toRegID PKRU) "PKRU"
  let k0 = AST.var 64<rt> (Register.toRegID K0) "K0"
  let k1 = AST.var 64<rt> (Register.toRegID K1) "K1"
  let k2 = AST.var 64<rt> (Register.toRegID K2) "K2"
  let k3 = AST.var 64<rt> (Register.toRegID K3) "K3"
  let k4 = AST.var 64<rt> (Register.toRegID K4) "K4"
  let k5 = AST.var 64<rt> (Register.toRegID K5) "K5"
  let k6 = AST.var 64<rt> (Register.toRegID K6) "K6"
  let k7 = AST.var 64<rt> (Register.toRegID K7) "K7"
  let dr0 = regBasic (Register.toRegID DR0) "DR0"
  let dr1 = regBasic (Register.toRegID DR1) "DR1"
  let dr2 = regBasic (Register.toRegID DR2) "DR2"
  let dr3 = regBasic (Register.toRegID DR3) "DR3"
  let dr6 = regBasic (Register.toRegID DR6) "DR6"
  let dr7 = regBasic (Register.toRegID DR7) "DR7"

#if EMULATION
  let ccOp = AST.var 8<rt> (Register.toRegID CCOP) "CCOP"
  let ccDst =
    AST.var (WordSize.toRegType wordSize) (Register.toRegID CCDST) "CCDST"
  let ccDstD = if wordSize = Bit32 then ccDst else AST.xtlo 32<rt> ccDst
  let ccDstW = AST.xtlo 16<rt> ccDst
  let ccDstB = AST.xtlo 8<rt> ccDst
  let ccSrc1 =
    AST.var (WordSize.toRegType wordSize) (Register.toRegID CCSRC1) "CCSRC1"
  let ccSrc1D = if wordSize = Bit32 then ccSrc1 else AST.xtlo 32<rt> ccSrc1
  let ccSrc1W = AST.xtlo 16<rt> ccSrc1
  let ccSrc1B = AST.xtlo 8<rt> ccSrc1
  let ccSrc2 =
    AST.var (WordSize.toRegType wordSize) (Register.toRegID CCSRC2) "CCSRC2"
  let ccSrc2D = if wordSize = Bit32 then ccSrc2 else AST.xtlo 32<rt> ccSrc2
  let ccSrc2W = AST.xtlo 16<rt> ccSrc2
  let ccSrc2B = AST.xtlo 8<rt> ccSrc2
#endif

  interface IRegisterFactory with
    member _.ISA = isa

    member _.ProgramCounter =
      if WordSize.is32 wordSize then EIP |> Register.toRegID
      else RIP |> Register.toRegID

    member _.StackPointer = stackPointer

    member _.FramePointer = framePointer

    member _.GetRegVar rid =
      match Register.ofRegID rid with
      | R.RAX ->
#if DEBUG
        assert64Bit wordSize
#endif
        rax
      | R.RBX ->
#if DEBUG
        assert64Bit wordSize
#endif
        rbx
      | R.RCX ->
#if DEBUG
        assert64Bit wordSize
#endif
        rcx
      | R.RDX ->
#if DEBUG
        assert64Bit wordSize
#endif
        rdx
      | R.RSP ->
#if DEBUG
        assert64Bit wordSize
#endif
        rsp
      | R.RBP ->
#if DEBUG
        assert64Bit wordSize
#endif
        rbp
      | R.RSI ->
#if DEBUG
        assert64Bit wordSize
#endif
        rsi
      | R.RDI ->
#if DEBUG
        assert64Bit wordSize
#endif
        rdi
      | R.EAX ->
        eax
      | R.EBX ->
        ebx
      | R.ECX ->
        ecx
      | R.EDX ->
        edx
      | R.ESP ->
        esp
      | R.EBP ->
        ebp
      | R.ESI ->
        esi
      | R.EDI ->
        edi
      | R.AX ->
        ax
      | R.BX ->
        bx
      | R.CX ->
        cx
      | R.DX ->
        dx
      | R.SP ->
        sp
      | R.BP ->
        bp
      | R.SI ->
        si
      | R.DI ->
        di
      | R.AL ->
        al
      | R.BL ->
        bl
      | R.CL ->
        cl
      | R.DL ->
        dl
      | R.AH ->
        ah
      | R.BH ->
        bh
      | R.CH ->
        ch
      | R.DH ->
        dh
      | R.R8 ->
#if DEBUG
        assert64Bit wordSize
#endif
        r8
      | R.R9 ->
#if DEBUG
        assert64Bit wordSize
#endif
        r9
      | R.R10 ->
#if DEBUG
        assert64Bit wordSize
#endif
        r10
      | R.R11 ->
#if DEBUG
        assert64Bit wordSize
#endif
        r11
      | R.R12 ->
#if DEBUG
        assert64Bit wordSize
#endif
        r12
      | R.R13 ->
#if DEBUG
        assert64Bit wordSize
#endif
        r13
      | R.R14 ->
#if DEBUG
        assert64Bit wordSize
#endif
        r14
      | R.R15 ->
#if DEBUG
        assert64Bit wordSize
#endif
        r15
      | R.R8D ->
#if DEBUG
        assert64Bit wordSize
#endif
        r8d
      | R.R9D ->
#if DEBUG
        assert64Bit wordSize
#endif
        r9d
      | R.R10D ->
#if DEBUG
        assert64Bit wordSize
#endif
        r10d
      | R.R11D ->
#if DEBUG
        assert64Bit wordSize
#endif
        r11d
      | R.R12D ->
#if DEBUG
        assert64Bit wordSize
#endif
        r12d
      | R.R13D ->
#if DEBUG
        assert64Bit wordSize
#endif
        r13d
      | R.R14D ->
#if DEBUG
        assert64Bit wordSize
#endif
        r14d
      | R.R15D ->
#if DEBUG
        assert64Bit wordSize
#endif
        r15d
      | R.R8W ->
#if DEBUG
        assert64Bit wordSize
#endif
        r8w
      | R.R9W ->
#if DEBUG
        assert64Bit wordSize
#endif
        r9w
      | R.R10W ->
#if DEBUG
        assert64Bit wordSize
#endif
        r10w
      | R.R11W ->
#if DEBUG
        assert64Bit wordSize
#endif
        r11w
      | R.R12W ->
#if DEBUG
        assert64Bit wordSize
#endif
        r12w
      | R.R13W ->
#if DEBUG
        assert64Bit wordSize
#endif
        r13w
      | R.R14W ->
#if DEBUG
        assert64Bit wordSize
#endif
        r14w
      | R.R15W ->
#if DEBUG
        assert64Bit wordSize
#endif
        r15w
      | R.R8B ->
#if DEBUG
        assert64Bit wordSize
#endif
        r8b
      | R.R9B ->
#if DEBUG
        assert64Bit wordSize
#endif
        r9b
      | R.R10B ->
#if DEBUG
        assert64Bit wordSize
#endif
        r10b
      | R.R11B ->
#if DEBUG
        assert64Bit wordSize
#endif
        r11b
      | R.R12B ->
#if DEBUG
        assert64Bit wordSize
#endif
        r12b
      | R.R13B ->
#if DEBUG
        assert64Bit wordSize
#endif
        r13b
      | R.R14B ->
#if DEBUG
        assert64Bit wordSize
#endif
        r14b
      | R.R15B ->
#if DEBUG
        assert64Bit wordSize
#endif
        r15b
      | R.R16 ->
#if DEBUG
        assert64Bit wordSize
#endif
        r16
      | R.R17 ->
#if DEBUG
        assert64Bit wordSize
#endif
        r17
      | R.R18 ->
#if DEBUG
        assert64Bit wordSize
#endif
        r18
      | R.R19 ->
#if DEBUG
        assert64Bit wordSize
#endif
        r19
      | R.R20 ->
#if DEBUG
        assert64Bit wordSize
#endif
        r20
      | R.R21 ->
#if DEBUG
        assert64Bit wordSize
#endif
        r21
      | R.R22 ->
#if DEBUG
        assert64Bit wordSize
#endif
        r22
      | R.R23 ->
#if DEBUG
        assert64Bit wordSize
#endif
        r23
      | R.R24 ->
#if DEBUG
        assert64Bit wordSize
#endif
        r24
      | R.R25 ->
#if DEBUG
        assert64Bit wordSize
#endif
        r25
      | R.R26 ->
#if DEBUG
        assert64Bit wordSize
#endif
        r26
      | R.R27 ->
#if DEBUG
        assert64Bit wordSize
#endif
        r27
      | R.R28 ->
#if DEBUG
        assert64Bit wordSize
#endif
        r28
      | R.R29 ->
#if DEBUG
        assert64Bit wordSize
#endif
        r29
      | R.R30 ->
#if DEBUG
        assert64Bit wordSize
#endif
        r30
      | R.R31 ->
#if DEBUG
        assert64Bit wordSize
#endif
        r31
      | R.R16D ->
#if DEBUG
        assert64Bit wordSize
#endif
        r16d
      | R.R17D ->
#if DEBUG
        assert64Bit wordSize
#endif
        r17d
      | R.R18D ->
#if DEBUG
        assert64Bit wordSize
#endif
        r18d
      | R.R19D ->
#if DEBUG
        assert64Bit wordSize
#endif
        r19d
      | R.R20D ->
#if DEBUG
        assert64Bit wordSize
#endif
        r20d
      | R.R21D ->
#if DEBUG
        assert64Bit wordSize
#endif
        r21d
      | R.R22D ->
#if DEBUG
        assert64Bit wordSize
#endif
        r22d
      | R.R23D ->
#if DEBUG
        assert64Bit wordSize
#endif
        r23d
      | R.R24D ->
#if DEBUG
        assert64Bit wordSize
#endif
        r24d
      | R.R25D ->
#if DEBUG
        assert64Bit wordSize
#endif
        r25d
      | R.R26D ->
#if DEBUG
        assert64Bit wordSize
#endif
        r26d
      | R.R27D ->
#if DEBUG
        assert64Bit wordSize
#endif
        r27d
      | R.R28D ->
#if DEBUG
        assert64Bit wordSize
#endif
        r28d
      | R.R29D ->
#if DEBUG
        assert64Bit wordSize
#endif
        r29d
      | R.R30D ->
#if DEBUG
        assert64Bit wordSize
#endif
        r30d
      | R.R31D ->
#if DEBUG
        assert64Bit wordSize
#endif
        r31d
      | R.R16W ->
#if DEBUG
        assert64Bit wordSize
#endif
        r16w
      | R.R17W ->
#if DEBUG
        assert64Bit wordSize
#endif
        r17w
      | R.R18W ->
#if DEBUG
        assert64Bit wordSize
#endif
        r18w
      | R.R19W ->
#if DEBUG
        assert64Bit wordSize
#endif
        r19w
      | R.R20W ->
#if DEBUG
        assert64Bit wordSize
#endif
        r20w
      | R.R21W ->
#if DEBUG
        assert64Bit wordSize
#endif
        r21w
      | R.R22W ->
#if DEBUG
        assert64Bit wordSize
#endif
        r22w
      | R.R23W ->
#if DEBUG
        assert64Bit wordSize
#endif
        r23w
      | R.R24W ->
#if DEBUG
        assert64Bit wordSize
#endif
        r24w
      | R.R25W ->
#if DEBUG
        assert64Bit wordSize
#endif
        r25w
      | R.R26W ->
#if DEBUG
        assert64Bit wordSize
#endif
        r26w
      | R.R27W ->
#if DEBUG
        assert64Bit wordSize
#endif
        r27w
      | R.R28W ->
#if DEBUG
        assert64Bit wordSize
#endif
        r28w
      | R.R29W ->
#if DEBUG
        assert64Bit wordSize
#endif
        r29w
      | R.R30W ->
#if DEBUG
        assert64Bit wordSize
#endif
        r30w
      | R.R31W ->
#if DEBUG
        assert64Bit wordSize
#endif
        r31w
      | R.R16B ->
#if DEBUG
        assert64Bit wordSize
#endif
        r16b
      | R.R17B ->
#if DEBUG
        assert64Bit wordSize
#endif
        r17b
      | R.R18B ->
#if DEBUG
        assert64Bit wordSize
#endif
        r18b
      | R.R19B ->
#if DEBUG
        assert64Bit wordSize
#endif
        r19b
      | R.R20B ->
#if DEBUG
        assert64Bit wordSize
#endif
        r20b
      | R.R21B ->
#if DEBUG
        assert64Bit wordSize
#endif
        r21b
      | R.R22B ->
#if DEBUG
        assert64Bit wordSize
#endif
        r22b
      | R.R23B ->
#if DEBUG
        assert64Bit wordSize
#endif
        r23b
      | R.R24B ->
#if DEBUG
        assert64Bit wordSize
#endif
        r24b
      | R.R25B ->
#if DEBUG
        assert64Bit wordSize
#endif
        r25b
      | R.R26B ->
#if DEBUG
        assert64Bit wordSize
#endif
        r26b
      | R.R27B ->
#if DEBUG
        assert64Bit wordSize
#endif
        r27b
      | R.R28B ->
#if DEBUG
        assert64Bit wordSize
#endif
        r28b
      | R.R29B ->
#if DEBUG
        assert64Bit wordSize
#endif
        r29b
      | R.R30B ->
#if DEBUG
        assert64Bit wordSize
#endif
        r30b
      | R.R31B ->
#if DEBUG
        assert64Bit wordSize
#endif
        r31b
      | R.TMM0 ->
        tmm0
      | R.TMM1 ->
        tmm1
      | R.TMM2 ->
        tmm2
      | R.TMM3 ->
        tmm3
      | R.TMM4 ->
        tmm4
      | R.TMM5 ->
        tmm5
      | R.TMM6 ->
        tmm6
      | R.TMM7 ->
        tmm7
      | R.TILECFG ->
        tilecfg
      | R.SPL ->
#if DEBUG
        assert64Bit wordSize
#endif
        spl
      | R.BPL ->
#if DEBUG
        assert64Bit wordSize
#endif
        bpl
      | R.SIL ->
#if DEBUG
        assert64Bit wordSize
#endif
        sil
      | R.DIL ->
#if DEBUG
        assert64Bit wordSize
#endif
        dil
      | R.EIP ->
        eip
      | R.RIP ->
#if DEBUG
        assert64Bit wordSize
#endif
        rip
      | R.CS ->
        cs
      | R.DS ->
        ds
      | R.ES ->
        es
      | R.FS ->
        fs
      | R.GS ->
        gs
      | R.SS ->
        ss
      | R.CSBase ->
        csbase
      | R.DSBase ->
        dsbase
      | R.ESBase ->
        esbase
      | R.IDTRBase ->
        idtrbase
      | R.IDTRLimit ->
        idtrlimit
      | R.GDTRBase ->
        gdtrbase
      | R.GDTRLimit ->
        gdtrlimit
      | R.FSBase ->
        fsbase
      | R.GSBase ->
        gsbase
      | R.SSBase ->
        ssbase
      | R.CR0 ->
        cr0
      | R.CR2 ->
        cr2
      | R.CR3 ->
        cr3
      | R.CR4 ->
        cr4
      | R.CR8 ->
#if DEBUG
        assert64Bit wordSize
#endif
        cr8
      | R.XCR0 ->
        xcr0
      | R.OF ->
        oFlag
      | R.DF ->
        dFlag
      | R.IF ->
        iFlag
      | R.TF ->
        tFlag
      | R.SF ->
        sFlag
      | R.ZF ->
        zFlag
      | R.AF ->
        aFlag
      | R.PF ->
        pFlag
      | R.CF ->
        cFlag
      | R.MM0 ->
        st0a
      | R.MM1 ->
        st1a
      | R.MM2 ->
        st2a
      | R.MM3 ->
        st3a
      | R.MM4 ->
        st4a
      | R.MM5 ->
        st5a
      | R.MM6 ->
        st6a
      | R.MM7 ->
        st7a
      | R.FCW ->
        fcw
      | R.FSW ->
        fsw
      | R.FTW ->
        ftw
      | R.FOP ->
        fop
      | R.FIP ->
        fip
      | R.FCS ->
        fcs
      | R.FDP ->
        fdp
      | R.FDS ->
        fds
      | R.FTOP ->
        ftop
      | R.FTW0 ->
        ftw0
      | R.FTW1 ->
        ftw1
      | R.FTW2 ->
        ftw2
      | R.FTW3 ->
        ftw3
      | R.FTW4 ->
        ftw4
      | R.FTW5 ->
        ftw5
      | R.FTW6 ->
        ftw6
      | R.FTW7 ->
        ftw7
      | R.FSWC0 ->
        fswc0
      | R.FSWC1 ->
        fswc1
      | R.FSWC2 ->
        fswc2
      | R.FSWC3 ->
        fswc3
      | R.MXCSR ->
        mxcsr
      | R.MXCSRMASK ->
        mxcsrmask
      | R.PKRU ->
        pkru
      | R.ST0 ->
        st0
      | R.ST1 ->
        st1
      | R.ST2 ->
        st2
      | R.ST3 ->
        st3
      | R.ST4 ->
        st4
      | R.ST5 ->
        st5
      | R.ST6 ->
        st6
      | R.ST7 ->
        st7
      | R.XMM0 ->
        xmm0
      | R.XMM1 ->
        xmm1
      | R.XMM2 ->
        xmm2
      | R.XMM3 ->
        xmm3
      | R.XMM4 ->
        xmm4
      | R.XMM5 ->
        xmm5
      | R.XMM6 ->
        xmm6
      | R.XMM7 ->
        xmm7
      | R.XMM8 ->
#if DEBUG
        assert64Bit wordSize
#endif
        xmm8
      | R.XMM9 ->
#if DEBUG
        assert64Bit wordSize
#endif
        xmm9
      | R.XMM10 ->
#if DEBUG
        assert64Bit wordSize
#endif
        xmm10
      | R.XMM11 ->
#if DEBUG
        assert64Bit wordSize
#endif
        xmm11
      | R.XMM12 ->
#if DEBUG
        assert64Bit wordSize
#endif
        xmm12
      | R.XMM13 ->
#if DEBUG
        assert64Bit wordSize
#endif
        xmm13
      | R.XMM14 ->
#if DEBUG
        assert64Bit wordSize
#endif
        xmm14
      | R.XMM15 ->
#if DEBUG
        assert64Bit wordSize
#endif
        xmm15
      | R.XMM16 ->
#if DEBUG
        assert64Bit wordSize
#endif
        xmm16
      | R.XMM17 ->
#if DEBUG
        assert64Bit wordSize
#endif
        xmm17
      | R.XMM18 ->
#if DEBUG
        assert64Bit wordSize
#endif
        xmm18
      | R.XMM19 ->
#if DEBUG
        assert64Bit wordSize
#endif
        xmm19
      | R.XMM20 ->
#if DEBUG
        assert64Bit wordSize
#endif
        xmm20
      | R.XMM21 ->
#if DEBUG
        assert64Bit wordSize
#endif
        xmm21
      | R.XMM22 ->
#if DEBUG
        assert64Bit wordSize
#endif
        xmm22
      | R.XMM23 ->
#if DEBUG
        assert64Bit wordSize
#endif
        xmm23
      | R.XMM24 ->
#if DEBUG
        assert64Bit wordSize
#endif
        xmm24
      | R.XMM25 ->
#if DEBUG
        assert64Bit wordSize
#endif
        xmm25
      | R.XMM26 ->
#if DEBUG
        assert64Bit wordSize
#endif
        xmm26
      | R.XMM27 ->
#if DEBUG
        assert64Bit wordSize
#endif
        xmm27
      | R.XMM28 ->
#if DEBUG
        assert64Bit wordSize
#endif
        xmm28
      | R.XMM29 ->
#if DEBUG
        assert64Bit wordSize
#endif
        xmm29
      | R.XMM30 ->
#if DEBUG
        assert64Bit wordSize
#endif
        xmm30
      | R.XMM31 ->
#if DEBUG
        assert64Bit wordSize
#endif
        xmm31
      | R.YMM0 ->
        ymm0
      | R.YMM1 ->
        ymm1
      | R.YMM2 ->
        ymm2
      | R.YMM3 ->
        ymm3
      | R.YMM4 ->
        ymm4
      | R.YMM5 ->
        ymm5
      | R.YMM6 ->
        ymm6
      | R.YMM7 ->
        ymm7
      | R.YMM8 ->
#if DEBUG
        assert64Bit wordSize
#endif
        ymm8
      | R.YMM9 ->
#if DEBUG
        assert64Bit wordSize
#endif
        ymm9
      | R.YMM10 ->
#if DEBUG
        assert64Bit wordSize
#endif
        ymm10
      | R.YMM11 ->
#if DEBUG
        assert64Bit wordSize
#endif
        ymm11
      | R.YMM12 ->
#if DEBUG
        assert64Bit wordSize
#endif
        ymm12
      | R.YMM13 ->
#if DEBUG
        assert64Bit wordSize
#endif
        ymm13
      | R.YMM14 ->
#if DEBUG
        assert64Bit wordSize
#endif
        ymm14
      | R.YMM15 ->
#if DEBUG
        assert64Bit wordSize
#endif
        ymm15
      | R.YMM16 ->
#if DEBUG
        assert64Bit wordSize
#endif
        ymm16
      | R.YMM17 ->
#if DEBUG
        assert64Bit wordSize
#endif
        ymm17
      | R.YMM18 ->
#if DEBUG
        assert64Bit wordSize
#endif
        ymm18
      | R.YMM19 ->
#if DEBUG
        assert64Bit wordSize
#endif
        ymm19
      | R.YMM20 ->
#if DEBUG
        assert64Bit wordSize
#endif
        ymm20
      | R.YMM21 ->
#if DEBUG
        assert64Bit wordSize
#endif
        ymm21
      | R.YMM22 ->
#if DEBUG
        assert64Bit wordSize
#endif
        ymm22
      | R.YMM23 ->
#if DEBUG
        assert64Bit wordSize
#endif
        ymm23
      | R.YMM24 ->
#if DEBUG
        assert64Bit wordSize
#endif
        ymm24
      | R.YMM25 ->
#if DEBUG
        assert64Bit wordSize
#endif
        ymm25
      | R.YMM26 ->
#if DEBUG
        assert64Bit wordSize
#endif
        ymm26
      | R.YMM27 ->
#if DEBUG
        assert64Bit wordSize
#endif
        ymm27
      | R.YMM28 ->
#if DEBUG
        assert64Bit wordSize
#endif
        ymm28
      | R.YMM29 ->
#if DEBUG
        assert64Bit wordSize
#endif
        ymm29
      | R.YMM30 ->
#if DEBUG
        assert64Bit wordSize
#endif
        ymm30
      | R.YMM31 ->
#if DEBUG
        assert64Bit wordSize
#endif
        ymm31
      | R.ZMM0 ->
        zmm0
      | R.ZMM1 ->
        zmm1
      | R.ZMM2 ->
        zmm2
      | R.ZMM3 ->
        zmm3
      | R.ZMM4 ->
        zmm4
      | R.ZMM5 ->
        zmm5
      | R.ZMM6 ->
        zmm6
      | R.ZMM7 ->
        zmm7
      | R.ZMM8 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm8
      | R.ZMM9 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm9
      | R.ZMM10 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm10
      | R.ZMM11 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm11
      | R.ZMM12 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm12
      | R.ZMM13 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm13
      | R.ZMM14 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm14
      | R.ZMM15 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm15
      | R.ZMM16 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm16
      | R.ZMM17 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm17
      | R.ZMM18 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm18
      | R.ZMM19 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm19
      | R.ZMM20 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm20
      | R.ZMM21 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm21
      | R.ZMM22 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm22
      | R.ZMM23 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm23
      | R.ZMM24 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm24
      | R.ZMM25 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm25
      | R.ZMM26 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm26
      | R.ZMM27 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm27
      | R.ZMM28 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm28
      | R.ZMM29 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm29
      | R.ZMM30 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm30
      | R.ZMM31 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm31
      | R.BND0 ->
        bnd0
      | R.BND1 ->
        bnd1
      | R.BND2 ->
        bnd2
      | R.BND3 ->
        bnd3
      | R.K0 ->
        k0
      | R.K1 ->
        k1
      | R.K2 ->
        k2
      | R.K3 ->
        k3
      | R.K4 ->
        k4
      | R.K5 ->
        k5
      | R.K6 ->
        k6
      | R.K7 ->
        k7
      | R.DR0 ->
        dr0
      | R.DR1 ->
        dr1
      | R.DR2 ->
        dr2
      | R.DR3 ->
        dr3
      | R.DR6 ->
        dr6
      | R.DR7 ->
        dr7
#if EMULATION
      | R.CCOP ->
        ccOp
      | R.CCDST ->
        ccDst
      | R.CCDSTD ->
        ccDstD
      | R.CCDSTW ->
        ccDstW
      | R.CCDSTB ->
        ccDstB
      | R.CCSRC1 ->
        ccSrc1
      | R.CCSRC1D ->
        ccSrc1D
      | R.CCSRC1W ->
        ccSrc1W
      | R.CCSRC1B ->
        ccSrc1B
      | R.CCSRC2 ->
        ccSrc2
      | R.CCSRC2D ->
        ccSrc2D
      | R.CCSRC2W ->
        ccSrc2W
      | R.CCSRC2B ->
        ccSrc2B
#endif
      | _ ->
        failwith "Unhandled register."

    member _.GetRegVar(name: string) =
      match name.ToUpperInvariant() with
      | "RAX" -> rax
      | "RBX" -> rbx
      | "RCX" -> rcx
      | "RDX" -> rdx
      | "RSP" -> rsp
      | "RBP" -> rbp
      | "RSI" -> rsi
      | "RDI" -> rdi
      | "EAX" -> eax
      | "EBX" -> ebx
      | "ECX" -> ecx
      | "EDX" -> edx
      | "ESP" -> esp
      | "EBP" -> ebp
      | "ESI" -> esi
      | "EDI" -> edi
      | "AX" -> ax
      | "BX" -> bx
      | "CX" -> cx
      | "DX" -> dx
      | "SP" -> sp
      | "BP" -> bp
      | "SI" -> si
      | "DI" -> di
      | "AL" -> al
      | "BL" -> bl
      | "CL" -> cl
      | "DL" -> dl
      | "AH" -> ah
      | "BH" -> bh
      | "CH" -> ch
      | "DH" -> dh
      | "R8" -> r8
      | "R9" -> r9
      | "R10" -> r10
      | "R11" -> r11
      | "R12" -> r12
      | "R13" -> r13
      | "R14" -> r14
      | "R15" -> r15
      | "R8D" -> r8d
      | "R9D" -> r9d
      | "R10D" -> r10d
      | "R11D" -> r11d
      | "R12D" -> r12d
      | "R13D" -> r13d
      | "R14D" -> r14d
      | "R15D" -> r15d
      | "R8W" -> r8w
      | "R9W" -> r9w
      | "R10W" -> r10w
      | "R11W" -> r11w
      | "R12W" -> r12w
      | "R13W" -> r13w
      | "R14W" -> r14w
      | "R15W" -> r15w
      | "R8B" -> r8b
      | "R9B" -> r9b
      | "R10B" -> r10b
      | "R11B" -> r11b
      | "R12B" -> r12b
      | "R13B" -> r13b
      | "R14B" -> r14b
      | "R15B" -> r15b
      | "R16" -> r16
      | "R17" -> r17
      | "R18" -> r18
      | "R19" -> r19
      | "R20" -> r20
      | "R21" -> r21
      | "R22" -> r22
      | "R23" -> r23
      | "R24" -> r24
      | "R25" -> r25
      | "R26" -> r26
      | "R27" -> r27
      | "R28" -> r28
      | "R29" -> r29
      | "R30" -> r30
      | "R31" -> r31
      | "R16D" -> r16d
      | "R17D" -> r17d
      | "R18D" -> r18d
      | "R19D" -> r19d
      | "R20D" -> r20d
      | "R21D" -> r21d
      | "R22D" -> r22d
      | "R23D" -> r23d
      | "R24D" -> r24d
      | "R25D" -> r25d
      | "R26D" -> r26d
      | "R27D" -> r27d
      | "R28D" -> r28d
      | "R29D" -> r29d
      | "R30D" -> r30d
      | "R31D" -> r31d
      | "R16W" -> r16w
      | "R17W" -> r17w
      | "R18W" -> r18w
      | "R19W" -> r19w
      | "R20W" -> r20w
      | "R21W" -> r21w
      | "R22W" -> r22w
      | "R23W" -> r23w
      | "R24W" -> r24w
      | "R25W" -> r25w
      | "R26W" -> r26w
      | "R27W" -> r27w
      | "R28W" -> r28w
      | "R29W" -> r29w
      | "R30W" -> r30w
      | "R31W" -> r31w
      | "R16B" -> r16b
      | "R17B" -> r17b
      | "R18B" -> r18b
      | "R19B" -> r19b
      | "R20B" -> r20b
      | "R21B" -> r21b
      | "R22B" -> r22b
      | "R23B" -> r23b
      | "R24B" -> r24b
      | "R25B" -> r25b
      | "R26B" -> r26b
      | "R27B" -> r27b
      | "R28B" -> r28b
      | "R29B" -> r29b
      | "R30B" -> r30b
      | "R31B" -> r31b
      | "TMM0" -> tmm0
      | "TMM1" -> tmm1
      | "TMM2" -> tmm2
      | "TMM3" -> tmm3
      | "TMM4" -> tmm4
      | "TMM5" -> tmm5
      | "TMM6" -> tmm6
      | "TMM7" -> tmm7
      | "TILECFG" -> tilecfg
      | "SPL" -> spl
      | "BPL" -> bpl
      | "SIL" -> sil
      | "DIL" -> dil
      | "EIP" -> eip
      | "RIP" -> rip
      | "MM0" -> st0a
      | "MM1" -> st1a
      | "MM2" -> st2a
      | "MM3" -> st3a
      | "MM4" -> st4a
      | "MM5" -> st5a
      | "MM6" -> st6a
      | "MM7" -> st7a
      | "CS" -> cs
      | "DS" -> ds
      | "SS" -> ss
      | "ES" -> es
      | "FS" -> fs
      | "GS" -> gs
      | "CSBASE" -> csbase
      | "DSBASE" -> dsbase
      | "ESBASE" -> esbase
      | "IDTRBASE" -> idtrbase
      | "IDTRLIMIT" -> idtrlimit
      | "GDTRBASE" -> gdtrbase
      | "GDTRLIMIT" -> gdtrlimit
      | "FSBASE" -> fsbase
      | "GSBASE" -> gsbase
      | "SSBASE" -> ssbase
      | "CR0" -> cr0
      | "CR2" -> cr2
      | "CR3" -> cr3
      | "CR4" -> cr4
      | "CR8" -> cr8
      | "OF" -> oFlag
      | "DF" -> dFlag
      | "IF" -> iFlag
      | "TF" -> tFlag
      | "SF" -> sFlag
      | "ZF" -> zFlag
      | "AF" -> aFlag
      | "PF" -> pFlag
      | "CF" -> cFlag
      | "K0" -> k0
      | "K1" -> k1
      | "K2" -> k2
      | "K3" -> k3
      | "K4" -> k4
      | "K5" -> k5
      | "K6" -> k6
      | "K7" -> k7
      | "ST0" -> st0
      | "ST1" -> st1
      | "ST2" -> st2
      | "ST3" -> st3
      | "ST4" -> st4
      | "ST5" -> st5
      | "ST6" -> st6
      | "ST7" -> st7
      | "ST0A" -> st0a
      | "ST0B" -> st0b
      | "ST1A" -> st1a
      | "ST1B" -> st1b
      | "ST2A" -> st2a
      | "ST2B" -> st2b
      | "ST3A" -> st3a
      | "ST3B" -> st3b
      | "ST4A" -> st4a
      | "ST4B" -> st4b
      | "ST5A" -> st5a
      | "ST5B" -> st5b
      | "ST6A" -> st6a
      | "ST6B" -> st6b
      | "ST7A" -> st7a
      | "ST7B" -> st7b
      | "FCW" -> fcw
      | "FSW" -> fsw
      | "FTW" -> ftw
      | "FOP" -> fop
      | "FIP" -> fip
      | "FCS" -> fcs
      | "FDP" -> fdp
      | "FDS" -> fds
      | "FTOP" -> ftop
      | "FTW0" -> ftw0
      | "FTW1" -> ftw1
      | "FTW2" -> ftw2
      | "FTW3" -> ftw3
      | "FTW4" -> ftw4
      | "FTW5" -> ftw5
      | "FTW6" -> ftw6
      | "FTW7" -> ftw7
      | "FSWC0" -> fswc0
      | "FSWC1" -> fswc1
      | "FSWC2" -> fswc2
      | "FSWC3" -> fswc3
      | "MXCSR" -> mxcsr
      | "MXCSRMASK" -> mxcsrmask
      | "XCR0" -> xcr0
      | "XMM0" -> xmm0
      | "XMM1" -> xmm1
      | "XMM2" -> xmm2
      | "XMM3" -> xmm3
      | "XMM4" -> xmm4
      | "XMM5" -> xmm5
      | "XMM6" -> xmm6
      | "XMM7" -> xmm7
      | "XMM8" -> xmm8
      | "XMM9" -> xmm9
      | "XMM10" -> xmm10
      | "XMM11" -> xmm11
      | "XMM12" -> xmm12
      | "XMM13" -> xmm13
      | "XMM14" -> xmm14
      | "XMM15" -> xmm15
      | "XMM16" -> xmm16
      | "XMM17" -> xmm17
      | "XMM18" -> xmm18
      | "XMM19" -> xmm19
      | "XMM20" -> xmm20
      | "XMM21" -> xmm21
      | "XMM22" -> xmm22
      | "XMM23" -> xmm23
      | "XMM24" -> xmm24
      | "XMM25" -> xmm25
      | "XMM26" -> xmm26
      | "XMM27" -> xmm27
      | "XMM28" -> xmm28
      | "XMM29" -> xmm29
      | "XMM30" -> xmm30
      | "XMM31" -> xmm31
      | "YMM0" -> ymm0
      | "YMM1" -> ymm1
      | "YMM2" -> ymm2
      | "YMM3" -> ymm3
      | "YMM4" -> ymm4
      | "YMM5" -> ymm5
      | "YMM6" -> ymm6
      | "YMM7" -> ymm7
      | "YMM8" -> ymm8
      | "YMM9" -> ymm9
      | "YMM10" -> ymm10
      | "YMM11" -> ymm11
      | "YMM12" -> ymm12
      | "YMM13" -> ymm13
      | "YMM14" -> ymm14
      | "YMM15" -> ymm15
      | "YMM16" -> ymm16
      | "YMM17" -> ymm17
      | "YMM18" -> ymm18
      | "YMM19" -> ymm19
      | "YMM20" -> ymm20
      | "YMM21" -> ymm21
      | "YMM22" -> ymm22
      | "YMM23" -> ymm23
      | "YMM24" -> ymm24
      | "YMM25" -> ymm25
      | "YMM26" -> ymm26
      | "YMM27" -> ymm27
      | "YMM28" -> ymm28
      | "YMM29" -> ymm29
      | "YMM30" -> ymm30
      | "YMM31" -> ymm31
      | "ZMM0" -> zmm0
      | "ZMM1" -> zmm1
      | "ZMM2" -> zmm2
      | "ZMM3" -> zmm3
      | "ZMM4" -> zmm4
      | "ZMM5" -> zmm5
      | "ZMM6" -> zmm6
      | "ZMM7" -> zmm7
      | "ZMM8" -> zmm8
      | "ZMM9" -> zmm9
      | "ZMM10" -> zmm10
      | "ZMM11" -> zmm11
      | "ZMM12" -> zmm12
      | "ZMM13" -> zmm13
      | "ZMM14" -> zmm14
      | "ZMM15" -> zmm15
      | "ZMM16" -> zmm16
      | "ZMM17" -> zmm17
      | "ZMM18" -> zmm18
      | "ZMM19" -> zmm19
      | "ZMM20" -> zmm20
      | "ZMM21" -> zmm21
      | "ZMM22" -> zmm22
      | "ZMM23" -> zmm23
      | "ZMM24" -> zmm24
      | "ZMM25" -> zmm25
      | "ZMM26" -> zmm26
      | "ZMM27" -> zmm27
      | "ZMM28" -> zmm28
      | "ZMM29" -> zmm29
      | "ZMM30" -> zmm30
      | "ZMM31" -> zmm31
      | "ZMM0A" -> zmm0a
      | "ZMM0B" -> zmm0b
      | "ZMM0C" -> zmm0c
      | "ZMM0D" -> zmm0d
      | "ZMM0E" -> zmm0e
      | "ZMM0F" -> zmm0f
      | "ZMM0G" -> zmm0g
      | "ZMM0H" -> zmm0h
      | "ZMM1A" -> zmm1a
      | "ZMM1B" -> zmm1b
      | "ZMM1C" -> zmm1c
      | "ZMM1D" -> zmm1d
      | "ZMM1E" -> zmm1e
      | "ZMM1F" -> zmm1f
      | "ZMM1G" -> zmm1g
      | "ZMM1H" -> zmm1h
      | "ZMM2A" -> zmm2a
      | "ZMM2B" -> zmm2b
      | "ZMM2C" -> zmm2c
      | "ZMM2D" -> zmm2d
      | "ZMM2E" -> zmm2e
      | "ZMM2F" -> zmm2f
      | "ZMM2G" -> zmm2g
      | "ZMM2H" -> zmm2h
      | "ZMM3A" -> zmm3a
      | "ZMM3B" -> zmm3b
      | "ZMM3C" -> zmm3c
      | "ZMM3D" -> zmm3d
      | "ZMM3E" -> zmm3e
      | "ZMM3F" -> zmm3f
      | "ZMM3G" -> zmm3g
      | "ZMM3H" -> zmm3h
      | "ZMM4A" -> zmm4a
      | "ZMM4B" -> zmm4b
      | "ZMM4C" -> zmm4c
      | "ZMM4D" -> zmm4d
      | "ZMM4E" -> zmm4e
      | "ZMM4F" -> zmm4f
      | "ZMM4G" -> zmm4g
      | "ZMM4H" -> zmm4h
      | "ZMM5A" -> zmm5a
      | "ZMM5B" -> zmm5b
      | "ZMM5C" -> zmm5c
      | "ZMM5D" -> zmm5d
      | "ZMM5E" -> zmm5e
      | "ZMM5F" -> zmm5f
      | "ZMM5G" -> zmm5g
      | "ZMM5H" -> zmm5h
      | "ZMM6A" -> zmm6a
      | "ZMM6B" -> zmm6b
      | "ZMM6C" -> zmm6c
      | "ZMM6D" -> zmm6d
      | "ZMM6E" -> zmm6e
      | "ZMM6F" -> zmm6f
      | "ZMM6G" -> zmm6g
      | "ZMM6H" -> zmm6h
      | "ZMM7A" -> zmm7a
      | "ZMM7B" -> zmm7b
      | "ZMM7C" -> zmm7c
      | "ZMM7D" -> zmm7d
      | "ZMM7E" -> zmm7e
      | "ZMM7F" -> zmm7f
      | "ZMM7G" -> zmm7g
      | "ZMM7H" -> zmm7h
      | "ZMM8A" -> zmm8a
      | "ZMM8B" -> zmm8b
      | "ZMM8C" -> zmm8c
      | "ZMM8D" -> zmm8d
      | "ZMM8E" -> zmm8e
      | "ZMM8F" -> zmm8f
      | "ZMM8G" -> zmm8g
      | "ZMM8H" -> zmm8h
      | "ZMM9A" -> zmm9a
      | "ZMM9B" -> zmm9b
      | "ZMM9C" -> zmm9c
      | "ZMM9D" -> zmm9d
      | "ZMM9E" -> zmm9e
      | "ZMM9F" -> zmm9f
      | "ZMM9G" -> zmm9g
      | "ZMM9H" -> zmm9h
      | "ZMM10A" -> zmm10a
      | "ZMM10B" -> zmm10b
      | "ZMM10C" -> zmm10c
      | "ZMM10D" -> zmm10d
      | "ZMM10E" -> zmm10e
      | "ZMM10F" -> zmm10f
      | "ZMM10G" -> zmm10g
      | "ZMM10H" -> zmm10h
      | "ZMM11A" -> zmm11a
      | "ZMM11B" -> zmm11b
      | "ZMM11C" -> zmm11c
      | "ZMM11D" -> zmm11d
      | "ZMM11E" -> zmm11e
      | "ZMM11F" -> zmm11f
      | "ZMM11G" -> zmm11g
      | "ZMM11H" -> zmm11h
      | "ZMM12A" -> zmm12a
      | "ZMM12B" -> zmm12b
      | "ZMM12C" -> zmm12c
      | "ZMM12D" -> zmm12d
      | "ZMM12E" -> zmm12e
      | "ZMM12F" -> zmm12f
      | "ZMM12G" -> zmm12g
      | "ZMM12H" -> zmm12h
      | "ZMM13A" -> zmm13a
      | "ZMM13B" -> zmm13b
      | "ZMM13C" -> zmm13c
      | "ZMM13D" -> zmm13d
      | "ZMM13E" -> zmm13e
      | "ZMM13F" -> zmm13f
      | "ZMM13G" -> zmm13g
      | "ZMM13H" -> zmm13h
      | "ZMM14A" -> zmm14a
      | "ZMM14B" -> zmm14b
      | "ZMM14C" -> zmm14c
      | "ZMM14D" -> zmm14d
      | "ZMM14E" -> zmm14e
      | "ZMM14F" -> zmm14f
      | "ZMM14G" -> zmm14g
      | "ZMM14H" -> zmm14h
      | "ZMM15A" -> zmm15a
      | "ZMM15B" -> zmm15b
      | "ZMM15C" -> zmm15c
      | "ZMM15D" -> zmm15d
      | "ZMM15E" -> zmm15e
      | "ZMM15F" -> zmm15f
      | "ZMM15G" -> zmm15g
      | "ZMM15H" -> zmm15h
      | "ZMM16A" -> zmm16a
      | "ZMM16B" -> zmm16b
      | "ZMM16C" -> zmm16c
      | "ZMM16D" -> zmm16d
      | "ZMM16E" -> zmm16e
      | "ZMM16F" -> zmm16f
      | "ZMM16G" -> zmm16g
      | "ZMM16H" -> zmm16h
      | "ZMM17A" -> zmm17a
      | "ZMM17B" -> zmm17b
      | "ZMM17C" -> zmm17c
      | "ZMM17D" -> zmm17d
      | "ZMM17E" -> zmm17e
      | "ZMM17F" -> zmm17f
      | "ZMM17G" -> zmm17g
      | "ZMM17H" -> zmm17h
      | "ZMM18A" -> zmm18a
      | "ZMM18B" -> zmm18b
      | "ZMM18C" -> zmm18c
      | "ZMM18D" -> zmm18d
      | "ZMM18E" -> zmm18e
      | "ZMM18F" -> zmm18f
      | "ZMM18G" -> zmm18g
      | "ZMM18H" -> zmm18h
      | "ZMM19A" -> zmm19a
      | "ZMM19B" -> zmm19b
      | "ZMM19C" -> zmm19c
      | "ZMM19D" -> zmm19d
      | "ZMM19E" -> zmm19e
      | "ZMM19F" -> zmm19f
      | "ZMM19G" -> zmm19g
      | "ZMM19H" -> zmm19h
      | "ZMM20A" -> zmm20a
      | "ZMM20B" -> zmm20b
      | "ZMM20C" -> zmm20c
      | "ZMM20D" -> zmm20d
      | "ZMM20E" -> zmm20e
      | "ZMM20F" -> zmm20f
      | "ZMM20G" -> zmm20g
      | "ZMM20H" -> zmm20h
      | "ZMM21A" -> zmm21a
      | "ZMM21B" -> zmm21b
      | "ZMM21C" -> zmm21c
      | "ZMM21D" -> zmm21d
      | "ZMM21E" -> zmm21e
      | "ZMM21F" -> zmm21f
      | "ZMM21G" -> zmm21g
      | "ZMM21H" -> zmm21h
      | "ZMM22A" -> zmm22a
      | "ZMM22B" -> zmm22b
      | "ZMM22C" -> zmm22c
      | "ZMM22D" -> zmm22d
      | "ZMM22E" -> zmm22e
      | "ZMM22F" -> zmm22f
      | "ZMM22G" -> zmm22g
      | "ZMM22H" -> zmm22h
      | "ZMM23A" -> zmm23a
      | "ZMM23B" -> zmm23b
      | "ZMM23C" -> zmm23c
      | "ZMM23D" -> zmm23d
      | "ZMM23E" -> zmm23e
      | "ZMM23F" -> zmm23f
      | "ZMM23G" -> zmm23g
      | "ZMM23H" -> zmm23h
      | "ZMM24A" -> zmm24a
      | "ZMM24B" -> zmm24b
      | "ZMM24C" -> zmm24c
      | "ZMM24D" -> zmm24d
      | "ZMM24E" -> zmm24e
      | "ZMM24F" -> zmm24f
      | "ZMM24G" -> zmm24g
      | "ZMM24H" -> zmm24h
      | "ZMM25A" -> zmm25a
      | "ZMM25B" -> zmm25b
      | "ZMM25C" -> zmm25c
      | "ZMM25D" -> zmm25d
      | "ZMM25E" -> zmm25e
      | "ZMM25F" -> zmm25f
      | "ZMM25G" -> zmm25g
      | "ZMM25H" -> zmm25h
      | "ZMM26A" -> zmm26a
      | "ZMM26B" -> zmm26b
      | "ZMM26C" -> zmm26c
      | "ZMM26D" -> zmm26d
      | "ZMM26E" -> zmm26e
      | "ZMM26F" -> zmm26f
      | "ZMM26G" -> zmm26g
      | "ZMM26H" -> zmm26h
      | "ZMM27A" -> zmm27a
      | "ZMM27B" -> zmm27b
      | "ZMM27C" -> zmm27c
      | "ZMM27D" -> zmm27d
      | "ZMM27E" -> zmm27e
      | "ZMM27F" -> zmm27f
      | "ZMM27G" -> zmm27g
      | "ZMM27H" -> zmm27h
      | "ZMM28A" -> zmm28a
      | "ZMM28B" -> zmm28b
      | "ZMM28C" -> zmm28c
      | "ZMM28D" -> zmm28d
      | "ZMM28E" -> zmm28e
      | "ZMM28F" -> zmm28f
      | "ZMM28G" -> zmm28g
      | "ZMM28H" -> zmm28h
      | "ZMM29A" -> zmm29a
      | "ZMM29B" -> zmm29b
      | "ZMM29C" -> zmm29c
      | "ZMM29D" -> zmm29d
      | "ZMM29E" -> zmm29e
      | "ZMM29F" -> zmm29f
      | "ZMM29G" -> zmm29g
      | "ZMM29H" -> zmm29h
      | "ZMM30A" -> zmm30a
      | "ZMM30B" -> zmm30b
      | "ZMM30C" -> zmm30c
      | "ZMM30D" -> zmm30d
      | "ZMM30E" -> zmm30e
      | "ZMM30F" -> zmm30f
      | "ZMM30G" -> zmm30g
      | "ZMM30H" -> zmm30h
      | "ZMM31A" -> zmm31a
      | "ZMM31B" -> zmm31b
      | "ZMM31C" -> zmm31c
      | "ZMM31D" -> zmm31d
      | "ZMM31E" -> zmm31e
      | "ZMM31F" -> zmm31f
      | "ZMM31G" -> zmm31g
      | "ZMM31H" -> zmm31h
      | "BND0" -> bnd0
      | "BND1" -> bnd1
      | "BND2" -> bnd2
      | "BND3" -> bnd3
      | "PKRU" -> pkru
      | "DR0" -> dr0
      | "DR1" -> dr1
      | "DR2" -> dr2
      | "DR3" -> dr3
      | "DR6" -> dr6
      | "DR7" -> dr7
      | _ -> raise InvalidRegisterException

    member _.GetPseudoRegVar(rid, pos) =
      match Register.ofRegID rid, pos with
      | R.XMM0, 1 ->
        zmm0a
      | R.XMM0, 2 ->
        zmm0b
      | R.XMM1, 1 ->
        zmm1a
      | R.XMM1, 2 ->
        zmm1b
      | R.XMM2, 1 ->
        zmm2a
      | R.XMM2, 2 ->
        zmm2b
      | R.XMM3, 1 ->
        zmm3a
      | R.XMM3, 2 ->
        zmm3b
      | R.XMM4, 1 ->
        zmm4a
      | R.XMM4, 2 ->
        zmm4b
      | R.XMM5, 1 ->
        zmm5a
      | R.XMM5, 2 ->
        zmm5b
      | R.XMM6, 1 ->
        zmm6a
      | R.XMM6, 2 ->
        zmm6b
      | R.XMM7, 1 ->
        zmm7a
      | R.XMM7, 2 ->
        zmm7b
      | R.XMM8, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm8a
      | R.XMM8, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm8b
      | R.XMM9, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm9a
      | R.XMM9, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm9b
      | R.XMM10, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm10a
      | R.XMM10, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm10b
      | R.XMM11, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm11a
      | R.XMM11, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm11b
      | R.XMM12, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm12a
      | R.XMM12, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm12b
      | R.XMM13, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm13a
      | R.XMM13, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm13b
      | R.XMM14, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm14a
      | R.XMM14, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm14b
      | R.XMM15, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm15a
      | R.XMM15, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm15b
      | R.XMM16, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm16a
      | R.XMM16, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm16b
      | R.XMM17, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm17a
      | R.XMM17, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm17b
      | R.XMM18, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm18a
      | R.XMM18, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm18b
      | R.XMM19, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm19a
      | R.XMM19, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm19b
      | R.XMM20, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm20a
      | R.XMM20, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm20b
      | R.XMM21, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm21a
      | R.XMM21, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm21b
      | R.XMM22, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm22a
      | R.XMM22, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm22b
      | R.XMM23, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm23a
      | R.XMM23, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm23b
      | R.XMM24, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm24a
      | R.XMM24, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm24b
      | R.XMM25, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm25a
      | R.XMM25, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm25b
      | R.XMM26, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm26a
      | R.XMM26, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm26b
      | R.XMM27, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm27a
      | R.XMM27, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm27b
      | R.XMM28, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm28a
      | R.XMM28, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm28b
      | R.XMM29, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm29a
      | R.XMM29, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm29b
      | R.XMM30, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm30a
      | R.XMM30, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm30b
      | R.XMM31, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm31a
      | R.XMM31, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm31b
      | R.YMM0, 1 ->
        zmm0a
      | R.YMM0, 2 ->
        zmm0b
      | R.YMM0, 3 ->
        zmm0c
      | R.YMM0, 4 ->
        zmm0d
      | R.YMM1, 1 ->
        zmm1a
      | R.YMM1, 2 ->
        zmm1b
      | R.YMM1, 3 ->
        zmm1c
      | R.YMM1, 4 ->
        zmm1d
      | R.YMM2, 1 ->
        zmm2a
      | R.YMM2, 2 ->
        zmm2b
      | R.YMM2, 3 ->
        zmm2c
      | R.YMM2, 4 ->
        zmm2d
      | R.YMM3, 1 ->
        zmm3a
      | R.YMM3, 2 ->
        zmm3b
      | R.YMM3, 3 ->
        zmm3c
      | R.YMM3, 4 ->
        zmm3d
      | R.YMM4, 1 ->
        zmm4a
      | R.YMM4, 2 ->
        zmm4b
      | R.YMM4, 3 ->
        zmm4c
      | R.YMM4, 4 ->
        zmm4d
      | R.YMM5, 1 ->
        zmm5a
      | R.YMM5, 2 ->
        zmm5b
      | R.YMM5, 3 ->
        zmm5c
      | R.YMM5, 4 ->
        zmm5d
      | R.YMM6, 1 ->
        zmm6a
      | R.YMM6, 2 ->
        zmm6b
      | R.YMM6, 3 ->
        zmm6c
      | R.YMM6, 4 ->
        zmm6d
      | R.YMM7, 1 ->
        zmm7a
      | R.YMM7, 2 ->
        zmm7b
      | R.YMM7, 3 ->
        zmm7c
      | R.YMM7, 4 ->
        zmm7d
      | R.YMM8, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm8a
      | R.YMM8, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm8b
      | R.YMM8, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm8c
      | R.YMM8, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm8d
      | R.YMM9, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm9a
      | R.YMM9, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm9b
      | R.YMM9, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm9c
      | R.YMM9, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm9d
      | R.YMM10, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm10a
      | R.YMM10, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm10b
      | R.YMM10, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm10c
      | R.YMM10, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm10d
      | R.YMM11, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm11a
      | R.YMM11, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm11b
      | R.YMM11, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm11c
      | R.YMM11, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm11d
      | R.YMM12, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm12a
      | R.YMM12, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm12b
      | R.YMM12, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm12c
      | R.YMM12, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm12d
      | R.YMM13, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm13a
      | R.YMM13, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm13b
      | R.YMM13, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm13c
      | R.YMM13, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm13d
      | R.YMM14, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm14a
      | R.YMM14, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm14b
      | R.YMM14, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm14c
      | R.YMM14, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm14d
      | R.YMM15, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm15a
      | R.YMM15, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm15b
      | R.YMM15, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm15c
      | R.YMM15, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm15d
      | R.YMM16, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm16a
      | R.YMM16, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm16b
      | R.YMM16, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm16c
      | R.YMM16, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm16d
      | R.YMM17, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm17a
      | R.YMM17, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm17b
      | R.YMM17, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm17c
      | R.YMM17, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm17d
      | R.YMM18, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm18a
      | R.YMM18, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm18b
      | R.YMM18, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm18c
      | R.YMM18, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm18d
      | R.YMM19, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm19a
      | R.YMM19, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm19b
      | R.YMM19, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm19c
      | R.YMM19, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm19d
      | R.YMM20, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm20a
      | R.YMM20, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm20b
      | R.YMM20, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm20c
      | R.YMM20, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm20d
      | R.YMM21, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm21a
      | R.YMM21, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm21b
      | R.YMM21, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm21c
      | R.YMM21, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm21d
      | R.YMM22, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm22a
      | R.YMM22, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm22b
      | R.YMM22, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm22c
      | R.YMM22, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm22d
      | R.YMM23, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm23a
      | R.YMM23, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm23b
      | R.YMM23, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm23c
      | R.YMM23, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm23d
      | R.YMM24, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm24a
      | R.YMM24, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm24b
      | R.YMM24, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm24c
      | R.YMM24, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm24d
      | R.YMM25, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm25a
      | R.YMM25, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm25b
      | R.YMM25, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm25c
      | R.YMM25, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm25d
      | R.YMM26, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm26a
      | R.YMM26, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm26b
      | R.YMM26, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm26c
      | R.YMM26, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm26d
      | R.YMM27, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm27a
      | R.YMM27, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm27b
      | R.YMM27, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm27c
      | R.YMM27, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm27d
      | R.YMM28, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm28a
      | R.YMM28, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm28b
      | R.YMM28, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm28c
      | R.YMM28, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm28d
      | R.YMM29, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm29a
      | R.YMM29, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm29b
      | R.YMM29, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm29c
      | R.YMM29, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm29d
      | R.YMM30, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm30a
      | R.YMM30, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm30b
      | R.YMM30, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm30c
      | R.YMM30, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm30d
      | R.YMM31, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm31a
      | R.YMM31, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm31b
      | R.YMM31, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm31c
      | R.YMM31, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm31d
      | R.ZMM0, 1 ->
        zmm0a
      | R.ZMM0, 2 ->
        zmm0b
      | R.ZMM0, 3 ->
        zmm0c
      | R.ZMM0, 4 ->
        zmm0d
      | R.ZMM0, 5 ->
        zmm0e
      | R.ZMM0, 6 ->
        zmm0f
      | R.ZMM0, 7 ->
        zmm0g
      | R.ZMM0, 8 ->
        zmm0h
      | R.ZMM1, 1 ->
        zmm1a
      | R.ZMM1, 2 ->
        zmm1b
      | R.ZMM1, 3 ->
        zmm1c
      | R.ZMM1, 4 ->
        zmm1d
      | R.ZMM1, 5 ->
        zmm1e
      | R.ZMM1, 6 ->
        zmm1f
      | R.ZMM1, 7 ->
        zmm1g
      | R.ZMM1, 8 ->
        zmm1h
      | R.ZMM2, 1 ->
        zmm2a
      | R.ZMM2, 2 ->
        zmm2b
      | R.ZMM2, 3 ->
        zmm2c
      | R.ZMM2, 4 ->
        zmm2d
      | R.ZMM2, 5 ->
        zmm2e
      | R.ZMM2, 6 ->
        zmm2f
      | R.ZMM2, 7 ->
        zmm2g
      | R.ZMM2, 8 ->
        zmm2h
      | R.ZMM3, 1 ->
        zmm3a
      | R.ZMM3, 2 ->
        zmm3b
      | R.ZMM3, 3 ->
        zmm3c
      | R.ZMM3, 4 ->
        zmm3d
      | R.ZMM3, 5 ->
        zmm3e
      | R.ZMM3, 6 ->
        zmm3f
      | R.ZMM3, 7 ->
        zmm3g
      | R.ZMM3, 8 ->
        zmm3h
      | R.ZMM4, 1 ->
        zmm4a
      | R.ZMM4, 2 ->
        zmm4b
      | R.ZMM4, 3 ->
        zmm4c
      | R.ZMM4, 4 ->
        zmm4d
      | R.ZMM4, 5 ->
        zmm4e
      | R.ZMM4, 6 ->
        zmm4f
      | R.ZMM4, 7 ->
        zmm4g
      | R.ZMM4, 8 ->
        zmm4h
      | R.ZMM5, 1 ->
        zmm5a
      | R.ZMM5, 2 ->
        zmm5b
      | R.ZMM5, 3 ->
        zmm5c
      | R.ZMM5, 4 ->
        zmm5d
      | R.ZMM5, 5 ->
        zmm5e
      | R.ZMM5, 6 ->
        zmm5f
      | R.ZMM5, 7 ->
        zmm5g
      | R.ZMM5, 8 ->
        zmm5h
      | R.ZMM6, 1 ->
        zmm6a
      | R.ZMM6, 2 ->
        zmm6b
      | R.ZMM6, 3 ->
        zmm6c
      | R.ZMM6, 4 ->
        zmm6d
      | R.ZMM6, 5 ->
        zmm6e
      | R.ZMM6, 6 ->
        zmm6f
      | R.ZMM6, 7 ->
        zmm6g
      | R.ZMM6, 8 ->
        zmm6h
      | R.ZMM7, 1 ->
        zmm7a
      | R.ZMM7, 2 ->
        zmm7b
      | R.ZMM7, 3 ->
        zmm7c
      | R.ZMM7, 4 ->
        zmm7d
      | R.ZMM7, 5 ->
        zmm7e
      | R.ZMM7, 6 ->
        zmm7f
      | R.ZMM7, 7 ->
        zmm7g
      | R.ZMM7, 8 ->
        zmm7h
      | R.ZMM8, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm8a
      | R.ZMM8, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm8b
      | R.ZMM8, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm8c
      | R.ZMM8, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm8d
      | R.ZMM8, 5 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm8e
      | R.ZMM8, 6 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm8f
      | R.ZMM8, 7 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm8g
      | R.ZMM8, 8 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm8h
      | R.ZMM9, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm9a
      | R.ZMM9, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm9b
      | R.ZMM9, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm9c
      | R.ZMM9, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm9d
      | R.ZMM9, 5 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm9e
      | R.ZMM9, 6 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm9f
      | R.ZMM9, 7 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm9g
      | R.ZMM9, 8 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm9h
      | R.ZMM10, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm10a
      | R.ZMM10, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm10b
      | R.ZMM10, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm10c
      | R.ZMM10, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm10d
      | R.ZMM10, 5 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm10e
      | R.ZMM10, 6 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm10f
      | R.ZMM10, 7 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm10g
      | R.ZMM10, 8 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm10h
      | R.ZMM11, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm11a
      | R.ZMM11, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm11b
      | R.ZMM11, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm11c
      | R.ZMM11, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm11d
      | R.ZMM11, 5 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm11e
      | R.ZMM11, 6 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm11f
      | R.ZMM11, 7 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm11g
      | R.ZMM11, 8 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm11h
      | R.ZMM12, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm12a
      | R.ZMM12, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm12b
      | R.ZMM12, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm12c
      | R.ZMM12, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm12d
      | R.ZMM12, 5 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm12e
      | R.ZMM12, 6 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm12f
      | R.ZMM12, 7 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm12g
      | R.ZMM12, 8 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm12h
      | R.ZMM13, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm13a
      | R.ZMM13, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm13b
      | R.ZMM13, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm13c
      | R.ZMM13, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm13d
      | R.ZMM13, 5 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm13e
      | R.ZMM13, 6 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm13f
      | R.ZMM13, 7 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm13g
      | R.ZMM13, 8 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm13h
      | R.ZMM14, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm14a
      | R.ZMM14, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm14b
      | R.ZMM14, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm14c
      | R.ZMM14, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm14d
      | R.ZMM14, 5 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm14e
      | R.ZMM14, 6 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm14f
      | R.ZMM14, 7 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm14g
      | R.ZMM14, 8 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm14h
      | R.ZMM15, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm15a
      | R.ZMM15, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm15b
      | R.ZMM15, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm15c
      | R.ZMM15, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm15d
      | R.ZMM15, 5 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm15e
      | R.ZMM15, 6 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm15f
      | R.ZMM15, 7 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm15g
      | R.ZMM15, 8 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm15h
      | R.ZMM16, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm16a
      | R.ZMM16, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm16b
      | R.ZMM16, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm16c
      | R.ZMM16, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm16d
      | R.ZMM16, 5 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm16e
      | R.ZMM16, 6 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm16f
      | R.ZMM16, 7 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm16g
      | R.ZMM16, 8 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm16h
      | R.ZMM17, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm17a
      | R.ZMM17, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm17b
      | R.ZMM17, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm17c
      | R.ZMM17, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm17d
      | R.ZMM17, 5 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm17e
      | R.ZMM17, 6 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm17f
      | R.ZMM17, 7 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm17g
      | R.ZMM17, 8 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm17h
      | R.ZMM18, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm18a
      | R.ZMM18, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm18b
      | R.ZMM18, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm18c
      | R.ZMM18, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm18d
      | R.ZMM18, 5 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm18e
      | R.ZMM18, 6 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm18f
      | R.ZMM18, 7 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm18g
      | R.ZMM18, 8 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm18h
      | R.ZMM19, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm19a
      | R.ZMM19, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm19b
      | R.ZMM19, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm19c
      | R.ZMM19, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm19d
      | R.ZMM19, 5 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm19e
      | R.ZMM19, 6 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm19f
      | R.ZMM19, 7 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm19g
      | R.ZMM19, 8 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm19h
      | R.ZMM20, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm20a
      | R.ZMM20, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm20b
      | R.ZMM20, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm20c
      | R.ZMM20, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm20d
      | R.ZMM20, 5 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm20e
      | R.ZMM20, 6 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm20f
      | R.ZMM20, 7 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm20g
      | R.ZMM20, 8 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm20h
      | R.ZMM21, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm21a
      | R.ZMM21, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm21b
      | R.ZMM21, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm21c
      | R.ZMM21, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm21d
      | R.ZMM21, 5 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm21e
      | R.ZMM21, 6 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm21f
      | R.ZMM21, 7 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm21g
      | R.ZMM21, 8 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm21h
      | R.ZMM22, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm22a
      | R.ZMM22, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm22b
      | R.ZMM22, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm22c
      | R.ZMM22, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm22d
      | R.ZMM22, 5 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm22e
      | R.ZMM22, 6 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm22f
      | R.ZMM22, 7 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm22g
      | R.ZMM22, 8 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm22h
      | R.ZMM23, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm23a
      | R.ZMM23, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm23b
      | R.ZMM23, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm23c
      | R.ZMM23, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm23d
      | R.ZMM23, 5 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm23e
      | R.ZMM23, 6 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm23f
      | R.ZMM23, 7 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm23g
      | R.ZMM23, 8 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm23h
      | R.ZMM24, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm24a
      | R.ZMM24, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm24b
      | R.ZMM24, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm24c
      | R.ZMM24, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm24d
      | R.ZMM24, 5 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm24e
      | R.ZMM24, 6 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm24f
      | R.ZMM24, 7 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm24g
      | R.ZMM24, 8 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm24h
      | R.ZMM25, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm25a
      | R.ZMM25, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm25b
      | R.ZMM25, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm25c
      | R.ZMM25, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm25d
      | R.ZMM25, 5 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm25e
      | R.ZMM25, 6 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm25f
      | R.ZMM25, 7 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm25g
      | R.ZMM25, 8 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm25h
      | R.ZMM26, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm26a
      | R.ZMM26, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm26b
      | R.ZMM26, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm26c
      | R.ZMM26, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm26d
      | R.ZMM26, 5 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm26e
      | R.ZMM26, 6 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm26f
      | R.ZMM26, 7 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm26g
      | R.ZMM26, 8 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm26h
      | R.ZMM27, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm27a
      | R.ZMM27, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm27b
      | R.ZMM27, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm27c
      | R.ZMM27, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm27d
      | R.ZMM27, 5 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm27e
      | R.ZMM27, 6 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm27f
      | R.ZMM27, 7 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm27g
      | R.ZMM27, 8 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm27h
      | R.ZMM28, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm28a
      | R.ZMM28, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm28b
      | R.ZMM28, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm28c
      | R.ZMM28, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm28d
      | R.ZMM28, 5 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm28e
      | R.ZMM28, 6 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm28f
      | R.ZMM28, 7 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm28g
      | R.ZMM28, 8 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm28h
      | R.ZMM29, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm29a
      | R.ZMM29, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm29b
      | R.ZMM29, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm29c
      | R.ZMM29, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm29d
      | R.ZMM29, 5 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm29e
      | R.ZMM29, 6 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm29f
      | R.ZMM29, 7 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm29g
      | R.ZMM29, 8 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm29h
      | R.ZMM30, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm30a
      | R.ZMM30, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm30b
      | R.ZMM30, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm30c
      | R.ZMM30, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm30d
      | R.ZMM30, 5 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm30e
      | R.ZMM30, 6 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm30f
      | R.ZMM30, 7 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm30g
      | R.ZMM30, 8 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm30h
      | R.ZMM31, 1 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm31a
      | R.ZMM31, 2 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm31b
      | R.ZMM31, 3 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm31c
      | R.ZMM31, 4 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm31d
      | R.ZMM31, 5 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm31e
      | R.ZMM31, 6 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm31f
      | R.ZMM31, 7 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm31g
      | R.ZMM31, 8 ->
#if DEBUG
        assert64Bit wordSize
#endif
        zmm31h
      | R.BND0, 1 ->
        bnd0a
      | R.BND0, 2 ->
        bnd0b
      | R.BND1, 1 ->
        bnd1a
      | R.BND1, 2 ->
        bnd1b
      | R.BND2, 1 ->
        bnd2a
      | R.BND2, 2 ->
        bnd2b
      | R.BND3, 1 ->
        bnd3a
      | R.BND3, 2 ->
        bnd3b
      | R.ST0, 1 ->
        st0a
      | R.ST0, 2 ->
        st0b
      | R.ST1, 1 ->
        st1a
      | R.ST1, 2 ->
        st1b
      | R.ST2, 1 ->
        st2a
      | R.ST2, 2 ->
        st2b
      | R.ST3, 1 ->
        st3a
      | R.ST3, 2 ->
        st3b
      | R.ST4, 1 ->
        st4a
      | R.ST4, 2 ->
        st4b
      | R.ST5, 1 ->
        st5a
      | R.ST5, 2 ->
        st5b
      | R.ST6, 1 ->
        st6a
      | R.ST6, 2 ->
        st6b
      | R.ST7, 1 ->
        st7a
      | R.ST7, 2 ->
        st7b
      | _ ->
        raise InvalidRegisterException

    member _.GetAllRegVars() =
      if WordSize.is32 wordSize then
        [| eax
           ebx
           ecx
           edx
           esp
           ebp
           esi
           edi
           eip
           idtrbase
           idtrlimit
           gdtrbase
           gdtrlimit
           csbase
           dsbase
           esbase
           fsbase
           gsbase
           ssbase
           cr0
           cr2
           cr3
           cr4
           xcr0
           oFlag
           dFlag
           iFlag
           tFlag
           sFlag
           zFlag
           aFlag
           pFlag
           cFlag
           fcw
           fsw
           ftw
           fop
           fip
           fcs
           fdp
           fds
           mxcsr
           mxcsrmask
           pkru
           k0
           k1
           k2
           k3
           k4
           k5
           k6
           k7
           st0a
           st0b
           st1a
           st1b
           st2a
           st2b
           st3a
           st3b
           st4a
           st4b
           st5a
           st5b
           st6a
           st6b
           st7a
           st7b
           zmm0a
           zmm0b
           zmm0c
           zmm0d
           zmm0e
           zmm0f
           zmm0g
           zmm0h
           zmm1a
           zmm1b
           zmm1c
           zmm1d
           zmm1e
           zmm1f
           zmm1g
           zmm1h
           zmm2a
           zmm2b
           zmm2c
           zmm2d
           zmm2e
           zmm2f
           zmm2g
           zmm2h
           zmm3a
           zmm3b
           zmm3c
           zmm3d
           zmm3e
           zmm3f
           zmm3g
           zmm3h
           zmm4a
           zmm4b
           zmm4c
           zmm4d
           zmm4e
           zmm4f
           zmm4g
           zmm4h
           zmm5a
           zmm5b
           zmm5c
           zmm5d
           zmm5e
           zmm5f
           zmm5g
           zmm5h
           zmm6a
           zmm6b
           zmm6c
           zmm6d
           zmm6e
           zmm6f
           zmm6g
           zmm6h
           zmm7a
           zmm7b
           zmm7c
           zmm7d
           zmm7e
           zmm7f
           zmm7g
           zmm7h
           cs
           ds
           es
           fs
           gs
           ss
           dr0
           dr1
           dr2
           dr3
           dr6
           dr7 |]
      else
        [| rax
           rbx
           rcx
           rdx
           rsp
           rbp
           rsi
           rdi
           r8
           r9
           r10
           r11
           r12
           r13
           r14
           r15
           r16
           r17
           r18
           r19
           r20
           r21
           r22
           r23
           r24
           r25
           r26
           r27
           r28
           r29
           r30
           r31
           rip
           idtrbase
           idtrlimit
           gdtrbase
           gdtrlimit
           csbase
           dsbase
           esbase
           fsbase
           gsbase
           ssbase
           cr0
           cr2
           cr3
           cr4
           cr8
           xcr0
           oFlag
           dFlag
           iFlag
           tFlag
           sFlag
           zFlag
           aFlag
           pFlag
           cFlag
           fcw
           fsw
           ftw
           fop
           fip
           fcs
           fdp
           fds
           mxcsr
           mxcsrmask
           pkru
           k0
           k1
           k2
           k3
           k4
           k5
           k6
           k7
           st0a
           st0b
           st1a
           st1b
           st2a
           st2b
           st3a
           st3b
           st4a
           st4b
           st5a
           st5b
           st6a
           st6b
           st7a
           st7b
           zmm0a
           zmm0b
           zmm0c
           zmm0d
           zmm0e
           zmm0f
           zmm0g
           zmm0h
           zmm1a
           zmm1b
           zmm1c
           zmm1d
           zmm1e
           zmm1f
           zmm1g
           zmm1h
           zmm2a
           zmm2b
           zmm2c
           zmm2d
           zmm2e
           zmm2f
           zmm2g
           zmm2h
           zmm3a
           zmm3b
           zmm3c
           zmm3d
           zmm3e
           zmm3f
           zmm3g
           zmm3h
           zmm4a
           zmm4b
           zmm4c
           zmm4d
           zmm4e
           zmm4f
           zmm4g
           zmm4h
           zmm5a
           zmm5b
           zmm5c
           zmm5d
           zmm5e
           zmm5f
           zmm5g
           zmm5h
           zmm6a
           zmm6b
           zmm6c
           zmm6d
           zmm6e
           zmm6f
           zmm6g
           zmm6h
           zmm7a
           zmm7b
           zmm7c
           zmm7d
           zmm7e
           zmm7f
           zmm7g
           zmm7h
           zmm8a
           zmm8b
           zmm8c
           zmm8d
           zmm8e
           zmm8f
           zmm8g
           zmm8h
           zmm9a
           zmm9b
           zmm9c
           zmm9d
           zmm9e
           zmm9f
           zmm9g
           zmm9h
           zmm10a
           zmm10b
           zmm10c
           zmm10d
           zmm10e
           zmm10f
           zmm10g
           zmm10h
           zmm11a
           zmm11b
           zmm11c
           zmm11d
           zmm11e
           zmm11f
           zmm11g
           zmm11h
           zmm12a
           zmm12b
           zmm12c
           zmm12d
           zmm12e
           zmm12f
           zmm12g
           zmm12h
           zmm13a
           zmm13b
           zmm13c
           zmm13d
           zmm13e
           zmm13f
           zmm13g
           zmm13h
           zmm14a
           zmm14b
           zmm14c
           zmm14d
           zmm14e
           zmm14f
           zmm14g
           zmm14h
           zmm15a
           zmm15b
           zmm15c
           zmm15d
           zmm15e
           zmm15f
           zmm15g
           zmm15h
           zmm16a
           zmm16b
           zmm16c
           zmm16d
           zmm16e
           zmm16f
           zmm16g
           zmm16h
           zmm17a
           zmm17b
           zmm17c
           zmm17d
           zmm17e
           zmm17f
           zmm17g
           zmm17h
           zmm18a
           zmm18b
           zmm18c
           zmm18d
           zmm18e
           zmm18f
           zmm18g
           zmm18h
           zmm19a
           zmm19b
           zmm19c
           zmm19d
           zmm19e
           zmm19f
           zmm19g
           zmm19h
           zmm20a
           zmm20b
           zmm20c
           zmm20d
           zmm20e
           zmm20f
           zmm20g
           zmm20h
           zmm21a
           zmm21b
           zmm21c
           zmm21d
           zmm21e
           zmm21f
           zmm21g
           zmm21h
           zmm22a
           zmm22b
           zmm22c
           zmm22d
           zmm22e
           zmm22f
           zmm22g
           zmm22h
           zmm23a
           zmm23b
           zmm23c
           zmm23d
           zmm23e
           zmm23f
           zmm23g
           zmm23h
           zmm24a
           zmm24b
           zmm24c
           zmm24d
           zmm24e
           zmm24f
           zmm24g
           zmm24h
           zmm25a
           zmm25b
           zmm25c
           zmm25d
           zmm25e
           zmm25f
           zmm25g
           zmm25h
           zmm26a
           zmm26b
           zmm26c
           zmm26d
           zmm26e
           zmm26f
           zmm26g
           zmm26h
           zmm27a
           zmm27b
           zmm27c
           zmm27d
           zmm27e
           zmm27f
           zmm27g
           zmm27h
           zmm28a
           zmm28b
           zmm28c
           zmm28d
           zmm28e
           zmm28f
           zmm28g
           zmm28h
           zmm29a
           zmm29b
           zmm29c
           zmm29d
           zmm29e
           zmm29f
           zmm29g
           zmm29h
           zmm30a
           zmm30b
           zmm30c
           zmm30d
           zmm30e
           zmm30f
           zmm30g
           zmm30h
           zmm31a
           zmm31b
           zmm31c
           zmm31d
           zmm31e
           zmm31f
           zmm31g
           zmm31h
           tmm0
           tmm1
           tmm2
           tmm3
           tmm4
           tmm5
           tmm6
           tmm7
           tilecfg
           cs
           ds
           es
           fs
           gs
           ss
           dr0
           dr1
           dr2
           dr3
           dr6
           dr7 |]

    member _.GetGeneralRegVars() =
      if WordSize.is32 wordSize then
        [| eax
           ebx
           ecx
           edx
           esp
           ebp
           esi
           edi
           eip
           oFlag
           dFlag
           iFlag
           sFlag
           zFlag
           aFlag
           pFlag
           cFlag |]
      else
        [| rax
           rbx
           rcx
           rdx
           rsp
           rbp
           rsi
           rdi
           r8
           r9
           r10
           r11
           r12
           r13
           r14
           r15
           r16
           r17
           r18
           r19
           r20
           r21
           r22
           r23
           r24
           r25
           r26
           r27
           r28
           r29
           r30
           r31
           rip
           oFlag
           dFlag
           iFlag
           sFlag
           zFlag
           aFlag
           pFlag
           cFlag |]

    member _.GetRegisterID expr =
      match expr with
      | Var(RegisterID = id) ->
        id
      | PCVar(Type = regT) ->
        if regT = 32<rt> then Register.toRegID EIP else Register.toRegID RIP
      | _ ->
        raise InvalidRegisterException

    member _.GetRegisterID name = Register.ofString name |> Register.toRegID

    member _.GetRegisterIDAliases rid =
      Register.ofRegID rid
      |> RegisterHelper.getAliases
      |> Array.map Register.toRegID

    member _.GetRegisterName rid = Register.ofRegID rid |> Register.toString

    member this.GetAllRegisterNames() =
      let regFactory = this :> IRegisterFactory
      regFactory.GetAllRegVars()
      |> Array.map (regFactory.GetRegisterID >> regFactory.GetRegisterName)

    member _.GetRegType rid =
      Register.ofRegID rid |> RegisterHelper.toRegType wordSize

    member this.IsProgramCounter regid =
      (this :> IRegisterFactory).ProgramCounter = regid

    member this.IsStackPointer regid =
      (this :> IRegisterFactory).StackPointer |> Option.get = regid

    member this.IsFramePointer regid =
      (this :> IRegisterFactory).FramePointer |> Option.get = regid
