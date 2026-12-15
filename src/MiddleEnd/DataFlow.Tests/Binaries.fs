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

[<RequireQualifiedAccess>]
module B2R2.MiddleEnd.DataFlow.Tests.Binaries

open System
open System.IO
open System.IO.Compression
open B2R2
open B2R2.FrontEnd
open B2R2.MiddleEnd

type Binary = Binary of byte[] * Architecture * WordSize

let loadOne (Binary(code, arch, wordSize)) =
  let isa = ISA(arch, wordSize)
  let hdl = BinHandle.LoadRawImage(code, isa)
  BinaryBrew hdl

let loadAt baseAddr (Binary(code, arch, wordSize)) =
  let isa = ISA(arch, wordSize)
  let hdl = BinHandle.LoadRawImage(code, isa, baseAddr, OS.BareMetal)
  BinaryBrew hdl

/// Loads the given x86-64 code at address zero, written as the hex of its
/// bytes.
let loadX64 (hex: string) =
  let code = ByteArray.ofHexString hex
  BinaryBrew(BinHandle.LoadRawImage(code, ISA "x64"))

/// Loads the given little-endian ARMv7 code at address zero, written as the
/// hex of its bytes.
let loadARMv7 (hex: string) =
  let code = ByteArray.ofHexString hex
  BinaryBrew(BinHandle.LoadRawImage(code, ISA "armv7"))

/// Loads the given big-endian MIPS32 code at the given address, written as
/// the hex of its words.
let loadMIPSAt baseAddr (hex: string) =
  let code = ByteArray.ofHexString hex
  let hdl = BinHandle.LoadRawImage(code, ISA "mips32", baseAddr, OS.Linux)
  BinaryBrew hdl

/// Loads the given little-endian RV64 code at the given address, written as
/// the hex of its bytes.
let loadRISCVAt baseAddr (hex: string) =
  let code = ByteArray.ofHexString hex
  let isa = ISA(Architecture.RISCV, Endian.Little, WordSize.Bit64)
  let hdl = BinHandle.LoadRawImage(code, isa, baseAddr, OS.Linux)
  BinaryBrew hdl

/// Loads the given SPARC V9 code at the given address, written as the hex of
/// its words.
let loadSPARCAt baseAddr (hex: string) =
  let code = ByteArray.ofHexString hex
  let hdl = BinHandle.LoadRawImage(code, ISA "sparc64", baseAddr, OS.Linux)
  BinaryBrew hdl

/// Loads the given big-endian 32-bit PA-RISC code at the given address,
/// written as the hex of its bytes.
let loadPARISCAt baseAddr (hex: string) =
  let code = ByteArray.ofHexString hex
  let isa = ISA(Architecture.PARISC, Endian.Big, WordSize.Bit32)
  let hdl = BinHandle.LoadRawImage(code, isa, baseAddr, OS.Linux)
  BinaryBrew hdl

/// The directory of the ELF fixtures, which live next to the BinFile tests.
let private elfDir =
  AppDomain.CurrentDomain.BaseDirectory
  + "../../../../../FrontEnd/BinFile.Tests/ELF/"

/// Reads the named fixture among the ELF fixtures, once the bytes at the given
/// offset of the file become the given hex.
let private readPatched name (offset: int) (hex: string) =
  use archive = ZipFile.OpenRead(elfDir + name + ".zip")
  use stream = archive.GetEntry(name).Open()
  use ms = new MemoryStream()
  stream.CopyTo ms
  let bytes = ms.ToArray()
  (ByteArray.ofHexString hex).CopyTo(bytes, offset)
  bytes

/// Loads the named big-endian MIPS32 fixture among the ELF fixtures, once the
/// bytes at the given offset of the file become the given hex of words.
let loadPatchedMIPS name offset hex =
  BinHandle.LoadFileBytes(readPatched name offset hex, ISA "mips32")

/// Loads the named Alpha fixture among the ELF fixtures, once the bytes at the
/// given offset of the file become the given hex of words.
let loadPatchedAlpha name offset hex =
  BinHandle.LoadFileBytes(readPatched name offset hex, ISA "alpha")

(*
  Example 1: Fibonacci function

  unsigned int fib(unsigned int m)
  {
      unsigned int f0 = 0, f1 = 1, f2, i;
      if (m <= 1) return m;
      else {
          for (i = 2; i <= m; i++) {
              f2 = f0 + f1;
              f0 = f1;
              f1 = f2;
          }
          return f2;
      }
  }

  00000000: 8B 54 24 04        mov         edx,dword ptr [esp+4]
  00000004: 56                 push        esi
  00000005: 33 F6              xor         esi,esi
  00000007: 8D 4E 01           lea         ecx,[esi+1]
  0000000A: 3B D1              cmp         edx,ecx
  0000000C: 77 04              ja          00000012
  0000000E: 8B C2              mov         eax,edx
  00000010: 5E                 pop         esi
  00000011: C3                 ret
  00000012: 4A                 dec         edx
  00000013: 8D 04 31           lea         eax,[ecx+esi]
  00000016: 8D 31              lea         esi,[ecx]
  00000018: 8B C8              mov         ecx,eax
  0000001A: 83 EA 01           sub         edx,1
  0000001D: 75 F4              jne         00000013
  0000001F: 5E                 pop         esi
  00000020: C3                 ret

  8B5424045633F68D4E013BD177048BC25EC34A8D04318D318BC883EA0175F45EC3
*)
let private code1 =
  [| 0x8Buy
     0x54uy
     0x24uy
     0x04uy
     0x56uy
     0x33uy
     0xF6uy
     0x8Duy
     0x4Euy
     0x01uy
     0x3Buy
     0xD1uy
     0x77uy
     0x04uy
     0x8Buy
     0xC2uy
     0x5Euy
     0xC3uy
     0x4Auy
     0x8Duy
     0x04uy
     0x31uy
     0x8Duy
     0x31uy
     0x8Buy
     0xC8uy
     0x83uy
     0xEAuy
     0x01uy
     0x75uy
     0xF4uy
     0x5Euy
     0xC3uy |]

let sample1 = Binary(code1, Architecture.Intel, WordSize.Bit32)

(*
  Example 2: Constant Propagation Test (from Dragon Book, p636)

  void example(int cond)
  {
      int x, y, z;
      if (cond) {
          x = 2;
          y = 3;
      }
      else {
          x = 3;
          y = 2;
      }
      z = x + y;
  }

  0000000000000000 <example>:
   0:   f3 0f 1e fa             endbr64
   4:   55                      push   rbp
   5:   48 89 e5                mov    rbp,rsp
   8:   89 7d ec                mov    DWORD PTR [rbp-0x14],edi
   b:   83 7d ec 00             cmp    DWORD PTR [rbp-0x14],0x0
   f:   74 10                   je     21 <example+0x21>
  11:   c7 45 f4 02 00 00 00    mov    DWORD PTR [rbp-0xc],0x2
  18:   c7 45 f8 03 00 00 00    mov    DWORD PTR [rbp-0x8],0x3
  1f:   eb 0e                   jmp    2f <example+0x2f>
  21:   c7 45 f4 03 00 00 00    mov    DWORD PTR [rbp-0xc],0x3
  28:   c7 45 f8 02 00 00 00    mov    DWORD PTR [rbp-0x8],0x2
  2f:   8b 55 f4                mov    edx,DWORD PTR [rbp-0xc]
  32:   8b 45 f8                mov    eax,DWORD PTR [rbp-0x8]
  35:   01 d0                   add    eax,edx
  37:   89 45 fc                mov    DWORD PTR [rbp-0x4],eax
  3a:   90                      nop
  3b:   5d                      pop    rbp
  3c:   c3                      ret

  00000000: f30f 1efa 5548 89e5 897d ec83 7dec 0074  ....UH...}..}..t
  00000010: 10c7 45f4 0200 0000 c745 f803 0000 00eb  ..E......E......
  00000020: 0ec7 45f4 0300 0000 c745 f802 0000 008b  ..E......E......
  00000030: 55f4 8b45 f801 d089 45fc 905d c3         U..E....E..].
*)
let private code2 =
  [| 0xF3uy
     0x0Fuy
     0x1Euy
     0xFAuy
     0x55uy
     0x48uy
     0x89uy
     0xE5uy
     0x89uy
     0x7Duy
     0xECuy
     0x83uy
     0x7Duy
     0xECuy
     0x00uy
     0x74uy
     0x10uy
     0xC7uy
     0x45uy
     0xF4uy
     0x02uy
     0x00uy
     0x00uy
     0x00uy
     0xC7uy
     0x45uy
     0xF8uy
     0x03uy
     0x00uy
     0x00uy
     0x00uy
     0xEBuy
     0x0Euy
     0xC7uy
     0x45uy
     0xF4uy
     0x03uy
     0x00uy
     0x00uy
     0x00uy
     0xC7uy
     0x45uy
     0xF8uy
     0x02uy
     0x00uy
     0x00uy
     0x00uy
     0x8Buy
     0x55uy
     0xF4uy
     0x8Buy
     0x45uy
     0xF8uy
     0x01uy
     0xD0uy
     0x89uy
     0x45uy
     0xFCuy
     0x90uy
     0x5Duy
     0xC3uy |]

let sample2 = Binary(code2, Architecture.Intel, WordSize.Bit64)

(*
  Example 3: Untouched Value Propagation Test

  void example(int arg1, int arg2) {
      int a = arg1;
      int b = arg2 + 1;
      int c = arg2;
      int d = 1;
      c = c + 1;
  }

  0000000000000000 <example>:
   0:   f3 0f 1e fa             endbr64
   4:   55                      push   rbp
   5:   48 89 e5                mov    rbp,rsp
   8:   48 83 ec 20             sub    rsp,0x20
   c:   89 7d ec                mov    DWORD PTR [rbp-0x14],edi
   f:   89 75 e8                mov    DWORD PTR [rbp-0x18],esi
  12:   8b 45 ec                mov    eax,DWORD PTR [rbp-0x14]
  15:   89 45 f0                mov    DWORD PTR [rbp-0x10],eax
  18:   8b 45 e8                mov    eax,DWORD PTR [rbp-0x18]
  1b:   83 c0 01                add    eax,0x1
  1e:   89 45 f4                mov    DWORD PTR [rbp-0xc],eax
  21:   8b 45 e8                mov    eax,DWORD PTR [rbp-0x18]
  24:   89 45 f8                mov    DWORD PTR [rbp-0x8],eax
  27:   c7 45 fc 01 00 00 00    mov    DWORD PTR [rbp-0x4],0x1
  2e:   83 45 f8 01             add    DWORD PTR [rbp-0x8],0x1
  32:   8b 4d fc                mov    ecx,DWORD PTR [rbp-0x4]
  35:   8b 55 f8                mov    edx,DWORD PTR [rbp-0x8]
  38:   8b 75 f4                mov    esi,DWORD PTR [rbp-0xc]
  3b:   8b 45 f0                mov    eax,DWORD PTR [rbp-0x10]
  3e:   89 c7                   mov    edi,eax
  40:   c9                      leave
  41:   c3                      ret

  00000000: f30f 1efa 5548 89e5 4883 ec20 897d ec89  ....UH..H.. .}..
  00000010: 75e8 8b45 ec89 45f0 8b45 e883 c001 8945  u..E..E..E.....E
  00000020: f48b 45e8 8945 f8c7 45fc 0100 0000 8345  ..E..E..E......E
  00000030: f801 8b4d fc8b 55f8 8b75 f48b 45f0 89c7  ...M..U..u..E...
  00000040: c9c3                                     ..
*)
let private code3 =
  [| 0xf3uy
     0x0fuy
     0x1euy
     0xfauy
     0x55uy
     0x48uy
     0x89uy
     0xe5uy
     0x48uy
     0x83uy
     0xecuy
     0x20uy
     0x89uy
     0x7duy
     0xecuy
     0x89uy
     0x75uy
     0xe8uy
     0x8buy
     0x45uy
     0xecuy
     0x89uy
     0x45uy
     0xf0uy
     0x8buy
     0x45uy
     0xe8uy
     0x83uy
     0xc0uy
     0x01uy
     0x89uy
     0x45uy
     0xf4uy
     0x8buy
     0x45uy
     0xe8uy
     0x89uy
     0x45uy
     0xf8uy
     0xc7uy
     0x45uy
     0xfcuy
     0x01uy
     0x00uy
     0x00uy
     0x00uy
     0x83uy
     0x45uy
     0xf8uy
     0x01uy
     0x8buy
     0x4duy
     0xfcuy
     0x8buy
     0x55uy
     0xf8uy
     0x8buy
     0x75uy
     0xf4uy
     0x8buy
     0x45uy
     0xf0uy
     0x89uy
     0xc7uy
     0xc9uy
     0xc3uy |]

let sample3 = Binary(code3, Architecture.Intel, WordSize.Bit64)

(*
  Example 4: A nested loop whose outer header is the function entry. The only
  definition of ECX sits in the innermost block, so it has to travel two edges
  (0x15 -> 0xe -> 0x0) before it can reach the exit block at 0x21.

  00000000: B8 01 00 00 00     mov         eax,1
  00000005: BA 02 00 00 00     mov         edx,2
  0000000A: 85 C0              test        eax,eax
  0000000C: 74 13              je          00000021
  0000000E: B8 03 00 00 00     mov         eax,3
  00000013: 75 EB              jne         00000000
  00000015: B9 04 00 00 00     mov         ecx,4
  0000001A: B8 04 00 00 00     mov         eax,4
  0000001F: EB ED              jmp         0000000E
  00000021: BA 05 00 00 00     mov         edx,5
  00000026: 89 C8              mov         eax,ecx
  00000028: C3                 ret

  B801000000BA0200000085C07413B80300000075EB
  B904000000B804000000EBEDBA0500000089C8C3
*)
let private code4 =
  [| 0xB8uy
     0x01uy
     0x00uy
     0x00uy
     0x00uy
     0xBAuy
     0x02uy
     0x00uy
     0x00uy
     0x00uy
     0x85uy
     0xC0uy
     0x74uy
     0x13uy
     0xB8uy
     0x03uy
     0x00uy
     0x00uy
     0x00uy
     0x75uy
     0xEBuy
     0xB9uy
     0x04uy
     0x00uy
     0x00uy
     0x00uy
     0xB8uy
     0x04uy
     0x00uy
     0x00uy
     0x00uy
     0xEBuy
     0xEDuy
     0xBAuy
     0x05uy
     0x00uy
     0x00uy
     0x00uy
     0x89uy
     0xC8uy
     0xC3uy |]

let sample4 = Binary(code4, Architecture.Intel, WordSize.Bit32)

(*
  Example 5: Two values loaded from memory, each joined with a constant right
  after. The first load is word-sized and aligned, so it is answered by the
  scheme's ReadMemFromBinaryFile; the second is narrower than a word, so
  GetMemValue turns it down. Both values are unknown, so neither join may
  come out as a constant.

  00000000: 48 B8 00 10 00 00 00 00 00 00   mov  rax,1000h
  0000000A: 48 8B 00                        mov  rax,qword ptr [rax]
  0000000D: 85 D2                           test edx,edx
  0000000F: 74 07                           je   00000018
  00000011: 48 C7 C0 03 00 00 00            mov  rax,3
  00000018: 48 01 C1                        add  rcx,rax
  0000001B: 48 BB 00 20 00 00 00 00 00 00   mov  rbx,2000h
  00000025: 8B 1B                           mov  ebx,dword ptr [rbx]
  00000027: 85 D2                           test edx,edx
  00000029: 74 05                           je   00000030
  0000002B: BB 07 00 00 00                  mov  ebx,7
  00000030: 01 D9                           add  ecx,ebx
  00000032: C3                              ret
*)
let private code5 =
  [| 0x48uy
     0xB8uy
     0x00uy
     0x10uy
     0x00uy
     0x00uy
     0x00uy
     0x00uy
     0x00uy
     0x00uy
     0x48uy
     0x8Buy
     0x00uy
     0x85uy
     0xD2uy
     0x74uy
     0x07uy
     0x48uy
     0xC7uy
     0xC0uy
     0x03uy
     0x00uy
     0x00uy
     0x00uy
     0x48uy
     0x01uy
     0xC1uy
     0x48uy
     0xBBuy
     0x00uy
     0x20uy
     0x00uy
     0x00uy
     0x00uy
     0x00uy
     0x00uy
     0x00uy
     0x8Buy
     0x1Buy
     0x85uy
     0xD2uy
     0x74uy
     0x05uy
     0xBBuy
     0x07uy
     0x00uy
     0x00uy
     0x00uy
     0x01uy
     0xD9uy
     0xC3uy |]

let sample5 = Binary(code5, Architecture.Intel, WordSize.Bit64)

(*
  Example 6: EAX is whatever the caller left there when the branch is taken,
  and 3 when it is not, so it is not a constant at 0x9.

  00000000: 85 D2              test        edx,edx
  00000002: 74 05              je          00000009
  00000004: B8 03 00 00 00     mov         eax,3
  00000009: 01 C1              add         ecx,eax
  0000000B: C3                 ret

  85D27405B80300000001C1C3
*)
let private code6 =
  [| 0x85uy
     0xD2uy
     0x74uy
     0x05uy
     0xB8uy
     0x03uy
     0x00uy
     0x00uy
     0x00uy
     0x01uy
     0xC1uy
     0xC3uy |]

let sample6 = Binary(code6, Architecture.Intel, WordSize.Bit32)

(*
  Example 7: CFG recovery adds the block at 0x1d after it has computed the data
  flow of the rest. Every path stores 7 to [esp+4] before 0x4b reads it, but
  the late block shows its stores only once its stack pointer is known; until
  then, both slots seem to carry the 5s stored at 0x3 and 0xb down to 0x4b.

  00000000: 83 EC 10                  sub  esp,10h
  00000003: C7 44 24 04 05 00 00 00   mov  dword ptr [esp+4],5
  0000000B: C7 44 24 08 05 00 00 00   mov  dword ptr [esp+8],5
  00000013: 83 F8 01                  cmp  eax,1
  00000016: 74 19                     je   00000031
  00000018: 83 F8 02                  cmp  eax,2
  0000001B: 74 26                     je   00000043
  0000001D: 53                        push ebx
  0000001E: C7 44 24 08 07 00 00 00   mov  dword ptr [esp+8],7
  00000026: C7 44 24 0C 07 00 00 00   mov  dword ptr [esp+0Ch],7
  0000002E: 5B                        pop  ebx
  0000002F: EB 1A                     jmp  0000004B
  00000031: C7 44 24 04 07 00 00 00   mov  dword ptr [esp+4],7
  00000039: C7 44 24 08 09 00 00 00   mov  dword ptr [esp+8],9
  00000041: EB 08                     jmp  0000004B
  00000043: C7 44 24 04 07 00 00 00   mov  dword ptr [esp+4],7
  0000004B: 8B 4C 24 04               mov  ecx,dword ptr [esp+4]
  0000004F: 8B 54 24 08               mov  edx,dword ptr [esp+8]
  00000053: 83 C4 10                  add  esp,10h
  00000056: C3                        ret
*)
let private code7 =
  [| 0x83uy
     0xECuy
     0x10uy
     0xC7uy
     0x44uy
     0x24uy
     0x04uy
     0x05uy
     0x00uy
     0x00uy
     0x00uy
     0xC7uy
     0x44uy
     0x24uy
     0x08uy
     0x05uy
     0x00uy
     0x00uy
     0x00uy
     0x83uy
     0xF8uy
     0x01uy
     0x74uy
     0x19uy
     0x83uy
     0xF8uy
     0x02uy
     0x74uy
     0x26uy
     0x53uy
     0xC7uy
     0x44uy
     0x24uy
     0x08uy
     0x07uy
     0x00uy
     0x00uy
     0x00uy
     0xC7uy
     0x44uy
     0x24uy
     0x0Cuy
     0x07uy
     0x00uy
     0x00uy
     0x00uy
     0x5Buy
     0xEBuy
     0x1Auy
     0xC7uy
     0x44uy
     0x24uy
     0x04uy
     0x07uy
     0x00uy
     0x00uy
     0x00uy
     0xC7uy
     0x44uy
     0x24uy
     0x08uy
     0x09uy
     0x00uy
     0x00uy
     0x00uy
     0xEBuy
     0x08uy
     0xC7uy
     0x44uy
     0x24uy
     0x04uy
     0x07uy
     0x00uy
     0x00uy
     0x00uy
     0x8Buy
     0x4Cuy
     0x24uy
     0x04uy
     0x8Buy
     0x54uy
     0x24uy
     0x08uy
     0x83uy
     0xC4uy
     0x10uy
     0xC3uy |]

let sample7 = Binary(code7, Architecture.Intel, WordSize.Bit32)

(*
  Example 8: A function that returns its first argument, which the caller left
  on the stack right above the return address.

  00000000: 8B 44 24 04        mov         eax,dword ptr [esp+4]
  00000004: C3                 ret
*)
let private code8 =
  [| 0x8Buy
     0x44uy
     0x24uy
     0x04uy
     0xC3uy |]

let sample8 = Binary(code8, Architecture.Intel, WordSize.Bit32)

(*
  Example 9: A function in which the blocks at 0x4 and 0x8 both clear ECX
  before they join at 0xa, which reads it.

  00000000: 85 C0              test        eax,eax
  00000002: 74 04              je          00000008
  00000004: 31 C9              xor         ecx,ecx
  00000006: EB 02              jmp         0000000A
  00000008: 31 C9              xor         ecx,ecx
  0000000A: 89 C8              mov         eax,ecx
  0000000C: C3                 ret
*)
let private code9 =
  [| 0x85uy
     0xC0uy
     0x74uy
     0x04uy
     0x31uy
     0xC9uy
     0xEBuy
     0x02uy
     0x31uy
     0xC9uy
     0x89uy
     0xC8uy
     0xC3uy |]

let sample9 = Binary(code9, Architecture.Intel, WordSize.Bit32)

(*
  Example 10: A function in which the blocks at 0x4 and 0x8 set ECX each in
  its own way before they join at 0xa, which jumps through it.

  00000000: 85 C0              test        eax,eax
  00000002: 74 04              je          00000008
  00000004: 31 C9              xor         ecx,ecx
  00000006: EB 02              jmp         0000000A
  00000008: 89 C1              mov         ecx,eax
  0000000A: FF E1              jmp         ecx
*)
let private code10 =
  [| 0x85uy
     0xC0uy
     0x74uy
     0x04uy
     0x31uy
     0xC9uy
     0xEBuy
     0x02uy
     0x89uy
     0xC1uy
     0xFFuy
     0xE1uy |]

let sample10 = Binary(code10, Architecture.Intel, WordSize.Bit32)

(*
  Example 11: A function that loads ECX from the word at 0x16 in its own code
  before a loop and again inside it, as ARM code loads the address of a table
  from its literal pool.

  00000000: 8B 0D 16 00 00 00  mov         ecx,dword ptr ds:[00000016h]
  00000006: 85 C0              test        eax,eax
  00000008: 74 09              je          00000013
  0000000A: 8B 0D 16 00 00 00  mov         ecx,dword ptr ds:[00000016h]
  00000010: 48                 dec         eax
  00000011: EB F3              jmp         00000006
  00000013: 89 C8              mov         eax,ecx
  00000015: C3                 ret
  00000016: 78 56 34 12        dd          12345678h
*)
let private code11 =
  [| 0x8Buy
     0x0Duy
     0x16uy
     0x00uy
     0x00uy
     0x00uy
     0x85uy
     0xC0uy
     0x74uy
     0x09uy
     0x8Buy
     0x0Duy
     0x16uy
     0x00uy
     0x00uy
     0x00uy
     0x48uy
     0xEBuy
     0xF3uy
     0x89uy
     0xC8uy
     0xC3uy
     0x78uy
     0x56uy
     0x34uy
     0x12uy |]

let sample11 = Binary(code11, Architecture.Intel, WordSize.Bit32)

(*
  Example 12: A function that returns its argument at ESP + 8, in an image that
  runs from 0x80000000, where the data flow puts the stack pointer on entry, so
  that it names the slot of the argument by 0x80000008, where the image holds
  a word.

  80000000: 8B 44 24 08        mov         eax,dword ptr [esp+8]
  80000004: C3                 ret
  80000005: 90                 nop
  80000006: 90                 nop
  80000007: 90                 nop
  80000008: 78 56 34 12        dd          12345678h
*)
let private code12 =
  [| 0x8Buy
     0x44uy
     0x24uy
     0x08uy
     0xC3uy
     0x90uy
     0x90uy
     0x90uy
     0x78uy
     0x56uy
     0x34uy
     0x12uy |]

let sample12 = Binary(code12, Architecture.Intel, WordSize.Bit32)

(*
  Example 13: A function that stores 1 to its slot at ESP - 8 and then loads
  the word at 0x7ffffff8, in an image that runs from 0x7fffffe0. Taking the
  stack pointer to be 0x80000000 on entry, as InitialStackPointer does, puts
  the slot at the word's address, yet the store writes the stack rather than
  the image.

  7FFFFFE0: C7 44 24 F8 01 00  mov         dword ptr [esp-8],1
            00 00
  7FFFFFE8: A1 F8 FF FF 7F     mov         eax,dword ptr ds:[7FFFFFF8h]
  7FFFFFED: C3                 ret
  7FFFFFEE: 90 (x 10)          nop
  7FFFFFF8: 78 56 34 12        dd          12345678h
*)
let private code13 =
  [| 0xC7uy
     0x44uy
     0x24uy
     0xF8uy
     0x01uy
     0x00uy
     0x00uy
     0x00uy
     0xA1uy
     0xF8uy
     0xFFuy
     0xFFuy
     0x7Fuy
     0xC3uy
     0x90uy
     0x90uy
     0x90uy
     0x90uy
     0x90uy
     0x90uy
     0x90uy
     0x90uy
     0x90uy
     0x90uy
     0x78uy
     0x56uy
     0x34uy
     0x12uy |]

let sample13 = Binary(code13, Architecture.Intel, WordSize.Bit32)

(*
  Example 14: A function that truncates the double in XMM0 into EAX between
  saving and restoring RBP. The conversion truncates whatever the rounding
  mode says, so it lifts into a RoundCtrl expression.

  00000000: 55                 push        rbp
  00000001: 48 89 E5           mov         rbp,rsp
  00000004: F2 0F 2C C0        cvttsd2si   eax,xmm0
  00000008: 5D                 pop         rbp
  00000009: C3                 ret
*)
let private code14 =
  [| 0x55uy
     0x48uy
     0x89uy
     0xE5uy
     0xF2uy
     0x0Fuy
     0x2Cuy
     0xC0uy
     0x5Duy
     0xC3uy |]

let sample14 = Binary(code14, Architecture.Intel, WordSize.Bit64)
