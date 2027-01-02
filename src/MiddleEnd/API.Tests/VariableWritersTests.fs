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
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies

[<TestClass>]
type VariableWritersTests() =
  /// Lays the given code where the file says that _start lies, and tells
  /// whether _start may then store in the given variable.
  let mayWrite (bytes: byte[]) (isa: string) fileOffset entry slot code =
    (ByteArray.ofHexString (code + "c3")).CopyTo(bytes, int fileOffset)
    let hdl = BinHandle.LoadFileBytes(bytes, ISA isa)
    let cfg = BinaryBrew(hdl).Functions[entry].CFG
    let low = slot - VariableWriters.MaxStoreWidth + 1UL
    match AddressMentions.tryFindWithin hdl low slot with
    | Some places -> VariableWriters.mayWriteAny hdl [| slot |] places cfg
    | None -> failwith "The bytes of the code do not tell."

  /// Tells whether the given x64 code at 0x1100 may store in the variable at
  /// 0x4030, as .bss of elf_x64_eh_frame takes 0x20 bytes from 0x4020 on.
  let mayWriteOnX64 code =
    let bytes = readZippedBinary "elf_x64_eh_frame"
    bytes[0x180] <- 0xe0uy (* the size of the segment in memory *)
    bytes[0x3fd8] <- 0x20uy (* the size of .bss *)
    mayWrite bytes "x64" 0x1100 0x1100UL 0x4030UL code

  /// Tells whether the given x86 code may store in the variable at 0x804c100,
  /// 0x10c bytes past the GOT, as .bss of elf_x86 takes 0x100 bytes.
  let mayWriteOnX86 code =
    let bytes = readZippedBinary "elf_x86"
    (ByteArray.ofHexString "10020000").CopyTo(bytes, 0xe8) (* the segment *)
    (ByteArray.ofHexString "00010000").CopyTo(bytes, 0x3944) (* .bss *)
    mayWrite bytes "x86" 0x1090 0x8049090UL 0x804c100UL code

  let leaSlot = "488d05292f0000" (* lea rax, [0x4030] *)

  let leaBelow = "488d05212f0000" (* lea rax, [0x4028] *)

  let areStoring judge codes =
    for code: string in codes do Assert.AreEqual<bool>(true, judge code, code)

  let areNotStoring judge codes =
    for code: string in codes do Assert.AreEqual<bool>(false, judge code, code)

  [<TestMethod>]
  member _.``A store writes the variables that it is wide enough to reach``() =
    areStoring mayWriteOnX64
      [ "488905292f0000" (* mov [0x4030], rax *)
        "0f1105212f0000" (* movups [0x4028], xmm0 *) ]
    areNotStoring mayWriteOnX64 [ "488905212f0000" (* mov [0x4028], rax *) ]

  [<TestMethod>]
  member _.``Calling or loading through an address stores nothing``() =
    areNotStoring mayWriteOnX64
      [ leaSlot + "ff10" (* call [rax] *)
        leaSlot + "488b00" (* mov rax, [rax] *) ]

  [<TestMethod>]
  member _.``An address is followed to the store in another block``() =
    let store = "85c9" + "7403" + "488908" (* test; je; mov [rax], rcx *)
    let storePast = "85c9" + "7404" + "48894808" (* ...; mov [rax+8], rcx *)
    areStoring mayWriteOnX64 [ leaSlot + store; leaBelow + storePast ]
    areNotStoring mayWriteOnX64 [ leaBelow + store ]

  [<TestMethod>]
  member _.``Only a register that a callee preserves holds an address on``() =
    let leaRBX = "488d1d292f0000" (* lea rbx, [0x4030] *)
    let callRDX = "ffd2"
    areStoring mayWriteOnX64 [ leaRBX + callRDX + "48890b" ]
    areNotStoring mayWriteOnX64 [ leaSlot + callRDX + "488908" ]

  [<TestMethod>]
  member _.``Code may take back an address that it keeps in memory``() =
    areStoring mayWriteOnX64 [ leaSlot + "50" + "59" (* push; pop rcx *) ]

  [<TestMethod>]
  member _.``A displacement counts from the GOT if it has a base``() =
    let setDistance = "bf0c010000" (* mov edi, 0x10c *)
    areStoring mayWriteOnX86
      [ "89830c010000" (* mov [ebx+0x10c], eax *)
        "81c30c010000" + "8903" (* add ebx, 0x10c; mov [ebx], eax *)
        setDistance + "85c9" + "7403" + "89043b" (* ...; mov [ebx+edi], eax *) ]
    areNotStoring mayWriteOnX86
      [ "c6830801000001" (* mov byte [ebx+0x108], 1 *)
        "8984240c010000" (* mov [esp+0x10c], eax *)
        "680c010000" + "58" (* push 0x10c; pop eax *)
        "8d830c010000" + "ff10" (* lea eax, [ebx+0x10c]; call [eax] *) ]
