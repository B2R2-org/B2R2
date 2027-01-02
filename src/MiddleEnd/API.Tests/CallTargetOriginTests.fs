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
type CallTargetOriginTests() =
  /// Lays the given x86 code where elf_x86 has its entry point, 0x8049090, once
  /// .bss takes 0x100 bytes, and finds where the indirect call in it takes its
  /// target from. The GOT lies at 0x804bff4.
  let findOriginOnX86 code =
    let bytes = readZippedBinary "elf_x86"
    let patch offset hex = (ByteArray.ofHexString hex).CopyTo(bytes, int offset)
    patch 0xe8 "10020000" (* the size of the segment in memory *)
    patch 0x3944 "00010000" (* the size of .bss *)
    patch 0x1090 (code + "c3")
    let hdl = BinHandle.LoadFileBytes(bytes, ISA "x86")
    let cfg = BinaryBrew(hdl).Functions[0x8049090UL].CFG
    cfg.Vertices
    |> Array.find (fun v ->
      let blk = v.VData.Internals
      not blk.IsAbstract
      && blk.LastInstruction.IsCall
      && blk.LastInstruction.IsIndirectBranch)
    |> CallTargetOrigin.find hdl cfg

  let isNotGlobal origin =
    match origin with
    | CallTargetOrigin.NotGlobal -> true
    | _ -> false

  (* The same distance from the GOT names the variable at 0x804c100, while it
     leads to a field of an object from the address that eax points to. *)
  [<TestMethod>]
  member _.``Only a call that counts from the GOT goes through a variable``() =
    let call = "ff930c010000" (* call [ebx+0x10c] *)
    let findGOT = (* call 0x8049095; pop ebx; add ebx, 0x2f5f *)
      "e800000000" + "5b" + "81c35f2f0000"
    let loadObject = "8b18" (* mov ebx, [eax] *)
    let fromGOT = findOriginOnX86 (findGOT + call)
    let fromObject = findOriginOnX86 (loadObject + call)
    let fromSum = (* mov edi, 0x10c; call [edi+ebx] *)
      findOriginOnX86 (findGOT + "bf0c010000" + "ff141f")
    Assert.AreEqual<bool>(false, isNotGlobal fromGOT)
    Assert.AreEqual<bool>(false, isNotGlobal fromSum)
    Assert.AreEqual<bool>(true, isNotGlobal fromObject)
