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
open B2R2.BinIR
open B2R2.BinIR.LowUIR
open B2R2.FrontEnd
open B2R2.MiddleEnd
open B2R2.MiddleEnd.ControlFlowGraph

/// Tests the function summaries that stand for calls. The x86-64 float return
/// register is XMM0, which no single variable holds, so these make sure that
/// such a register is defined chunk by chunk.
[<TestClass>]
type FunctionSummaryTests() =
  let definedVars (blk: ILowUIRBasicBlock) =
    if blk.IsAbstract then
      [| for stmt in blk.AbstractContent.Rundown do
           match stmt with
           | Put(Dst = dst) -> dst
           | _ -> () |]
    else
      [||]

  let summaryDefsOf hdl =
    [| for fn in BinaryBrew(hdl: BinHandle).Functions.Sequence do
         for v in fn.CFG.Vertices do
           yield! definedVars v.VData.Internals |]

  let namesOf defs =
    defs
    |> Array.choose (fun dst ->
      match dst with
      | Var(Name = name) -> Some name
      | _ -> None)

  let summaryDefs =
    let bytes = readZippedBinary "elf_x64_exec"
    BinHandle.LoadFileBytes(bytes, ISA "x64") |> summaryDefsOf

  [<TestMethod>]
  member _.``External calls define registers through plain variables``() =
    Assert.AreNotEqual<int>(0, summaryDefs.Length)
    for dst in summaryDefs do
      match dst with
      | Var _ | TempVar _ | PCVar _ -> ()
      | _ -> Assert.Fail(PrettyPrinter.ToString dst)

  [<TestMethod>]
  member _.``Float return register is defined chunk by chunk``() =
    let names = namesOf summaryDefs
    CollectionAssert.Contains(names, "ZMM0A")
    CollectionAssert.Contains(names, "ZMM0B")

  [<TestMethod>]
  member _.``Caller-saved XMM registers are defined chunk by chunk``() =
    let names = namesOf summaryDefs
    CollectionAssert.Contains(names, "ZMM1A")
    CollectionAssert.Contains(names, "ZMM1B")
    CollectionAssert.Contains(names, "ZMM15A")
    CollectionAssert.Contains(names, "ZMM15B")

  /// Checks that the summaries of calls share the statements that they have
  /// in common, such as those that leave unknown what a callee may modify,
  /// as a big binary makes millions of calls.
  [<TestMethod>]
  member _.``Summaries of calls share the statements they have in common``() =
    let bytes = readZippedBinary "elf_x64_exec"
    let hdl = BinHandle.LoadFileBytes(bytes, ISA "x64")
    let puts =
      [| for fn in BinaryBrew(hdl).Functions.Sequence do
           for v in fn.CFG.Vertices do
             let blk = v.VData.Internals
             if blk.IsAbstract then
               for stmt in blk.AbstractContent.Rundown do
                 match stmt with
                 | Put _ -> stmt
                 | _ -> ()
             else
               () |]
    let groups = puts |> Array.groupBy id |> Array.map snd
    Assert.AreEqual<bool>(true, groups |> Array.exists (fun g -> g.Length > 1))
    for g in groups do
      for stmt in g do Assert.AreSame(g[0], stmt)

  /// Checks that the summaries of the calls to functions that leave their
  /// callers the same hold one array of statements, and that each still ends
  /// its rundown by jumping to where its own call returns.
  [<TestMethod>]
  member _.``Summaries of like calls hold their statements once``() =
    let code =
      [ "e80b000000" (* 0x00: call 0x10 *)
        "e816000000" (* 0x05: call 0x20 *)
        "c3" (* 0x0a: ret *)
        String.replicate 5 "cc" (* int3 *)
        "c3" (* 0x10: ret *)
        String.replicate 15 "cc" (* int3 *)
        "c3" ] (* 0x20: ret *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let hdl = BinHandle.LoadRawImage(bytes, ISA "x64")
    let summaries =
      BinaryBrew(hdl).Functions[0x0UL].CFG.Vertices
      |> Array.filter _.VData.Internals.IsAbstract
      |> Array.map _.VData.Internals.AbstractContent
      |> Array.sortBy _.EntryPoint
    let returnOf (summary: FunctionSummary<Stmt>) =
      match Array.last summary.Rundown with
      | InterJmp(Target = Num(Value = n)) -> n.ToUInt64()
      | _ -> 0UL
    Assert.AreEqual<int>(2, summaries.Length)
    Assert.AreSame(summaries[0].HeldStatements, summaries[1].HeldStatements)
    Assert.AreEqual<Addr>(0x5UL, returnOf summaries[0])
    Assert.AreEqual<Addr>(0xaUL, returnOf summaries[1])

  /// Checks that a return that disagrees with the others, as the bytes in the
  /// middle of an instruction may make one, does not tell how many bytes the
  /// function pops, wherever it lies.
  [<TestMethod>]
  member _.``Most returns tell how many bytes a function pops``() =
    let popped returns =
      let code =
        [ "85c0" (* 0x00: test eax,eax *)
          "7407" (* je 0x0b *)
          "85c9" (* test ecx,ecx *)
          "7406" (* je 0x0e *) ]
        @ returns (* at 0x08, 0x0b, and 0x0e *)
      let bytes = code |> String.concat "" |> ByteArray.ofHexString
      let brew = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x86"))
      brew.Builders[0x0UL].Context.UnwindingBytes
    let common, odd = "c20800" (* ret 8 *), "c20f47" (* ret 0x470f *)
    Assert.AreEqual<int>(8, popped [ common; common; odd ])
    Assert.AreEqual<int>(8, popped [ common; odd; common ])
    Assert.AreEqual<int>(8, popped [ odd; common; common ])

  [<TestMethod>]
  member _.``A call on ARM leaves the stack pointer where it was``() =
    (* BL leaves the return address in LR rather than on the stack, so the
       callee returns with the stack it was called with. *)
    let code =
      [ "10402de9" (* push {r4, lr} *)
        "010000eb" (* bl 0x10 *)
        "1080bde8" (* pop {r4, pc} *)
        "00f020e3" (* nop *)
        "1eff2fe1" (* bx lr *) ]
      |> String.concat ""
      |> ByteArray.ofHexString
    let hdl = BinHandle.LoadRawImage(code, ISA "armv7")
    let names = summaryDefsOf hdl |> namesOf
    CollectionAssert.Contains(names, "R0")
    CollectionAssert.DoesNotContain(names, "SP")

  [<TestMethod>]
  member _.``A call clobbers the XMM register its callee writes``() =
    (* The callee writes XMM1 through the chunks ZMM1A and ZMM1B, which tell
       that it modifies XMM1, and leaves XMM2 as it was. *)
    let code =
      [ "e801000000" (* call 6 *)
        "c3" (* ret *)
        "0f57c9" (* xorps xmm1, xmm1 *)
        "c3" (* ret *) ]
      |> String.concat ""
      |> ByteArray.ofHexString
    let hdl = BinHandle.LoadRawImage(code, ISA "x64")
    let names = summaryDefsOf hdl |> namesOf
    CollectionAssert.Contains(names, "ZMM1A")
    CollectionAssert.Contains(names, "ZMM1B")
    CollectionAssert.DoesNotContain(names, "ZMM2A")

  [<TestMethod>]
  member _.``A call on ARM clobbers the D register its callee writes``() =
    (* The lifter keeps D1 in the variable Q0B, which tells that the callee
       modifies D1, and the callee leaves D2, kept in Q1A, as it was. *)
    let code =
      [ "10402de9" (* push {r4, lr} *)
        "010000eb" (* bl 0x10 *)
        "1080bde8" (* pop {r4, pc} *)
        "00f020e3" (* nop *)
        "001bb7ee" (* vmov.f64 d1, #1.0 *)
        "1eff2fe1" (* bx lr *) ]
      |> String.concat ""
      |> ByteArray.ofHexString
    let hdl = BinHandle.LoadRawImage(code, ISA "armv7")
    let names = summaryDefsOf hdl |> namesOf
    CollectionAssert.Contains(names, "Q0B")
    CollectionAssert.DoesNotContain(names, "Q1A")
