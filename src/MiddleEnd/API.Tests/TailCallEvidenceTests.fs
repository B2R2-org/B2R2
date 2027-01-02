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

[<TestClass>]
type TailCallEvidenceTests() =
  let contextOf (isa: string) (hex: string) =
    let hdl = BinHandle.LoadRawImage(ByteArray.ofHexString hex, ISA isa)
    let strategy =
      CFGRecovery<DummyContext, DummyContext>(CFGRecoveryOptions.Default)
    let table = CFGBuilderTable(hdl, ExceptionInfo hdl, null, strategy)
    let builder = table.TryGetOrCreateBuilder(null, 0x0UL) |> Option.get
    builder.Context

  let savesFirst isa hex =
    TailCallEvidence.savesRegisterFirst (contextOf isa hex) 0x0UL

  /// Checks that a function looks like one on every architecture as it saves
  /// what its caller left in a register, whether it moves the stack pointer
  /// first, as it saves the register, or after.
  [<TestMethod>]
  [<DataRow("x64", "415453")>] (* push r12; push rbx *)
  [<DataRow("x64", "4883ec0848891c24")>] (* sub rsp,8; mov [rsp],rbx *)
  [<DataRow("x64", "f30f1efa55")>] (* endbr64; push rbp *)
  [<DataRow("x86", "5589e5")>] (* push ebp; mov ebp,esp *)
  [<DataRow("armv7", "10402de9")>] (* push {r4, lr} *)
  [<DataRow("thumb", "10b5")>] (* push {r4, lr} *)
  [<DataRow("aarch64", "fd7bbfa9")>] (* stp x29,x30,[sp,#-16]! *)
  [<DataRow("ppc64", "7c0802a6f8010010")>] (* mflr r0; std r0,16(r1) *)
  [<DataRow("riscv64", "411106e4")>] (* addi sp,sp,-16; sd ra,8(sp) *)
  [<DataRow("s390x", "ebeff0700024")>] (* stmg r14,r15,112(r15) *)
  [<DataRow("m68k", "4e56fffc")>] (* link a6,#-4 *)
  member _.``Code that saves a register first is a function``(isa, hex) =
    Assert.AreEqual<bool>(true, savesFirst isa hex)

  /// Checks that code that makes use of what a register holds that a function
  /// keeps for its caller, before it saves one, is no start of a function,
  /// and that code that branches before it saves any tells nothing.
  [<TestMethod>]
  [<DataRow("x64", "85db53")>] (* test ebx,ebx; push rbx *)
  [<DataRow("x64", "89df53")>] (* mov edi,ebx; push rbx *)
  [<DataRow("x64", "4889df53")>] (* mov rdi,rbx; push rbx *)
  [<DataRow("x64", "31db53")>] (* xor ebx,ebx; push rbx *)
  [<DataRow("x64", "50e80000000053")>] (* push rax; call; push rbx *)
  [<DataRow("x64", "85ff740053")>] (* test edi,edi; je; push rbx *)
  [<DataRow("x64", "b801000000c3")>] (* mov eax,1; ret *)
  [<DataRow("armv7", "0400a0e110402de9")>] (* mov r0,r4; push {r4, lr} *)
  member _.``Code that saves no register first is no function``(isa, hex) =
    Assert.AreEqual<bool>(false, savesFirst isa hex)

  /// Checks that the stack pointer is told to point where it did on entry past
  /// the calls of a function and what it pushes and pops: f pops what it
  /// pushed before it jumps to t, and g jumps there with it on the stack.
  [<TestMethod>]
  member _.``The stack is as entered once the frame is torn down``() =
    let code =
      [ "e80b000000" (* 0x00: main: call f *)
        "e816000000" (* call g *)
        "c3" (* ret *)
        "cccccccccc" (* int3 *)
        "53" (* 0x10: f: push rbx *)
        "e82a000000" (* call h *)
        "5b" (* pop rbx *)
        "e914000000" (* 0x17: jmp t *)
        "cccccccc" (* int3 *)
        "53" (* 0x20: g: push rbx *)
        "e81a000000" (* call h *)
        "e905000000" (* 0x26: jmp t *)
        "cccccccccc" (* int3 *)
        "31c0c3" (* 0x30: t: xor eax,eax; ret *)
        String.replicate 13 "cc" (* int3 *)
        "c3" ] (* 0x40: h: ret *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let brew = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64"))
    let leavesAsEntered entry jmpAddr =
      let ctx = brew.Builders[entry].Context
      ctx.CFG.FindVertexBy(fun v ->
        not v.VData.Internals.IsAbstract
        && v.VData.Internals.LastInstruction.Address = jmpAddr)
      |> TailCallEvidence.leavesStackAsEntered ctx
    Assert.AreEqual<bool>(true, leavesAsEntered 0x10UL 0x17UL)
    Assert.AreEqual<bool>(false, leavesAsEntered 0x20UL 0x26UL)

  /// Checks that code holds a frame as long as the stack pointer is known to
  /// point below where it did on entry, and that nothing tells once the code
  /// has aligned the stack.
  [<TestMethod>]
  [<DataRow("53eb00", true)>] (* push rbx; jmp *)
  [<DataRow("4883ec0890eb00", true)>] (* sub rsp,8; nop; jmp *)
  [<DataRow("535beb00", false)>] (* push rbx; pop rbx; jmp *)
  [<DataRow("90eb00", false)>] (* nop; jmp *)
  [<DataRow("4883c408eb00", false)>] (* add rsp,8; jmp *)
  [<DataRow("534883e4f0eb00", false)>] (* push rbx; and rsp,-16; jmp *)
  member _.``Code holds a frame until it frees it``(code: string, expected) =
    let bytes = code + "c3" |> ByteArray.ofHexString
    let brew = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64"))
    let ctx = brew.Builders[0x0UL].Context
    let v =
      ctx.CFG.FindVertexBy(fun v ->
        v.VData.Internals.PPoint = ProgramPoint(0x0UL, 0))
    Assert.AreEqual<bool>(expected, TailCallEvidence.holdsFrame ctx v)
