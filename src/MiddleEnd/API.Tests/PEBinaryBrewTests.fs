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

  /// Lists the kinds of the edges that leave the block ending at insAddr.
  let edgeKindsFrom (fn: Function) insAddr =
    let v =
      fn.CFG.FindVertexBy(fun v ->
        not v.VData.Internals.IsAbstract
        && v.VData.Internals.LastInstruction.Address = insAddr)
    fn.CFG.GetSuccEdges v |> Array.map _.Label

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
  member _.``A jcc from leaf code to a function is a tail call``() =
    (* An x64 leaf function leaves RSP where its caller put it, so a jne from
       one to the entry of another returns through the other. *)
    let bytes = readZippedPE "pe_x64" |> withCondTailCall
    let fns = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64")).Functions
    let kinds = edgeKindsFrom fns[0x140001680UL] 0x140001682UL
    Assert.AreEqual<bool>(true, Array.contains TailCallEdge kinds)
