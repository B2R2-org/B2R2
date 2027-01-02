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

[<TestClass>]
type RelocatedTargetTests() =
  /// The call of write in main of elf_x86, at 0x8049050, whose operand the
  /// loader relocates here.
  let callsite = 0x8049078UL

  /// Recovers elf_x86 once the given opcode replaces that of the call in main,
  /// and the loader has its operand reach the dynamic symbol of the given
  /// index. The fourth symbol names helper, at 0x80491b0, as a function of the
  /// binary that it exports.
  let recover opcode symbol =
    let bytes = readZippedBinary "elf_x86"
    let patch offset hex = (ByteArray.ofHexString hex).CopyTo(bytes, int offset)
    patch 0x1078 (opcode + "fcffffff")
    patch 0x2ec "79900408" (* the address of the operand *)
    patch 0x2f0 ("02" + symbol + "0000") (* PC32 against the symbol *)
    patch 0x250 ("b0910408" + "08000000" + "12000d00") (* helper, in .text *)
    BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x86")).Functions

  (* A call or a jump whose operand the loader relocates holds no target in the
     file. It goes to the stub of the import if there is one, or right to the
     function if the binary defines it. *)
  [<TestMethod>]
  [<DataRow("e8", "03", 0x8049040UL)>] (* call write *)
  [<DataRow("e9", "03", 0x8049040UL)>] (* jmp write *)
  [<DataRow("e8", "04", 0x80491b0UL)>] (* call helper *)
  [<DataRow("e9", "04", 0x80491b0UL)>] (* jmp helper *)
  member _.``A relocated operand reaches its symbol``(opcode, symbol, callee) =
    let main = (recover opcode symbol)[0x8049050UL]
    Assert.AreEqual(RegularCallee callee, main.Callees[LeafCallSite callsite])

  (* No stub stands for __gmon_start__, so the operand does, amid the code of
     main, which goes on past it. *)
  [<TestMethod>]
  member _.``A relocated operand stands for an import without a stub``() =
    let fns = recover "e8" "02"
    let main, import = fns[0x8049050UL], fns[callsite + 1UL]
    let last =
      main.CFG.Vertices
      |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)
      |> Array.map (fun v -> v.VData.Internals.Range.Max)
      |> Array.max
    Assert.AreEqual(RegularCallee import.EntryPoint,
                    main.Callees[LeafCallSite callsite])
    Assert.AreEqual<string>("__gmon_start__", import.Name)
    Assert.AreEqual<bool>(true, import.IsExternal)
    Assert.AreEqual<Addr>(0x804908eUL, last)
