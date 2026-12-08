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

open System.Text
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd
open B2R2.MiddleEnd
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies

/// Tests the CFG recovery of Mach-O images.
[<TestClass>]
type MachBinaryBrewTests() =
  /// Renames the one import of mach_x64, _write, which its stub at 0x1000004b2
  /// jumps to, both where the chained fixups name it (0x2055) and where the
  /// string table does (0x2114). The new name has to be as long.
  let renameImport (name: string) =
    let bytes = readZippedMach "mach_x64"
    let name = Encoding.ASCII.GetBytes name
    name.CopyTo(bytes, 0x2055)
    name.CopyTo(bytes, 0x2114)
    bytes

  /// Recovers the functions of mach_x64 whose import bears the given name.
  let recoverWithImport name =
    let hdl = BinHandle.LoadFileBytes(renameImport name, ISA "x64")
    BinaryBrew(hdl).Functions

  /// Loads mach_x64_switch, whose source, mach_x64_switch.s, says what each of
  /// its functions is for.
  let loadSwitches () =
    BinHandle.LoadFileBytes(readZippedMach "mach_x64_switch", ISA "x64")

  /// Returns where the indirect jump at the given address goes, in order.
  let jumpTargetsOf (fn: Function) insAddr =
    fn.CFG.Edges
    |> Array.filter (fun e ->
      e.Label = IndirectJmpEdge
      && e.First.VData.Internals.LastInstruction.Address = insAddr)
    |> Array.map (fun e -> e.Second.VData.Internals.BlockAddress)
    |> Array.sort

  [<TestMethod>]
  member _.``A stub to _exit never returns``() =
    (* __exit is what _exit(2) is called in Mach-O, whose C names all take a
       leading underscore; no ELF library names a function so. *)
    let fns = recoverWithImport "__exit"
    Assert.AreEqual<NonReturningStatus>(NoRet, fns[0x1000004b2UL].NoRet)

  [<TestMethod>]
  member _.``A Mach-O image that lists its function starts names them all``() =
    let hdl = loadSwitches ()
    let namesAll = SymbolFunctionIdentification.NamesEveryFunction hdl
    Assert.AreEqual<bool>(true, namesAll)

  [<TestMethod>]
  member _.``A jump to a function before the frame is made is a tail call``() =
    (* _cond_tail jumps to _zero_pad on a condition, which compact unwind
       cannot tell runs before its frame, but _zero_pad starts a function. *)
    let fns = BinaryBrew(loadSwitches ()).Functions
    let blockAddrs =
      fns[0x100000530UL].CFG.Vertices
      |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)
      |> Array.map (fun v -> v.VData.Internals.BlockAddress)
    CollectionAssert.DoesNotContain(blockAddrs, 0x100000330UL)

  [<TestMethod>]
  member _.``A table read on into the next one blames the entry that does``() =
    (* The third entry of _overlap's first table is the first of the second,
       which leads into the move at 0x1000004f8, right before 0x1000004fd,
       where the second entry leads. *)
    let fns = BinaryBrew(loadSwitches ()).Functions
    let targets = jumpTargetsOf fns[0x1000004c0UL] 0x1000004d5UL
    CollectionAssert.AreEqual([| 0x1000004d7UL; 0x1000004f1UL |], targets)

  [<TestMethod>]
  member _.``A table ends before an entry that jumps into the table``() =
    (* The zero padding past the three entries of _zero_pad reads as entries
       of zero, which jump to the table at 0x100000460, whose first bytes,
       eb fe, decode as a jump to itself. *)
    let fns = BinaryBrew(loadSwitches ()).Functions
    let targets = jumpTargetsOf fns[0x100000330UL] 0x100000349UL
    let expected = [| 0x10000034bUL; 0x100000451UL; 0x100000457UL |]
    CollectionAssert.AreEqual(expected, targets)
