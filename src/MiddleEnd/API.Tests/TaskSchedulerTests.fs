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

open System.Threading
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.ABI
open B2R2.FrontEnd
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies
open B2R2.MiddleEnd.ControlFlowGraph

/// Tests the order that the scheduler builds functions in. The tests stand in
/// for the only worker, which takes a command only once the scheduler has
/// handled every message, so that the order is the same each time.
[<TestClass>]
type TaskSchedulerTests() =
  /// The most builds that any of the tests takes, which only a recovery that
  /// never ends goes past.
  let maxBuilds = 100

  /// Makes an identification that knows only the entry of the binary up front,
  /// and that finds the given functions and guesses the given ones once the
  /// function there is built.
  let newIdentification found guesses =
    { new IGuessingFunctionIdentifiable with
        member _.GuessMore _ = guesses
      interface IIncrementalFunctionIdentifiable with
        member _.Identify() = [| 0x0UL |]
        member _.IdentifyMore _ = found } :> IIncrementalFunctionIdentifiable

  /// Waits until the scheduler has handled every message: the first reply comes
  /// after those posted so far, and the second one after what the scheduler
  /// has posted to itself while handling them.
  let settle (msgbox: Agent<TaskManagerCommand<_, _>>) =
    for _ in 1 .. 2 do
      msgbox.PostAndReply(fun _ ch -> IsFunctionEntry(0x0UL, ch)) |> ignore

  /// Builds what the scheduler asks for until the recovery ends.
  let rec work (scheduler: TaskScheduler<_, _>) stream msgbox strategy count =
    settle msgbox
    Assert.IsLessThan(maxBuilds, count)
    let token = CancellationToken.None
    match (stream: TaskWorkerCommandStream<_, _>).Receive token with
    | Received(BuildCFG builder) ->
      let result = builder.Build strategy
      scheduler.PostCommand(ReportCFGResult(builder.EntryPoint, result))
      work scheduler stream msgbox strategy (count + 1)
    | NotAvailable ->
      ()

  /// Loads the given code of the given ISA, which starts at address zero.
  let load isa (code: string list) =
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    BinHandle.LoadRawImage(bytes, ISA(isa: string))

  /// Recovers the functions of the given binary from the given entries on. The
  /// given function readies the table of the builders first.
  let recoverFrom ready identification entries hdl =
    let strategy = CFGRecovery<DummyContext, DummyContext>()
    let exnInfo = ExceptionInfo(hdl: BinHandle)
    let table = CFGBuilderTable(hdl, exnInfo, null, strategy)
    ready table
    let stream = TaskWorkerCommandStream<DummyContext, DummyContext>()
    let depMap = FunctionDependenceMap()
    let scheduler =
      TaskScheduler<_, _>(table, strategy, stream, depMap, identification)
    use cts = new CancellationTokenSource()
    let msgbox = scheduler.Start cts.Token
    scheduler.StartRecovery entries
    try work scheduler stream msgbox strategy 0
    finally cts.Cancel()
    table.ToFunctions()

  /// Recovers the functions of the given code of 32-bit ARM, which starts at
  /// address zero with the entry of the binary, returning where they start. The
  /// given function readies the table of the builders first.
  let recoverWith ready found guesses code =
    let identification = Some(newIdentification found guesses)
    recoverFrom ready identification [| 0x0UL |] (load "armv7" code)
    |> Array.map _.EntryPoint

  let recover found guesses code = recoverWith ignore found guesses code

  (* f and g call each other, and f runs on into v, which a guess takes for a
     function while f is yet to be built. The guess waits for the worker behind
     f and g, which are more urgent as each waits for the other, so f must not
     build again before the guess is given up, lest it run into it forever. *)
  [<TestMethod>]
  member _.``A function waits for a guess that it refutes to be given up``() =
    let entries =
      recover [| 0x4UL |] [| 0x24UL |]
        [ "1eff2fe1" (* main: bx lr *)
          "10402de9" (* g: push {r4, lr} *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "10402de9" (* f: push {r4, lr} *)
          "000050e3" (* cmp r0, #0 *)
          "0000000a" (* beq 0x20 *)
          "f8ffffeb" (* bl g *)
          "0100a0e3" (* 0x20: mov r0, #1 *)
          "1080bde8" (* v: pop {r4, pc} *) ]
    CollectionAssert.AreEqual([| 0x0UL; 0x4UL; 0x10UL |], entries)

  (* A guess takes f for a function in Thumb, as a word of data that looks like
     a pointer to one says, which waits for the worker as g turns up a call to
     f from ARM code. The call tells that f starts in ARM, so f builds again in
     ARM once the guess fails, rather than fails along with g. *)
  [<TestMethod>]
  member _.``A call says how the guess that waits for the worker starts``() =
    let readsAsThumb (table: CFGBuilderTable<_, _>) =
      table.NoteEntryMode(0x10UL, ARM32Mode.Thumb)
    let entries =
      recoverWith readsAsThumb [| 0x4UL |] [| 0x10UL |]
        [ "1eff2fe1" (* main: bx lr *)
          "10402de9" (* g: push {r4, lr} *)
          "000000eb" (* bl f *)
          "1080bde8" (* pop {r4, pc} *)
          "1eff2fe1" (* f: bx lr *) ]
    CollectionAssert.AreEqual([| 0x0UL; 0x4UL; 0x10UL |], entries)

  (* The table of f has six entries at first, and the nops between its two cases
     are a gap without code. The table of g starts at the last entry, however,
     so f builds again with five, which all go to the first case, and the gap
     that starts with the nops now holds the other case, too. *)
  [<TestMethod>]
  member _.``A gap without code may hold some as its function starts over``() =
    let hdl =
      load "x64"
        [ "488d1535000000" (* f: lea rdx, [rip + 0x35], the table of f *)
          "486304ba" (* movsxd rax, dword ptr [rdx + rdi*4] *)
          "4801d0" (* add rax, rdx *)
          "ffe0" (* jmp rax *)
          "b801000000" (* 0x10: mov eax, 1 *)
          "c3" (* ret *)
          "660f1f440000" (* nop *)
          "c3" (* 0x1c: ret *)
          "0f1f00" (* nop *)
          "488d1529000000" (* g: lea rdx, [rip + 0x29], the table of g *)
          "486304ba" (* movsxd rax, dword ptr [rdx + rdi*4] *)
          "4801d0" (* add rax, rdx *)
          "ffe0" (* jmp rax *)
          "c3" (* 0x30: ret *)
          "0f1f8000000000" (* nop *)
          "c3" (* 0x38: ret *)
          "0f1f00" (* nop *)
          "d4ffffffd4ffffffd4ffffffd4ffffffd4ffffff" (* 0x3c: the table of f *)
          "e0ffffff" (* 0x50: the table of g *)
          "00000000" ]
    let fns = recoverFrom ignore None [| 0x0UL; 0x20UL; 0x38UL |] hdl
    let f = fns |> Array.find (fun fn -> fn.EntryPoint = 0x0UL)
    let holdsOtherCase (v: IVertex<LowUIRBasicBlock>) =
      let bbl = v.VData.Internals
      not bbl.IsAbstract && bbl.Range.IsIncluding 0x1cUL
    Assert.HasCount(1, f.JumpTables)
    Assert.AreEqual<int>(5, f.JumpTables[0].NumEntries)
    Assert.HasCount(1, Array.filter holdsOtherCase f.CFG.Vertices)

  (* The range check of f admits 33 entries, while its table has two, as when
     the compiler knows that the index takes no other value. The table of g
     lies within what the check admits, right past the second entry, and stays
     a table whichever of f and g builds first. *)
  [<DataRow(0x0UL, 0x20UL)>]
  [<DataRow(0x20UL, 0x0UL)>]
  [<TestMethod>]
  member _.``A loose range check takes no table from others``(first, second) =
    let bytes = readZippedBinary "elf_x64_exec"
    let code =
      [ "81ff20000000" (* f: cmp edi, 0x20 *)
        "7712" (* ja 0x1a *)
        "89ff" (* mov edi, edi *)
        "488d152b000000" (* lea rdx, [rip + 0x2b], the table of f *)
        "486304ba" (* movsxd rax, dword ptr [rdx + rdi*4] *)
        "4801d0" (* add rax, rdx *)
        "ffe0" (* jmp rax *)
        "c3" (* 0x1a: ret *)
        "90" (* nop *)
        "c3" (* 0x1c: ret *)
        "0f1f00" (* nop *)
        "488d151d000000" (* g: lea rdx, [rip + 0x1d], the table of g *)
        "486304ba" (* movsxd rax, dword ptr [rdx + rdi*4] *)
        "4801d0" (* add rax, rdx *)
        "ffe0" (* jmp rax *)
        "c3" (* 0x30: ret *)
        "0f1f00" (* nop *)
        "c3" (* 0x34: ret *)
        "0f1f00" (* nop *)
        "c3" (* 0x38: ret *)
        "0f1f00" (* nop *)
        "deffffffe0ffffff" (* 0x3c: the table of f *)
        "ecfffffff0ffffff" (* 0x44: the table of g *)
        "00000000" ]
    (ByteArray.ofHexString(String.concat "" code)).CopyTo(bytes, 0x1050)
    let hdl = BinHandle.LoadFileBytes(bytes, ISA "x64")
    let entries = Array.map ((+) 0x401050UL) [| first; second; 0x38UL |]
    let tables =
      recoverFrom ignore None entries hdl
      |> Array.collect _.JumpTables
      |> Array.map (fun tbl -> tbl.TableAddress - 0x401050UL, tbl.NumEntries)
      |> Array.sort
    CollectionAssert.AreEqual([| 0x3cUL, 2; 0x44UL, 2 |], tables)

  (* main leaves for g and h, which both jump to f, as the functions of SHA-224
     and SHA-256 in coreutils do: g lies right before f, whose code would lie
     within the range of g if h did not jump there. f is a function whichever
     of g and h builds first, as main reaches them in either order. *)
  [<DataRow("010000ea", "060000ea")>]
  [<DataRow("070000ea", "000000ea")>]
  [<TestMethod>]
  member _.``Jumps show a function whichever builds first``(jump, otherJump) =
    let hdl =
      load "armv7"
        [ "000050e3" (* main: cmp r0, #0 *)
          "0000000a" (* beq 0xc *)
          jump (* b g, or b h *)
          otherJump (* 0xc: b h, or b g *)
          "1eff2fe1" (* 0x10: bx lr *)
          "00109fe5" (* g: ldr r1, [pc, #0] *)
          "000000ea" (* b f *)
          "34120000" (* .word 0x1234 *)
          "10402de9" (* f: push {r4, lr} *)
          "0100a0e3" (* mov r0, #1 *)
          "1080bde8" (* pop {r4, pc} *)
          "0210a0e3" (* h: mov r1, #2 *)
          "faffffea" (* b f *)
          "1eff2fe1" (* 0x34: bx lr *) ]
    let entries =
      recoverFrom ignore None [| 0x0UL; 0x10UL; 0x34UL |] hdl
      |> Array.map _.EntryPoint
    let expected = [| 0x0UL; 0x10UL; 0x14UL; 0x20UL; 0x2cUL; 0x34UL |]
    CollectionAssert.AreEqual(expected, entries)

  (* f jumps through its table from two places. The recovery reads the jump at
     0x27 first, as the way to the one at 0x17 waits for h to return, but the
     table names the lower one as its own whichever comes first. *)
  [<TestMethod>]
  member _.``The lowest jump leads the table that others share``() =
    let hdl =
      load "x64"
        [ "85f6" (* f: test esi, esi *)
          "7415" (* je 0x19 *)
          "e827000000" (* call h *)
          "488d1524000000" (* lea rdx, [rip + 0x24], the table *)
          "486304ba" (* movsxd rax, dword ptr [rdx + rdi*4] *)
          "4801d0" (* add rax, rdx *)
          "ffe0" (* 0x17: jmp rax *)
          "488d1514000000" (* 0x19: lea rdx, [rip + 0x14], the table *)
          "486304ba" (* movsxd rax, dword ptr [rdx + rdi*4] *)
          "4801d0" (* add rax, rdx *)
          "ffe0" (* 0x27: jmp rax *)
          "c3" (* 0x29: ret *)
          "c3" (* 0x2a: ret *)
          "9090909090" (* nop *)
          "c3" (* h: ret *)
          "0f1f00" (* nop *)
          "f5fffffff6ffffff" (* 0x34: the table *)
          "00000000" ]
    let fns = recoverFrom ignore None [| 0x0UL; 0x30UL |] hdl
    let f = fns |> Array.find (fun fn -> fn.EntryPoint = 0x0UL)
    Assert.HasCount(1, f.JumpTables)
    let table = f.JumpTables[0]
    Assert.AreEqual<Addr>(0x17UL, table.InsAddr)
    Assert.AreEqual<Addr list>([ 0x27UL ], table.WaitingInstructions)

  (* f dies on a null pointer before it jumps through its table, one case of
     which calls g, which calls f back. The recovery takes g to return nowhere
     at first, to get out of the cycle, so nothing seems to lead to the code
     past the call by then. If f took it for a gap, f would return there, as
     far as f knows, whether its argument is null or not. *)
  [<TestMethod>]
  member _.``No gap is sought until every callee is built``() =
    let hdl =
      load "x64"
        [ "c3" (* ret *)
          "0f1f8000000000" (* nop *)
          "4885ff" (* 0x8: f: test rdi, rdi *)
          "7505" (* jne 0x12 *)
          "e846000000" (* call die *)
          "488d1533000000" (* 0x12: lea rdx, [rip + 0x33], the table *)
          "486304b2" (* movsxd rax, dword ptr [rdx + rsi*4] *)
          "4801d0" (* add rax, rdx *)
          "ffe0" (* jmp rax *)
          "e805000000" (* 0x22: call g *)
          "c3" (* ret *)
          "c3" (* 0x28: ret *)
          "0f1f00" (* nop *)
          "e8d7ffffff" (* 0x2c: g: call f *)
          "c3" (* ret *)
          String.replicate 26 "90"
          "dcffffffd6ffffff" (* 0x4c: the table *)
          "00000000"
          "0f0b" (* 0x58: die: ud2 *) ]
    let fns = recoverFrom ignore None [| 0x0UL; 0x8UL; 0x2cUL; 0x58UL |] hdl
    let f = fns |> Array.find (fun fn -> fn.EntryPoint = 0x8UL)
    let rdi = ArgLocation.Reg(Intel.Register.toRegID Intel.Register.RDI)
    let expected = ConditionalNoRet [ rdi, OnZero ]
    Assert.AreEqual<NonReturningStatus>(expected, f.NoRet)

  (* f calls g, which calls f back, so the recovery takes f to return nowhere
     at first, to get out of the cycle. Once it turns out that both return, f
     builds again, and now goes on to call h, which calls f back as well. By
     then the recovery takes f to return, without knowing yet that f pops eight
     bytes as it does, so h has to learn that once f is built. *)
  [<TestMethod>]
  member _.``Callers learn how many bytes a function pops``() =
    let hdl =
      load "x64"
        [ "c3" (* ret *)
          "0f1f00" (* nop *)
          "8b06" (* 0x4: f: mov eax, dword ptr [rsi] *)
          "85c0" (* test eax, eax *)
          "740a" (* je 0x14 *)
          "e819000000" (* call g *)
          "e81c000000" (* call h *)
          "488d1529000000" (* 0x14: lea rdx, [rip + 0x29], the table of f *)
          "486304ba" (* movsxd rax, dword ptr [rdx + rdi*4] *)
          "4801d0" (* add rax, rdx *)
          "ffe0" (* jmp rax *)
          "c20800" (* 0x24: ret 8 *)
          "90" (* nop *)
          "e8d7ffffff" (* 0x28: g: call f *)
          "c20800" (* ret 8 *)
          "8b06" (* 0x30: h: mov eax, dword ptr [rsi] *)
          "85c0" (* test eax, eax *)
          "7405" (* je 0x3b *)
          "e8c9ffffff" (* call f *)
          "c20800" (* 0x3b: ret 8 *)
          "6690" (* nop *)
          "c3" (* 0x40: ret *)
          "0f1f00" (* nop *)
          "e0ffffff" (* 0x44: the table of f *)
          "00000000" ]
    let fns = recoverFrom ignore None [| 0x0UL; 0x4UL; 0x40UL |] hdl
    let tryGetPops (v: IVertex<LowUIRBasicBlock>) =
      let bbl = v.VData.Internals
      if bbl.IsAbstract then Some bbl.AbstractContent.UnwindingBytes else None
    let pops = fns |> Array.collect (_.CFG.Vertices >> Array.choose tryGetPops)
    CollectionAssert.AreEqual([| 8; 8; 8; 8 |], pops)

  (* The first jump of f does not run if the lowest byte of the argument is
     zero, which keeps its index from being 241, but lets it be larger. That is
     no range check, so the second table, which starts right past the two
     entries of the first one, is a table of its own. The section goes on past
     as many entries, as the first table might. *)
  [<TestMethod>]
  member _.``A comparison with one value bounds no table``() =
    let bytes = readZippedBinary "elf_x64_exec"
    let code =
      [ "85f6" (* f: test esi, esi *)
        "741e" (* je 0x22 *)
        "400fb6c7" (* movzx eax, dil *)
        "84c0" (* test al, al *)
        "7429" (* je 0x35 *)
        "83e80f" (* sub eax, 0xf *)
        "0fb6c0" (* movzx eax, al *)
        "488d1527000000" (* lea rdx, [rip + 0x27], the first table *)
        "48630482" (* movsxd rax, dword ptr [rdx + rax*4] *)
        "4801d0" (* add rax, rdx *)
        "ffe0" (* jmp rax *)
        "0fb602" (* 0x22: movzx eax, byte ptr [rdx] *)
        "488d151c000000" (* lea rdx, [rip + 0x1c], the second table *)
        "48630482" (* movsxd rax, dword ptr [rdx + rax*4] *)
        "4801d0" (* add rax, rdx *)
        "ffe0" (* jmp rax *)
        "c3" (* 0x35: ret *)
        "c3" (* 0x36: ret *)
        "c3" (* 0x37: ret *)
        "c3" (* 0x38: ret *)
        "0f1f00" (* nop *)
        "c3" (* 0x3c: ret *)
        "0f1f00" (* nop *)
        "f5fffffff6ffffff" (* 0x40: the first table *)
        "effffffff0ffffff" (* 0x48: the second table *)
        "00000000" ]
    (ByteArray.ofHexString(String.concat "" code)).CopyTo(bytes, 0x1050)
    let sectionSize = 0x3a80 (* in the header of .text *)
    bytes[sectionSize + 1] <- 0x8uy
    let hdl = BinHandle.LoadFileBytes(bytes, ISA "x64")
    let tables =
      recoverFrom ignore None [| 0x401050UL; 0x40108cUL |] hdl
      |> Array.collect _.JumpTables
      |> Array.map (fun tbl -> tbl.TableAddress - 0x401050UL, tbl.NumEntries)
      |> Array.sort
    CollectionAssert.AreEqual([| 0x40UL, 2; 0x48UL, 2 |], tables)

  (* The code of f folds the smallest index, two, into the address of its table
     and checks no range, as the compiler knows that the index takes no smaller
     value, so the address lies within the table of g. The table of f starts
     with the first entry past there that leads into f, and g keeps its own,
     whichever of them builds first. *)
  [<DataRow(0x0UL, 0x1cUL)>]
  [<DataRow(0x1cUL, 0x0UL)>]
  [<TestMethod>]
  member _.``A folded table starts at its first case``(first, second) =
    let bytes = readZippedBinary "elf_x64_exec"
    let code =
      [ "83ff02" (* g: cmp edi, 2 *)
        "7714" (* ja 0x19 *)
        "89ff" (* mov edi, edi *)
        "488d1526000000" (* lea rdx, [rip + 0x26], the table of g *)
        "486304ba" (* movsxd rax, dword ptr [rdx + rdi*4] *)
        "4801d0" (* add rax, rdx *)
        "ffe0" (* jmp rax *)
        "c3" (* 0x17: ret *)
        "c3" (* 0x18: ret *)
        "c3" (* 0x19: ret *)
        "6690" (* nop *)
        "488d1511000000" (* 0x1c: f: lea rdx, [rip + 0x11], the table of g *)
        "486344ba04" (* movsxd rax, dword ptr [rdx + rdi*4 + 4] *)
        "4801d0" (* add rax, rdx *)
        "ffe0" (* jmp rax *)
        "c3" (* 0x2d: ret *)
        "c3" (* 0x2e: ret *)
        "90" (* nop *)
        "c3" (* 0x30: ret *)
        "0f1f00" (* nop *)
        "e3ffffffe4ffffffe5ffffff" (* 0x34: the table of g *)
        "f9fffffffaffffff" (* 0x40: the table of f *)
        "00000000" ]
    (ByteArray.ofHexString(String.concat "" code)).CopyTo(bytes, 0x1050)
    let hdl = BinHandle.LoadFileBytes(bytes, ISA "x64")
    let entries = Array.map ((+) 0x401050UL) [| first; second; 0x30UL |]
    let tables =
      recoverFrom ignore None entries hdl
      |> Array.collect _.JumpTables
      |> Array.map (fun tbl -> tbl.TableAddress - 0x401050UL, tbl.NumEntries)
      |> Array.sort
    CollectionAssert.AreEqual([| 0x34UL, 3; 0x40UL, 2 |], tables)

  (* The code of f folds the smallest index, four, into the address that it
     reads its table at, sixteen bytes before the table that its entries count
     from, so the address lies in what is laid out before the table: a string,
     an entry that leads to h, the function past f, and one that leads amid h.
     The table of f starts at its first case all the same, whether f checks no
     range or checks only that the index is not too large. *)
  [<DataRow("9090909090")>] (* nop *)
  [<DataRow("83ff057711")>] (* cmp edi, 5; ja 0x16 *)
  [<TestMethod>]
  member _.``A folded table starts past other data``(check) =
    let bytes = readZippedBinary "elf_x64_exec"
    let code =
      [ check (* f: *)
        "488d1524000000" (* lea rdx, [rip + 0x24], the table of f *)
        "486344baf0" (* movsxd rax, dword ptr [rdx + rdi*4 - 16] *)
        "4801d0" (* add rax, rdx *)
        "ffe0" (* jmp rax *)
        "c3" (* 0x16: ret *)
        "c3" (* 0x17: ret *)
        "31c0" (* 0x18: h: xor eax, eax *)
        "c3" (* 0x1a: ret *)
        "0f1f4000" (* nop *)
        "90" (* nop *)
        "666f6c6465642100" (* 0x20: "folded!" *)
        "e8ffffff" (* 0x28: h *)
        "eaffffff" (* 0x2c: 0x1a, amid h *)
        "e6ffffffe7ffffff" (* 0x30: the table of f *)
        "00000000" ]
    (ByteArray.ofHexString(String.concat "" code)).CopyTo(bytes, 0x1050)
    let hdl = BinHandle.LoadFileBytes(bytes, ISA "x64")
    let tables =
      recoverFrom ignore None [| 0x401050UL; 0x401068UL |] hdl
      |> Array.collect _.JumpTables
      |> Array.map (fun tbl -> tbl.TableAddress - 0x401050UL, tbl.NumEntries)
    CollectionAssert.AreEqual([| 0x30UL, 2 |], tables)

  (* The code of f switches twice. The second switch folds its smallest index,
     one, into the address of its table, and checks no range, so the address
     lies within the first table. GCC lays out the two tables in the order of
     their jumps, so the second one starts right where the first one ends, as
     the range check of the first one tells. *)
  [<TestMethod>]
  member _.``A folded table starts where that of the last jump ends``() =
    let bytes = readZippedBinary "elf_x64_exec"
    let code =
      [ "83ff02" (* f: cmp edi, 2 *)
        "7714" (* ja 0x19 *)
        "89ff" (* mov edi, edi *)
        "488d1526000000" (* lea rdx, [rip + 0x26], the first table *)
        "486304ba" (* movsxd rax, dword ptr [rdx + rdi*4] *)
        "4801d0" (* add rax, rdx *)
        "ffe0" (* jmp rax *)
        "c3" (* 0x17: ret *)
        "c3" (* 0x18: ret *)
        "488d1518000000" (* 0x19: lea rdx, [rip + 0x18], 0x38 *)
        "486304b2" (* movsxd rax, dword ptr [rdx + rsi*4] *)
        "4801d0" (* add rax, rdx *)
        "ffe0" (* jmp rax *)
        "c3" (* 0x29: ret *)
        "c3" (* 0x2a: ret *)
        "0f1f440000" (* nop *)
        "0f1f00" (* 0x30: nop *)
        "90" (* nop *)
        "e3ffffffe4ffffffe5ffffff" (* 0x34: the first table *)
        "f1fffffff2ffffff" (* 0x40: the second table, counted from 0x38 *)
        "00000000" ]
    (ByteArray.ofHexString(String.concat "" code)).CopyTo(bytes, 0x1050)
    let hdl = BinHandle.LoadFileBytes(bytes, ISA "x64")
    let tables =
      recoverFrom ignore None [| 0x401050UL |] hdl
      |> Array.collect _.JumpTables
      |> Array.map (fun tbl -> tbl.TableAddress - 0x401050UL, tbl.NumEntries)
      |> Array.sort
    CollectionAssert.AreEqual([| 0x34UL, 3; 0x40UL, 2 |], tables)

  (* f jumps through a table of functions, whose first two slots hold null, and
     code of f happens to follow in the third. The slots hold addresses, so they
     do not tell that the table starts past them, as they would for a switch. *)
  [<TestMethod>]
  member _.``A table of functions that starts with null is left alone``() =
    let bytes = readZippedBinary "elf_x64_exec"
    let code =
      [ "ff24fd60104000" (* f: jmp qword ptr [rdi*8 + 0x401060] *)
        "c3" (* 0x7: ret *)
        "0f1f840000000000" (* nop *)
        "0000000000000000" (* 0x10: null *)
        "0000000000000000" (* 0x18: null *)
        "5710400000000000" (* 0x20: 0x401057, the ret *)
        "0000000000000000" ]
    (ByteArray.ofHexString(String.concat "" code)).CopyTo(bytes, 0x1050)
    let hdl = BinHandle.LoadFileBytes(bytes, ISA "x64")
    let tables =
      recoverFrom ignore None [| 0x401050UL |] hdl
      |> Array.collect _.JumpTables
    Assert.AreEqual<int>(0, tables.Length)

  (* The code of f switches three times, and the first and the last switch fold
     their smallest index into where they read their tables, a string before all
     three. Only the range check of the second switch tells where the last table
     starts, whichever of the two the recovery comes to first. *)
  [<DataRow("741f7f0c")>] (* je 0x2a, the last switch; jg 0x19 *)
  [<DataRow("740e7f1d")>] (* je 0x19, the second switch; jg 0x2a *)
  [<TestMethod>]
  member _.``A folded table waits for the tables before it``(branches) =
    let bytes = readZippedBinary "elf_x64_exec"
    let code =
      [ "488d1551000000" (* f: lea rdx, [rip + 0x51], 0x58 *)
        "85f6" (* test esi, esi *)
        branches
        "486344bae0" (* 0xd: movsxd rax, dword ptr [rdx + rdi*4 - 32] *)
        "4801d0" (* add rax, rdx *)
        "ffe0" (* jmp rax *)
        "c3c3" (* 0x17: ret; ret *)
        "83ff01" (* 0x19: cmp edi, 1 *)
        "7718" (* ja 0x36 *)
        "486344baf0" (* movsxd rax, dword ptr [rdx + rdi*4 - 16] *)
        "4801d0" (* add rax, rdx *)
        "ffe0" (* jmp rax *)
        "c3c3" (* 0x28: ret; ret *)
        "486344bae0" (* 0x2a: movsxd rax, dword ptr [rdx + rdi*4 - 32] *)
        "4801d0" (* add rax, rdx *)
        "ffe0" (* jmp rax *)
        "c3c3" (* 0x34: ret; ret *)
        "c3" (* 0x36: ret *)
        "90" (* nop *)
        "666f6c6465642100" (* 0x38: "folded!" *)
        "bfffffffc0ffffff" (* 0x40: the first table, counted from 0x58 *)
        "d0ffffffd1ffffff" (* 0x48: the second table *)
        "dcffffffddffffff" (* 0x50: the last table *)
        "7f7f7f7f" ] (* 0x58 *)
    (ByteArray.ofHexString(String.concat "" code)).CopyTo(bytes, 0x1050)
    let hdl = BinHandle.LoadFileBytes(bytes, ISA "x64")
    let tables =
      recoverFrom ignore None [| 0x401050UL |] hdl
      |> Array.collect _.JumpTables
      |> Array.map (fun tbl -> tbl.TableAddress - 0x401050UL, tbl.NumEntries)
      |> Array.sort
    CollectionAssert.AreEqual([| 0x40UL, 2; 0x48UL, 2; 0x50UL, 2 |], tables)

  (* f folds the smallest index, four, into the address of a table whose
     entries are addresses of their own, so the address lies within a string
     before the table. f jumps with its frame still up, so the jump is no call
     of a function as its tail, and the table is no table of functions, which
     may hold what is no code: it starts at the first case. Without a frame,
     nothing tells the jump from such a call. *)
  [<DataRow("53", "5b", 2)>] (* push rbx; pop rbx *)
  [<DataRow("90", "90", 0)>] (* nop; nop *)
  [<TestMethod>]
  member _.``A frame tells a switch from a tail call``(enter, leave, count) =
    let bytes = readZippedBinary "elf_x64_exec"
    let code =
      [ enter (* f: *)
        "ff24fd60104000" (* jmp qword ptr [rdi*8 + 0x401060], the string *)
        leave + "c3" (* 0x8: ret *)
        leave + "c3" (* 0xa: ret *)
        "0f1f4000" (* nop *)
        "666f6c64656420696e746f2061646472" (* 0x10: "folded into addr" *)
        "65737365732100000000000000000000" (* 0x20: "esses!" *)
        "58104000000000005a10400000000000" (* 0x30: the table of f *)
        "0000000000000000" ]
    (ByteArray.ofHexString(String.concat "" code)).CopyTo(bytes, 0x1050)
    let hdl = BinHandle.LoadFileBytes(bytes, ISA "x64")
    let tables =
      recoverFrom ignore None [| 0x401050UL |] hdl
      |> Array.collect _.JumpTables
      |> Array.map (fun tbl -> tbl.TableAddress - 0x401050UL, tbl.NumEntries)
    let expected = if count = 0 then [||] else [| 0x30UL, count |]
    CollectionAssert.AreEqual(expected, tables)

  (* f and g jump through a table of functions that holds g itself. g finds its
     own entry there, which ends the table no more than those of the others do,
     neither for g nor for f, whichever of them builds first. *)
  [<DataRow(0x0UL, 0x8UL)>]
  [<DataRow(0x8UL, 0x0UL)>]
  [<TestMethod>]
  member _.``A table of functions may hold one that uses it``(first, second) =
    let bytes = readZippedBinary "elf_x64_exec"
    let code =
      [ "ff24fd68104000" (* f: jmp qword ptr [rdi*8 + 0x401068] *)
        "90" (* nop *)
        "ff24fd68104000" (* 0x8: g: jmp qword ptr [rdi*8 + 0x401068] *)
        "90" (* nop *)
        "c3" (* 0x10: ret *)
        "0f1f00" (* nop *)
        "c3" (* 0x14: ret *)
        "0f1f00" (* nop *)
        "601040000000000058104000000000006410400000000000" (* 0x18: the table *)
        "0000000000000000" ]
    (ByteArray.ofHexString(String.concat "" code)).CopyTo(bytes, 0x1050)
    let hdl = BinHandle.LoadFileBytes(bytes, ISA "x64")
    let entries = Array.map ((+) 0x401050UL) [| first; second; 0x10UL; 0x14UL |]
    let counts =
      recoverFrom ignore None entries hdl
      |> Array.collect _.JumpTables
      |> Array.map _.NumEntries
    CollectionAssert.AreEqual([| 3; 3 |], counts)

  (* f jumps through its table from two places, each past a call. The recovery
     reads the jump past the callee that is done by then first, which may be the
     other one once the table of g cuts that of f short and f builds again, when
     both callees are done. Both jumps have their cases all the same. *)
  [<DataRow(0x38UL, 0x3cUL)>]
  [<DataRow(0x3cUL, 0x38UL)>]
  [<TestMethod>]
  member _.``Jumps share a table in whichever order they come``(first, second) =
    let hdl =
      load "x64"
        [ "85f6" (* f: test esi, esi *)
          "741a" (* je 0x1e *)
          "e82f000000" (* call 0x38 *)
          "488d1548000000" (* lea rdx, [rip + 0x48], the table of f *)
          "486304ba" (* movsxd rax, dword ptr [rdx + rdi*4] *)
          "4801d0" (* add rax, rdx *)
          "ffe0" (* 0x17: jmp rax *)
          "9090909090" (* nop *)
          "e819000000" (* 0x1e: call 0x3c *)
          "488d152e000000" (* lea rdx, [rip + 0x2e], the table of f *)
          "486304ba" (* movsxd rax, dword ptr [rdx + rdi*4] *)
          "4801d0" (* add rax, rdx *)
          "ffe0" (* 0x31: jmp rax *)
          "c3" (* 0x33: ret *)
          "c3" (* 0x34: ret *)
          "0f1f00" (* nop *)
          "c3" (* 0x38: ret *)
          "0f1f00" (* nop *)
          "c3" (* 0x3c: ret *)
          "0f1f00" (* nop *)
          "488d1531000000" (* 0x40: g: lea rdx, [rip + 0x31], the table of g *)
          "486304ba" (* movsxd rax, dword ptr [rdx + rdi*4] *)
          "4801d0" (* add rax, rdx *)
          "ffe0" (* jmp rax *)
          "0f1f00" (* nop *)
          "c3" (* 0x53: ret *)
          "c3" (* 0x54: ret *)
          "0f1f00" (* nop *)
          "dbffffffdcffffff" (* 0x58: the table of f *)
          String.replicate 6 "dbffffff"
          "dbffffff" (* 0x78: the table of g *)
          "00000000" ]
    let entries = [| first; 0x0UL; second; 0x40UL; 0x54UL |]
    let fns = recoverFrom ignore None entries hdl
    let f = fns |> Array.find (fun fn -> fn.EntryPoint = 0x0UL)
    let countCases jump =
      f.CFG.Edges
      |> Array.filter (fun e ->
        e.Label = IndirectJmpEdge
        && e.First.VData.Internals.LastInstruction.Address = jump)
      |> Array.length
    let counts = Array.map countCases [| 0x17UL; 0x31UL |]
    CollectionAssert.AreEqual([| 2; 2 |], counts)
