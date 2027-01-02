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

open System
open System.Collections.Concurrent
open System.IO
open System.Runtime.CompilerServices
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.ABI
open B2R2.FrontEnd
open B2R2.MiddleEnd
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies
open B2R2.MiddleEnd.DataFlow

[<TestClass>]
type BinaryBrewTests() =
  let recoverFunctions name =
    let bytes = readZippedBinary name
    BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64")).Functions

  /// Recovers the functions of the given zipped binary with the given strategy.
  let recoverFunctionsWith name strategy =
    let hdl = BinHandle.LoadFileBytes(readZippedBinary name, ISA "x64")
    BinaryBrew(hdl, ExceptionInfo hdl, strategy).Functions

  /// Recovers the functions of the given zipped binary, taking the given
  /// addresses for function entries besides those the default identification
  /// finds.
  let recoverFunctionsAlsoAt name (entries: Addr[]) =
    let hdl = BinHandle.LoadFileBytes(readZippedBinary name, ISA "x64")
    let found =
      FunctionIdentification(hdl, ExceptionInfo hdl) :> IFunctionIdentifiable
    let funcId =
      { new IFunctionIdentifiable with
          member _.Identify() = Array.append (found.Identify()) entries }
    BinaryBrew(hdl, funcId, CFGRecovery()).Functions

  /// Collects the blocks that the indirect branch of the given jump table
  /// reaches through the table, in address order. Through a table of
  /// functions, those are the functions it tail-calls.
  let jumpTargets (fn: Function) (jmptbl: JmpTableInfo) =
    let jmp =
      fn.CFG.FindVertexBy(fun v ->
        not v.VData.Internals.IsAbstract
        && v.VData.Internals.LastInstruction.Address = jmptbl.InsAddr)
    let edgeKind =
      if jmptbl.IsFunctionPointerTable then TailCallEdge else IndirectJmpEdge
    fn.CFG.GetSuccEdges jmp
    |> Array.filter (fun e -> e.Label = edgeKind)
    |> Array.map (fun e -> e.Second.VData.Internals.BlockAddress)
    |> Array.sort
    |> Array.toList

  /// Lists the jump tables of the given function in the order of their
  /// indirect branches, each with its address, its size, and its targets.
  let jumpTablesOf (fn: Function) =
    fn.JumpTables
    |> Array.sortBy (fun jmptbl -> jmptbl.InsAddr)
    |> Array.map (fun jmptbl ->
      jmptbl.TableAddress, jmptbl.NumEntries, jumpTargets fn jmptbl)
    |> Array.toList

  /// Lists the addresses of the given number of cases that follow one another
  /// from start, each taking the given number of bytes.
  let casesFrom (start: Addr) size count =
    [ for i in 0 .. count - 1 -> start + uint64 (size * i) ]

  /// Recovers pick in elf_x64_jmptbl rewritten, as MSVC lays code, to keep the
  /// table of its switch in the code right after its cases, past a nop that
  /// aligns it, with the given six bytes for its second case and the given
  /// four bytes past the table, up to next.
  let pickWithTable secondCase tail =
    let bytes = readZippedBinary "elf_x64_jmptbl"
    let code =
      [ "83ff02" (* 0x00: cmp edi,2 *)
        "7721" (* ja 0x26 *)
        "89f8" (* mov eax,edi *)
        "488d0d49ffffff" (* lea rcx,[rip-0xb7], 0x201257 *)
        "8b8481d9000000" (* mov eax,[rcx+rax*4+0xd9] *)
        "4801c8" (* add rax,rcx *)
        "ffe0" (* jmp rax *)
        "b80a000000c3" (* 0x1a: mov eax,10; ret *)
        secondCase (* 0x20 *)
        "b80c000000c3" (* 0x26: mov eax,12; ret *)
        "0f1f4000" (* 0x2c: nop dword [rax] *)
        "c3000000c9000000cf000000" (* 0x30: the cases less 0x201257 *)
        tail ] (* 0x3c *)
    (ByteArray.ofHexString(String.concat "" code)).CopyTo(bytes, 0x300)
    let fns = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64")).Functions
    fns[0x201300UL]

  /// Lists the blocks of pick in elf_x64_jmptbl rewritten as pickWithTable
  /// does.
  let blocksOfPickWithTable secondCase tail =
    (pickWithTable secondCase tail).CFG.Vertices
    |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)
    |> Array.map (fun v -> v.VData.Internals.BlockAddress)
    |> Array.sort
    |> Array.toList

  /// Tells what the given function makes of the callee of its call at
  /// callAddr: whether the callee returns, how many bytes it pops on return,
  /// and whether the call returns to the code after it.
  let summarizeCall (fn: Function) callAddr =
    let callee =
      fn.CFG.FindVertexBy(fun v ->
        v.VData.Internals.IsAbstract
        && v.VData.Internals.PPoint.CallSite = Some(LeafCallSite callAddr))
    let summary = callee.VData.Internals.AbstractContent
    let returns =
      fn.CFG.GetSuccEdges callee |> Array.exists (fun e -> e.Label = RetEdge)
    summary.ReturningStatus, summary.UnwindingBytes, returns

  /// Lists the kinds of the edges that leave the block of the given function
  /// that ends at insAddr, in the order they are declared.
  let edgesFrom (fn: Function) insAddr =
    let v =
      fn.CFG.FindVertexBy(fun v ->
        not v.VData.Internals.IsAbstract
        && v.VData.Internals.LastInstruction.Address = insAddr)
    fn.CFG.GetSuccEdges v
    |> Array.map (fun e -> e.Label)
    |> Array.sort
    |> Array.toList

  /// Brews the given Intel binary with the identification of Intel code that
  /// frames leave uncovered.
  let brewUncovered (hdl: BinHandle) =
    let funcId =
      IntelFunctionIdentification(hdl, ExceptionInfo hdl)
      :> IFunctionIdentifiable
    BinaryBrew(hdl, funcId, CFGRecovery()).Functions

  /// Brews the given code of the given Intel ISA as brewUncovered does.
  let brewIntelUncovered (isa: string) (code: byte[]) =
    brewUncovered (BinHandle.LoadRawImage(code, ISA isa))

  /// Brews the given 32-bit x86 code with the identification of Intel code
  /// that frames leave uncovered.
  let brewX86Uncovered code = brewIntelUncovered "x86" code

  /// Brews x64 code whose first function, at zero, calls the one at 0x30 and
  /// ends at 0x10 with the given instruction of five bytes, such as a call to
  /// the function at 0x40, which never returns, right before the given code.
  /// Nops pad the rest.
  let brewPastCode last next =
    let pad size (hex: string) =
      hex + String.replicate (size - hex.Length / 2) "90"
    let first = "e82b000000" + "660f1f440000" + last
    first + pad 0x20 next + pad 0x10 "c3" + "0f0b"
    |> ByteArray.ofHexString
    |> brewIntelUncovered "x64"

  /// Checks if a function starts at the given x64 code, which brewPastCode
  /// lays right past a call that never returns.
  let startsPastCall next =
    Seq.contains 0x10UL (brewPastCode "e830000000" next).Addresses

  /// Brews the given 32-bit x86 code as brewX86Uncovered does, each piece of
  /// it padded with nops to sixteen bytes, and lists where functions start.
  let findStartsOnX86 (pieces: string list) =
    let pad (hex: string) = hex + String.replicate (0x10 - hex.Length / 2) "90"
    let code = pieces |> List.map pad |> String.concat ""
    Seq.toList (brewX86Uncovered (ByteArray.ofHexString code)).Addresses

  /// Checks if a function starts at the given 32-bit x86 code at 0x10. The
  /// function before it calls the one at 0x20, mov ebx, [esp]; ret, and the
  /// one at 0x30, ret, and nops pad the rest.
  let startsOnX86 code =
    let pad (hex: string) =
      hex + String.replicate (0x10 - hex.Length / 2) "90"
    let bytes = pad "e81b000000e826000000c3" + pad code + pad "8b1c24c3" + "c3"
    let fns = brewX86Uncovered (ByteArray.ofHexString bytes)
    Seq.contains 0x10UL fns.Addresses

  /// Brews the given 32-bit x86 code at address zero, which calls the given
  /// helper laid at 0x20, past int3 padding.
  let brewX86WithHelper (code: byte[]) (helper: byte[]) =
    let pad = Array.create (0x20 - code.Length) 0xccuy
    let image = Array.concat [ code; pad; helper ]
    BinaryBrew(BinHandle.LoadRawImage(image, ISA "x86")).Functions

  /// _chkstk of MSVC, which moves the stack pointer down by EAX, touching
  /// each page on the way, and returns with the stack pointer there.
  let chkstk =
    [ "518d4c24042bc81bc0f7d023c88bc42500f0ffff"
      "3bc8720a8bc159948b00890424c32d0010000085"
      "00ebe9" ]
    |> String.concat ""
    |> ByteArray.ofHexString

  /// __SEH_prolog4 of MSVC, which sets up the frame of its caller, as large as
  /// the caller passes on the stack, and returns with the stack pointer below.
  let sehProlog4 =
    [ "68253b420064ff35000000008b442410896c2410"
      "8d6c24102be0535657a1c0e143003145fc33c550"
      "8965e8ff75f88b45fcc745fcfeffffff8945f88d"
      "45f064a300000000c3" ]
    |> String.concat ""
    |> ByteArray.ofHexString

  /// Finds the registers that the summary of the callee of the call at
  /// callAddr defines.
  let definedByCallee (fn: Function) callAddr =
    let callee =
      fn.CFG.FindVertexBy(fun v ->
        v.VData.Internals.IsAbstract
        && v.VData.Internals.PPoint.CallSite = Some(LeafCallSite callAddr))
    callee.VData.Internals.AbstractContent.Rundown
    |> Array.choose (fun stmt ->
      match stmt with
      | BinIR.LowUIR.Put(Dst = BinIR.LowUIR.Var(Name = name)) -> Some name
      | _ -> None)
    |> Set.ofArray

  /// Judges whether the given code returns, laid at 0x20 and called from
  /// address zero of an image for the given ISA.
  let judgeCallee isa hex =
    let code = ByteArray.ofHexString "e81b000000c3" (* call 0x20; ret *)
    let pad = Array.create (0x20 - code.Length) 0xccuy
    let callee = hex |> String.concat "" |> ByteArray.ofHexString
    let image = Array.concat [ code; pad; callee ]
    let fns = BinaryBrew(BinHandle.LoadRawImage(image, isa)).Functions
    fns[0x20UL].NoRet

  /// Makes the status of an x86 function that does not return when its
  /// argument at the given offset on the stack is what the given condition
  /// tells.
  let condNoRetOnStackIf condition offset =
    let loc = ArgLocation.Stack { FirstOffset = offset; SlotSize = 4 }
    ConditionalNoRet [ loc, condition ]

  /// Makes the status of an x86 function that does not return when its
  /// argument at the given offset on the stack is non-zero.
  let condNoRetOnStack offset = condNoRetOnStackIf OnNonZero offset

  /// Recovers padded of elf_x86_indcall with its indirect call, and the
  /// padding past the call, replaced by the given code, and returns a function
  /// that tells where the stack pointer points at an address of padded.
  let trackStackPointerInPadded (hex: string) =
    let bytes = readZippedBinary "elf_x86_indcall"
    let code = ByteArray.ofHexString hex
    (Array.create 12 0x90uy).CopyTo(bytes, 0x214)
    code.CopyTo(bytes, 0x214)
    let hdl = BinHandle.LoadFileBytes(bytes, ISA "x86")
    let entry = 0x401206UL
    let cfg = BinaryBrew(hdl).Functions[entry].CFG
    let cp = ConstantPropagation(hdl, cfg.Vertices, entryPoint = entry)
    (cp :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
    let esp = Intel.Register.toRegID Intel.Register.ESP
    let reg = hdl.RegisterFactory.GetRegVar esp
    fun addr -> cp.State.EvaluateAddressExpr(ProgramPoint(addr, 1), reg)

  /// Recovers elf_x86_indcall once last ends in a call to popped, right before
  /// _start, and its FDE covers the given number of its six bytes, and returns
  /// whether popped and last return.
  let judgeCallEndingLast frameSize =
    let bytes = readZippedBinary "elf_x86_indcall"
    let code = "90" (* nop *) + "e8beffffff" (* call popped *)
    (ByteArray.ofHexString code).CopyTo(bytes, 0x223)
    bytes[0x1ac] <- frameSize
    let fns = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x86")).Functions
    [ 0x4011e7UL; 0x401223UL ] |> List.map (fun a -> fns[a].NoRet)

  /// Recovers elf_x64_framelesscold once clamp (0x40103c) jumps to the code
  /// at 0x401036, whose FDE comes right after that of clamp, though the code
  /// lies below, right past pick (0x40100e). The FDE of the code at 0x401006,
  /// which comes after that of pick, starts with the given instructions.
  let recoverWithPartAmongFunctions firstInstrs =
    let bytes = readZippedBinary "elf_x64_framelesscold"
    let patch (offset: int) hex =
      (ByteArray.ofHexString hex).CopyTo(bytes, offset)
    patch 0x2038 "c8efffff06000000" (* an FDE of 0x401000: 6 bytes *)
    patch 0x2050 "28000000" (* that of pick, 40 bytes *)
    patch 0x2060 "a6efffff06000000" (* one of 0x401006: 6 bytes *)
    patch 0x2068 firstInstrs
    patch 0x2088 "aeefffff06000000" (* and one of 0x401036: 6 bytes *)
    patch 0x200c "30f0ffff" (* case 4 of pick: 0x401030, less 0x402000 *)
    patch 0x103c ("e9f5ffffff" + String.replicate 16 "90") (* clamp *)
    BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64")).Functions

  /// Recovers the given code laid at the entry point of elf_x64_eh_frame,
  /// 0x1100, once no frame tells of its code, and .bss takes 0x20 bytes from
  /// 0x4020 on.
  let recoverFramelessOnX64 (code: string list) =
    let bytes = readZippedBinary "elf_x64_eh_frame"
    Array.fill bytes 0x1100 0x1a6 0xccuy (* the whole of .text *)
    (ByteArray.ofHexString (String.concat "" code)).CopyTo(bytes, 0x1100)
    Array.fill bytes 0x2050 0xf4 0uy (* the whole of .eh_frame *)
    bytes[0x180] <- 0xe0uy (* the size of the segment in memory *)
    bytes[0x3fd8] <- 0x20uy (* the size of .bss *)
    brewUncovered (BinHandle.LoadFileBytes(bytes, ISA "x64"))

  /// Wraps the default strategy, letting a test take over how it orders and
  /// handles each action and how it makes and resets its contexts.
  let wrapStrategyWith judge onAction (contexts: IContextProvidable<_, _>) =
    let inner = CFGRecovery() :> ICFGBuildingStrategy<_, _>
    { new ICFGBuildingStrategy<DummyContext, DummyContext> with
        member _.CreateFunctionContext() = contexts.CreateFunctionContext()
        member _.ResetFunctionContext ctx = contexts.ResetFunctionContext ctx
        member _.CreateGlobalContext() = contexts.CreateGlobalContext()
        member _.ActionPrioritizer = judge inner.ActionPrioritizer
        member _.RecoveryTargets = inner.RecoveryTargets
        member _.OnAction(ctx, queue, action) = onAction inner ctx queue action
        member _.OnCreate ctx = inner.OnCreate ctx
        member _.OnFinish ctx = inner.OnFinish ctx
        member _.OnCyclicDependency deps = inner.OnCyclicDependency deps
        member _.FindCandidatesForPostProcessing builders =
          inner.FindCandidatesForPostProcessing builders }

  let wrapStrategy onAction contexts = wrapStrategyWith id onAction contexts

  /// Wraps the default strategy so that it asks for the functions at the given
  /// addresses to be built once every builder is done, the first time only.
  let askingStrategy (addrs: Addr[]) =
    let inner = CFGRecovery() :> ICFGBuildingStrategy<_, _>
    let asked = ref false
    { new ICFGBuildingStrategy<DummyContext, DummyContext> with
        member _.CreateFunctionContext() = inner.CreateFunctionContext()
        member _.ResetFunctionContext ctx = inner.ResetFunctionContext ctx
        member _.CreateGlobalContext() = inner.CreateGlobalContext()
        member _.ActionPrioritizer = inner.ActionPrioritizer
        member _.RecoveryTargets = inner.RecoveryTargets
        member _.OnAction(ctx, queue, action) =
          inner.OnAction(ctx, queue, action)
        member _.OnCreate ctx = inner.OnCreate ctx
        member _.OnFinish ctx = inner.OnFinish ctx
        member _.OnCyclicDependency deps = inner.OnCyclicDependency deps
        member _.FindCandidatesForPostProcessing _ =
          if asked.Value then
            [||]
          else
            asked.Value <- true
            addrs }

  /// Wraps the default strategy so that it notes how many builders there are
  /// each time it is asked for the functions to build once every builder is
  /// done.
  let notingStrategy (counts: ConcurrentQueue<int>) =
    let inner = CFGRecovery() :> ICFGBuildingStrategy<_, _>
    { new ICFGBuildingStrategy<DummyContext, DummyContext> with
        member _.CreateFunctionContext() = inner.CreateFunctionContext()
        member _.ResetFunctionContext ctx = inner.ResetFunctionContext ctx
        member _.CreateGlobalContext() = inner.CreateGlobalContext()
        member _.ActionPrioritizer = inner.ActionPrioritizer
        member _.RecoveryTargets = inner.RecoveryTargets
        member _.OnAction(ctx, queue, action) =
          inner.OnAction(ctx, queue, action)
        member _.OnCreate ctx = inner.OnCreate ctx
        member _.OnFinish ctx = inner.OnFinish ctx
        member _.OnCyclicDependency deps = inner.OnCyclicDependency deps
        member _.FindCandidatesForPostProcessing builders =
          counts.Enqueue builders.Length
          inner.FindCandidatesForPostProcessing builders }

  /// Wraps the default strategy so that every action first runs the given
  /// hook, which lets a test make the recovery fail on purpose.
  let hookStrategy hook =
    let onAction (inner: ICFGBuildingStrategy<_, _>) ctx queue action =
      hook ctx
      inner.OnAction(ctx, queue, action)
    wrapStrategy onAction (CFGRecovery())

  let throwingHook (_: CFGBuildingContext<DummyContext, DummyContext>) =
    raise (InvalidOperationException "boom")

  /// Brews the given x64 code, whose first function is at address zero.
  let brewCodeWith code strategy =
    let isa = ISA(Architecture.Intel, WordSize.Bit64)
    let hdl = BinHandle.LoadRawImage(code, isa)
    let funcId =
      { new IFunctionIdentifiable with
          member _.Identify() = [| 0UL |] }
    BinaryBrew(hdl, funcId, strategy)

  /// Brews a one-instruction binary whose only function is at address zero.
  let brewRetWith strategy = brewCodeWith [| 0xc3uy |] strategy

  let brewRet hook = brewRetWith (hookStrategy hook)

  /// Makes and resets contexts like the default strategy, logging each call.
  let loggingContexts (log: ConcurrentQueue<string>) =
    { new IContextProvidable<DummyContext, DummyContext> with
        member _.CreateFunctionContext() =
          log.Enqueue "create"
          DummyContext()
        member _.ResetFunctionContext _ = log.Enqueue "reset"
        member _.CreateGlobalContext() =
          log.Enqueue "global"
          DummyContext() }

  /// Orders actions like the given prioritizer, logging each action it judges.
  let loggingPrioritizer (log: ConcurrentQueue<_>) (inner: IPrioritizable) =
    { new IPrioritizable with
        member _.GetPriority action =
          log.Enqueue action
          inner.GetPriority action }

  /// Makes and resets contexts like the default strategy, counting the resets.
  let countingContexts (resets: int ref) =
    { new IContextProvidable<DummyContext, DummyContext> with
        member _.CreateFunctionContext() = DummyContext()
        member _.ResetFunctionContext _ = resets.Value <- resets.Value + 1
        member _.CreateGlobalContext() = DummyContext() }

  /// Handles actions like the default strategy, except that it takes no call
  /// to return until some function is reset.
  let noReturnUntilReset (resets: int ref) =
    fun (inner: ICFGBuildingStrategy<_, _>) ctx queue action ->
      match action with
      | MakeCall(callSite, callee, info) when resets.Value = 0 ->
        let action = MakeCall(callSite, callee, { info with Status = NoRet })
        inner.OnAction(ctx, queue, action)
      | _ ->
        inner.OnAction(ctx, queue, action)

  /// Handles actions like the default strategy, except that the very first
  /// one asks for the builder to be reloaded, which resets its context.
  let reloadOnce () =
    let reloaded = ref false
    fun (inner: ICFGBuildingStrategy<_, _>) ctx queue action ->
      if reloaded.Value then
        inner.OnAction(ctx, queue, action)
      else
        reloaded.Value <- true
        StopAndReload

  /// Brews a one-instruction binary and drops the brew, handing back only a
  /// weak reference to the binary. Inlining it would let a local of the caller
  /// keep the binary alive.
  [<MethodImpl(MethodImplOptions.NoInlining)>]
  static member private BrewAndDrop() =
    let isa = ISA(Architecture.Intel, WordSize.Bit64)
    let hdl = BinHandle.LoadRawImage([| 0xc3uy |], isa)
    BinaryBrew hdl |> ignore
    WeakReference hdl

  [<TestMethod>]
  member _.``BinaryBrew lets go of its binary once it is dropped``() =
    let binary = BinaryBrewTests.BrewAndDrop()
    GC.Collect()
    GC.WaitForPendingFinalizers()
    GC.Collect()
    Assert.AreEqual<bool>(false, binary.IsAlive)

  [<TestMethod>]
  member _.``BinaryBrew recovers functions its import table resolves to``() =
    (* The two IRELATIVE slots of this static binary resolve to its own ifunc
       resolvers, resolve_f and resolve_g. *)
    let addrs = (recoverFunctions "elf_x64_iplt").Addresses
    CollectionAssert.IsSubsetOf([| 0x2012f0UL; 0x201300UL |], addrs)

  [<TestMethod>]
  member _.``BinaryBrew tags stubs to its own functions as PLT references``() =
    (* The .iplt stubs of this static binary jump through slots that its own
       resolvers fill, so each stub refers to a function of the binary. *)
    let fns = recoverFunctions "elf_x64_iplt"
    let stubs =
      [ 0x201340UL; 0x201350UL ]
      |> List.map (fun addr -> fns[addr].Name, fns[addr].IsExternal)
    let expected = [ "f@plt", true; "g@plt", true ]
    Assert.AreEqual<(string * bool) list>(expected, stubs)

  [<TestMethod>]
  member _.``BinaryBrew tags slots of its own functions as GOT references``() =
    (* Built with -fno-plt, entry calls helper through a GLOB_DAT slot that is
       bound to the helper of this very library, unless another interposes. *)
    let named =
      (recoverFunctions "elf_x64_noplt").Sequence
      |> Seq.sortBy (fun fn -> fn.EntryPoint)
      |> Seq.map (fun fn -> fn.Name, fn.IsExternal)
      |> Seq.toList
    let expected = [ "helper", false; "entry", false; "helper@got", true ]
    Assert.AreEqual<(string * bool) list>(expected, named)

  [<TestMethod>]
  member _.``BinaryBrew reads a jump table past its dummy entries``() =
    (* The cases pick leaves out are unreachable, so clang points their entries
       at the end of pick, where the padding before next begins. Such an entry
       adds no edge, yet the table goes on after it. *)
    let fn = (recoverFunctions "elf_x64_jmptbl")[0x201300UL]
    let jmptbl = Array.exactlyOne fn.JumpTables
    let expected = 6, [ 0x201312UL; 0x201319UL; 0x201322UL; 0x20132aUL ]
    let actual = jmptbl.NumEntries, jumpTargets fn jmptbl
    Assert.AreEqual<int * Addr list>(expected, actual)

  (* LLD pads the functions of an image that has a section for each of them with
     int3 rather than nops, so the dummy entries of pick point at int3 here. An
     int3 that ud2 follows is a case instead, as Chrome crashes that way. *)
  [<DataRow("cccccccccccccccccccccccccc", false)>]
  [<DataRow("cc0f0bcccccccccccccccccccc", true)>]
  [<TestMethod>]
  member _.``A table entry to int3 before a function is a hole``(hex, isCase) =
    let bytes = readZippedBinary "elf_x64_jmptbl"
    (ByteArray.ofHexString hex).CopyTo(bytes, 0x333) (* from the end of pick *)
    let brew = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64"))
    let fn = brew.Functions[0x201300UL]
    let cases = [ 0x201312UL; 0x201319UL; 0x201322UL; 0x20132aUL ]
    let targets = if isCase then cases @ [ 0x201333UL ] else cases
    let expected = [ 0x20025cUL, 6, targets ]
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, jumpTablesOf fn)

  /// Checks that a function lets go of the statements of its blocks once it
  /// is done, as a recovery of a big binary otherwise holds those of every
  /// function at once, and that its blocks give them back when asked.
  [<TestMethod>]
  member _.``BinaryBrew releases the statements of done functions``() =
    let blocks =
      (recoverFunctions "elf_x64_jmptbl").Sequence
      |> Seq.filter (fun fn -> not fn.IsExternal)
      |> Seq.collect (fun fn -> fn.CFG.Vertices)
      |> Seq.map _.VData
      |> Seq.filter (fun blk -> not blk.Internals.IsAbstract)
      |> Seq.toList
    Assert.AreNotEqual<int>(0, blocks.Length)
    Assert.AreEqual<bool>(false, blocks |> List.exists _.HoldsStatements)
    for blk in blocks do
      Assert.AreNotEqual<int>(0, blk.Internals.LiftedInstructions.Length)
    Assert.AreEqual<bool>(true, blocks |> List.forall _.HoldsStatements)

  /// GCC folds the index of a switch that it knows, as in the copy of a loop
  /// that it peels, and still jumps through the entry of the table, which the
  /// code then reaches from the PC alone.
  [<TestMethod>]
  member _.``A jump through one entry reached from the PC is a table``() =
    let bytes = readZippedBinary "elf_x64_jmptbl"
    let code =
      [ "48630559efffff" (* movsxd rax, dword ptr [rip-0x10a7], 0x200260 *)
        "488d154eefffff" (* lea rdx, [rip-0x10b2], 0x20025c *)
        "4801d0" (* add rax, rdx *)
        "ffe0" (* jmp rax *) ]
    (ByteArray.ofHexString(String.concat "" code)).CopyTo(bytes, 0x300)
    let brew = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64"))
    let tables = brew.Functions[0x201300UL].JumpTables
    let found = tables |> Array.map (fun t -> t.TableAddress, t.NumEntries)
    CollectionAssert.AreEqual([| 0x200260UL, 1 |], found)

  /// The recovery parses only what it reaches, so it sweeps no binary, which
  /// the collection of instructions does once someone asks for it.
  [<TestMethod>]
  member _.``BinaryBrew recovers functions without sweeping the binary``() =
    let bytes = readZippedBinary "elf_x64_jmptbl"
    let brew = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64"))
    let fn = brew.Functions.Sequence |> Seq.find (fun fn -> not fn.IsExternal)
    Assert.AreEqual<bool>(false, brew.Builders.HasInstructionCollection)
    let ins = brew.Instructions.TryFind fn.EntryPoint
    Assert.AreEqual<bool>(true, Result.isOk ins)
    Assert.AreEqual<bool>(true, brew.Builders.HasInstructionCollection)

  [<TestMethod>]
  member _.``BinaryBrew forgets what done functions parsed``() =
    let bytes = readZippedBinary "elf_x64_jmptbl"
    let brew = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64"))
    let factories =
      brew.Builders.Values
      |> Array.choose (function
        | :? ICFGBuildable<DummyContext, DummyContext> as builder
          when builder.BuilderState = Finished -> Some builder.Context
        | _ -> None)
      |> Array.map _.BBLFactory
    Assert.AreNotEqual<int>(0, factories.Length)
    for factory in factories do
      Assert.AreNotEqual<int>(0, factory.Count)
      Assert.AreEqual<int>(0, factory.ParsedInstructionCount)

  /// Checks that a builder that starts over forgets where a walk that it has
  /// abandoned cut its blocks, such as a walk into an entry that a jump table
  /// no longer has, so that what it builds anew does not depend on when it had
  /// to start over.
  [<TestMethod>]
  member _.``A reset builder forgets where abandoned walks cut blocks``() =
    let bytes = readZippedBinary "elf_x64_jmptbl"
    let hdl = BinHandle.LoadFileBytes(bytes, ISA "x64")
    let brew = BinaryBrew hdl
    let firstLengthOf (ctx: CFGBuildingContext<DummyContext, DummyContext>) =
      let entry = ProgramPoint(ctx.FunctionAddress, 0)
      match ctx.BBLFactory.TryFind entry with
      | Ok blk when blk.Internals.Instructions.Length > 1 ->
        Some(ctx, blk.Internals.Instructions[0].Length)
      | _ ->
        None
    let ctx, length =
      brew.Builders.Values
      |> Array.pick (function
        | :? ICFGBuildable<DummyContext, DummyContext> as builder
          when builder.BuilderState = Finished && not builder.IsExternal ->
          firstLengthOf builder.Context
        | _ ->
          None)
    let cut = ctx.FunctionAddress + uint64 length
    ctx.ScanBBLs [| cut |] |> ignore
    Assert.AreEqual<bool>(true, ctx.BBLFactory.Contains(ProgramPoint(cut, 0)))
    ctx.Reset()
    ctx.ScanBBLs [| ctx.FunctionAddress |] |> ignore
    Assert.AreEqual<bool>(false, ctx.BBLFactory.Contains(ProgramPoint(cut, 0)))

  /// Checks that a jump over a function that the recovery knows goes on into
  /// the code past it, which nothing else tells a function starts at. f jumps
  /// to t past g with rbx still pushed, its frame in use, and h lies between
  /// them, so f builds t as a fragment of its own, whichever of f and g comes
  /// to light first.
  [<TestMethod>]
  member _.``A jump over a known function goes on into code past it``() =
    let code =
      [ "e80b000000" (* 0x00: main: call f *)
        "e816000000" (* call g *)
        "c3" (* ret *)
        "cccccccccc" (* int3 *)
        "fff3" (* 0x10: f: push rbx *)
        "e929000000" (* jmp t *)
        "cccccccccccccccccc" (* int3 *)
        "b801000000" (* 0x20: g: mov eax,1 *)
        "c3" (* ret *)
        "cccccccccccccccccccc" (* int3 *)
        "8b45fc" (* 0x30: h: mov eax,[rbp-4] *)
        "c3" (* ret *)
        "cccccccccccccccccccccccc" (* int3 *)
        "31c0" (* 0x40: t: xor eax,eax *)
        "c3" ] (* ret *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64")).Functions
    let cfg = fns[0x10UL].CFG
    let jmp =
      cfg.FindVertexBy(fun v ->
        not v.VData.Internals.IsAbstract
        && v.VData.Internals.LastInstruction.Address = 0x12UL)
    let kinds = cfg.GetSuccEdges jmp |> Array.map _.Label
    let fragments = fns[0x10UL].Fragments |> Array.map (fun r -> r.Min, r.Max)
    CollectionAssert.DoesNotContain(Seq.toArray fns.Addresses, 0x40UL)
    CollectionAssert.AreEqual([| InterJmpEdge |], kinds)
    CollectionAssert.AreEqual([| (0x40UL, 0x42UL) |], fragments)

  /// Checks that the parts that a compiler splits off functions, which GNU ld
  /// lays together ahead of the rest of the code, stay fragments, even where
  /// no call frame information tells them: f1, f2 and f3 branch on a
  /// condition to a part of its own, c1, c2 and c3, as code goes to its cold
  /// part, and f4 jumps to c4 with the stack pointer where it entered, as
  /// hash_get_first of gnulib does to its cold part, all of which lie one
  /// after another below them.
  [<TestMethod>]
  member _.``Parts split off functions together stay fragments``() =
    let code =
      [ "e83b000000" (* 0x00: main: call f1 *)
        "e846000000" (* call f2 *)
        "e851000000" (* call f3 *)
        "e85c000000" (* call f4 *)
        "c3" (* ret *)
        String.replicate 11 "cc" (* int3 *)
        "31c0ffc8c3" (* 0x20: c1: xor eax,eax; dec eax; ret *)
        "31c0ffc8c3" (* 0x25: c2: xor eax,eax; dec eax; ret *)
        "31c0ffc8c3" (* 0x2a: c3: xor eax,eax; dec eax; ret *)
        "31c0ffc8c3" (* 0x2f: c4: xor eax,eax; dec eax; ret *)
        String.replicate 12 "cc" (* int3 *)
        "85ff74dcb801000000c3" (* 0x40: f1: test edi,edi; je c1; ... *)
        String.replicate 6 "cc" (* int3 *)
        "85ff74d1b801000000c3" (* 0x50: f2: test edi,edi; je c2; ... *)
        String.replicate 6 "cc" (* int3 *)
        "85ff74c6b801000000c3" (* 0x60: f3: test edi,edi; je c3; ... *)
        String.replicate 6 "cc" (* int3 *)
        "85ff7505" (* 0x70: f4: test edi,edi; jne 0x79 *)
        "e9b6ffffff" (* jmp c4 *)
        "b801000000c3" ] (* 0x79: mov eax,1; ret *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64")).Functions
    let expected = [| 0x0UL; 0x40UL; 0x50UL; 0x60UL; 0x70UL |]
    CollectionAssert.AreEqual(expected, Seq.toArray fns.Addresses)

  /// Checks that the parts that a compiler splits off functions stay fragments
  /// where whole functions lie among them, as those that the compiler takes for
  /// cold do: of the parts at 0x30 on, of eight bytes each, the fourth and the
  /// fifth are functions, w1 and w2, and the others are entered by the
  /// functions at 0x70 on, of sixteen bytes each, all on a condition but the
  /// one past w2, which looks like a function that f4 calls as its tail.
  [<TestMethod>]
  member _.``Parts split off functions among functions stay fragments``() =
    let hexOf (n: int) = Convert.ToHexString(BitConverter.GetBytes n)
    let part idx = 0x30 + 8 * idx
    let caller idx = 0x70 + 0x10 * idx
    let call idx target = "e8" + hexOf (target - (5 * idx + 5))
    let enter idx target = (* test edi, edi; je target; mov eax, 1; ret *)
      "85ff0f84" + hexOf (target - (caller idx + 8)) + "b801000000c3cccc"
    let jump idx target = (* test edi, edi; jne; jmp target; mov eax, 1; ret *)
      "85ff7505e9" + hexOf (target - (caller idx + 9)) + "b801000000c3cc"
    let callees = List.map caller [ 0 .. 5 ] @ List.map part [ 3; 4 ]
    let code =
      List.mapi call callees
      @ [ "c3"; String.replicate 7 "cc" ]
      @ List.replicate 8 "31c0ffc8c3cccccc" (* xor eax, eax; dec eax; ret *)
      @ List.map2 enter [ 0; 1; 2 ] (List.map part [ 0; 1; 2 ])
      @ [ jump 3 (part 5) ]
      @ List.map2 enter [ 4; 5 ] (List.map part [ 6; 7 ])
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64")).Functions
    let expected = 0 :: callees |> List.map uint64 |> List.sort
    Assert.AreEqual<Addr list>(expected, Seq.toList fns.Addresses)

  /// Checks that the parts that a compiler splits off functions stay fragments
  /// where one goes on into another: f1 enters p1 and p3 on a condition, which
  /// both go on into p2 between them, so that these three belong to f1, while
  /// f0 jumps to p0 below them with the stack pointer where it entered.
  [<TestMethod>]
  member _.``Parts that parts of a function enter stay fragments``() =
    let code =
      [ "e83b000000" (* 0x00: main: call f0 *)
        "e846000000" (* call f1 *)
        "e851000000" (* call f2 *)
        "e85c000000" (* call f3 *)
        "c3" (* ret *)
        String.replicate 3 "cc" (* int3 *)
        "31c0ffc8c3cccccc" (* 0x18: p0: xor eax,eax; dec eax; ret *)
        "31c0eb04cccccccc" (* 0x20: p1: xor eax,eax; jmp p2 *)
        "ffc8c3cccccccccc" (* 0x28: p2: dec eax; ret *)
        "31c0ebf4cccccccc" (* 0x30: p3: xor eax,eax; jmp p2 *)
        "31c0c3cc" (* 0x38: p4: xor eax,eax; ret *)
        "31c0c3cc" (* 0x3c: p5: xor eax,eax; ret *)
        "85ff7505e9cfffffff" (* 0x40: f0: test edi,edi; jne; jmp p0 *)
        "b801000000c3cc" (* mov eax,1; ret *)
        "85ff74cc" (* 0x50: f1: test edi,edi; je p1 *)
        "ffcf74d8" (* dec edi; je p3 *)
        "b801000000c3cccc" (* mov eax,1; ret *)
        "85ff74d4b801000000c3" (* 0x60: f2: test edi,edi; je p4; ... *)
        String.replicate 6 "cc" (* int3 *)
        "85ff74c8b801000000c3" ] (* 0x70: f3: test edi,edi; je p5; ... *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64")).Functions
    let expected = [| 0x0UL; 0x40UL; 0x50UL; 0x60UL; 0x70UL |]
    CollectionAssert.AreEqual(expected, Seq.toArray fns.Addresses)

  /// Checks that functions that lie one after another, as parts split off
  /// functions do, are functions all the same where each function apart
  /// jumps to one of them with the stack pointer where it entered, as
  /// bfd_putb24 and bfd_putl24 lie together with the functions that read
  /// relocations call as their tails: few parts that a compiler splits off
  /// are entered that way, as code goes to its cold part on a condition.
  [<TestMethod>]
  member _.``Functions that functions apart jump to one each are ones``() =
    let code =
      [ "e83b000000" (* 0x00: main: call f1 *)
        "e846000000" (* call f2 *)
        "e851000000" (* call f3 *)
        "c3" (* ret *)
        String.replicate 16 "cc" (* int3 *)
        "31c0ffc8c3" (* 0x20: w1: xor eax,eax; dec eax; ret *)
        "31c0ffc8c3" (* 0x25: w2: xor eax,eax; dec eax; ret *)
        "31c0ffc8c3" (* 0x2a: w3: xor eax,eax; dec eax; ret *)
        String.replicate 17 "cc" (* int3 *)
        "85ff" (* 0x40: f1: test edi,edi *)
        "7505" (* jne 0x49 *)
        "e9d7ffffff" (* jmp w1 *)
        "b801000000c3cc" (* 0x49: mov eax,1; ret *)
        "85ff" (* 0x50: f2: test edi,edi *)
        "7505" (* jne 0x59 *)
        "e9ccffffff" (* jmp w2 *)
        "b801000000c3cc" (* 0x59: mov eax,1; ret *)
        "85ff" (* 0x60: f3: test edi,edi *)
        "7505" (* jne 0x69 *)
        "e9c1ffffff" (* jmp w3 *)
        "b801000000c3" ] (* 0x69: mov eax,1; ret *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64")).Functions
    let expected =
      [| 0x0UL; 0x20UL; 0x25UL; 0x2aUL; 0x40UL; 0x50UL; 0x60UL |]
    CollectionAssert.AreEqual(expected, Seq.toArray fns.Addresses)

  /// Checks that code that saves a register first, which a function jumps to
  /// from afar with its frame torn down, is a function, though it lies right
  /// past another one that jumps there as well, which would take the code
  /// for its own otherwise: f jumps to x past g, and g jumps to x.
  [<TestMethod>]
  member _.``A jump from afar shows a function to the one before it``() =
    let code =
      [ "e80b000000" (* 0x00: main: call f *)
        "e816000000" (* call g *)
        "c3" (* ret *)
        String.replicate 5 "cc" (* int3 *)
        "e91b000000" (* 0x10: f: jmp x *)
        String.replicate 11 "cc" (* int3 *)
        "85ff" (* 0x20: g: test edi,edi *)
        "7403" (* je 0x27 *)
        "31c0" (* xor eax,eax *)
        "c3" (* ret *)
        "eb07" (* 0x27: jmp x *)
        String.replicate 7 "cc" (* int3 *)
        "53" (* 0x30: x: push rbx *)
        "89fb" (* mov ebx,edi *)
        "8d4301" (* lea eax,[rbx+1] *)
        "5b" (* pop rbx *)
        "c3" ] (* ret *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64")).Functions
    let expected = [| 0x0UL; 0x10UL; 0x20UL; 0x30UL |]
    CollectionAssert.AreEqual(expected, Seq.toArray fns.Addresses)
    Assert.AreEqual<int>(0, fns[0x20UL].Fragments.Length)

  /// Checks that a function that ends in a jump to the one right after it
  /// calls that one as its tail, rather than runs on into it, as a linker may
  /// lay a function right past one that jumps there: f jumps to x past g, and
  /// g ends in a jump to x.
  [<TestMethod>]
  member _.``A function may end in a jump to the one right after it``() =
    let code =
      [ "e80b000000" (* 0x00: main: call f *)
        "e816000000" (* call g *)
        "c3" (* ret *)
        String.replicate 5 "cc" (* int3 *)
        "e91b000000" (* 0x10: f: jmp x *)
        String.replicate 11 "cc" (* int3 *)
        "85ff" (* 0x20: g: test edi,edi *)
        "7407" (* je 0x2b *)
        "31c0" (* xor eax,eax *)
        "c3" (* ret *)
        String.replicate 4 "cc" (* int3 *)
        "e900000000" (* 0x2b: jmp x *)
        "53" (* 0x30: x: push rbx *)
        "89fb" (* mov ebx,edi *)
        "8d4301" (* lea eax,[rbx+1] *)
        "5b" (* pop rbx *)
        "c3" ] (* ret *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64")).Functions
    let expected = [| 0x0UL; 0x10UL; 0x20UL; 0x30UL |]
    CollectionAssert.AreEqual(expected, Seq.toArray fns.Addresses)

  /// Checks that a function builds again once the promotion of a fragment past
  /// it tells where its range ends, though nothing else is left to build: f
  /// jumps to x past g, and g jumps to y past x, which lies within the range
  /// of g until x turns out a function.
  [<TestMethod>]
  member _.``A promoted function bounds the one before it``() =
    let code =
      [ "e80b000000" (* 0x00: main: call f *)
        "e816000000" (* call g *)
        "c3" (* ret *)
        String.replicate 5 "cc" (* int3 *)
        "e91b000000" (* 0x10: f: jmp x *)
        String.replicate 11 "cc" (* int3 *)
        "e91b000000" (* 0x20: g: jmp y *)
        String.replicate 11 "cc" (* int3 *)
        "8d4701" (* 0x30: x: lea eax,[rdi+1] *)
        "c3" (* ret *)
        String.replicate 12 "cc" (* int3 *)
        "8d4702" (* 0x40: y: lea eax,[rdi+2] *)
        "c3" ] (* ret *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64")).Functions
    let expected = [| 0x0UL; 0x10UL; 0x20UL; 0x30UL; 0x40UL |]
    CollectionAssert.AreEqual(expected, Seq.toArray fns.Addresses)

  /// Checks that code that saves a register first is no function where the
  /// code before it runs on into it, though a function jumps there from afar
  /// with its frame torn down: f jumps to x past g, and g runs on into x, so
  /// both hold the code of x.
  [<TestMethod>]
  member _.``Code that a function runs on into is no function``() =
    let code =
      [ "e80b000000" (* 0x00: main: call f *)
        "e816000000" (* call g *)
        "c3" (* ret *)
        String.replicate 5 "cc" (* int3 *)
        "e911000000" (* 0x10: f: jmp x *)
        String.replicate 11 "cc" (* int3 *)
        "85ff" (* 0x20: g: test edi,edi *)
        "7501" (* jne 0x25 *)
        "c3" (* ret *)
        "90" (* 0x25: nop *)
        "53" (* 0x26: x: push rbx *)
        "89fb" (* mov ebx,edi *)
        "8d4301" (* lea eax,[rbx+1] *)
        "5b" (* pop rbx *)
        "c3" ] (* ret *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let brew = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64"))
    let fns = brew.Functions
    let holdsX addr =
      fns[addr].CFG.Vertices
      |> Array.exists (fun v ->
        let bbl = v.VData.Internals
        not bbl.IsAbstract && bbl.Range.IsIncluding 0x26UL)
    let expected = [| 0x0UL; 0x10UL; 0x20UL |]
    let entersFragments addr =
      not (isNull brew.Builders[addr].Context.FragmentWays)
    CollectionAssert.AreEqual(expected, Seq.toArray fns.Addresses)
    Assert.AreEqual<bool>(true, brew.Builders.IsFragment 0x26UL)
    Assert.AreEqual<bool>(false, entersFragments 0x0UL)
    Assert.AreEqual<bool>(true, entersFragments 0x10UL)
    Assert.AreEqual<bool>(false, entersFragments 0x20UL)
    Assert.AreEqual<bool>(true, holdsX 0x10UL)
    Assert.AreEqual<bool>(true, holdsX 0x20UL)

  /// Checks that a constant that a function loads back from its frame into a
  /// register that its caller keeps tells nothing of the convention: the
  /// data flow does not see every save, as __SEH_prolog4 of MSVC saves the
  /// registers of its caller in the frame that it builds for it, so a slot
  /// that holds a constant may hold what the function restores. f calls x
  /// as its tail past g, and x pops EBX off a slot that it writes zero to.
  [<TestMethod>]
  member _.``A constant loaded back into a kept register breaks nothing``() =
    let code =
      [ "e80b000000" (* 0x00: main: call f *)
        "e816000000" (* call g *)
        "c3" (* ret *)
        String.replicate 5 "cc" (* int3 *)
        "e91b000000" (* 0x10: f: jmp x *)
        String.replicate 11 "cc" (* int3 *)
        "c3" (* 0x20: g: ret *)
        String.replicate 15 "cc" (* int3 *)
        "53" (* 0x30: x: push ebx *)
        "c7042400000000" (* mov dword ptr [esp],0 *)
        "5b" (* pop ebx *)
        "c3" ] (* ret *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x86")).Functions
    CollectionAssert.Contains(Seq.toArray fns.Addresses, 0x30UL)

  /// Checks that a function that writes the low byte of a register that it
  /// saved keeps the calling convention, though the lifted code reads the
  /// register to keep its other bits, as code of binutils for 32-bit Windows
  /// writes BL: f calls x as its tail past g, and x saves EBX, writes BL,
  /// and restores EBX.
  [<TestMethod>]
  member _.``A function may write part of a register that it saved``() =
    let code =
      [ "e80b000000" (* 0x00: main: call f *)
        "e816000000" (* call g *)
        "c3" (* ret *)
        String.replicate 5 "cc" (* int3 *)
        "e91b000000" (* 0x10: f: jmp x *)
        String.replicate 11 "cc" (* int3 *)
        "c3" (* 0x20: g: ret *)
        String.replicate 15 "cc" (* int3 *)
        "53" (* 0x30: x: push ebx *)
        "b301" (* mov bl,1 *)
        "0fb6c3" (* movzx eax,bl *)
        "5b" (* pop ebx *)
        "c3" ] (* ret *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x86")).Functions
    CollectionAssert.Contains(Seq.toArray fns.Addresses, 0x30UL)

  /// Checks that a function that starts with a jump right past itself calls
  /// the code there as its tail, as MSVC lays out a function that only jumps
  /// to the next one in binutils for 32-bit Windows: no function starts with
  /// a jump that does nothing, though no other function bounds the range of
  /// f.
  [<TestMethod>]
  member _.``A function that jumps right past itself calls the next one``() =
    let code =
      [ "e80b000000" (* 0x00: main: call f *)
        "c3" (* ret *)
        String.replicate 10 "cc" (* int3 *)
        "e900000000" (* 0x10: f: jmp x *)
        "8b442404" (* 0x15: x: mov eax,dword ptr [esp+4] *)
        "53" (* push ebx *)
        "5b" (* pop ebx *)
        "c3" ] (* ret *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x86")).Functions
    let expected = [| 0x0UL; 0x10UL; 0x15UL |]
    CollectionAssert.AreEqual(expected, Seq.toArray fns.Addresses)

  /// Checks that functions that lie one after another, as parts split off
  /// functions do, are functions all the same where a single function jumps
  /// to them all, as the digest selection of cksum jumps to sha3_224_stream,
  /// sha3_256_stream and the others: the parts that a compiler splits off
  /// belong to functions of their own, one each.
  [<TestMethod>]
  member _.``Functions that one function jumps to together are ones``() =
    let code =
      [ "e83b000000" (* 0x00: main: call d *)
        "c3" (* ret *)
        String.replicate 26 "cc" (* int3 *)
        "b801000000c3" (* 0x20: w1: mov eax,1; ret *)
        "b802000000c3" (* 0x26: w2: mov eax,2; ret *)
        "b803000000c3" (* 0x2c: w3: mov eax,3; ret *)
        String.replicate 14 "cc" (* int3 *)
        "85ff" (* 0x40: d: test edi,edi *)
        "7505" (* jne 0x49 *)
        "e9d7ffffff" (* jmp w1 *)
        "83ff01" (* 0x49: cmp edi,1 *)
        "7505" (* jne 0x53 *)
        "e9d3ffffff" (* jmp w2 *)
        "e9d4ffffff" ] (* 0x53: jmp w3 *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64")).Functions
    let expected = [| 0x0UL; 0x20UL; 0x26UL; 0x2cUL; 0x40UL |]
    CollectionAssert.AreEqual(expected, Seq.toArray fns.Addresses)

  /// Checks that functions that lie one after another, as parts split off
  /// functions do, are functions all the same where several functions jump
  /// to each, as the comparisons of ls jump to cmp_ctime, cmp_mtime and
  /// cmp_atime: a part that a compiler splits off a function belongs to that
  /// function alone. f1, f2 and f3 each jump to w1, w2 and w3.
  [<TestMethod>]
  member _.``Functions that several functions jump to together are ones``() =
    let code =
      [ "e83b000000" (* 0x00: main: call f1 *)
        "e856000000" (* call f2 *)
        "e871000000" (* call f3 *)
        "c3" (* ret *)
        String.replicate 16 "cc" (* int3 *)
        "b801000000c3" (* 0x20: w1: mov eax,1; ret *)
        "b802000000c3" (* 0x26: w2: mov eax,2; ret *)
        "b803000000c3" (* 0x2c: w3: mov eax,3; ret *)
        String.replicate 14 "cc" (* int3 *)
        "85ff7505e9d7ffffff" (* 0x40: f1: test edi,edi; jne; jmp w1 *)
        "83ff017505e9d3ffffff" (* cmp edi,1; jne; jmp w2 *)
        "e9d4ffffff" (* jmp w3 *)
        String.replicate 8 "cc" (* int3 *)
        "85ff7505e9b7ffffff" (* 0x60: f2: test edi,edi; jne; jmp w1 *)
        "83ff017505e9b3ffffff" (* cmp edi,1; jne; jmp w2 *)
        "e9b4ffffff" (* jmp w3 *)
        String.replicate 8 "cc" (* int3 *)
        "85ff7505e997ffffff" (* 0x80: f3: test edi,edi; jne; jmp w1 *)
        "83ff017505e993ffffff" (* cmp edi,1; jne; jmp w2 *)
        "e994ffffff" ] (* jmp w3 *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64")).Functions
    let expected = [| 0x0UL; 0x20UL; 0x26UL; 0x2cUL; 0x40UL; 0x60UL; 0x80UL |]
    CollectionAssert.AreEqual(expected, Seq.toArray fns.Addresses)

  /// Checks that a case of a jump table that jumps past the next function
  /// tells nothing wrong of the table: pick in elf_x64_jmptbl rewritten jumps
  /// from its second case over next to t, which pick builds as a fragment of
  /// its own, and its table keeps all six entries.
  [<TestMethod>]
  member _.``A table keeps a case that jumps on into a fragment``() =
    let bytes = readZippedBinary "elf_x64_jmptbl"
    let entries = "bb100000c1100000c6100000" (* the cases less 0x20025c *)
    let code =
      [ "83ff02" (* 0x00: pick: cmp edi,2 *)
        "771d" (* ja 0x22 *)
        "89f8" (* mov eax,edi *)
        "488d0d4eefffff" (* lea rcx,[rip-0x10b2], 0x20025c *)
        "48630481" (* movsxd rax,[rcx+rax*4] *)
        "4801c8" (* add rax,rcx *)
        "ffe0" (* jmp rax *)
        "b80a000000c3" (* 0x17: mov eax,10; ret *)
        "e926000000" (* 0x1d: jmp t *)
        "b80c000000c3" (* 0x22: mov eax,12; ret *)
        String.replicate 24 "cc" (* int3 *)
        "8d047fc3" (* 0x40: next: lea eax,[rdi+rdi*2]; ret *)
        "cccccccc" (* int3 *)
        "b80b000000c3" (* 0x48: t: mov eax,11; ret *)
        "cccc" ] (* int3 *)
    (ByteArray.ofHexString(String.replicate 2 entries)).CopyTo(bytes, 0x25c)
    (ByteArray.ofHexString(String.concat "" code)).CopyTo(bytes, 0x300)
    let fns = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64")).Functions
    let pick = fns[0x201300UL]
    let cases = [ 0x201317UL; 0x20131dUL; 0x201322UL ]
    let fragments = pick.Fragments |> Array.map (fun r -> r.Min, r.Max)
    CollectionAssert.DoesNotContain(Seq.toArray fns.Addresses, 0x201348UL)
    CollectionAssert.AreEqual([| (0x201348UL, 0x20134dUL) |], fragments)
    let expected = [ 0x20025cUL, 6, cases ]
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, jumpTablesOf pick)

  /// Checks that a jump table in a fragment of a function is read through,
  /// though its cases lie out of the range of the function, around the jump
  /// as the code of the fragment does: next in elf_x64_jmptbl rewritten jumps
  /// below its entry to a switch past the return of pick, which pick never
  /// reaches, so next builds the switch as a fragment and owns its table.
  [<TestMethod>]
  member _.``A table in a fragment of a function is read through``() =
    let bytes = readZippedBinary "elf_x64_jmptbl"
    let entries = "be100000c4100000ca100000" (* the cases less 0x20025c *)
    let code =
      [ "31c0c3" (* 0x00: pick: xor eax,eax; ret *)
        "cccccccccc" (* int3 *)
        "89f8" (* 0x08: mov eax,edi *)
        "488d0d4befffff" (* lea rcx,[rip-0x10b5], 0x20025c *)
        "48630481" (* movsxd rax,[rcx+rax*4] *)
        "4801c8" (* add rax,rcx *)
        "ffe0" (* jmp rax *)
        "b80a000000c3" (* 0x1a: mov eax,10; ret *)
        "b80b000000c3" (* 0x20: mov eax,11; ret *)
        "b80c000000c3" (* 0x26: mov eax,12; ret *)
        String.replicate 20 "cc" (* int3 *)
        "e9c3ffffff" (* 0x40: next: jmp 0x08 *)
        String.replicate 11 "cc" ] (* int3 *)
    (ByteArray.ofHexString(String.replicate 2 entries)).CopyTo(bytes, 0x25c)
    (ByteArray.ofHexString(String.concat "" code)).CopyTo(bytes, 0x300)
    let fns = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64")).Functions
    let cases = [ 0x20131aUL; 0x201320UL; 0x201326UL ]
    let expected = [ 0x20025cUL, 6, cases ]
    let next = fns[0x201340UL]
    CollectionAssert.DoesNotContain(Seq.toArray fns.Addresses, 0x201308UL)
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, jumpTablesOf next)

  /// Checks that the return of a call goes on into no fragment: f calls g
  /// right before h starts, so the code past the call is that of h, which f
  /// leaves out, whichever of f and h comes to light first.
  [<TestMethod>]
  member _.``A call right before the next function leaves its code out``() =
    let code =
      [ "e80b000000" (* 0x00: main: call f *)
        "e80b000000" (* call h *)
        "c3" (* ret *)
        "cccccccccc" (* int3 *)
        "e80b000000" (* 0x10: f: call g *)
        "31c0" (* 0x15: h: xor eax,eax *)
        "c3" (* ret *)
        "cccccccccccccccc" (* int3 *)
        "b801000000" (* 0x20: g: mov eax,1 *)
        "c3" ] (* ret *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64")).Functions
    let blocks =
      fns[0x10UL].CFG.Vertices
      |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)
      |> Array.map (fun v -> v.VData.Internals.BlockAddress)
    CollectionAssert.Contains(Seq.toArray fns.Addresses, 0x15UL)
    CollectionAssert.AreEqual([| 0x10UL |], blocks)
    Assert.AreEqual<int>(0, fns[0x10UL].Fragments.Length)

  /// Checks that a function that left out code within its range builds again
  /// once a function that comes to light later starts before the code: f
  /// calls g and jumps to t, whose block runs on into g, so f leaves t out.
  /// main calls h once f is done, and h calls n, which starts between f and
  /// t, so t lies past n from then on, and f builds t as a fragment of its
  /// own, as it does when n comes to light first.
  [<TestMethod>]
  member _.``Left-out code that a later function cuts off is a fragment``() =
    let code =
      [ "e80b000000" (* 0x00: main: call f *)
        "e836000000" (* call h *)
        "c3" (* ret *)
        "cccccccccc" (* int3 *)
        "e81d000000" (* 0x10: f: call g *)
        "85ff" (* test edi,edi *)
        "7517" (* jne t *)
        "c3" (* ret *)
        "cccccccccccc" (* int3 *)
        "c3" (* 0x20: n: ret *)
        "cccccccccccccccccccccccccccccc" (* int3 *)
        "31c0" (* 0x30: t: xor eax,eax *)
        "c3" (* 0x32: g: ret *)
        "cccccccccccccccccccccccccc" (* int3 *)
        "e8dbffffff" (* 0x40: h: call n *)
        "c3" ] (* ret *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let brew = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64"))
    let expected = [| 0x0UL; 0x10UL; 0x20UL; 0x32UL; 0x40UL |]
    CollectionAssert.AreEqual(expected, Seq.toArray brew.Functions.Addresses)
    Assert.AreEqual<bool>(true, brew.Builders.IsFragment 0x30UL)

  /// Checks that a fragment ends where the next fragment starts and goes on
  /// into it, so that no two hold the same code: h branches to A past g, A
  /// runs on into B, and j branches to B past g, whether main calls j before
  /// h or after, so that B comes to light before A is built or after. Either
  /// way, A holds no code of B, and h joins A and B as pieces of its own.
  [<TestMethod>]
  member _.``A fragment ends where the next fragment starts``() =
    let brewOf calls =
      let code =
        [ "e82b000000" ] (* 0x00: main: call g *)
        @ calls (* 0x05: call h; call j, in either order *)
        @ [ "c3" (* 0x0f: ret *)
            "85ff" (* 0x10: h: test edi,edi *)
            "752c" (* jne A *)
            "c3" (* ret *)
            String.replicate 11 "cc" (* int3 *)
            "85ff" (* 0x20: j: test edi,edi *)
            "751e" (* jne B *)
            "c3" (* ret *)
            String.replicate 11 "cc" (* int3 *)
            "c3" (* 0x30: g: ret *)
            String.replicate 15 "cc" (* int3 *)
            "31c0" (* 0x40: A: xor eax,eax *)
            "c3" ] (* 0x42: B: ret *)
      let bytes = code |> String.concat "" |> ByteArray.ofHexString
      BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64"))
    let check (brew: BinaryBrew) =
      let h = brew.Functions[0x10UL]
      let blocksOfA =
        (Option.get (brew.Builders.TryGetFragmentContext 0x40UL)).CFG.Vertices
        |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)
        |> Array.map (fun v -> v.VData.Internals.PPoint.Address)
      Assert.AreEqual<bool>(true, brew.Builders.IsFragment 0x42UL)
      CollectionAssert.AreEqual([| 0x40UL |], blocksOfA)
      Assert.AreEqual<int>(4, h.CFG.VertexCount)
      Assert.AreEqual<CFGEdgeKind list>([ FallThroughEdge ], edgesFrom h 0x40UL)
    check (brewOf [ "e806000000"; "e811000000" ]) (* call h; call j *)
    check (brewOf [ "e816000000"; "e801000000" ]) (* call j; call h *)

  /// Checks that code where two fragments meet is a fragment of its own rather
  /// than code of both: h branches to A and jumps to B, both past g with rbx
  /// still pushed, A jumps to C, and B runs on into C, where nothing else tells
  /// that a fragment starts.
  [<TestMethod>]
  member _.``Fragments that meet share a fragment from there on``() =
    let code =
      [ "e80b000000" (* 0x00: main: call h *)
        "e826000000" (* call g *)
        "c3" (* ret *)
        String.replicate 5 "cc" (* int3 *)
        "fff3" (* 0x10: h: push rbx *)
        "85ff" (* test edi,edi *)
        "752a" (* jne A *)
        "eb38" (* jmp B *)
        String.replicate 24 "cc" (* int3 *)
        "c3" (* 0x30: g: ret *)
        String.replicate 15 "cc" (* int3 *)
        "31c0" (* 0x40: A: xor eax,eax *)
        "eb11" (* jmp C *)
        String.replicate 12 "cc" (* int3 *)
        "b801000000" (* 0x50: B: mov eax,1 *)
        "83c001" (* 0x55: C: add eax,1 *)
        "5b" (* pop rbx *)
        "c3" ] (* ret *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let brew = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64"))
    let h = brew.Functions[0x10UL]
    let blocks =
      h.CFG.Vertices
      |> Array.map (fun v -> v.VData.Internals.PPoint.Address)
      |> Array.sort
    let expected = [| 0x10UL; 0x16UL; 0x40UL; 0x50UL; 0x55UL |]
    CollectionAssert.AreEqual(expected, blocks)
    Assert.AreEqual<bool>(true, brew.Builders.IsLiveFragment 0x55UL)
    Assert.AreEqual<CFGEdgeKind list>([ InterJmpEdge ], edgesFrom h 0x42UL)
    Assert.AreEqual<CFGEdgeKind list>([ FallThroughEdge ], edgesFrom h 0x50UL)

  /// Checks that a conditional jump keeps its false edge where the code past it
  /// is a fragment: h jumps past g with rbx still pushed, to A and past k to B,
  /// and B jumps back to C, which A runs on into past its conditional jump.
  [<TestMethod>]
  member _.``A fragment past a conditional jump gets its false edge``() =
    let code =
      [ "e80b000000" (* 0x00: main: call h *)
        "e826000000" (* call g *)
        "e841000000" (* call k *)
        "c3" (* ret *)
        "fff3" (* 0x10: h: push rbx *)
        "85ff" (* test edi,edi *)
        "752a" (* jne A *)
        "eb48" (* jmp B *)
        String.replicate 24 "cc" (* int3 *)
        "c3" (* 0x30: g: ret *)
        String.replicate 15 "cc" (* int3 *)
        "85f6" (* 0x40: A: test esi,esi *)
        "7404" (* je D *)
        "ffc8" (* 0x44: C: dec eax *)
        "5b" (* pop rbx *)
        "c3" (* ret *)
        "5b" (* 0x48: D: pop rbx *)
        "c3" (* ret *)
        String.replicate 6 "cc" (* int3 *)
        "c3" (* 0x50: k: ret *)
        String.replicate 15 "cc" (* int3 *)
        "31c0" (* 0x60: B: xor eax,eax *)
        "ebe0" ] (* jmp C *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let brew = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64"))
    let kinds = edgesFrom brew.Functions[0x10UL] 0x42UL
    let expected = List.sort [ InterCJmpTrueEdge; InterCJmpFalseEdge ]
    Assert.AreEqual<bool>(true, brew.Builders.IsLiveFragment 0x44UL)
    Assert.AreEqual<CFGEdgeKind list>(expected, kinds)

  /// Checks that fragments meet at the head of a loop as well: h jumps past g
  /// with rbx still pushed to B, which runs on into C, and C branches back to
  /// A, below B, which jumps to C in turn. Only C leads to A, but A would hold
  /// the code of C just as B would.
  [<TestMethod>]
  member _.``Fragments may meet at the head of a loop``() =
    let code =
      [ "e80b000000" (* 0x00: main: call h *)
        "e826000000" (* call g *)
        "c3" (* ret *)
        String.replicate 5 "cc" (* int3 *)
        "fff3" (* 0x10: h: push rbx *)
        "85ff" (* test edi,edi *)
        "753a" (* jne B *)
        "5b" (* pop rbx *)
        "c3" (* ret *)
        String.replicate 24 "cc" (* int3 *)
        "c3" (* 0x30: g: ret *)
        String.replicate 15 "cc" (* int3 *)
        "31c0" (* 0x40: A: xor eax,eax *)
        "eb11" (* jmp C *)
        String.replicate 12 "cc" (* int3 *)
        "b801000000" (* 0x50: B: mov eax,1 *)
        "ffcf" (* 0x55: C: dec edi *)
        "75e7" (* jne A *)
        "5b" (* pop rbx *)
        "c3" ] (* ret *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let brew = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64"))
    let h = brew.Functions[0x10UL]
    let ranges =
      h.CFG.Vertices
      |> Array.map (fun v -> v.VData.Internals.Range)
      |> Array.map (fun range -> range.Min, range.Max)
      |> Array.sort
    let expected =
      [| 0x10UL, 0x15UL
         0x16UL, 0x17UL
         0x40UL, 0x43UL
         0x50UL, 0x54UL
         0x55UL, 0x58UL
         0x59UL, 0x5aUL |]
    CollectionAssert.AreEqual(expected, ranges)

  /// Checks that the recovery ends where fragments on either side of a
  /// function jump to each other: f branches to A past g, A runs on into B,
  /// which branches to C past h, and C jumps back to B. Only B and C leave
  /// their ranges for each other, as A goes on into B amid its own, but A would
  /// leave it for C if no fragment started at B, so they all stay fragments.
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``Fragments may jump to each other past a function``() =
    let code =
      [ "e81b000000" (* 0x00: main: call g *)
        "e836000000" (* call h *)
        "e801000000" (* call f *)
        "c3" (* ret *)
        "85ff" (* 0x10: f: test edi,edi *)
        "751c" (* jne A *)
        "c3" (* ret *)
        String.replicate 11 "cc" (* int3 *)
        "c3" (* 0x20: g: ret *)
        String.replicate 15 "cc" (* int3 *)
        "31c0" (* 0x30: A: xor eax,eax *)
        "85f6" (* 0x32: B: test esi,esi *)
        "751a" (* jne C *)
        "c3" (* ret *)
        String.replicate 9 "cc" (* int3 *)
        "c3" (* 0x40: h: ret *)
        String.replicate 15 "cc" (* int3 *)
        "ffce" (* 0x50: C: dec esi *)
        "ebde" ] (* jmp B *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64")).Functions
    let fragments = fns[0x10UL].Fragments |> Array.map (fun r -> r.Min, r.Max)
    let expected = [| 0x0UL; 0x10UL; 0x20UL; 0x40UL |]
    CollectionAssert.AreEqual(expected, Seq.toArray fns.Addresses)
    CollectionAssert.AreEqual([| 0x30UL, 0x36UL; 0x50UL, 0x53UL |], fragments)

  /// Checks that a jump below the entry of its function goes on into the code
  /// there, which nothing else tells a function starts at: f jumps to t with
  /// what it pushed still on the stack, as code that a compiler splits off a
  /// function runs within its frame, so f builds t as a fragment of its own.
  [<TestMethod>]
  member _.``A jump below the entry goes on into a fragment``() =
    let code =
      [ "e81b000000" (* 0x00: main: call f *)
        "c3" (* ret *)
        "cccccccccccccccccccc" (* int3 *)
        "5d" (* 0x10: t: pop rbp *)
        "c3" (* ret *)
        "cccccccccccccccccccccccccccc" (* int3 *)
        "55" (* 0x20: f: push rbp *)
        "4889e5" (* mov rbp,rsp *)
        "e9e7ffffff" ] (* jmp t *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64")).Functions
    let kinds = edgesFrom fns[0x20UL] 0x24UL
    let fragments = fns[0x20UL].Fragments |> Array.map (fun r -> r.Min, r.Max)
    CollectionAssert.DoesNotContain(Seq.toArray fns.Addresses, 0x10UL)
    Assert.AreEqual<CFGEdgeKind list>([ InterJmpEdge ], kinds)
    CollectionAssert.AreEqual([| (0x10UL, 0x11UL) |], fragments)

  /// Checks that a call proves that a function starts at its target wherever
  /// the call lies: f jumps below its entry to t, which f builds as a fragment
  /// of its own, and t calls itself, which proves t a function, as a call to
  /// t from anywhere else would.
  [<TestMethod>]
  member _.``A fragment that calls itself is a function``() =
    let code =
      [ "e81b000000" (* 0x00: main: call f *)
        "c3" (* ret *)
        "cccccccccccccccccccc" (* int3 *)
        "85ff" (* 0x10: t: test edi,edi *)
        "7407" (* je 0x1b *)
        "ffcf" (* dec edi *)
        "e8f5ffffff" (* call t *)
        "5d" (* 0x1b: pop rbp *)
        "c3" (* ret *)
        "cccccc" (* int3 *)
        "55" (* 0x20: f: push rbp *)
        "4889e5" (* mov rbp,rsp *)
        "e9e7ffffff" ] (* jmp t *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64")).Functions
    CollectionAssert.Contains(Seq.toArray fns.Addresses, 0x10UL)
    Assert.AreEqual<int>(0, fns[0x20UL].Fragments.Length)

  /// Checks that the table of a jump in a fragment goes on past an entry that
  /// sends the jump below the fragment: h jumps below its entry to t, which h
  /// builds as a fragment of its own, and t jumps through a table to a case
  /// within t and to one below t, amid the code that runs into t, as cases of
  /// a fragment that starts amid a function lie. The case below is a fragment
  /// that t enters.
  [<TestMethod>]
  member _.``A fragment jumps through a table to cases below it``() =
    let code =
      [ "e83b000000" (* 0x00: main: call h *)
        "c3" (* ret *)
        "cccccccccccccccccccc" (* int3 *)
        "b802000000" (* 0x10: mov eax,2 *)
        "c3" (* ret *)
        "cccccccccccccccccccc" (* int3 *)
        "488d0529000000" (* 0x20: t: lea rax,[rip+0x29] *)
        "48630cb8" (* movsxd rcx,dword ptr [rax+rdi*4] *)
        "4801c1" (* add rcx,rax *)
        "ffe1" (* jmp rcx *)
        "b801000000" (* 0x30: mov eax,1 *)
        "c3" (* ret *)
        "cccccccccccccccccccc" (* int3 *)
        "55" (* 0x40: h: push rbp *)
        "4889e5" (* mov rbp,rsp *)
        "e9d7ffffff" (* jmp t *)
        "cccccccccccccc" (* int3 *)
        "e0ffffff" (* 0x50: 0x30 - 0x50 *)
        "c0ffffff" (* 0x54: 0x10 - 0x50 *)
        "00000000" ] (* 0x58: no entry *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64")).Functions
    let kinds = edgesFrom fns[0x40UL] 0x2eUL
    let expected = [ IndirectJmpEdge; IndirectJmpEdge ]
    Assert.AreEqual<CFGEdgeKind list>(expected, kinds)

  /// Checks that code that a jump goes on into may call the function of the
  /// jump back: f jumps to t past g with rbx still pushed, and t calls f,
  /// which recurses within f, as f builds t as a fragment of its own.
  [<TestMethod>]
  member _.``A fragment that calls its function back recurses``() =
    let code =
      [ "e80b000000" (* 0x00: main: call f *)
        "e816000000" (* call g *)
        "c3" (* ret *)
        "cccccccccc" (* int3 *)
        "fff3" (* 0x10: f: push rbx *)
        "7405" (* je 0x19 *)
        "e927000000" (* jmp t *)
        "c3" (* 0x19: ret *)
        "cccccccccccc" (* int3 *)
        "b801000000" (* 0x20: g: mov eax,1 *)
        "c3" (* ret *)
        "cccccccccccccccccccc" (* int3 *)
        "8b45fc" (* 0x30: h: mov eax,[rbp-4] *)
        "c3" (* ret *)
        "cccccccccccccccccccccccc" (* int3 *)
        "85ff" (* 0x40: t: test edi,edi *)
        "7407" (* je 0x4b *)
        "ffcf" (* dec edi *)
        "e8c5ffffff" (* call f *)
        "c3" ] (* 0x4b: ret *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64")).Functions
    let cfg = fns[0x10UL].CFG
    let jmp =
      cfg.FindVertexBy(fun v ->
        not v.VData.Internals.IsAbstract
        && v.VData.Internals.LastInstruction.Address = 0x14UL)
    let kinds = cfg.GetSuccEdges jmp |> Array.map _.Label
    CollectionAssert.DoesNotContain(Seq.toArray fns.Addresses, 0x40UL)
    CollectionAssert.AreEqual([| InterJmpEdge |], kinds)

  /// Checks that the code that jumps past a function go on into is one
  /// fragment of their function: f jumps to X past g with rbx still pushed, X
  /// runs on to t, right past it, and f jumps to t past g as well. Nothing
  /// tells that a function starts at X or t, so f builds both as one fragment
  /// of its own.
  [<TestMethod>]
  member _.``Jumps past a function go on into one fragment``() =
    let code =
      [ "e80b000000" (* 0x00: main: call f *)
        "c3" (* ret *)
        "cccccccccccccccccccc" (* int3 *)
        "fff3" (* 0x10: f: push rbx *)
        "740a" (* je 0x1e *)
        "e817000000" (* call g *)
        "e932000000" (* 0x19: jmp t *)
        "e922000000" (* 0x1e: jmp X *)
        "cccccccccccccccccccccccccc" (* int3 *)
        "b801000000" (* 0x30: g: mov eax,1 *)
        "c3" (* ret *)
        "cccccccccccccccccccc" (* int3 *)
        "8b45fc" (* 0x40: h: mov eax,[rbp-4] *)
        "c3" (* ret *)
        "90" (* nop *)
        "b802000000" (* 0x45: X: mov eax,2 *)
        "909090909090" (* nop *)
        "31c0" (* 0x50: t: xor eax,eax *)
        "c3" ] (* ret *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64")).Functions
    let kinds = edgesFrom fns[0x10UL] 0x19UL
    let fragments = fns[0x10UL].Fragments |> Array.map (fun r -> r.Min, r.Max)
    CollectionAssert.DoesNotContain(Seq.toArray fns.Addresses, 0x45UL)
    CollectionAssert.DoesNotContain(Seq.toArray fns.Addresses, 0x50UL)
    Assert.AreEqual<CFGEdgeKind list>([ InterJmpEdge ], kinds)
    CollectionAssert.AreEqual([| (0x45UL, 0x52UL) |], fragments)

  /// Checks that a fragment that jumps on takes the code there in as well: f
  /// jumps to X past g with rbx still pushed, X jumps to t, right past it, and
  /// f jumps to t past g as well. Nothing tells that a function starts at X or
  /// t, so f builds both as fragments of its own, apart from each other.
  [<TestMethod>]
  member _.``A fragment that jumps on takes the code there in``() =
    let code =
      [ "e80b000000" (* 0x00: main: call f *)
        "c3" (* ret *)
        "cccccccccccccccccccc" (* int3 *)
        "fff3" (* 0x10: f: push rbx *)
        "740a" (* je 0x1e *)
        "e817000000" (* call g *)
        "e932000000" (* 0x19: jmp t *)
        "e922000000" (* 0x1e: jmp X *)
        "cccccccccccccccccccccccccc" (* int3 *)
        "b801000000" (* 0x30: g: mov eax,1 *)
        "c3" (* ret *)
        "cccccccccccccccccccc" (* int3 *)
        "8b45fc" (* 0x40: h: mov eax,[rbp-4] *)
        "c3" (* ret *)
        "90" (* nop *)
        "e906000000" (* 0x45: X: jmp t *)
        "cccccccccccc" (* int3 *)
        "31c0" (* 0x50: t: xor eax,eax *)
        "c3" ] (* ret *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64")).Functions
    let kinds = edgesFrom fns[0x10UL] 0x45UL
    let fragments = fns[0x10UL].Fragments |> Array.map (fun r -> r.Min, r.Max)
    CollectionAssert.DoesNotContain(Seq.toArray fns.Addresses, 0x45UL)
    CollectionAssert.DoesNotContain(Seq.toArray fns.Addresses, 0x50UL)
    Assert.AreEqual<CFGEdgeKind list>([ InterJmpEdge ], kinds)
    let expected = [| (0x45UL, 0x49UL); (0x50UL, 0x52UL) |]
    CollectionAssert.AreEqual(expected, fragments)

  /// Checks that code that a function jumps to past a hole, code that it does
  /// not reach, is a fragment of the function rather than a function: f jumps
  /// to t past code that nothing reaches, and nothing else jumps to t, so t
  /// stays in f, apart from the rest of its code.
  [<TestMethod>]
  member _.``Code past a hole that one function jumps to is its fragment``() =
    let code =
      [ "e80b000000" (* 0x00: main: call f *)
        "c3" (* ret *)
        "cccccccccccccccccccc" (* int3 *)
        "85ff" (* 0x10: f: test edi,edi *)
        "750c" (* jne t *)
        "b801000000" (* mov eax,1 *)
        "c3" (* ret *)
        "8b45fc" (* 0x1a: mov eax,[rbp-4] *)
        "c3" (* ret *)
        "9090" (* nop *)
        "31c0" (* 0x20: t: xor eax,eax *)
        "c3" ] (* ret *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64")).Functions
    let kinds = edgesFrom fns[0x10UL] 0x12UL
    let fragments = fns[0x10UL].Fragments |> Array.map (fun r -> r.Min, r.Max)
    CollectionAssert.DoesNotContain(Seq.toArray fns.Addresses, 0x20UL)
    CollectionAssert.DoesNotContain(List.toArray kinds, TailCallEdge)
    CollectionAssert.AreEqual([| (0x20UL, 0x22UL) |], fragments)

  /// Checks that code past a hole that two functions jump to is code of both:
  /// f jumps to t past code that nothing reaches, and so does g, which lies
  /// before f. Nothing else tells that a function starts at t, so each
  /// builds t as a fragment of its own.
  [<TestMethod>]
  member _.``Code past a hole that two functions jump to is code of both``() =
    let code =
      [ "e80b000000" (* 0x00: main: call g *)
        "e80e000000" (* call f *)
        "c3" (* ret *)
        "cccccccccc" (* int3 *)
        "e91b000000" (* 0x10: g: jmp t *)
        "cccccc" (* int3 *)
        "85ff" (* 0x18: f: test edi,edi *)
        "7514" (* jne t *)
        "b801000000" (* mov eax,1 *)
        "c3" (* ret *)
        "8b45fc" (* 0x22: mov eax,[rbp-4] *)
        "c3" (* ret *)
        "90909090909090909090" (* nop *)
        "31c0" (* 0x30: t: xor eax,eax *)
        "c3" ] (* ret *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64")).Functions
    let kinds = edgesFrom fns[0x18UL] 0x1aUL
    let fragmentsOf addr =
      fns[addr].Fragments |> Array.map (fun r -> r.Min, r.Max)
    CollectionAssert.DoesNotContain(Seq.toArray fns.Addresses, 0x30UL)
    CollectionAssert.DoesNotContain(List.toArray kinds, TailCallEdge)
    CollectionAssert.AreEqual([| (0x30UL, 0x32UL) |], fragmentsOf 0x10UL)
    CollectionAssert.AreEqual([| (0x30UL, 0x32UL) |], fragmentsOf 0x18UL)

  /// Checks that a fragment that two functions enter is built once, on its
  /// own, and joined to both: f and g jump to t past h, where only the
  /// builder of the fragment builds the block that both CFGs hold.
  [<TestMethod>]
  member _.``A fragment that two functions enter is built once``() =
    let code =
      [ "e80b000000" (* 0x00: main: call g *)
        "e80e000000" (* call f *)
        "e813000000" (* call h *)
        "c3" (* ret *)
        "e91b000000" (* 0x10: g: jmp t *)
        "cccccc" (* int3 *)
        "85ff" (* 0x18: f: test edi,edi *)
        "7514" (* jne t *)
        "b801000000" (* mov eax,1 *)
        "c3" (* ret *)
        "8b45fc" (* 0x22: h: mov eax,[rbp-4] *)
        "c3" (* ret *)
        "90909090909090909090" (* nop *)
        "31c0" (* 0x30: t: xor eax,eax *)
        "c3" ] (* ret *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let brew = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64"))
    let blockAt (fn: Function) =
      fn.CFG.FindVertexBy(fun v ->
        not v.VData.Internals.IsAbstract
        && v.VData.Internals.PPoint.Address = 0x30UL).VData
    let g, f = brew.Functions[0x10UL], brew.Functions[0x18UL]
    Assert.AreEqual<bool>(true, brew.Builders.IsFragment 0x30UL)
    Assert.AreSame(blockAt g, blockAt f)

  /// Checks that a fragment whose building fails fails the functions that
  /// enter it, as a callee that fails does: f branches past g, which main
  /// calls first, to t, which calls where no code lies, so t is broken, and
  /// so are f and main, which calls f, while g stays.
  [<TestMethod>]
  member _.``A fragment that fails to build fails its functions``() =
    let code =
      [ "e81b000000" (* 0x00: main: call g *)
        "e806000000" (* call f *)
        "c3" (* ret *)
        "cccccccccc" (* int3 *)
        "85ff" (* 0x10: f: test edi,edi *)
        "0f8518000000" (* jne 0x30 *)
        "b801000000" (* mov eax,1 *)
        "c3" (* ret *)
        "cccc" (* int3 *)
        "31c0c3" (* 0x20: g: xor eax,eax; ret *)
        String.replicate 13 "cc" (* int3 *)
        "e80000ff7f" (* 0x30: t: call 0x7fff0035 *)
        "c3" ] (* ret *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64")).Functions
    CollectionAssert.AreEqual([| 0x20UL |], Seq.toArray fns.Addresses)

  /// Checks that code that a function jumps to past nothing but padding is
  /// code of the function: f jumps to t past nops alone, so t lies amid f.
  [<TestMethod>]
  member _.``A jump past padding alone takes the code in``() =
    let code =
      [ "e80b000000" (* 0x00: main: call f *)
        "c3" (* ret *)
        "cccccccccccccccccccc" (* int3 *)
        "85ff" (* 0x10: f: test edi,edi *)
        "750c" (* jne t *)
        "b801000000" (* mov eax,1 *)
        "c3" (* ret *)
        "909090909090" (* nop *)
        "31c0" (* 0x20: t: xor eax,eax *)
        "c3" ] (* ret *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64")).Functions
    let kinds = edgesFrom fns[0x10UL] 0x12UL
    CollectionAssert.DoesNotContain(Seq.toArray fns.Addresses, 0x20UL)
    CollectionAssert.DoesNotContain(List.toArray kinds, TailCallEdge)
    Assert.AreEqual(0, fns[0x10UL].Fragments.Length)

  /// Checks that code below its entry that a function jumps to is a fragment
  /// of it, though a function that it calls jumps there as well: f calls g
  /// and jumps to t, and g jumps to t over h, both with rbx still pushed.
  /// Nothing tells that a function starts at t, so f builds t as a fragment
  /// of its own, as g does.
  [<TestMethod>]
  member _.``Code below the entry that a callee jumps to is a fragment``() =
    let code =
      [ "e81b000000" (* 0x00: main: call h *)
        "e836000000" (* call f *)
        "c3" (* ret *)
        "cccccccccc" (* int3 *)
        "fff3" (* 0x10: g: push rbx *)
        "e919000000" (* jmp t *)
        "cccccccccccccccccc" (* int3 *)
        "b801000000" (* 0x20: h: mov eax,1 *)
        "c3" (* ret *)
        "cccccccccccccccccccc" (* int3 *)
        "31c0" (* 0x30: t: xor eax,eax *)
        "c3" (* ret *)
        "cccccccccccccccccccccccccc" (* int3 *)
        "fff3" (* 0x40: f: push rbx *)
        "740a" (* je 0x4e *)
        "e8c7ffffff" (* call g *)
        "e9e2ffffff" (* 0x49: jmp t *)
        "e9bdffffff" ] (* 0x4e: jmp g *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64")).Functions
    let cfg = fns[0x40UL].CFG
    let jmp =
      cfg.FindVertexBy(fun v ->
        not v.VData.Internals.IsAbstract
        && v.VData.Internals.LastInstruction.Address = 0x49UL)
    let kinds = cfg.GetSuccEdges jmp |> Array.map _.Label
    CollectionAssert.DoesNotContain(Seq.toArray fns.Addresses, 0x30UL)
    CollectionAssert.AreEqual([| InterJmpEdge |], kinds)

  [<TestMethod>]
  member _.``Stopped builders release replayable blocks and resume``() =
    let bytes = readZippedBinary "elf_x64_jmptbl"
    let brew = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64"))
    let builder, vertex =
      brew.Builders.Values
      |> Array.filter (fun b -> b.BuilderState = Finished && not b.IsExternal)
      |> Array.pick (fun b ->
        let builder = brew.Builders[b.EntryPoint]
        builder.Context.CFG.Vertices
        |> Array.tryFind (fun v -> not v.VData.Internals.IsAbstract)
        |> Option.map (fun v -> builder, v))
    builder.ReInitialize()
    builder.Authorize()
    let block = vertex.VData
    let before = block.IR.Statements.ToArray()
    let cp = builder.Context.CP
    Assert.AreEqual<bool>(true, block.HoldsStatements)
    builder.Stop()
    Assert.AreEqual<bool>(false, block.HoldsStatements)
    builder.Authorize()
    Assert.AreEqual<bool>(true, cp.State.IsVertexPending vertex)
    CollectionAssert.AreEqual(before, block.IR.Statements.ToArray())
    builder.StartVerifying()
    builder.Finalize()

  /// Checks that a worker lets go of what it built before it reports the
  /// function, as the manager may take long to get to it, but keeps a function
  /// with a jump table whole, as the manager may find a gap in it to go on
  /// with.
  [<TestMethod>]
  member _.``Reported functions let go unless a gap may follow``() =
    let bytes = readZippedBinary "elf_x64_jmptbl"
    let brew = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64"))
    let holdsAfterReport hasTable =
      let builder =
        brew.Builders.Values
        |> Array.filter (fun b -> b.BuilderState = Finished && not b.IsExternal)
        |> Array.map (fun b -> brew.Builders[b.EntryPoint])
        |> Array.find (fun b -> (b.Context.JumpTables.Count > 0) = hasTable)
      let blocks =
        builder.Context.CFG.Vertices
        |> Array.map _.VData
        |> Array.filter (fun bbl -> not bbl.Internals.IsAbstract)
      builder.ReInitialize()
      builder.Authorize()
      builder.Context.PrepareToBuild()
      for bbl in blocks do bbl.IR |> ignore
      builder.Context.ReleaseBefore MoveOn
      blocks |> Array.exists _.HoldsStatements
    Assert.AreEqual<bool>(false, holdsAfterReport false)
    Assert.AreEqual<bool>(true, holdsAfterReport true)

  /// Checks that the factory of a done function takes its blocks back from
  /// the CFG, the very ones, once something asks for them, and has no other
  /// block unless the function has a jump table, in which gap analysis may
  /// come to need those that the scans have cut.
  [<TestMethod>]
  member _.``Factories of done functions find the blocks of the CFG``() =
    let bytes = readZippedBinary "elf_x64_jmptbl"
    let brew = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64"))
    let contexts =
      brew.Builders.Values
      |> Array.filter (fun b -> b.BuilderState = Finished && not b.IsExternal)
      |> Array.map (fun b -> brew.Builders[b.EntryPoint].Context)
    Assert.AreNotEqual<int>(0, contexts.Length)
    for ctx in contexts do
      let blocks =
        ctx.CFG.Vertices
        |> Array.map _.VData
        |> Array.filter (fun bbl -> not bbl.Internals.IsAbstract)
      let others = ctx.BBLFactory.Count - blocks.Length
      Assert.AreEqual<bool>(true, others >= 0)
      Assert.AreEqual<bool>(true, (others = 0 || ctx.JumpTables.Count > 0))
      for bbl in blocks do
        Assert.AreSame(bbl, ctx.BBLFactory.Find bbl.Internals.PPoint)

  /// Each round of identification asks every finished builder for its
  /// function, which stays the same until the builder finishes again.
  [<TestMethod>]
  member _.``A finished builder makes its function once per finish``() =
    let bytes = readZippedBinary "elf_x64_jmptbl"
    let brew = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64"))
    let isFinishedInternal (builder: ICFGBuildable<_, _>) =
      builder.BuilderState = Finished && not builder.IsExternal
    let builder =
      brew.Builders.Values
      |> Array.pick (function
        | :? ICFGBuildable<DummyContext, DummyContext> as builder
          when isFinishedInternal builder -> Some builder
        | _ -> None)
    let fn = builder.ToFunction()
    Assert.AreSame(fn, builder.ToFunction())
    builder.ReInitialize()
    builder.Authorize()
    builder.StartVerifying()
    builder.Finalize()
    Assert.AreNotSame(fn, builder.ToFunction())

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew reads a jump table past holes at the next function``() =
    (* Like the dummy entries above, the holes point to the end of pick, but no
       padding follows pick, so they point right at next. The table still goes
       on after them. *)
    let fn = (recoverFunctions "elf_x86_nopadjmptbl")[0x401130UL]
    let targets = [ 0x40113bUL; 0x401141UL; 0x401147UL ]
    let expected = [ 0x400118UL, 5, targets ]
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, jumpTablesOf fn)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew follows a jump table into a cold part``() =
    (* Case 1 of pick lies in a cold part below pick, which carries on the frame
       of pick from its jump, so it belongs to the table like any other case. *)
    let fn = (recoverFunctions "elf_x86_coldjmptbl")[0x401176UL]
    let targets = [ 0x401174UL; 0x401184UL; 0x40118bUL; 0x401192UL ]
    let expected = [ 0x400118UL, 4, targets ]
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, jumpTablesOf fn)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew follows a jump table into a frameless cold part``() =
    (* pick runs without a frame, so the FDE of its cold part restates nothing,
       as that of a function does not. But the FDE follows that of pick and the
       part lies below pick, so case 1 belongs to the table like any other. *)
    let fn = (recoverFunctions "elf_x64_framelesscold")[0x40100eUL]
    let targets = [ 0x401000UL; 0x40102aUL; 0x401030UL; 0x401036UL ]
    let expected = [ 0x402000UL, 4, targets ]
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, jumpTablesOf fn)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A jump table goes on past a case in a part split off``() =
    (* As above, but no frame tells that the part below pick, where case 1 goes,
       belongs to pick: its range check goes there as well. *)
    let bytes = readZippedBinary "elf_x64_framelesscold"
    (ByteArray.ofHexString "00000000").CopyTo(bytes, 0x2018)
    let fns = brewUncovered (BinHandle.LoadFileBytes(bytes, ISA "x64"))
    let targets = [ 0x401000UL; 0x40102aUL; 0x401030UL; 0x401036UL ]
    let expected = [ 0x402000UL, 4, targets ]
    let actual = jumpTablesOf fns[0x40100eUL]
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, actual)

  (* The case that never comes goes to 0x401006 here, where a cold part of pick
     without any code would lie, which clamp.cold, the cold part of clamp,
     starts at. It is no code of pick, so the entry adds no edge, wherever it
     comes in the table, and the table goes on past it. *)
  [<DataRow(0)>]
  [<DataRow(2)>]
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A jump table goes on past the cold part of another``(hole) =
    let bytes = readZippedBinary "elf_x64_framelesscold"
    let entry = 0x2000 + hole * 4 (* in the table at 0x402000 *)
    (ByteArray.ofHexString "06f0ffff").CopyTo(bytes, entry)
    let fns = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64")).Functions
    let targets = [ 0x40102aUL; 0x401000UL; 0x401030UL; 0x401036UL ]
    let expected = [ 0x402000UL, 4, List.removeAt hole targets |> List.sort ]
    let actual = jumpTablesOf fns[0x40100eUL]
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, actual)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A folded table starts past an empty entry of another``() =
    (* The code of pick checks no range, and folds the smallest index, two, into
       the address of its table, so the address lies two entries before it, in
       that of another function: an entry that goes to the cold part of clamp,
       at 0x401006, whose FDE starts mid-frame here, and one that goes amid
       clamp. *)
    let bytes = readZippedBinary "elf_x64_framelesscold"
    let patch (offset: int) hex =
      (ByteArray.ofHexString hex).CopyTo(bytes, offset)
    patch 0x100e (String.replicate 12 "90") (* pick: no range check *)
    patch 0x2000 "06f0ffff44f0ffff" (* 0x401006 and 0x401044 *)
    patch 0x2008 "2af0ffff30f0ffff" (* cases 2 and 3: 0x40102a and 0x401030 *)
    patch 0x2010 "36f0ffff" (* case 4: 0x401036 *)
    patch 0x2091 "0e10" (* the FDE of clamp.cold: def_cfa_offset 16 *)
    let fns = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64")).Functions
    let targets = [ 0x40102aUL; 0x401030UL; 0x401036UL ]
    let expected = [ 0x402008UL, 3, targets ]
    let actual = jumpTablesOf fns[0x40100eUL]
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, actual)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A jump table of a cold part starts with a case in the part``() =
    (* The cold part of pick, at 0x401000, holds the whole switch here, and the
       first two cases along with it. They lie out of the range of pick, yet
       they are no cases of another function, which the table would start past.
       The part takes the place of clamp.cold, whose FDE goes past the code. *)
    let bytes = readZippedBinary "elf_x64_framelesscold"
    let patch (offset: int) hex =
      (ByteArray.ofHexString hex).CopyTo(bytes, offset)
    patch 0x1000 "486304814801c8ffe0" (* movsxd; add rax,rcx; jmp rax *)
    patch 0x1009 "c3c3c3" (* cases 1 and 2: ret, and one more *)
    patch 0x1011 "488d0de80f0000" (* pick: lea rcx,[rip+0xfe8], the table *)
    patch 0x1018 "85ff0f88e0ffffff" (* test edi,edi; js 0x401000 *)
    patch 0x1020 (String.replicate 10 "90")
    patch 0x103c "31c0c3" (* clamp: xor eax,eax; ret *)
    patch 0x2000 "09f0ffff0af0ffff" (* cases 1 and 2: 0x401009 and 0x40100a *)
    patch 0x2064 "0c000000000e1000" (* the FDE of pick.cold: 12 bytes, CFA 16 *)
    patch 0x2088 "deefffff01000000" (* the FDE of clamp.cold: 0x401066 *)
    let fns = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64")).Functions
    let targets = [ 0x401009UL; 0x40100aUL; 0x401030UL; 0x401036UL ]
    let expected = [ 0x402000UL, 4, targets ]
    let actual = jumpTablesOf fns[0x40100eUL]
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, actual)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A jump table goes on past where the cold parts end``() =
    (* As above, but the entry goes to where the last cold part, clamp.cold,
       ends, at 0x40100c: only a nop lies there, as die starts past it here. *)
    let bytes = readZippedBinary "elf_x64_framelesscold"
    let patch (offset: int) hex =
      (ByteArray.ofHexString hex).CopyTo(bytes, offset)
    patch 0x2008 "0cf0ffff" (* case 3 of pick: 0x40100c, less 0x402000 *)
    patch 0x1002 "07000000" (* the call of die, at 0x40100d now *)
    patch 0x100c "90f4" (* nop; die: hlt *)
    patch 0x2038 "d5efffff01000000" (* the FDE of die: one byte *)
    let fns = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64")).Functions
    let targets = [ 0x401000UL; 0x40102aUL; 0x401036UL ]
    let expected = [ 0x402000UL, 4, targets ]
    let actual = jumpTablesOf fns[0x40100eUL]
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, actual)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A jump to the cold part of another never comes``() =
    (* The range check of pick goes to 0x401006 here, where clamp.cold, the cold
       part of clamp, starts, as if the values out of the range never came, so
       pick only goes on past the jump. clamp jumps there all the same. *)
    let bytes = readZippedBinary "elf_x64_framelesscold"
    (ByteArray.ofHexString "0f87ecffffff").CopyTo(bytes, 0x1014)
    let fns = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64")).Functions
    let holdsPart (fn: Function) =
      fn.CFG.Vertices
      |> Array.exists (fun v -> v.VData.Internals.PPoint.Address = 0x401006UL)
    let pick, clamp = fns[0x40100eUL], fns[0x40103cUL]
    Assert.AreEqual<CFGEdgeKind list>([ InterCJmpFalseEdge ],
                                      edgesFrom pick 0x401014UL)
    Assert.AreEqual<bool>(false, holdsPart pick)
    Assert.AreEqual<bool>(true, holdsPart clamp)

  [<TestMethod>]
  member _.``BinaryBrew keeps a frameless cold part in its function``() =
    (* The cold part of pick is no function of its own, though its FDE looks
       like that of one, so the range check of pick enters it rather than
       calls it as its tail. *)
    let fns = recoverFunctions "elf_x64_framelesscold"
    let expected = [ InterCJmpTrueEdge; InterCJmpFalseEdge ]
    Assert.AreEqual<bool>(false, Seq.contains 0x401000UL fns.Addresses)
    let actual = edgesFrom fns[0x40100eUL] 0x401014UL
    Assert.AreEqual<CFGEdgeKind list>(expected, actual)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A function within another one is none``() =
    (* The range check of pick goes to case 0 here, so only the jump table of
       pick leads to its part at 0x401000, whose FDE looks like that of a
       function, as for the cases that throw in DuckDB. *)
    let bytes = readZippedBinary "elf_x64_framelesscold"
    (ByteArray.ofHexString "0f8710000000").CopyTo(bytes, 0x1014)
    let fns = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64")).Functions
    let targets = [ 0x401000UL; 0x40102aUL; 0x401030UL; 0x401036UL ]
    let expected = [ 0x402000UL, 4, targets ]
    let actual = jumpTablesOf fns[0x40100eUL]
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, actual)
    Assert.AreEqual<bool>(false, Seq.contains 0x401000UL fns.Addresses)

  [<TestMethod>]
  member _.``BinaryBrew keeps a named cold part out of its functions``() =
    (* A symbol names clamp.cold a function, as GCC names every cold part, but
       the FDE of clamp.cold follows that of clamp, the part lies below clamp,
       and clamp jumps into it, so it carries on clamp. *)
    let fns = recoverFunctions "elf_x64_framelesscold"
    Assert.AreEqual<bool>(false, Seq.contains 0x401006UL fns.Addresses)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew keeps in its function a jump to a named cold part``() =
    (* clamp runs without a frame, so its jumps to clamp.cold leave as deep in
       its frame as a tail call does, and here clamp.cold is taken for a
       function besides. Yet the FDE of clamp.cold follows that of clamp and the
       part lies below clamp, so both jumps stay in clamp. *)
    let fns = recoverFunctionsAlsoAt "elf_x64_framelesscold" [| 0x401006UL |]
    let fn = fns[0x40103cUL]
    let onCondition = [ InterCJmpTrueEdge; InterCJmpFalseEdge ]
    Assert.AreEqual<CFGEdgeKind list>(onCondition, edgesFrom fn 0x40103eUL)
    Assert.AreEqual<CFGEdgeKind list>([ InterJmpEdge ], edgesFrom fn 0x40104cUL)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A function that others call is no part of one``() =
    (* The code at 0x401006 lies where a part of clamp would, and clamp jumps
       there, but _start calls it here instead of pick, so it is a function that
       clamp calls as its tail, as png_default_warning of libpng is. *)
    let bytes = readZippedBinary "elf_x64_framelesscold"
    (ByteArray.ofHexString "e8abffffff").CopyTo(bytes, 0x1056)
    let fns = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64")).Functions
    let clamp = fns[0x40103cUL]
    let holdsPart =
      clamp.CFG.Vertices
      |> Array.exists (fun v ->
        let bbl = v.VData.Internals
        not bbl.IsAbstract && bbl.PPoint.Address = 0x401006UL)
    Assert.AreEqual<bool>(true, Seq.contains 0x401006UL fns.Addresses)
    Assert.AreEqual<bool>(false, holdsPart)
    Assert.AreEqual<CFGEdgeKind list>([ TailCallEdge ],
                                      edgesFrom clamp 0x40104cUL)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``The code of a part ends where another frame starts``() =
    (* The part of pick at 0x401000, which its range check jumps to, ends
       without a jump or a return, as code does that GCC finds unreachable. The
       part of clamp follows at 0x401006, which is no code of pick. *)
    let blocksOf code =
      let bytes = readZippedBinary "elf_x64_framelesscold"
      (ByteArray.ofHexString code).CopyTo(bytes, 0x1000)
      (ByteArray.ofHexString "c390").CopyTo(bytes, 0x100c) (* die: ret; nop *)
      let hdl = BinHandle.LoadFileBytes(bytes, ISA "x64")
      let pick = BinaryBrew(hdl).Functions[0x40100eUL]
      pick.CFG.Vertices
      |> Array.choose (fun v ->
        let bbl = v.VData.Internals
        if bbl.IsAbstract || bbl.Range.Min >= 0x40100cUL then None
        else Some(bbl.Range.Min, bbl.Range.Max))
      |> Array.sort
      |> Array.toList
    let actual =
      [ "b80100000090" (* mov eax,1; nop *)
        "e80700000090" (* call die; nop *)
        "90e808000000" (* nop; call pick *)
        "740190909090" ] (* je past the first of four nops *)
      |> List.map blocksOf
    let expected =
      [ [ 0x401000UL, 0x401005UL ]
        [ 0x401000UL, 0x401004UL; 0x401005UL, 0x401005UL ]
        [ 0x401000UL, 0x401005UL ]
        [ 0x401000UL, 0x401001UL
          0x401002UL, 0x401002UL
          0x401003UL, 0x401005UL ] ]
    Assert.AreEqual<(Addr * Addr) list list>(expected, actual)

  [<TestMethod>]
  member _.``A call does not return past its cold part``() =
    (* die returns here, as errfinish of PostgreSQL does on a mere warning, and
       the cold part of pick calls it last. The cold part of clamp follows, so
       a return would run on into a part of another function. *)
    let bytes = readZippedBinary "elf_x64_framelesscold"
    (ByteArray.ofHexString "c390").CopyTo(bytes, 0x100c) (* ret; nop *)
    let hdl = BinHandle.LoadFileBytes(bytes, ISA "x64")
    let pick = BinaryBrew(hdl).Functions[0x40100eUL]
    let actual = summarizeCall pick 0x401001UL
    let expected = NotNoRet, 0, false
    Assert.AreEqual<NonReturningStatus * int * bool>(expected, actual)

  [<TestMethod>]
  member _.``A function ending in a call does not return``() =
    (* last calls popped, which returns, with its last instruction here, and
       _start follows, so the call and thus last never return. *)
    let expected = [ NotNoRet; NoRet ]
    let actual = judgeCallEndingLast 6uy
    Assert.AreEqual<NonReturningStatus list>(expected, actual)

  [<TestMethod>]
  member _.``A frame that ends amid a call tells nothing of its return``() =
    (* The FDE of last ends amid the call here, as it does not describe the
       code there, so nothing says that the call never returns. *)
    let expected = [ NotNoRet; NotNoRet ]
    let actual = judgeCallEndingLast 5uy
    Assert.AreEqual<NonReturningStatus list>(expected, actual)

  [<TestMethod>]
  member _.``A function jumping through a table of functions returns``() =
    (* pick ends in a jump through a table of functions here, as pfree of
       PostgreSQL does. The recovery reads the first two entries of the table,
       which lead to die, but the jump may well read others, which lead to
       functions that return. *)
    let bytes = readZippedBinary "elf_x64_framelesscold"
    let patch (offset: int) hex =
      (ByteArray.ofHexString hex).CopyTo(bytes, offset)
    patch 0x102a (String.replicate 18 "cc") (* int3 past the jump *)
    patch 0x2000 "0cf0ffff0cf0ffff" (* die, twice *)
    let hdl = BinHandle.LoadFileBytes(bytes, ISA "x64")
    let pick = BinaryBrew(hdl).Functions[0x40100eUL]
    let entries = pick.JumpTables |> Array.map _.NumEntries |> Array.toList
    let expected = [ 2 ], NotNoRet
    let actual = entries, pick.NoRet
    Assert.AreEqual<int list * NonReturningStatus>(expected, actual)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew reads a jump table right before an import stub``() =
    (* late ends the code of the binary, where the PLT stub of error follows,
       so the function that comes after late is an import. *)
    let fn = (recoverFunctions "elf_x64_sharednoret")[0x2013a3UL]
    let expected = [ 0x200360UL, 2, [ 0x2013bbUL; 0x2013c1UL ] ]
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, jumpTablesOf fn)

  [<TestMethod>]
  member _.``BinaryBrew starts a nested jump table at its first case``() =
    (* Cases 4 to 9 of pick switch again on the same register, which GCC thus
       knows to hold 4 to 9 there. Instead of checking the range, it folds case
       4 into the table address, which points four entries before the inner
       table, into the outer one. *)
    let fn = (recoverFunctions "elf_x86_nestedjmptbl")[0x4011d4UL]
    let outer =
      [ 0x4011f6UL; 0x4011fdUL; 0x401205UL; 0x40120eUL; 0x401217UL; 0x401262UL ]
    let inner =
      [ 0x401223UL; 0x40122bUL; 0x401235UL; 0x401241UL; 0x40124dUL; 0x401259UL ]
    let expected = [ 0x400118UL, 11, outer; 0x400144UL, 6, inner ]
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, jumpTablesOf fn)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew leaves a range-checked jump table in place``() =
    (* Only case 2 of checked reaches its second switch on the same register,
       but that switch checks its range itself and so needs no enclosing switch
       to bound it: its table starts at case 0, where the code computes it. *)
    let fn = (recoverFunctions "elf_x86_samevarjmptbl")[0x401154UL]
    let outer = [ 0x401167UL; 0x40116dUL; 0x401173UL; 0x401179UL ]
    let inner = [ 0x401185UL; 0x40118bUL; 0x401191UL; 0x401197UL ]
    let expected = [ 0x400130UL, 4, outer; 0x400140UL, 4, inner ]
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, jumpTablesOf fn)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew rebases no jump table on an entry past a table end``() =
    (* The second table of overread follows the first right away, so reading
       on past the end of the first one, which is not known yet, reaches the
       second jump through what is the first entry of the second table. *)
    let fn = (recoverFunctions "elf_x86_samevarjmptbl")[0x4011a0UL]
    let outer = [ 0x4011b0UL; 0x4011b6UL; 0x4011bcUL ]
    let inner = [ 0x4011c9UL; 0x4011d0UL ]
    let expected = [ 0x400118UL, 3, outer; 0x400124UL, 2, inner ]
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, jumpTablesOf fn)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew bounds a jump table by a strict range check``() =
    (* strict leaves its first switch through jae when its index reaches 4, so
       the index takes 0 to 3 alone, and the second table, right after the
       first, holds none of its entries. *)
    let fn = (recoverFunctions "elf_x86_jccjmptbl")[0x4011a8UL]
    let outer = [ 0x4011bbUL; 0x4011c1UL; 0x4011c7UL; 0x4011cdUL ]
    let inner = [ 0x4011d9UL; 0x4011dfUL; 0x4011e5UL; 0x4011ebUL ]
    let expected = [ 0x400118UL, 4, outer; 0x400128UL, 4, inner ]
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, jumpTablesOf fn)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew bounds a jump table by the branch its check takes``() =
    (* taken reaches its first switch through jb, the branch its range check
       takes, so it is that branch that bounds the index to 0 to 3. *)
    let fn = (recoverFunctions "elf_x86_jccjmptbl")[0x4011f4UL]
    let outer = [ 0x40120aUL; 0x401210UL; 0x401216UL; 0x40121cUL ]
    let inner = [ 0x401228UL; 0x40122eUL; 0x401234UL; 0x40123aUL ]
    let expected = [ 0x40013cUL, 4, outer; 0x40014cUL, 4, inner ]
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, jumpTablesOf fn)

  [<TestMethod>]
  member _.``BinaryBrew bounds a jump table by a signed range check``() =
    (* nested checks its index with js and jge, signed comparisons, before it
       switches twice on it, folding case 4 into its second table address as
       the nested fixture does. *)
    let fn = (recoverFunctions "elf_x86_jccjmptbl")[0x401243UL]
    let outer =
      [ 0x401257UL; 0x40125dUL; 0x401263UL; 0x401269UL; 0x40126fUL; 0x40129aUL ]
    let inner =
      [ 0x401276UL; 0x40127cUL; 0x401282UL; 0x401288UL; 0x40128eUL; 0x401294UL ]
    let expected = [ 0x400160UL, 11, outer; 0x40018cUL, 6, inner ]
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, jumpTablesOf fn)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew bounds a jump table by checks on its phi operands``() =
    (* Both ways into the first switch of dup compute and check the index on
       their own, so the switch reads a phi of the two, which neither check
       reads. Each check still bounds the operand of its own way in. *)
    let fn = (recoverFunctions "elf_x86_phijmptbl")[0x40113cUL]
    let expected = [ 0x400118UL, Some 4; 0x400128UL, Some 4 ]
    let actual =
      fn.JumpTables
      |> Array.sortBy (fun jmptbl -> jmptbl.InsAddr)
      |> Array.map (fun jmptbl ->
        jmptbl.TableAddress, jmptbl.AdmittedEntryCount)
      |> Array.toList
    Assert.AreEqual<(Addr * int option) list>(expected, actual)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew bounds no jump table an unrelated check reaches``() =
    (* One way into the switch of other checks the index for zero, but the
       other checks the second argument, which leaves the index unbounded. *)
    let fn = (recoverFunctions "elf_x86_bypassjmptbl")[0x401140UL]
    let jmptbl = Array.exactlyOne fn.JumpTables
    Assert.AreEqual<int option>(None, jmptbl.AdmittedEntryCount)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew bounds no jump table an unchecked edge reaches``() =
    (* One way into the switch of skip checks the index for zero, but the
       other falls through to it with an index read from the second argument,
       which nothing checks. *)
    let fn = (recoverFunctions "elf_x86_bypassjmptbl")[0x401171UL]
    let jmptbl = Array.exactlyOne fn.JumpTables
    Assert.AreEqual<int option>(None, jmptbl.AdmittedEntryCount)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew keeps a gap switch whose case enters live code``() =
    (* The second switch of gap lies in dead code, which only a gap analysis
       recovers, and its case 1 jumps into the middle of a block that the
       function reaches. Scanning case 1 divides that block, which the gap
       analysis leaves whole, so the jump must not make a block of its own
       there: the two would overlap, and case 1 would take the blame. *)
    let fn = (recoverFunctions "elf_x86_gapjmptbl")[0x401140UL]
    let live = [ 0x401150UL; 0x401156UL; 0x40115cUL; 0x401162UL ]
    let dead = [ 0x40117cUL; 0x401182UL; 0x401186UL; 0x40118cUL ]
    let expected = [ 0x40012cUL, 4, live; 0x400118UL, 4, dead ]
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, jumpTablesOf fn)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew analyzes gaps once identification finds no more``() =
    (* The second switch of gap lies in dead code, which only a gap analysis
       recovers. A gap may hold a function that the identification is yet to
       find in what has been built, so the analysis waits until it finds no
       more, and then recovers the switch all the same. The code of a gap may
       in turn lead to a function past which only the identification finds
       one, so the identification goes through what the gaps have built. *)
    let bytes = readZippedBinary "elf_x86_gapjmptbl"
    let hdl = BinHandle.LoadFileBytes(bytes, ISA "x64")
    let found =
      FunctionIdentification(hdl, ExceptionInfo hdl) :> IFunctionIdentifiable
    let seen = ResizeArray()
    let identification =
      { new IIncrementalFunctionIdentifiable with
          member _.Identify() = found.Identify()
          member _.IdentifyMore fns =
            fns
            |> Array.filter (fun fn -> fn.EntryPoint = 0x401140UL)
            |> Array.iter (fun fn -> seen.Add(jumpTablesOf fn))
            [||] }
    let strategy = CFGRecovery(hdl.ISA, CFGRecoveryOptions.Default)
    let fn = BinaryBrew(hdl, identification, strategy).Functions[0x401140UL]
    let live = [ 0x401150UL; 0x401156UL; 0x40115cUL; 0x401162UL ]
    let dead = [ 0x40117cUL; 0x401182UL; 0x401186UL; 0x40118cUL ]
    let beforeGaps = [ 0x40012cUL, 4, live ]
    let expected = [ 0x40012cUL, 4, live; 0x400118UL, 4, dead ]
    Assert.AreEqual<int>(2, seen.Count)
    Assert.AreEqual<(Addr * int * Addr list) list>(beforeGaps, seen[0])
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, seen[1])
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, jumpTablesOf fn)

  /// Checks that an identification that reads each function as soon as the
  /// recovery has built it reads every function that the recovery builds
  /// while it identifies, before the function lets go of the statements of
  /// its blocks.
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``An eager identification reads functions before they let go``() =
    let bytes = readZippedBinary "elf_x64_jmptbl"
    let hdl = BinHandle.LoadFileBytes(bytes, ISA "x64")
    let found =
      FunctionIdentification(hdl, ExceptionInfo hdl) :> IFunctionIdentifiable
    let holding = ConcurrentDictionary<Addr, bool>()
    let holdsStatements (fn: Function) =
      fn.CFG.Vertices
      |> Array.forall (fun v ->
        v.VData.Internals.IsAbstract || v.VData.HoldsStatements)
    let identification =
      { new IEagerFunctionIdentifiable with
          member _.Identify() = found.Identify()
          member _.IdentifyMore _ = [||]
          member _.ReadBuilt fn = holding[fn.EntryPoint] <- holdsStatements fn }
    let strategy = CFGRecovery(hdl.ISA, CFGRecoveryOptions.Default)
    let entries =
      BinaryBrew(hdl, identification, strategy).Functions.Sequence
      |> Seq.filter (fun fn -> not fn.IsExternal)
      |> Seq.map _.EntryPoint
      |> Seq.toList
    let wasReadHolding addr =
      match holding.TryGetValue addr with
      | true, holds -> holds
      | false, _ -> false
    Assert.AreNotEqual<int>(0, entries.Length)
    Assert.AreEqual<bool>(true, entries |> List.forall wasReadHolding)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew drops an entry that jumps through its own table``() =
    (* Nothing bounds the index of pick, so its table is read past its twelve
       entries. The word after them points to the last byte of a jmp, where
       the bytes decode as a jump through the middle of the table. Ending the
       table before that jump would drop the entry that leads to it, so it is
       the entry that is bogus, and the table keeps its twelve entries. *)
    let fn = (recoverFunctions "elf_x86_overrunjmptbl")[0x401150UL]
    let low =
      [ 0x40115eUL; 0x401164UL; 0x40116aUL; 0x401170UL; 0x401176UL; 0x40117cUL ]
    let high =
      [ 0x401182UL; 0x401188UL; 0x40118eUL; 0x401194UL; 0x40119aUL; 0x4011a0UL ]
    let expected = [ 0x400118UL, 12, low @ high ]
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, jumpTablesOf fn)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew forgets table entries a rebuild no longer reads``() =
    (* f reaches its second switch after a call, which the first build here
       takes to never return, so the first table reaches the switch instead,
       through the entry it reads past its end. That entry takes the blame,
       and the next build reaches the switch past the call alone, so the entry
       must not take the blame again, or the builds would never end. *)
    let resets = ref 0
    let contexts = countingContexts resets
    let strategy = wrapStrategy (noReturnUntilReset resets) contexts
    let fn = (recoverFunctionsWith "elf_x86_rebuildjmptbl" strategy)[0x40112cUL]
    let first = [ 0x40113eUL; 0x401144UL ]
    let second = [ 0x40114fUL; 0x40115fUL ]
    let expected = [ 0x400118UL, 2, first; 0x400120UL, 2, second ]
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, jumpTablesOf fn)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew reads a jump table past its range check``() =
    (* The check in front of the switch of dead admits five entries, yet its
       table holds seven, as Clang emits at -O0 when the condition of a loop
       keeps the last cases of the switch in it out. Those cases are dead, but
       their entries still belong to the table. *)
    let fn = (recoverFunctions "elf_x86_deadjmptbl")[0x401138UL]
    let live = [ 0x401148UL; 0x40114eUL; 0x401154UL; 0x40115aUL; 0x401160UL ]
    let dead = [ 0x401166UL; 0x40116cUL ]
    let expected = [ 0x400118UL, 7, live @ dead ]
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, jumpTablesOf fn)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew blames a split block on the entry that made it``() =
    (* The second table of f is read past its end, into a word that points
       into a mov, from which the bytes decode into code that runs on to the
       last case of the first table. Reaching that case later splits the code,
       but the part before the case still comes from the word, so the word,
       not the case, takes the blame for overlapping the mov. *)
    let fn = (recoverFunctions "elf_x86_splitjmptbl")[0x401140UL]
    let first = [ 0x401159UL; 0x40115fUL; 0x401165UL; 0x40116bUL; 0x40117dUL ]
    let second = [ 0x401171UL; 0x401177UL ]
    let expected = [ 0x400128UL, 5, first; 0x400118UL, 2, second ]
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, jumpTablesOf fn)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew recovers a jump table once per build``() =
    (* Nothing bounds the index of pick, so its table is read past its three
       entries, into a word that points into mov ecx, 5. From there, the bytes
       decode as add eax, 0x48000000, which takes in the REX.W of the movsxd,
       so the code reads the entry zero-extended and runs on to the same jump.
       Analyzed again, the jump reads the same table that way, whose first
       entry then leads nowhere. Giving up that reading must not drop the
       table that the build is still recovering. *)
    let bytes = readZippedBinary "elf_x64_jmptbl"
    let code =
      [ "488d1523000000" (* 0x00: lea rdx,[rip+0x23] *)
        "89ff" (* mov edi,edi *)
        "b905000000" (* mov ecx,5 *)
        "486304ba" (* movsxd rax,[rdx+rdi*4] *)
        "488d0442" (* lea rax,[rdx+rax*2] *)
        "ffe0" (* jmp rax *)
        "b80a000000c3" (* 0x18: mov eax,10; ret *)
        "b80b000000c3" (* 0x1e: mov eax,11; ret *)
        "b80c000000c3" (* 0x24: mov eax,12; ret *)
        "f7fffffffafffffffdffffff" (* 0x2a: halved offsets of the cases *)
        "f0ffffff" ] (* the halved offset of mov ecx,5 + 1 *)
    (ByteArray.ofHexString(String.concat "" code)).CopyTo(bytes, 0x300)
    let fns = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64")).Functions
    let expected = [ 0x20132aUL, 3, casesFrom 0x201318UL 6 3 ]
    let actual = jumpTablesOf fns[0x201300UL]
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, actual)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew takes the jump table of a function for no gap``() =
    (* The first entry of the table of pick reads as ret, which would make the
       nop and the entry a block of pick, and int3 pads the table. *)
    let blocks = blocksOfPickWithTable "b80b000000c3" "cccccccc"
    let expected = 0x201300UL :: 0x201305UL :: casesFrom 0x20131aUL 6 3
    Assert.AreEqual<Addr list>(expected, blocks)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew takes the code right past a jump table for a gap``() =
    (* Code that nothing reaches follows the table of pick: xor eax,eax; ret.
       Read from the table, its first byte is part of an instruction. *)
    let blocks = blocksOfPickWithTable "b80b000000c3" "31c0c3cc"
    Assert.AreEqual<bool>(true, List.contains 0x20133cUL blocks)

  /// Checks that a function goes through all of its gaps before it finishes,
  /// as finishing goes through all of its code, however many gaps it has: once
  /// as it is first built, and once more after its last gap.
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew finishes a function once for all of its gaps``() =
    let bytes = readZippedBinary "elf_x64_jmptbl"
    let table = "b6100000bc100000" (* the cases less 0x20025c *)
    let code =
      [ "89f8" (* 0x00: pick: mov eax,edi *)
        "488d0d53efffff" (* lea rcx,[rip-0x10ad], 0x20025c *)
        "48630481" (* movsxd rax,[rcx+rax*4] *)
        "4801c8" (* add rax,rcx *)
        "ffe0" (* jmp rax *)
        "b801000000c3" (* 0x12: mov eax,1; ret *)
        "b802000000c3" (* 0x18: mov eax,2; ret *)
        "31c0c3" (* 0x1e: xor eax,eax; ret *)
        "31c9c3" (* 0x21: xor ecx,ecx; ret *)
        "31d2c3" (* 0x24: xor edx,edx; ret *)
        String.replicate 25 "cc" ] (* int3, up to next *)
    (ByteArray.ofHexString(String.replicate 3 table)).CopyTo(bytes, 0x25c)
    (ByteArray.ofHexString(String.concat "" code)).CopyTo(bytes, 0x300)
    let finishes = ref 0
    let noret = CondAwareNoretAnalysis() :> ICFGAnalysis<unit -> unit>
    let counting =
      { new ICFGAnalysis<unit -> unit> with
          member _.Unwrap env =
            let analyze = noret.Unwrap env
            fun () ->
              if env.Context.FunctionAddress <> 0x201300UL then ()
              else finishes.Value <- finishes.Value + 1
              analyze () }
    let strategy =
      CFGRecovery(FunctionSummarizer(),
                  JmpTableAnalysis None,
                  SRetAnalysis(),
                  SyscallAnalysis(),
                  counting,
                  CFGRecoveryOptions.Default)
    let hdl = BinHandle.LoadFileBytes(bytes, ISA "x64")
    let fns = BinaryBrew(hdl, ExceptionInfo hdl, strategy).Functions
    let starts =
      fns[0x201300UL].CFG.Vertices
      |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)
      |> Array.map (fun v -> v.VData.Internals.BlockAddress)
      |> Array.sort
    let gaps = [| 0x20131eUL; 0x201321UL; 0x201324UL |]
    let expected = Array.append [| 0x201300UL; 0x201312UL; 0x201318UL |] gaps
    CollectionAssert.AreEqual(expected, starts)
    Assert.AreEqual<int>(2, finishes.Value)

  /// Checks that nops that nothing reaches, such as those that align a case of
  /// a switch, are no gap to build, unless they run on into code that nothing
  /// else reaches either.
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew takes padding alone for no gap``() =
    let bytes = readZippedBinary "elf_x64_jmptbl"
    let table = "b6100000c0100000" (* the cases less 0x20025c *)
    let code =
      [ "89f8" (* 0x00: pick: mov eax,edi *)
        "488d0d53efffff" (* lea rcx,[rip-0x10ad], 0x20025c *)
        "48630481" (* movsxd rax,[rcx+rax*4] *)
        "4801c8" (* add rax,rcx *)
        "ffe0" (* jmp rax *)
        "b801000000c3" (* 0x12: mov eax,1; ret *)
        "0f1f4000" (* 0x18: nop *)
        "b802000000c3" (* 0x1c: mov eax,2; ret *)
        "669031c0c3" (* 0x22: nop; xor eax,eax; ret *)
        String.replicate 25 "cc" ] (* int3, up to next *)
    (ByteArray.ofHexString(String.replicate 3 table)).CopyTo(bytes, 0x25c)
    (ByteArray.ofHexString(String.concat "" code)).CopyTo(bytes, 0x300)
    let fns = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64")).Functions
    let starts =
      fns[0x201300UL].CFG.Vertices
      |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)
      |> Array.map (fun v -> v.VData.Internals.BlockAddress)
      |> Array.sort
    let expected = [| 0x201300UL; 0x201312UL; 0x20131cUL; 0x201322UL |]
    CollectionAssert.AreEqual(expected, starts)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew analyzes the gaps of a function found to return``() =
    (* pick and next call each other, so the cycle forces pick, the first of
       the two, to finish as returning nowhere. Built again, pick returns after
       all, which its callers learn, and the ud2 past the int3 that its test
       leads to is still a gap that it analyzes. *)
    let bytes = readZippedBinary "elf_x64_jmptbl"
    let table = "b6100000bc100000" (* the cases less 0x20025c *)
    let code =
      [ "89f8" (* 0x00: pick: mov eax,edi *)
        "488d0d53efffff" (* lea rcx,[rip-0x10ad], 0x20025c *)
        "48630481" (* movsxd rax,[rcx+rax*4] *)
        "4801c8" (* add rax,rcx *)
        "ffe0" (* jmp rax *)
        "b801000000" (* 0x12: mov eax,1 *)
        "c3" (* ret *)
        "e823000000" (* 0x18: call next *)
        "85c0" (* test eax,eax *)
        "7401" (* je 0x22 *)
        "c3" (* ret *)
        "cc" (* 0x22: int3 *)
        "0f0b" (* 0x23: ud2 *)
        String.replicate 27 "cc" (* int3 *)
        "85ff" (* 0x40: next: test edi,edi *)
        "7407" (* je 0x4b *)
        "ffcf" (* dec edi *)
        "e8b5ffffff" (* call pick *)
        "c3" (* 0x4b: ret *)
        "cccccccc" ] (* int3 *)
    (ByteArray.ofHexString(String.replicate 3 table)).CopyTo(bytes, 0x25c)
    (ByteArray.ofHexString(String.concat "" code)).CopyTo(bytes, 0x300)
    let fns = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64")).Functions
    let pick = fns[0x201300UL]
    let blocks =
      pick.CFG.Vertices
      |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)
      |> Array.map (fun v -> v.VData.Internals.BlockAddress)
    Assert.AreEqual<NonReturningStatus>(NotNoRet, pick.NoRet)
    CollectionAssert.Contains(blocks, 0x201323UL)

  /// Checks that a call that never returns, as its callee never does when it
  /// gets a non-zero argument, returns once the callee turns out to return on
  /// whatever it gets. f and g call each other, so one of them is taken to
  /// return nowhere at first, and f, which calls g only when its argument is
  /// not zero, to return on zero alone, which main does not pass.
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A call returns once its callee returns on any argument``() =
    let code =
      [ "bf01000000" (* 0x00: main: mov edi,1 *)
        "e816000000" (* call f *)
        "b807000000c3" (* 0x0a: mov eax,7; ret *)
        String.replicate 16 "cc" (* int3 *)
        "85ff" (* 0x20: f: test edi,edi *)
        "7405" (* je 0x29 *)
        "e807000000" (* call g *)
        "c3" (* 0x29: ret *)
        String.replicate 6 "cc" (* int3 *)
        "ffcf" (* 0x30: g: dec edi *)
        "e8e9ffffff" (* call f *)
        "c3" ] (* 0x37: ret *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64")).Functions
    let starts =
      fns[0UL].CFG.Vertices
      |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)
      |> Array.map (fun v -> v.VData.Internals.BlockAddress)
      |> Array.sort
    let statuses = [ 0UL; 0x20UL; 0x30UL ] |> List.map (fun a -> fns[a].NoRet)
    CollectionAssert.AreEqual([| 0x0UL; 0xaUL |], starts)
    Assert.AreEqual<NonReturningStatus list>(List.replicate 3 NotNoRet,
                                             statuses)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew reads no RIP displacement as an address``() =
    (* The second case of pick reads mov eax,[rip+0x20133c], which reaches
       0x402662 rather than the code right past the table, and falls through
       to the third case. *)
    let blocks = blocksOfPickWithTable "8b053c132000" "31c0c3cc"
    Assert.AreEqual<bool>(true, List.contains 0x20133cUL blocks)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew starts a folded jump table after one of its own``() =
    (* samefn checks the range of its second switch by a conditional jump
       before a call, so the address of the table has case 4 folded in. That
       address lies four entries into the table of its first switch. *)
    let fn = (recoverFunctions "elf_x86_foldjmptbl")[0x4011cdUL]
    let first = casesFrom 0x4011e2UL 7 8
    let second = casesFrom 0x40122cUL 7 6
    let expected = [ 0x400118UL, 8, first; 0x400138UL, 6, second ]
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, jumpTablesOf fn)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew starts a folded jump table after one of another``() =
    (* nfn and nfn2 switch like the second switch of samefn, but their folded
       addresses lie in the tables of tfn and tfn2. tfn precedes nfn in the
       code and tfn2 follows nfn2, so either one may register its table first;
       when nfn2 goes first, its folded entry 0 points into tfn2. *)
    let fns = recoverFunctions "elf_x86_foldjmptbl"
    let expected =
      [ 0x400154UL, 8, casesFrom 0x40126aUL 6 8
        0x400174UL, 6, casesFrom 0x4012b6UL 7 6
        0x4001b0UL, 6, casesFrom 0x4012fdUL 7 6
        0x400190UL, 8, casesFrom 0x40133bUL 6 8 ]
    let actual =
      [ 0x40125aUL; 0x40129dUL; 0x4012e4UL; 0x40132bUL ]
      |> List.collect (fun addr -> jumpTablesOf fns[addr])
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, actual)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew reads jump table entries through relocations``() =
    (* The four entries of the table of pick are zero in the file, and only
       their relocations say where they point. The word after them points
       into pick as well, but without a relocation the loader leaves it as it
       is, so it is no entry. *)
    let fn = (recoverFunctions "elf_x64_reloctbl")[0x1341UL]
    let cases = [ 0x134bUL; 0x1351UL; 0x1357UL; 0x135dUL ]
    let expected = [ 0x310UL, 4, cases ]
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, jumpTablesOf fn)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew follows tables of labels outside read-only data``() =
    (* writable jumps through a table of labels in .data, and relro through
       one in .data.rel.ro, neither of which holds jump tables otherwise. The
       first entry of each points into the very function that jumps through
       it, as only the address of a label of that function does. *)
    let fns = recoverFunctions "elf_x64_labeltbl"
    let expected =
      [ 0x34c8UL, 4, [ 0x13b0UL; 0x13b6UL; 0x13bcUL; 0x13c2UL ]
        0x23f0UL, 3, [ 0x13d5UL; 0x13dbUL; 0x13e1UL ] ]
    let actual =
      [ 0x13a0UL; 0x13c8UL ]
      |> List.collect (fun addr -> jumpTablesOf fns[addr])
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, actual)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew trusts a table of functions that stays read-only``() =
    (* pick tail-calls through a table of functions in .data.rel.ro, which
       GNU_RELRO keeps read-only once relocation is done, so the table lists
       exactly the functions the call can reach. hook does the same through a
       table in .data, which the program can overwrite, so it tells nothing.
       viaslot jumps through a slot of .got, which GNU_RELRO covers as well,
       but a single slot is no table: the dynamic linker binds it. *)
    let fns = recoverFunctions "elf_x64_fptbl"
    let expected = [ 0x23e8UL, 3, [ 0x13d6UL; 0x13dcUL; 0x13e2UL ] ]
    let actual =
      [ 0x13adUL; 0x13baUL; 0x13c7UL ]
      |> List.collect (fun addr -> jumpTablesOf fns[addr])
    Assert.AreEqual<(Addr * int * Addr list) list>(expected, actual)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew drops a table whose first entry is no code``() =
    (* pick jumps through a table in .rodata whose first entry points to the
       table itself, so pick uses no jump table, and none is left behind. *)
    let fn = (recoverFunctions "elf_x64_datatbl")[0x201191UL]
    Assert.AreEqual<(Addr * int * Addr list) list>([], jumpTablesOf fn)

  [<TestMethod>]
  member _.``BinaryBrew ends an indirect call its next code has unwound``() =
    (* joined pushes two words for the callee of its indirect call, but the
       call frame information says the code after the call runs with them
       gone, which no callee popping its arguments explains: the call never
       returns, and that code is where the branch around it lands. *)
    let fn = (recoverFunctions "elf_x86_indcall")[0x4011d4UL]
    let expected = NoRet, 0, false
    let actual = summarizeCall fn 0x4011e2UL
    Assert.AreEqual<NonReturningStatus * int * bool>(expected, actual)

  [<TestMethod>]
  member _.``BinaryBrew pops nothing the frame keeps on an indirect call``() =
    (* unpopped passes a pointer into its frame last and drops one word less
       than it pushed right after the call, the way an sret call goes, yet the
       call frame information says the callee pops nothing. *)
    let fn = (recoverFunctions "elf_x86_indcall")[0x4011f2UL]
    let expected = NotNoRet, 0, true
    let actual = summarizeCall fn 0x4011fdUL
    Assert.AreEqual<NonReturningStatus * int * bool>(expected, actual)

  [<TestMethod>]
  member _.``BinaryBrew pops the word the frame drops on an indirect call``() =
    (* popped passes no pointer into its frame, unlike an sret call, but the
       call frame information says the code after the call runs with the word
       it pushed gone, which only a callee popping it explains. *)
    let fn = (recoverFunctions "elf_x86_indcall")[0x4011e7UL]
    let expected = NotNoRet, 4, true
    let actual = summarizeCall fn 0x4011efUL
    Assert.AreEqual<NonReturningStatus * int * bool>(expected, actual)

  [<TestMethod>]
  member _.``The frame tells the stack pointer where paths join``() =
    (* padded calls joined here, which leaves the two words that padded pushed
       for it on the path past the call, as when the callee never returns
       unknown to the recovery. The branch around the call joins that path
       without them, and the call frame information says that the code there
       runs so. *)
    let valueAt = trackStackPointerInPadded "e8bbffffff" (* call joined *)
    let expected = valueAt 0x401206UL
    Assert.AreEqual<AddressDomain.Lattice>(expected, valueAt 0x401222UL)

  [<TestMethod>]
  member _.``The frame tells nothing of a callee``() =
    (* padded calls itself here, so the vertex that stands for the callee has
       the address of the entry of padded, where the frame is smaller. The two
       words that padded has pushed are still there past the call. *)
    let code = "e8edffffff" (* call padded *) + "8b0424" (* mov eax,[esp] *)
    let valueAt = trackStackPointerInPadded code
    let expected = valueAt 0x401214UL
    Assert.AreEqual<AddressDomain.Lattice>(expected, valueAt 0x401219UL)

  [<TestMethod>]
  member _.``BinaryBrew looks past padding for the code after a call``() =
    (* padded is joined with nops after its indirect call, as GCC aligns the
       code after a call that never returns. The nops run at whatever depth the
       call left, so it is the code after them that tells. *)
    let fn = (recoverFunctions "elf_x86_indcall")[0x401206UL]
    let expected = NoRet, 0, false
    let actual = summarizeCall fn 0x401214UL
    Assert.AreEqual<NonReturningStatus * int * bool>(expected, actual)

  [<TestMethod>]
  member _.``BinaryBrew ends an indirect call that ends its frame``() =
    (* last pushes nothing for the callee of its indirect call, so _start,
       which follows it, runs as deep in its own frame as the call does in the
       frame of last. But the call is where that frame ends, so there is no
       code of its function for the call to return to. *)
    let fn = (recoverFunctions "elf_x86_indcall")[0x401223UL]
    let expected = NoRet, 0, false
    let actual = summarizeCall fn 0x401227UL
    Assert.AreEqual<NonReturningStatus * int * bool>(expected, actual)

  [<TestMethod>]
  member _.``BinaryBrew tail-calls the function a conditional jump enters``() =
    (* maybe jumps to bump on a condition before it moves the stack pointer,
       so bump returns to the caller of maybe: the jump calls bump as a tail
       call, and the code of bump is not part of maybe. *)
    let fn = (recoverFunctions "elf_x64_condtail")[0x201270UL]
    let expected = [ InterCJmpFalseEdge; TailCallEdge ]
    Assert.AreEqual<CFGEdgeKind list>(expected, edgesFrom fn 0x201272UL)

  [<TestMethod>]
  member _.``BinaryBrew keeps in its function a jump with its frame open``() =
    (* framed jumps back to framed.cold with a word still pushed, which
       framed.cold pops before it returns for framed, as GCC splits off the
       cold part of a function. A symbol names framed.cold a function, yet its
       code runs in the frame of framed. *)
    let fn = (recoverFunctions "elf_x64_condtail")[0x20127cUL]
    let expected = [ InterCJmpTrueEdge; InterCJmpFalseEdge ]
    Assert.AreEqual<CFGEdgeKind list>(expected, edgesFrom fn 0x201281UL)

  [<TestMethod>]
  member _.``BinaryBrew loops on a conditional jump back to its entry``() =
    (* countdown jumps back to its own entry, which loops rather than calls. *)
    let fn = (recoverFunctions "elf_x64_condtail")[0x201287UL]
    let expected = [ InterCJmpTrueEdge; InterCJmpFalseEdge ]
    Assert.AreEqual<CFGEdgeKind list>(expected, edgesFrom fn 0x201289UL)

  [<TestMethod>]
  member _.``BinaryBrew loops on a jump back to its entry``() =
    (* drain jumps back to its own entry without a condition, which loops
       rather than calls, just as the jump of countdown does on one. *)
    let fn = (recoverFunctions "elf_x64_condtail")[0x20128eUL]
    let expected = [ InterJmpEdge ]
    Assert.AreEqual<CFGEdgeKind list>(expected, edgesFrom fn 0x201294UL)

  [<TestMethod>]
  member _.``BinaryBrew takes a call to the next pop as a read of the PC``() =
    (* 32-bit x86 code reads the PC by calling the instruction right after the
       call, which pops the address that the call pushes. No function starts
       there, so the call only goes on within its function. *)
    let code = [| 0xe8uy; 0uy; 0uy; 0uy; 0uy; 0x5buy; 0xc3uy |]
    let fns = BinaryBrew(BinHandle.LoadRawImage(code, ISA "x86")).Functions
    Assert.AreEqual<CFGEdgeKind list>([ InterJmpEdge ], edgesFrom fns[0UL] 0UL)

  [<TestMethod>]
  member _.``BinaryBrew calls a function shorter than a PC thunk``() =
    (* call 0x20; ret; int3 x 26; ret. The callee ends the image, too short to
       read as a thunk that reads the PC, mov reg, [esp]; ret. *)
    let padding = String.replicate 26 "cc"
    let code = ByteArray.ofHexString ("e81b000000c3" + padding + "c3")
    let fns = BinaryBrew(BinHandle.LoadRawImage(code, ISA "x86")).Functions
    let addrs = fns.Addresses |> Seq.sort |> Seq.toArray
    CollectionAssert.AreEqual([| 0x0UL; 0x20UL |], addrs)

  [<TestMethod>]
  member _.``BinaryBrew goes on past no breakpoint``() =
    (* MSVC lays int3 right past a call that never returns, and the data of a
       jump table may follow, which no code reaches. *)
    let code = [| 0xccuy; 0x90uy; 0xc3uy |]
    let fns = BinaryBrew(BinHandle.LoadRawImage(code, ISA "x86")).Functions
    Assert.AreEqual<CFGEdgeKind list>([], edgesFrom fns[0UL] 0UL)

  [<TestMethod>]
  member _.``Code past the int3 that pads a function starts one``() =
    (* ret; int3 x 15; mov eax, 1; ret. *)
    let padding = String.replicate 15 "cc"
    let code = ByteArray.ofHexString ("c3" + padding + "b801000000c3")
    let fns = brewX86Uncovered code
    Assert.AreEqual<bool>(true, Seq.contains 0x10UL fns.Addresses)

  [<TestMethod>]
  member _.``Code right past the ud2 that ends a function starts one``() =
    (* test eax, eax; je 0x5; ret; ud2; mov eax, 1; ret: Clang lays the trap
       of a failed check last in its function, and the next function right
       past it when the trap ends where the next one is to be aligned. *)
    let code = ByteArray.ofHexString "85c07401c30f0bb801000000c3"
    let fns = brewX86Uncovered code
    Assert.AreEqual<bool>(true, Seq.contains 0x7UL fns.Addresses)

  [<TestMethod>]
  member _.``Code past the ud2 of an int3 that ends a function starts one``() =
    (* test eax, eax; je 0x5; ret; int3; ud2; int3 x 8; mov eax, 1; ret:
       Chrome crashes with int3 and then ud2, which no code runs on into, as
       nothing runs on past int3, and the next function lies past the padding
       that follows the ud2. *)
    let crash = "85c07401c3cc0f0b" + String.replicate 8 "cc"
    let code = ByteArray.ofHexString (crash + "b801000000c3")
    let fns = brewX86Uncovered code
    Assert.AreEqual<bool>(true, Seq.contains 0x10UL fns.Addresses)

  [<TestMethod>]
  member _.``Code past padding that reads through RDI starts a function``() =
    (* ret; int3 x 15; mov rax, [rdi]; ret: x64 code built for any OS but
       Windows passes the first argument in RDI, which a function may read
       through as it starts, as a method reads its object. *)
    let padding = String.replicate 15 "cc"
    let code = ByteArray.ofHexString ("c3" + padding + "488b07c3")
    let fns = brewIntelUncovered "x64" code
    Assert.AreEqual<bool>(true, Seq.contains 0x10UL fns.Addresses)

  [<TestMethod>]
  member _.``Code past an unresolved jump starts no function``() =
    (* jmp eax; int3 x 14; mov eax, 1; ret: the jump may go there. *)
    let padding = String.replicate 14 "cc"
    let code = ByteArray.ofHexString ("ffe0" + padding + "b801000000c3")
    let fns = brewX86Uncovered code
    Assert.AreEqual<bool>(false, Seq.contains 0x10UL fns.Addresses)

  [<TestMethod>]
  member _.``Code that nops align past a function starts one``() =
    (* ret; nops up to 0x10; mov eax, 1; ret: GCC and Clang pad functions with
       nops of several bytes on x64, and with those that LEA makes on x86. *)
    let code past = "c3" + past + "b801000000c3" |> ByteArray.ofHexString
    let onX64 = code ("66662e0f1f840000000000" + "0f1f4000")
    let onX86 = code ("8db42600000000" + "8db600000000" + "6690")
    let actual =
      [ brewIntelUncovered "x64" onX64; brewX86Uncovered onX86 ]
      |> List.map (fun fns -> Seq.contains 0x10UL fns.Addresses)
    Assert.AreEqual<bool list>([ true; true ], actual)

  [<TestMethod>]
  member _.``A move that clears half a register pads no function``() =
    (* ret; nops up to 0x10; mov edi, edi; lea rax, [rdi*8]; ret: on x64, the
       move clears the upper half of RDI, as GCC has a function do first that
       takes an index of 32 bits, so the function starts with it. *)
    let past = "66662e0f1f840000000000" + "0f1f4000"
    let code = "c3" + past + "89ff" + "488d04fd00000000" + "c3"
    let fns = brewIntelUncovered "x64" (ByteArray.ofHexString code)
    Assert.AreEqual<bool>(true, Seq.contains 0x10UL fns.Addresses)

  [<TestMethod>]
  member _.``Code that nops leave unaligned starts no function``() =
    (* ret; nops up to 0x8; mov eax, 1; ret: a compiler lays nops to align what
       follows, so nops that align it with less than sixteen bytes lie before
       a block of a function, such as the head of a loop. *)
    let code = ByteArray.ofHexString ("c3" + "0f1f8000000000" + "b801000000c3")
    let fns = brewIntelUncovered "x64" code
    Assert.AreEqual<bool>(false, Seq.contains 0x8UL fns.Addresses)

  [<TestMethod>]
  member _.``Aligned code past code that goes elsewhere starts a function``() =
    (* mov eax, 1; ret lies right past a call that never returns, or right past
       a jump. A compiler lays no nops between two functions if the first one
       ends where the second one is to start. *)
    let next = "b801000000c3"
    let expected = [| 0x0UL; 0x10UL; 0x30UL; 0x40UL |]
    let pastCall = (brewPastCode "e830000000" next).Addresses
    let pastJump = (brewPastCode "e920000000" next).Addresses
    CollectionAssert.AreEqual(expected, Seq.toArray pastCall)
    CollectionAssert.AreEqual(expected[..2], Seq.toArray pastJump)

  [<TestMethod>]
  member _.``Code that breaks the calling convention starts no function``() =
    (* Code amid a function relies on what the start of the function has done:
       the code that catches an exception overwrites RBX without saving it,
       even past a jump, saves it above where the stack starts, in the frame of
       the caller, writes where the return address of a function lies, frees
       what the function has allocated, and reads what RBX held before it, or
       does any of that past a conditional jump, or past a call to a function
       that calls nothing and returns, as the one at 0x30, and the code past a
       call that its compiler did not know never to return calls through a
       pointer with the stack unaligned, as the return address leaves it. *)
    let actual =
      [ "4889c3c3" (* mov rbx, rax; ret *)
        "eb004889c3c3" (* jmp 0x12; mov rbx, rax; ret *)
        "48895c2420c3" (* mov [rsp+0x20], rbx; ret *)
        "48890424c3" (* mov [rsp], rax; ret *)
        "4883c408c3" (* add rsp, 8; ret *)
        "4885dbc3" (* test rbx, rbx; ret *)
        (* test eax, eax; je 0x15; ret; mov rbx, rax; ret *)
        "85c07401c34889c3c3"
        "ff5708c3" (* call [rdi+8]; ret *)
        "e81b0000005bc3" (* call 0x30; pop rbx; ret *) ]
      |> List.map startsPastCall
    Assert.AreEqual<bool list>(List.replicate 9 false, actual)

  [<TestMethod>]
  member _.``Code that follows the calling convention starts a function``() =
    (* A move to BL leaves the rest of RBX as is, a function may return early
       before it saves RBX, or keep it in RSI while CPUID sets it, and it calls
       through a pointer with the stack aligned, but the function at 0x30 with
       the stack as is, as GCC does if a function of the same file, which calls
       no other, needs none. *)
    let actual =
      [ "53b30188d85bc3" (* push rbx; mov bl, 1; mov al, bl; pop rbx; ret *)
        (* test eax, eax; je 0x15; ret; push rbx; mov rbx, rax; pop rbx; ret *)
        "85c07401c3534889c35bc3"
        "4887de0fa24887dec3" (* xchg rsi, rbx; cpuid; xchg rsi, rbx; ret *)
        "50ff570858c3" (* push rax; call [rdi+8]; pop rax; ret *)
        "e81b000000c3" (* call 0x30; ret *)
        "53e81a0000005bc3" (* push rbx; call 0x30; pop rbx; ret *) ]
      |> List.map startsPastCall
    Assert.AreEqual<bool list>(List.replicate 6 true, actual)

  [<TestMethod>]
  member _.``Code that breaks the convention of x86 starts no function``() =
    (* The thunk at 0x20 sets EBX, which the code has not saved, and a call
       through a pointer needs the stack aligned. *)
    let actual =
      [ "e80b000000c3" (* call 0x20; ret *)
        "83ec0c50ff10c3" (* sub esp, 12; push eax; call [eax]; ret *) ]
      |> List.map startsOnX86
    Assert.AreEqual<bool list>([ false; false ], actual)

  [<TestMethod>]
  member _.``Code that follows the convention of x86 starts a function``() =
    (* GCC passes the first argument of a function of the same file in EAX, a
       nop that LEA makes of ESI leaves ESI as is, a function may save EBX at a
       negative displacement from its frame pointer, it may overwrite its own
       argument with what it has put in EBX since it saved it, and clang has it
       call right past the call to read the PC, which needs no aligned stack. *)
    let actual =
      [ "8b4004c3" (* mov eax, [eax+4]; ret *)
        "53e80a0000005bc3" (* push ebx; call 0x20; pop ebx; ret *)
        "83ec0850ff10c3" (* sub esp, 8; push eax; call [eax]; ret *)
        "31c08db42600000000c3" (* xor eax, eax; lea esi, [esi]; ret *)
        (* push ebp; mov ebp, esp; sub esp, 0x18
           mov [ebp-4], ebx; xor ebx, ebx; leave; ret *)
        "5589e583ec18895dfc31dbc9c3"
        (* push ebx; mov ebx, [esp+0x10]; mov [esp+8], ebx; pop ebx; jmp 0 *)
        "538b5c2410895c24085be9e1ffffff"
        (* call 0x15; pop eax; sub esp, 8; push eax; call [eax]; ret *)
        "e8000000005883ec0850ff10c3" ]
      |> List.map startsOnX86
    Assert.AreEqual<bool list>(List.replicate 7 true, actual)

  [<TestMethod>]
  member _.``Code past code that nothing reaches starts a function``() =
    (* The code at 0x10 catches an exception, as no frame tells of, and nops
       align mov eax, 1; ret past it at 0x20, where a function starts unless
       the code at 0x10 runs on, or jumps, there or past it. The function at
       0x30 returns, and the one at 0x40 never does. *)
    let hasStart (unreached: string) =
      let nops = String.replicate (0x10 - unreached.Length / 2) "90"
      let next = unreached + nops + "b801000000c3"
      Seq.contains 0x20UL (brewPastCode "e830000000" next).Addresses
    let actual =
      [ "4889c3c3" (* mov rbx, rax; ret *)
        "4889c3e828000000" (* mov rbx, rax; call 0x40 *)
        "4889c3e818000000" (* mov rbx, rax; call 0x30 *)
        "4889c3eb0b" (* mov rbx, rax; jmp 0x20 *)
        "4889c3740dc3" (* mov rbx, rax; je 0x22; ret *)
        "4889c3" (* mov rbx, rax *) ]
      |> List.map hasStart
    let expected = [ true; true; false; false; false; false ]
    Assert.AreEqual<bool list>(expected, actual)

  [<TestMethod>]
  member _.``Code past a jump through a function pointer starts a function``() =
    (* mov rax, [rdi+0x18]; jmp rax; nops up to 0x10; mov eax, 1; ret: the jump
       calls the function that the object points to as its tail, for a jump
       table is read by a scaled index, so it goes nowhere near. *)
    let nops = String.replicate 10 "90"
    let code = "488b4718" + "ffe0" + nops + "b801000000c3"
    let fns = brewIntelUncovered "x64" (ByteArray.ofHexString code)
    Assert.AreEqual<bool>(true, Seq.contains 0x10UL fns.Addresses)

  [<TestMethod>]
  member _.``A jump past a frame to code that readies one is a tail call``() =
    (* The code at zero jumps to 0x20, which nothing else reaches: push ebx;
       xor ebx, ebx; pop ebx; ret. A function starts there if the code has
       freed a frame of its own before it jumps, as a function readies its
       frame once at most on a way. Code that has readied none may do so there,
       past an early return, past a register that it sets by way of the stack,
       past an argument that it frees, or past one that it keeps where its
       caller has a frame. The function at 0x30 returns. *)
    let hasStart code =
      findStartsOnX86 [ code; ""; "5331db5bc3"; "c3" ] |> List.contains 0x20UL
    let actual =
      [ "53e82a0000005beb17" (* push ebx; call 0x30; pop ebx; jmp 0x20 *)
        "5331db5beb1a" (* push ebx; xor ebx, ebx; pop ebx; jmp 0x20 *)
        "85c07501c3eb19" (* test eax, eax; jne 0x5; ret; jmp 0x20 *)
        "6a0258eb1b" (* push 2; pop eax; jmp 0x20 *)
        (* push 2; call 0x30; add esp, 4; jmp 0x20 *)
        "6a02e82900000083c404eb14"
        "895c2408eb1a" (* mov [esp+8], ebx; jmp 0x20 *) ]
      |> List.map hasStart
    let expected = [ true; true; false; false; false; false ]
    Assert.AreEqual<bool list>(expected, actual)

  [<TestMethod>]
  member _.``A jump past a frame to code amid a function is none``() =
    (* push ebx; xor ebx, ebx; pop ebx; jmp 0x20 leads to mov [esp+8], ebx; ret,
       which keeps EBX where its caller has a frame. *)
    let starts = findStartsOnX86 [ "5331db5beb1a"; ""; "895c2408c3" ]
    Assert.AreEqual<Addr list>([ 0x0UL ], starts)

  [<TestMethod>]
  member _.``A jump over nothing but nops pads code``() =
    (* GNU as aligns the function at 0x10 by jmp 0x10 and nops right past
       xor eax, eax; ret. The same code starts a function where the one before
       it is padded up to 0x10. *)
    let padding = findStartsOnX86 [ "31c0c3eb0b"; "31c0c3" ]
    let fn = findStartsOnX86 [ "31c0c3"; "eb0e"; "31c0c3" ]
    Assert.AreEqual<Addr list>([ 0x0UL; 0x10UL ], padding)
    Assert.AreEqual<bool>(true, List.contains 0x10UL fn)

  [<TestMethod>]
  member _.``A jump past a frame tells nothing where frames cover the code``() =
    (* pick jumps to 0x201320 past a frame of its own, as the code above does,
       which nothing else reaches: push rbx; xor ebx, ebx; pop rbx; ret. The
       frames of the binary cover all of its code but that, so it is no function
       but in a binary without them. *)
    let hasStart frames =
      let bytes = readZippedBinary "elf_x64_jmptbl"
      let patch (offset: int) hex =
        (ByteArray.ofHexString hex).CopyTo(bytes, offset)
      patch 0x298 frames (* the length of the first record of the frames *)
      patch 0x2bc "10000000" (* the frame of pick ends at 0x201310 *)
      patch 0x300 ("5331db5beb1a" + String.replicate 26 "90")
      patch 0x320 ("5331db5bc3" + String.replicate 27 "90")
      let hdl = BinHandle.LoadFileBytes(bytes, ISA "x64")
      let funcId =
        FunctionIdentification(hdl, ExceptionInfo hdl) :> IFunctionIdentifiable
      let fns = BinaryBrew(hdl, funcId, CFGRecovery()).Functions
      Seq.contains 0x201320UL fns.Addresses
    let actual = [ "14000000"; "00000000" ] |> List.map hasStart
    Assert.AreEqual<bool list>([ false; true ], actual)

  [<TestMethod>]
  member _.``A fragment amid the frame of a function is not promoted``() =
    (* pick jumps over a routine of its own at 0x201302, which it calls from
       0x201310, as hand-written code of Mbed TLS does: jmp 0x201310; xor eax,
       eax; ret; call 0x201302; ret. The routine ends the range of pick, so the
       jump looks like a tail call, but for the frame of pick, which goes on
       until 0x201320. A frame that ends amid the code there does not describe
       it, as those of the jump tables of clang do not once lld has put a
       function in place of the last jump. *)
    let hasStart (frames, frameSize) =
      let bytes = readZippedBinary "elf_x64_jmptbl"
      let patch (offset: int) hex =
        (ByteArray.ofHexString hex).CopyTo(bytes, offset)
      patch 0x298 frames (* the length of the first record of the frames *)
      patch 0x2bc frameSize
      patch 0x300 ("eb0e31c0c3" + String.replicate 11 "90")
      patch 0x310 ("e8edffffffc3" + String.replicate 42 "90")
      let hdl = BinHandle.LoadFileBytes(bytes, ISA "x64")
      let funcId =
        FunctionIdentification(hdl, ExceptionInfo hdl) :> IFunctionIdentifiable
      let fns = BinaryBrew(hdl, funcId, CFGRecovery()).Functions
      Seq.contains 0x201310UL fns.Addresses
    let actual =
      [ "14000000", "20000000"
        "14000000", "14000000"
        "00000000", "20000000" ]
      |> List.map hasStart
    Assert.AreEqual<bool list>([ false; true; true ], actual)

  [<TestMethod>]
  member _.``A fragment that only another frame jumps to is promoted``() =
    (* The function at 0x201340 jumps to 0x201310, which the frame of pick
       (0x201300) covers, while pick never goes there: call 0x201340; ret. *)
    let bytes = readZippedBinary "elf_x64_jmptbl"
    let patch (offset: int) hex =
      (ByteArray.ofHexString hex).CopyTo(bytes, offset)
    patch 0x2bc "20000000" (* the frame of pick ends at 0x201320 *)
    patch 0x300 ("e83b000000c3" + String.replicate 10 "90")
    patch 0x310 ("31c0c3" + String.replicate 45 "90") (* xor eax, eax; ret *)
    patch 0x340 "ebce9090" (* jmp 0x201310 *)
    let hdl = BinHandle.LoadFileBytes(bytes, ISA "x64")
    let funcId =
      FunctionIdentification(hdl, ExceptionInfo hdl) :> IFunctionIdentifiable
    let fns = BinaryBrew(hdl, funcId, CFGRecovery()).Functions
    Assert.AreEqual<bool>(true, Seq.contains 0x201310UL fns.Addresses)

  [<TestMethod>]
  member _.``A function that the linker moved keeps to its own code``() =
    (* The function at 0x201340 calls the one at 0x201320 as its tail. The FDE
       of that one comes right after that of the first, though it lies below,
       as the FDE of a cold part does, but it lies past the one at 0x201300,
       which is a function, while GNU ld gathers the parts before all of
       them. *)
    let bytes = readZippedBinary "elf_x64_jmptbl"
    let patch (offset: int) hex =
      (ByteArray.ofHexString hex).CopyTo(bytes, offset)
    patch 0x18 "0013200000000000" (* the entry point: 0x201300 *)
    patch 0x2bc "10000000" (* the FDE of 0x201300: 16 bytes *)
    patch 0x2d0 "10000000" (* and that of 0x201340 *)
    patch 0x2e0 "4010000010000000" (* and the next one, now of 0x201320 *)
    let pad size (hex: string) =
      hex + String.replicate (size - hex.Length / 2) "90"
    patch 0x300 (pad 0x20 "e83b000000c3") (* call 0x201340; ret *)
    patch 0x320 (pad 0x20 "31c0c3") (* xor eax, eax; ret *)
    patch 0x340 (pad 0x10 "31ffebdc") (* xor edi, edi; jmp 0x201320 *)
    patch 0x350 (pad 0x1a "c3") (* ret *)
    let hdl = BinHandle.LoadFileBytes(bytes, ISA "x64")
    let funcId =
      FunctionIdentification(hdl, ExceptionInfo hdl) :> IFunctionIdentifiable
    let fns = BinaryBrew(hdl, funcId, CFGRecovery()).Functions
    let blocksOf entry =
      fns[entry].CFG.Vertices
      |> Array.map _.VData.Internals
      |> Array.filter (fun bbl -> not bbl.IsAbstract)
      |> Array.map _.PPoint.Address
      |> Array.toList
    Assert.AreEqual<Addr list>([ 0x201340UL ], blocksOf 0x201340UL)
    Assert.AreEqual<Addr list>([ 0x201320UL ], blocksOf 0x201320UL)

  [<TestMethod>]
  member _.``A part split off among the functions is of its own alone``() =
    (* The part of clamp at 0x401036, as below, comes right after the code of
       pick (0x40100e), whose range goes on up to clamp, and which has a jump
       table, so that gap analysis looks for more of its cases. But another FDE
       than that of pick covers the part, so it is no gap of pick. *)
    let fns = recoverWithPartAmongFunctions "000e1000"
    let holdsPart entry =
      fns[entry].CFG.Vertices
      |> Array.exists (fun v ->
        let bbl = v.VData.Internals
        not bbl.IsAbstract && bbl.Range.IsIncluding 0x401036UL)
    let actual = [ 0x40100eUL; 0x40103cUL ] |> List.map holdsPart
    Assert.AreEqual<bool list>([ false; true ], actual)

  [<TestMethod>]
  member _.``A part split off among the functions is no function``() =
    (* clamp (0x40103c) jumps to the code at 0x401036, whose FDE comes right
       after its own, though the code lies below. The FDE of the code at
       0x401006, which comes after that of pick, starts mid-frame in the first
       image, so parts lie among the functions there, as lld leaves them. *)
    let hasStart firstInstrs =
      let fns = recoverWithPartAmongFunctions firstInstrs
      Seq.contains 0x401036UL fns.Addresses
    (* def_cfa_offset 16, and the same past an advance_loc of one byte *)
    let actual = [ "000e1000"; "00410e10" ] |> List.map hasStart
    Assert.AreEqual<bool list>([ false; true ], actual)

  [<TestMethod>]
  member _.``A function holds its part past the next function``() =
    (* clamp (0x40103c) jumps to the code at 0x40105b, over the function at
       0x401051. The FDE of the code starts mid-frame, so the code is a part
       of clamp, as lld leaves the parts of an object file right after the
       functions of the file. *)
    let bytes = readZippedBinary "elf_x64_framelesscold"
    let patch (offset: int) hex =
      (ByteArray.ofHexString hex).CopyTo(bytes, offset)
    patch 0x2088 "d3efffff06000000" (* an FDE of 0x40105b: 6 bytes *)
    patch 0x2090 "000e0800" (* def_cfa_offset 8 *)
    patch 0x20a0 "01000000" (* that of 0x401051: 1 byte *)
    patch 0x103c "85ff751b31c0c3" (* test edi,edi; jne; xor eax,eax; ret *)
    patch 0x1051 "c3cccccccccccccccccc" (* ret *)
    patch 0x105b "b801000000c3" (* mov eax,1; ret *)
    let fns = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64")).Functions
    let blocks =
      fns[0x40103cUL].CFG.Vertices
      |> Array.map _.VData.Internals.PPoint.Address
      |> Array.sort
    CollectionAssert.AreEqual([| 0x40103cUL; 0x401040UL; 0x40105bUL |], blocks)
    Assert.AreEqual<bool>(false, Seq.contains 0x40105bUL fns.Addresses)

  [<TestMethod>]
  member _.``A function past the parts is one from the outset``() =
    (* clamp (0x40103c) jumps to the code at 0x401030, whose FDE comes right
       after its own, though the code lies below. The FDE of the part at
       0x401000 starts mid-frame in the first image, so GNU ld has gathered the
       parts there, ahead of all functions, and the code is none of them. *)
    let isIdentified firstInstrs =
      let bytes = readZippedBinary "elf_x64_framelesscold"
      let patch (offset: int) hex =
        (ByteArray.ofHexString hex).CopyTo(bytes, offset)
      patch 0x2050 "22000000" (* the FDE of pick: 34 bytes *)
      patch 0x2068 firstInstrs
      patch 0x2088 "a8efffff0c000000" (* one of 0x401030: 12 bytes *)
      patch 0x103c ("e9efffffff" + String.replicate 16 "90") (* clamp *)
      let hdl = BinHandle.LoadFileBytes(bytes, ISA "x64")
      let funcId =
        FunctionIdentification(hdl, ExceptionInfo hdl) :> IFunctionIdentifiable
      Array.contains 0x401030UL (funcId.Identify())
    let actual = [ "000e1000"; "00410e10" ] |> List.map isIdentified
    Assert.AreEqual<bool list>([ true; false ], actual)

  [<TestMethod>]
  member _.``A function may leave for one between it and its caller``() =
    (* The function at 0x10 jumps to the one at 0x40, over the one at 0x20,
       which that one calls as its tail in turn. The recovery finds the one at
       0x20 to be a function only once it finds the one at 0x50, which calls
       it, and so ends the range of the one at 0x10. *)
    let starts =
      findStartsOnX86
        [ "e80b000000c3" (* 0x00: call 0x10; ret *)
          "5331db5beb2a" (* 0x10: push ebx; xor ebx, ebx; pop ebx; jmp 0x40 *)
          "31c0c3" (* 0x20: xor eax, eax; ret *)
          "c3" (* 0x30: ret *)
          "5331db5bebda" (* 0x40: push ebx; xor ebx, ebx; pop ebx; jmp 0x20 *)
          "e8cbffffffc3" (* 0x50: call 0x20; ret *) ]
    let expected = [ 0x0UL; 0x10UL; 0x20UL; 0x30UL; 0x40UL; 0x50UL ]
    Assert.AreEqual<Addr list>(expected, starts)

  [<TestMethod>]
  member _.``A function that jumps from both sides lead to is one``() =
    (* The functions at 0x20 and 0x50 both call the one at 0x30 as their tail,
       the first of them within its range, while the ones at 0x10 and 0x40 call
       those two likewise. The recovery knows the code at 0x30 by the jump from
       0x50 before it comes to the one from 0x20. *)
    let starts =
      findStartsOnX86
        [ "e83b000000e806000000c3" (* 0x00: call 0x40; call 0x10; ret *)
          "5331db5beb0a" (* 0x10: push ebx; xor ebx, ebx; pop ebx; jmp 0x20 *)
          "5331db5beb0a" (* 0x20: push ebx; xor ebx, ebx; pop ebx; jmp 0x30 *)
          "5331db5bc3" (* 0x30: push ebx; xor ebx, ebx; pop ebx; ret *)
          "5331db5beb0a" (* 0x40: push ebx; xor ebx, ebx; pop ebx; jmp 0x50 *)
          "5331db5bebda" (* 0x50: push ebx; xor ebx, ebx; pop ebx; jmp 0x30 *) ]
    let expected = [ 0x0UL; 0x10UL; 0x20UL; 0x30UL; 0x40UL; 0x50UL ]
    Assert.AreEqual<Addr list>(expected, starts)

  [<TestMethod>]
  member _.``Code past a jump that ends a frame starts a function``() =
    (* The function at zero gives RBX back to its caller before it jumps where
       its argument points, which leaves it for good, or frees a frame and then
       jumps through a table that the recovery cannot read, which may go on
       right past the jump, to 0x10: mov eax, 1; ret. *)
    let hasStart (code: string) =
      let nops = String.replicate (0x10 - code.Length / 2) "90"
      let bytes = ByteArray.ofHexString (code + nops + "b801000000c3")
      Seq.contains 0x10UL (brewIntelUncovered "x64" bytes).Addresses
    let actual =
      [ (* push rbx; mov rbx, rdi; mov rax, rbx; pop rbx; jmp rax *)
        "534889fb4889d85bffe0"
        (* push rbx; pop rbx; mov rax, [rsi+rdi*8]; jmp rax *)
        "535b488b04feffe0" ]
      |> List.map hasStart
    Assert.AreEqual<bool list>([ true; false ], actual)

  [<TestMethod>]
  member _.``Unaligned code between padded functions starts none``() =
    (* call 0x20; ret; nops up to 0x10; and there, ret; the code; nops up to
       0x20; ret: padding shows that the compiler aligns the functions around
       the code at 0x11, so it starts none, unless it readies a frame. *)
    let hasStart code =
      let pad size (hex: string) =
        hex + String.replicate (size - hex.Length / 2) "90"
      let bytes = pad 0x10 "e81b000000c3" + pad 0x10 ("c3" + code) + "c3"
      let fns = brewIntelUncovered "x64" (ByteArray.ofHexString bytes)
      Seq.contains 0x11UL fns.Addresses
    let actual =
      [ "488d8000100000c3" (* lea rax, [rax+0x1000]; ret *)
        "534889fb5bc3" (* push rbx; mov rbx, rdi; pop rbx; ret *) ]
      |> List.map hasStart
    Assert.AreEqual<bool list>([ false; true ], actual)

  [<TestMethod>]
  member _.``Unaligned code past a jump starts a function with a frame``() =
    (* call 0xd; jmp 0; the code; ret: as no padding tells where a function
       starts, the code at 0x7 does so only if it readies a frame. *)
    let findStarts code =
      let bytes = ByteArray.ofHexString ("e808000000" + "ebf9" + code + "c3")
      Seq.toList (brewIntelUncovered "x64" bytes).Addresses
    let actual =
      [ "534889fb5bc3" (* push rbx; mov rbx, rdi; pop rbx; ret *)
        "b801000000c3" (* mov eax, 1; ret *) ]
      |> List.map findStarts
    let expected = [ [ 0x0UL; 0x7UL; 0xdUL ]; [ 0x0UL; 0xdUL ] ]
    Assert.AreEqual<Addr list list>(expected, actual)

  [<TestMethod>]
  member _.``Unaligned code past the ret of a function starts one``() =
    (* call 0xc; ret; mov eax, 1; ret; ret: a compiler that does not optimize,
       or that builds for size, aligns no function and pads none, so one starts
       at 0x6, right past the first ret. *)
    let code = "e807000000" + "c3" + "b801000000c3" + "c3"
    let fns = brewIntelUncovered "x64" (ByteArray.ofHexString code)
    let expected = [| 0x0UL; 0x6UL; 0xcUL |]
    CollectionAssert.AreEqual(expected, Seq.toArray fns.Addresses)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``Aligned code that a jump table runs past starts a function``() =
    (* The table of pick, rewritten to have two entries, runs into the one that
       the code at 0x201320 reads, and so leads past the start of that code,
       which nothing calls and no frame tells of. A function starts there,
       unless the code past it jumps back into pick. *)
    let hasStart case =
      let bytes = readZippedBinary "elf_x64_jmptbl"
      let patch (offset: int) hex =
        (ByteArray.ofHexString hex).CopyTo(bytes, offset)
      patch 0x25c "b6100000b7100000" (* 0x201312, 0x201313, less 0x20025c *)
      patch 0x264 "d6100000d9100000" (* 0x20133a, 0x20133d, less 0x200264 *)
      patch 0x26c "d6100000d9100000" (* both again *)
      patch 0x298 "00000000" (* the end of the frames *)
      [ "89f8" (* 0x201300: mov eax, edi *)
        "488d0d53efffff" (* lea rcx, [rip-0x10ad], 0x20025c *)
        "486304814801c8ffe0" (* jump to rcx+[rcx+rax*4] *)
        "c3" (* 0x201312: ret *)
        "31c0c3" (* 0x201313: xor eax, eax; ret *)
        "662e0f1f840000000000" (* a nop *)
        "89f8" (* 0x201320: mov eax, edi *)
        "488d0d3befffff" (* lea rcx, [rip-0x10c5], 0x200264 *)
        "486304814801c8ffe0" (* jump to rcx+[rcx+rax*4] *)
        case (* 0x201332 *)
        "31c9c3" (* 0x201335: xor ecx, ecx; ret *)
        "6690" (* a nop *)
        "31d2c3" (* 0x20133a: xor edx, edx; ret *)
        "31f6c3" (* 0x20133d: xor esi, esi; ret *) ]
      |> String.concat ""
      |> patch 0x300
      let fns = brewUncovered (BinHandle.LoadFileBytes(bytes, ISA "x64"))
      Seq.contains 0x201320UL fns.Addresses
    let actual =
      [ "31c0c3" (* xor eax, eax; ret *)
        "ebdf90" (* jmp 0x201313; nop *) ]
      |> List.map hasStart
    Assert.AreEqual<bool list>([ true; false ], actual)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``Labels that a computed goto goes to start no function``() =
    (* The table of writable holds four labels, of which the second one starts
       as a function may, mov eax, 0x14; ret, while the others go on with what
       EBX holds here, mov eax, ebx; nop; ret. The table of relro holds three
       that all start as functions, as those of a table of functions do. *)
    let bytes = readZippedBinary "elf_x64_labeltbl"
    for offset in [ 0x3b0; 0x3bc; 0x3c2 ] do
      (ByteArray.ofHexString "89d80f1f00c3").CopyTo(bytes, offset)
    let fns = brewUncovered (BinHandle.LoadFileBytes(bytes, ISA "x64"))
    let labels = [ 0x13b0UL; 0x13b6UL; 0x13bcUL; 0x13c2UL ]
    let others = [ 0x13d5UL; 0x13dbUL; 0x13e1UL ]
    let starts = Seq.toList fns.Addresses
    let isStart addr = List.contains addr starts
    Assert.AreEqual<Addr list>([], List.filter isStart labels)
    Assert.AreEqual<Addr list>(others, List.filter isStart others)

  [<TestMethod>]
  member _.``A start that is not firm waits for a function found later``() =
    (* The given code lies at 0x10, past a call that never returns, and the
       function at 0x50 comes to light past the padding of the one at 0x40 in
       the same round. That one jumps on a condition to the code, as to a part
       that a compiler split off it, or as clang calls a function as a tail:
       one starts there only if nops align it, or if it saves a register. *)
    let hasStart (code: string) target =
      let pad size (hex: string) =
        hex + String.replicate (size - hex.Length / 2) "90"
      let bytes =
        [ "e83b000000" (* 0x00: call 0x40 *)
          "660f1f440000" (* a nop *)
          "e850000000" (* call 0x60 *)
          pad 0x30 code (* 0x10 *)
          pad 0x10 "c3" (* 0x40: ret *)
          "85ff74" + (0x100 + target - 0x54).ToString "x2" (* 0x50: je target *)
          pad 0xc "b802000000c3" (* mov eax, 2; ret *)
          "0f0b" (* 0x60: ud2 *) ]
        |> String.concat ""
        |> ByteArray.ofHexString
      Seq.contains (uint64 target) (brewIntelUncovered "x64" bytes).Addresses
    let actual =
      [ hasStart "50e84a000000" 0x10 (* push rax; call 0x60 *)
        hasStart "534889fb5bc3" 0x10 (* push rbx; mov rbx, rdi; pop rbx; ret *)
        (* mov rbx, rax; ret; nops; mov eax, 1; ret *)
        hasStart ("4889c3c3" + String.replicate 12 "90" + "b801000000c3") 0x20 ]
    Assert.AreEqual<bool list>([ false; true; true ], actual)

  [<TestMethod>]
  member _.``Padding that aligns a loop ends before no function``() =
    (* ret; nops; mov rdi, [rdi]; test rdi, rdi; jne back; ret: a function that
       starts with a loop starts at the nops that align the loop, of which
       there may be more than align a function. *)
    let hasStart length =
      let start = uint64 length + 1UL
      let nops = String.replicate length "90"
      let fns =
        "c3" + nops + "488b3f4885ff75f8c3"
        |> ByteArray.ofHexString
        |> brewIntelUncovered "x64"
      Seq.contains start fns.Addresses
    Assert.AreEqual<bool list>([ true; false ], List.map hasStart [ 15; 31 ])

  [<TestMethod>]
  member _.``Code past padding starts a chain of functions round by round``() =
    (* ret; int3 x 15, and at 0x10, 0x20 and 0x30 mov eax, n; ret, each but
       the last followed by int3 x 10. Each function comes to light only in
       the round after the one before it is built. *)
    let padding = String.replicate 10 "cc"
    let code =
      "c3" + String.replicate 15 "cc" + "b801000000c3" + padding
      + "b802000000c3" + padding + "b803000000c3"
      |> ByteArray.ofHexString
    let fns = brewX86Uncovered code
    let expected = [| 0x0UL; 0x10UL; 0x20UL; 0x30UL |]
    CollectionAssert.AreEqual(expected, Seq.toArray fns.Addresses)

  [<TestMethod>]
  member _.``The strategy is asked to post-process once rounds find none``() =
    (* The chain above: the strategy is asked for the functions to build once
       every builder is done only after the identification finds no more, by
       when each of the four functions has a builder, rather than in every
       round, as asking hands it every builder. *)
    let padding = String.replicate 10 "cc"
    let code =
      "c3" + String.replicate 15 "cc" + "b801000000c3" + padding
      + "b802000000c3" + padding + "b803000000c3"
      |> ByteArray.ofHexString
    let hdl = BinHandle.LoadRawImage(code, ISA "x86")
    let funcId =
      IntelFunctionIdentification(hdl, ExceptionInfo hdl)
      :> IFunctionIdentifiable
    let counts = ConcurrentQueue<int>()
    BinaryBrew(hdl, funcId, notingStrategy counts) |> ignore
    CollectionAssert.AreEqual([| 4 |], counts.ToArray())

  [<TestMethod>]
  member _.``A round of the new functions finds what a round of all finds``() =
    (* ret; int3 x 15; mov eax, 1; ret; int3 x 10; mov eax, 2; ret. A round
       that goes through the function at 0x10 alone, once one has gone
       through the one at zero, finds where the next function starts, as one
       that goes through both does. *)
    let padding = String.replicate 10 "cc"
    let code =
      "c3" + String.replicate 15 "cc" + "b801000000c3" + padding
      + "b802000000c3"
      |> ByteArray.ofHexString
    let hdl = BinHandle.LoadRawImage(code, ISA "x86")
    let newFuncId () = IntelFunctionIdentification(hdl, ExceptionInfo hdl)
    let funcId = newFuncId () :> IFunctionIdentifiable
    let fns = BinaryBrew(hdl, funcId, CFGRecovery()).Functions
    let cumulative = newFuncId () :> ICumulativeFunctionIdentifiable
    cumulative.IdentifyMore [| fns[0UL] |] |> ignore
    let sinceLast = cumulative.IdentifyMoreSince [| fns[0x10UL] |]
    let full = newFuncId () :> IIncrementalFunctionIdentifiable
    let all = full.IdentifyMore [| fns[0UL]; fns[0x10UL] |]
    let found = Array.toList sinceLast, Array.toList all
    Assert.AreEqual<Addr list * Addr list>(([ 0x20UL ], [ 0x20UL ]), found)

  (* No frame covers .init and .fini, nor the C runtime right past _start: three
     runs, which make a fourth of the code of this small binary. Once the frame
     of _start covers the C runtime as well, two runs are left, which hold next
     to nothing. *)
  [<TestMethod>]
  [<DataRow(0x26uy, true)>]
  [<DataRow(0xe9uy, false)>]
  member _.``Frames cover code unless much of it lies outside``(size, isBare) =
    let bytes = readZippedBinary "elf_x64_eh_frame"
    bytes[0x2074] <- size (* the size of _start, as its FDE tells *)
    let hdl = BinHandle.LoadFileBytes(bytes, ISA "x64")
    Assert.AreEqual<bool>(isBare, IntelFunctionIdentification.IsNeededFor hdl)

  (* Nothing leads to the function at 0x401170 once its FDE names main instead.
     It lies in one of the three runs of code that no frame covers, past the C
     runtime, while the frames cover less than half of the code. *)
  [<TestMethod>]
  member _.``A function in a long run of code without frames is found``() =
    let bytes = readZippedBinary "elf_x64_stripped"
    (ByteArray.ofHexString "80efffff").CopyTo(bytes, 0x20d0)
    let fns = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64")).Functions
    Assert.AreEqual<bool>(true, Seq.contains 0x401170UL fns.Addresses)

  [<TestMethod>]
  member _.``BinaryBrew goes on past _chkstk``() =
    (* mov eax, 0x1000; call _chkstk; add esp, 0x1000; ret. The return of
       _chkstk pops the address that the call pushed, though from as far down
       the stack as EAX says. *)
    let code = ByteArray.ofHexString "b800100000e81600000081c400100000c3"
    let fns = brewX86WithHelper code chkstk
    let expected = NotNoRet, 0, true
    Assert.AreEqual<NonReturningStatus * int * bool>(expected,
                                                     summarizeCall fns[0UL] 5UL)

  /// Checks that the evaluation of the paths to a return whose target its
  /// block cannot tell takes an instruction that the lifter gives as an
  /// application, here pclmulqdq xmm0, xmm1, 0 ahead of _chkstk, for one that
  /// leaves its destination unknown.
  [<TestMethod>]
  member _.``BinaryBrew goes on past _chkstk past an application``() =
    let code = ByteArray.ofHexString "b800100000e81600000081c400100000c3"
    let pclmulqdq = ByteArray.ofHexString "660f3a44c100"
    let fns = brewX86WithHelper code (Array.append pclmulqdq chkstk)
    let expected = NotNoRet, 0, true
    Assert.AreEqual<NonReturningStatus * int * bool>(expected,
                                                     summarizeCall fns[0UL] 5UL)

  [<TestMethod>]
  member _.``A function that puts back a realigned stack returns``() =
    (* GCC aligns the stack in main of x86, keeping in ECX where it was, and
       saves ECX in its frame, from where the end puts the stack back. The end
       that puts it back a word lower returns to no caller. *)
    let judge restore =
      judgeCallee
        (ISA "x86")
        [ "8d4c240483e4f0" (* lea ecx,[esp+4]; and esp,-16 *)
          "ff71fc5589e5" (* push dword ptr [ecx-4]; push ebp; mov ebp,esp *)
          "5183ec14" (* push ecx; sub esp,20 *)
          "e809000000" (* call g *)
          "8d65fc595d" (* lea esp,[ebp-4]; pop ecx; pop ebp *)
          restore
          "c3" (* ret *)
          "c3" ] (* g: ret *)
    (* lea esp,[ecx-4], and lea esp,[ecx-8] *)
    let actual = [ "8d61fc"; "8d61f8" ] |> List.map judge
    Assert.AreEqual<NonReturningStatus list>([ NotNoRet; NoRet ], actual)

  [<TestMethod>]
  member _.``A function may save where the stack was past a call``() =
    (* Position-independent code reads the PC before it saves EDI, which keeps
       where the stack was, and which the thunk that reads the PC leaves. *)
    let status =
      judgeCallee
        (ISA "x86")
        [ "578d7c240883e4e0" (* push edi; lea edi,[esp+8]; and esp,-32 *)
          "ff77fc5589e5" (* push dword ptr [edi-4]; push ebp; mov ebp,esp *)
          "e81000000057" (* call thunk; push edi *)
          "85c0740190" (* test eax,eax; je past the nop; nop *)
          "8d65fc5f5d" (* lea esp,[ebp-4]; pop edi; pop ebp *)
          "8d67f85fc3" (* lea esp,[edi-8]; pop edi; ret *)
          "8b1c24c3" ] (* thunk: mov ebx,[esp]; ret *)
    Assert.AreEqual<NonReturningStatus>(NotNoRet, status)

  [<TestMethod>]
  member _.``An x64 function that puts back a realigned stack returns``() =
    let status =
      judgeCallee
        (ISA "x64")
        [ "4c8d5424084883e4e0" (* lea r10,[rsp+8]; and rsp,-32 *)
          "41ff72f8554889e5" (* push [r10-8]; push rbp; mov rbp,rsp *)
          "4152e80c000000" (* push r10; call g *)
          "488d65f8415a5d" (* lea rsp,[rbp-8]; pop r10; pop rbp *)
          "498d62f8c3" (* lea rsp,[r10-8]; ret *)
          "c3" ] (* g: ret *)
    Assert.AreEqual<NonReturningStatus>(NotNoRet, status)

  [<TestMethod>]
  member _.``A realigned stack may be put back through the stack pointer``() =
    (* GCC -O3 frees its frame from where the stack pointer is, rather than from
       the frame pointer, to pop where the stack was. The end that frees too
       little pops something else. *)
    let judge free =
      judgeCallee
        (ISA "x64")
        [ "4c8d5424084883e4e0" (* lea r10,[rsp+8]; and rsp,-32 *)
          "41ff72f8554889e5" (* push [r10-8]; push rbp; mov rbp,rsp *)
          "41524883ec08" (* push r10; sub rsp,8 *)
          "e80c000000" (* call g *)
          free
          "415a5d" (* pop r10; pop rbp *)
          "498d62f8c3" (* lea rsp,[r10-8]; ret *)
          "c3" ] (* g: ret *)
    (* add rsp,8, and add rsp,0 *)
    let actual = [ "4883c408"; "4883c400" ] |> List.map judge
    Assert.AreEqual<NonReturningStatus list>([ NotNoRet; NoRet ], actual)

  [<TestMethod>]
  member _.``BinaryBrew takes the frame that __SEH_prolog4 sets up``() =
    (* push 8; push 0x100; call __SEH_prolog4; ret. The caller goes on in the
       frame that the helper sets up, at EBP. *)
    let code = ByteArray.ofHexString "6a086800010000e814000000c3"
    let fns = brewX86WithHelper code sehProlog4
    let defined = definedByCallee fns[0UL] 7UL
    Assert.AreEqual<NonReturningStatus>(NotNoRet, fns[0x20UL].NoRet)
    Assert.AreEqual<Set<string>>(set [ "EBP"; "ESP" ],
                                 Set.intersect defined (set [ "EBP"; "ESP" ]))

  [<TestMethod>]
  member _.``BinaryBrew passes the condition of error on to a wrapper``() =
    (* wrap hands its first argument to error as the status, so it returns
       when, and only when, that argument is zero. *)
    let fn = (recoverFunctions "elf_x86_condnoret")[0x401281UL]
    Assert.AreEqual<NonReturningStatus>(condNoRetOnStack 4, fn.NoRet)

  [<TestMethod>]
  member _.``BinaryBrew passes the condition of error on in a register``() =
    (* The x86-64 wrap hands error the status it gets in RDI, untouched. *)
    let fn = (recoverFunctions "elf_x64_condnoret")[0x2013e1UL]
    let rdi = Intel.Register.toRegID Intel.Register.RDI
    let expected = ConditionalNoRet [ ArgLocation.Reg rdi, OnNonZero ]
    Assert.AreEqual<NonReturningStatus>(expected, fn.NoRet)

  [<TestMethod>]
  member _.``BinaryBrew ends a call passing a non-zero status to a wrapper``() =
    (* _start calls wrap with a zero status and then with one, after which
       wrap never returns, so the code after the second call is not its. *)
    let fn = (recoverFunctions "elf_x86_condnoret")[0x40126cUL]
    let status = condNoRetOnStack 4
    let expected = [ status, 0, true; status, 0, false ]
    let actual = [ summarizeCall fn 0x401270UL; summarizeCall fn 0x40127cUL ]
    Assert.AreEqual<(NonReturningStatus * int * bool) list>(expected, actual)

  [<TestMethod>]
  member _.``BinaryBrew passes the condition of a tail call on``() =
    (* tailwrap jumps to error with the arguments it got, so it returns on
       the same condition, while die sets the status to one first, so it
       never returns. *)
    let fns = recoverFunctions "elf_x86_condnoret"
    let expected = [ condNoRetOnStack 4; NoRet ]
    let actual = [ fns[0x401294UL].NoRet; fns[0x401299UL].NoRet ]
    Assert.AreEqual<NonReturningStatus list>(expected, actual)

  [<TestMethod>]
  member _.``BinaryBrew with SSA passes the condition of a tail call on``() =
    (* tailwrap jumps before it moves the stack pointer, so the frame of
       error starts right where its own does. *)
    let bytes = readZippedBinary "elf_x86_condnoret"
    let hdl = BinHandle.LoadFileBytes(bytes, ISA "x86")
    let options = { CFGRecoveryOptions.Default with UseSSA = true }
    let fns = BinaryBrew(hdl, options).Functions
    let expected = [ condNoRetOnStack 4; condNoRetOnStack 4; NoRet ]
    let actual =
      [ 0x401281UL; 0x401294UL; 0x401299UL ] |> List.map (fun a -> fns[a].NoRet)
    Assert.AreEqual<NonReturningStatus list>(expected, actual)

  [<TestMethod>]
  member _.``BinaryBrew returns from calls conditioned on two arguments``() =
    (* pick passes error its first argument on one path and its second on
       the other, so whether it returns is up to the path as well, which no
       single argument decides. *)
    let fn = (recoverFunctions "elf_x86_condnoret")[0x4012a6UL]
    Assert.AreEqual<NonReturningStatus>(NotNoRet, fn.NoRet)

  [<TestMethod>]
  member _.``BinaryBrew finds a function exiting on a non-zero argument``() =
    (* tail keeps the status it gets in ECX across a call, as error_tail of
       gnulib does, and returns only once it finds the status zero. *)
    let fn = (recoverFunctions "elf_x86_condnoret")[0x4012d0UL]
    let ecx = Intel.Register.toRegID Intel.Register.ECX
    let expected = ConditionalNoRet [ ArgLocation.Reg ecx, OnNonZero ]
    Assert.AreEqual<NonReturningStatus>(expected, fn.NoRet)

  [<TestMethod>]
  member _.``BinaryBrew ends a call passing a status of one in a register``() =
    (* fail passes tail a status of one, so tail never returns to it. *)
    let fn = (recoverFunctions "elf_x86_condnoret")[0x4012e9UL]
    let ecx = Intel.Register.toRegID Intel.Register.ECX
    let expected = ConditionalNoRet [ ArgLocation.Reg ecx, OnNonZero ], 0, false
    let actual = summarizeCall fn 0x4012eeUL
    Assert.AreEqual<NonReturningStatus * int * bool>(expected, actual)

  [<TestMethod>]
  member _.``BinaryBrew finds a function exiting on a non-zero stack slot``() =
    (* check takes the status on the stack, as GCC passes it to error_tail. *)
    let fn = (recoverFunctions "elf_x86_condnoret")[0x4012f3UL]
    Assert.AreEqual<NonReturningStatus>(condNoRetOnStack 4, fn.NoRet)

  [<TestMethod>]
  member _.``BinaryBrew finds a function exiting on a zero argument``() =
    (* assure returns only once its argument is non-zero. *)
    let fn = (recoverFunctions "elf_x86_condnoret")[0x401302UL]
    Assert.AreEqual<NonReturningStatus>(condNoRetOnStackIf OnZero 4, fn.NoRet)

  [<TestMethod>]
  member _.``BinaryBrew ends a call passing zero in a register``() =
    (* finish returns only if its argument is non-zero, as bugReportEnd of
       Valkey does, so it never returns to quit, which passes zero, while it
       does to go, which passes one, and to wrap on the argument of wrap. *)
    let code =
      [ "e81b000000" (* 0x00: main: call go *)
        "e846000000" (* call wrap *)
        "e801000000" (* call quit *)
        "c3" (* ret *)
        "31ff" (* 0x10: quit: xor edi,edi *)
        "e819000000" (* call finish *)
        "c3" (* ret *)
        String.replicate 8 "cc" (* int3 *)
        "bf01000000" (* 0x20: go: mov edi,1 *)
        "e806000000" (* call finish *)
        "c3" (* ret *)
        String.replicate 5 "cc" (* int3 *)
        "85ff" (* 0x30: finish: test edi,edi *)
        "7401" (* je 0x35 *)
        "c3" (* ret *)
        "e806000000" (* call die *)
        String.replicate 6 "cc" (* int3 *)
        "0f0b" (* 0x40: die: ud2 *)
        String.replicate 14 "cc" (* int3 *)
        "e8dbffffff" (* 0x50: wrap: call finish *)
        "c3" ] (* ret *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64")).Functions
    let rdi = Intel.Register.toRegID Intel.Register.RDI
    let status = ConditionalNoRet [ ArgLocation.Reg rdi, OnZero ]
    let expected = [ status; status; NoRet; NotNoRet ]
    let actual =
      [ 0x30UL; 0x50UL; 0x10UL; 0x20UL ] |> List.map (fun a -> fns[a].NoRet)
    Assert.AreEqual<NonReturningStatus list>(expected, actual)

  [<TestMethod>]
  member _.``BinaryBrew ends a call passing zero on the stack``() =
    (* The x86 finish takes its argument on the stack, where quit pushes
       zero, as _serverAssert of Valkey does for bugReportEnd. *)
    let code =
      [ "e80b000000" (* 0x00: main: call quit *)
        "c3" (* ret *)
        String.replicate 10 "cc" (* int3 *)
        "6a00" (* 0x10: quit: push 0 *)
        "e809000000" (* call finish *)
        "83c404" (* add esp,4 *)
        "c3" (* ret *)
        String.replicate 5 "cc" (* int3 *)
        "8b442404" (* 0x20: finish: mov eax,[esp+4] *)
        "85c0" (* test eax,eax *)
        "7401" (* je 0x29 *)
        "c3" (* ret *)
        "e802000000" (* call die *)
        "cccc" (* int3 *)
        "0f0b" ] (* 0x30: die: ud2 *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x86")).Functions
    let expected = [ condNoRetOnStackIf OnZero 4; NoRet; NoRet ]
    let actual = [ 0x20UL; 0x10UL; 0x0UL ] |> List.map (fun a -> fns[a].NoRet)
    Assert.AreEqual<NonReturningStatus list>(expected, actual)

  [<TestMethod>]
  member _.``BinaryBrew finds a function exiting on a non-zero int``() =
    (* The x86-64 tail tests the low half of RDI, which holds an int, after
       keeping it in EBX across a call. *)
    let fn = (recoverFunctions "elf_x64_condnoret")[0x2013f6UL]
    let rdi = Intel.Register.toRegID Intel.Register.RDI
    let expected = ConditionalNoRet [ ArgLocation.Reg rdi, OnNonZero ]
    Assert.AreEqual<NonReturningStatus>(expected, fn.NoRet)

  [<TestMethod>]
  member _.``BinaryBrew ends a shared call on the status every path passes``() =
    (* Both paths of both set the status of error to one before they reach
       the call, whose block sets none, so the call never returns. *)
    let fn = (recoverFunctions "elf_x64_sharednoret")[0x201389UL]
    let rdi = Intel.Register.toRegID Intel.Register.RDI
    let expected = ConditionalNoRet [ ArgLocation.Reg rdi, OnNonZero ], 0, false
    let actual = summarizeCall fn 0x201394UL
    Assert.AreEqual<NonReturningStatus * int * bool>(expected, actual)

  [<TestMethod>]
  member _.``BinaryBrew returns from a shared call when a path passes zero``() =
    (* late sets the status to one on the path it takes first, but its jump
       table later opens a path that sets zero for the same call, which thus
       returns. *)
    let fn = (recoverFunctions "elf_x64_sharednoret")[0x2013a3UL]
    let rdi = Intel.Register.toRegID Intel.Register.RDI
    let expected = ConditionalNoRet [ ArgLocation.Reg rdi, OnNonZero ], 0, true
    let actual = summarizeCall fn 0x2013aeUL
    Assert.AreEqual<NonReturningStatus * int * bool>(expected, actual)

  [<TestMethod>]
  member _.``BinaryBrew recovers functions while the thread pool is stuck``() =
    (* The workers block on replies from the manager, so if handing over a
       request or a reply ever waited for a pool thread, a pool that stops
       running work would stall the whole recovery for good. *)
    let count = ref 0
    let finished =
      runWithoutThreadPool (TimeSpan.FromSeconds 60.0) (fun () ->
        count.Value <- (recoverFunctions "elf_x64_jmptbl").Count)
    Assert.AreEqual<bool * bool>((true, true), (finished, count.Value > 0))

  [<TestMethod>]
  member _.``BinaryBrew writes nothing to the console``() =
    use captured = new StringWriter()
    let stdout, stderr = Console.Out, Console.Error
    Console.SetOut captured
    Console.SetError captured
    try
      brewRet throwingHook |> ignore
    finally
      Console.SetOut stdout
      Console.SetError stderr
    Assert.AreEqual<string>("", captured.ToString())

  [<TestMethod>]
  member _.``BinaryBrew reports a function whose recovery throws``() =
    let brew = brewRet throwingHook
    let failures =
      brew.RecoveryFailures
      |> Array.map (fun f -> f.EntryPoint, f.Exception.Message)
      |> Array.toList
    Assert.AreEqual<(Addr * string) list>([ 0UL, "boom" ], failures)
    Assert.AreEqual<int>(0, brew.Functions.Count)

  [<TestMethod>]
  member _.``BinaryBrew aborts when its global context fails to update``() =
    let hook (ctx: CFGBuildingContext<DummyContext, DummyContext>) =
      ctx.UpdateGlobalContext(fun _ ->
        raise (InvalidOperationException "boom"))
    Assert.Throws<AggregateException>(fun () -> brewRet hook |> ignore)
    |> ignore

  [<TestMethod>]
  member _.``BinaryBrew aborts when its recovery runs out of memory``() =
    let hook (_: CFGBuildingContext<DummyContext, DummyContext>) =
      raise (OutOfMemoryException())
    Assert.Throws<AggregateException>(fun () -> brewRet hook |> ignore)
    |> ignore

  [<TestMethod>]
  member _.``BinaryBrew makes and resets contexts through its strategy``() =
    let log = ConcurrentQueue<string>()
    wrapStrategy (reloadOnce ()) (loggingContexts log)
    |> brewRetWith
    |> ignore
    let calls = log |> Seq.distinct |> Seq.sort |> Seq.toList
    Assert.AreEqual<string list>([ "create"; "global"; "reset" ], calls)

  [<TestMethod>]
  member _.``BinaryBrew orders every action by its strategy prioritizer``() =
    let judged = ConcurrentQueue<CFGAction>()
    let handled = ConcurrentQueue<CFGAction>()
    let onAction (inner: ICFGBuildingStrategy<_, _>) ctx queue action =
      handled.Enqueue action
      inner.OnAction(ctx, queue, action)
    let judge = loggingPrioritizer judged
    let strategy = wrapStrategyWith judge onAction (CFGRecovery())
    (* call 5; ret *)
    brewCodeWith [| 0xe8uy; 0uy; 0uy; 0uy; 0uy; 0xc3uy |] strategy |> ignore
    (* Every push is judged, so no action is handled more than judged. *)
    let count action actions = Seq.filter ((=) action) actions |> Seq.length
    let unjudged =
      Seq.distinct handled
      |> Seq.filter (fun action -> count action handled > count action judged)
      |> Seq.toList
    Assert.AreEqual<CFGAction list>([], unjudged)

  [<TestMethod>]
  member _.``BinaryBrew keeps what callers know of each finished function``() =
    let bytes = readZippedBinary "elf_x64_iplt"
    let brew = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64"))
    let builders =
      brew.Builders.Values
      |> Array.choose (function
        | :? ICFGBuildable<DummyContext, DummyContext> as builder
          when builder.BuilderState = Finished -> Some builder
        | _ -> None)
    let expected =
      builders
      |> Array.map (fun builder ->
        let ctx = builder.Context
        { Status = ctx.NonReturningStatus
          Unwinding = ctx.UnwindingBytes
          Clobbered = Set.ofSeq ctx.ClobberedRegs
          ExitDefs = ctx.ExitDefs
          IsExternal = false
          PointerWrites = ctx.PointerWrites })
      |> Array.toList
    let actual = builders |> Array.map (fun b -> b.CalleeInfo) |> Array.toList
    Assert.AreNotEqual<int>(0, builders.Length)
    Assert.AreEqual<CalleeInfo list>(expected, actual)

  [<TestMethod>]
  member _.``A function that calls itself clobbers what it writes``() =
    (* The function counts EDI down to zero by calling itself, and touches no
       other register that a callee may modify, so its callers may keep what
       they have in R11 over a call to it, as GCC does. *)
    let code =
      [ "85ff" (* 0x0: test edi,edi *)
        "7407" (* je 0xb *)
        "ffcf" (* dec edi *)
        "e8f5ffffff" (* call 0x0 *)
        "c3" (* 0xb: ret *) ]
      |> String.concat ""
      |> ByteArray.ofHexString
    let brew = brewCodeWith code (CFGRecovery())
    let clobbered = Set.ofSeq brew.Builders[0x0UL].Context.ClobberedRegs
    let clobbers = Intel.Register.toRegID >> clobbered.Contains
    Assert.AreEqual<bool>(true, clobbers Intel.Register.RDI)
    Assert.AreEqual<bool>(false, clobbers Intel.Register.R11)

  [<TestMethod>]
  member _.``Recovery Starts Each Analysis From The Current Graph``() =
    let bytes = readZippedBinary "elf_x64_iplt"
    let brew = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64"))
    let ctx =
      brew.Builders.Values
      |> Array.find (fun b ->
        b.BuilderState = Finished && not b.IsExternal
        && brew.Builders[b.EntryPoint].Context.CFG.VertexCount > 0)
      |> fun b -> brew.Builders[b.EntryPoint].Context
    let vs = ctx.CFG.Vertices
    let cp = ctx.CP
    let uva = ctx.UVA
    ctx.ReleaseRecoveryState()
    ctx.MarkAnalysisPending vs[0]
    Assert.AreEqual<int>(0, Seq.length cp.State.PendingVertices)
    Assert.AreEqual<int>(0, Seq.length uva.State.PendingVertices)
    Assert.AreSame(cp, ctx.CP)
    Assert.AreEqual<int>(vs.Length, Seq.length cp.State.PendingVertices)
    Assert.AreEqual<int>(0, Seq.length uva.State.PendingVertices)
    cp.State.ClearPendingVertices()
    ctx.MarkAnalysisPending vs[0]
    Assert.AreEqual<int>(1, Seq.length cp.State.PendingVertices)
    Assert.AreSame(uva, ctx.UVA)
    Assert.AreEqual<int>(vs.Length, Seq.length uva.State.PendingVertices)

  /// Intel code keeps every stack slot across calls, so the recovery neither
  /// summarizes what a function writes through the pointers it gets nor lets
  /// a call write the slots whose addresses it hands on.
  [<TestMethod>]
  member _.``BinaryBrew follows no pointer writes of Intel code``() =
    let bytes = readZippedBinary "elf_x64_iplt"
    let brew = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64"))
    let contexts =
      brew.Builders.Values
      |> Array.choose (function
        | :? ICFGBuildable<DummyContext, DummyContext> as builder
          when builder.BuilderState = Finished -> Some builder.Context
        | _ -> None)
    let tracking =
      contexts
      |> Array.filter (fun ctx ->
        ctx.CP.State.TracksCallClobbers
        || ctx.PointerWrites <> UnknownPointerWrites)
      |> Array.map (fun ctx -> ctx.FunctionAddress)
      |> Array.toList
    Assert.AreNotEqual<int>(0, contexts.Length)
    Assert.AreEqual<Addr list>([], tracking)

  /// GAS hands the address of an object on its stack to a callee that fills
  /// it, and reads the index of a switch from the object, whose range check
  /// would read what the object held before the call. A call of RISCV code
  /// forgets the slots that its callee may write, without a summary of what
  /// each function writes, which costs more than the slots that it spares.
  [<TestMethod>]
  member _.``BinaryBrew forgets slots past RISCV calls without summaries``() =
    let bytes = readZippedBinary "elf_riscv64"
    let isa = ISA(Architecture.RISCV, Endian.Little, WordSize.Bit64)
    let brew = BinaryBrew(BinHandle.LoadFileBytes(bytes, isa))
    let contexts =
      brew.Builders.Values
      |> Array.choose (function
        | :? ICFGBuildable<DummyContext, DummyContext> as builder
          when builder.BuilderState = Finished -> Some builder.Context
        | _ -> None)
    let missing =
      contexts
      |> Array.filter (fun ctx ->
        not ctx.CP.State.TracksCallClobbers
        || ctx.PointerWrites <> UnknownPointerWrites)
      |> Array.map (fun ctx -> ctx.FunctionAddress)
      |> Array.toList
    Assert.AreNotEqual<int>(0, contexts.Length)
    Assert.AreEqual<Addr list>([], missing)

  [<TestMethod>]
  member _.``BinaryBrew records the callers of an external function``() =
    let fns = recoverFunctions "elf_x64_noplt"
    let find name = fns.Sequence |> Seq.find (fun fn -> fn.Name = name)
    let callers = (find "helper@got").Callers |> Seq.toList
    Assert.AreEqual<Addr list>([ (find "entry").EntryPoint ], callers)

  [<TestMethod>]
  member _.``CFGBuildingContext shows strategies only what they may use``() =
    let names =
      typeof<CFGBuildingContext<DummyContext, DummyContext>>.GetProperties()
      |> Array.map (fun p -> p.Name)
      |> Array.sort
      |> Array.toList
    let expected =
      [ "BBLFactory"
        "BinHandle"
        "CFG"
        "CP"
        "Callers"
        "ClobberedRegs"
        "EntryMode"
        "ExitDefs"
        "ExnInfo"
        "FunctionAddress"
        "FunctionName"
        "GapAnalysisVertices"
        "IntraCallTable"
        "JumpTables"
        "NonReturningStatus"
        "PointerWrites"
        "UnwindingBytes"
        "UserContext"
        "Vertices" ]
    Assert.AreEqual<string list>(expected, names)

  [<TestMethod>]
  member _.``BinaryBrew builds only the functions defined in the binary``() =
    let bytes = readZippedBinary "elf_x64_noplt"
    let brew = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64"))
    let kinds =
      brew.Builders.Values
      |> Array.map (fun builder ->
        let isBuildable = builder :? ICFGBuildable<DummyContext, DummyContext>
        builder.IsExternal, isBuildable)
      |> Array.distinct
      |> Array.sort
      |> Array.toList
    Assert.AreEqual<(bool * bool) list>([ false, true; true, false ], kinds)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``Known functions leave a strategy none other to build``() =
    (* The identification knows every function up front, of which there is
       one, at address zero, so the recovery builds none at 0x10 when the
       strategy asks for it, and ends all the same. *)
    let code =
      Array.init 0x11 (fun i -> if i % 0x10 = 0 then 0xc3uy else 0xccuy)
    let isa = ISA(Architecture.Intel, WordSize.Bit64)
    let hdl = BinHandle.LoadRawImage(code, isa)
    let funcId =
      { new IExhaustiveFunctionIdentifiable with
          member _.Identify() = [| 0UL |] }
    let brew = BinaryBrew(hdl, funcId, askingStrategy [| 0x10UL |])
    CollectionAssert.AreEqual([| 0UL |], Seq.toArray brew.Functions.Addresses)

  (* The constant propagation of a function knows the address that an
     instruction computes off the PC, as it does not know one on the stack. An
     instruction that only takes an address, as lea does, reaches no memory
     there. *)
  [<TestMethod>]
  member _.``BinaryBrew records the globals an instruction reads or writes``() =
    let code =
      [ "8b051a000000" (* 00: mov eax, [rip+0x1a] *)
        "890518000000" (* 06: mov [rip+0x18], eax *)
        "83051500000001" (* 0c: add dword [rip+0x15], 1 *)
        "488d3d16000000" (* 13: lea rdi, [rip+0x16] *)
        "8b4c2408" (* 1a: mov ecx, [rsp+8] *)
        "c3" (* 1e: ret *)
        String.replicate 0x19 "00" ]
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let hdl = BinHandle.LoadRawImage(bytes, ISA "x64")
    let reference ins target kind =
      { Instruction = ins; Target = target; Kind = kind }
    let expected =
      [| reference 0x00UL 0x20UL ReferenceKind.Read
         reference 0x06UL 0x24UL ReferenceKind.Write
         reference 0x0cUL 0x28UL ReferenceKind.Read
         reference 0x0cUL 0x28UL ReferenceKind.Write |]
    let fn = BinaryBrew(hdl).Functions[0UL]
    CollectionAssert.AreEqual(expected, fn.References)

  (* The cases of pick join its CFG only after the recovery has read the table
     of pick, and its references cover them all the same. *)
  [<TestMethod>]
  member _.``BinaryBrew records the globals that a case of a switch reads``() =
    let fn = pickWithTable "8b05da000000" (* mov eax,[rip+0xda] *) "cccccccc"
    let expected =
      [| { Instruction = 0x201320UL
           Target = 0x201400UL
           Kind = ReferenceKind.Read } |]
    CollectionAssert.AreEqual(expected, fn.References)

  [<TestMethod>]
  member _.``BinaryBrew keeps either argument that prevents returning``() =
    let reg r = ArgLocation.Reg(Intel.Register.toRegID r)
    let tests =
      [ reg Intel.Register.RDI, OnZero; reg Intel.Register.RSI, OnNonZero ]
    let check a b expected =
      let code =
        [ $"bf{a}000000be{b}000000" (* mov edi,a; mov esi,b *)
          "e801000000c3" (* call p; ret *)
          "4885ff7506e816000000c3" (* p: if !a die *)
          "85f67405e80c000000c3" (* if b die *)
          String.replicate 12 "cc"
          "0f0b" ] (* die: ud2 *)
      let bytes = code |> String.concat "" |> ByteArray.ofHexString
      let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64")).Functions
      let status = ConditionalNoRet(List.sort tests)
      Assert.AreEqual<NonReturningStatus>(status, fns[0x10UL].NoRet)
      Assert.AreEqual<NonReturningStatus>(expected, fns[0UL].NoRet)
    check "00" "00" NoRet
    check "00" "01" NoRet
    check "01" "00" NotNoRet
    check "01" "01" NoRet

  (* f dies on a null pointer, and goes on to h, which dies on a null pointer
     that f reads from memory. What h does tells nothing of the argument of f,
     which f still dies on. *)
  [<TestMethod>]
  member _.``BinaryBrew keeps the guard of a conditional tail call``() =
    let rdi = ArgLocation.Reg(Intel.Register.toRegID Intel.Register.RDI)
    let code =
      [ "e80b000000e826000000c3cccccccccc" (* main: f(); h(); ret *)
        "4885ff7506e826000000c3" (* f: if !a die *)
        "488b3feb10" (* 0x1b: mov rdi, [rdi]; jmp h *)
        String.replicate 16 "cc"
        "4885ff7505e806000000c3cccccccccc" (* h: if !a die; ret *)
        "0f0b" ] (* die: ud2 *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64")).Functions
    let expected = ConditionalNoRet [ rdi, OnZero ]
    Assert.AreEqual<NonReturningStatus>(expected, fns[0x30UL].NoRet)
    Assert.AreEqual<NonReturningStatus>(expected, fns[0x10UL].NoRet)

  (* f dies on a null second argument, and passes the first one on to h, which
     dies unless it is zero, before it returns: either keeps f from it. *)
  [<TestMethod>]
  member _.``BinaryBrew joins a guard with a conditional call``() =
    let reg r = ArgLocation.Reg(Intel.Register.toRegID r)
    let code =
      [ "e80b000000e826000000c3cccccccccc" (* main: f(); h(); ret *)
        "4885f67506e826000000c3" (* f: if !b die *)
        "e810000000c3" (* 0x1b: h(a); ret *)
        String.replicate 15 "cc"
        "85ff7405e807000000c3cccccccccccc" (* h: if a die; ret *)
        "0f0b" ] (* die: ud2 *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64")).Functions
    let expected =
      NoRetGuards.ofTerms
        [ reg Intel.Register.RSI, OnZero
          reg Intel.Register.RDI, OnNonZero ]
    Assert.AreEqual<NonReturningStatus>(expected, fns[0x10UL].NoRet)

  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``BinaryBrew relaxes a recursive disjunction and keeps null``() =
    let code =
      [ "85d27406e817000000c385c97406e81d" (* dispatch to wants, nulls, f *)
        "000000c3e867000000c3cccccccccccc"
        "bf01000000be01000000e811000000c3" (* wants: p(1, 1) *)
        "31ff31f6e807000000c3cccccccccccc" (* nulls: p(NULL, 0) *)
        "4885ff7506e826000000c385f67405e8" (* p: if !a die; if b q *)
        "0c000000c3cccccccccccccccccccccc"
        "31f6e8d9ffffffc3cccccccccccccccc" (* q: p(a, 0) *)
        "0f0bcccccccccccccccccccccccccccc" (* die: ud2 *)
        "85d2750f4885ff750a31ff31f6e8aeff" (* f: p(NULL, 0) or g(y, x) *)
        "ffffc34887f7e805000000c3cccccccc"
        "e8dbffffffc3" ] (* g: f(x, y) *)
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64")).Functions
    let rdi = Intel.Register.toRegID Intel.Register.RDI
    let expected =
      [ ConditionalNoRet [ ArgLocation.Reg rdi, OnZero ]
        NotNoRet
        NoRet
        NoRet
        NoRet ]
    let actual =
      [ 0x40UL; 0x20UL; 0x30UL; 0x80UL; 0xa0UL ]
      |> List.map (fun a -> fns[a].NoRet)
    Assert.AreEqual<NonReturningStatus list>(expected, actual)

  [<TestMethod>]
  member _.``No-return joins only remove published conditions``() =
    let reg r = ArgLocation.Reg(Intel.Register.toRegID r)
    let x = reg Intel.Register.RDI
    let y = reg Intel.Register.RSI
    let z = reg Intel.Register.RDX
    let a = ConditionalNoRet [ x, OnZero ]
    let b = ConditionalNoRet [ y, OnNonZero ]
    let ab = NoRetGuards.ofTerms [ x, OnZero; y, OnNonZero ]
    let bc = NoRetGuards.ofTerms [ y, OnNonZero; z, OnZero ]
    let join = NoRetGuards.join
    let check expected actual =
      Assert.AreEqual<NonReturningStatus>(expected, actual)
    check ab (join UnknownNoRet ab)
    check ab (join NoRet ab)
    check a (join ab a)
    check a (join a ab)
    check b (join ab bc)
    check NotNoRet (join a b)
    check NotNoRet (join NotNoRet ab)
    let statuses = [ UnknownNoRet; NoRet; a; b; ab; bc; NotNoRet ]
    for i in statuses do
      check i (join i i)
      for j in statuses do
        check (join i j) (join j i)
        for k in statuses do
          check (join (join i j) k) (join i (join j k))

  /// Checks that a call of the function itself leads to the handler of the
  /// exceptions that it may raise, as any other call does: main of
  /// elf_x64_eh_frame calls risky at 0x123b, which is made to call main here,
  /// and catches what comes of it at 0x1247, where nothing else leads.
  [<TestMethod>]
  member _.``A recursive call leads to its exception handler``() =
    let bytes = readZippedBinary "elf_x64_eh_frame"
    (ByteArray.ofHexString "e8e9ffffff").CopyTo(bytes, 0x123b) (* call main *)
    let brew = BinaryBrew(BinHandle.LoadFileBytes(bytes, ISA "x64"))
    let cfg = brew.Functions[0x1229UL].CFG
    let kinds =
      cfg.Vertices
      |> Array.filter (fun v -> v.VData.Internals.PPoint.Address = 0x1247UL)
      |> Array.collect cfg.GetPredEdges
      |> Array.map _.Label
    CollectionAssert.AreEqual([| ExceptionFallThroughEdge |], kinds)

  (* f stores the address of x in the variable at 0x4030 and calls through the
     variable later. Only that tells of x, as g runs on into it, as a function
     does past a call that the recovery has yet to find never to return. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A pointer that x64 code calls through is a function``() =
    let entriesWith call =
      let fns =
        recoverFramelessOnX64
          [ "e830000000" (* main: call f *)
            "e826000000" (* call g *)
            "c3" (* ret *)
            String.replicate 37 "90" (* nops *)
            "31f6" (* 0x1130: g: xor esi, esi *)
            "31c0" (* 0x1132: x: xor eax, eax *)
            "c3" (* ret *)
            "488d05f6ffffff" (* 0x1135: f: lea rax, [x] *)
            "488905ed2e0000" (* mov [0x4030], rax *)
            "31ff" (* xor edi, edi *)
            call (* 0x1145 *)
            "c3" (* ret *) ]
      Seq.toArray fns.Addresses
    let callSlot = "ff15e52e0000" (* call [0x4030] *)
    let callUnlessNull = (* mov rax, [0x4030]; test rax, rax; je; call rax *)
      "488b05e42e0000" + "4885c0" + "7402" + "ffd0"
    let nop6 = "660f1f440000"
    CollectionAssert.Contains(entriesWith callSlot, 0x1132UL)
    CollectionAssert.Contains(entriesWith callUnlessNull, 0x1132UL)
    CollectionAssert.DoesNotContain(entriesWith nop6, 0x1132UL)

  (* die ends with a call through the variable at 0x4030, which only set stores
     in: its argument, which is h, which never returns, so neither does die.
     Nothing tells once init stores two words at once from 0x4028 on, or takes
     the address of what lies at 0x4020, unless it shows that another variable
     lies between, at 0x4028. *)
  [<TestMethod>]
  [<Timeout(10000)>]
  member _.``A call through a variable ends unless others may set it``() =
    let statusWith init =
      let pads = 15 - String.length init / 2
      let fns =
        recoverFramelessOnX64
          [ "488d3d39000000" (* main: lea rdi, [h] *)
            "e824000000" (* call set *)
            "e83f000000" (* call init *)
            "e84a000000" (* call die *)
            "c3" (* ret *)
            String.replicate 25 "90" (* nops *)
            "48893df92e0000" (* 0x1130: set: mov [0x4030], rdi *)
            "c3" (* ret *)
            "9090909090909090" (* nops *)
            "ebfe" (* 0x1140: h: jmp h *)
            "9090909090909090909090909090" (* nops *)
            init (* 0x1150: init *)
            "c3" (* ret *)
            String.replicate pads "90" (* nops *)
            "4883ec08" (* 0x1160: die: sub rsp, 8 *)
            "ff15c62e0000" (* call [0x4030] *)
            "4883c408" (* add rsp, 8 *)
            "c3" (* ret *) ]
      fns[0x1160UL].NoRet
    let nop7 = "0f1f8000000000"
    let movups = "0f1105d12e0000" (* movups [0x4028], xmm0 *)
    Assert.AreEqual<NonReturningStatus>(NoRet, statusWith nop7)
    let store = "488905d12e0000" (* mov [0x4028], rax *)
    let take = "488d05c22e0000" (* lea rax, [0x4020] *)
    Assert.AreEqual<NonReturningStatus>(NotNoRet, statusWith movups)
    Assert.AreEqual<NonReturningStatus>(NotNoRet, statusWith (nop7 + take))
    Assert.AreEqual<NonReturningStatus>(NoRet, statusWith (store + take))
