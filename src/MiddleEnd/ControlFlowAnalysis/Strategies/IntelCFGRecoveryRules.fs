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


namespace B2R2.MiddleEnd.ControlFlowAnalysis.Strategies

open System.Collections.Generic
open B2R2
open B2R2.FrontEnd.BinFile
open B2R2.FrontEnd.Intel
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies.CFGRecoveryCommon
open B2R2.MiddleEnd.DataFlow

[<AutoOpen>]
module private IntelCFGRecoveryRules =
  /// Checks if the jump at jmpAddr leaves code that a frame of the function
  /// table of a PE image covers for code that none covers. The x64 ABI makes
  /// a frame cover all the code of a function that has one, so the code there
  /// is another function, a leaf one, and the jump has torn its frame down.
  let leavesFrameForLeafCode (ctx: CFGBuildingContext<_, _>) jmpAddr target =
    match ctx.BinHandle.File with
    | :? PEBinFile as pe ->
      not (pe.KeepsEntryStackPointer jmpAddr)
      && pe.KeepsEntryStackPointer target
    | _ ->
      false

  /// Checks if the code from the given address up to the target is int3
  /// alone, which MSVC pads code with, if any.
  let rec padsUpTo (ctx: CFGBuildingContext<_, _>) addr target =
    if addr >= target then
      addr = target
    else
      match ctx.ScanningUnit.TryParseInstruction(addr: Addr) with
      | Ok ins when (ins :?> Instruction).Opcode = Opcode.INT3 ->
        padsUpTo ctx (addr + uint64 ins.Length) target
      | _ ->
        false

  /// Checks if the jump at jmpAddr reaches the given target of a PE image in
  /// its near form, which holds a four-byte displacement, past nothing but
  /// int3. A compiler takes the short form for a jump within its function
  /// that goes as near as that, as it knows how far the jump goes, so only the
  /// linker makes a near jump reach the code right past it: a function that
  /// the jump calls as its tail, as adler32 of zlib does adler32_z.
  let jumpsNearPastPadding (ctx: CFGBuildingContext<_, _>) jmpAddr target =
    if ctx.BinHandle.File.Format <> FileFormat.PEBinary then
      false
    else
      match ctx.BBLFactory.PeekInstruction jmpAddr with
      | Ok ins ->
        (ins :?> Instruction).Opcode = Opcode.JMP
        && ins.Length >= 5u
        && ins.DirectBranchTarget() = (true, target)
        && padsUpTo ctx (jmpAddr + uint64 ins.Length) target
      | Error _ ->
        false

  /// Checks if the given address lies outside the function of the given
  /// context: below its entry, or at or past the entry of the next function.
  let liesOutside (ctx: CFGBuildingContext<_, _>) addr =
    let fnAddr = ctx.FunctionAddress
    addr < fnAddr || not (isWithinFunction ctx fnAddr addr)

  /// Checks if the code right before the given address is int3, which MSVC
  /// pads code with, or a ret, so that no code runs on into the address.
  let followsFlowEnd (ctx: CFGBuildingContext<_, _>) addr =
    match ctx.ScanningUnit.TryParseInstruction(addr - 1UL) with
    | Ok ins ->
      ins.Length = 1u
      && (ins.IsRET || (ins :?> Instruction).Opcode = Opcode.INT3)
    | Error _ ->
      false

  /// Checks if a jump to the given target may call a function there as its
  /// tail in a PE image: the target lies outside the function, right past
  /// int3 or a ret, and the code there starts cleanly, as IntelCode tells.
  let mayCallAsTail (ctx: CFGBuildingContext<_, _>) target =
    ctx.BinHandle.File.Format = FileFormat.PEBinary
    && liesOutside ctx target
    && followsFlowEnd ctx target
    && IntelCode.startsCleanly ctx.BinHandle ctx.ScanningUnit target

  /// Checks if the jump at jmpAddr, which lies before where the next function
  /// starts, goes to the given target past there, right past int3 or a ret,
  /// as followsFlowEnd tells. Compiled code keeps each function in one piece,
  /// so a jump over a function that the recovery knows leaves its own for a
  /// function at the target, whatever the code there looks like, unless the
  /// code above runs on into the target, as hand-written code may enter
  /// another function past its first instruction. A jump past the next
  /// function jumps over none: it lies in code that the function took in
  /// before the next one came to light, which its rebuild leaves out.
  let jumpsOverFunction (ctx: CFGBuildingContext<_, _>) jmpAddr target =
    match ctx.ManagerChannel.GetNextFunctionAddress ctx.FunctionAddress with
    | Some next -> jmpAddr < next && target > next && followsFlowEnd ctx target
    | None -> false

  /// Checks if the stack pointer points where it pointed as the function of
  /// the given context entered, on exit from the given vertex, as the data
  /// flow of the function tells: it joins every path to the vertex, through
  /// the summaries of the callees on the way, however many blocks the
  /// function has, so that the verdict hangs on no bound that the function
  /// outgrows as the recovery builds it. No definition on the way means that
  /// the stack pointer holds what the function got.
  let keepsEntryStackPointer (ctx: CFGBuildingContext<_, _>) v =
    let cp = ctx.CP
    (cp :> IDataFlowComputable<_, _, _>).Compute ctx.CFG |> ignore
    match LowUIRAddress.initialValue ctx.BinHandle with
    | Some(Regular _ as sp, entry) ->
      match cp.State.TryGetOutgoingDef(v, sp) with
      | Some def -> cp.State.ReadAddress def = entry
      | None -> true
    | _ ->
      false

  /// Checks if the block of the function of the given context that ends with
  /// the instruction at the given address leaves the stack pointer where the
  /// function entered, as keepsEntryStackPointer tells.
  let keepsEntryStackPointerAt (ctx: CFGBuildingContext<_, _>) insAddr =
    ctx.CFG.Vertices
    |> Array.tryFind (fun v ->
      let bbl = v.VData.Internals
      not bbl.IsAbstract && bbl.LastInstruction.Address = insAddr)
    |> Option.exists (keepsEntryStackPointer ctx)

  /// Checks if the jump at jmpAddr of an ELF image enters a part split off its
  /// function, such as a cold part of GCC, as the frames tell.
  let entersSplitOffPart (ctx: CFGBuildingContext<_, _>) jmpAddr target =
    match ctx.BinHandle.File with
    | :? ELFBinFile as elf -> elf.IsWithinSplitOffPart(jmpAddr, target)
    | _ -> false

  /// Checks if the jump at jmpAddr, in an image other than a PE one, whose own
  /// rules judge such jumps, may call a function at the given target below
  /// the entry of its function as its tail: every path to the jump leaves the
  /// stack pointer where the function entered, as keepsEntryStackPointerAt
  /// tells, so that the code there runs on the stack of the caller and returns
  /// to it, and no code above the target runs on into it, as followsFlowEnd
  /// tells. A compiler keeps the code of a function past its entry, but for a
  /// part that it splits off, which runs within the frame of the function and
  /// which the frames tell, if any, so code below the entry that the jump
  /// leaves for with the frame torn down is another function, as Chrome jumps
  /// to one with a jump that pops every register that its function pushed.
  let leavesFrameForCodeBelow (ctx: CFGBuildingContext<_, _>) jmpAddr target =
    ctx.BinHandle.File.Format <> FileFormat.PEBinary
    && target < ctx.FunctionAddress
    && followsFlowEnd ctx target
    && not (entersSplitOffPart ctx jmpAddr target)
    && keepsEntryStackPointerAt ctx jmpAddr

  /// Checks if the conditional jump at jmpAddr may call a function at the
  /// given target as its tail in a PE image: the target lies below the entry
  /// of the function, the jump runs where no frame of the function table
  /// covers it, so that RSP holds the return address of the function, as the
  /// x64 ABI makes it in leaf code, and the target may start a function, as
  /// mayCallAsTail tells. Only a target below the entry counts, as telling
  /// whether one past the entry lies out of the function would ask the
  /// manager for the next function at every conditional jump.
  let mayCallAsCondTail (ctx: CFGBuildingContext<_, _>) jmpAddr target =
    match ctx.BinHandle.File with
    | :? PEBinFile as pe ->
      target < ctx.FunctionAddress
      && pe.KeepsEntryStackPointer jmpAddr
      && mayCallAsTail ctx target
    | _ ->
      false

  /// Checks if the conditional jump at jmpAddr of an x86 PE image, which keeps
  /// no function table to tell how deep in its frame the jump runs, leaves for
  /// the entry of another function below the entry of its own with the stack
  /// pointer where its function entered, as keepsEntryStackPointerAt tells,
  /// so that the jump calls the other as its tail, as
  /// get_openbsd_elfcore_note_type of readelf does get_note_type. Only a
  /// target below the entry counts, as no bound keeps the code there out of
  /// the function otherwise, while the next function bounds it above.
  let leavesForEntryBelow (ctx: CFGBuildingContext<_, _>) jmpAddr target =
    ctx.BinHandle.File.Format = FileFormat.PEBinary
    && ctx.BinHandle.ISA.IsX86
    && target < ctx.FunctionAddress
    && isFuncEntryPoint ctx target
    && keepsEntryStackPointerAt ctx jmpAddr

  /// Checks if the call that ends the given block reads the PC, as 32-bit x86
  /// code does by calling the instruction right after the call, which pops the
  /// address that the call pushes.
  let isGetPCThunk (ctx: CFGBuildingContext<_, _>) srcBBL calleeAddr =
    if ctx.BinHandle.ISA.IsX86 then
      let ins = (srcBBL: ILowUIRBasicBlock).LastInstruction
      let nextAddr = ins.Address + uint64 ins.Length
      if calleeAddr = nextAddr then
        match ctx.BBLFactory.PeekBBL calleeAddr with
        | Ok bbl -> bbl[0].IsPop (* Call to pop *)
        | Error _ -> false
      else
        false
    else
      false

  /// Checks if a jump of the function of the given context leads to the given
  /// address, where the function has built a block.
  let jumpsTo (ctx: CFGBuildingContext<_, _>) addr =
    let blocks =
      ctx.CFG.Vertices
      |> Array.map (fun v -> v.VData.Internals)
      |> Array.filter (fun bbl -> not bbl.IsAbstract)
    blocks |> Array.exists (fun bbl -> bbl.Range.Min = addr)
    && blocks
       |> Array.exists (fun bbl ->
         let ins = bbl.LastInstruction
         not ins.IsCall && ins.DirectBranchTarget() = (true, addr))

  /// Checks if the code of the function of the given context leads from the
  /// given address to the given one.
  let leadsTo (ctx: CFGBuildingContext<_, _>) fromAddr toAddr =
    let covers addr (v: IVertex<LowUIRBasicBlock>) =
      let bbl = v.VData.Internals
      not bbl.IsAbstract && bbl.Range.IsIncluding addr
    let visited = HashSet<IVertex<LowUIRBasicBlock>>()
    let stack = Stack(ctx.CFG.Vertices |> Array.filter (covers fromAddr))
    let mutable found = false
    while not found && stack.Count > 0 do
      let v = stack.Pop()
      if not (visited.Add v) then ()
      elif covers toAddr v then found <- true
      else for succ in ctx.CFG.GetSuccs v do stack.Push succ
    found

  /// Checks if the call that ends the given block reaches a label of the
  /// function of the given context rather than a function: code past its
  /// entry and before the call that a jump of the function leads to as well,
  /// where no function starts, and that leads to no call to it, as _dtol3 of
  /// the CRT of MSVC jumps to and calls _dtol3_getbits. A function that the
  /// function has taken in as its own code, as it jumps to it as its tail,
  /// lies past the call or before the entry, or calls itself.
  let callsLabel (ctx: CFGBuildingContext<_, _>) bbl callee =
    let callsite = (bbl: ILowUIRBasicBlock).LastInstruction.Address
    ctx.FunctionAddress < callee && callee < callsite
    && not (isFuncEntryPoint ctx callee)
    && jumpsTo ctx callee
    && not (leadsTo ctx callee callsite)

  /// Checks if the call reaches a __finally block of the function of the
  /// given context in an x86 PE image, which the function calls itself as it
  /// leaves the __try block of the __finally block.
  let callsTerminationHandler (ctx: CFGBuildingContext<_, _>) callee =
    match ctx.BinHandle.File with
    | :? PEBinFile as pe -> IntelSEH.isInTerminationHandler ctx pe callee
    | _ -> false

  /// Checks if the code of the function of the given context reads memory at
  /// the given address by a displacement, as MSVC code reads the bytes that
  /// pick the entry of a jump table, which it keeps right past the table.
  let readsAsData (ctx: CFGBuildingContext<_, _>) addr =
    let baseAddr = ctx.BinHandle.File.BaseAddress
    ctx.CFG.Vertices
    |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)
    |> Array.collect (fun v -> v.VData.Internals.Instructions)
    |> Array.exists (fun ins ->
      IntelCode.addrsByDisplacement baseAddr ins |> Array.contains addr)

  /// Checks if the gap at the given address starts with int3, which MSVC pads
  /// code with, or with data that the function of the given context reads.
  let startsWithPaddingOrData (ctx: CFGBuildingContext<_, _>) gapAddr =
    match ctx.BBLFactory.PeekInstruction gapAddr with
    | Ok ins when (ins :?> Instruction).Opcode = Opcode.INT3 -> true
    | _ -> readsAsData ctx gapAddr

/// Represents the rules of the CFG recovery for Intel: the rules of every
/// architecture, except that a call that 32-bit code makes only to read the PC
/// calls no function, nor does a call to a label of its function or to a
/// __finally block of an x86 PE image, that a fail-fast routine of the CRT of
/// MSVC never returns, that a call of an x86 PE image within a
/// __try block may raise an exception that the filter and the __except block,
/// or the __finally block, of the block handle, that a gap
/// that starts with int3 or with data that its function reads holds no code,
/// that an entry of a jump table of a PE image that holds nothing is empty,
/// that a jump from code that a frame of a PE image covers to code that none
/// covers calls the code there as its tail, that a near jump of a PE image
/// past nothing but int3 may call a function there as its tail, as may a jump
/// out of its function in a PE image to code right past int3 or a ret, or a
/// conditional jump of leaf code of a PE image to such code, that a jump
/// over a function that the recovery knows may call one past it as its tail,
/// as may a jump of an image other than a PE one to code below the entry of
/// its function, right past int3 or a ret, with the frame torn down, that a
/// conditional jump of an x86 PE image to the entry of a function
/// below its own calls it as its tail where the paths to the jump keep the
/// stack pointer as the function entered, and that a function that jumps to
/// where a function comes to light only later is built again to call it as
/// its tail.
type internal IntelCFGRecoveryRules<'FnCtx, 'GlCtx>() =
  inherit CFGRecoveryRules<'FnCtx, 'GlCtx>()

  override _.JudgeTailCall(ctx, jmpAddr, target) =
    match base.JudgeTailCall(ctx, jmpAddr, target) with
    | NotTailCall when leavesFrameForLeafCode ctx jmpAddr target ->
      TailCall
    | NotTailCall when jumpsNearPastPadding ctx jmpAddr target ->
      TentativeTailCall
    | NotTailCall when mayCallAsTail ctx target ->
      TentativeTailCall
    | NotTailCall when jumpsOverFunction ctx jmpAddr target ->
      TentativeTailCall
    | NotTailCall when leavesFrameForCodeBelow ctx jmpAddr target ->
      TentativeTailCall
    | judgment ->
      judgment

  /// Refutes the guess as the rules of every architecture do, but for the
  /// conditional jumps that may call the function there as their tail, as
  /// mayCallAsCondTail tells, which a guess rests on rather than refutes.
  override _.RefutesTailCall(ctx, callee) =
    let mayCallIt jmpAddr = mayCallAsCondTail ctx jmpAddr callee
    reachesOtherwiseBut mayCallIt ctx callee

  /// Takes a conditional jump also for one that calls a function as its tail
  /// where the paths to it tell its frame torn down, as leavesForEntryBelow
  /// tells, or on the guess that a function starts at its target, as
  /// mayCallAsCondTail tells, which the guessed function bears out once built,
  /// as write_reloc of BFD jumps to bfd_putb24 on a condition and to
  /// bfd_putl24 otherwise.
  override _.IsCondTailCall(ctx, jmpAddr, target) =
    base.IsCondTailCall(ctx, jmpAddr, target)
    || leavesForEntryBelow ctx jmpAddr target
    || (mayCallAsCondTail ctx jmpAddr target
        && ctx.ManagerChannel.GuessTailCallee target)

  override _.JudgeCallee(ctx, bbl, callee) =
    if isGetPCThunk ctx bbl callee then StaysWithin
    elif callsLabel ctx bbl callee then CallsUnknown
    elif callsTerminationHandler ctx callee then CallsUnknown
    else EntersFunction

  /// Finds the filters and the __except blocks, and the __finally blocks,
  /// that the SEH of the function of an x86 PE image runs as the call raises
  /// an exception.
  override _.FindExceptionHandlers(ctx, callsite) =
    match ctx.BinHandle.File with
    | :? PEBinFile as pe ->
      getCallerVertex ctx (LeafCallSite callsite)
      |> IntelSEH.findHandlers ctx pe
    | _ ->
      [||]

  /// Finds the filters and the __except blocks, and the __finally blocks,
  /// that the SEH of the function of an x86 PE image runs as the code of the
  /// vertex faults within a __try block that the vertex enters.
  override _.FindFaultHandlers(ctx, v) =
    match ctx.BinHandle.File with
    | :? PEBinFile as pe -> IntelSEH.findFaultHandlers ctx pe v
    | _ -> [||]

  /// Takes a fail-fast routine of the CRT of MSVC for a function that never
  /// returns, as MSVC declares it, although its code returns on a system that
  /// lacks __fastfail.
  override _.NeverReturns ctx =
    let fnAddr = ctx.FunctionAddress
    IntelCode.isFailFastRoutine ctx.BinHandle ctx.ScanningUnit fnAddr

  override _.RefutesGap(ctx, gapAddr) = startsWithPaddingOrData ctx gapAddr

  /// Takes an entry that holds nothing, so that it leads to the base of its
  /// table, for an empty one in a PE image, as MSVC leaves the entries of the
  /// cases that a switch never takes empty when it checks no range.
  override _.IsEmptyJumpTableEntry(ctx, jmptbl, target) =
    ctx.BinHandle.File.Format = FileFormat.PEBinary
    && target = jmptbl.JumpBase

  /// Builds again also the functions that jump to code that the rules take
  /// for a function on a guess now, as one that a jump calls as its tail
  /// past a function that came to light after the jump was built.
  override this.FindFunctionsMissingTailCalls builders =
    findFunctionsMissingTailCalls this true builders

  override this.TryFindRevisionInputs ctx = Some(findRevisionInputs this ctx)
