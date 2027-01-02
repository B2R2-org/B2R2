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

  /// Checks if the jump at jmpAddr starts the function and jumps to the
  /// instruction right past it on no condition. No function starts with a jump
  /// that does nothing, so the function only calls the code there as its tail,
  /// as MSVC lays out a function that only jumps to the next one.
  let jumpsPastEntry (ctx: CFGBuildingContext<_, _>) jmpAddr target =
    if jmpAddr <> ctx.FunctionAddress then
      false
    else
      match ctx.BBLFactory.PeekInstruction jmpAddr with
      | Ok ins ->
        not ins.IsCondBranch
        && target = jmpAddr + uint64 ins.Length
        && ins.DirectBranchTarget() = (true, target)
      | Error _ ->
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
  /// the jump calls as its tail, as coff_find_nearest_line of BFD does.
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

  /// Checks if the given target lies past the code of the function, where int3
  /// alone lies up to the next function, as LLD pads the sections of functions
  /// with int3. One that crashes on purpose has other code past it, as Chrome
  /// follows it with ud2.
  let endsInPadding (ctx: CFGBuildingContext<_, _>) target =
    let fnAddr = ctx.FunctionAddress
    match ctx.BBLFactory.PeekInstruction target with
    | Ok ins when (ins :?> Instruction).Opcode = Opcode.INT3 ->
      match ctx.ManagerChannel.GetNextFunctionAddress fnAddr with
      | Some next when fnAddr < target && target < next ->
        padsUpTo ctx target next
      | _ ->
        false
    | _ ->
      false

  /// Checks if the code right before the given address is int3, which MSVC
  /// pads code with, or a ret, so that no code runs on into the address.
  let followsFlowEnd (ctx: CFGBuildingContext<_, _>) addr =
    match ctx.ScanningUnit.TryParseInstruction(addr - 1UL) with
    | Ok ins ->
      ins.Length = 1u
      && (ins.IsRET || (ins :?> Instruction).Opcode = Opcode.INT3)
    | Error _ ->
      false

  /// Checks if the conditional jump at jmpAddr may call a function at the
  /// given target as its tail in a PE image: the target lies below the entry
  /// of the function, right past int3 or a ret, as followsFlowEnd tells, where
  /// the code starts cleanly, as IntelCode tells, and the jump runs where no
  /// frame of the function table covers it, so that RSP holds the return
  /// address of the function, as the x64 ABI makes it in leaf code.
  let mayCallAsCondTail (ctx: CFGBuildingContext<_, _>) jmpAddr target =
    match ctx.BinHandle.File with
    | :? PEBinFile as pe ->
      target < ctx.FunctionAddress
      && pe.KeepsEntryStackPointer jmpAddr
      && followsFlowEnd ctx target
      && IntelCode.startsCleanly ctx.BinHandle ctx.ScanningUnit target
    | _ ->
      false

  /// Checks if the conditional jump at jmpAddr never comes in an ELF image, as
  /// it goes to the given target, where GCC would have split a part off its
  /// function, had the part held any code, as IsAtEmptyPart tells. The code
  /// there is of another function.
  let neverComes (ctx: CFGBuildingContext<_, _>) jmpAddr target =
    match ctx.BinHandle.File with
    | :? ELFBinFile as elf -> elf.IsAtEmptyPart(jmpAddr, target)
    | _ -> false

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
  /// the given address, where a gap starts, by a displacement, as MSVC code
  /// reads the bytes that pick the entry of a jump table, which it keeps right
  /// past the table.
  let readsAsData (ctx: CFGBuildingContext<_, _>) gapAddr =
    let baseAddr = ctx.BinHandle.File.BaseAddress
    let addReads (addrs: HashSet<Addr>) (bbl: LowUIRBasicBlock) =
      for ins in bbl.Internals.Instructions do
        addrs.UnionWith(IntelCode.addrsByDisplacement baseAddr ins)
    (ctx.CollectDataReads addReads).Contains gapAddr

  /// Checks if the gap at the given address starts with int3, which MSVC pads
  /// code with, or with data that the function of the given context reads.
  let startsWithPaddingOrData (ctx: CFGBuildingContext<_, _>) gapAddr =
    match ctx.BBLFactory.PeekInstruction gapAddr with
    | Ok ins when (ins :?> Instruction).Opcode = Opcode.INT3 -> true
    | _ -> readsAsData ctx gapAddr

  /// Checks if the function of the given context has readied a frame and freed
  /// it by the jump at jmpAddr, which ends one of its blocks.
  let hasFreedFrameBy (ctx: CFGBuildingContext<_, _>) jmpAddr =
    let endsInJump (v: IVertex<LowUIRBasicBlock>) =
      let bbl = v.VData.Internals
      not bbl.IsAbstract && bbl.LastInstruction.Address = jmpAddr
    ctx.CFG.Vertices
    |> Array.tryFind endsInJump
    |> Option.exists (TailCallEvidence.hasFreedFrame ctx)

  /// Checks if the jump at jmpAddr leaves the function of the given context
  /// for another one at the given target within its range, which readies a
  /// frame of its own, as TailCallEvidence tells, and keeps the calling
  /// convention, as IntelCode tells, once the function has freed its frame: a
  /// compiler readies the frame of a function once at most on a way through it.
  /// So heap_redo of PostgreSQL jumps to heap_xlog_update, which nothing else
  /// leads to. A jump from code that has readied no frame tells nothing, as a
  /// function may do some work before it readies its own. Nor does any jump of
  /// a binary whose frames cover its code, as they tell where its functions
  /// start.
  let leavesForAnotherFrame (ctx: CFGBuildingContext<_, _>) jmpAddr target =
    target <> ctx.FunctionAddress
    && not (FrameCoverage.coversCode ctx.BinHandle)
    && TailCallEvidence.looksLikeFunction ctx target
    && IntelCode.startsCleanly ctx.BinHandle ctx.ScanningUnit target
    && hasFreedFrameBy ctx jmpAddr

/// Represents the rules of the CFG recovery for Intel: the rules of every
/// architecture, except that a call that 32-bit code makes only to read the PC
/// calls no function, nor does a call to a label of its function or to a
/// __finally block of an x86 PE image, that a fail-fast routine of the CRT of
/// MSVC never returns, that a call of an x86 PE image within a
/// __try block may raise an exception that the filter and the __except block,
/// or the __finally block, of the block handle, that a gap
/// that starts with int3 or with data that its function reads holds no code,
/// that an entry of a jump table of a PE image that holds nothing is empty, as
/// is one of an ELF image that leads to where an empty part split off its
/// function would lie,
/// that a jump from code that a frame of a PE image covers to code that none
/// covers calls the code there as its tail, as the x64 ABI makes a frame cover
/// all the code of a function that has one, that a function that starts
/// with a jump right past itself, a near jump of a PE image past nothing but
/// int3, or a jump past the frame of its function to code that readies another
/// one, unless the frames of the binary cover its code, leaves for the code
/// there, though it lies within the range of its function, and that a
/// conditional jump of leaf code of a PE image to code below its function,
/// right past int3 or a ret, may call a function there as its tail, while one
/// of an ELF image never comes that goes to where such a part would lie.
type internal IntelCFGRecoveryRules<'FnCtx, 'GlCtx>() =
  inherit CFGRecoveryRules<'FnCtx, 'GlCtx>()

  override _.TracksGlobalPointers ctx =
    let hdl = ctx.BinHandle
    hdl.File.Format = FileFormat.ELFBinary
    && IntelFunctionIdentification.IsNeededFor hdl

  override _.JudgeTailCall(ctx, jmpAddr, target) =
    match base.JudgeTailCall(ctx, jmpAddr, target) with
    | NotTailCall | EntersFragment
      when leavesFrameForLeafCode ctx jmpAddr target ->
      TailCall
    | EntersFragment when not (isWithinRange ctx target) ->
      EntersFragment
    | NotTailCall | EntersFragment
      when jumpsPastEntry ctx jmpAddr target
           || jumpsNearPastPadding ctx jmpAddr target
           || leavesForAnotherFrame ctx jmpAddr target ->
      LeavesWithinRange
    | judgment ->
      judgment

  /// Judges a conditional jump as every architecture does, but for one that
  /// may call a function as its tail in a PE image, as mayCallAsCondTail
  /// tells, as write_reloc of BFD jumps to bfd_putb24 on a condition and to
  /// bfd_putl24 otherwise, and one of an ELF image that never comes, as
  /// neverComes tells.
  override _.JudgeCondTailCall(ctx, jmpAddr, target) =
    match base.JudgeCondTailCall(ctx, jmpAddr, target) with
    | NotTailCall | EntersFragment when neverComes ctx jmpAddr target ->
      Unfollowed
    | EntersFragment when mayCallAsCondTail ctx jmpAddr target ->
      CallsOnCondition
    | judgment ->
      judgment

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

  /// Takes the int3 that pads the function at its end for a hole, as clang
  /// points the entries of the cases that never come there.
  override _.IsJumpTableHole(ctx, target) = endsInPadding ctx target

  override _.RefutesGap(ctx, gapAddr) = startsWithPaddingOrData ctx gapAddr

  /// Takes a nop, or int3, which MSVC pads code with, for padding, as well as
  /// ud2, which follows the int3 of a crash that never goes on, as Chrome
  /// lays them one after another at the end of a function.
  override _.IsPadding ins =
    IntelCode.isPadding ins || (ins :?> Instruction).Opcode = Opcode.UD2

  /// Takes an entry that holds nothing, so that it leads to the base of its
  /// table, for an empty one in a PE image, as MSVC leaves the entries of the
  /// cases that a switch never takes empty when it checks no range. Takes one
  /// for empty in an ELF image, too, that leads to where an empty part of the
  /// function would lie, as IsAtEmptyPart tells, as GCC points the entries of
  /// such cases there, unless the table is one of functions.
  override _.IsEmptyJumpTableEntry(ctx, jmptbl, target) =
    match ctx.BinHandle.File with
    | :? PEBinFile ->
      target = jmptbl.JumpBase
    | :? ELFBinFile as elf ->
      not jmptbl.IsFunctionPointerTable
      && elf.IsAtEmptyPart(jmptbl.InsAddr, target)
    | _ ->
      false
