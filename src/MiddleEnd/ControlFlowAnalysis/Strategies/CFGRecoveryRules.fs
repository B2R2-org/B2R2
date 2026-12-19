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

open B2R2
open B2R2.FrontEnd
open B2R2.FrontEnd.BinLifter
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies.CFGRecoveryCommon

[<AutoOpen>]
module private CFGRecoveryRules =
  /// Checks if the given address is the entry of a function other than the
  /// current one. A jump to the entry of the current function loops rather
  /// than calls it.
  let isOtherFuncEntry (ctx: CFGBuildingContext<_, _>) target =
    target <> ctx.FunctionAddress && isFuncEntryPoint ctx target

  /// Checks if the jump at jmpAddr enters a part split off the current
  /// function, such as a GCC cold part, which the FDEs tell even when the
  /// function runs without a frame and a symbol names the part a function.
  let entersSplitOffPart (ctx: CFGBuildingContext<_, _>) jmpAddr target =
    match ctx.BinHandle.File with
    | :? BinFile.ELFBinFile as elf -> elf.IsWithinSplitOffPart(jmpAddr, target)
    | _ -> false

  /// Checks if the jump at jmpAddr calls the function at target as its tail: it
  /// leaves for the entry of another function rather than for a part split off
  /// the current one.
  let isTailCall ctx jmpAddr target =
    isOtherFuncEntry ctx target && not (entersSplitOffPart ctx jmpAddr target)

  /// Finds how deep in its frame the code at the given address runs, which is
  /// how far its canonical frame address lies above the stack pointer.
  let tryFindFrameDepth (hdl: BinHandle) (elf: BinFile.ELFBinFile) addr =
    match elf.TryFindCFARegOffset addr with
    | Some(rid, offset) when hdl.RegisterFactory.IsStackPointer rid ->
      Some offset
    | _ ->
      None

  /// Checks if the code at the given address runs as deep in its frame as the
  /// entry of the current function does, which means the frame is torn down.
  /// The code of a PE image that keeps the stack pointer where its function
  /// entered, with [RSP] still the return address as the x64 ABI makes it in
  /// a leaf function, runs where every function enters.
  let runsAtEntryDepth (ctx: CFGBuildingContext<_, _>) addr =
    let hdl = ctx.BinHandle
    match hdl.File with
    | :? BinFile.ELFBinFile as elf ->
      let entryDepth = tryFindFrameDepth hdl elf ctx.FunctionAddress
      entryDepth.IsSome && entryDepth = tryFindFrameDepth hdl elf addr
    | :? BinFile.PEBinFile as pe ->
      pe.KeepsEntryStackPointer addr
    | _ ->
      false

  /// Checks if the conditional jump at jmpAddr calls the function at target as
  /// its tail: it leaves for the entry of another function with its own frame
  /// torn down, so that the callee returns to its caller.
  let isCondTailCall ctx jmpAddr target =
    runsAtEntryDepth ctx jmpAddr && isTailCall ctx jmpAddr target

  let rec skipNops (instrs: IInstruction list) addr =
    match instrs with
    | ins :: rest when ins.IsNop -> skipNops rest (addr + uint64 ins.Length)
    | _ -> addr

  /// Finds the first instruction from the given address on that is not a nop,
  /// skipping the padding that a compiler may put after a call.
  let skipPadding (ctx: CFGBuildingContext<_, _>) addr =
    match ctx.BBLFactory.PeekBBL addr with
    | Ok instrs
    | Error instrs -> skipNops instrs addr

  /// Judges whether a call returns, given how many bytes shallower in the
  /// frame the code after it runs than the call itself.
  let judgeByPoppedBytes (hdl: BinHandle) popped =
    if popped = 0 || popped = WordSize.toByteWidth hdl.ISA.WordSize then
      NotNoRet, popped
    else
      NoRet, 0

  /// Judges whether the call at callAddr returns, comparing how deep in their
  /// frame it and the code at nextAddr run.
  let judgeByFrameDepth hdl elf callAddr nextAddr =
    let callDepth = tryFindFrameDepth hdl elf callAddr
    match callDepth, tryFindFrameDepth hdl elf nextAddr with
    | Some c, Some n -> Some(judgeByPoppedBytes hdl (c - n))
    | _ -> None

  /// Judges from the call frame information whether the given indirect call
  /// returns, along with how many bytes its callee pops when it does. The code
  /// after a call that returns, past any padding, lies in the frame of the
  /// call and runs as deep in it as the call, less what the callee pops, which
  /// is a word at most: a hidden sret pointer. Code anywhere else is not where
  /// the call returns to, so the call never does. Returns None when the
  /// information does not tell.
  let tryJudgeReturnByCFA (ctx: CFGBuildingContext<_, _>) (ins: IInstruction) =
    let hdl = ctx.BinHandle
    match hdl.File with
    | :? BinFile.ELFBinFile as elf ->
      let nextAddr = skipPadding ctx (ReturnAddress.ofCall ins)
      match elf.TryFindFDERange ins.Address with
      | Some frame when frame.IsIncluding nextAddr ->
        judgeByFrameDepth hdl elf ins.Address nextAddr
      | Some _ ->
        Some(NoRet, 0)
      | None ->
        None
    | _ ->
      None

/// Represents the rules of the CFG recovery that hold on every architecture.
/// They read what the call frame information of a binary tells, if it has
/// any: which part of a function lies apart from it, and how deep in its frame
/// code runs. The rules of an architecture inherit these and override what
/// differs there.
type internal CFGRecoveryRules<'FnCtx, 'GlCtx>() =
  /// Returns the address of the function that a call or a jump to the given
  /// target enters.
  abstract ToCalleeAddr:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * target: Addr
    -> Addr

  /// Judges whether the jump at jmpAddr calls a function at target as its
  /// tail.
  abstract JudgeTailCall:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * jmpAddr: Addr
    * target: Addr
    -> TailCallJudgment

  /// Checks if the function that the given context has built refutes the guess
  /// that it calls a function at callee as its tail.
  abstract RefutesTailCall:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * callee: Addr
    -> bool

  /// Checks if the function that the given context has built, which starts
  /// only on the guess that a jump calls it as its tail, refutes the guess:
  /// its own code shows that no function starts there.
  abstract RefutesEntry: CFGBuildingContext<'FnCtx, 'GlCtx> -> bool

  /// Checks if what the function of the given context reads as a call to the
  /// given callee refutes itself: no function starts at the callee, so no
  /// instruction that calls it starts where the call reads.
  abstract RefutesCallee:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * callee: Addr
    -> bool

  /// Checks if the conditional jump at jmpAddr calls the function at target as
  /// its tail.
  abstract IsCondTailCall:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * jmpAddr: Addr
    * target: Addr
    -> bool

  /// Judges what the call that ends the given block does with the code at
  /// callee.
  abstract JudgeCallee:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * ILowUIRBasicBlock
    * callee: Addr
    -> CallJudgment

  /// Finds the code that the runtime reaches as the call at callsite raises
  /// an exception, which the exception table of the binary names none of.
  abstract FindExceptionHandlers:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * callsite: Addr
    -> (Addr * CFGEdgeKind)[]

  /// Finds the code that the runtime reaches as the code of the given vertex
  /// faults.
  abstract FindFaultHandlers:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * IVertex<LowUIRBasicBlock>
    -> (Addr * CFGEdgeKind)[]

  /// Finds the callee of the indirect call that ends the given vertex.
  abstract TryResolveIndirectCallee:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * IVertex<LowUIRBasicBlock>
    -> Addr option

  /// Finds the slot that the indirect call ending the given vertex loads its
  /// callee from.
  abstract TryFindCalleeSlot:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * IVertex<LowUIRBasicBlock>
    -> Addr option

  /// Finds where the indirect jump that ends the given vertex goes.
  abstract TryResolveIndirectJump:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * IVertex<LowUIRBasicBlock>
    -> Addr option

  /// Judges whether the indirect call that ends the given vertex returns, along
  /// with how many bytes its callee pops when it does.
  abstract TryJudgeIndirectReturn:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * IVertex<LowUIRBasicBlock>
    -> (NonReturningStatus * int) option

  /// Checks if the indirect jump that ends the given vertex returns to the
  /// caller through its link register.
  abstract ReturnsThroughLink:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * IVertex<LowUIRBasicBlock>
    -> bool

  /// Finds the address that the indirect jump that ends the given vertex
  /// returns to, if the jump calls a function.
  abstract TryFindReturnOfJump:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * IVertex<LowUIRBasicBlock>
    -> Addr option

  /// Checks if the code past the direct call that ends the given vertex
  /// refutes that the call returns there.
  abstract RefutesReturn:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * IVertex<LowUIRBasicBlock>
    -> bool

  /// Checks if the function of the given context never returns, whatever the
  /// recovery finds of its code.
  abstract NeverReturns: CFGBuildingContext<'FnCtx, 'GlCtx> -> bool

  /// Checks if the entries of a jump table that point to the given target are
  /// holes, which lead to no code.
  abstract IsJumpTableHole:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * target: Addr
    -> bool

  /// Checks if the gap at the given address holds data rather than code.
  abstract RefutesGap:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * gapAddr: Addr
    -> bool

  /// Checks if the given jump table ends before its entry at the given index.
  abstract EndsJumpTableBefore:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * JmpTableInfo
    * idx: int
    -> bool

  /// Checks if an entry of the given jump table that holds the given target is
  /// empty.
  abstract IsEmptyJumpTableEntry:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * JmpTableInfo
    * target: Addr
    -> bool

  /// Checks if a call in the function of the given context forgets the stack
  /// slots that its callee may write through the pointers that it gets.
  abstract ForgetsWrittenSlots: CFGBuildingContext<'FnCtx, 'GlCtx> -> bool

  /// Checks if the recovery follows what functions write through the pointers
  /// that they get, as it builds the function of the given context.
  abstract TracksPointerWrites: CFGBuildingContext<'FnCtx, 'GlCtx> -> bool

  /// Checks if the code of the function that the given context builds folds a
  /// negative offset of the index of a jump table into the displacement of the
  /// load that reads an entry.
  abstract FoldsIndexOffsetIntoLoad:
    CFGBuildingContext<'FnCtx, 'GlCtx> -> bool

  /// Checks if the function that the given context has built needs building
  /// again.
  abstract RequiresRebuild: CFGBuildingContext<'FnCtx, 'GlCtx> -> bool

  /// Finds the functions to build again among the given builders, once all of
  /// them are done building, as they are to call a function as their tail.
  abstract FindFunctionsMissingTailCalls: IFunctionBuilder[] -> Addr[]

  /// Finds the functions to build again among the given builders, once all of
  /// them are done building, as they share the code of another.
  abstract FindFunctionsSharingCode: IFunctionBuilder[] -> Addr[]

  /// Returns the addresses of the builders that finding whether to build the
  /// function of the given context again reads, besides its own and where the
  /// next function starts, or None if it reads more.
  abstract TryFindRevisionInputs:
    CFGBuildingContext<'FnCtx, 'GlCtx> -> Addr[] option

  /// Returns the target itself.
  default _.ToCalleeAddr(_, target) = target

  /// Judges a jump that leaves for the entry of another function, rather than
  /// for a part split off the current one, a tail call, and any other jump
  /// one that stays within, guessing none.
  default _.JudgeTailCall(ctx, jmpAddr, target) =
    if isTailCall ctx jmpAddr target then TailCall else NotTailCall

  /// Refutes the guess if the function reaches callee otherwise.
  default _.RefutesTailCall(ctx, callee) = reachesOtherwise ctx callee

  /// Refutes no guess on what the guessed function itself shows.
  default _.RefutesEntry _ = false

  /// Refutes no call.
  default _.RefutesCallee(_, _) = false

  /// Checks if the jump leaves for the entry of another function with its own
  /// frame torn down.
  default _.IsCondTailCall(ctx, jmpAddr, target) =
    isCondTailCall ctx jmpAddr target

  /// Takes every call for one that enters a function.
  default _.JudgeCallee(_, _, _) = EntersFunction

  /// Finds none, leaving every exception to the exception table.
  default _.FindExceptionHandlers(_, _) = [||]

  /// Finds none, as the exception table names landing pads for calls alone.
  default _.FindFaultHandlers(_, _) = [||]

  /// Leaves every indirect call to the data flow.
  default _.TryResolveIndirectCallee(_, _) = None

  /// Finds no slot beyond the one that a call loads relative to the PC, which
  /// every architecture reads the same way.
  default _.TryFindCalleeSlot(_, _) = None

  /// Leaves every indirect jump to the analysis of jump tables.
  default _.TryResolveIndirectJump(_, _) = None

  /// Judges by the call frame information.
  default _.TryJudgeIndirectReturn(ctx, caller) =
    tryJudgeReturnByCFA ctx caller.VData.Internals.LastInstruction

  /// Takes no indirect jump for a return, as a return instruction tells one.
  default _.ReturnsThroughLink(_, _) = false

  /// Takes no indirect jump for a call, as a call instruction tells one.
  default _.TryFindReturnOfJump(_, _) = None

  /// Leaves the return of a direct call to what the recovery finds of its
  /// callee.
  default _.RefutesReturn(_, _) = false

  /// Leaves whether the function returns to what the recovery finds of its
  /// code.
  default _.NeverReturns _ = false

  /// Takes no target for a hole, leaving the padding at the end of a function
  /// to the recovery itself.
  default _.IsJumpTableHole(_, _) = false

  /// Takes every gap for code.
  default _.RefutesGap(_, _) = false

  /// Ends no table, leaving its end to its entries and to the data past them,
  /// as a range check may admit fewer entries than a compiler emits.
  default _.EndsJumpTableBefore(_, _, _) = false

  /// Takes no entry for an empty one, ending a table at an entry that leads
  /// nowhere.
  default _.IsEmptyJumpTableEntry(_, _, _) = false

  /// Forgets them where the recovery follows pointer writes, as the summaries
  /// serve only callers that forget what their callees write, and keeps every
  /// stack slot across every call elsewhere.
  default this.ForgetsWrittenSlots ctx = this.TracksPointerWrites ctx

  /// Follows none.
  default _.TracksPointerWrites _ = false

  /// Folds none, so a table starts where the load reads the entry of index
  /// zero.
  default _.FoldsIndexOffsetIntoLoad _ = false

  /// Finds nothing in a built function that calls for building it again.
  default _.RequiresRebuild _ = false

  /// Finds none.
  default _.FindFunctionsMissingTailCalls _ = [||]

  /// Finds none.
  default _.FindFunctionsSharingCode _ = [||]

  /// Reads nothing, as the two above find none.
  default _.TryFindRevisionInputs _ = Some [||]

  interface ICFGRecoveryRules<'FnCtx, 'GlCtx> with
    member this.ToCalleeAddr(ctx, target) = this.ToCalleeAddr(ctx, target)

    member this.JudgeTailCall(ctx, jmpAddr, target) =
      this.JudgeTailCall(ctx, jmpAddr, target)

    member this.RefutesTailCall(ctx, callee) =
      this.RefutesTailCall(ctx, callee)

    member this.RefutesEntry ctx = this.RefutesEntry ctx

    member this.RefutesCallee(ctx, callee) = this.RefutesCallee(ctx, callee)

    member this.IsCondTailCall(ctx, jmpAddr, target) =
      this.IsCondTailCall(ctx, jmpAddr, target)

    member this.JudgeCallee(ctx, bbl, callee) =
      this.JudgeCallee(ctx, bbl, callee)

    member this.FindExceptionHandlers(ctx, callsite) =
      this.FindExceptionHandlers(ctx, callsite)

    member this.FindFaultHandlers(ctx, v) =
      this.FindFaultHandlers(ctx, v)

    member this.TryResolveIndirectCallee(ctx, caller) =
      this.TryResolveIndirectCallee(ctx, caller)

    member this.TryFindCalleeSlot(ctx, caller) =
      this.TryFindCalleeSlot(ctx, caller)

    member this.TryResolveIndirectJump(ctx, v) =
      this.TryResolveIndirectJump(ctx, v)

    member this.TryJudgeIndirectReturn(ctx, caller) =
      this.TryJudgeIndirectReturn(ctx, caller)

    member this.ReturnsThroughLink(ctx, v) = this.ReturnsThroughLink(ctx, v)

    member this.TryFindReturnOfJump(ctx, v) = this.TryFindReturnOfJump(ctx, v)

    member this.RefutesReturn(ctx, v) = this.RefutesReturn(ctx, v)

    member this.NeverReturns ctx = this.NeverReturns ctx

    member this.IsJumpTableHole(ctx, target) =
      this.IsJumpTableHole(ctx, target)

    member this.RefutesGap(ctx, gapAddr) = this.RefutesGap(ctx, gapAddr)

    member this.EndsJumpTableBefore(ctx, jmptbl, idx) =
      this.EndsJumpTableBefore(ctx, jmptbl, idx)

    member this.IsEmptyJumpTableEntry(ctx, jmptbl, target) =
      this.IsEmptyJumpTableEntry(ctx, jmptbl, target)

    member this.ForgetsWrittenSlots ctx = this.ForgetsWrittenSlots ctx

    member this.TracksPointerWrites ctx = this.TracksPointerWrites ctx

    member this.FoldsIndexOffsetIntoLoad ctx =
      this.FoldsIndexOffsetIntoLoad ctx

    member this.RequiresRebuild ctx = this.RequiresRebuild ctx

    member this.FindFunctionsMissingTailCalls builders =
      this.FindFunctionsMissingTailCalls builders

    member this.FindFunctionsSharingCode builders =
      this.FindFunctionsSharingCode builders

    member this.TryFindRevisionInputs ctx = this.TryFindRevisionInputs ctx
