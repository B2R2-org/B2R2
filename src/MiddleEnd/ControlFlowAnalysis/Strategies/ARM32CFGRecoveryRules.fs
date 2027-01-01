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
open B2R2.BinIR
open B2R2.BinIR.LowUIR
open B2R2.FrontEnd
open B2R2.FrontEnd.BinLifter
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies.CFGRecoveryCommon

[<AutoOpen>]
module private ARM32CFGRecoveryRules =
  /// Returns the address of the function that a call or a jump to the given
  /// target enters: the trampoline of the PLT entry that covers the target,
  /// which a call that switches Thumb code to ARM enters past the Thumb stub
  /// starting it, or else the target itself.
  let toCalleeAddr (ctx: CFGBuildingContext<_, _>) target =
    match ctx.BinHandle.File with
    | :? BinFile.ELFBinFile as elf ->
      elf.TryFindTrampoline target |> Option.defaultValue target
    | _ ->
      target

  /// Returns the address of the literal that the given instruction loads, out
  /// of the pool that 32-bit ARM code keeps among its instructions, if it loads
  /// one. An ADR takes the address of what lies there, which may as well be
  /// code, rather than reading it.
  let tryFindLoadedLiteral (ins: ARM32.Instruction) =
    if ins.Opcode = ARM32.Opcode.LDR || ins.Opcode = ARM32.Opcode.VLDR then
      match (ins :> IInstruction).MemoryDereferences() with
      | true, [| addr |] -> Some addr
      | _ -> None
    else
      None

  /// Checks if the given instruction loads the literal at the given address.
  let loadsLiteralAt addr ins = tryFindLoadedLiteral ins = Some addr

  /// Returns the instructions of the given vertex, which are all of 32-bit
  /// ARM, as these rules see no other code.
  let instructionsOf (v: IVertex<LowUIRBasicBlock>) =
    v.VData.Internals.Instructions
    |> Array.map (fun ins -> ins :?> ARM32.Instruction)

  /// Checks if the block that ends with the given vertex loads the literal at
  /// the given address. The lifter splits an instruction that branches within
  /// itself, such as a BLX that picks the instruction set by the register it
  /// calls through, so such a block is several vertices that all end with its
  /// last instruction.
  let blockLoadsLiteralAt (g: LowUIRCFG) addr (v: IVertex<LowUIRBasicBlock>) =
    let lastAddr = v.VData.Internals.LastInstruction.Address
    let visited = HashSet [ v ]
    let isUnvisitedPart (p: IVertex<LowUIRBasicBlock>) =
      not p.VData.Internals.IsAbstract
      && p.VData.Internals.LastInstruction.Address = lastAddr
      && visited.Add p
    let rec loads (v: IVertex<LowUIRBasicBlock>) =
      Array.exists (loadsLiteralAt addr) (instructionsOf v)
      || Array.exists (fun p -> isUnvisitedPart p && loads p) (g.GetPreds v)
    loads v

  /// Judges from what the function loads whether the given indirect call
  /// returns. A compiler lays a literal pool only where control never comes,
  /// so a call right before a literal that the code loads never returns: one
  /// that its block loads, or one that an earlier build of the function found
  /// loaded elsewhere. Returns None when neither tells.
  let tryJudgeReturnByLiteral (ctx: CFGBuildingContext<_, _>) caller =
    let blk = (caller: IVertex<LowUIRBasicBlock>).VData.Internals
    let callIns = blk.LastInstruction
    let nextAddr = callIns.Address + uint64 callIns.Length
    if ctx.CallsBeforeLiterals.Contains callIns.Address then Some(NoRet, 0)
    elif blockLoadsLiteralAt ctx.CFG nextAddr caller then Some(NoRet, 0)
    else None

  /// Returns the address of the literal that the given instruction loads
  /// whenever it runs. A literal mostly holds a small number, whose top bits
  /// read as the condition EQ, so a load that runs on a condition may be a
  /// literal decoded as code rather than code.
  let tryFindAlwaysLoadedLiteral (ins: ARM32.Instruction) =
    match ins.Condition with
    | ARM32.Condition.AL | ARM32.Condition.UN -> tryFindLoadedLiteral ins
    | _ -> None

  /// Checks if the given instruction loads the literal at the given address
  /// whenever it runs.
  let alwaysLoadsLiteralAt addr ins = tryFindAlwaysLoadedLiteral ins = Some addr

  /// Returns the lifting unit with which the function reads code on its own,
  /// set to read from a start: in its instruction set, outside an IT block.
  let scanningUnitOf (ctx: CFGBuildingContext<_, _>) =
    let lu = ctx.ScanningUnit
    lu.IsThumb <- ctx.EntryMode = ARM32Mode.Thumb
    lu.ITState <- 0uy
    lu

  /// Checks if the function loads the literal at the given address. Code of
  /// 32-bit ARM keeps a function in one piece and lays a pool after the code
  /// that loads it, so the instructions from the entry of the function up to
  /// the address tell, however far the building has come. Each of them is read
  /// from a start, as the scan may hit the middle of one in Thumb.
  let isLoadedLiteral (ctx: CFGBuildingContext<_, _>) addr =
    let step = if ctx.EntryMode = ARM32Mode.Thumb then 2UL else 4UL
    let reach = min addr ARM32Code.LiteralReach
    let lowest = max ctx.FunctionAddress (addr - reach)
    let loads insAddr =
      match (scanningUnitOf ctx).TryParseInstruction(insAddr: Addr) with
      | Ok ins -> alwaysLoadsLiteralAt addr (ins :?> ARM32.Instruction)
      | Error _ -> false
    let rec scan insAddr =
      loads insAddr || (insAddr >= lowest + step && scan (insAddr - step))
    addr >= lowest + step && scan (addr - step)

  /// Checks if code within the reach of a load below the given address loads
  /// the literal there whenever it runs, as isLoadedLiteral tells for the code
  /// of the function, wherever the code lies, even where the recovery has yet
  /// to build it, as in a pool amid a large switch whose cases it has yet to
  /// reach.
  let isLiteral (ctx: CFGBuildingContext<_, _>) addr =
    let step = if ctx.EntryMode = ARM32Mode.Thumb then 2UL else 4UL
    let lowest = addr - min addr ARM32Code.LiteralReach
    let loads insAddr =
      match (scanningUnitOf ctx).TryParseInstruction(insAddr: Addr) with
      | Ok ins -> alwaysLoadsLiteralAt addr (ins :?> ARM32.Instruction)
      | Error _ -> false
    let rec scan insAddr =
      loads insAddr || (insAddr >= lowest + step && scan (insAddr - step))
    addr >= lowest + step && scan (addr - step)

  /// Takes the jump at jmpAddr for no jump, if it enters a fragment, as the
  /// given judgment tells, and it decodes from a literal that the function
  /// loads, or goes to a literal that code loads: a literal is data, whatever
  /// it decodes as.
  let refuteByLiteral ctx jmpAddr target judgment =
    match judgment with
    | EntersFragment
      when isLoadedLiteral ctx jmpAddr || isLiteral ctx target ->
      Unfollowed
    | _ ->
      judgment

  /// The most instructions that the code at an address runs before it saves a
  /// preserved register, for it to look like the start of a function.
  let [<Literal>] MaxPrologueLength = 24

  /// Checks if the instruction branches only on a condition, as a branch that
  /// tests a register for zero does, though its condition says always.
  let branchesOnCondition (ins: IInstruction) =
    let arm = ins :?> ARM32.Instruction
    ins.IsCondBranch || (ins.IsBranch && ARM32Code.isConditional arm)

  /// Checks if the code from the address saves a preserved register on the
  /// stack within the given number of instructions, before it calls, returns,
  /// or leaves otherwise. It passes what runs on a condition, as code that
  /// starts a function may test its arguments before it saves registers, but
  /// stops at a jump, which may well leave for another function that saves.
  let rec savesFrom ctx (lu: LiftingUnit) (addr: Addr) count =
    if count = 0 then
      false
    else
      match lu.TryParseInstruction addr with
      | Ok ins -> savesAt ctx lu ins count
      | Error _ -> false

  and savesAt (ctx: CFGBuildingContext<_, _>) lu (ins: IInstruction) count =
    let arm = ins :?> ARM32.Instruction
    let next = ins.Address + uint64 ins.Length
    if ARM32Code.saves ctx.BinHandle.Conventions.Calling arm then
      true
    elif ins.IsCall || ins.IsExit || ins.IsInterrupt then
      false
    elif branchesOnCondition ins then
      savesFrom ctx lu next (count - 1)
    elif ins.IsBranch then
      false
    else
      savesFrom ctx lu next (count - 1)

  /// Checks if the instruction at the given address branches to the target on
  /// no condition, rather than runs on to it, as an instruction that runs on a
  /// condition does when the condition fails.
  let branchesTo (ctx: CFGBuildingContext<_, _>) jmpAddr (target: Addr) =
    match ctx.BBLFactory.PeekInstruction jmpAddr with
    | Ok ins when not (branchesOnCondition ins) ->
      ins.DirectBranchTarget() = (true, target)
    | _ ->
      false

  /// Checks if the jump at jmpAddr starts the function and branches to the
  /// instruction right past it on no condition. No function starts with a jump
  /// that does nothing, so the function only calls the code there as its tail,
  /// which a compiler lays right past it.
  let jumpsPastEntry (ctx: CFGBuildingContext<_, _>) jmpAddr target =
    if jmpAddr <> ctx.FunctionAddress then
      false
    else
      match ctx.BBLFactory.PeekInstruction jmpAddr with
      | Ok ins ->
        target = jmpAddr + uint64 ins.Length && branchesTo ctx jmpAddr target
      | Error _ ->
        false

  /// Checks if the code at the given address looks like the start of a
  /// function: code that the function has not built, which saves a preserved
  /// register before it leaves, starting with an instruction that runs on no
  /// condition.
  let looksLikeEntry (ctx: CFGBuildingContext<_, _>) (addr: Addr) =
    let lu = scanningUnitOf ctx
    match lu.TryParseInstruction addr with
    | Ok ins when not (ARM32Code.isConditional (ins :?> ARM32.Instruction)) ->
      savesAt ctx lu ins MaxPrologueLength && not (coversAddr ctx addr)
    | _ ->
      false

  /// Collects the addresses of the literals that the function loads.
  let collectLoadedLiterals (ctx: CFGBuildingContext<_, _>) =
    ctx.CFG.Vertices
    |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)
    |> Array.collect instructionsOf
    |> Array.choose tryFindAlwaysLoadedLiteral
    |> HashSet

  /// Checks if the function loads, wherever it has built code, the literal
  /// at the given address.
  let loadsBuiltLiteral ctx addr =
    (collectLoadedLiterals ctx).Contains addr

  /// Checks if the code at the given address is a literal that ARM code nearby
  /// loads, which may be code that the function has yet to build. A literal is
  /// data, whatever it decodes as.
  let isLiteralNearby (ctx: CFGBuildingContext<_, _>) addr =
    let lu = scanningUnitOf ctx
    ctx.EntryMode = ARM32Mode.ARM
    && ARM32Code.isLoadedNearby (fun a -> lu.TryParseInstruction(a: Addr)) addr

  /// Checks if a literal lies right above the given address: one that the
  /// function loads, wherever it has built code, or one that ARM code nearby
  /// loads, as isLiteralNearby tells, which tells nothing in Thumb.
  let followsLiteral ctx (addr: Addr) =
    addr >= 4UL
    && (loadsBuiltLiteral ctx (addr - 4UL) || isLiteralNearby ctx (addr - 4UL))

  /// Returns the address that the given instruction takes of what lies at a
  /// fixed distance from it, if it takes one, as an ADR does, which code in the
  /// ARM instruction set writes as an addition to the PC or a subtraction.
  let tryFindTakenAddress (ins: ARM32.Instruction) =
    let pc = (ins :> IInstruction).Address + 8UL
    match ins.Opcode, ins.Operands with
    | ARM32.Opcode.ADR, _ ->
      match (ins :> IInstruction).MemoryDereferences() with
      | true, [| addr |] -> Some addr
      | _ -> None
    | ARM32.Opcode.ADD,
      ARM32.ThreeOperands(_, ARM32.OprReg ARM32.Register.PC, ARM32.OprImm n) ->
      Some(pc + uint64 n)
    | ARM32.Opcode.SUB,
      ARM32.ThreeOperands(_, ARM32.OprReg ARM32.Register.PC, ARM32.OprImm n) ->
      Some(pc - uint64 n)
    | _ ->
      None

  /// Adds to the given set where the code of the given block reads data that
  /// lies among the code: the literals that it loads, on whatever condition,
  /// and what it takes the address of, as it does of constants that a vector
  /// load reads.
  let addDataReads (addrs: HashSet<Addr>) (bbl: LowUIRBasicBlock) =
    for ins in bbl.Internals.Instructions do
      let arm = ins :?> ARM32.Instruction
      tryFindLoadedLiteral arm |> Option.iter (addrs.Add >> ignore)
      tryFindTakenAddress arm |> Option.iter (addrs.Add >> ignore)

  /// Skips what pads data up to its alignment from the given address on: nops,
  /// and the halfword of zeros that aligns a word in Thumb.
  let rec skipPadding ctx (addr: Addr) =
    match (scanningUnitOf ctx).TryParseInstruction addr with
    | Ok ins when ins.IsNop -> skipPadding ctx (addr + uint64 ins.Length)
    | _ when addr % 4UL = 2UL && isZeroPadAt ctx addr -> addr + 2UL
    | _ -> addr

  /// Checks if what lies at the given address, past any padding, is data that
  /// the function reads, as addDataReads tells of the code that it has built,
  /// or a literal that code yet to be built loads, as isLoadedLiteral tells.
  let startsWithData (ctx: CFGBuildingContext<_, _>) addr =
    let addr = skipPadding ctx addr
    ctx.CollectDataReads(addDataReads).Contains addr || isLoadedLiteral ctx addr

  /// Checks if the code of the function runs from its entry to the jump at
  /// jmpAddr with no branch or return on the way, so that the jump is its only
  /// way out.
  let runsStraightToJump (ctx: CFGBuildingContext<_, _>) jmpAddr =
    let lu = scanningUnitOf ctx
    let rec runsFrom (addr: Addr) count =
      if addr = jmpAddr then
        true
      elif addr > jmpAddr || count = MaxPrologueLength then
        false
      else
        match lu.TryParseInstruction addr with
        | Ok ins when not ins.IsBranch || ins.IsCall ->
          runsFrom (addr + uint64 ins.Length) (count + 1)
        | _ ->
          false
    runsFrom ctx.FunctionAddress 0

  /// Checks if the code at the target is the rest of the function that jumps
  /// there over its literal pool: a literal lies right above it, as
  /// followsLiteral tells, and the function has another way out before the
  /// jump. A function lays its literal pool past its code, so the code past a
  /// pool that it jumps over is its own, where Clang saves registers late,
  /// past an early return. A function whose only way out is the jump has no
  /// code of its own to jump to.
  let skipsOwnPool ctx jmpAddr target =
    followsLiteral ctx target && not (runsStraightToJump ctx jmpAddr)

  /// Checks if the jump at jmpAddr leaves its function for the target within
  /// its range, as code of 32-bit ARM tells that a function starts there: the
  /// function starts with a jump right past itself, as jumpsPastEntry tells,
  /// or the jump branches there on no condition to code that saves a
  /// preserved register first, as looksLikeEntry tells, as no code within a
  /// function saves what its caller keeps, unless the function skips its own
  /// literal pool to get there, as skipsOwnPool tells. A jump that the
  /// function loads as a literal is no jump, and code that ARM code nearby
  /// loads as a literal is no code.
  let leavesWithinRange (ctx: CFGBuildingContext<_, _>) jmpAddr target =
    target <> ctx.FunctionAddress
    && (jumpsPastEntry ctx jmpAddr target
        || (branchesTo ctx jmpAddr target
            && looksLikeEntry ctx target
            && not (skipsOwnPool ctx jmpAddr target)))
    && not (loadsBuiltLiteral ctx jmpAddr)
    && not (isLiteralNearby ctx target)

  /// Checks if the code right above the address ends there rather than runs on
  /// into it: an instruction that leaves for good, a nop that pads, or a
  /// literal that ARM code nearby loads.
  let endsRightAbove ctx addr =
    match ARM32Code.tryDecodeAbove (scanningUnitOf ctx) addr with
    | Some ins when ins.IsNop || ARM32Code.leaves ins -> true
    | _ -> addr >= 4UL && isLiteralNearby ctx (addr - 4UL)

  /// Checks if the target lies past where the next function starts, right
  /// below code that ends there. Code of 32-bit ARM keeps each function in one
  /// piece, so a jump there leaves its function, for one that starts there
  /// even if it saves no register, unless the code above runs on into the
  /// target, as libgcc enters __cmpdf2 past its first instruction.
  let startsPastNextFunction (ctx: CFGBuildingContext<_, _>) target =
    match ctx.ManagerChannel.GetNextFunctionAddress ctx.FunctionAddress with
    | Some nextFnAddr -> target > nextFnAddr && endsRightAbove ctx target
    | None -> false

  /// Checks if the indirect call at the given call site is taken to return.
  let isTakenToReturn (ctx: CFGBuildingContext<_, _>) callsite =
    match ctx.Vertices.TryGetValue(getCalleePPoint callsite None) with
    | true, absV ->
      absV.VData.Internals.AbstractContent.ReturningStatus <> NoRet
    | false, _ ->
      false

  /// Returns the instruction at the given call site if it is a call that is
  /// taken to return, unless it has been found right before a literal already:
  /// the call frame information may still say that such a call returns, and
  /// finding it again would rebuild the function forever.
  let tryGetReturningARMCall (ctx: CFGBuildingContext<_, _>) callsite =
    let ins = (getCallerVertex ctx callsite).VData.Internals.LastInstruction
    if ins.IsCall && isTakenToReturn ctx callsite then
      if ctx.CallsBeforeLiterals.Contains ins.Address then None else Some ins
    else
      None

  /// Finds the indirect calls of the function that are taken to return while
  /// the function loads the literal right after them.
  let findCallsBeforeLoadedLiterals (ctx: CFGBuildingContext<_, _>) =
    let calls =
      ctx.CallerVertices.Keys
      |> Seq.choose (tryGetReturningARMCall ctx)
      |> Seq.toArray
    if Array.isEmpty calls then
      [||]
    else
      let literals = collectLoadedLiterals ctx
      let isBeforeLiteral (ins: IInstruction) =
        literals.Contains(ins.Address + uint64 ins.Length)
      calls
      |> Array.filter isBeforeLiteral
      |> Array.map (fun ins -> ins.Address)

/// Represents the rules of the CFG recovery for 32-bit ARM. Besides the rules
/// of every architecture, a call that switches Thumb code to ARM enters a PLT
/// entry past the Thumb stub that starts it, while a call right before a
/// literal that the code loads never returns, a jump table entry to such a
/// literal is a hole, and a gap that starts with one holds no code, as a
/// compiler lays a literal pool only where control never comes. Functions come
/// to light as calls reach them, so a function may turn out to start in code
/// that another one has taken for its own or left out, which is then built
/// again, and code past a function that nothing leads to is no gap of it.
type internal ARM32CFGRecoveryRules<'FnCtx, 'GlCtx>() =
  inherit CFGRecoveryRules<'FnCtx, 'GlCtx>()

  override _.TracksGlobalPointers _ = true

  override _.ToCalleeAddr(ctx, target) = toCalleeAddr ctx target

  override _.TryJudgeIndirectReturn(ctx, caller) =
    base.TryJudgeIndirectReturn(ctx, caller)
    |> Option.orElseWith (fun () -> tryJudgeReturnByLiteral ctx caller)

  /// Takes a target for a hole if the function loads a literal there. Clang
  /// points the entries of the cases that never come to the end of the
  /// function, where 32-bit ARM code keeps its literal pool, so only a target
  /// past every block that the function has built can be one.
  override _.IsJumpTableHole(ctx, target) =
    liesPastBuiltCode ctx target && isLoadedLiteral ctx target

  /// Judges a jump by the range of the function, as every architecture does,
  /// but for one within the range that leaves the function all the same, as
  /// leavesWithinRange tells, and for one that leaves the function to where
  /// no function is known, if it decodes from a literal that the function
  /// loads, or goes to a literal that code loads: a literal is data whatever
  /// it decodes as, so the jump is none, which the recovery follows nowhere.
  override _.JudgeTailCall(ctx, jmpAddr, target) =
    let judgment =
      match base.JudgeTailCall(ctx, jmpAddr, target) with
      | EntersFragment when not (isWithinRange ctx target) ->
        EntersFragment
      | NotTailCall | EntersFragment
        when leavesWithinRange ctx jmpAddr target ->
        LeavesWithinRange
      | judgment ->
        judgment
    refuteByLiteral ctx jmpAddr target judgment

  /// Judges a conditional jump as JudgeTailCall judges a jump.
  override _.JudgeCondTailCall(ctx, jmpAddr, target) =
    base.JudgeCondTailCall(ctx, jmpAddr, target)
    |> refuteByLiteral ctx jmpAddr target

  /// Leaves alone the code past the last block of the function as well as data:
  /// the functions of 32-bit ARM code come to light one after another, each in
  /// one piece, so code there that nothing leads to may be a function that is
  /// yet to be found, which the function would otherwise take in.
  override _.RefutesGap(ctx, gapAddr) =
    liesPastBuiltCode ctx gapAddr || startsWithData ctx gapAddr

  /// Finds the literals that the function loads, which lie amid its code.
  override _.FindReadData ctx =
    ctx.CFG.Vertices
    |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)
    |> Array.collect (fun v -> v.VData.Internals.Instructions)
    |> Array.choose ARM32Code.tryLiteralRangeOf

  override _.RequiresRebuild ctx =
    match findCallsBeforeLoadedLiterals ctx with
    | [||] ->
      false
    | calls ->
      ctx.NotesToUpdate.CallsBeforeLiterals.UnionWith calls
      true
