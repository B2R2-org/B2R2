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
open B2R2.FrontEnd.BinFile
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies.CFGRecoveryCommon
open B2R2.MiddleEnd.DataFlow

[<AutoOpen>]
module private SH4CFGRecoveryRules =
  /// Finds the function that the indirect call ending the given vertex
  /// reaches, if the data flow knows the address that the call goes to: SH4
  /// loads the offset or the address of a callee from a literal pool, which
  /// only the loader writes, and BSRF adds the offset to where it is. A call
  /// through zero reaches no function, as the register holds a null pointer,
  /// which the code tests before it calls through the register, as it does
  /// with a callback that may be absent: the call is only seen with zero
  /// while the paths that put a function there are yet to be built.
  let tryFindConstCallee (ctx: CFGBuildingContext<_, _>) caller =
    let cp = ctx.CP
    (cp :> IDataFlowComputable<_, _, _>).Compute ctx.CFG |> ignore
    let state = cp.State
    match state.GetTerminatorInSSA(caller: IVertex<LowUIRBasicBlock>) with
    | SSA.Jmp(SSA.InterJmp(SSA.Var v)) ->
      match state.TryGetAbsValueOfSSAVar v with
      | Some(ConstantDomain.Const bv) ->
        let target = bv.ToUInt64()
        if target <> 0UL && ctx.BinHandle.File.IsExecutableAddr target then
          Some target
        else
          None
      | _ ->
        None
    | _ ->
      None

  /// Checks if the given variable holds what the code computes from numbers
  /// and from what literal pools hold alone: memory at a constant address as
  /// it is on entry, where only the loader writes and no relocation does.
  let rec computesFromLiterals hdl state (v: SSA.Variable) =
    match v.Kind with
    | SSA.GlobalVar(_, addr) when v.Identifier = 0 ->
      let file = (hdl: BinHandle).File
      LoaderOnlyMemory.contains file addr
      && not (BinFileOps.isRelocationAddr file addr)
    | _ ->
      match (state: LowUIRSparseDataFlow.State<_>).TryGetSSADef v with
      | Some(SSA.Def(_, e)) -> isFromLiterals hdl state e
      | _ -> false

  and isFromLiterals hdl state = function
    | SSA.Num _ ->
      true
    | SSA.Var v ->
      computesFromLiterals hdl state v
    | SSA.BinOp(BinOpType.ADD, _, e1, e2) ->
      isFromLiterals hdl state e1 && isFromLiterals hdl state e2
    | SSA.Cast(_, _, e) ->
      isFromLiterals hdl state e
    | _ ->
      false

  /// Finds where the indirect jump ending the given vertex goes, if the code
  /// computes its target from numbers and literal pools alone: GCC jumps
  /// farther than BRA reaches with BRAF by an offset that it loads from a
  /// literal pool, and calls a function as its tail that way, too.
  let tryFindLiteralJumpTarget (ctx: CFGBuildingContext<_, _>) jmpV =
    let cp = ctx.CP
    (cp :> IDataFlowComputable<_, _, _>).Compute ctx.CFG |> ignore
    let state = cp.State
    match state.GetTerminatorInSSA(jmpV: IVertex<LowUIRBasicBlock>) with
    | SSA.Jmp(SSA.InterJmp(SSA.Var v))
      when computesFromLiterals ctx.BinHandle state v ->
      match state.TryGetAbsValueOfSSAVar v with
      | Some(ConstantDomain.Const bv) when bv.ToUInt64() % 2UL = 0UL ->
        Some(bv.ToUInt64())
      | _ ->
        None
    | _ ->
      None

  /// Adds to the given set the constant addresses that the given expression
  /// loads from.
  let rec addLoadedAddrs (addrs: HashSet<Addr>) = function
    | Load(Addr = Num(Value = n)) ->
      addrs.Add(n.ToUInt64()) |> ignore
    | Load(Addr = e) | Cast(Operand = e) | Extract(Operand = e)
    | UnOp(Operand = e) ->
      addLoadedAddrs addrs e
    | BinOp(Left = e1; Right = e2) | RelOp(Left = e1; Right = e2) ->
      addLoadedAddrs addrs e1
      addLoadedAddrs addrs e2
    | Ite(Cond = c; TrueExpr = e1; FalseExpr = e2) ->
      addLoadedAddrs addrs c
      addLoadedAddrs addrs e1
      addLoadedAddrs addrs e2
    | _ ->
      ()

  /// Adds to the given set where the given lifted instruction reads data: the
  /// constant addresses that it loads from, as MOV.W and MOV.L load from a
  /// literal pool, and the address that MOVA takes, where GCC places a pool
  /// or a table.
  let addDataAddrs addrs (lifted: LiftedInstruction) =
    let ins = lifted.Original :?> SH4.Instruction
    for stmt in lifted.Stmts do
      match stmt with
      | Put(Src = Num(Value = n)) when ins.Opcode = SH4.Opcode.MOVA ->
        (addrs: HashSet<Addr>).Add(n.ToUInt64()) |> ignore
      | Put(Src = e) ->
        addLoadedAddrs addrs e
      | Store(Addr = a; Value = e) ->
        addLoadedAddrs addrs a
        addLoadedAddrs addrs e
      | _ ->
        ()

  /// Collects where the code that the function of the given context has built
  /// reads data.
  let collectDataAddrs (ctx: CFGBuildingContext<_, _>) =
    let addrs = HashSet<Addr>()
    for v in ctx.CFG.Vertices do
      let bbl = v.VData.Internals
      if bbl.IsAbstract then ()
      else for lifted in bbl.LiftedInstructions do addDataAddrs addrs lifted
    addrs

  /// Skips the NOPs at the given address, which GCC pads a literal pool or a
  /// table with up to its alignment.
  let rec skipNops (ctx: CFGBuildingContext<_, _>) addr =
    match ctx.BBLFactory.PeekInstruction addr with
    | Ok ins when ins.IsNop -> skipNops ctx (addr + uint64 ins.Length)
    | _ -> addr

  /// Checks if the given address lies in a jump table of the function of the
  /// given context.
  let isInTable (ctx: CFGBuildingContext<_, _>) addr =
    ctx.JumpTables.Values
    |> Seq.exists (fun t ->
      let size = uint64 (t.NumEntries * t.EntrySize)
      t.TableAddress <= addr && addr < t.TableAddress + size)

  /// Checks if what lies at the given address, past any padding, is data that
  /// the code of the function of the given context reads: a literal pool, or
  /// a table.
  let startsWithData ctx addr =
    let addr = skipNops ctx addr
    (collectDataAddrs ctx).Contains addr || isInTable ctx addr

  /// The bytes past where a gap starts within which a word of a literal pool
  /// that the function reads shows the gap to start with the pool, the words
  /// before it being ones that only code yet to be built reads.
  let [<Literal>] PoolLead = 16UL

  /// Checks if a literal pool starts at the given address, past any padding:
  /// GCC aligns a pool to a long word, and the code of the function of the
  /// given context reads a word of it within PoolLead bytes.
  let startsWithPool ctx addr =
    let addr = skipNops ctx addr
    addr % 4UL = 0UL
    && collectDataAddrs ctx
       |> Seq.exists (fun data -> addr <= data && data < addr + PoolLead)

  /// Checks if the entry at the given index of the given table sends the jump
  /// below the function of the given context, to code that starts no function
  /// that the recovery knows of. A table of handlers, which the code jumps
  /// through as it calls one as its tail, sends the jump to other functions.
  let leadsBelowFunction (ctx: CFGBuildingContext<_, _>) jmptbl idx =
    match JmpTableInfo.tryReadTarget ctx.BinHandle jmptbl idx with
    | Some target when target < ctx.FunctionAddress ->
      not (isFuncEntryPoint ctx target)
    | _ ->
      false

  /// Checks if the code at the given address shows a function starting there,
  /// as SH4Code tells.
  let showsEntryAt (ctx: CFGBuildingContext<_, _>) addr =
    let isSectionStart =
      BinFileOps.getSections ctx.BinHandle.File
      |> Seq.exists (fun s -> s.Address = addr)
    SH4Code.showsEntry ctx.ScanningUnit isSectionStart addr

  /// Checks if the given address lies outside the function of the given
  /// context: below its entry, or at or past the entry of the next function,
  /// as GCC lays out each function in one piece from its entry on.
  let liesOutside (ctx: CFGBuildingContext<_, _>) addr =
    let fnAddr = ctx.FunctionAddress
    addr < fnAddr
    || match ctx.ManagerChannel.GetNextFunctionAddress fnAddr with
       | Some next -> addr >= next
       | None -> false

  /// Checks if a function may start at the given target of a jump: it lies
  /// outside the function of the given context, and the code there shows a
  /// function starting.
  let startsOutside ctx target =
    liesOutside ctx target && showsEntryAt ctx target

  /// Checks if the call that ends the given vertex returns onto data that the
  /// function reads, which GCC places right past code that goes elsewhere, as
  /// it does past a call through a pointer to a function that never returns,
  /// such as the fatal callback of binutils, or past a call to a function that
  /// returns only for some arguments, such as error.
  let callsBeforeData ctx (v: IVertex<LowUIRBasicBlock>) =
    let ins = v.VData.Internals.LastInstruction
    startsWithData ctx (ins.Address + uint64 ins.Extent)

/// Represents the rules of the CFG recovery for SH4: the rules of every
/// architecture, except that an indirect call reaches the function whose
/// address the data flow knows, that no call reaches an odd address, that an
/// indirect jump goes where the code computes from numbers and literal pools
/// alone, and that a jump table ends where the range check right before its
/// indirect branch says, where a mask on its index does, or before an entry
/// that sends the jump below its function. SH4 has neither a
/// call nor a branch with a displacement that reaches far, so GCC calls with
/// BSRF by an offset, or with JSR to an address, that it loads from a literal
/// pool, and jumps far with BRAF by an offset that it loads from there. No
/// instruction starts at an odd address, where the words of a literal pool,
/// read as code, often call. GCC places a table in the code right past the
/// literal pool that follows its BRAF, with the code of another case or
/// another literal pool right after it, so neither the entries nor the data
/// the code addresses end a table: the bytes past it read as offsets from the
/// same base. And a gap that starts with a literal pool or a table that the
/// function reads, which GCC places right past code that goes elsewhere, is
/// data rather than code, and a call right before such data never returns,
/// whatever the recovery takes its callee to do. So is a gap that starts with
/// a literal pool whose first words only code yet to be built reads, ahead of
/// a word that the function reads. GCC lays out each function in one piece
/// from its entry on, so a jump that leaves its function, below its entry or
/// past the entry of the next function, as one to an address from a literal
/// pool, may call a function there as its tail, where the code shows a
/// function starting, while the recovery knows of none there yet. A function
/// that jumps to another one before the recovery has found that one is built
/// again to call it as its tail, as a stripped binary tells no function up
/// front. The hand-written code of libgcc, though, jumps past the entry of
/// the next function into the middle of its code, so a function that does so
/// is built again to share that code, once the building of the next one shows
/// code there.
type internal SH4CFGRecoveryRules<'FnCtx, 'GlCtx>() =
  inherit CFGRecoveryRules<'FnCtx, 'GlCtx>()

  override _.RefutesCallee(_, callee) = callee % 2UL <> 0UL

  override _.TryResolveIndirectCallee(ctx, caller) =
    tryFindConstCallee ctx caller

  override _.JudgeTailCall(ctx, jmpAddr, target) =
    match base.JudgeTailCall(ctx, jmpAddr, target) with
    | NotTailCall when startsOutside ctx target ->
      TentativeTailCall
    | judgment ->
      judgment

  override _.TryResolveIndirectJump(ctx, jmpV) =
    tryFindLiteralJumpTarget ctx jmpV

  override _.TryJudgeIndirectReturn(ctx, caller) =
    if callsBeforeData ctx caller then Some(NoRet, 0)
    else base.TryJudgeIndirectReturn(ctx, caller)

  override _.RefutesReturn(ctx, caller) = callsBeforeData ctx caller

  override _.RefutesGap(ctx, gapAddr) =
    startsWithData ctx gapAddr || startsWithPool ctx gapAddr

  override _.EndsJumpTableBefore(ctx, jmptbl, idx) =
    let isPast = Option.exists (fun n -> idx >= n)
    isPast jmptbl.AdmittedEntryCount
    || isPast jmptbl.MaskedEntries
    || leadsBelowFunction ctx jmptbl idx

  override this.FindFunctionsMissingTailCalls builders =
    findFunctionsMissingTailCalls this false builders

  override _.FindFunctionsSharingCode builders =
    findFunctionsSharingCode<'FnCtx, 'GlCtx> builders

  /// Names nothing, as finding the functions that share code reads every
  /// function.
  override _.TryFindRevisionInputs _ = None
