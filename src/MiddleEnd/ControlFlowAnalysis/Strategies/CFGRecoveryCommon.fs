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

open System.Collections.Concurrent
open System.Collections.Generic
open B2R2
open B2R2.BinIR
open B2R2.BinIR.LowUIR
open B2R2.FrontEnd
open B2R2.FrontEnd.BinFile
open B2R2.FrontEnd.BinLifter
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.DataFlow

/// Contains common functions for CFG recovery strategies.
module internal CFGRecoveryCommon =
  let inline markVertexAsPendingForAnalysis (ctx: CFGBuildingContext<_, _>) v =
    ctx.MarkAnalysisPending v

  let inline markVertexAsRemovalForAnalysis (ctx: CFGBuildingContext<_, _>) v =
    ctx.MarkAnalysisRemoval v

  let prioritizer =
    { new IPrioritizable with
        member _.GetPriority action =
          match action with
          | InitiateCFG -> 4
          | ExpandCFG _ -> 4
          | StartGapAnalysis _ -> 4
          | MakeCall _ -> 3
          | MakeTlCall _ -> 3
          | MakeIndCall _ -> 3
          | MakeSyscall _ -> 3
          | MakeIndEdges _ -> 2
          | WaitForCallee _ -> 2
          | ResumeAnalysis _ -> 2
          | UpdateCallEdges _ -> 1
          | StartTblRec _ -> 0
          | EndTblRec _ -> 0
          | RetryIndEdges _ -> -1
          | EndGapAnalysis -> -2 }

  /// Notes that the vertex ends with the call at the call site, unless a vertex
  /// that starts where it does was noted first.
  let addCallerVertex (ctx: CFGBuildingContext<_, _>) callsite vertex =
    let pp = (vertex: IVertex<LowUIRBasicBlock>).VData.Internals.PPoint
    match ctx.CallerVertices.TryGetValue callsite with
    | true, vs when vs.Exists(fun v -> v.VData.Internals.PPoint = pp) -> ()
    | true, vs -> vs.Add vertex
    | false, _ -> ctx.CallerVertices[callsite] <- List [ vertex ]

  /// Returns a vertex that ends with the call at the call site: the one noted
  /// first, when the call switches instruction sets. They all end with the
  /// same instruction.
  let getCallerVertex (ctx: CFGBuildingContext<_, _>) callsite =
    ctx.CallerVertices[callsite][0]

  /// Tries to return a vertex that ends with the call at the call site, as
  /// getCallerVertex does.
  let tryGetCallerVertex (ctx: CFGBuildingContext<_, _>) callsite =
    match ctx.CallerVertices.TryGetValue callsite with
    | true, vs -> Some vs[0]
    | false, _ -> None

  /// Replaces the vertex that ended with the call at the call site until a
  /// division removed it from the CFG with the given vertex, which ends with
  /// the call now. A block divided more than once in a scan has had its vertex
  /// replaced by then, so the start of the vertex does not tell which it was.
  let replaceCallerVertex (ctx: CFGBuildingContext<_, _>) callsite vertex =
    let isRemoved (v: IVertex<LowUIRBasicBlock>) =
      match ctx.Vertices.TryGetValue v.VData.Internals.PPoint with
      | true, current -> not (obj.ReferenceEquals(current, v))
      | false, _ -> true
    match ctx.CallerVertices.TryGetValue callsite with
    | true, vs ->
      let idx = vs.FindIndex isRemoved
      if idx < 0 then () else vs[idx] <- vertex
    | false, _ ->
      ()

  let scanBBLs (ctx: CFGBuildingContext<_, _>) entryPoints =
    ctx.ScanBBLs entryPoints

  /// Scans the blocks of the function from its entry, cutting them first at
  /// the entries of the functions that it ran on into, as a function that
  /// starts over has no block cut there, and at those of the other fragments
  /// where a fragment stops, as FragmentStops tells.
  let scanFromEntry (ctx: CFGBuildingContext<_, _>) =
    let cuts = Seq.append ctx.EntriesCutAt ctx.FragmentStops |> Seq.distinct
    if Seq.isEmpty cuts then () else ctx.ScanBBLs(Seq.sort cuts) |> ignore
    ctx.ScanBBLs [ ctx.FunctionAddress ]

  /// Notes where the next function starts as the function starts to be built
  /// from scratch, with no block yet, rather than as it goes on after a wait,
  /// along with where the other fragments start within the range of a
  /// fragment, where it stops.
  let noteNextAtStart (ctx: CFGBuildingContext<_, _>) =
    if ctx.Vertices.Count = 0 then
      let ch = ctx.ManagerChannel
      ctx.NextFunctionAtStart <- ch.GetNextFunctionAddress ctx.FunctionAddress
      ctx.FragmentStops <-
        if ctx.IsFragmentUnit then
          ch.GetFragmentEntriesWithin ctx.FunctionAddress
        else
          [||]
    else
      ()

  let pushAction (ctx: CFGBuildingContext<_, _>) action =
    ctx.ActionQueue.Push(action)

  let getCalleePPoint callsite calleeAddrOpt =
    match calleeAddrOpt with
    | Some addr -> ProgramPoint(callsite, addr, 0)
    | None -> ProgramPoint(callsite, 0UL, -1)

  let isDuringGapAnalysis (ctx: CFGBuildingContext<_, _>) =
    ctx.GapToAnalyze.IsSome

  /// Notes that the vertex at the given program point has been created during
  /// gap analysis, if one runs.
  let noteGapVertex (ctx: CFGBuildingContext<_, _>) pp =
    if isDuringGapAnalysis ctx then
      ctx.NotesToUpdate.GapAnalysisVertices.Add pp |> ignore
    else
      ()

  let makeVertex ctx (cfgRec: ICFGRecovery<_, _>) pp (bbl: LowUIRBasicBlock) =
    let v = (ctx: CFGBuildingContext<_, _>).CFG.AddVertex bbl
    ctx.Vertices[pp] <- v
    cfgRec.OnAddVertex(ctx, v)
    noteGapVertex ctx pp
    ctx.NoteBlock v
    (* The block outlives a vertex, so it drops what an earlier one set. *)
    bbl.DominatingJumpTableEntry <- List.tryHead ctx.JumpTableRecoveryStatus
    bbl.IsVisited <- false
    v

  let makeAbsVertex ctx (cfgRec: ICFGRecovery<_, _>) csAddr calleeOpt abs =
    let pp = getCalleePPoint csAddr calleeOpt
    let bbl = LowUIRBasicBlock.CreateAbstract(pp, abs)
    let v = (ctx: CFGBuildingContext<_, _>).CFG.AddVertex bbl
    ctx.Vertices[pp] <- v
    cfgRec.OnAddVertex(ctx, v)
    noteGapVertex ctx pp
    v

  /// Retrieves a vertex (which is either cached or newly created). This
  /// function can raise an exception if the given program point has no
  /// corresponding basic block in the BBL factory, i.e., bad instruction(s),
  /// etc.
  let getVertex (ctx: CFGBuildingContext<_, _>) cfgRec ppoint =
    match ctx.Vertices.TryGetValue ppoint with
    | true, v ->
      v
    | false, _ ->
      let bbl = ctx.BBLFactory.Find ppoint
      makeVertex ctx cfgRec ppoint bbl

  let getAbsVertex ctx cfgRec callsiteAddr calleeAddrOpt abs =
    let calleePPoint = getCalleePPoint callsiteAddr calleeAddrOpt
    match (ctx: CFGBuildingContext<_, _>).Vertices.TryGetValue calleePPoint with
    | true, v -> v
    | false, _ -> makeAbsVertex ctx cfgRec callsiteAddr calleeAddrOpt abs

  let doesAbsVertexExist ctx callsiteAddr calleeAddr =
    getCalleePPoint callsiteAddr (Some calleeAddr)
    |> (ctx: CFGBuildingContext<_, _>).Vertices.ContainsKey

  let isStaticallyLinked (ctx: CFGBuildingContext<_, _>) =
    Option.isNone ctx.BinHandle.File.InterpreterPath

  let postponeActionOnCallee (ctx: CFGBuildingContext<_, _>) calleeAddr action =
    if ctx.PostponeCallAction(calleeAddr, action) then
      ctx.ActionQueue.Push(WaitForCallee calleeAddr)
    else
      ()

  /// Tries to remove a vertex in the CFG whose program point is given as
  /// `ppoint` and returns its predecessors and successors. When there's no
  /// such vertex, this returns empty arrays.
  let tryRemoveVertexAt ctx (cfgRec: ICFGRecovery<_, _>) ppoint =
    match (ctx: CFGBuildingContext<_, _>).Vertices.TryGetValue ppoint with
    | true, v ->
      let preds =
        ctx.CFG.GetPredEdges v
        |> Array.filter (fun e -> e.First.VData.Internals.PPoint <> ppoint)
      let succs = ctx.CFG.GetSuccEdges(v)
      if v.VData.Internals.IsAbstract then () else ctx.NoteBlockRemoval v
      cfgRec.OnRemoveVertex(ctx, v)
      ctx.CFG.RemoveVertex(v)
      ctx.Vertices.Remove(ppoint) |> ignore
      v.VData.IsVisited <- false
      preds, succs
    | false, _ ->
      [||], [||]

  let isFromUnreachablesToReachables (ctx: CFGBuildingContext<_, _>) srcV dstV =
    let srcPP = (srcV: IVertex<LowUIRBasicBlock>).VData.Internals.PPoint
    let dstPP = (dstV: IVertex<LowUIRBasicBlock>).VData.Internals.PPoint
    ctx.GapAnalysisVertices.Contains(srcPP)
    && not <| ctx.GapAnalysisVertices.Contains(dstPP)

  let connectEdge (ctx: CFGBuildingContext<_, _>) cfgRec srcV dstV edgeKind =
    if isFromUnreachablesToReachables ctx srcV dstV then
      ()
    else
      ctx.CFG.AddEdge(srcV, dstV, edgeKind)
      (cfgRec: ICFGRecovery<_, _>).OnAddEdge(ctx, srcV, dstV, edgeKind)
#if CFGDEBUG
      let edgeStr = CFGEdgeKind.toString edgeKind
      let srcPP = (srcV.VData :> IAddressable).PPoint
      let dstPP = (dstV.VData :> IAddressable).PPoint
      dbglog ctx.ThreadID "ConnectEdge" $"{srcPP} -> {dstPP} ({edgeStr})"
#endif

  let reconnectVertices ctx
                        (cfgRec: ICFGRecovery<_, _>)
                        (dividedEdges: (ProgramPoint * ProgramPoint) seq) =
    for (srcPPoint, dstPPoint) in dividedEdges do
      let srcVertex = getVertex ctx cfgRec srcPPoint
      let isSrcRoot = ctx.CFG.Roots |> Array.contains srcVertex
      let entry = srcVertex.VData.DominatingJumpTableEntry
      let preds, succs = tryRemoveVertexAt ctx cfgRec srcPPoint
      if Array.isEmpty preds && Array.isEmpty succs then
        (* Don't reconnect previously unseen blocks, which can be introduced by
           tail-calls. N.B. BBLFactory cannot see tail-calls. *)
        ()
      else
        let srcVertex = getVertex ctx cfgRec srcPPoint
        (* The code before the division came from the same entry as before. *)
        srcVertex.VData.DominatingJumpTableEntry <- entry
        let dstVertex = getVertex ctx cfgRec dstPPoint
        if isSrcRoot then (* If a root was re-added, register this again. *)
          ctx.CFG.AddRoot(srcVertex) |> ignore
        else
          ()
#if CFGDEBUG
        dbglog ctx.ThreadID "Reconnect" $"{srcPPoint} -> {dstPPoint}"
#endif
        let lastAddr = dstVertex.VData.Internals.LastInstruction.Address
        let callsite = LeafCallSite lastAddr
        replaceCallerVertex ctx callsite dstVertex
        connectEdge ctx cfgRec srcVertex dstVertex FallThroughEdge
        for e in preds do
          connectEdge ctx cfgRec e.First srcVertex e.Label
        for e in succs do
          if e.Second.VData.Internals.PPoint = srcPPoint then
            connectEdge ctx cfgRec dstVertex srcVertex e.Label
          else
            connectEdge ctx cfgRec dstVertex e.Second e.Label

  let addExpandCFGAction ctx pp =
    pushAction ctx <| ExpandCFG [ pp ]
    Ok()

  let isWithinFunction (ctx: CFGBuildingContext<_, _>) fnAddr dstAddr =
    match ctx.ManagerChannel.GetNextFunctionAddress fnAddr with
    | Some nextFnAddr -> dstAddr < nextFnAddr
    | None -> true

  /// Checks if the given address lies within the range of the function of the
  /// given context, from its entry up to the next function: a function is one
  /// contiguous piece of code, besides its fragments.
  let isWithinRange (ctx: CFGBuildingContext<_, _>) addr =
    let fnAddr = ctx.FunctionAddress
    addr >= fnAddr && isWithinFunction ctx fnAddr addr

  /// Checks if the given address lies past the range of the function of the
  /// given context, in a part split off a function, as IsInPartPast tells.
  let isInPartPastRange (ctx: CFGBuildingContext<_, _>) addr =
    match ctx.ManagerChannel.GetNextFunctionAddress ctx.FunctionAddress with
    | Some next -> ctx.IsInPartPast(next, addr)
    | None -> false

  /// Checks if the jump at jmpAddr stays within the fragments that a compiler
  /// split off the function of the given context, as the call frame
  /// information of an ELF image tells: the target lies in a part split off
  /// the function that runs at the jump, such as a GCC cold part, in code
  /// whose frame starts amid that of a function, or in the part that the jump
  /// itself runs in. Such a part runs within the frame of the function, apart
  /// from its contiguous code, which the CFG of the function holds all the
  /// same. Where a part lies tells nothing of code that another function
  /// calls, as a part belongs to one function alone.
  let staysInFragment (ctx: CFGBuildingContext<_, _>) jmpAddr target =
    match ctx.BinHandle.File with
    | :? ELFBinFile as elf ->
      (elf.IsWithinSplitOffPart(jmpAddr, target)
       && not (ctx.ManagerChannel.IsCalledByOther(target, ctx.FunctionAddress)))
      || elf.IsWithinFragment target
      || (not (isWithinRange ctx jmpAddr)
          && Option.exists (fun (r: AddrRange) -> r.IsIncluding target)
                           (elf.TryFindFDERange jmpAddr))
    | _ ->
      false

  /// Checks if the control that runs on to the given next address leaves the
  /// part of the function that the given address lies in, which it never does,
  /// as FrameEvidence tells: the code before is unreachable, or ends in a call
  /// that does not return.
  let runsOutOfPart (ctx: CFGBuildingContext<_, _>) addr next =
    FrameEvidence.tryFindPartLimit ctx.BinHandle ctx.FunctionAddress addr
    |> Option.exists (fun limit -> next >= limit)

  /// Checks if the jump at jmpAddr to the given target leaves the function of
  /// the given context: the target lies out of its range, as isWithinRange
  /// tells, and out of its fragments, as staysInFragment tells.
  let leavesFunction ctx jmpAddr target =
    not (isWithinRange ctx target) && not (staysInFragment ctx jmpAddr target)

  /// Checks if the fragment of the given context reaches the entry of another
  /// fragment at the given address, amid its range, where it goes on into
  /// that fragment, rather than takes in its code, as no two fragments hold
  /// the same code.
  let reachesFragment (ctx: CFGBuildingContext<_, _>) addr =
    ctx.IsFragmentUnit
    && addr <> ctx.FunctionAddress
    && Array.contains addr ctx.FragmentStops

  /// Judges the jump at jmpAddr to the given target, where no other function
  /// is known to start: it goes on within the function of the given context,
  /// unless it leaves the function, as leavesFunction tells, for code that the
  /// recovery builds as a fragment on its own, or reaches the entry of
  /// another fragment, as reachesFragment tells, which it enters there.
  let judgeWithin ctx jmpAddr target =
    if leavesFunction ctx jmpAddr target || reachesFragment ctx target then
      EntersFragment
    else
      NotTailCall

  /// Checks if the given address lies within a reachable vertex, past its
  /// start, while a gap analysis runs. A gap analysis keeps reachable vertices
  /// whole even when a scan divides their blocks, so a vertex at the address
  /// would overlap the one that holds it.
  let isWithinReachables (ctx: CFGBuildingContext<_, _>) addr =
    isDuringGapAnalysis ctx
    && ctx.Vertices
       |> Seq.exists (fun (KeyValue(pp, v)) ->
         let range = v.VData.Internals.Range
         not v.VData.Internals.IsAbstract
         && not <| ctx.GapAnalysisVertices.Contains pp
         && range.Min < addr && addr <= range.Max)

  /// Retrieves a vertex (which is either cached or newly created) for the given
  /// program point only if the vertex is valid, i.e., the vertex is within the
  /// range of the current function, and not within a reachable vertex while a
  /// gap analysis runs. This function is more expensive than `getVertex`, but
  /// needs to be used when the target program point is not guaranteed to be
  /// valid.
  let getValidVertex (ctx: CFGBuildingContext<_, _>) cfgRec pp =
    match ctx.Vertices.TryGetValue pp with
    | true, v ->
      Ok v
    | false, _ ->
      match ctx.BBLFactory.TryFind pp with
      | Ok bbl ->
        let range = bbl.Internals.Range
        if not (isWithinFunction ctx ctx.FunctionAddress range.Max)
           && not (isInPartPastRange ctx range.Min) then
          ctx.NotesToUpdate.BlocksPastBoundary.Add range
          Error ErrorCase.ItemNotFound
        elif isWithinReachables ctx (pp: ProgramPoint).Address then
          Error ErrorCase.ItemNotFound
        else
          Ok(makeVertex ctx cfgRec pp bbl)
      | Error _ ->
        Error ErrorCase.ItemNotFound

  /// Checks if an edge that has the given address as a destination goes from
  /// unreachables to reachables, into the middle of a reachable vertex: the
  /// scan for the edge divides its block there, or an earlier scan has.
  let isIntrudingReachables ctx dstAddr dividedEdges =
    dividedEdges
    |> Seq.exists (fun (srcPP, dstPP) ->
      isDuringGapAnalysis ctx
      && (dstPP: ProgramPoint).Address = dstAddr
      && not <| ctx.GapAnalysisVertices.Contains(srcPP))
    || isWithinReachables ctx dstAddr

  /// Filters out divided edges caused by edges that go from unreachables to
  /// reachables.
  let excludeUnreachableIncomings (ctx: CFGBuildingContext<_, _>) dividedEdges =
    if not <| isDuringGapAnalysis ctx then dividedEdges
    else dividedEdges |> Seq.filter (fst >> ctx.GapAnalysisVertices.Contains)

  let scanBBLsAndConnect ctx cfgRec src dstAddr edgeKind =
    match scanBBLs ctx [ dstAddr ] with
    | Ok(dividedEdges) when isIntrudingReachables ctx dstAddr dividedEdges ->
      Ok(())
    | Ok(dividedEdges) ->
      let dstPPoint = ProgramPoint(dstAddr, 0)
      let dividedEdges = excludeUnreachableIncomings ctx dividedEdges
      match getValidVertex ctx cfgRec dstPPoint with
      | Ok dstVertex ->
        connectEdge ctx cfgRec src dstVertex edgeKind
        reconnectVertices ctx cfgRec dividedEdges
        addExpandCFGAction ctx dstPPoint
      | Error e ->
        Error e
    | Error e ->
      Error e

  let toCFGResult = function
    | Ok _ -> MoveOn
    | Error e -> FailStop e

  let isExecutableAddr (ctx: CFGBuildingContext<_, _>) targetAddr =
    ctx.BinHandle.File.IsExecutableAddr targetAddr

  /// Adds the dependency of the function on the callee of the given action,
  /// returning the status of the callee. A fragment that the function enters
  /// is built on its own, if no function is built there yet.
  let addDependency (ctx: CFGBuildingContext<_, _>) calleeAddr action =
    let fnAddr = ctx.FunctionAddress
    let ch = ctx.ManagerChannel
    match action with
    | MakeTlCall _ when ctx.EntersFragmentAt calleeAddr ->
      let showsFunction = ctx.ShowsFunctionAt calleeAddr
      ch.AddFragmentDependency(fnAddr, calleeAddr, showsFunction)
    | MakeTlCall _ ->
      ch.AddTailCallDependency(fnAddr, calleeAddr)
    | _ ->
      ch.AddDependency(fnAddr, calleeAddr)

  /// Checks if the given action calls the given callee where the rules refute
  /// that any call leads.
  let refutesCall ctx (rules: ICFGRecoveryRules<_, _>) calleeAddr = function
    | MakeCall _ -> rules.RefutesCallee(ctx, calleeAddr)
    | _ -> false

  /// Proves that a function starts where the fragment that the given context
  /// builds starts, as the given action calls its own entry, as any call to
  /// it would: the fragment builds again as a function. A function that calls
  /// itself proves nothing new.
  let proveSelfCall (ctx: CFGBuildingContext<_, _>) = function
    | MakeCall _ when ctx.IsFragmentUnit || ctx.IsPresumed ->
      ctx.ManagerChannel.ProveEntry ctx.FunctionAddress
    | _ ->
      ()

  let handleResolvedCall ctx cfgRec callerPPoint callsite calleeAddr action =
    let fnAddr = (ctx: CFGBuildingContext<_, _>).FunctionAddress
    let actionQueue = ctx.ActionQueue
    addCallerVertex ctx callsite (getVertex ctx cfgRec callerPPoint)
    ctx.IntraCallTable.AddRegularCall(callsite, calleeAddr)
    if fnAddr = calleeAddr then (* self-recursion *)
      proveSelfCall ctx action
      actionQueue.Push(action)
    else
      match addDependency ctx calleeAddr action with
      (* Wait for the callee to finish. *)
      | Building
      | Failed ->
        postponeActionOnCallee ctx calleeAddr action
      (* Directly push the given action into its action queue. *)
      | Built calleeInfo ->
        match action with
        | MakeCall _ -> MakeCall(callsite, calleeAddr, calleeInfo)
        | MakeTlCall _ -> MakeTlCall(callsite, calleeAddr, calleeInfo)
        | _ -> action
        |> pushAction ctx
    MoveOn

  /// Judges what the given action does with the code at the given callee. A
  /// call is up to the rules, except a call to address zero in a statically
  /// linked binary, which likely lies in code left there unreachable and
  /// reaches an unknown function, while a jump that calls a function as its
  /// tail enters one.
  let judgeCall ctx (rules: ICFGRecoveryRules<_, _>) bbl calleeAddr action =
    match action with
    | MakeCall _ when isStaticallyLinked ctx && calleeAddr = 0x0UL ->
      CallsUnknown
    | MakeCall _ ->
      rules.JudgeCallee(ctx, bbl, calleeAddr)
    | _ ->
      EntersFunction

  let handleCall ctx cfgRec rules srcVertex callsite calleeAddr action =
    let srcBBL: ILowUIRBasicBlock = (srcVertex: IVertex<_>).VData
    (* When a caller node is split into multiple nodes, we can detect the same
       abs-vertex multiple times. So we'd better check duplicates here. *)
    if doesAbsVertexExist ctx callsite calleeAddr then
      MoveOn
    elif refutesCall ctx rules calleeAddr action then
      FailStop ErrorCase.FailedToRecoverCFG
    else
      match judgeCall ctx rules srcBBL calleeAddr action with
      | StaysWithin ->
        scanBBLsAndConnect ctx cfgRec srcVertex calleeAddr InterJmpEdge
        |> toCFGResult
      | CallsUnknown ->
        addCallerVertex ctx callsite srcVertex
        pushAction ctx <| MakeIndCall(callsite)
        MoveOn
      | EntersFunction when isExecutableAddr ctx calleeAddr ->
        handleResolvedCall ctx cfgRec srcBBL.PPoint callsite calleeAddr action
      | EntersFunction ->
        FailStop ErrorCase.FailedToRecoverCFG

  /// Calls the external function of the given name, which the given reference
  /// stands for, where the given block ends, which is a real one.
  let callExternal ctx cfgRec srcVertex isTailCall reference name =
    let srcBBL: ILowUIRBasicBlock = (srcVertex: IVertex<_>).VData
    let callsite = LeafCallSite srcBBL.LastInstruction.Address
    let addr = (reference: ExternalFunctionReference).ReferenceAddress
    let ch = (ctx: CFGBuildingContext<_, _>).ManagerChannel
    match ch.GetExternalCalleeStatus(reference, name) with
    | Built calleeInfo ->
      let action =
        if isTailCall then MakeTlCall(callsite, addr, calleeInfo)
        else MakeCall(callsite, addr, calleeInfo)
      handleResolvedCall ctx cfgRec srcBBL.PPoint callsite addr action
    | _ ->
      Terminator.impossible ()

  /// Calls the code at the given address, where the given block ends, which is
  /// a real one.
  let callTarget ctx cfgRec rules srcVertex isTailCall target =
    let srcBBL: ILowUIRBasicBlock = (srcVertex: IVertex<_>).VData
    let callsite = LeafCallSite srcBBL.LastInstruction.Address
    let action =
      if isTailCall then MakeTlCall(callsite, target, CalleeInfo.Unknown)
      else MakeCall(callsite, target, CalleeInfo.Unknown)
    handleCall ctx cfgRec rules srcVertex callsite target action

  /// Resolves the call that ends the given block, which is a real one, whose
  /// target is loaded from the given relocation slot.
  let tryHandleSlotCall ctx cfgRec rules srcVertex isTailCall slot =
    let file = (ctx: CFGBuildingContext<_, _>).BinHandle.File
    match BinFileOps.tryResolveRelocationValue file slot with
    | Ok(BinFile.BinRelocationValue.Bound name) ->
      let reference = RelocationSlot slot
      Some(callExternal ctx cfgRec srcVertex isTailCall reference name)
    | Ok(BinFile.BinRelocationValue.Rebased target) ->
      Some(callTarget ctx cfgRec rules srcVertex isTailCall target)
    | Error _ ->
      None

  /// Calls what the direct call or jump that ends the given block reaches, as
  /// the loader relocates its operand. Such a jump calls a function as its
  /// tail, as the linker resolves any jump within a function.
  let handleRelocatedCall ctx cfgRec rules srcVertex target =
    let srcBBL: ILowUIRBasicBlock = (srcVertex: IVertex<_>).VData
    let isTailCall = not srcBBL.LastInstruction.IsCall
    match target with
    | RelocatedTarget.InBinary addr ->
      callTarget ctx cfgRec rules srcVertex isTailCall addr
    | RelocatedTarget.Import(operand, name) ->
      let reference = RelocatedOperand operand
      callExternal ctx cfgRec srcVertex isTailCall reference name

  /// Checks if the loader binds the slot at the given address to an import.
  let isImportSlot (ctx: CFGBuildingContext<_, _>) slot =
    match BinFileOps.tryResolveRelocationValue ctx.BinHandle.File slot with
    | Ok(BinFile.BinRelocationValue.Bound _) -> true
    | _ -> false

  /// Resolves a call whose target is loaded from a PC-relative relocation
  /// slot, or from an absolute slot that the loader binds to an import, as
  /// 32-bit x86 code calls through the IAT of a PE image. An absolute slot
  /// that the loader only rebases may hold a variable that the code writes,
  /// so what the loader puts there says nothing of the call.
  let tryHandleRelocationBackedCall ctx cfgRec rules srcVertex isTailCall e =
    match e with
    | Load(Addr = BinOp(Op = BinOpType.ADD
                        Left = PCVar _
                        Right = Num(Value = bv))) ->
      (* Only a real block loads through the PC; an abstract vertex, which
         summarizes a callee, has no instruction to take the address of. *)
      let srcBBL: ILowUIRBasicBlock = (srcVertex: IVertex<_>).VData
      let slot = srcBBL.LastInstruction.Address + bv.ToUInt64()
      tryHandleSlotCall ctx cfgRec rules srcVertex isTailCall slot
    | Load(Addr = Num(Value = bv)) when isImportSlot ctx (bv.ToUInt64()) ->
      tryHandleSlotCall ctx cfgRec rules srcVertex isTailCall (bv.ToUInt64())
    | _ ->
      None

  /// Tries to get a vertex (which is either cached or newly created).
  let tryGetVertex (ctx: CFGBuildingContext<_, _>) cfgRec ppoint =
    match ctx.Vertices.TryGetValue ppoint with
    | true, v ->
      Ok v
    | false, _ ->
      match ctx.BBLFactory.TryFind ppoint with
      | Ok bbl -> Ok(makeVertex ctx cfgRec ppoint bbl)
      | Error _ -> Error ErrorCase.ItemNotFound

  let connectEdgeIfValid ctx
                         cfgRec
                         (ppQueue: Queue<_>)
                         srcVertex
                         edgeKind
                         dstPPoint =
    match getValidVertex ctx cfgRec dstPPoint with
    | Ok dstVertex ->
      connectEdge ctx cfgRec srcVertex dstVertex edgeKind
      ppQueue.Enqueue dstPPoint
    | Error _ ->
      ()

  let maskedPPoint (ctx: CFGBuildingContext<_, _>) targetAddr =
    let rt = ctx.BinHandle.ISA.WordSize |> WordSize.toRegType
    let mask = (BitVector.UnsignedMax rt).ToUInt64()
    ProgramPoint(targetAddr &&& mask, 0)

  let jmpToDstAddr ctx cfgRec (ppQueue: Queue<_>) srcVertex dstAddr jmpKind =
    let dstPPoint = maskedPPoint ctx dstAddr
    match getValidVertex ctx cfgRec dstPPoint with
    | Ok dstVertex ->
      connectEdge ctx cfgRec srcVertex dstVertex jmpKind
      ppQueue.Enqueue dstPPoint
    | Error _ ->
      ()

  /// Connects a vertex that ends in the middle of an instruction to the vertex
  /// holding the next statement of the very same instruction. The destination
  /// is derived from the source vertex itself; peeking at the work queue would
  /// pick up an unrelated program point that happens to be scheduled next.
  let makeIntraFallThroughEdge ctx cfgRec (ppQueue: Queue<_>) srcVertex =
    let bbl = (srcVertex: IVertex<LowUIRBasicBlock>).VData.Internals
    let lastIns = Array.last bbl.LiftedInstructions
    let nextPos = bbl.PPoint.Position + lastIns.Stmts.Length
    let nextPPoint = ProgramPoint(lastIns.Original.Address, nextPos)
    match tryGetVertex ctx cfgRec nextPPoint with
    | Ok dstVertex ->
      connectEdge ctx cfgRec srcVertex dstVertex FallThroughEdge
      ppQueue.Enqueue nextPPoint
    | Error _ ->
      ()

  let isFuncEntryPoint (ctx: CFGBuildingContext<_, _>) addr =
    ctx.ManagerChannel.IsFunctionEntry addr

  /// Checks if a function is known to start at the given address, rather than
  /// presumed to as a jump there shows, into which the code of a function
  /// goes as into a fragment, for the promotion of fragments to read.
  let isKnownFuncEntryPoint (ctx: CFGBuildingContext<_, _>) addr =
    ctx.ManagerChannel.IsKnownFunctionEntry addr

  /// Checks if a function other than that of the given context starts at the
  /// given address: a function starts there, out of the range of the function,
  /// as isWithinRange tells, as an alt entry within the range is code of the
  /// function itself.
  let isOtherFunctionEntry ctx addr =
    not (isWithinRange ctx addr) && isFuncEntryPoint ctx addr

  /// Checks if a block that the function has built covers the given address.
  let coversAddr (ctx: CFGBuildingContext<_, _>) addr =
    ctx.CFG.Vertices
    |> Array.exists (fun v ->
      let bbl = v.VData.Internals
      not bbl.IsAbstract && bbl.Range.IsIncluding addr)

  /// Checks if the given address lies past every block that the function has
  /// built so far.
  let liesPastBuiltCode (ctx: CFGBuildingContext<_, _>) addr =
    ctx.CFG.Vertices
    |> Array.forall (fun v ->
      v.VData.Internals.IsAbstract || v.VData.Internals.Range.Max < addr)

  /// Checks if a block that the function reaches but leaves out, as it runs
  /// past where the next function starts, covers the given address.
  let leavesOutAddr (ctx: CFGBuildingContext<_, _>) addr =
    ctx.BlocksPastBoundary
    |> Seq.exists (fun (range: AddrRange) -> range.IsIncluding addr)

  /// Returns how the jump that ends the given vertex goes on, as the given way
  /// tells, unless its instruction jumps on a condition: 32-bit ARM lifts a
  /// conditional branch as a jump that the condition guards, which goes there
  /// on the condition all the same.
  let refineWayKind (srcVertex: IVertex<LowUIRBasicBlock>) kind =
    let ins = srcVertex.VData.Internals.LastInstruction
    if kind = FragmentWayKind.Jump && ins.IsCondBranch then
      FragmentWayKind.CondJump
    else
      kind

  /// Checks if the given way of the code of the given context into a fragment
  /// shows that a function starts there, as TailCallEvidence tells: a jump of
  /// a function that always goes there, out of the range of the function,
  /// rather than one that leaves it within its range as the rules of the
  /// architecture tell. A fragment shows nothing, as nothing tells yet whether
  /// it runs as a function does, and neither does code of a binary every
  /// function of which the recovery knows.
  let showsFunction (ctx: CFGBuildingContext<_, _>) srcVertex way =
    let struct (jmpAddr, callee, kind) = way
    kind = FragmentWayKind.Jump
    && not ctx.IsFragmentUnit
    && not ctx.KnowsAllEntries
    && not (ctx.GetOrCreateFragmentWays().LeavesWithinRange jmpAddr)
    && TailCallEvidence.callsFunction ctx srcVertex callee

  /// Enters the fragment at the given callee, which the instruction at jmpAddr
  /// that ends the given vertex goes on into in the given way, as it leaves
  /// the function for it: the function goes there as it would to a tail, and
  /// the recovery builds the code there on its own as a fragment, or as a
  /// presumed function if the way shows one there. A jump to where no code
  /// lies goes nowhere.
  let enterFragment ctx cfgRec rules srcVertex kind jmpAddr callee =
    if isExecutableAddr ctx callee then
      let callsite = LeafCallSite jmpAddr
      let act = MakeTlCall(callsite, callee, CalleeInfo.Unknown)
      let way = struct (jmpAddr, callee, refineWayKind srcVertex kind)
      let ways = (ctx: CFGBuildingContext<_, _>).GetOrCreateFragmentWays()
      ways.Ways.Add way |> ignore
      if showsFunction ctx srcVertex way then ways.NoteShowingFunction callee
      else ()
      handleCall ctx cfgRec rules srcVertex callsite callee act
    else
      MoveOn

  /// Notes that the jump at jmpAddr leaves the function of the given context
  /// within its range, if the given judgment tells so, for the promotion of
  /// fragments to read.
  let noteLeaving (ctx: CFGBuildingContext<_, _>) judgment jmpAddr =
    if judgment = LeavesWithinRange then
      ctx.GetOrCreateFragmentWays().NoteLeavingWithinRange jmpAddr
    else
      ()

  /// Connects the given vertex to the true target of the conditional jump that
  /// ends it, or calls the function there when the jump is a tail call, or
  /// enters a fragment there.
  let connectTrueTarget ctx cfgRec rules queue useTCHeuristic srcVertex tpp =
    let bbl = (srcVertex: IVertex<LowUIRBasicBlock>).VData.Internals
    let jmpAddr = bbl.LastInstruction.Address
    let target = (tpp: ProgramPoint).Address
    let callee = (rules: ICFGRecoveryRules<_, _>).ToCalleeAddr(ctx, target)
    let judgment =
      if useTCHeuristic then rules.JudgeCondTailCall(ctx, jmpAddr, callee)
      else NotTailCall
    match judgment with
    | TailCall ->
      let callsite = LeafCallSite jmpAddr
      let act = MakeTlCall(callsite, callee, CalleeInfo.Unknown)
      handleCall ctx cfgRec rules srcVertex callsite callee act
    | EntersFragment | LeavesWithinRange ->
      let kind = FragmentWayKind.CondJump
      noteLeaving ctx judgment jmpAddr
      enterFragment ctx cfgRec rules srcVertex kind jmpAddr callee
    | CallsOnCondition ->
      let kind = FragmentWayKind.CondTailCall
      enterFragment ctx cfgRec rules srcVertex kind jmpAddr callee
    | Unfollowed ->
      MoveOn
    | NotTailCall ->
      connectEdgeIfValid ctx cfgRec queue srcVertex InterCJmpTrueEdge tpp
      MoveOn

  /// Judges the jump at jmpAddr to the given target, as the rules judge the
  /// jump to the function that it enters there.
  let judgeTailCall ctx (rules: ICFGRecoveryRules<_, _>) jmpAddr target =
    rules.JudgeTailCall(ctx, jmpAddr, rules.ToCalleeAddr(ctx, target))

  /// Notes that the callee of a call that keeps the instruction set starts in
  /// that of the caller, as in code of 32-bit ARM, so that the manager builds
  /// the callee in that set, even in place of a guess that failed in the
  /// other one.
  let noteCalleeMode (ctx: CFGBuildingContext<_, _>) callee =
    if ctx.BinHandle.File.ISA.Arch = Architecture.ARMv7 then
      ctx.ManagerChannel.NoteEntryMode(callee, ctx.EntryMode)
    else
      ()

  /// Calls the function that the call ending the given vertex enters at target.
  let handleDirectCall ctx cfgRec rules srcVertex target =
    let bbl = (srcVertex: IVertex<LowUIRBasicBlock>).VData.Internals
    let callsite = LeafCallSite bbl.LastInstruction.Address
    let callee = (rules: ICFGRecoveryRules<_, _>).ToCalleeAddr(ctx, target)
    let act = MakeCall(callsite, callee, CalleeInfo.Unknown)
    handleCall ctx cfgRec rules srcVertex callsite callee act

  /// Checks if the code that goes on to the given address runs into the entry
  /// of another function, as code written by hand does that shares the rest
  /// of a function, such as __subdf3 of libgcc, which runs into __adddf3. An
  /// alt entry within the range of the function is no other function, as
  /// isWithinRange tells.
  let runsIntoOtherFunction (ctx: CFGBuildingContext<_, _>) addr =
    addr <> ctx.FunctionAddress
    && not (isWithinRange ctx addr)
    && isFuncEntryPoint ctx addr

  /// Calls the function that the code ending the given vertex runs into at the
  /// given entry as its tail.
  let handleRunInto ctx cfgRec rules srcVertex entry =
    let bbl = (srcVertex: IVertex<LowUIRBasicBlock>).VData.Internals
    let callsite = LeafCallSite bbl.LastInstruction.Address
    let act = MakeTlCall(callsite, entry, CalleeInfo.Unknown)
    handleCall ctx cfgRec rules srcVertex callsite entry act

  /// Connects the given vertex to the false target of the conditional jump
  /// that ends it, or enters the fragment there, where the fragment of the
  /// context reaches the entry of another one, as reachesFragment tells,
  /// returning what entering it results in.
  let connectFalseTarget ctx cfgRec rules queue useTCHeuristic srcVertex fpp =
    let next = (fpp: ProgramPoint).Address
    if runsOutOfPart ctx (next - 1UL) next then
      MoveOn
    elif useTCHeuristic && reachesFragment ctx next then
      let bbl = (srcVertex: IVertex<LowUIRBasicBlock>).VData.Internals
      let jmpAddr = bbl.LastInstruction.Address
      let kind = FragmentWayKind.RunOn
      enterFragment ctx cfgRec rules srcVertex kind jmpAddr next
    else
      connectEdgeIfValid ctx cfgRec queue srcVertex InterCJmpFalseEdge fpp
      MoveOn

  /// Matches the kind of a call that switches 32-bit ARM to the other
  /// instruction set, telling the one the callee starts in.
  [<return: Struct>]
  let (|ModeSwitchingCall|_|) (kind: InterJmpKind) =
    if kind = (InterJmpKind.IsCall ||| InterJmpKind.SwitchToThumb) then
      ValueSome ARM32Mode.Thumb
    elif kind = (InterJmpKind.IsCall ||| InterJmpKind.SwitchToARM) then
      ValueSome ARM32Mode.ARM
    else
      ValueNone

  /// Matches the kind of a jump that switches 32-bit ARM to the instruction
  /// set that the function is in already. Of the two jumps that a branch which
  /// may switch ends in, this is the only one that can stay in the function.
  [<return: Struct>]
  let (|SameModeJump|_|) (ctx: CFGBuildingContext<_, _>) kind =
    match ctx.EntryMode with
    | ARM32Mode.Thumb when kind = InterJmpKind.SwitchToThumb -> ValueSome()
    | ARM32Mode.ARM when kind = InterJmpKind.SwitchToARM -> ValueSome()
    | _ -> ValueNone

  /// Matches the direct call or jump that ends the given block, telling what it
  /// reaches, if the loader relocates its operand.
  [<return: Struct>]
  let (|RelocatedCall|_|) ctx (bbl: ILowUIRBasicBlock) stmt =
    match stmt with
    | InterJmp(Target = Num _; Kind = InterJmpKind.Base)
    | InterJmp(Target = Num _; Kind = InterJmpKind.IsCall) ->
      let hdl = (ctx: CFGBuildingContext<_, _>).BinHandle
      RelocatedTarget.tryFind hdl bbl.LastInstruction
    | _ ->
      ValueNone

  /// Resolves the indirect call that ends the given vertex, which calls the
  /// target that e computes: from the relocation slot that e loads, from what
  /// the rules of the architecture find, or from the slot that they find the
  /// call loads its target from. Returns None when none tells.
  let tryResolveIndirectCall ctx cfgRec rules srcVertex e =
    tryHandleRelocationBackedCall ctx cfgRec rules srcVertex false e
    |> Option.orElseWith (fun () ->
      (rules: ICFGRecoveryRules<_, _>).TryResolveIndirectCallee(ctx, srcVertex)
      |> Option.map (handleDirectCall ctx cfgRec rules srcVertex))
    |> Option.orElseWith (fun () ->
      rules.TryFindCalleeSlot(ctx, srcVertex)
      |> Option.bind (tryHandleSlotCall ctx cfgRec rules srcVertex false))

  /// Jumps from the given vertex to the target that the rules resolve its
  /// indirect jump to, as a direct jump to it would, but scanning the code
  /// there, which no scan has reached, as the jump names no target itself.
  /// Like a direct jump, the jump leaves out the code there if it lies past
  /// where the next function starts, rather than fails the function.
  let jumpToResolvedTarget ctx cfgRec rules useTCHeuristic srcVertex target =
    let bbl = (srcVertex: IVertex<LowUIRBasicBlock>).VData.Internals
    let jmpAddr = bbl.LastInstruction.Address
    let callee = (rules: ICFGRecoveryRules<_, _>).ToCalleeAddr(ctx, target)
    let judgment =
      if useTCHeuristic then judgeTailCall ctx rules jmpAddr target
      else NotTailCall
    match judgment with
    | TailCall ->
      let callsite = LeafCallSite jmpAddr
      let act = MakeTlCall(callsite, callee, CalleeInfo.Unknown)
      handleCall ctx cfgRec rules srcVertex callsite callee act
    | EntersFragment | LeavesWithinRange | CallsOnCondition ->
      let kind = FragmentWayKind.Jump
      noteLeaving ctx judgment jmpAddr
      enterFragment ctx cfgRec rules srcVertex kind jmpAddr callee
    | Unfollowed ->
      MoveOn
    | NotTailCall ->
      match scanBBLsAndConnect ctx cfgRec srcVertex target InterJmpEdge with
      | Error _ when leavesOutAddr ctx target -> MoveOn
      | result -> toCFGResult result

  /// Connects the given vertex to the code that the runtime reaches as the
  /// code of the vertex faults, as far as the rules tell. A handler that the
  /// function cannot take in, as one past where the next function starts, is
  /// left out rather than fails the function, which runs on without it.
  let private connectFaultHandlers ctx cfgRec rules v =
    let handlers = (rules: ICFGRecoveryRules<_, _>).FindFaultHandlers(ctx, v)
    for addr, kind in handlers do
      scanBBLsAndConnect ctx cfgRec v addr kind |> ignore

  /// Builds a CFG starting from the given program points.
  let buildCFG ctx
               cfgRec
               (rules: ICFGRecoveryRules<_, _>)
               (syscallAnalysis: ISyscallAnalyzable)
               useTailcallHeuristic
               (actionQueue: CFGActionQueue)
               initPPs =
    let queue = Queue<ProgramPoint>(collection = initPPs)
    let connectTrue =
      connectTrueTarget ctx cfgRec rules queue useTailcallHeuristic
    let connectFalse =
      connectFalseTarget ctx cfgRec rules queue useTailcallHeuristic
    let jumpToResolved =
      jumpToResolvedTarget ctx cfgRec rules useTailcallHeuristic
    let mutable result = MoveOn
    while queue.Count > 0 && result = MoveOn do
      let ppoint = queue.Dequeue()
      let srcVertex = getVertex ctx cfgRec ppoint
      if srcVertex.VData.IsVisited then
        ()
      else
        srcVertex.VData.IsVisited <- true
        connectFaultHandlers ctx cfgRec rules srcVertex
        let srcBBL = srcVertex.VData
        let srcData = srcBBL :> ILowUIRBasicBlock
        match srcData.Terminator with
        | IEMark _ ->
          let last = srcData.LastInstruction
          let nextAddr = last.Address + uint64 last.Length
          if runsOutOfPart ctx last.Address nextAddr then
            ()
          elif useTailcallHeuristic && runsIntoOtherFunction ctx nextAddr then
            result <- handleRunInto ctx cfgRec rules srcVertex nextAddr
          elif useTailcallHeuristic && reachesFragment ctx nextAddr then
            let kind = FragmentWayKind.RunOn
            let enter = enterFragment ctx cfgRec rules srcVertex kind
            result <- enter last.Address nextAddr
          else
            let nextPPoint = ProgramPoint(nextAddr, 0)
            match tryGetVertex ctx cfgRec nextPPoint with
            | Ok dstVertex ->
              connectEdge ctx cfgRec srcVertex dstVertex FallThroughEdge
              queue.Enqueue nextPPoint
            | Error _ ->
              () (* Ignore when a bad instruction follows *)
        | Jmp(Target = JmpDest(Target = lbl)) ->
          let dstPPoint = srcBBL.LabelMap[lbl]
          let dstVertex = getVertex ctx cfgRec dstPPoint
          connectEdge ctx cfgRec srcVertex dstVertex IntraJmpEdge
          queue.Enqueue dstPPoint
        | CJmp(TrueTarget = JmpDest(Target = tLbl)
               FalseTarget = JmpDest(Target = fLbl)) ->
          let tPPoint, fPPoint = srcBBL.LabelMap[tLbl], srcBBL.LabelMap[fLbl]
          let tVertex, fVertex =
            getVertex ctx cfgRec tPPoint, getVertex ctx cfgRec fPPoint
          connectEdge ctx cfgRec srcVertex tVertex IntraCJmpTrueEdge
          connectEdge ctx cfgRec srcVertex fVertex IntraCJmpFalseEdge
          queue.Enqueue tPPoint
          queue.Enqueue fPPoint
        (* intra loop *)
        | InterJmp(Target = PCVar _; Kind = InterJmpKind.Base) ->
          let dstPPoint = ProgramPoint(ppoint.Address, 0)
          let dstVertex = getVertex ctx cfgRec dstPPoint
          connectEdge ctx cfgRec srcVertex dstVertex InterJmpEdge
        | InterJmp(Target = BinOp(Op = BinOpType.ADD
                                  Left = PCVar _
                                  Right = Num(Value = n))
                   Kind = InterJmpKind.Base) ->
          let target = srcData.LastInstruction.Address + n.ToUInt64()
          jmpToDstAddr ctx cfgRec queue srcVertex target InterJmpEdge
        | RelocatedCall ctx srcData target ->
          result <- handleRelocatedCall ctx cfgRec rules srcVertex target
        | InterJmp(Target = Num(Value = n); Kind = InterJmpKind.Base) ->
          let target = n.ToUInt64()
          let lastInsAddr = srcData.LastInstruction.Address
          let judgment =
            if useTailcallHeuristic then
              judgeTailCall ctx rules lastInsAddr target
            else
              NotTailCall
          match judgment with
          | TailCall ->
            let callee = rules.ToCalleeAddr(ctx, target)
            let callSite = LeafCallSite lastInsAddr
            let act = MakeTlCall(callSite, callee, CalleeInfo.Unknown)
            result <- handleCall ctx cfgRec rules srcVertex callSite callee act
          | EntersFragment | LeavesWithinRange | CallsOnCondition ->
            let callee = rules.ToCalleeAddr(ctx, target)
            let kind = FragmentWayKind.Jump
            let enter = enterFragment ctx cfgRec rules srcVertex kind
            noteLeaving ctx judgment lastInsAddr
            result <- enter lastInsAddr callee
          | Unfollowed ->
            ()
          | NotTailCall ->
            jmpToDstAddr ctx cfgRec queue srcVertex target InterJmpEdge
        | InterJmp(Target = BinOp(Op = BinOpType.ADD
                                  Left = PCVar _
                                  Right = Num(Value = n))
                   Kind = InterJmpKind.IsCall) ->
          let lastInsAddr = srcData.LastInstruction.Address
          let callsite = LeafCallSite lastInsAddr
          let target = lastInsAddr + n.ToUInt64()
          let act = MakeCall(callsite, target, CalleeInfo.Unknown)
          noteCalleeMode ctx target
          result <- handleCall ctx cfgRec rules srcVertex callsite target act
        | InterJmp(Target = Num(Value = n); Kind = InterJmpKind.IsCall) ->
          noteCalleeMode ctx (n.ToUInt64())
          result <- handleDirectCall ctx cfgRec rules srcVertex (n.ToUInt64())
        | InterJmp(Target = Num(Value = n); Kind = ModeSwitchingCall mode) ->
          ctx.ManagerChannel.NoteEntryMode(n.ToUInt64(), mode)
          result <- handleDirectCall ctx cfgRec rules srcVertex (n.ToUInt64())
        | InterCJmp(TrueTarget = BinOp(Op = BinOpType.ADD
                                       Left = PCVar _
                                       Right = Num(Value = tv))
                    FalseTarget = BinOp(Op = BinOpType.ADD
                                        Left = PCVar _
                                        Right = Num(Value = fv))) ->
          let lastAddr = (srcBBL :> ILowUIRBasicBlock).LastInstruction.Address
          let tpp = maskedPPoint ctx (lastAddr + tv.ToUInt64())
          let fpp = maskedPPoint ctx (lastAddr + fv.ToUInt64())
          result <- connectTrue srcVertex tpp
          let falseResult = connectFalse srcVertex fpp
          if result = MoveOn then result <- falseResult else ()
        | InterCJmp(TrueTarget = BinOp(Op = BinOpType.ADD
                                       Left = PCVar _
                                       Right = Num(Value = tv))
                    FalseTarget = PCVar _) ->
          let lastAddr = (srcBBL :> ILowUIRBasicBlock).LastInstruction.Address
          let tpp = maskedPPoint ctx (lastAddr + tv.ToUInt64())
          let fPPoint = maskedPPoint ctx lastAddr
          let fVertex = getVertex ctx cfgRec fPPoint
          connectEdgeIfValid ctx cfgRec queue srcVertex InterCJmpTrueEdge tpp
          connectEdge ctx cfgRec srcVertex fVertex InterCJmpFalseEdge
        | InterCJmp(TrueTarget = PCVar _
                    FalseTarget = BinOp(Op = BinOpType.ADD
                                        Left = PCVar _
                                        Right = Num(Value = fv))) ->
          let lastAddr = (srcBBL :> ILowUIRBasicBlock).LastInstruction.Address
          let tpp = maskedPPoint ctx lastAddr
          let fpp = maskedPPoint ctx (lastAddr + fv.ToUInt64())
          let tVertex = getVertex ctx cfgRec tpp
          connectEdge ctx cfgRec srcVertex tVertex InterCJmpTrueEdge
          result <- connectFalse srcVertex fpp
        | InterCJmp(TrueTarget = Num(Value = tv)
                    FalseTarget = Num(Value = fv)) ->
          let tpp = maskedPPoint ctx (tv.ToUInt64())
          let fpp = maskedPPoint ctx (fv.ToUInt64())
          result <- connectTrue srcVertex tpp
          let falseResult = connectFalse srcVertex fpp
          if result = MoveOn then result <- falseResult else ()
        | InterJmp(Kind = SameModeJump ctx)
          when srcData.LastInstruction.IsRET ->
          ()
        | InterJmp(Target = e; Kind = InterJmpKind.Base)
        | InterJmp(Target = e; Kind = SameModeJump ctx) -> (* Indirect jmp *)
          let resolved =
            tryHandleRelocationBackedCall ctx cfgRec rules srcVertex true e
          match resolved with
          | Some r ->
            result <- r
          | None ->
            match rules.TryResolveIndirectJump(ctx, srcVertex) with
            | Some target ->
              result <- jumpToResolved srcVertex target
            | None ->
              cfgRec.AnalyzeIndirectJump(ctx, srcVertex)
              |> Option.iter (fun r -> result <- r)
        | InterJmp(Target = e; Kind = InterJmpKind.IsCall)
        | InterJmp(Target = e; Kind = ModeSwitchingCall _) -> (* Ind call *)
          let callsiteAddr = srcData.LastInstruction.Address
          let callsite = LeafCallSite callsiteAddr
          match tryResolveIndirectCall ctx cfgRec rules srcVertex e with
          | Some r ->
            result <- r
          | None ->
            addCallerVertex ctx callsite srcVertex
            actionQueue.Push(MakeIndCall(callsite))
        | InterCJmp _ -> (* Indirect cond jumps *)
          cfgRec.AnalyzeIndirectCondJump(ctx, srcVertex)
          |> Option.iter (fun r -> result <- r)
        | SideEffect(Effect = Interrupt 0x80) | SideEffect(Effect = SysCall) ->
          let callsiteAddr = srcData.LastInstruction.Address
          let callsite = LeafCallSite callsiteAddr
          let isExit = syscallAnalysis.IsExit(ctx, srcVertex)
          ctx.IntraCallTable.AddSystemCall(callsite, isExit)
          addCallerVertex ctx callsite srcVertex
          actionQueue.Push(MakeSyscall(callsite, isExit))
        | Jmp _
        | CJmp _
        | InterJmp _
        | InterCJmp _
        | SideEffect(Effect = UndefinedInstruction)
        | SideEffect(Effect = Exception _)
        | SideEffect(Effect = Terminate)
        | SideEffect(Effect = Breakpoint) ->
          ()
#if DEBUG
        | ISMark _ | LMark _ ->
          Terminator.impossible ()
#endif
        | _ ->
          makeIntraFallThroughEdge ctx cfgRec queue srcVertex
    done
    result

  let getFunctionSummary ctx
                         (summarizer: IFunctionSummarizable<_, _>)
                         callIns
                         calleeAddr
                         calleeInfo =
    let ch = (ctx: CFGBuildingContext<_, _>).ManagerChannel
    match ch.GetCalleeStatus calleeAddr with
    | Built _
    | Building ->
      Ok <| summarizer.Summarize(ctx, calleeAddr, calleeInfo, callIns)
    | Failed ->
      Error ErrorCase.FailedToRecoverCFG

  /// Computes how far the stack pointer moves between a call site and the
  /// landing pad it unwinds to. The two canonical frame addresses tell us how
  /// deep each point is in the frame; on top of that difference the return
  /// address pushed by the call is also popped. Falls back to unwinding just
  /// the return address when the CFAs are not both stack-pointer-relative.
  let getExceptionUnwindingAmount (hdl: BinHandle) callsiteAddr lpAddr =
    let wordSize = hdl.ISA.WordSize |> WordSize.toByteWidth
    match hdl.File with
    | :? BinFile.ELFBinFile as elf ->
      let csCFA = elf.TryFindCFARegOffset callsiteAddr
      let lpCFA = elf.TryFindCFARegOffset lpAddr
      match csCFA, lpCFA with
      | Some(rid1, off1), Some(rid2, off2) when
          hdl.RegisterFactory.IsStackPointer rid1
          && hdl.RegisterFactory.IsStackPointer rid2 ->
        off1 - off2 + wordSize
      | _ ->
        wordSize
    | _ ->
      wordSize

  /// The exception abstractions made so far, by the stack pointer that each
  /// moves and how far, as the calls of a big C++ binary that may raise an
  /// exception move it by hardly a dozen amounts.
  let private exceptionAbstractions =
    ConcurrentDictionary<struct (LowUIR.Expr * int), FunctionSummary<_>>()

  /// Returns the exception abstraction for the given call site and landing pad.
  /// Without calculating CFA, we can compute how much stack pointer is adjusted
  /// before entering the landing pad, as we introduce this abstraction only
  /// after a function call and thus we can simply unwind the stack by the size
  /// of a single element for the return address pushed by the call instruction.
  let getExceptionAbstraction (hdl: BinHandle) callsiteAddr lpAddr =
    let rid = hdl.RegisterFactory.StackPointer.Value
    let rname = hdl.RegisterFactory.GetRegisterName rid
    let rt = hdl.RegisterFactory.GetRegType rid
    let sp = LowUIR.AST.var rt rid rname
    let unwinding = getExceptionUnwindingAmount hdl callsiteAddr lpAddr
    let make () =
      let unwindingAmount = BitVector(unwinding, rt) |> LowUIR.AST.num
      let src = LowUIR.AST.binop BinOpType.ADD sp unwindingAmount
      let rundown = [| LowUIR.AST.assign sp src |]
      FunctionSummary(0UL, 0, rundown, false, NotNoRet)
    match exceptionAbstractions.TryGetValue(struct (sp, unwinding)) with
    | true, abs ->
      abs
    | false, _ ->
      exceptionAbstractions.GetOrAdd(struct (sp, unwinding), make ())

  let connectAbsVertex ctx cfgRec caller calleeAddr isTail abs =
    let callerBBL = (caller: IVertex<LowUIRBasicBlock>).VData.Internals
    let callIns = callerBBL.LastInstruction
    let callTable = (ctx: CFGBuildingContext<_, _>).IntraCallTable
    let callsite = callTable.ShareCallSite(LeafCallSite callIns.Address)
    let callee = getAbsVertex ctx cfgRec callsite (Some calleeAddr) abs
    let edgeKind = if isTail then TailCallEdge else CallEdge
    connectEdge ctx cfgRec caller callee edgeKind
    callee, ReturnAddress.ofCall callIns

  let connectRet ctx cfgRec (callee, fallthroughAddr) =
    if runsOutOfPart ctx (fallthroughAddr - 1UL) fallthroughAddr then ()
    else scanBBLsAndConnect ctx cfgRec callee fallthroughAddr RetEdge |> ignore
    (* Depending on the correctness of the noret analysis, there can always be
       an invalid returning edge. In such cases, we won't connect the edge, but
       we don't have to signal an error here. The rest of the process should
       keep going. *)
    Ok()

  /// Finds where the runtime goes as the call at the given address raises an
  /// exception, each with the kind of edge to it: the landing pad that the
  /// exception table of the binary names, or the code that the rules find.
  let private findExceptionTargets ctx rules callsiteAddr =
    let exnInfo = (ctx: CFGBuildingContext<_, _>).ExnInfo
    match exnInfo.TryFindExceptionTarget callsiteAddr with
    | Some landingPad ->
      [| landingPad, ExceptionFallThroughEdge |]
    | None ->
      (rules: ICFGRecoveryRules<_, _>).FindExceptionHandlers(ctx, callsiteAddr)

  /// Connects the call at the given address to an abstract vertex that unwinds
  /// it, as far as the first of the given targets tells, and the vertex to
  /// each of the targets by the kind of edge that comes with it.
  let private connectExnTargets ctx cfgRec callsiteAddr targets =
    let hdl = (ctx: CFGBuildingContext<_, _>).BinHandle
    let callsite = LeafCallSite callsiteAddr
    let lpAddr = fst (Array.head targets)
    let abs = getExceptionAbstraction hdl callsiteAddr lpAddr
    let absV = getAbsVertex ctx cfgRec callsite None abs
    (* Necessary to lookup the caller again as bbls could be divided *)
    for caller in ctx.CallerVertices[callsite] do
      connectEdge ctx cfgRec caller absV ExceptionFallThroughEdge
    targets
    |> Array.fold (fun res (addr, kind) ->
      res |> Result.bind (fun _ ->
        scanBBLsAndConnect ctx cfgRec absV addr kind)) (Ok())

  let connectExnEdge ctx cfgRec rules callsiteAddr =
    match findExceptionTargets ctx rules callsiteAddr with
    | [||] -> Ok()
    | targets -> connectExnTargets ctx cfgRec callsiteAddr targets

  let connectCallWithFT ctx
                        (cfgRec: ICFGRecovery<_, _>)
                        rules
                        caller
                        calleeAddr
                        calleeInfo =
    let lastIns =
      (caller: IVertex<LowUIRBasicBlock>).VData.Internals.LastInstruction
    getFunctionSummary ctx cfgRec.Summarizer lastIns calleeAddr calleeInfo
    |> Result.map (connectAbsVertex ctx cfgRec caller calleeAddr false)
    |> Result.bind (connectRet ctx cfgRec)
    |> Result.bind (fun _ -> connectExnEdge ctx cfgRec rules lastIns.Address)
    |> toCFGResult

  let connectCallWithoutFT ctx
                           (cfgRec: ICFGRecovery<_, _>)
                           rules
                           caller
                           calleeAddr
                           calleeInfo =
    let lastIns =
      (caller: IVertex<LowUIRBasicBlock>).VData.Internals.LastInstruction
    getFunctionSummary ctx cfgRec.Summarizer lastIns calleeAddr calleeInfo
    |> Result.map (connectAbsVertex ctx cfgRec caller calleeAddr false)
    |> Result.bind (fun _ -> connectExnEdge ctx cfgRec rules lastIns.Address)
    |> toCFGResult

  let connectCallEdge ctx
                      (cfgRec: ICFGRecovery<_, _>)
                      (rules: ICFGRecoveryRules<_, _>)
                      callsiteAddr
                      callee
                      calleeInfo
                      isTailCall =
    let caller = getCallerVertex ctx callsiteAddr
    if isTailCall then
      let lastIns = caller.VData.Internals.LastInstruction
      getFunctionSummary ctx cfgRec.Summarizer lastIns callee calleeInfo
      |> Result.map (connectAbsVertex ctx cfgRec caller callee true)
      |> toCFGResult
    elif ctx.FunctionAddress = callee then
      (* recursion = 100% returns (not no-ret) *)
      let lastIns = caller.VData.Internals.LastInstruction
      (* TODO: its unwinding bytes cannot be decided at this moment. *)
      let selfInfo =
        { Status = NotNoRet
          Unwinding = 0
          Clobbered = ClobberedRegisters.ofCallingConvention ctx.BinHandle
          ExitDefs = [||]
          IsExternal = false
          PointerWrites = UnknownPointerWrites }
      cfgRec.Summarizer.Summarize(ctx, callee, selfInfo, lastIns)
      |> connectAbsVertex ctx cfgRec caller callee false
      |> connectRet ctx cfgRec
      |> Result.bind (fun _ -> connectExnEdge ctx cfgRec rules lastIns.Address)
      |> toCFGResult
    elif rules.RefutesReturn(ctx, caller) then
      connectCallWithoutFT ctx cfgRec rules caller callee calleeInfo
    else
      match calleeInfo.Status with
      | NoRet ->
        connectCallWithoutFT ctx cfgRec rules caller callee calleeInfo
      | NotNoRet ->
        connectCallWithFT ctx cfgRec rules caller callee calleeInfo
      | ConditionalNoRet tests ->
        let hdl, g = ctx.BinHandle, ctx.CFG
        let blocks (loc, cond) =
          CondAwareNoretAnalysis.neverReturns hdl g caller loc cond
        if List.exists blocks tests then
          connectCallWithoutFT ctx cfgRec rules caller callee calleeInfo
        else
          connectCallWithFT ctx cfgRec rules caller callee calleeInfo
      | UnknownNoRet ->
        Terminator.impossible ()

  /// Checks if the call that the abstract vertex at the given program point
  /// stands for has been judged never to return from its conditionally
  /// non-returning callee, and yet the given caller may now pass the callee
  /// an argument that lets it return.
  let mayReturnAfterAll (ctx: CFGBuildingContext<_, _>) caller absPp =
    match ctx.Vertices.TryGetValue absPp with
    | true, absV ->
      match absV.VData.Internals.AbstractContent.ReturningStatus with
      | ConditionalNoRet tests ->
        let hdl, g = ctx.BinHandle, ctx.CFG
        g.GetSuccEdges absV |> Array.forall (fun e -> e.Label <> RetEdge)
        && (tests |> List.forall (fun (loc, cond) ->
          not (CondAwareNoretAnalysis.neverReturns hdl g caller loc cond)))
      | _ ->
        false
    | false, _ ->
      false

  /// Judges the call ending the given vertex again once the vertex gains a
  /// predecessor, if the call has been judged never to return because every
  /// predecessor it had passed a conditionally non-returning callee an argument
  /// that keeps the callee from returning. The new predecessor may pass
  /// another, in which case the call gets made again, so that it returns.
  let rejudgeConditionalCall ctx (v: IVertex<LowUIRBasicBlock>) =
    let vData = v.VData.Internals
    if vData.IsAbstract || not vData.LastInstruction.IsCall then
      ()
    else
      let callsite = LeafCallSite vData.LastInstruction.Address
      let callTable = (ctx: CFGBuildingContext<_, _>).IntraCallTable
      match callTable.TryGetCallee callsite with
      | true, RegularCallee callee ->
        let absPp = getCalleePPoint callsite (Some callee)
        if mayReturnAfterAll ctx v absPp then
          match ctx.ManagerChannel.GetCalleeStatus callee with
          | Built info ->
            ctx.ActionQueue.Push(MakeCall(callsite, callee, info))
          | _ ->
            ()
        else
          ()
      | _ ->
        ()

  /// Computes how many bytes the callee of the given indirect call pops on
  /// return, which is a word when the call passes a hidden sret pointer.
  let computeSRetUnwinding ctx (sretAnalysis: ISRetAnalyzable<_, _>) caller =
    if sretAnalysis.IsSRetCall(ctx, caller) then
      WordSize.toByteWidth ctx.BinHandle.ISA.WordSize
    else
      0

  /// Returns the given summary, or a copy of it if it does not say already
  /// that its function has the given non-returning status, which the copy says.
  let withReturningStatus status (abs: FunctionSummary<_>) =
    if abs.ReturningStatus = status then
      abs
    else
      FunctionSummary(abs.EntryPoint,
                      abs.UnwindingBytes,
                      abs.Rundown,
                      abs.IsExternal,
                      status,
                      abs.PointerWrites)

  /// Computes the summary of the callee of the given indirect call, which the
  /// rules decide when they tell, and the sret analysis otherwise.
  let computeIndirectCalleeAbstraction
     ctx
     (rules: ICFGRecoveryRules<_, _>)
     (sretAnalysis: ISRetAnalyzable<_, _>)
     (summarizer: IFunctionSummarizable<_, _>)
     (caller: IVertex<LowUIRBasicBlock>) =
    let hdl = (ctx: CFGBuildingContext<_, _>).BinHandle
    let callIns = caller.VData.Internals.LastInstruction
    let status, unwindingBytes =
      rules.TryJudgeIndirectReturn(ctx, caller)
      |> Option.defaultWith (fun () ->
        NotNoRet, computeSRetUnwinding ctx sretAnalysis caller)
    summarizer.MakeUnknownFunctionSummary(hdl, callIns, unwindingBytes)
    |> withReturningStatus status

  /// Connects the given indirect callee back to the code at retAddr, unless
  /// the callee never returns.
  let connectIndirectRet ctx cfgRec (absV: IVertex<LowUIRBasicBlock>) retAddr =
    match absV.VData.Internals.AbstractContent.ReturningStatus with
    | NoRet -> Ok()
    | _ -> connectRet ctx cfgRec (absV, retAddr)

  /// Returns the address that the given indirect call returns to: the one
  /// that the code left in the link register itself, for a jump that calls a
  /// function, or the one past the call.
  let returnAddressOf (ctx: CFGBuildingContext<_, _>) (callIns: IInstruction) =
    match ctx.JumpReturns.TryGetValue callIns.Address with
    | true, retAddr -> retAddr
    | false, _ -> ReturnAddress.ofCall callIns

  /// Connects every vertex that ends with the indirect call at the call site to
  /// the one callee of the call, whichever instruction set the call goes to.
  let connectIndirectCallEdge ctx sretAnalysis cfgRec rules callsiteAddr =
    let caller = getCallerVertex ctx callsiteAddr
    if ctx.TracksGlobalPointers then
      ctx.NotesToUpdate.IndirectCalls.Add callsiteAddr |> ignore
    else
      ()
    let callIns = caller.VData.Internals.LastInstruction
    let summarizer = (cfgRec: ICFGRecovery<_, _>).Summarizer
    let abs =
      computeIndirectCalleeAbstraction ctx rules sretAnalysis summarizer caller
    let absV = getAbsVertex ctx cfgRec callsiteAddr None abs
    for caller in ctx.CallerVertices[callsiteAddr] do
      connectEdge ctx cfgRec caller absV CallEdge
    connectIndirectRet ctx cfgRec absV (returnAddressOf ctx callIns)
    |> Result.bind (fun _ -> connectExnEdge ctx cfgRec rules callIns.Address)
    |> toCFGResult

  let connectSyscallEdge ctx syscallAnalysis cfgRec callsiteAddr isExit =
    let caller = getCallerVertex ctx callsiteAddr
    (syscallAnalysis: ISyscallAnalyzable).MakeAbstract(ctx, caller, isExit)
    |> connectAbsVertex ctx cfgRec caller 0UL false
    |> fun callee ->
      if not isExit then connectRet ctx cfgRec callee |> ignore else ()
    MoveOn

  let pushJmpTblRecoveryAction ctx queue jmptbl idx targetAddr =
    if idx = 0 then
      (ctx: CFGBuildingContext<_, _>).SetJumpTable jmptbl
    else
      ()
    (queue: CFGActionQueue).Push(StartTblRec(jmptbl, idx, targetAddr))
    queue.Push(EndTblRec(jmptbl, idx))
    MoveOn

  /// Checks if the given tables are one: they start at the same address, with
  /// entries of the same size that count from the same base.
  let isSameTable (jmptbl: JmpTableInfo) (other: JmpTableInfo) =
    jmptbl.TableAddress = other.TableAddress
    && jmptbl.EntrySize = other.EntrySize && jmptbl.JumpBase = other.JumpBase

  /// Checks if the given table starts within the other table at tblAddr, no
  /// later than the end of its entry at idx, while the two tables belong to
  /// different indirect branches. A table that is the other one itself is one
  /// that the two branches share, as the copies of a computed goto do.
  /// Counting from another base, it is the other table read through what its
  /// own branch left in the registers, as when the entry sends the branch into
  /// the middle of the code that dispatches another switch.
  let startsByEntryOf (ctx: CFGBuildingContext<_, _>) jmptbl (tblAddr, idx) =
    match ctx.JumpTables.TryGetValue tblAddr with
    | true, other when other.InsAddr <> (jmptbl: JmpTableInfo).InsAddr ->
      let entryEnd = tblAddr + uint64 ((idx + 1) * other.EntrySize)
      tblAddr <= jmptbl.TableAddress && jmptbl.TableAddress < entryEnd
      && not (isSameTable jmptbl other)
    | _ ->
      false

  /// Checks if the entry at idx of the given table leads into the given
  /// vertex, at its start or past it.
  let leadsInto (ctx: CFGBuildingContext<_, _>) v jmptbl idx =
    let range = (v: IVertex<LowUIRBasicBlock>).VData.Internals.Range
    match JmpTableInfo.tryReadTarget ctx.BinHandle jmptbl idx with
    | Some target -> range.IsIncluding target
    | None -> false

  /// Checks if the indirect branch of the given table, which ends the given
  /// vertex, reads again the entry at idx of the other table at tblAddr, which
  /// leads into the vertex: the branch reads the other table itself with the
  /// index of the other branch, which still selects that entry, so through it
  /// the branch only jumps back into its own vertex. No case starts there, as
  /// when the entry, read past the end of its table, sends its branch into the
  /// middle of the code that dispatches another switch, where the registers
  /// still hold what that branch read.
  let rereadsEntry ctx analysis v jmptbl (tblAddr, idx) =
    match (ctx: CFGBuildingContext<_, _>).JumpTables.TryGetValue tblAddr with
    | true, other when other.InsAddr <> (jmptbl: JmpTableInfo).InsAddr ->
      isSameTable jmptbl other && leadsInto ctx v other idx
      && (analysis: IJmpTableAnalyzable<_, _>).SharesIndex(ctx, jmptbl, other)
    | _ ->
      false

  /// Finds the entry of another table through which the indirect branch of the
  /// given table was first reached, if the given table starts within that table
  /// no later than the end of the entry, or if the branch reads the entry
  /// again. Ending that table before the given one would drop the very entry
  /// that led to it, so the entry is what is wrong.
  let tryFindSelfDefeatingEntry ctx analysis jmptbl =
    let insAddr = (jmptbl: JmpTableInfo).InsAddr
    match tryGetCallerVertex ctx (LeafCallSite insAddr) with
    | Some v ->
      v.VData.DominatingJumpTableEntry
      |> Option.filter (fun entry ->
        startsByEntryOf ctx jmptbl entry
        || rereadsEntry ctx analysis v jmptbl entry)
    | None ->
      None

  /// Tells the manager that the given entry is bogus, and reloads the function
  /// if the manager has cut its table short of the entry.
  let blameEntry ctx (tblAddr, idx) =
    let fnAddr = (ctx: CFGBuildingContext<_, _>).FunctionAddress
#if CFGDEBUG
    dbglog ctx.ThreadID "JumpTable"
    <| $"{tblAddr:x}[{idx}] leads to a table within its own"
#endif
    if ctx.JumpTableChannel.NotifyBogusEntry(fnAddr, tblAddr, idx) then
      StopAndReload
    else
      MoveOn (* We ignore this indirect branch. *)

  /// Returns the lowest address that a case of a table of the given context
  /// may send its jump to: the entry of its function, or, for a fragment, the
  /// entry of the closest function below it, as the fragment lies amid the
  /// code of a function that starts anywhere down to there, whose cases lie
  /// below the fragment as well.
  let findTableFloor (ctx: CFGBuildingContext<_, _>) =
    if ctx.IsFragmentUnit then
      ctx.ManagerChannel.GetPreviousFunctionAddress ctx.FunctionAddress
      |> Option.defaultValue 0UL
    else
      ctx.FunctionAddress

  /// Checks if the entry at the given index of the given table sends the jump
  /// below the range of the function of the given context, to code that no
  /// fragment of the function holds and where no function that the recovery
  /// knows of starts: a function is one contiguous piece of code, so the entry
  /// is no case of the table. A fragment goes on below its entry as far as
  /// findTableFloor tells. The function may branch to the code there itself,
  /// as the range check of a switch goes to its default, which GCC splits off
  /// the function if it is cold, along with the values that have no case. A
  /// table of handlers, which the code jumps through as it calls one as its
  /// tail, sends the jump to other functions, and a hole or an empty entry
  /// holds no case.
  let leadsBelowRangeAt ctx (rules: ICFGRecoveryRules<_, _>) jmptbl idx =
    let hdl = (ctx: CFGBuildingContext<_, _>).BinHandle
    match JmpTableInfo.tryReadTarget hdl jmptbl idx with
    | Some target when target < findTableFloor ctx ->
      not (staysInFragment ctx jmptbl.InsAddr target)
      && not (ctx.EntersFragmentAt target)
      && not (isFuncEntryPoint ctx target)
      && not (rules.IsJumpTableHole(ctx, target))
      && not (rules.IsEmptyJumpTableEntry(ctx, jmptbl, target))
    | _ ->
      false

  /// Checks if the entry at the given index of the given table, past the
  /// first one, sends the jump below the function, as leadsBelowRangeAt
  /// tells, so that the table ends before it. The first entry starts the table
  /// all the same, as a table whose address has its first cases folded in
  /// starts amid the table of another function, which the recovery then cuts
  /// short, unless the rules of the architecture end the table there.
  let leadsBelowRange ctx rules (jmptbl: JmpTableInfo) idx =
    idx > 0 && leadsBelowRangeAt ctx rules jmptbl idx

  /// Reads the target of the entry at the given index of the given table,
  /// unless the entry sends the jump below the function, as leadsBelowRange
  /// tells, or the rules of the architecture end the table before it.
  let tryReadTableTarget ctx (rules: ICFGRecoveryRules<_, _>) jmptbl idx =
    if leadsBelowRange ctx rules jmptbl idx
       || rules.EndsJumpTableBefore(ctx, jmptbl, idx) then None
    else JmpTableInfo.tryReadTarget ctx.BinHandle jmptbl idx

  /// Reads the target of the first entry of the given table, from the given
  /// index on, that the rules of the architecture take for no empty one, as
  /// the table goes on past its empty entries only to such an entry.
  let rec tryReadFilledTarget ctx (rules: ICFGRecoveryRules<_, _>) jmptbl idx =
    match tryReadTableTarget ctx rules jmptbl idx with
    | Some target when rules.IsEmptyJumpTableEntry(ctx, jmptbl, target) ->
      tryReadFilledTarget ctx rules jmptbl (idx + 1)
    | target ->
      target

  /// Starts recovering the given table from its first entry, unless the slot
  /// of that entry holds none, or the rules of the architecture end the table
  /// before it, in which case no table starts there.
  let startJmpTblRecovery ctx rules queue jmptbl =
    match tryReadTableTarget ctx rules jmptbl 0 with
    | Some targetAddr ->
      pushJmpTblRecoveryAction ctx queue jmptbl 0 targetAddr
    | None ->
      let fnAddr, tblAddr = ctx.FunctionAddress, jmptbl.TableAddress
      ctx.JumpTableChannel.CancelRecovery(fnAddr, jmptbl.InsAddr, tblAddr)
      MoveOn (* We ignore this indirect branch. *)

  /// Checks if the function of the given context, which the given address
  /// bounds, may have a case of the given table at the given target: the target
  /// lies within its range, or right past it, as a hole of the table does, or
  /// in a fragment that the function goes on into.
  let mayHoldCase ctx next (jmptbl: JmpTableInfo) target =
    findTableFloor ctx < target && Option.forall (fun n -> target <= n) next
    || (ctx: CFGBuildingContext<_, _>).EntersFragmentAt target
    || staysInFragment ctx jmptbl.InsAddr target

  /// Checks if the function of the given context, which the given address
  /// bounds, may have a case of the given table, as mayHoldCase tells, at the
  /// first entry from the given index on that is not empty.
  let mayGoOnToCase ctx rules next jmptbl idx =
    tryReadFilledTarget ctx rules jmptbl idx
    |> Option.exists (mayHoldCase ctx next jmptbl)

  /// Checks if the given target of the given table is a case that the table of
  /// the function of the given context may start with: it lies in code within
  /// the range of the function, past its entry, which a table of functions may
  /// hold, and is no empty entry.
  let isFirstCase ctx (rules: ICFGRecoveryRules<_, _>) jmptbl target =
    target <> (ctx: CFGBuildingContext<_, _>).FunctionAddress
    && isWithinRange ctx target
    && isExecutableAddr ctx target
    && not (rules.IsEmptyJumpTableEntry(ctx, jmptbl, target))

  /// Checks if the given target of the given table lies out of the range of
  /// the function of the given context, yet in code that may be of the
  /// function: in a fragment that the function goes on into, in the part split
  /// off it, in the part that the jump of the table lies in itself, or, if the
  /// function is a fragment, in the code below it, as far as findTableFloor
  /// tells.
  let isInOwnFragment (ctx: CFGBuildingContext<_, _>) jmptbl target =
    let insAddr = (jmptbl: JmpTableInfo).InsAddr
    ctx.EntersFragmentAt target
    || (findTableFloor ctx < target && target < ctx.FunctionAddress)
    || match ctx.BinHandle.File with
       | :? ELFBinFile as elf ->
         elf.IsWithinSplitOffPart(insAddr, target)
         || elf.MayBeWithinFragmentOf(insAddr, target)
         || (not (isWithinRange ctx insAddr)
             && Option.exists (fun (r: AddrRange) -> r.IsIncluding target)
                              (elf.TryFindFDERange insAddr))
       | _ ->
         false

  /// Checks if the given target of the given table, which is no case of the
  /// function of the given context, is a case of another: no function starts
  /// there, as those of a table of handlers do, nor is it a hole or an empty
  /// entry.
  let isOthersCase ctx (rules: ICFGRecoveryRules<_, _>) jmptbl target =
    not (isFuncEntryPoint ctx target)
    && not (rules.IsJumpTableHole(ctx, target))
    && not (rules.IsEmptyJumpTableEntry(ctx, jmptbl, target))

  /// Counts the entries that the given table may have at most before its first
  /// case: those that its range check admits, if it has one, or those that fit
  /// in the rest of its section.
  let countSkippable (ctx: CFGBuildingContext<_, _>) (jmptbl: JmpTableInfo) =
    let tblAddr = jmptbl.TableAddress
    match jmptbl.AdmittedEntryCount with
    | Some admitted ->
      admitted
    | None ->
      match BinFileOps.tryFindSectionByAddr ctx.BinHandle.File tblAddr with
      | Ok sec -> int (sec.Address + sec.Size - tblAddr) / jmptbl.EntrySize
      | Error _ -> System.Int32.MaxValue

  /// Checks if the jump of the given table is one of a switch for sure, even
  /// if the address of the table holds what is no code, so that the table must
  /// start past there. It is if the entries count from a base apart from the
  /// table. Entries that are addresses of their own may be those of a table of
  /// functions, which may hold null as well, unless the function of the given
  /// context still holds its frame as it jumps, which it frees before it calls
  /// another as its tail. Entries that count from the table itself leave
  /// nothing to tell that its address is right: an entry read past the end of
  /// another table may lead amid an instruction, where the bytes read as code
  /// that changes the address, which then tells of no folded index.
  let switchesForSure ctx (jmptbl: JmpTableInfo) =
    if jmptbl.JumpBase = 0UL then
      tryGetCallerVertex ctx (LeafCallSite jmptbl.InsAddr)
      |> Option.exists (TailCallEvidence.holdsFrame ctx)
    else
      jmptbl.JumpBase <> jmptbl.TableAddress

  /// Finds the first entry of the given table that is a case of the function of
  /// the given context, as isFirstCase tells, skipping those that lead
  /// elsewhere. This returns its index, along with whether the entries skipped
  /// hold what no table of the function does: a case of another function, and
  /// what is no code at all, as other data than a table. The latter is skipped
  /// only if the jump shows that it switches, as switchesForSure tells.
  let tryFindFirstCase ctx rules (jmptbl: JmpTableInfo) =
    let hdl = (ctx: CFGBuildingContext<_, _>).BinHandle
    let limit = countSkippable ctx jmptbl
    let isSwitch = lazy switchesForSure ctx jmptbl
    let rec skip hasCase hasData idx =
      match JmpTableInfo.tryReadTarget hdl jmptbl idx with
      | _ when idx >= limit ->
        None
      | Some target when isFirstCase ctx rules jmptbl target ->
        Some(idx, hasCase, hasData)
      | Some target when not (isExecutableAddr ctx target) ->
        if isSwitch.Value then skip hasCase true (idx + 1) else None
      | Some target when not (isInOwnFragment ctx jmptbl target) ->
        let hasCase = hasCase || isOthersCase ctx rules jmptbl target
        skip hasCase hasData (idx + 1)
      | _ ->
        None
    skip false false 0

  /// Starts the given table at the entry of the given index, as what lies there
  /// and before tells. The range check, if any, does not tell where the table
  /// ends then, as the compiler has left out the half of it that is of no use,
  /// and may know more of the other half, too.
  let inferStart idx (jmptbl: JmpTableInfo) =
    { JmpTableInfo.startPast idx jmptbl with
        GuardBoundedEntryCount = None
        IsStartInferred = true }

  /// Moves the start of the given table to its first entry that leads into the
  /// function of the given context, if those before it all lead elsewhere, as
  /// cases of other functions and other data do. The compiler checks no range
  /// if it knows which values the index takes, and folds the smallest one into
  /// the address of the table, which then lies amid what the compiler laid out
  /// before the table: the tables of the functions before, and their data. It
  /// may still check that the index is not too large, so a check that lets the
  /// index select other data than a table tells as little of the start.
  let skipOthersCases ctx rules (jmptbl: JmpTableInfo) =
    match tryFindFirstCase ctx rules jmptbl with
    | Some(idx, hasCase, hasData)
      when hasData || (hasCase && jmptbl.AdmittedEntryCount.IsNone) ->
      inferStart idx jmptbl
    | _ ->
      jmptbl

  /// Counts the entries that the given table keeps from other tables: those
  /// that its range check admits, up to one that leads out of the function,
  /// where the recovery ends the table. The check may admit many more, as when
  /// the compiler knows that the index takes none of the values past there. If
  /// even the first entry leads out, as in a table of functions, the entries
  /// tell nothing.
  let countHeldEntries ctx rules (jmptbl: JmpTableInfo) =
    let fnAddr = (ctx: CFGBuildingContext<_, _>).FunctionAddress
    let next = ctx.ManagerChannel.GetNextFunctionAddress fnAddr
    let leadsToCase = mayGoOnToCase ctx rules next jmptbl
    let rec count admitted idx =
      if idx = admitted || not (leadsToCase idx) then idx
      else count admitted (idx + 1)
    match jmptbl.GuardBoundedEntryCount with
    | Some admitted when leadsToCase 0 -> Some(count admitted 1)
    | admitted -> admitted

  /// Moves the start of the given table to the given address, where the table
  /// of a lower jump of the function ends, if the entry there leads into the
  /// function. GCC lays out the tables of a function in the order of their
  /// jumps, each right past the one before it.
  let tryStartAt ctx rules (jmptbl: JmpTableInfo) tableEnd =
    let skipped = int (tableEnd - jmptbl.TableAddress)
    let idx = skipped / jmptbl.EntrySize
    let hdl = (ctx: CFGBuildingContext<_, _>).BinHandle
    match JmpTableInfo.tryReadTarget hdl jmptbl idx with
    | Some target when skipped % jmptbl.EntrySize = 0
                       && isFirstCase ctx rules jmptbl target ->
      Some(inferStart idx jmptbl)
    | _ ->
      None

  /// Notifies the manager of the given jump table, and follows its decision.
  /// When the table starts within the entries of another, its code may have
  /// folded the smallest index into its address, so it may start right after
  /// those entries instead. We move it there once, if the conditional jumps on
  /// every path to its indirect branch say so, or if a lower jump of the
  /// function holds those entries, as tryStartAt tells, and ignore the branch
  /// if not.
  let rec notifyRecovery ctx rules jmptblAnalysis queue jmptbl canMove =
    let fnAddr = (ctx: CFGBuildingContext<_, _>).FunctionAddress
    match ctx.JumpTableChannel.NotifyRecovery(fnAddr, jmptbl) with
    | GoRecovery ->
      startJmpTblRecovery ctx rules queue jmptbl
    | StopRecoveryButReload ->
      StopAndReload
    | StopRecoveryAndContinue ->
      MoveOn
    | StartUnknown ->
      pushAction ctx <| RetryIndEdges(jmptbl.InsAddr, ctx.CFG.EdgeCount)
      MoveOn (* We ignore this indirect branch for now. *)
    | Overlapping(tableEnd, isHeldByLowerJump) when canMove ->
      let analysis: IJmpTableAnalyzable<_, _> = jmptblAnalysis
      if analysis.ConfirmStart(ctx, jmptbl, tableEnd) then
#if CFGDEBUG
        dbglog ctx.ThreadID "JumpTable"
        <| $"{jmptbl.InsAddr:x}: moved to [{tableEnd:x}]"
#endif
        let jmptbl = { jmptbl with TableAddress = tableEnd }
        notifyRecovery ctx rules jmptblAnalysis queue jmptbl false
      elif isHeldByLowerJump then
        match tryStartAt ctx rules jmptbl tableEnd with
        | Some moved ->
          notifyRecovery ctx rules jmptblAnalysis queue moved true
        | None ->
          MoveOn (* We ignore this indirect branch. *)
      else
        MoveOn (* We ignore this indirect branch. *)
    | Overlapping _ ->
      MoveOn

  /// Checks if the function of the given context has taken up the given table
  /// of its indirect branch in this build already. The branch is analyzed
  /// again whenever a vertex that ends with it is reached, as one is past a
  /// division, which moves the edges of the table along, or for a block that
  /// the recovery reads from within an instruction and that ends with the
  /// same branch, which may read the table another way. The manager keeps one
  /// note of a table, which the recovery of another reading would cancel
  /// under the first, so a build recovers a table once.
  let isTakenUp (ctx: CFGBuildingContext<_, _>) (jmptbl: JmpTableInfo) =
    match ctx.JumpTables.TryGetValue jmptbl.TableAddress with
    | true, known -> known.InsAddr = jmptbl.InsAddr
    | false, _ -> false

  /// Recovers the jump table that the indirect branch at the given address
  /// jumps through, unless the function has taken it up already. A branch
  /// whose analysis fails is read again once nothing else is left to do, as
  /// the data flow of the CFG built so far may lack the paths that give its
  /// index its values, such as those past a call that the function waits to
  /// learn returns.
  let recoverJumpTable ctx rules jmptblAnalysis queue insAddr =
    let analysis: IJmpTableAnalyzable<_, _> = jmptblAnalysis
    let identified = analysis.Identify(ctx, insAddr)
    match Result.map (skipOthersCases ctx rules) identified with
    | Ok(jmptbl) when isTakenUp ctx jmptbl ->
      MoveOn
    | Ok(jmptbl) ->
#if CFGDEBUG
      dbglog ctx.ThreadID "JumpTable"
      <| $"{insAddr:x}: [{jmptbl.TableAddress:x}] w/ base {jmptbl.JumpBase:x}"
#endif
      match tryFindSelfDefeatingEntry ctx analysis jmptbl with
      | Some entry ->
        blameEntry ctx entry
      | None ->
        let held = countHeldEntries ctx rules jmptbl
        let jmptbl = { jmptbl with GuardBoundedEntryCount = held }
        notifyRecovery ctx rules jmptblAnalysis queue jmptbl true
    | Error _ ->
#if CFGDEBUG
      dbglog ctx.ThreadID "JumpTable" $"{insAddr:x} unknown pattern"
#endif
      pushAction ctx <| RetryIndEdges(insAddr, ctx.CFG.EdgeCount)
      MoveOn (* We ignore this indirect branch for now. *)

  /// Calls the function that the indirect jump at insAddr goes to, as a call
  /// that returns to retAddr, where the code left the link itself.
  let callThroughJump (ctx: CFGBuildingContext<_, _>) insAddr retAddr =
    ctx.NotesToUpdate.JumpReturns[insAddr] <- retAddr
    pushAction ctx <| MakeIndCall(LeafCallSite insAddr)
    MoveOn

  /// Recovers the indirect branch at the given address, unless it returns to
  /// the caller through the link that the caller left, which leads nowhere
  /// within the function, or it lies past where the next function starts for
  /// the first time, or it calls a function, returning where the code left
  /// the link itself. The function took in the code of a branch past where
  /// the next function starts before that function was known, so it builds
  /// again without the code, and leaves the table of the branch to the
  /// function that the branch lies in: a rollback of its first entry here
  /// would mark it as a phantom for every function.
  let recoverIndirectBranches ctx rules jmptblAnalysis queue insAddr =
    let rules: ICFGRecoveryRules<_, _> = rules
    match tryGetCallerVertex ctx (LeafCallSite insAddr) with
    | Some v when rules.ReturnsThroughLink(ctx, v) ->
      ctx.NotesToUpdate.LinkReturns.Add insAddr |> ignore
      MoveOn
    | _ when not (isWithinFunction ctx ctx.FunctionAddress insAddr)
             && ctx.NotesToUpdate.BranchesPastBoundary.Add insAddr ->
      StopAndReload
    | Some v ->
      match rules.TryFindReturnOfJump(ctx, v) with
      | Some retAddr -> callThroughJump ctx insAddr retAddr
      | None -> recoverJumpTable ctx rules jmptblAnalysis queue insAddr
    | None ->
      recoverJumpTable ctx rules jmptblAnalysis queue insAddr

  /// Recovers the indirect branch at the given address again if the CFG has
  /// gained edges since its analysis failed with the given number of them.
  let retryIndirectBranches ctx rules jmptblAnalysis queue insAddr numEdges =
    if (ctx: CFGBuildingContext<_, _>).CFG.EdgeCount > numEdges then
      recoverIndirectBranches ctx rules jmptblAnalysis queue insAddr
    else
      MoveOn

  let isFailedBuilding (ctx: CFGBuildingContext<'FnCtx, 'GlCtx>) calleeAddr =
    match ctx.ManagerChannel.GetCalleeStatus calleeAddr with
    | Failed -> true
    | _ -> false

  let popOffJmpTblRecoveryAction (ctx: CFGBuildingContext<_, _>) =
    match ctx.ActionQueue.Pop() with
    | EndTblRec _ -> ()
    | _ -> assert false

  /// Checks if the given target is the base of the given table and lies within
  /// the block ending with its indirect jump, after the start of the block and
  /// before the jump, as the ADR of clang names itself the base. No case starts
  /// in the middle of the code that dispatches the switch, since the jump would
  /// only run that code again, so an entry past the first that sends the jump
  /// there lies past the table.
  let isOwnDispatchBase (srcVertex: IVertex<LowUIRBasicBlock>) jmptbl dstAddr =
    let blkAddr = srcVertex.VData.Internals.BlockAddress
    dstAddr = (jmptbl: JmpTableInfo).JumpBase
    && blkAddr < dstAddr && dstAddr < jmptbl.InsAddr

  /// Ends the given table right before the entry at the given index, which
  /// lies past the table, and moves on without recovering the entry.
  let endTableBefore ctx (jmptbl: JmpTableInfo) idx =
    let fnAddr = (ctx: CFGBuildingContext<_, _>).FunctionAddress
    let tblAddr = jmptbl.TableAddress
    let success = ctx.JumpTableChannel.NotifyBogusEntry(fnAddr, tblAddr, idx)
    assert success
    popOffJmpTblRecoveryAction ctx
    ctx.LeaveJumpTableEntry()
    MoveOn

  let rec isNopRunTo (instrs: IInstruction list) addr endAddr =
    if addr = endAddr then
      true
    else
      match instrs with
      | ins :: rest when ins.IsNop ->
        isNopRunTo rest (addr + uint64 ins.Length) endAddr
      | _ ->
        false

  /// Checks if the given jump table target is a dummy entry, which points to
  /// the padding between the current function and the next one, or to the
  /// next one itself if no padding lies between them. Compilers fill the
  /// entries of unreachable cases with the end of the function, where such
  /// padding begins.
  let isDummyJumpTarget ctx isDstFuncEntry dstAddr =
    match (ctx: CFGBuildingContext<_, _>).BBLFactory.PeekBBL dstAddr with
    | Ok(ins :: _ as instrs)
    | Error(ins :: _ as instrs) when ins.IsNop || isDstFuncEntry ->
      let fnAddr = ctx.FunctionAddress
      match ctx.ManagerChannel.GetNextFunctionAddress fnAddr with
      | Some nextFnAddr when fnAddr < dstAddr && dstAddr <= nextFnAddr ->
        isNopRunTo instrs dstAddr nextFnAddr
      | _ ->
        false
    | _ ->
      false

  /// Checks if the entries of a jump table that point to the given target are
  /// holes, which add no edge: the target is the padding at the end of the
  /// function, or what the rules of the architecture take for a hole.
  let isHoleTarget ctx rules isDstFuncEntry dstAddr =
    isDummyJumpTarget ctx isDstFuncEntry dstAddr
    || (rules: ICFGRecoveryRules<_, _>).IsJumpTableHole(ctx, dstAddr)

  /// Checks if the entry at the given index of the given table, which holds
  /// the given target, is an empty one that the table goes on past, which its
  /// first entry is only if a case of the function follows.
  let isEmptyEntry ctx (rules: ICFGRecoveryRules<_, _>) jmptbl idx target =
    let startsTable () =
      let fnAddr = (ctx: CFGBuildingContext<_, _>).FunctionAddress
      let next = ctx.ManagerChannel.GetNextFunctionAddress fnAddr
      mayGoOnToCase ctx rules next jmptbl 1
    rules.IsEmptyJumpTableEntry(ctx, jmptbl, target)
    && (idx > 0 || startsTable ())

  /// Checks if the given target lies in the bytes of the given table up to
  /// the entry at the given index, which holds the target. No case starts
  /// there, yet an entry of zero sends the jump to the start of its table,
  /// such as the padding past a table that clang lays among the code of a
  /// Mach-O image on x86, which the table goes on into when read on.
  let pointsIntoOwnTable (jmptbl: JmpTableInfo) idx dstAddr =
    let tblAddr = jmptbl.TableAddress
    let readEnd = tblAddr + uint64 ((idx + 1) * jmptbl.EntrySize)
    tblAddr <= dstAddr && dstAddr < readEnd

  /// Checks if the entry at the given index of the given table, which holds
  /// the given target, lies past the table, which its first entry never does:
  /// the jump goes where no case starts, such as the base that the code
  /// dispatching the switch names, or the table itself.
  let liesPastTable srcVertex jmptbl idx dstAddr =
    idx > 0
    && (isOwnDispatchBase srcVertex jmptbl dstAddr
        || pointsIntoOwnTable jmptbl idx dstAddr)

  /// Connects the jump of the given table to its case at the given target, or
  /// enters a fragment there if the case lies below the fragment of the given
  /// context, as a jump below the fragment does, or if the function enters one
  /// there already.
  let connectCase ctx cfgRec rules srcVertex (jmptbl: JmpTableInfo) dstAddr =
    let fnAddr = (ctx: CFGBuildingContext<_, _>).FunctionAddress
    let leavesFragment = ctx.IsFragmentUnit && dstAddr < fnAddr
    if leavesFragment || ctx.EntersFragmentAt dstAddr then
      let kind = FragmentWayKind.TableCase
      enterFragment ctx cfgRec rules srcVertex kind jmptbl.InsAddr dstAddr
    else
      scanBBLsAndConnect ctx cfgRec srcVertex dstAddr IndirectJmpEdge
      |> toCFGResult

  /// Calls the function at the given target, which a table of functions holds,
  /// as the tail of the function of the given context, by the jump that ends
  /// the given vertex.
  let callTableFunction ctx cfgRec rules srcVertex dstAddr =
    let vData = (srcVertex: IVertex<LowUIRBasicBlock>).VData.Internals
    let callsite = LeafCallSite vData.LastInstruction.Address
    let act = MakeTlCall(callsite, dstAddr, CalleeInfo.Unknown)
    handleCall ctx cfgRec rules srcVertex callsite dstAddr act

  let recoverJumpTableEntry ctx cfgRec rules idx jmptbl dstAddr =
    let callsite = LeafCallSite (jmptbl: JmpTableInfo).InsAddr
    let srcVertex = getCallerVertex ctx callsite
    let fnAddr = (ctx: CFGBuildingContext<_, _>).FunctionAddress
    let isDstFuncEntry = isOtherFunctionEntry ctx dstAddr
    if idx = 0 && isDstFuncEntry then jmptbl.IsFunctionPointerTable <- true
    else ()
    if isEmptyEntry ctx rules jmptbl idx dstAddr then
      (* An empty entry adds no edge, but the entries after it are still part
         of the table, so we move on to the next one. *)
      MoveOn
    elif not (isExecutableAddr ctx dstAddr) then
      match ctx.JumpTableRecoveryStatus with
      | (tblAddr, 0) :: _ ->
        (* The first jump table entry was invalid. For example, the target was
           not executable. In this case, we conclude that the indirect jump is
           not using a jump table, and thus, we simply ignore the indirect
           branch, along with the table we took it for. *)
        let insAddr = (jmptbl: JmpTableInfo).InsAddr
        ctx.JumpTableChannel.CancelRecovery(fnAddr, insAddr, tblAddr)
        ctx.NotesToUpdate.JumpTables.Remove tblAddr |> ignore
        popOffJmpTblRecoveryAction ctx
        ctx.LeaveJumpTableEntry()
        MoveOn
      | _ ->
        FailStop ErrorCase.FailedToRecoverCFG
    elif liesPastTable srcVertex jmptbl idx dstAddr then
      endTableBefore ctx jmptbl idx
    elif jmptbl.IsFunctionPointerTable && dstAddr <> fnAddr then
      if not isDstFuncEntry then (* End of the table. *)
        endTableBefore ctx jmptbl idx
      else
        callTableFunction ctx cfgRec rules srcVertex dstAddr
    elif isHoleTarget ctx rules isDstFuncEntry dstAddr then
      (* A hole in the table: it adds no edge, but the entries after it are
         still part of the table, so we move on to the next one. *)
      MoveOn
    else
      (* A table of functions may hold the function itself, which goes back to
         its own entry then. *)
      connectCase ctx cfgRec rules srcVertex jmptbl dstAddr

  let sendJmpTblRecoverySuccess ctx rules queue jmptbl idx =
    let fnAddr = (ctx: CFGBuildingContext<_, _>).FunctionAddress
    let tblAddr = jmptbl.TableAddress
    let nextTarget = tryReadTableTarget ctx rules jmptbl (idx + 1)
    let filledTarget = tryReadFilledTarget ctx rules jmptbl (idx + 1)
    let isFnPointerTbl = jmptbl.IsFunctionPointerTable
    let ch = ctx.JumpTableChannel
    let isExpanding =
      ch.ReportSuccess(fnAddr, tblAddr, idx, filledTarget, isFnPointerTbl)
    match nextTarget with
    | Some targetAddr when isExpanding ->
      pushJmpTblRecoveryAction ctx queue jmptbl (idx + 1) targetAddr
    | _ ->
#if CFGDEBUG
      dbglog ctx.ThreadID "JumpTable" $"No more to add"
#endif
      MoveOn

  /// Checks if the given abstract vertex says that its callee never returns, or
  /// never does on some argument, when the callee, as it turns out, returns in
  /// more cases than that.
  let underestimatesReturn calleeInfo (absV: IVertex<LowUIRBasicBlock>) =
    match absV.VData.Internals.AbstractContent.ReturningStatus with
    | NoRet ->
      true
    | ConditionalNoRet _ as prev ->
      NoRetGuards.isRelaxation prev calleeInfo.Status
    | _ ->
      false

  let updateCallEdgesForEachCallsite ctx
                                     cfgRec
                                     callsites
                                     calleeAddr
                                     calleeInfo =
    for callsite in callsites do
      let absPp = ProgramPoint(callsite, calleeAddr, 0)
      match (ctx: CFGBuildingContext<_, _>).Vertices.TryGetValue absPp with
      | true, absV when underestimatesReturn calleeInfo absV ->
        let edge = ctx.CFG.GetPredEdges absV |> Array.exactlyOne
        let isTailCall = edge.Label = TailCallEdge
        let action =
          if isTailCall then MakeTlCall(callsite, calleeAddr, calleeInfo)
          else MakeCall(callsite, calleeAddr, calleeInfo)
#if CFGDEBUG
        let fnAddr = ctx.FunctionAddress
        dbglog ctx.ThreadID (nameof UpdateCallEdges)
        <| $"{callsite:x} -> {calleeAddr:x} @ {fnAddr:x}"
#endif
        tryRemoveVertexAt ctx cfgRec absPp |> ignore
        ctx.ActionQueue.Push(action)
      | _ ->
        ()
    MoveOn

  let updateCallEdges ctx cfgRec calleeAddr calleeInfo =
    let callTable = (ctx: CFGBuildingContext<_, _>).IntraCallTable
    match callTable.TryGetCallsites calleeAddr with
    | true, callsites ->
      updateCallEdgesForEachCallsite ctx cfgRec callsites calleeAddr calleeInfo
    | false, _ ->
      Terminator.impossible ()

  let hasReturnNode (ctx: CFGBuildingContext<'FnCtx, 'GlCtx>) =
    LowUIRCFG.findOwnVertices ctx.CFG
    |> Array.exists (fun v ->
      if v.VData.Internals.IsAbstract then
        v.VData.Internals.AbstractContent.ReturningStatus = NotNoRet
      else
        ctx.Returns v.VData.Internals)

  /// Checks if a block of the function runs on into the given entry, where an
  /// instruction of the block past its first one starts.
  let runsIntoEntry (ctx: CFGBuildingContext<_, _>) entry =
    ctx.CFG.Vertices
    |> Array.exists (fun v ->
      let bbl = v.VData.Internals
      not bbl.IsAbstract
      && bbl.Range.Min < entry
      && v.VData.ContainsInstructionAddress entry)

  /// Cuts the block of the function that runs on into the entry of the next
  /// function there, telling whether it did. Such a block, scanned before the
  /// next function came to light, keeps the code past the entry, while the
  /// function ends at the entry and drops what that code jumps to. Built
  /// again, the function calls the next one as its tail where it runs into it.
  /// The function notes the entry, to cut its blocks there whenever it starts
  /// over, and cuts them at each entry once.
  let cutsAtNextEntry (ctx: CFGBuildingContext<_, _>) =
    match ctx.ManagerChannel.GetNextFunctionAddress ctx.FunctionAddress with
    | Some entry when runsIntoEntry ctx entry ->
      Result.isOk (ctx.ScanBBLs [ entry ])
      && ctx.NotesToUpdate.EntriesCutAt.Add entry
    | _ ->
      false

  /// Copies the recovered edges to other indirect branches that use the same
  /// jump table. The table owner performs the actual recovery only once.
  let connectDelayedJumpTableEdges ctx (cfgRec: ICFGRecovery<_, _>) =
    let tryFindIndBranchVertex addr = tryGetCallerVertex ctx (LeafCallSite addr)
    for jmptbl in ctx.JumpTables.Values do
      match jmptbl.WaitingInstructions with
      | [] ->
        ()
      | waitingInstructions ->
        match tryFindIndBranchVertex jmptbl.InsAddr with
        | None ->
          ()
        | Some originalVertex ->
          let recoveredEdges = ctx.CFG.GetSuccEdges originalVertex
          for insAddr in waitingInstructions do
            match tryFindIndBranchVertex insAddr with
            | None ->
              ()
            | Some waitingVertex ->
              for edge in recoveredEdges do
                connectEdge ctx cfgRec waitingVertex edge.Second edge.Label

  /// Runs the analysis that follows the recovery, which judges whether the
  /// function returns, and takes the function for one that never returns,
  /// whatever the analysis finds, when the rules tell so.
  let runPostAnalysis ctx (rules: ICFGRecoveryRules<_, _>) postAnalysis =
    ICFGAnalysis.run { Context = ctx } postAnalysis
    if rules.NeverReturns ctx then ctx.NonReturningStatus <- NoRet else ()

  let finalizeRecovery ctx (cfgRec: ICFGRecovery<_, _>) rules postAnalysis =
    connectDelayedJumpTableEdges ctx cfgRec
    let oldNoRetStatus = ctx.NonReturningStatus
    runPostAnalysis ctx rules postAnalysis
    (* Keep every previously admitted return path. The scheduler can still
       roll back a provisional result before publishing it to callers. *)
    let newNoRetStatus = NoRetGuards.join oldNoRetStatus ctx.NonReturningStatus
    ctx.NonReturningStatus <- newNoRetStatus
    ctx.UnwindingBytes <- cfgRec.Summarizer.ComputeUnwindingAmount ctx
    ctx.ExitDefs <- ExitEvaluation.computeExitDefs ctx
    if oldNoRetStatus <> UnknownNoRet && oldNoRetStatus <> newNoRetStatus then
      MoveOnButReloadCallers oldNoRetStatus
    else
      MoveOn

  /// Finds the blocks of the function that start before the given block and
  /// run into it.
  let findBlocksRunningInto ctx (v: IVertex<LowUIRBasicBlock>) =
    let addr = v.VData.Internals.BlockAddress
    (ctx: CFGBuildingContext<_, _>).CFG.Vertices
    |> Array.filter (fun u ->
      let blk = u.VData.Internals
      not blk.IsAbstract && blk.PPoint.Position = 0
      && blk.Range.Min < addr && addr <= blk.Range.Max)

  /// Returns the later of the two given blocks if entries of one table led to
  /// both, and the first one otherwise.
  let laterEntryBlock v (u: IVertex<LowUIRBasicBlock>) =
    let entryOf (w: IVertex<LowUIRBasicBlock>) =
      w.VData.DominatingJumpTableEntry
    match entryOf v, entryOf u with
    | Some(tblAddr, i), Some(tblAddr', j) when tblAddr = tblAddr' && j > i -> u
    | _ -> v

  /// Picks the block to blame for the overlap at the given one. Of two blocks
  /// that overlap, which entries of one table led to, it is the one that the
  /// later entry led to. A table runs on from its start, so if either entry
  /// lies past its end, the later one does.
  let blameOverlap ctx v =
    findBlocksRunningInto ctx v |> Array.fold laterEntryBlock v

  /// Checks if the given entry of the given table sends the jump to what the
  /// function by now takes for a hole, such as where the next function starts,
  /// as clang lays the label of an unreachable default there, the first time
  /// the entry does so. The function took in the code there as its own before
  /// it learned that a function starts there, which tells nothing wrong of
  /// the entry.
  let firstLeadsToHole (ctx: CFGBuildingContext<_, _>) rules tblAddr idx =
    match ctx.JumpTables.TryGetValue tblAddr with
    | true, jmptbl ->
      match tryReadTableTarget ctx rules jmptbl idx with
      | Some target ->
        isHoleTarget ctx rules (isOtherFunctionEntry ctx target) target
        && ctx.NotesToUpdate.EntriesPastBoundary.Add((tblAddr, idx))
      | None ->
        false
    | false, _ ->
      false

  /// Checks if the given vertex, which the given entry of a jump table led to,
  /// starts where a function does, the first time the entry leads there. The
  /// code that the entry sends the jump to jumps there, which the function
  /// took in as its own before it learned that a function starts there, as
  /// clang lays a function that only a jump leads to right past the one that
  /// jumps to it. Built again, the function calls that one as its tail there,
  /// which tells nothing wrong of the entry.
  let firstLeadsToFunction ctx (v: IVertex<LowUIRBasicBlock>) entry =
    isOtherFunctionEntry ctx v.VData.Internals.BlockAddress
    && ctx.NotesToUpdate.EntriesPastBoundary.Add entry

  /// Finalizes the recovery, unless the function runs into the next one
  /// through a jump table entry that turns out bogus, which rebuilds it. An
  /// entry that sends the jump to what the function by now takes for a hole
  /// rebuilds it too, as the function took in the code there before it learned
  /// that the next function starts there, and so does one that leads to where
  /// a function starts. Right before it finalizes the recovery, it lets the
  /// given function note what it keeps of the code, given where the next
  /// function starts, which a rebuilt function notes anew.
  let checkOverlap ctx cfgRec rules postAnalysis note =
    let fnAddr = (ctx: CFGBuildingContext<_, _>).FunctionAddress
    let nextFn = ctx.ManagerChannel.GetNextFunctionAddress fnAddr
    let finalize () =
      note nextFn
      finalizeRecovery ctx cfgRec rules postAnalysis
    match ctx.FindOverlap nextFn with
    | Some v ->
      let v = blameOverlap ctx v
#if CFGDEBUG
      let addr = v.VData.Internals.BlockAddress
      dbglog ctx.ThreadID "OnFinish"
      <| $"Found overlap at {addr:x} @ {ctx.FunctionAddress}"
#endif
      match v.VData.DominatingJumpTableEntry with
      | Some(tblAddr, idx) when firstLeadsToHole ctx rules tblAddr idx ->
        StopAndReload
      | Some entry when firstLeadsToFunction ctx v entry ->
        StopAndReload
      | Some(tblAddr, idx) ->
        ctx.JumpTableChannel.NotifyBogusEntry(fnAddr, tblAddr, idx)
        |> function
          | true -> StopAndReload
          | false -> finalize ()
      | None ->
        finalize ()
    | _ ->
      finalize ()

  /// Checks if a block that the function of the given context has built lies
  /// past where the given next function starts, within its old range, which
  /// ended at the given old next function, if any did, or if a block that it
  /// left out starts there: a block past the old range lies in a fragment of
  /// the function, wherever the range ends, and a jump within the old range
  /// to a block that it left out, as the block ran past where a function
  /// that came to light meanwhile starts, leaves the range now.
  let reachesCodePast (ctx: CFGBuildingContext<_, _>) oldNext next =
    let isWithinOld addr =
      addr >= ctx.FunctionAddress && Option.forall (fun n -> addr < n) oldNext
    ctx.CFG.Vertices
    |> Array.exists (fun v ->
      let bbl = v.VData.Internals
      not bbl.IsAbstract && bbl.Range.Max >= next && isWithinOld bbl.Range.Min)
    || ctx.BlocksPastBoundary
       |> Seq.exists (fun range -> range.Min >= next && isWithinOld range.Min)

  /// Checks if the function of the given context holds code, or left out
  /// code, past where the next function starts, as that function came to
  /// light in between after the function had started to be built from
  /// scratch.
  let reachesCodePastNewNext (ctx: CFGBuildingContext<_, _>) =
    let next = ctx.ManagerChannel.GetNextFunctionAddress ctx.FunctionAddress
    match ctx.NextFunctionAtStart, next with
    | None, Some next ->
      reachesCodePast ctx None next
    | Some atStart, Some next when next < atStart ->
      reachesCodePast ctx (Some atStart) next
    | _ ->
      false

  /// Checks if the building followed the jump that ends the given vertex to
  /// the given target within its function, rather than took it for a tail
  /// call.
  let isFollowedWithin (ctx: CFGBuildingContext<_, _>) v target =
    ctx.CFG.GetSuccEdges v
    |> Array.exists (fun e ->
      (e.Label = InterJmpEdge || e.Label = InterCJmpTrueEdge)
      && e.Second.VData.Internals.BlockAddress = target)

  /// Checks if the building left out the code at the given address, which the
  /// jump that ends the given vertex leads to, as it lies past where the next
  /// function starts. A jump that calls a function there as its tail leaves
  /// out nothing, even where a conditional jump there, which the building did
  /// not take for a tail call, left out the code.
  let isLeftOut (ctx: CFGBuildingContext<_, _>) v addr =
    ctx.CFG.GetSuccEdges v |> Array.forall (fun e -> e.Label <> TailCallEdge)
    && ctx.BlocksPastBoundary |> Seq.exists (fun range -> range.Min = addr)

  /// Returns where the jump that ends the given vertex goes: the address that
  /// it names, on a condition or not, or the one that the rules resolve it to
  /// if it names none.
  let tryFindJumpTarget rules ctx (v: IVertex<LowUIRBasicBlock>) =
    let bbl = v.VData.Internals
    match v.VData.Exit with
    | JumpsTo target ->
      Some target
    | JumpsSomewhere when not bbl.LastInstruction.IsRET ->
      (rules: ICFGRecoveryRules<_, _>).TryResolveIndirectJump(ctx, v)
    | JumpsOnCondition ->
      match bbl.LastInstruction.DirectBranchTarget() with
      | true, target -> Some target
      | false, _ -> None
    | _ ->
      None

  /// Returns the jump that ends the given vertex, along with where a function
  /// would start that it goes to, if the building did not take the jump for a
  /// tail call: it followed the jump within its function, or left out the code
  /// there as lying past where the next function starts.
  let tryFindUncalledJump rules ctx (v: IVertex<LowUIRBasicBlock>) =
    match tryFindJumpTarget rules ctx v with
    | Some target ->
      let callee = (rules: ICFGRecoveryRules<_, _>).ToCalleeAddr(ctx, target)
      if callee <> ctx.FunctionAddress
         && (isFollowedWithin ctx v target || isLeftOut ctx v target) then
        ValueSome(struct (v.VData.Internals.LastInstruction.Address, callee))
      else
        ValueNone
    | None ->
      ValueNone

  /// Collects the jumps that the given function finds at the given vertices.
  /// They are struct tuples, as the recovery keeps those of every function.
  let private collectJumps tryFind (vs: IVertex<LowUIRBasicBlock>[]) =
    let jumps = List<struct (Addr * Addr)>()
    for v in vs do
      match tryFind v with
      | ValueSome jump -> jumps.Add jump
      | ValueNone -> ()
    if jumps.Count = 0 then [||] else jumps.ToArray()

  /// Returns the jumps of the function of the given context that call no
  /// function as their tail, each with where a function would start that it
  /// goes to, reading the function anew only once it has changed. Whether a
  /// function starts where one goes changes from round to round, so it is no
  /// part of what the context keeps.
  let findUncalledJumps rules (ctx: CFGBuildingContext<_, _>) =
    let cfg = ctx.CFG
    let pastCount = ctx.BlocksPastBoundary.Count
    match ctx.UncalledJumps with
    | known when not (isNull known)
                 && known.HoldFor(cfg.VertexCount, cfg.EdgeCount, pastCount) ->
      known.Jumps
    | _ ->
      let jumps =
        cfg.Vertices
        |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)
        |> collectJumps (tryFindUncalledJump rules ctx)
      ctx.UncalledJumps <-
        UncalledJumps(cfg.VertexCount, cfg.EdgeCount, pastCount, jumps)
      jumps

  /// Judges the given jump of the function of the given context, which goes
  /// to the code at the given callee.
  let private judgeJump ctx rules struct (jmp, callee) =
    (rules: ICFGRecoveryRules<_, _>).JudgeTailCall(ctx, jmp, callee)

  /// Checks if the rules take the given jump of the function of the given
  /// context for one that calls the function at the given callee as its tail,
  /// where a builder that has not failed starts.
  let callsEntryAsTail ctx rules struct (jmp, callee) =
    isFuncEntryPoint ctx callee
    && judgeJump ctx rules struct (jmp, callee) = TailCall

  /// Returns the data amid code that the function of the given context reads:
  /// its jump tables, and what the rules find it reads.
  let findFill (rules: ICFGRecoveryRules<_, _>) ctx =
    (ctx: CFGBuildingContext<_, _>).JumpTables.Values
    |> Seq.filter (fun tbl -> tbl.NumEntries > 0)
    |> Seq.map (fun tbl ->
      let size = uint64 (tbl.NumEntries * tbl.EntrySize)
      AddrRange.create tbl.TableAddress (tbl.TableAddress + size - 1UL))
    |> Seq.toArray
    |> Array.append (rules.FindReadData ctx)

  /// Checks if two bytes of zeros lie at the given address, as they pad code.
  let isZeroPadAt (ctx: CFGBuildingContext<_, _>) (addr: Addr) =
    match ctx.BinHandle.TryReadUInt(addr, 2) with
    | Ok 0UL -> true
    | _ -> false

  /// Skips the fill from the given address on, up to the given limit: the
  /// given data that the function of the given context reads, the zeros that
  /// pad code, and what the rules take for padding. This returns where code
  /// that is no fill starts, or the limit.
  let rec skipFill rules ctx (fill: AddrRange[]) limit (addr: Addr) =
    if addr >= limit then
      limit
    else
      match fill |> Array.tryFind (fun range -> range.IsIncluding addr) with
      | Some range ->
        skipFill rules ctx fill limit (range.Max + 1UL)
      | None ->
        let bblFactory = (ctx: CFGBuildingContext<_, _>).BBLFactory
        match bblFactory.PeekInstruction addr with
        | Ok ins when (rules: ICFGRecoveryRules<_, _>).IsPadding ins ->
          skipFill rules ctx fill limit (addr + uint64 ins.Length)
        | _ when isZeroPadAt ctx addr ->
          skipFill rules ctx fill limit (addr + 2UL)
        | _ ->
          addr

  /// Returns where the code of the given block ends: past its last
  /// instruction, along with the delay slot that the instruction runs, if it
  /// has one.
  let codeEndOf (v: IVertex<LowUIRBasicBlock>) =
    let bbl = v.VData.Internals
    let last = bbl.LastInstruction
    max (bbl.Range.Max + 1UL) (last.Address + uint64 last.Extent)

  /// Returns the pieces of the code of the given blocks, in the order of
  /// their addresses, as where each starts and ends: blocks with only the
  /// given fill between them make one piece, and code that is no fill, a
  /// hole, lies between one piece and the next.
  let findPieces rules ctx fill (blocks: IVertex<LowUIRBasicBlock>[]) =
    blocks
    |> Array.fold (fun pieces v ->
      let start = v.VData.Internals.BlockAddress
      let codeEnd = codeEndOf v
      match pieces with
      | (lo, hi) :: rest when start <= skipFill rules ctx fill start hi ->
        (lo, max hi codeEnd) :: rest
      | _ ->
        (start, codeEnd) :: pieces) []
    |> List.rev
    |> List.toArray

  /// Returns the blocks that the function of the given context has built
  /// within its range, which ends at the given limit, in the order of their
  /// addresses, and the ranges of those that lie out of it: the code that it
  /// jumps to where no function starts, which it builds as its own.
  let partitionBlocks (ctx: CFGBuildingContext<_, _>) limit =
    let within = List<IVertex<LowUIRBasicBlock>>()
    let outOfRange = List<AddrRange>()
    for v in ctx.CFG.Vertices do
      let bbl = v.VData.Internals
      let addr = bbl.Range.Min
      if bbl.IsAbstract then ()
      elif addr >= ctx.FunctionAddress && addr < limit then within.Add v
      else outOfRange.Add(AddrRange.create addr (codeEndOf v - 1UL))
    within.Sort(fun v w ->
      compare v.VData.Internals.BlockAddress w.VData.Internals.BlockAddress)
    struct (within.ToArray(), outOfRange.ToArray())

  /// Measures the code of the function of the given context as it has been
  /// built through, as Fragments keeps, given where the next function starts:
  /// the pieces of its code within its range past the first, and the blocks
  /// out of its range.
  let measureCode (ctx: CFGBuildingContext<_, _>) rules next =
    let limit = Option.defaultValue System.UInt64.MaxValue next
    let struct (within, outOfRange) = partitionBlocks ctx limit
    let pieces = findPieces rules ctx (findFill rules ctx) within
    let pastHoles =
      pieces[1..] |> Array.map (fun (lo, hi) -> AddrRange.create lo (hi - 1UL))
    ctx.Fragments <- Array.append pastHoles outOfRange

  /// Checks if the statement at the given program point stores what the stack
  /// pointer holds as the function of the given context enters.
  let savesEntryStackPointer (ctx: CFGBuildingContext<_, _>) sp pp =
    let state = ctx.CP.State
    match state.StmtOfBBLs.TryGetValue pp with
    | true, (Store(Value = Var _ as value), _)
      when VarKind.ofIRExpr value = sp ->
      state.TryFindReachingDef { ProgramPoint = pp; VarKind = sp }
      |> Option.exists (fun def -> def.ProgramPoint.IsFake)
    | _ ->
      false

  /// Checks if the given definition of the stack pointer loads it back from
  /// the memory where the function of the given context saved it on entry, as
  /// an epilogue does that restores the stack pointer along with the registers
  /// that its function saved. The data flow follows no address on the stack
  /// through memory, so it tells nothing of the value itself.
  let reloadsEntryStackPointer (ctx: CFGBuildingContext<_, _>) sp def =
    let state = ctx.CP.State
    let pp = (def: VarPoint).ProgramPoint
    match state.StmtOfBBLs.TryGetValue pp with
    | true, (Put(Src = Load(Type = rt; Addr = addr)), _) ->
      state.EvaluateAddressExpr(pp, addr)
      |> LowUIRAddress.tryGetMemoryVarKind rt
      |> Option.bind (fun slot ->
        state.TryFindReachingDef { ProgramPoint = pp; VarKind = slot })
      |> Option.exists (fun store ->
        savesEntryStackPointer ctx sp store.ProgramPoint)
    | _ ->
      false

  /// Checks if the stack pointer points where it pointed as the function of
  /// the given context entered, on exit from the given vertex, as the data
  /// flow of the function tells: it joins every path to the vertex, through
  /// the summaries of the callees on the way, or the stack pointer is loaded
  /// back from where the function saved it on entry. No definition on the way
  /// means that the stack pointer holds what the function got.
  let keepsEntryStackPointer (ctx: CFGBuildingContext<_, _>) v =
    let cp = ctx.CP
    (cp :> IDataFlowComputable<_, _, _>).Compute ctx.CFG |> ignore
    match LowUIRAddress.initialValue ctx.BinHandle with
    | Some(Regular _ as sp, entry) ->
      match cp.State.TryGetOutgoingDef(v, sp) with
      | Some def ->
        cp.State.ReadAddress def = entry || reloadsEntryStackPointer ctx sp def
      | None ->
        true
    | _ ->
      false

  /// Notes the ways of the function of the given context into fragments whose
  /// instructions leave the stack pointer where the function entered, as
  /// keepsEntryStackPointer tells of every vertex that each ends.
  let noteWaysKeepingEntryStack (ctx: CFGBuildingContext<_, _>) =
    let isKept src =
      match ctx.CallerVertices.TryGetValue(LeafCallSite src) with
      | true, vs ->
        vs.Count > 0 && Seq.forall (keepsEntryStackPointer ctx) vs
      | false, _ ->
        false
    match ctx.FragmentWays with
    | null ->
      ()
    | noted ->
      for struct (src, _, _) in noted.Ways do
        if isKept src then noted.NoteKeepingEntryStack src else ()

  /// Checks if the given value that a store writes is a register as it is, or
  /// the low part of one, as MIPS stores a word, which the store saves.
  let isRegisterAsItIs value =
    match value with
    | Var _ | Extract(Operand = Var _; StartPos = 0) -> true
    | _ -> false

  /// Returns what the given expression, which the given register is to hold,
  /// reads besides the bits of the register that it keeps: an expression that
  /// writes part of a register, as one that writes the low byte of it does,
  /// keeps the other bits by a mask, which reads nothing of the register
  /// that the code makes use of.
  let stripKeptBits dst src =
    match src with
    | BinOp(Op = BinOpType.OR
            Left = BinOp(Op = BinOpType.AND
                         Left = Var(RegisterID = rid)
                         Right = Num _)
            Right = rest)
    | BinOp(Op = BinOpType.OR
            Left = rest
            Right = BinOp(Op = BinOpType.AND
                          Left = Var(RegisterID = rid)
                          Right = Num _)) when rid = dst ->
      rest
    | _ ->
      src

  /// Checks if the given expression cancels out what it reads: it subtracts a
  /// register from itself, or XORs a register with itself, which a compiler
  /// does to clear the register, reading nothing of its value.
  let cancelsOut src =
    match src with
    | BinOp(Op = BinOpType.SUB | BinOpType.XOR
            Left = Var(RegisterID = lhs)
            Right = Var(RegisterID = rhs)) ->
      lhs = rhs
    | _ ->
      false

  /// Counts the registers among which the given expression picks one by the
  /// value of a temporary, comparing it with one constant after another.
  let rec countPicks e =
    match e with
    | Ite(Cond = RelOp(Op = RelOpType.EQ; Left = TempVar _; Right = Num _)
          TrueExpr = Var _ | Num _
          FalseExpr = rest) ->
      1 + countPicks rest
    | Var _ ->
      1
    | _ ->
      0

  /// The fewest registers among which an expression picks one, as countPicks
  /// tells, for it to pick by a register number rather than on a condition.
  let [<Literal>] MinPicks = 4

  /// Checks if the given expression picks a register by its number, which the
  /// code computes, as the lifted EX and EXRL of S390 pick the registers that
  /// the instruction that they run names: it reads one register of many,
  /// which tells nothing of any of them.
  let picksRegisterByNumber src = countPicks src >= MinPicks

  /// Adds the registers that the given expression reads to the given set, as
  /// AST.updateRegsUses does, but for those that it picks by their number, as
  /// picksRegisterByNumber tells.
  let rec updateReadRegisters rset e =
    match e with
    | _ when picksRegisterByNumber e ->
      ()
    | BinOp(Left = l; Right = r)
    | RelOp(Left = l; Right = r) ->
      updateReadRegisters rset l
      updateReadRegisters rset r
    | UnOp(Operand = operand)
    | Cast(Operand = operand)
    | Extract(Operand = operand)
    | Load(Addr = operand) ->
      updateReadRegisters rset operand
    | Ite(Cond = c; TrueExpr = t; FalseExpr = f) ->
      updateReadRegisters rset c
      updateReadRegisters rset t
      updateReadRegisters rset f
    | _ ->
      AST.updateRegsUses rset e

  /// Collects in the given set, cleared first, the registers whose values the
  /// given statement reads, but for a register that it stores as it is, which
  /// the store saves, a register that it copies to itself, of which it reads
  /// nothing, what it cancels out, as
  /// cancelsOut tells, a register that it picks by its number, as
  /// updateReadRegisters tells, and the bits of a register that it keeps as
  /// it writes part of it, as stripKeptBits tells.
  let collectReadRegistersInto (rset: Collections.RegisterSet) stmt =
    rset.Clear()
    match stmt with
    | Put(Dst = Var(RegisterID = dst); Src = Var(RegisterID = src))
      when dst = src ->
      ()
    | Put(Src = src) when cancelsOut src ->
      ()
    | Put(Dst = Var(RegisterID = dst); Src = src) ->
      updateReadRegisters rset (stripKeptBits dst src)
    | Put(Src = src) ->
      updateReadRegisters rset src
    | Store(Addr = addr; Value = value) ->
      updateReadRegisters rset addr
      if isRegisterAsItIs value then () else updateReadRegisters rset value
    | Jmp(Target = target)
    | InterJmp(Target = target)
    | ExternalCall(Call = target) ->
      updateReadRegisters rset target
    | CJmp(Cond = cond; TrueTarget = t; FalseTarget = f)
    | InterCJmp(Cond = cond; TrueTarget = t; FalseTarget = f) ->
      updateReadRegisters rset cond
      updateReadRegisters rset t
      updateReadRegisters rset f
    | _ ->
      ()

  /// Returns the registers whose values the given statement reads, as
  /// collectReadRegistersInto collects them.
  let collectReadRegisters stmt =
    let rset = Collections.RegisterSet()
    collectReadRegistersInto rset stmt
    rset

  /// Checks if the use of the given register at the given program point of
  /// the code of the given context reads what the register held on entry.
  let readsEntryValueOf (ctx: CFGBuildingContext<_, _>) pp rid =
    let vp = { ProgramPoint = pp; VarKind = Regular rid }
    match ctx.CP.State.TryFindReachingDef vp with
    | Some def -> def.ProgramPoint.IsFake
    | None -> false

  /// How many buckets of 64 bits the sets of registers that the definitions
  /// of code track take: as many registers as a RegisterSet holds by default.
  let [<Literal>] RegisterBuckets = 16

  /// Marks the given register in the given bits.
  let markRegister (bits: int64[]) (rid: RegisterID) =
    let idx = int rid
    bits[idx >>> 6] <- bits[idx >>> 6] ||| (1L <<< (idx &&& 63))

  /// Checks if the given bits mark the given register.
  let isMarked (bits: int64[]) (rid: RegisterID) =
    let idx = int rid
    bits[idx >>> 6] &&& (1L <<< (idx &&& 63)) <> 0L

  /// Marks in the given bits what the other bits mark, telling whether that
  /// changed them.
  let markAll (bits: int64[]) (others: int64[]) =
    let mutable changed = false
    for i = 0 to bits.Length - 1 do
      let merged = bits[i] ||| others[i]
      if merged <> bits[i] then
        bits[i] <- merged
        changed <- true
      else
        ()
    changed

  /// Marks the registers that the statements of the given vertex of the code
  /// of the given context define.
  let findDefinedIn (ctx: CFGBuildingContext<_, _>) v =
    let bits = Array.zeroCreate RegisterBuckets
    for stmt, _ in ctx.CP.State.GetStmtInfos v do
      match stmt with
      | Put(Dst = Var(RegisterID = rid)) -> markRegister bits rid
      | _ -> ()
    bits

  /// Returns the block whose conditional jump alone leads into the given vertex
  /// of the code of the given context, past which the data flow refines what
  /// the registers that the condition compares hold, if any: the only way
  /// into the vertex, which starts a block, is an edge of that jump, and the
  /// block has two ways out.
  let tryGetRefiningBlock (ctx: CFGBuildingContext<_, _>) v =
    let g = ctx.CFG
    match g.GetPredEdges v with
    | [| e |] when e.First <> v
                   && (g.GetSuccs e.First).Length = 2
                   && (v: IVertex<LowUIRBasicBlock>).VData.Internals.PPoint
                       .Position = 0 ->
      match e.Label, Array.tryLast (ctx.CP.State.GetStmtInfos e.First) with
      | (InterCJmpTrueEdge | InterCJmpFalseEdge), Some(InterCJmp _, _) ->
        Some e.First
      | _ ->
        None
    | _ ->
      None

  /// Marks every register that the given statement names in what it reads.
  let markNamedRegisters bits stmt =
    let rset = Collections.RegisterSet()
    match stmt with
    | Put(Src = e) | Jmp(Target = e) | InterJmp(Target = e) ->
      AST.updateRegsUses rset e
    | Store(Addr = addr; Value = value) ->
      AST.updateRegsUses rset addr
      AST.updateRegsUses rset value
    | CJmp(Cond = cond; TrueTarget = t; FalseTarget = f)
    | InterCJmp(Cond = cond; TrueTarget = t; FalseTarget = f) ->
      AST.updateRegsUses rset cond
      AST.updateRegsUses rset t
      AST.updateRegsUses rset f
    | _ ->
      ()
    rset.Iterate(fun idx -> markRegister bits (RegisterID.create idx))

  /// Marks the registers that the data flow may refine on entry to the given
  /// vertex of the code of the given context, if a conditional jump alone
  /// leads into it, as tryGetRefiningBlock tells: the data flow
  /// refines what two registers that the condition compares for equality
  /// hold past it, as if it defined them anew there, which are among those
  /// that the block names.
  let findRefinedOnEntry (ctx: CFGBuildingContext<_, _>) v =
    let bits = Array.zeroCreate RegisterBuckets
    match tryGetRefiningBlock ctx v with
    | Some block ->
      for stmt, _ in ctx.CP.State.GetStmtInfos block do
        markNamedRegisters bits stmt
    | None ->
      ()
    bits

  /// Finds the registers that the code of the given context may have defined
  /// on entry to each vertex that it reaches from its roots: those that a way
  /// from a root defines, as findDefinedIn tells of each vertex on the way,
  /// joined where ways meet, and, if the given flag says so, those that the
  /// data flow may refine on entry to the vertex, as findRefinedOnEntry tells.
  let findDefinedOnEntry (ctx: CFGBuildingContext<_, _>) withRefinements =
    let cfg = ctx.CFG
    let defined = Dictionary<IVertex<LowUIRBasicBlock>, int64[]>()
    let definedIn v =
      match defined.TryGetValue v with
      | true, bits ->
        bits
      | false, _ ->
        let bits = findDefinedIn ctx v
        defined[v] <- bits
        bits
    let onEntry = Dictionary<IVertex<LowUIRBasicBlock>, int64[]>()
    let pending = Queue<IVertex<LowUIRBasicBlock>>()
    for root in cfg.Roots do
      onEntry[root] <- Array.zeroCreate RegisterBuckets
      pending.Enqueue root
    while pending.Count > 0 do
      let v = pending.Dequeue()
      if withRefinements then
        markAll onEntry[v] (findRefinedOnEntry ctx v) |> ignore
      else
        ()
      let onExit = Array.copy onEntry[v]
      markAll onExit (definedIn v) |> ignore
      for succ in cfg.GetSuccs v do
        match onEntry.TryGetValue succ with
        | true, bits ->
          if markAll bits onExit then pending.Enqueue succ else ()
        | false, _ ->
          onEntry[succ] <- Array.copy onExit
          pending.Enqueue succ
    onEntry

  /// Checks if the given statement jumps within its instruction, which may
  /// lead back to the statements of its block before it.
  let jumpsWithinInstruction stmt =
    match stmt with
    | Jmp _ | CJmp _ -> true
    | _ -> false

  /// Checks if a statement of the given vertex of the code of the given
  /// context before the given program point defines the given register, or a
  /// statement of the instruction at the point does, if the instruction jumps
  /// within itself, which may run its statements in any order.
  let isDefinedBefore (ctx: CFGBuildingContext<_, _>) v (pp: ProgramPoint) rid =
    let defines stmt =
      match stmt with
      | Put(Dst = Var(RegisterID = r)) -> r = rid
      | _ -> false
    let mutable isBefore = true
    let mutable definedBefore = false
    let mutable jumpsWithin = false
    let mutable definedWithin = false
    for stmt, at in ctx.CP.State.GetStmtInfos v do
      if at = pp then isBefore <- false else ()
      if isBefore && defines stmt then definedBefore <- true else ()
      if at.Address = pp.Address then
        jumpsWithin <- jumpsWithin || jumpsWithinInstruction stmt
        definedWithin <- definedWithin || defines stmt
      else
        ()
    definedBefore || (jumpsWithin && definedWithin)

  /// Returns the check of whether the use of a register at a program point of
  /// the code of the given context reads what the register held on entry, as
  /// the given definitions on entry to each vertex tell: no way from a root
  /// to the use defines the register, as findDefinedOnEntry and
  /// isDefinedBefore tell, and a use that no root leads to reads nothing.
  let checkEntryValueReads (ctx: CFGBuildingContext<_, _>) onEntry =
    let onEntry: Dictionary<IVertex<LowUIRBasicBlock>, int64[]> = onEntry
    fun pp rid ->
      match ctx.CP.State.StmtOfBBLs.TryGetValue pp with
      | true, (_, v) ->
        match onEntry.TryGetValue v with
        | true, bits ->
          not (isMarked bits rid) && not (isDefinedBefore ctx v pp rid)
        | false, _ ->
          false
      | false, _ ->
        false

  /// Tells whether the given check of the statements of the code of the
  /// given context holds where the use of a register reads what it held on
  /// entry, as readsEntryValueOf tells, asking the data flow only where the
  /// definitions of the code leave that open: where no use reads what it held
  /// on entry by the given definitions on entry to each vertex, which no
  /// refinement of the data flow defines, the check fails, and where one
  /// does, even as every register that a condition may refine is defined, it
  /// holds, as checkEntryValueReads tells.
  let holdsForEntryValueReads (ctx: CFGBuildingContext<_, _>) onEntry check =
    if not (check (checkEntryValueReads ctx onEntry)) then
      false
    elif check (checkEntryValueReads ctx (findDefinedOnEntry ctx true)) then
      true
    else
      (ctx.CP :> IDataFlowComputable<_, _, _>).Compute ctx.CFG |> ignore
      check (readsEntryValueOf ctx)

  /// Returns the registers that the given statements of an instruction store
  /// as they are, directly or by way of a temporary that holds a copy of
  /// one, which saves them, as MOVE of M68K stores a register that it copies
  /// to a temporary first, from which it sets the condition codes as well.
  let findSavedRegisters (stmts: (Stmt * ProgramPoint)[]) =
    let copies = Dictionary<int, RegisterID>()
    let saved = HashSet<RegisterID>()
    for stmt, _ in stmts do
      match stmt with
      | Put(Dst = TempVar(Index = n); Src = Var(RegisterID = rid)) ->
        copies[n] <- rid
      | Store(Value = TempVar(Index = n)) when copies.ContainsKey n ->
        saved.Add copies[n] |> ignore
      | Store(Value = Var(RegisterID = rid))
      | Store(Value = Extract(Operand = Var(RegisterID = rid); StartPos = 0)) ->
        saved.Add rid |> ignore
      | _ ->
        ()
    saved

  /// Checks if the given statements of an instruction read one of the given
  /// registers other than to save it, as collectReadRegistersInto tells,
  /// collecting into the given set, where the given predicate tells of the
  /// register at the program point of the read that it holds there what it
  /// held on entry: the instruction that saves a register, as
  /// findSavedRegisters tells, reads it to save it.
  let readsKeptRegisterIn rset readsEntryValue kept stmts =
    let readsAny (stmt, _) =
      collectReadRegistersInto rset stmt
      kept |> Set.exists (fun (rid: RegisterID) -> rset.Contains(int rid))
    if stmts |> Array.exists readsAny then
      let saved = findSavedRegisters stmts
      stmts
      |> Array.exists (fun (stmt, pp) ->
        collectReadRegistersInto rset stmt
        kept
        |> Set.exists (fun rid ->
          not (saved.Contains rid)
          && rset.Contains(int rid)
          && readsEntryValue pp rid))
    else
      false

  /// Returns the statements of the code of the given context, by instruction,
  /// which an instruction that jumps within itself does not split.
  let collectInstructionStatements (ctx: CFGBuildingContext<_, _>) v =
    ctx.CP.State.GetStmtInfos v
    |> Array.groupBy (fun (_, pp: ProgramPoint) -> pp.Address)
    |> Array.map snd

  /// Checks if the given statements of code, by block and by instruction,
  /// read one of the given registers other than to save it, as
  /// readsKeptRegisterIn tells of each instruction, collecting into the given
  /// set, where the given predicate tells that the register holds what it
  /// held on entry.
  let readsKeptRegisterBy rset readsEntryValue blocks kept =
    let readsIn = readsKeptRegisterIn rset readsEntryValue kept
    blocks |> Array.exists (Array.exists readsIn)

  /// Checks if the given expression reads memory, directly or by way of the
  /// temporaries that the instruction that it belongs to puts it in, as the
  /// given map from each temporary to what it holds tells.
  let rec readsMemory (temps: Dictionary<int, Expr>) e =
    match e with
    | Load _ ->
      true
    | TempVar(Index = n) ->
      match temps.TryGetValue n with
      | true, src -> readsMemory temps src
      | false, _ -> false
    | BinOp(Left = l; Right = r)
    | RelOp(Left = l; Right = r) ->
      readsMemory temps l || readsMemory temps r
    | UnOp(Operand = e)
    | Cast(Operand = e)
    | Extract(Operand = e) ->
      readsMemory temps e
    | Ite(Cond = c; TrueExpr = t; FalseExpr = f) ->
      readsMemory temps c || readsMemory temps t || readsMemory temps f
    | _ ->
      false

  /// Checks if the given statements of an instruction put a value that they
  /// compute rather than load, as readsMemory tells, at the given program
  /// point.
  let computesAt (stmts: (Stmt * ProgramPoint)[]) pp =
    let temps = Dictionary<int, Expr>()
    for stmt, _ in stmts do
      match stmt with
      | Put(Dst = TempVar(Index = n); Src = src) -> temps[n] <- src
      | _ -> ()
    stmts
    |> Array.exists (fun (stmt, at) ->
      match stmt with
      | Put(Src = src) when at = pp -> not (readsMemory temps src)
      | _ -> false)

  /// Checks if the given register holds past the given vertex of the function
  /// of the given context a constant that the code computes, as computesAt
  /// tells of the statements of the instruction that puts it there, which
  /// the given map tells by the address of the instruction. A constant that
  /// the code loads tells nothing, as the data flow does not see every save:
  /// __SEH_prolog4 of MSVC saves the registers of its caller in the frame
  /// that it builds for the caller, so the code restores them off slots that
  /// the data flow takes to hold what the code wrote there.
  let holdsComputedConstant ctx (stmtsAt: Dictionary<Addr, _>) v rid =
    let state = (ctx: CFGBuildingContext<_, _>).CP.State
    match state.TryGetOutgoingDef(v, Regular rid) with
    | Some vp ->
      let pp = vp.ProgramPoint
      match state.GetAbsValue vp, stmtsAt.TryGetValue pp.Address with
      | ConstantDomain.Const _, (true, stmts) -> computesAt stmts pp
      | _ -> false
    | None ->
      false

  /// Returns the statements of the last of the given instructions that puts a
  /// value in the given register, along with the program point of the
  /// statement that puts it, if any does.
  let tryFindLastPut (instructions: (Stmt * ProgramPoint)[][]) rid =
    let mutable found = None
    for stmts in instructions do
      for stmt, pp in stmts do
        match stmt with
        | Put(Dst = Var(RegisterID = r)) when r = rid ->
          found <- Some(stmts, pp)
        | _ ->
          ()
    found

  /// Checks if the given vertex is a block of the code that the function of the
  /// given context reaches, rather than an abstract vertex of a callee or code
  /// that gap analysis alone has built: nothing is known to lead there, so it
  /// tells nothing of what the function does with what it gets.
  let isReachedBlock (ctx: CFGBuildingContext<_, _>) v =
    let bbl = (v: IVertex<LowUIRBasicBlock>).VData.Internals
    not bbl.IsAbstract && not (ctx.GapAnalysisVertices.Contains bbl.PPoint)

  /// Checks if the code of the given context may return with one of the given
  /// registers holding a constant that it computes, as
  /// returnsChangedKeptRegister looks for, as the given definitions on entry
  /// to each vertex tell: at a return on no condition, the last instruction of
  /// its block that puts a value in the register computes the value rather
  /// than loads it, as computesAt tells, or, where none puts any, a way into
  /// the block defines the register.
  let mayReturnComputedConstant (ctx: CFGBuildingContext<_, _>) onEntry kept =
    let onEntry: Dictionary<IVertex<LowUIRBasicBlock>, int64[]> = onEntry
    let mayHoldComputed v instructions rid =
      match tryFindLastPut instructions rid with
      | Some(stmts, pp) ->
        computesAt stmts pp
      | None ->
        match onEntry.TryGetValue v with
        | true, bits -> isMarked bits rid
        | false, _ -> false
    ctx.CFG.Vertices
    |> Array.exists (fun v ->
      let bbl = v.VData.Internals
      isReachedBlock ctx v
      && bbl.LastInstruction.IsRET
      && not bbl.LastInstruction.IsCondBranch
      && (let instructions = collectInstructionStatements ctx v
          kept |> Set.exists (mayHoldComputed v instructions)))

  /// Checks if the code of the given context returns with one of the given
  /// registers holding a constant that the code put there, at any return that
  /// it reaches, as holdsComputedConstant tells. A conditional return counts
  /// for none, as the way past it, which the block ends with as well, keeps
  /// what the return restores.
  let returnsChangedKeptRegister (ctx: CFGBuildingContext<_, _>) kept =
    (ctx.CP :> IDataFlowComputable<_, _, _>).Compute ctx.CFG |> ignore
    let blocks =
      ctx.CFG.Vertices
      |> Array.filter (fun v -> not v.VData.Internals.IsAbstract)
    let stmtsAt = Dictionary<Addr, (Stmt * ProgramPoint)[]>()
    for v in blocks do
      for addr, stmts in
        ctx.CP.State.GetStmtInfos v |> Array.groupBy (fun (_, pp) -> pp.Address)
        do stmtsAt[addr] <- stmts
    blocks
    |> Array.exists (fun v ->
      let ins = v.VData.Internals.LastInstruction
      ins.IsRET
      && not ins.IsCondBranch
      && isReachedBlock ctx v
      && Set.exists (holdsComputedConstant ctx stmtsAt v) kept)

  /// Checks if the code of the given context breaks the calling convention as
  /// no function does: it reads what a register that the callers of a
  /// function keep held on entry other than to save it, as
  /// holdsForEntryValueReads tells, or it returns with such a register
  /// holding a constant that it put there, which the data flow tells only
  /// where the code may do it, as mayReturnComputedConstant tells.
  let breaksCallingConvention (ctx: CFGBuildingContext<_, _>) =
    let kept = TailCallEvidence.findUnknownKeptRegisters ctx
    let onEntry = findDefinedOnEntry ctx false
    let blocks =
      ctx.CFG.Vertices
      |> Array.filter (isReachedBlock ctx)
      |> Array.map (collectInstructionStatements ctx)
    let rset = Collections.RegisterSet()
    let readsKept check = readsKeptRegisterBy rset check blocks kept
    holdsForEntryValueReads ctx onEntry readsKept
    || (mayReturnComputedConstant ctx onEntry kept
        && returnsChangedKeptRegister ctx kept)

  /// Returns the registers that pass arguments to a function, as the calling
  /// convention of the binary of the given context tells.
  let findArgumentRegisters (ctx: CFGBuildingContext<_, _>) =
    let cc = ctx.BinHandle.Conventions.Calling
    Array.append cc.IntArgs cc.FloatArgs
    |> Array.collect (ABI.ArgLocation.toRegisters >> List.toArray)
    |> Set.ofArray

  /// Checks if the given statement builds no more than the target of a jump:
  /// it stores nothing, and it puts nothing in any of the given registers.
  let buildsOnlyTarget (forbidden: Set<RegisterID>) stmt =
    match stmt with
    | Store _ -> false
    | Put(Dst = Var(RegisterID = rid)) -> not (forbidden.Contains rid)
    | _ -> true

  /// Checks if the given statement at the given program point of the code of
  /// the given context reads what a register held on entry, but for the
  /// registers whose values on entry the data flow assumes, which hold the
  /// same wherever the code runs, such as a global pointer, as the given
  /// provider tells. The stack pointer counts, as a return reads where it
  /// points on entry, as the link register counts, which another reads.
  let readsIncomingValue ctx assumed readsEntryValue (stmt, pp) =
    let hdl = (ctx: CFGBuildingContext<_, _>).BinHandle
    let sp = LowUIRAddress.initialValue hdl
    let isAssumed rid =
      ((assumed: IRegisterInitialValueProvider).TryGetInitialValue rid).IsSome
      && not (sp |> Option.exists (fun (vk, _) -> vk = Regular rid))
    let mutable reads = false
    (collectReadRegisters stmt).Iterate(fun idx ->
      let rid = RegisterID.create idx
      if not (isAssumed rid) && readsEntryValue pp rid then reads <- true
      else ())
    reads

  /// Checks if none of the given statements of the code of the given context
  /// reads what the code got on entry, as readsIncomingValue tells, as
  /// holdsForEntryValueReads tells of the values.
  let readsNoIncomingValue ctx assumed stmts =
    let readsIncoming check =
      stmts |> Array.exists (readsIncomingValue ctx assumed check)
    let onEntry = findDefinedOnEntry ctx false
    not (holdsForEntryValueReads ctx onEntry readsIncoming)

  /// Checks if the given vertex is a block of code rather than an abstract
  /// vertex of a callee.
  let isCodeBlock (v: IVertex<LowUIRBasicBlock>) =
    not v.VData.Internals.IsAbstract

  /// Returns the blocks of the code of the given context in the order that
  /// they run, if they run one after another from its entry, each going on to
  /// the next alone, and the last to no block, as code without a branch that
  /// learns where it lies runs as a few blocks.
  let tryGetBlockChain (ctx: CFGBuildingContext<_, _>) =
    let blocks = ctx.CFG.Vertices |> Array.filter isCodeBlock
    let rec walk (v: IVertex<LowUIRBasicBlock>) chain =
      match ctx.CFG.GetSuccs v with
      | succs when Array.forall (not << isCodeBlock) succs ->
        Some(List.rev (v :: chain))
      | [| next |] when not (List.contains next (v :: chain)) ->
        walk next (v :: chain)
      | _ ->
        None
    blocks
    |> Array.tryFind (fun v ->
      v.VData.Internals.PPoint = ProgramPoint(ctx.FunctionAddress, 0))
    |> Option.bind (fun entry -> walk entry [])
    |> Option.filter (fun chain -> List.length chain = blocks.Length)

  /// Checks if the code of the given context is a trampoline: blocks that run
  /// one after another, as tryGetBlockChain tells, and that build no more than
  /// the target of the indirect jump that ends the last, as buildsOnlyTarget
  /// tells, putting nothing in a register that passes an argument or that the
  /// callers of a function keep, out of nothing that the code got on entry,
  /// as readsNoIncomingValue tells, so that the jump is no return, which goes
  /// on only to functions, as far as the recovery resolves the jump at all.
  let isTrampoline (ctx: CFGBuildingContext<_, _>) =
    match tryGetBlockChain ctx with
    | Some chain ->
      let last = List.last chain
      let hdl = ctx.BinHandle
      let kept = hdl.Conventions.Calling.CalleeSavedRegisters
      let forbidden = Set.union (findArgumentRegisters ctx) kept
      let assumed =
        RegisterInitialValueProvider.createForFunction hdl ctx.FunctionAddress
      let stmts =
        chain |> List.toArray |> Array.collect ctx.CP.State.GetStmtInfos
      last.VData.Internals.LastInstruction.IsIndirectBranch
      && stmts |> Array.forall (fst >> buildsOnlyTarget forbidden)
      && readsNoIncomingValue ctx assumed stmts
    | None ->
      false

  /// Notes what the promotion of fragments reads of the code of the given
  /// context once it is built through: the ways into fragments with the stack
  /// pointer where the code entered, and, for a fragment or a presumed
  /// function, whether it breaks the calling convention and whether it is a
  /// trampoline.
  let noteWhatPromotionReads (ctx: CFGBuildingContext<_, _>) =
    noteWaysKeepingEntryStack ctx
    if ctx.IsFragmentUnit || ctx.IsPresumed then
      ctx.BreaksCallingConvention <- breaksCallingConvention ctx
      ctx.IsTrampoline <- isTrampoline ctx
    else
      ()

  /// Notes what the function of the given context does to the global variables
  /// that may hold pointers to code, if the recovery tracks that.
  let noteGlobalPointers (ctx: CFGBuildingContext<_, _>) =
    if ctx.TracksGlobalPointers && not ctx.IsFragmentUnit then
      match GlobalPointers.collect ctx with
      | [||] when Array.isEmpty ctx.GlobalPointerUses -> ()
      | uses -> ctx.NotesToUpdate.GlobalPointerUses <- uses
    else
      ()

  /// Finishes building the function, or builds it again, as it does when it
  /// holds code, or left out code, past where a function that came to light
  /// in between starts, before anything that the code tells outlives it.
  let onFinish (ctx: CFGBuildingContext<_, _>) cfgRec rules postAnalysis =
    assert (List.isEmpty ctx.JumpTableRecoveryStatus)
    if (rules: ICFGRecoveryRules<_, _>).RequiresRebuild ctx then
      StopAndReload
    elif reachesCodePastNewNext ctx then
      StopAndReload
    elif cutsAtNextEntry ctx then
      StopAndReload
    else
      checkOverlap ctx cfgRec rules postAnalysis (fun next ->
        measureCode ctx rules next
        noteWhatPromotionReads ctx
        noteGlobalPointers ctx)

  let onCyclicDependency (deps: (Addr * ICFGBuildable<_, _>)[]) =
    let sorted = deps |> Array.sortBy fst
#if CFGDEBUG
    sorted
    |> Array.map (fun (addr, _) -> $"{addr:x}")
    |> String.concat ","
    |> dbglog ManagerTid "OnCyclicDependency"
#endif
    let target =
      sorted (* If there's no ret instruction, it is likely non-returning *)
      |> Array.tryFind (fun (_, bld) -> not (hasReturnNode bld.Context))
      |> Option.defaultValue (Array.head sorted)
      |> snd
#if CFGDEBUG
    dbglog ManagerTid "OnCyclicDependency"
    <| $"target = {target.EntryPoint:x}"
#endif
    target

  let isNoReturnAbsVertex (v: IVertex<LowUIRBasicBlock>) =
    v.VData.Internals.IsAbstract &&
    v.VData.Internals.AbstractContent.ReturningStatus = NoRet

  /// Checks if the block of the given instructions is padding that runs on into
  /// the code past it, such as the nops that align a loop, rather than a trap,
  /// which ends the code before it.
  let isPaddingRunningOn (rules: ICFGRecoveryRules<_, _>) instrs =
    Array.forall rules.IsPadding instrs
    && not ((Array.last instrs: IInstruction).IsTerminator null)

  /// Checks if the gap at the given address holds no code of the function of
  /// the given context: that of another function, as the call frame information
  /// tells, data, as the rules tell, or padding, as isPaddingRunningOn tells of
  /// the block that starts there. Nothing leads to such padding, while it leads
  /// to the code past it, as if there were one more way in there.
  let holdsNoCode ctx (rules: ICFGRecoveryRules<_, _>) gapAddr =
    let factory = (ctx: CFGBuildingContext<_, _>).BBLFactory
    FrameEvidence.isInLaterFrame ctx.BinHandle ctx.FunctionAddress gapAddr
    || rules.RefutesGap(ctx, gapAddr)
    || match factory.TryFind(ProgramPoint(gapAddr, 0)) with
       | Ok bbl -> isPaddingRunningOn rules bbl.Internals.Instructions
       | Error _ -> false

  /// Goes on with the next gap of the function that is worth analyzing, if any,
  /// once the code of the last one is built. The function finishes only after
  /// the last gap, as finishing it goes through all of its code, while a big
  /// function may have thousands of gaps, and what it would tell in between,
  /// the next gap changes. The gaps end where the first fragment within the
  /// range of the function starts, as code there is what another function
  /// jumps to, rather than code that only a table of this function may reach,
  /// or else where the next function starts.
  let startNextGapAnalysis (ctx: CFGBuildingContext<_, _>) queue =
    let gapEnd =
      match ctx.ManagerChannel.GetFragmentEntriesWithin ctx.FunctionAddress with
      | [||] -> ctx.ManagerChannel.GetNextFunctionAddress ctx.FunctionAddress
      | entries -> Some entries[0]
    match ctx.TryFindGap gapEnd with
    | Some gap ->
      (queue: CFGActionQueue).Push(StartGapAnalysis gap)
      queue.Push EndGapAnalysis
    | None ->
      ()

  /// Tries to fill a no-return fall-through edge if applicable. This recovers a
  /// fall-through edge from an abstract no-return vertex to the next vertex,
  /// which may be missing due to our precise analysis of no-return functions
  /// whereas a compiler may have generated a fall-through edge after a call to
  /// a no-return function.
  let recoverNoReturnFallThroughEdge (ctx: CFGBuildingContext<_, _>) v =
    let g = ctx.CFG
    let addr = (v: IVertex<LowUIRBasicBlock>).VData.Internals.BlockAddress
    let succOfMaybePred =
      ctx.TryFindBlockBeforeGap addr
      |> Option.bind (fun pred -> Array.tryExactlyOne <| g.GetSuccs pred)
    match succOfMaybePred with
    | Some(succOfMaybePred) when isNoReturnAbsVertex succOfMaybePred ->
      g.AddEdge(succOfMaybePred, v, NoReturnFallThroughEdge)
    | _ ->
      ()

  /// Checks if the function that the given builder has built jumps to code
  /// without calling it as its tail, while the rules now take the jump for a
  /// tail call to a function there. The rules may keep a jump to an entry
  /// within its function on purpose, as one to a part that a compiler split
  /// off the function, which building the function again would keep so.
  let missesTailCall rules (builder: ICFGBuildable<_, _>) =
    let ctx = builder.Context
    findUncalledJumps rules ctx |> Array.exists (callsEntryAsTail ctx rules)

  /// Finds the functions that jump to code without calling it as their tail,
  /// as they jumped there before a function came to light there: they took
  /// its code for their own, within their range or in a fragment out of it,
  /// or left it out as lying past the next function. Built again, they call
  /// it as their tail, as the rules take the jump for a tail call now, as a
  /// call has told that a function starts there. Without the call frame
  /// information of every function, a function comes to light only as code
  /// calls it, which may be after a jump there has been built. The manager
  /// finds them once every builder is done, answering itself what the rules
  /// ask it, and checks the functions in parallel, as each check reads only
  /// its own function and what the manager answers, which no builder changes
  /// then. Each check tells its function whatever the other given builders
  /// are, as findRevisionInputs names what it reads.
  let findFunctionsMissingTailCalls rules builders =
    let isToRebuild (builder: IFunctionBuilder) =
      match builder with
      | :? ICFGBuildable<'FnCtx, 'GlCtx> as built ->
        built.BuilderState = Finished && missesTailCall rules built
      | _ ->
        false
    builders
    |> ParallelArray.filter isToRebuild
    |> Array.map (fun builder -> builder.EntryPoint)

  /// Returns where the jumps go that the function of the given context builds
  /// without calling a function there, which is what the check of
  /// findFunctionsMissingTailCalls asks the manager about, besides where the
  /// next function starts: a function that starts at one of them since may
  /// be one that a jump calls as its tail.
  let findRevisionInputs rules ctx =
    findUncalledJumps rules ctx
    |> Array.map (fun struct (_, callee) -> callee)
    |> Array.distinct

  /// Finds the functions that hold code, or left out code, past where the
  /// next function starts, as they built the code before that function came
  /// to light in between, whether they had finished by then or not. Built
  /// again, each ends where that function starts, as it would, had that
  /// function come to light first, so that what it builds does not depend on
  /// which came first.
  let findFunctionsPastNewNext<'FnCtx, 'GlCtx> (builders: IFunctionBuilder[]) =
    let isToRebuild (builder: IFunctionBuilder) =
      match builder with
      | :? ICFGBuildable<'FnCtx, 'GlCtx> as built ->
        built.BuilderState = Finished && reachesCodePastNewNext built.Context
      | _ ->
        false
    builders
    |> ParallelArray.filter isToRebuild
    |> Array.map (fun builder -> builder.EntryPoint)
