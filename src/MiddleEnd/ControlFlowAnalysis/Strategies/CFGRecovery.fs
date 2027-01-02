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
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies.CFGRecoveryCommon

[<AutoOpen>]
module private CFGRecovery =
  let onAction (ctx: CFGBuildingContext<_, _>)
               cfgRec
               rules
               queue
               syscallAnalysis
               jmptblAnalysis
               sretAnalysis
               useTCHeuristic
               (action: CFGAction) =
    match action with
    | InitiateCFG ->
      let fnAddr = ctx.FunctionAddress
#if CFGDEBUG
      dbglog ctx.ThreadID (nameof InitiateCFG) $"{fnAddr:x}"
#endif
      let pp = ProgramPoint(fnAddr, 0)
      noteNextAtStart ctx
      match scanFromEntry ctx with
      | Ok _ ->
        buildCFG ctx cfgRec rules syscallAnalysis useTCHeuristic queue [| pp |]
      | Error e ->
        FailStop e
    | ExpandCFG pps ->
#if CFGDEBUG
      let targets = pps |> Seq.map (fun pp -> $"{pp}") |> String.concat ";"
      dbglog ctx.ThreadID (nameof ExpandCFG)
      <| $"{targets} @ {ctx.FunctionAddress:x}"
#endif
      buildCFG ctx cfgRec rules syscallAnalysis useTCHeuristic queue pps
    | MakeCall(callSite, calleeAddr, calleeInfo) ->
#if CFGDEBUG
      dbglog ctx.ThreadID (nameof MakeCall)
      <| $"{ctx.FunctionAddress:x} to {calleeAddr:x}"
#endif
      connectCallEdge ctx cfgRec rules callSite calleeAddr calleeInfo false
    | MakeTlCall(callSite, calleeAddr, calleeInfo) ->
#if CFGDEBUG
      dbglog ctx.ThreadID (nameof MakeTlCall)
      <| $"{ctx.FunctionAddress:x} to {calleeAddr:x}"
#endif
      connectCallEdge ctx cfgRec rules callSite calleeAddr calleeInfo true
    | MakeIndCall(callsiteAddr) ->
#if CFGDEBUG
      dbglog ctx.ThreadID (nameof MakeIndCall)
      <| $"{callsiteAddr:x} @ {ctx.FunctionAddress:x}"
#endif
      connectIndirectCallEdge ctx sretAnalysis cfgRec rules callsiteAddr
    | MakeSyscall(callsiteAddr, isExit) ->
#if CFGDEBUG
      dbglog ctx.ThreadID (nameof MakeSyscall) $"{ctx.FunctionAddress:x}"
#endif
      connectSyscallEdge ctx syscallAnalysis cfgRec callsiteAddr isExit
    | MakeIndEdges insAddr ->
#if CFGDEBUG
      dbglog ctx.ThreadID (nameof MakeIndEdges)
      <| $"{insAddr:x} @ {ctx.FunctionAddress:x}"
#endif
      recoverIndirectBranches ctx rules jmptblAnalysis queue insAddr
    | RetryIndEdges(insAddr, numEdges) ->
#if CFGDEBUG
      dbglog ctx.ThreadID (nameof RetryIndEdges)
      <| $"{insAddr:x} @ {ctx.FunctionAddress:x}"
#endif
      retryIndirectBranches ctx rules jmptblAnalysis queue insAddr numEdges
    | WaitForCallee calleeAddr ->
#if CFGDEBUG
      dbglog ctx.ThreadID (nameof WaitForCallee)
      <| $"{ctx.FunctionAddress:x} waits for {calleeAddr:x}"
#endif
      if not (ctx.PendingCallActions.ContainsKey calleeAddr) then
#if CFGDEBUG
        dbglog ctx.ThreadID (nameof WaitForCallee) "-> move on"
#endif
        MoveOn
      elif isFailedBuilding ctx calleeAddr then
#if CFGDEBUG
        dbglog ctx.ThreadID (nameof WaitForCallee) "-> failstop"
#endif
        FailStop ErrorCase.FailedToRecoverCFG
      else
#if CFGDEBUG
        dbglog ctx.ThreadID (nameof WaitForCallee) "-> wait"
#endif
        Wait (* yet resolved *)
    | StartTblRec(jmptbl, idx, dstAddr) ->
#if CFGDEBUG
      let fnAddr = ctx.FunctionAddress
      dbglog ctx.ThreadID (nameof StartTblRec)
      <| $"{jmptbl.InsAddr:x}[{idx}] -> {dstAddr:x} @ {fnAddr:x}"
#endif
      assert (if not jmptbl.IsSingleEntry then true else idx = 0)
      ctx.EnterJumpTableEntry(jmptbl.TableAddress, idx)
      recoverJumpTableEntry ctx cfgRec rules idx jmptbl dstAddr
    | EndTblRec(jmptbl, idx) ->
#if CFGDEBUG
      dbglog ctx.ThreadID (nameof EndTblRec)
      <| $"{jmptbl.InsAddr:x}[{idx}] @ {ctx.FunctionAddress:x}"
#endif
      jmptbl.NumEntries <- idx + 1
      ctx.SetJumpTable jmptbl
      ctx.LeaveJumpTableEntry()
      sendJmpTblRecoverySuccess ctx rules queue jmptbl idx
    | UpdateCallEdges(calleeAddr, calleeInfo) ->
#if CFGDEBUG
      let noret, unwinding = calleeInfo.Status, calleeInfo.Unwinding
      let fnAddr = ctx.FunctionAddress
      dbglog ctx.ThreadID (nameof UpdateCallEdges)
      <| $"{calleeAddr:x} changed to ({noret}:{unwinding}) @ {fnAddr:x}"
#endif
      updateCallEdges ctx cfgRec calleeAddr calleeInfo
    | ResumeAnalysis(_) ->
      Terminator.impossible ()
    | StartGapAnalysis(addr) when holdsNoCode ctx rules addr ->
      (* Nothing is built for a gap without code, so none of it needs rolling
         back, as a failed gap analysis does. *)
      assert (ctx.GapToAnalyze.IsNone)
      ctx.GapToAnalyze <- Some(addr)
      ctx.NotesToUpdate.GapsWithoutCode.Add addr |> ignore
      MoveOn
    | StartGapAnalysis(addr) ->
      assert (ctx.GapToAnalyze.IsNone)
      ctx.GapToAnalyze <- Some(addr)
      match scanBBLs ctx [ addr ] with
      | Ok(_) ->
        let pp = ProgramPoint(addr, 0)
        let v = getVertex ctx cfgRec pp
        ctx.CFG.AddRoot(v)
        recoverNoReturnFallThroughEdge ctx v
        buildCFG ctx cfgRec rules syscallAnalysis useTCHeuristic queue [ pp ]
      | Error e ->
        FailStop e
    | EndGapAnalysis ->
      assert (ctx.GapToAnalyze.IsSome)
      ctx.GapToAnalyze <- None
      startNextGapAnalysis ctx queue
      MoveOn

/// Represents a base strategy for building a CFG.
type CFGRecovery<'FnCtx, 'GlCtx
  when 'FnCtx :> IResettable
  and 'FnCtx: (new: unit -> 'FnCtx)
  and 'GlCtx: (new: unit -> 'GlCtx)>
  public(summarizer: IFunctionSummarizable<'FnCtx, 'GlCtx>,
         jmptblAnalysis: IJmpTableAnalyzable<'FnCtx, 'GlCtx>,
         sretAnalysis: ISRetAnalyzable<'FnCtx, 'GlCtx>,
         syscallAnalysis: ISyscallAnalyzable,
         postAnalysis: ICFGAnalysis<_>,
         options: CFGRecoveryOptions) as this =

  /// Returns the given rules of an architecture, along with them as the
  /// recovery follows them in a binary whose symbols name every function.
  let withKnownEntries (rules: ICFGRecoveryRules<'FnCtx, 'GlCtx>) =
    rules, KnownEntryRules<'FnCtx, 'GlCtx> rules :> ICFGRecoveryRules<_, _>

  let defaultRules = withKnownEntries (CFGRecoveryRules<'FnCtx, 'GlCtx>())

  let intelRules = withKnownEntries (IntelCFGRecoveryRules<'FnCtx, 'GlCtx>())

  let arm32Rules = withKnownEntries (ARM32CFGRecoveryRules<'FnCtx, 'GlCtx>())

  let mipsRules = withKnownEntries (MIPSCFGRecoveryRules<'FnCtx, 'GlCtx>())

  let riscvRules = withKnownEntries (RISCVCFGRecoveryRules<'FnCtx, 'GlCtx>())

  let ppcRules = withKnownEntries (PPCCFGRecoveryRules<'FnCtx, 'GlCtx>())

  let m68kRules = withKnownEntries (M68KCFGRecoveryRules<'FnCtx, 'GlCtx>())

  let s390Rules = withKnownEntries (S390CFGRecoveryRules<'FnCtx, 'GlCtx>())

  let sparcRules = withKnownEntries (SPARCCFGRecoveryRules<'FnCtx, 'GlCtx>())

  let alphaRules = withKnownEntries (AlphaCFGRecoveryRules<'FnCtx, 'GlCtx>())

  let pariscRules = withKnownEntries (PARISCCFGRecoveryRules<'FnCtx, 'GlCtx>())

  let sh4Rules = withKnownEntries (SH4CFGRecoveryRules<'FnCtx, 'GlCtx>())

  /// Returns the rules for the architecture of the binary that the given
  /// context builds a function of, as the recovery follows them where it
  /// knows every function up front if it does. The binary tells, rather than
  /// the ISA that the strategy may be made with, as a strategy made without
  /// one serves a binary of any architecture.
  let rulesOf (ctx: CFGBuildingContext<'FnCtx, 'GlCtx>) =
    let rules, knownEntryRules =
      match ctx.BinHandle.ISA with
      | Intel -> intelRules
      | ARM32 -> arm32Rules
      | MIPS -> mipsRules
      | RISCV -> riscvRules
      | PPC -> ppcRules
      | M68K -> m68kRules
      | S390 -> s390Rules
      | SPARC -> sparcRules
      | Alpha -> alphaRules
      | PARISC -> pariscRules
      | SH4 -> sh4Rules
      | _ -> defaultRules
    if ctx.KnowsAllEntries then knownEntryRules else rules

  interface ICFGRecovery<'FnCtx, 'GlCtx> with
    member _.Summarizer with get() = summarizer

    member _.ActionPrioritizer with get() = prioritizer

    member _.RecoveryTargets with get() = options.RecoveryTargets

    member _.CreateFunctionContext() = new 'FnCtx()

    member _.ResetFunctionContext fnCtx = fnCtx.Reset()

    member _.CreateGlobalContext() = new 'GlCtx()

    member _.AnalyzeIndirectJump(ctx, srcVertex) =
      let insAddr = srcVertex.VData.Internals.LastInstruction.Address
      let callsite = LeafCallSite insAddr
      addCallerVertex ctx callsite srcVertex
      pushAction ctx <| MakeIndEdges insAddr
      None

    member _.AnalyzeIndirectCondJump(_, _) = None

    member _.OnAction(ctx, queue, action) =
      onAction ctx
               this
               (rulesOf ctx)
               queue
               syscallAnalysis
               jmptblAnalysis
               sretAnalysis
               options.UseTailcallHeuristic
               action

    member _.OnCreate ctx =
      let rules = rulesOf ctx
      ctx.ForgetsWrittenSlots <- rules.ForgetsWrittenSlots ctx
      ctx.TracksPointerWrites <- rules.TracksPointerWrites ctx
      ctx.FoldsIndexOffsetIntoLoad <- rules.FoldsIndexOffsetIntoLoad ctx
      ctx.TracksGlobalPointers <- rules.TracksGlobalPointers ctx

    member _.OnFinish ctx = onFinish ctx this (rulesOf ctx) postAnalysis

    member _.OnCyclicDependency deps = onCyclicDependency deps

    member _.OnAddVertex(ctx, vertex) =
      if not options.UseSSA then markVertexAsPendingForAnalysis ctx vertex
      else ()

    member _.OnAddEdge(ctx, _srcVertex, dstVertex, _edgeKind) =
      if not options.UseSSA then markVertexAsPendingForAnalysis ctx dstVertex
      else ()
      rejudgeConditionalCall ctx dstVertex

    member _.OnRemoveVertex(ctx, vertex) =
      markVertexAsRemovalForAnalysis ctx vertex

    member _.FindCandidatesForPostProcessing _ = [||]

  interface ICFGRevisingStrategy<'FnCtx, 'GlCtx> with
    (* Without the heuristic, no jump calls a function, so building a function
       again would follow the same jumps within it, up to where the next
       function starts. *)
    member _.FindFunctionsToRebuild builders =
      let tryContextOf (builder: IFunctionBuilder) =
        match builder with
        | :? ICFGBuildable<'FnCtx, 'GlCtx> as built -> Some built.Context
        | _ -> None
      let pastNewNext = findFunctionsPastNewNext<'FnCtx, 'GlCtx> builders
      match Array.tryPick tryContextOf builders with
      | Some ctx when options.UseTailcallHeuristic ->
        let rules = rulesOf ctx
        Array.concat
          [ rules.FindFunctionsMissingTailCalls builders; pastNewNext ]
        |> Array.distinct
      | _ ->
        pastNewNext

  interface ICFGRejudgingStrategy<'FnCtx, 'GlCtx> with
    member _.FindNeverReturningCalls(built, neverReturns) =
      match Array.tryHead built with
      | Some b ->
        let hdl = b.Context.BinHandle
        PointedCalls.findNeverReturning hdl built neverReturns
      | None ->
        [||]

  interface ICFGSelectiveRevisingStrategy<'FnCtx, 'GlCtx> with
    member _.TryFindRevisionInputs builder =
      if options.UseTailcallHeuristic then
        (rulesOf builder.Context).TryFindRevisionInputs builder.Context
      else
        Some [||]

  /// Creates the strategy with the default options.
  new() = CFGRecovery(CFGRecoveryOptions.Default)

  /// Creates the strategy with the given options.
  new(options: CFGRecoveryOptions) =
    let sretAnalysis =
      SRetAnalysis() :> ISRetAnalyzable<_, _>
    CFGRecovery(sretAnalysis, options)

  /// Creates the strategy with the given options and the struct return (sret)
  /// analysis that suits the given ISA.
  new(isa: ISA, options: CFGRecoveryOptions) =
    let sretAnalysis: ISRetAnalyzable<'FnCtx, 'GlCtx> =
      match isa with
      | X86 -> Intel32SRetAnalysis()
      | _ -> SRetAnalysis()
    CFGRecovery(sretAnalysis, options)

  /// Creates the strategy with the given struct return analysis and options,
  /// along with the default analyses for the rest.
  new(sretAnalysis, options: CFGRecoveryOptions) =
    let summarizer = FunctionSummarizer()
    let syscallAnalysis = SyscallAnalysis()
    let calleeAnalyses =
      (CalleeClobberAnalysis() :> ICFGAnalysis<unit -> unit>)
      <+> PointerWriteAnalysis()
    let jmptblAnalysis, postAnalysis =
      if options.UseSSA then
        let ssaLifter = SSALifter() :> ICFGAnalysis<_>
        let onlyGraph (r: SSACFGWithDominance) = r.Graph
        let ssaOnly = ICFGAnalysis.map onlyGraph ssaLifter
        let jmpTableAnalysis =
          JmpTableAnalysis(Some ssaOnly) :> IJmpTableAnalyzable<_, _>
        let noret = ssaLifter <+> CondAwareNoretAnalysis()
        jmpTableAnalysis, noret <+> calleeAnalyses
      else
        let jmpTableAnalysis =
          JmpTableAnalysis None :> IJmpTableAnalyzable<_, _>
        let noret = CondAwareNoretAnalysis() :> ICFGAnalysis<unit -> unit>
        jmpTableAnalysis, noret <+> calleeAnalyses
    CFGRecovery(summarizer,
                jmptblAnalysis,
                sretAnalysis,
                syscallAnalysis,
                postAnalysis,
                options)

/// Represents a base strategy for building a CFG without any customizable
/// context.
type CFGRecovery =
  inherit CFGRecovery<DummyContext, DummyContext>

  /// Creates the strategy with the default options.
  new() = { inherit CFGRecovery<DummyContext, DummyContext>() }

  /// Creates the strategy with the given options.
  new(options: CFGRecoveryOptions) =
    { inherit CFGRecovery<DummyContext, DummyContext>(options) }

  /// Creates the strategy with the given options and the struct return (sret)
  /// analysis that suits the given ISA.
  new(isa: ISA, options: CFGRecoveryOptions) =
    { inherit CFGRecovery<DummyContext, DummyContext>(isa, options) }

  /// Creates the strategy with the given struct return analysis and options,
  /// along with the default analyses for the rest.
  new(sretAnalysis: ISRetAnalyzable<DummyContext, DummyContext>,
      options: CFGRecoveryOptions) =
    { inherit CFGRecovery<DummyContext, DummyContext>(sretAnalysis, options) }

  /// Creates the strategy with the given analyses and options.
  new(summarizer,
      jmptblAnalysis,
      sretAnalysis,
      syscallAnalysis,
      postAnalysis,
      options: CFGRecoveryOptions) =
    { inherit CFGRecovery<DummyContext, DummyContext>(summarizer,
                                                      jmptblAnalysis,
                                                      sretAnalysis,
                                                      syscallAnalysis,
                                                      postAnalysis,
                                                      options) }
