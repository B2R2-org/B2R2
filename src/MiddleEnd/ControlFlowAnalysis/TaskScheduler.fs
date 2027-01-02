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

namespace B2R2.MiddleEnd.ControlFlowAnalysis

open System.Collections.Generic
open B2R2
open B2R2.MiddleEnd.ControlFlowGraph

/// Represents whether every builder has finished, which tells the task manager
/// whether the recovery may end.
type internal TerminationStatus<'FnCtx, 'GlCtx> =
  /// Everything is finished and there's no forcefully terminated builders.
  | AllDone
  /// Everything is finished, but there are some builders that are forcefully
  /// terminated, which need to be reanalyzed.
  | ForceTerminated of ICFGBuildable<'FnCtx, 'GlCtx>[]
  /// Not all builders are finished.
  | YetDone

/// Represents the scheduler at the heart of the task manager, which runs on an
/// agent of its own. It handles every command that the builders post to the
/// manager, hands the builders to build to the task workers, keeps track of
/// the dependencies among functions, and decides when the recovery ends.
type internal TaskScheduler<'FnCtx, 'GlCtx>
  public(builders: CFGBuilderTable<'FnCtx, 'GlCtx>,
         strategy: ICFGBuildingStrategy<'FnCtx, 'GlCtx>,
         taskStream: TaskWorkerCommandStream<'FnCtx, 'GlCtx>,
         dependenceMap: FunctionDependenceMap,
         identification: IIncrementalFunctionIdentifiable option) =

  /// Globally maintained context. This context can only be accessed through a
  /// Command.
  let mutable globalCtx = strategy.CreateGlobalContext()

  let workingSet = HashSet<Addr>()

  /// The builders that a worker builds now, from when the manager hands one
  /// over until it reports, whose code may change at any moment.
  let building = HashSet<Addr>()

  /// The tail calls of each function, as findTailCalls finds them, which the
  /// manager reads again and again while the function stays the same: its
  /// builder forgets them as a worker builds it, as it reports, and as it
  /// starts over, while a builder that no worker builds keeps its code.
  let tailCallsCache = Dictionary<Addr, (Addr * LowUIRBasicBlock[])[]>()

  /// The requests that wait for each builder to stop building, by its entry
  /// point. Another builder posts one when it wants to update the status of
  /// this builder while this builder is running.
  let delayedRequests = Dictionary<Addr, Queue<DelayedBuilderRequest>>()

  /// Functions whose recovery raised an unexpected exception.
  let failures = List<CFGRecoveryFailure>()

  /// Errors that broke the scheduler itself, which abort the whole recovery.
  let fatalErrors = List<exn>()

  /// Whether the recovery is yet to build every function through, or the
  /// identification may still find functions in what has been built. Gap
  /// analysis waits until then, since a gap may hold such a function, or be
  /// none: code past a call seems to be one as long as the recovery takes the
  /// callee to return nowhere, to get out of a cycle of calls.
  let mutable isIdentifying = true

  /// The identification as one that reads each function as soon as it is
  /// built, if it is one.
  let eagerIdentification =
    match identification with
    | Some(:? IEagerFunctionIdentifiable as eager) -> Some eager
    | _ -> None

  /// Functions with a jump table that finished while gap analysis waited.
  let functionsAwaitingGaps = HashSet<Addr>()

  /// Functions that start only on a guess of the identification. A call or the
  /// identification proves one, which then is a function like any other.
  let guessedEntries = HashSet<Addr>()

  /// The guessed entries that the identification guessed, which no jump calls,
  /// and which a function that runs on into their code refutes.
  let identifiedGuesses = HashSet<Addr>()

  /// Addresses where a guess that a function starts has been given up. A jump
  /// there stays within its function, unless a call proves a function there
  /// after all.
  let refutedEntries = HashSet<Addr>()

  /// The instruction sets that calls say the guesses start in that were being
  /// built, or were yet to be, as the calls came to light.
  let statedModes = Dictionary<Addr, ARM32Mode>()

  /// The functions that calls led to whose building failed, which bound the
  /// functions around them only while a function calls them.
  let failedCallees = HashSet<Addr>()

  /// The watch over the ways into the fragments and the presumed functions.
  let fragmentWatch = FragmentWatch(builders, dependenceMap)

  /// The fragments built since the check for those that overlap.
  let builtFragments = HashSet<Addr>()

  /// Where fragments started to overlap, each the entry of a fragment since.
  let overlapStarts = HashSet<Addr>()

  /// The presumed functions that turned out none, which stay fragments from
  /// then on, whatever jump shows a function there again, unless a call or
  /// the identification proves one.
  let doubtedEntries = HashSet<Addr>()

  /// The builders that may have yet to finish or fail, which the check for the
  /// end of the recovery reads instead of every builder: those that have left
  /// either state since the check last found them there.
  let unsettled = HashSet<Addr>()

  /// What has changed among the builders since the last revision.
  let changesSinceRevision = BuilderChanges()

  /// What has changed among the builders since the last identification.
  let changesSinceIdentification = BuilderChanges()

  /// The indirect calls that the recovery once took never to return, but that
  /// turned out to return.
  let returningCalls = HashSet<Addr>()

  /// The functions that turned out to return less than the recovery had told
  /// their callers.
  let loweredFunctions = HashSet<Addr>()

  /// Tells whether any builder has changed since the recovery last judged the
  /// indirect calls on what all the functions tell together.
  let mutable hasChangedSinceJudgement = true

  /// The functions whose revision reads the builder at each address, which a
  /// revision after the recovery has only built functions anew reads to go
  /// through only those that read where the new functions start. None until
  /// a revision of every function makes it, and again once the recovery has
  /// changed more than it noted.
  let mutable revisionWatchers: RevisionWatchers option = None

  /// Whether the revising strategy names what the revision of each function
  /// reads, as far as the recovery has asked it.
  let mutable revisesSelectively = true

  let mutable msgbox: Agent<TaskManagerCommand<'FnCtx, 'GlCtx>> | null = null

  /// Notes that the given builder leaves its state, for the check for the end
  /// of the recovery and for the next revision and identification.
  let noteChange (builder: ICFGBuildable<_, _>) =
    unsettled.Add builder.EntryPoint |> ignore
    hasChangedSinceJudgement <- true
    changesSinceRevision.Note builder
    changesSinceIdentification.Note builder

  /// Notes that a guess has been given up or brought back, which changes what
  /// the manager tells of its address beyond what any builder state tells.
  let noteGuessChange () =
    changesSinceRevision.Spoil()
    changesSinceIdentification.Spoil()

  /// Makes the given finished builder build its function on from what it has.
  let reInitialize (builder: ICFGBuildable<_, _>) =
    noteChange builder
    builder.ReInitialize()

  /// Takes the given builder for one that builds no function.
  let invalidate (builder: ICFGBuildable<_, _>) =
    noteChange builder
    builder.Invalidate()

  /// Checks if the builder at the given address is that of a fragment that
  /// has retired, which builds nothing until it is revived, as if it had
  /// never come to light, whatever asks it to build again, such as a callee
  /// whose return its callers wait on.
  let isDormant addr = builders.IsRetired addr && builders.IsFragment addr

  /// Checks if building the function of the given builder is urgent: the
  /// builder has built a part of it, which it holds until it is done, or
  /// another function waits for it, holding a part of its own.
  let isUrgent (builder: ICFGBuildable<_, _>) =
    builder.Context.CFG.VertexCount > 0
    || dependenceMap.IsAwaited builder.EntryPoint

  /// Builds the function of the given builder, unless it is dormant, as
  /// isDormant tells.
  let assignCFGBuildingTaskNow (builder: ICFGBuildable<_, _>) =
    if isDormant builder.EntryPoint then
      ()
    else
      workingSet.Add builder.EntryPoint |> ignore
      building.Add builder.EntryPoint |> ignore
      tailCallsCache.Remove builder.EntryPoint |> ignore
      noteChange builder
      builder.Authorize()
      taskStream.Post(BuildCFG builder, isUrgent builder)

  let isBuilderFinished (builder: IFunctionBuilder) =
    builder.BuilderState = Finished || builder.BuilderState = ForceFinished

  /// Checks if the builder is being built or done with, so that there is
  /// nothing to schedule.
  let isBusyOrDone (builder: ICFGBuildable<_, _>) =
    match builder.BuilderState with
    | InProgress | Invalid | ForceFinished | Finished -> true
    | _ -> false

  let isFinished entryPoint =
    match builders.TryGetBuilder entryPoint with
    | Ok builder -> isBuilderFinished builder
    | Error _ -> false

  let toCalleeStatus = function
    | Ok(builder: IFunctionBuilder) ->
      match builder.BuilderState with
      | Invalid -> Failed
      | ForceFinished | Finished -> Built builder.CalleeInfo
      | _ -> Building
    | Error _ ->
      Failed

  /// Checks if a function starts at the given address: a builder builds one
  /// there, rather than a fragment, and has not failed, or a call or the
  /// identification proved that one starts there, which stays so, whatever
  /// its builder goes through.
  let isFunctionEntry addr =
    match builders.TryGetBuilder addr with
    | Ok builder ->
      not (builders.IsFragment addr)
      && (builder.BuilderState <> Invalid || builders.IsProven addr)
    | Error _ ->
      false

  /// Checks if a function is known to start at the given address, as
  /// isFunctionEntry tells, rather than presumed to.
  let isKnownFunctionEntry addr =
    isFunctionEntry addr && not (builders.IsPresumed addr)

  /// Checks if a function is known to start at the given callee, which a
  /// function other than itself and the given caller calls.
  let isCalledByOther callee caller =
    isKnownFunctionEntry callee
    && not (dependenceMap.AllCallersSatisfy(callee, fun addr -> addr = caller))

  let terminateWorkers () = taskStream.Close()

  /// Aborts the whole recovery, as the scheduler state can no longer be
  /// trusted.
  let abort e =
    fatalErrors.Add e
    terminateWorkers ()

  let scheduleCFGBuilding entryPoint = StartBuilding entryPoint |> msgbox.Post

  let startGapAnalysis (builder: ICFGBuildable<_, _>) addr =
    builder.Context.ActionQueue.Push(StartGapAnalysis addr)
    builder.Context.ActionQueue.Push EndGapAnalysis

  let resetBuilder (builder: ICFGBuildable<_, _>) =
    tailCallsCache.Remove builder.EntryPoint |> ignore
    fragmentWatch.NoteLosing builder.EntryPoint
    dependenceMap.RemoveCallEdgesFrom builder.EntryPoint
    delayedRequests.Remove builder.EntryPoint |> ignore
    noteChange builder
    builder.Reset strategy

  /// Restarts the builder, i.e., resets and reschedules it.
  let restartBuilder (builder: ICFGBuildable<_, _>) =
    resetBuilder builder
    scheduleCFGBuilding builder.EntryPoint

  /// Has the given request wait for the given builder to stop building.
  let delayRequest (builder: ICFGBuildable<_, _>) request =
    match delayedRequests.TryGetValue builder.EntryPoint with
    | true, requests -> requests.Enqueue request
    | false, _ -> delayedRequests[builder.EntryPoint] <- Queue [ request ]

  /// Takes the first of the requests that wait for the given builder, if any
  /// does.
  let tryTakeDelayedRequest (builder: ICFGBuildable<_, _>) =
    match delayedRequests.TryGetValue builder.EntryPoint with
    | true, requests ->
      let request = requests.Dequeue()
      if requests.Count > 0 then ()
      else delayedRequests.Remove builder.EntryPoint |> ignore
      Some request
    | false, _ ->
      None

  /// Conditionally restarts (resets and reloads) the builder based on its
  /// state. If the builder is currently building, then it will send a delayed
  /// request to the builder to reset itself after the current building process
  /// is done. N.B. the BuilderState is not a reliable indicator of the
  /// builder's status especially when the manager is handling the result of the
  /// builder. Thus, this function should be only used for builders that are not
  /// currently handled by the manager.
  let restartBuilderIfNotInProgress (builder: ICFGBuildable<_, _>) =
    if builder.BuilderState <> InProgress then restartBuilder builder
    else delayRequest builder ResetBuilder

  /// Builds the function of the given builder again with no regard to whether
  /// it was found to return before, as a call in it turned out not to. The
  /// recovery otherwise keeps every way to return that it has once found, so
  /// that it comes to an end.
  let restartToLower (builder: ICFGBuildable<_, _>) =
    builder.Context.NonReturningStatus <- UnknownNoRet
    restartBuilderIfNotInProgress builder

  let jumpTables = JumpTableCoordinator(builders, restartBuilderIfNotInProgress)

  let rechargeActionQueue ctx callee calleeInfo =
    match (ctx: CFGBuildingContext<_, _>).TakePendingCallActions callee with
    | None ->
      false
    | Some actions ->
      let callerActionQueue = ctx.ActionQueue
      actions
      |> Seq.map (function
        | MakeCall(callSite, callee, _) ->
          MakeCall(callSite, callee, calleeInfo)
        | MakeTlCall(callSite, callee, _) ->
          MakeTlCall(callSite, callee, calleeInfo)
        | _ ->
          Terminator.impossible ())
      |> Seq.iter callerActionQueue.Push
      true

  let notifySuccessToCaller calleeAddr calleeInfo callerAddr =
    let callerBuilder = builders[callerAddr]
    assert (calleeInfo.Status <> UnknownNoRet)
    assert (callerBuilder.BuilderState <> Invalid)
#if CFGDEBUG
    dbglog ManagerTid "NotifySuccess" $"{calleeAddr:x} -> {callerAddr:x}"
#endif
    match callerBuilder.BuilderState with
    | InProgress ->
      NotifyCalleeSuccess(calleeAddr, calleeInfo) |> delayRequest callerBuilder
    | _ ->
      if rechargeActionQueue callerBuilder.Context calleeAddr calleeInfo then
        assignCFGBuildingTaskNow callerBuilder
      else
        ()

  /// Returns the builder of the function at the given address, if the binary
  /// defines one there, rather than an external function.
  let tryGetBuildable addr =
    match builders.TryGetBuilder addr with
    | Ok(:? ICFGBuildable<'FnCtx, 'GlCtx> as builder) -> Some builder
    | _ -> None

  /// Returns where the closest function past the given address starts: the
  /// next function of the builder there, if one is, as it keeps it.
  let findNextFunctionAddress addr =
    match builders.TryGetBuilder addr with
    | Ok builder -> builder.NextFunctionAddress
    | Error _ -> builders.TryFindBoundingEntryAfter addr

  /// Returns where the fragments start, but the retired ones, within the range
  /// of the builder at the given address, past the address.
  let findFragmentEntriesWithin addr =
    builders.FindFragmentEntriesWithin(addr, findNextFunctionAddress addr)

  /// Returns where the function starts that the code at the given address lies
  /// amid, as the closest function below it that the binary defines.
  let tryFindHostOf addr =
    builders.TryFindBoundingEntryBefore addr
    |> Option.filter (tryGetBuildable >> Option.isSome)

  /// Finds the tail calls of the function of the given builder, each as where
  /// it goes and the blocks that make it: those that it has made, and those
  /// that wait for what their callees turn out to be.
  let findTailCalls (builder: ICFGBuildable<_, _>) =
    let ctx = builder.Context
    let cfg = ctx.CFG
    let blocks =
      cfg.Vertices
      |> Array.map _.VData
      |> Array.filter (fun bbl -> not bbl.Internals.IsAbstract)
    let endsAt addr (bbl: LowUIRBasicBlock) =
      bbl.Internals.LastInstruction.Address = addr
    let blocksEndingAt (callSite: CallSite) =
      blocks |> Array.filter (endsAt callSite.CallSiteAddress)
    let made =
      cfg.Vertices
      |> Array.filter (fun v ->
        v.VData.Internals.IsAbstract
        && cfg.GetPredEdges v |> Array.exists (fun e -> e.Label = TailCallEdge))
      |> Array.map (fun v ->
        let preds = cfg.GetPreds v |> Array.map _.VData
        v.VData.Internals.BlockAddress, preds)
    let pending =
      ctx.PendingCallActions
      |> Seq.collect (fun (KeyValue(callee, actions)) ->
        actions
        |> Seq.choose (function
          | MakeTlCall(callSite, _, _) -> Some(callee, blocksEndingAt callSite)
          | _ -> None))
      |> Seq.toArray
    Array.append made pending

  /// Gets the tail calls of the function of the given builder, as
  /// findTailCalls finds them, reading the function anew only once it has
  /// changed, unless a worker builds it now.
  let getTailCalls (builder: ICFGBuildable<_, _>) =
    let entry = builder.EntryPoint
    if building.Contains entry then
      findTailCalls builder
    else
      match tailCallsCache.TryGetValue entry with
      | true, calls ->
        calls
      | false, _ ->
        let calls = findTailCalls builder
        tailCallsCache[entry] <- calls
        calls

  /// Checks if the function of the given builder reaches code at or past the
  /// given address, up to where its range ends: a block of it runs past where
  /// its range ended, or it calls such code as its tail, or the function that
  /// bounds it now, which may be a guess that only its jump made while the
  /// range ended at the address.
  let reachesAtOrPast (builder: ICFGBuildable<_, _>) addr =
    let next = builder.NextFunctionAddress
    let isAhead a = a >= addr && Option.forall (fun n -> a <= n) next
    builder.Context.BlocksPastBoundary
    |> Seq.exists (fun range -> range.Max >= addr)
    || getTailCalls builder |> Array.exists (fst >> isAhead)

  /// Builds again the function of the given builder, whose range has grown,
  /// forgetting what it found of its jump tables within its old range, unless
  /// it is being built, which has the tables in use.
  let restartGrownFunction (builder: ICFGBuildable<_, _>) =
    if builder.BuilderState <> InProgress then
      jumpTables.Forget builder.EntryPoint
      restartBuilder builder
    else
      delayRequest builder ResetBuilder

  /// Returns the builders of the closest function below the given address that
  /// the binary defines, and of the fragments between them, whose ranges end
  /// at the address if a function starts there.
  let findBuildersBefore addr =
    builders.FindFragmentsBefore addr
    |> Array.append (Option.toArray (tryFindHostOf addr))
    |> Array.choose tryGetBuildable

  /// Builds again the function that the given address bounded, now that the
  /// builder there has retired, if the function reached the code there: its
  /// range reaches further now, as do those of the fragments between them.
  let restartFunctionCutAt addr =
    findBuildersBefore addr
    |> Array.iter (fun prev ->
      if prev.BuilderState <> Invalid && reachesAtOrPast prev addr then
        restartGrownFunction prev
      else
        ())

  /// Checks if a block that the given builder has built holds the given
  /// address.
  let holdsCodeAt (builder: ICFGBuildable<_, _>) addr =
    builder.Context.CFG.Vertices
    |> Array.exists (fun v ->
      let bbl = v.VData.Internals
      not bbl.IsAbstract && bbl.Range.IsIncluding addr)

  /// Builds again the fragments that hold the code at the given entry of a
  /// fragment that has come to light or back, as a fragment goes on into
  /// another one where it reaches its entry, rather than takes in its code. A
  /// fragment that is being built is checked as it reports, as
  /// reachesNewFragment tells.
  let restartFragmentsHolding entry =
    for addr in builders.FindFragmentsBefore entry do
      match tryGetBuildable addr with
      | Some fragment
        when fragment.BuilderState <> InProgress
             && fragment.BuilderState <> Invalid
             && holdsCodeAt fragment entry ->
        restartBuilder fragment
      | _ ->
        ()

  /// Gives up the guess of the identification that a function starts where
  /// the given builder does, as its building failed or a function runs on
  /// into its code. The functions that call it as their tail build again, and
  /// their jumps there go on within them from then on, as does the function
  /// that the guess bounded, if it reached the code there.
  let giveUpGuess (builder: ICFGBuildable<_, _>) =
    let fnAddr = builder.EntryPoint
#if CFGDEBUG
    dbglog ManagerTid "GiveUpGuess" $"{fnAddr:x}"
#endif
    fragmentWatch.NoteLosing fnAddr
    let tempCallers = dependenceMap.RemoveTemporary fnAddr
    let confirmedCallers = dependenceMap.RemoveConfirmed fnAddr
    invalidate builder
    builders.Retire fnAddr
    guessedEntries.Remove fnAddr |> ignore
    identifiedGuesses.Remove fnAddr |> ignore
    refutedEntries.Add fnAddr |> ignore
    for callerFnAddr in Array.append tempCallers confirmedCallers do
      let caller = builders[callerFnAddr]
      if caller.BuilderState <> Invalid then
        restartBuilderIfNotInProgress caller
      else
        ()
    restartFunctionCutAt fnAddr

  /// Forgets the builder at the given address if it failed to build a
  /// function that nothing proved to start there, as a guess, rather than a
  /// fragment, as a function enters a fragment there: its failure tells
  /// nothing of the fragment, which may start in another instruction set, so
  /// the table builds the fragment anew in its place. A function that a call
  /// or the identification proved stays, as its code is broken, and so is
  /// the function that enters it. Returns whether the builder bounded the
  /// functions around it, as the function that it cut reaches further once
  /// the fragment, which bounds none, takes its place.
  let forgetFailedFunctionAt entry =
    match builders.TryGetBuilder entry with
    | Ok builder
      when builder.BuilderState = Invalid
           && not (builders.IsFragment entry)
           && not (builders.IsProven entry) ->
      jumpTables.Forget entry
      guessedEntries.Remove entry |> ignore
      identifiedGuesses.Remove entry |> ignore
      failedCallees.Remove entry |> ignore
      builders.IsBounding entry
    | _ ->
      false

  /// Takes the presumed function of the given builder, which is not being
  /// built, for a fragment from then on, as it turns out none, or as nothing
  /// shows it to be one any longer. It builds again as a fragment, and so
  /// does the function that it bounded, if that one reached the code there.
  let doubtPresumed (builder: ICFGBuildable<_, _>) =
    let entry = builder.EntryPoint
#if CFGDEBUG
    dbglog ManagerTid "DoubtPresumed" $"{entry:x}"
#endif
    doubtedEntries.Add entry |> ignore
    builders.Demote entry
    noteGuessChange ()
    jumpTables.Forget entry
    restartBuilder builder
    restartFunctionCutAt entry

  let rec rollback (builder: ICFGBuildable<_, _>) =
    if rollbackOnGapAnalysis builder || jumpTables.Rollback builder then
      restartBuilder builder
    elif builders.IsPresumed builder.EntryPoint then
      doubtPresumed builder
    elif guessedEntries.Contains builder.EntryPoint then
      giveUpGuess builder
    else
      let fnAddr = builder.EntryPoint
      fragmentWatch.NoteLosing fnAddr
      let tempCallers = dependenceMap.RemoveTemporary fnAddr
      let confirmedCallers = dependenceMap.RemoveConfirmed fnAddr
      let callers = Array.append tempCallers confirmedCallers
      invalidate builder (* the builder will stop later *)
      for callerFnAddr in callers do invalidateBuilder builders[callerFnAddr]

  /// Rolls back a builder that was performing a gap analysis, adding the gap
  /// address to the blacklist to avoid re-analyzing it.
  and rollbackOnGapAnalysis (builder: ICFGBuildable<_, _>) =
    match builder.Context.GapToAnalyze with
    | None ->
      false
    | Some(addr) ->
#if CFGDEBUG
      dbglog ManagerTid "Rollback for gap completion"
      <| $"{addr:x} @ {builder.EntryPoint:x}"
#endif
      builder.Context.NotesToUpdate.GapBlacklist.Add addr |> ignore
      true

  and invalidateBuilder builder =
#if CFGDEBUG
    dbglog ManagerTid "Invalidate" $"{builder.EntryPoint:x}"
#endif
    match builder.BuilderState with
    | ForceFinished -> ()
    | InProgress -> delayRequest builder Rollback
    | _ -> rollback builder

  /// Refutes the guess that a function starts at the given address. A builder
  /// that is building there gives it up once it reports its result.
  let refuteEntry addr =
    match builders.TryGetBuilder addr with
    | Ok builder when guessedEntries.Contains addr ->
      if refutedEntries.Add addr then noteGuessChange () else ()
      if builder.BuilderState <> InProgress then giveUpGuess builders[addr]
      else ()
    | Ok _ ->
      ()
    | Error _ ->
      guessedEntries.Remove addr |> ignore
      identifiedGuesses.Remove addr |> ignore

  /// Checks if a function refuted the guess that a function starts at the
  /// given address while it was being built.
  let isRefutedGuess addr =
    guessedEntries.Contains addr && refutedEntries.Contains addr

  let getAllStoppedCycle (cycleAddrs: Addr[]) =
    let tuples = Array.zeroCreate cycleAddrs.Length
    let mutable isAllStopped = true
    for i = 0 to cycleAddrs.Length - 1 do
      let addr = cycleAddrs[i]
      let builder = builders[addr]
      tuples[i] <- addr, builder
      if builder.BuilderState <> Stopped then isAllStopped <- false else ()
    done
    if isAllStopped then Ok tuples else Error ErrorCase.ItemNotFound

  /// Checks if the function of the given builder reaches a return in the code
  /// that it has built so far.
  let reachesReturn (builder: ICFGBuildable<_, _>) =
    let ctx = builder.Context
    LowUIRCFG.findOwnVertices ctx.CFG
    |> Array.exists (fun v ->
      let bbl = v.VData.Internals
      if bbl.IsAbstract then bbl.AbstractContent.ReturningStatus = NotNoRet
      else ctx.Returns bbl)

  /// Forcefully completes the target builder by under-approximating it as a
  /// "non-returning" function.
  let forceFinish (targetBuilder: ICFGBuildable<_, _>) =
    let nextStatus = targetBuilder.Context.NonReturningStatus
    let nextStatus = (* preserve old status so the algo terminates. *)
      if nextStatus = UnknownNoRet then NoRet else nextStatus
    let calleeInfo =
      { targetBuilder.Context.ToCalleeInfo() with Status = nextStatus }
    let calleeAddr = targetBuilder.EntryPoint
    resetBuilder targetBuilder
    targetBuilder.ForceFinish calleeInfo
    targetBuilder.Context.NonReturningStatus <- nextStatus
#if CFGDEBUG
    dbglog ManagerTid "CyclicDependencies"
    <| $"force finish {targetBuilder.EntryPoint:x}"
#endif
    dependenceMap.Confirm calleeAddr
    |> Array.filter (not << isFinished)
    |> Array.iter (notifySuccessToCaller calleeAddr calleeInfo)

  /// Forcefully completes the builder of a guess, taking it to return if its
  /// code reaches a return so far, as reachesReturn tells, where forceFinish
  /// would take it to return nowhere, and so the jumps that call it as their
  /// tail to lead nowhere either.
  let forceFinishGuess (builder: ICFGBuildable<_, _>) =
    let ctx = builder.Context
    if ctx.NonReturningStatus = UnknownNoRet && reachesReturn builder then
      ctx.NonReturningStatus <- NotNoRet
    else
      ()
    forceFinish builder

  let checkAndResolveCyclicDependencies () =
    let deps = dependenceMap.GetCyclicDependencies()
    if Seq.isEmpty deps then
#if CFGDEBUG
      dbglog ManagerTid "CyclicDependencies" $"No cycle"
      builders.Values
      |> Array.iter (fun bld ->
        let state = bld.BuilderState
        if state <> Finished && state <> Invalid then
          let addr = bld.EntryPoint
          let forceFinished = bld.BuilderState = ForceFinished
          dbglog ManagerTid "Terminate" $"? {addr:x} ({state}, {forceFinished})"
        else
          ()
      )
#endif
      ()
    else
      deps
      |> Seq.iter (fun cycleAddrs ->
        match getAllStoppedCycle cycleAddrs with
        | Ok deps ->
          (* A guess is forced to finish first, rather than given up, as
             recursion ties a function to its callers as often as a wrong
             guess does. It is still a guess, built again once every builder
             is done. *)
          match Array.tryFind (fst >> guessedEntries.Contains) deps with
          | Some(_, guess) -> forceFinishGuess guess
          | None -> strategy.OnCyclicDependency deps |> forceFinish
        | Error _ ->
#if CFGDEBUG
          dbglog ManagerTid "CyclicDependencies" "No stopped cycle found yet."
#endif
          ()
      )

  /// Builds again the fragment at the given address that a proof, or a jump
  /// that shows a function there, has just made a function, if it has built
  /// or is building, as it stopped where other fragments start, while a
  /// function goes on into their code. One that failed stays failed, as its
  /// code is broken either way.
  let restartPromoted addr =
    match tryGetBuildable addr with
    | Some builder
      when builder.BuilderState <> Initialized
           && builder.BuilderState <> Invalid ->
      restartBuilderIfNotInProgress builder
    | _ ->
      ()

  /// Proves that a function starts at the given address, as a call or the
  /// identification shows: a fragment there is a function from now on, which
  /// bounds the functions around it and builds again as one, a guess there is
  /// a guess no more, and the builder that a given-up guess left there starts
  /// over.
  let proveEntry addr =
    if builders.Promote addr then
      noteGuessChange ()
      restartPromoted addr
    else
      ()
    match builders.TryGetBuilder addr with
    | Ok builder when refutedEntries.Contains addr ->
      if builder.BuilderState = Invalid then
        refutedEntries.Remove addr |> ignore
        noteGuessChange ()
        builders.Revive addr
        resetBuilder builders[addr]
      else
        ()
    | _ ->
      guessedEntries.Remove addr |> ignore
      identifiedGuesses.Remove addr |> ignore

  /// Tells whether a function that the identification finds at the given
  /// address is to be built: no builder starts there yet, or the one that a
  /// given-up guess left there starts over, as the identification proves it.
  let isToBuild addr =
    proveEntry addr
    match builders.TryGetBuilder addr with
    | Ok builder -> builder.BuilderState = Initialized
    | Error _ -> true

  /// Takes the code at the given address for a function on a guess of the
  /// identification, telling whether it is to be built: no builder starts
  /// there yet, and no guess there has been given up.
  let isGuessToBuild addr =
    if refutedEntries.Contains addr then
      false
    else
      match builders.TryGetBuilder addr with
      | Ok _ ->
        false
      | Error _ ->
        guessedEntries.Add addr |> ignore
        identifiedGuesses.Add addr |> ignore
        true

  /// Asks the identification for the functions that it guesses in the given
  /// functions besides those that it finds.
  let guessMore (guessing: IGuessingFunctionIdentifiable) recovered =
    guessing.GuessMore recovered
    |> Array.map builders.RegisterEntry
    |> Array.distinct
    |> Array.filter isGuessToBuild

  /// Keeps the functions that the identification finds at the given addresses
  /// that no builder starts at yet: a function that is built or failed to be
  /// needs no second start.
  let keepToBuild found =
    found
    |> Array.map builders.RegisterEntry
    |> Array.distinct
    |> Array.filter isToBuild

  /// Returns the function of every builder that has finished, but those that
  /// have retired. The builders are gone through, and each makes its
  /// function, in parallel, as no builder runs once every one is done.
  let collectRecovered () =
    builders.Values
    |> ParallelArray.choose (fun builder ->
      if builder.BuilderState = Finished
         && not (builders.IsRetired builder.EntryPoint) then
        ValueSome(builder.ToFunction())
      else
        ValueNone)

  /// Tells whether the builder at the given address, which was finished or not
  /// as the change tells, built its function anew since: it was not finished,
  /// and is now.
  let isAddition (struct (addr, wasFinished)) =
    match builders.TryGetBuilder addr with
    | Ok builder -> not wasFinished && builder.BuilderState = Finished
    | Error _ -> false

  /// Returns the functions of the builders that the given changes name, but
  /// those that have retired, in the order of their entries.
  let collectAdded (changes: struct (Addr * bool)[]) =
    changes
    |> Array.map (fun struct (addr, _) -> addr)
    |> Array.filter (not << builders.IsRetired)
    |> Array.sort
    |> Array.map (fun addr -> builders[addr].ToFunction())

  /// Finds the guesses of the identification that it refutes in the given
  /// functions, reading only those that are no guesses themselves.
  let findRefutedGuesses (identification: IGuessingFunctionIdentifiable) fns =
    let isProven (fn: Function) =
      not (fn.IsUnproven || guessedEntries.Contains fn.EntryPoint)
    match identification with
    | :? IRefutingFunctionIdentifiable as refuting
      when identifiedGuesses.Count > 0 ->
      let guesses = identifiedGuesses |> Seq.sort |> Seq.toArray
      refuting.RefuteGuesses(Array.filter isProven fns, guesses)
    | _ ->
      [||]

  /// Asks the identification for more functions in what has been built,
  /// keeping those that no builder starts at yet, and those that it guesses
  /// after them. The guesses that it refutes are given up last, as that may
  /// build functions again that it reads. An identification that keeps what it
  /// has gone through goes through only the functions that the recovery has
  /// built anew since the last time, as long as building them is all that has
  /// changed since.
  let identifyMore (identification: IIncrementalFunctionIdentifiable) =
    match identification, changesSinceIdentification.TryTake() with
    | :? IGuessingFunctionIdentifiable as guessing, _ ->
      let recovered = collectRecovered ()
      let refuted = findRefutedGuesses guessing recovered
      let found = keepToBuild (guessing.IdentifyMore recovered)
      let guessed = guessMore guessing recovered
      Array.iter refuteEntry refuted
      Array.append found guessed
    | :? ICumulativeFunctionIdentifiable as cumulative, Some changes
      when Array.forall isAddition changes ->
      keepToBuild (cumulative.IdentifyMoreSince(collectAdded changes))
    | _ ->
      keepToBuild (identification.IdentifyMore(collectRecovered ()))

  /// Tells whether building the function at the given address starts anything:
  /// its builder is yet to be built, or the table may make one there. A
  /// candidate that starts nothing would leave the recovery waiting for a
  /// result that never comes.
  let startsBuilding addr =
    match builders.TryGetBuilder addr with
    | Ok(:? ICFGBuildable<'FnCtx, 'GlCtx> as builder) ->
      not (isBusyOrDone builder)
    | Ok _ ->
      false
    | Error _ ->
      not builders.IsClosed

  /// Finds the functions that the strategy asks to build once every builder is
  /// done, as far as building them starts anything.
  let findPostProcessingCandidates () =
    strategy.FindCandidatesForPostProcessing builders.Values
    |> Array.filter startsBuilding

  /// Finds the functions to build once every builder is done: those that the
  /// identification finds while it identifies, or else those that the
  /// strategy asks for. Asking the strategy hands it every builder, which a
  /// big binary would copy in every round, so the strategy waits until the
  /// identification finds no more, as gap analysis does.
  let findMoreCandidates () =
    match identification with
    | Some identification when isIdentifying ->
      match identifyMore identification with
      | [||] -> findPostProcessingCandidates ()
      | found -> found
    | _ ->
      findPostProcessingCandidates ()

  /// Returns where the gaps of the function of the given builder end: where
  /// the first fragment in its range starts, as code there is what another
  /// function jumps to, rather than code that only a table of this function
  /// may reach, or else where the next function starts.
  let findGapEnd (builder: ICFGBuildable<_, _>) =
    let next = builder.NextFunctionAddress
    match builders.FindFragmentEntriesWithin(builder.EntryPoint, next) with
    | [||] -> next
    | entries -> Some entries[0]

  /// Finds the first gap of the function that is worth analyzing, if any.
  let tryFindGap (builder: ICFGBuildable<_, _>) =
    builder.Context.TryFindGap(findGapEnd builder)

  /// Reopens a function that finished while gap analysis waited to analyze its
  /// first gap, telling whether it has one. One without any lets go again of
  /// what looking for a gap has parsed.
  let resumeGapAnalysis addr =
    let builder = builders[addr]
    if builder.BuilderState <> Finished then
      false
    else
      match tryFindGap builder with
      | Some gap ->
        reInitialize builder
        startGapAnalysis builder gap
        scheduleCFGBuilding addr
        true
      | None ->
        builder.Context.ReleaseRecoveryState()
        false

  /// Stops identifying and resumes the gap analyses that waited for it,
  /// telling whether any of them started.
  let stopIdentifying () =
    isIdentifying <- false
    let resumed =
      functionsAwaitingGaps
      |> Seq.toArray
      |> Array.fold (fun any addr -> resumeGapAnalysis addr || any) false
    functionsAwaitingGaps.Clear()
    resumed

  /// Answers what the strategy asks the manager about the functions while it
  /// finds those to build again, which the manager does on its own thread,
  /// where it could not handle a message that it waits on. With no builder
  /// running, the manager reads its own state instead, and nothing that it
  /// answers so changes the state.
  let revisingChannel =
    let changes = "The manager changes nothing while finding what to revise."
    { new IManagerAccessible<'FnCtx, 'GlCtx> with
        member _.StartBuilding _ = invalidOp changes
        member _.NoteEntryMode(_, _) = invalidOp changes
        member _.AddDependency(_, _) = invalidOp changes
        member _.AddTailCallDependency(_, _) = invalidOp changes
        member _.AddFragmentDependency(_, _, _) = invalidOp changes
        member _.ProveEntry _ = invalidOp changes
        member _.GetCalleeStatus addr =
          builders.TryGetBuilder addr |> toCalleeStatus
        member _.IsFunctionEntry addr = isFunctionEntry addr
        member _.IsKnownFunctionEntry addr = isKnownFunctionEntry addr
        member _.IsCalledByOther(callee, caller) = isCalledByOther callee caller
        member _.GetFragmentEntriesWithin addr = findFragmentEntriesWithin addr
        member _.GetExternalCalleeStatus(_, _) = invalidOp changes
        member _.GetNextFunctionAddress addr = findNextFunctionAddress addr
        member _.GetPreviousFunctionAddress addr =
          builders.TryFindBoundingEntryBefore addr
        member _.GetGlobalContext accessor = accessor globalCtx
        member _.UpdateGlobalContext _ = invalidOp changes }

  /// Lets the given context ask the manager through the channel that answers
  /// right away, returning the channel that it had.
  let lendRevisingChannel (ctx: CFGBuildingContext<'FnCtx, 'GlCtx>) =
    let own = ctx.ManagerChannel
    ctx.ManagerChannel <- revisingChannel
    own

  /// Lets the contexts of the given builders ask the manager through the
  /// channel that answers right away while the given function runs, giving
  /// them back their own afterwards. The contexts are gone through in
  /// parallel, as no builder runs then, while going through those of every
  /// function one after another takes long, as they lie all over the heap.
  let withRevisingChannel (built: ICFGBuildable<'FnCtx, 'GlCtx>[]) revise =
    let channels =
      built |> ParallelArray.map (fun b -> lendRevisingChannel b.Context)
    try
      revise ()
    finally
      built
      |> ParallelArray.iteri (fun i b ->
        b.Context.ManagerChannel <- channels[i])

  /// Returns the addresses of the builders that revising the function of the
  /// given builder reads, as the given strategy names them, or none for a
  /// builder that has not finished, which revises nothing.
  let tryFindInputs (selective: ICFGSelectiveRevisingStrategy<_, _>) b =
    if (b: ICFGBuildable<'FnCtx, 'GlCtx>).BuilderState = Finished then
      selective.TryFindRevisionInputs b
    else
      Some [||]

  /// Makes the watchers of what revising the function of each of the given
  /// builders reads, if the given strategy names it for each.
  let tryMakeWatchers selective (built: ICFGBuildable<'FnCtx, 'GlCtx>[]) =
    let inputs = built |> ParallelArray.map (tryFindInputs selective)
    if inputs |> Array.forall Option.isSome then
      built
      |> Array.mapi (fun i b ->
        let entry = b.EntryPoint
        inputs[i].Value |> Array.map (fun input -> struct (input, entry)))
      |> Array.concat
      |> RevisionWatchers.Create
      |> Some
    else
      None

  /// Notes in the given watchers what revising the function of the builder at
  /// the given address reads, telling whether the given strategy names it.
  /// An external function revises nothing.
  let watch selective (watchers: RevisionWatchers) addr =
    match builders.TryGetBuilder addr with
    | Ok(:? ICFGBuildable<'FnCtx, 'GlCtx> as built) ->
      match tryFindInputs selective built with
      | Some inputs ->
        for input in inputs do watchers.Add(input, addr) done
        true
      | None ->
        false
    | _ ->
      true

  /// Notes in the given watchers what revising the functions of the builders
  /// at the given addresses reads, telling whether the given strategy names
  /// it for each.
  let watchAll selective watchers addrs =
    Array.forall (watch selective watchers) addrs

  /// Gives up revising only some functions, as the strategy does not name what
  /// revising each function reads.
  let stopRevisingSelectively () =
    revisesSelectively <- false
    revisionWatchers <- None

  /// Keeps the watchers up to date with the builders that the given changes
  /// name once every function has been revised: makes them once building
  /// functions anew is all that has changed since the last revision, as more
  /// revisions that go through only some functions may follow, or notes in
  /// them what the changed functions read. They go once the changes do not
  /// hold all that has changed.
  let updateWatchers (revising: ICFGRevisingStrategy<_, _>) built changes =
    match revising, changes, revisionWatchers with
    | :? ICFGSelectiveRevisingStrategy<'FnCtx, 'GlCtx> as selective,
      Some changes,
      Some watchers ->
      let addrs = changes |> Array.map (fun struct (addr, _) -> addr)
      if watchAll selective watchers addrs then ()
      else stopRevisingSelectively ()
    | :? ICFGSelectiveRevisingStrategy<'FnCtx, 'GlCtx> as selective,
      Some changes,
      None when revisesSelectively && Array.forall isAddition changes ->
      match tryMakeWatchers selective built with
      | Some watchers -> revisionWatchers <- Some watchers
      | None -> stopRevisingSelectively ()
    | _, None, _ ->
      revisionWatchers <- None
    | _ ->
      ()

  /// Finds the functions that the given strategy revises among every builder,
  /// and keeps the watchers up to date with the given changes.
  let reviseAll (revising: ICFGRevisingStrategy<'FnCtx, 'GlCtx>) changes =
    let values = builders.Values
    let built =
      values
      |> ParallelArray.choose (function
        | :? ICFGBuildable<'FnCtx, 'GlCtx> as built -> ValueSome built
        | _ -> ValueNone)
    withRevisingChannel built (fun () ->
      let addrs = revising.FindFunctionsToRebuild values
      updateWatchers revising built changes
      addrs)

  /// Returns the builder at the given address, if it has finished building a
  /// function of the binary.
  let tryGetFinished addr =
    match builders.TryGetBuilder addr with
    | Ok(:? ICFGBuildable<'FnCtx, 'GlCtx> as built)
      when built.BuilderState = Finished ->
      Some built
    | _ ->
      None

  /// Returns the builders of the functions whose revision may tell otherwise
  /// once the functions at the given addresses have been built anew: those
  /// functions, those right before them, whose next function they are, the
  /// fragments in between, whose ranges they end as well, and those that read
  /// where they start, in the order of their entries.
  let findAffected (watchers: RevisionWatchers) addrs =
    addrs
    |> Array.collect (fun addr ->
      let preceding = builders.TryFindPrecedingEntry addr |> Option.toArray
      let fragments = builders.FindFragmentsBefore addr
      Array.concat [ [| addr |]; preceding; fragments; watchers.Find addr ])
    |> Array.distinct
    |> Array.sort
    |> Array.choose tryGetFinished

  /// Finds the functions that the given strategy revises once building the
  /// functions at the given addresses anew is all that has changed since the
  /// last revision, going through only those whose revision may tell
  /// otherwise, and noting what the new ones read. Every function is gone
  /// through instead if the strategy does not name what a new one reads.
  let reviseSome selective watchers addrs =
    let affected = findAffected watchers addrs
    let found =
      withRevisingChannel affected (fun () ->
        if watchAll selective watchers addrs then
          affected
          |> Array.map (fun built -> built :> IFunctionBuilder)
          |> selective.FindFunctionsToRebuild
          |> Some
        else
          None)
    match found with
    | Some revised ->
      revised
    | None ->
      stopRevisingSelectively ()
      reviseAll (selective :> ICFGRevisingStrategy<_, _>) None

  /// Finds the functions that the given strategy revises: only those whose
  /// revision what has changed since the last revision may tell otherwise, if
  /// building functions anew is all that has changed and the strategy names
  /// what revising each function reads, or else every function.
  let findRevised (revising: ICFGRevisingStrategy<'FnCtx, 'GlCtx>) =
    match revising, changesSinceRevision.TryTake(), revisionWatchers with
    | :? ICFGSelectiveRevisingStrategy<'FnCtx, 'GlCtx> as selective,
      Some changes,
      Some watchers when Array.forall isAddition changes ->
      changes
      |> Array.map (fun struct (addr, _) -> addr)
      |> reviseSome selective watchers
    | _, changes, _ ->
      reviseAll revising changes

  /// Builds again the functions that the strategy revises once every builder
  /// is done, telling whether there are any.
  let rebuildRevised () =
    match strategy with
    | :? ICFGRevisingStrategy<'FnCtx, 'GlCtx> as revising ->
      let addrs = findRevised revising
      for addr in addrs do
#if CFGDEBUG
        dbglog ManagerTid "Revise" $"{addr:x}"
#endif
        restartBuilder builders[addr]
      not (Array.isEmpty addrs)
    | _ ->
      false

  /// Builds the given functions, telling whether there are any.
  let startBuilding candidates =
    candidates |> Array.iter (msgbox.Post << StartBuilding)
    not (Array.isEmpty candidates)

  /// Tells whether the builder at the given address has finished or failed,
  /// or is dormant, as isDormant tells, which builds no more.
  let isSettled addr =
    match builders[addr].BuilderState with
    | Finished | Invalid -> true
    | _ -> isDormant addr

  /// Tells whether a builder has left both states since the check for the end
  /// of the recovery last went through them.
  let hasUnsettled () = unsettled |> Seq.exists (not << isSettled)

  /// Identifies again once gap analysis is done, if the recovery has built
  /// anything since the identification stopped, as the code of a gap may lead
  /// to a function past which only the identification finds one, telling
  /// whether that leaves anything to build: a function that it found, or one
  /// that a guess had cut, which it gave up.
  let resumeIdentifying () =
    match identification with
    | Some identification when not changesSinceIdentification.IsEmpty ->
      isIdentifying <- true
      let found = startBuilding (identifyMore identification)
      isIdentifying <- found || hasUnsettled ()
      isIdentifying
    | _ ->
      false

  /// Judges the fragments and the presumed functions once the recovery has
  /// nothing more to build, telling whether that leaves anything to build:
  /// the presumed functions that turn out none build again as fragments, and
  /// once there are none, the fragments that turn out functions are promoted.
  /// Those change what the identification tells of the code that goes on into
  /// them, and bound the functions before them, neither of which any builder
  /// state tells, so the identification reads them, which may lead to more
  /// functions to build, and the functions that they bound build again. Where
  /// that leaves nothing to build, the fragments are judged once more, as the
  /// ranges that the evidence reads end at the new functions by now.
  let rec judgeFragments () =
    let promotion = FragmentPromotion(builders)
    let unfounded = promotion.FindUnfounded()
    if not (Array.isEmpty unfounded) then
      for entry in unfounded do doubtPresumed builders[entry]
      true
    elif Array.isEmpty (promotion.Run()) then
      false
    else
      noteGuessChange ()
      resumeIdentifying () || rebuildRevised () || judgeFragments ()

  /// Finds the functions that the recovery tracks global pointers in, once it
  /// has built them.
  let findTrackedFunctions () =
    builders.Values
    |> ParallelArray.choose (function
      | :? ICFGBuildable<'FnCtx, 'GlCtx> as built
        when built.BuilderState = Finished
             && built.Context.TracksGlobalPointers ->
        ValueSome built
      | _ ->
        ValueNone)

  /// Tells whether the function at the given address never returns.
  let neverReturns addr =
    match builders.TryGetBuilder addr with
    | Ok builder when isBuilderFinished builder ->
      builder.CalleeInfo.Status = NoRet
    | _ ->
      false

  /// Takes the given calls in the function of the given builder never to
  /// return, telling whether that changes what the function was built with. A
  /// call that turned out to return after all does so for good, as otherwise
  /// the recovery might change its mind forever: taking the call never to
  /// return may bring about the function that makes it return.
  let rejudgeCallsOf (built: ICFGBuildable<'FnCtx, 'GlCtx>) calls =
    let known = built.Context.NeverReturningCalls
    let calls = HashSet(calls |> Seq.filter (not << returningCalls.Contains))
    if calls.SetEquals known then
      false
    else
      returningCalls.UnionWith(known |> Seq.filter (not << calls.Contains))
      let noted = built.Context.NotesToUpdate.NeverReturningCalls
      noted.Clear()
      noted.UnionWith calls
      true

  /// Judges again the indirect calls that only all the functions together tell
  /// of, if any builder has changed since the last time, building the functions
  /// again that hold one judged otherwise. Tells whether there are any.
  let rejudgeCalls () =
    match strategy with
    | :? ICFGRejudgingStrategy<'FnCtx, 'GlCtx> as rejudging
      when hasChangedSinceJudgement ->
      hasChangedSinceJudgement <- false
      let built = findTrackedFunctions ()
      let found = Dictionary<Addr, Addr[]>()
      for entry, calls in rejudging.FindNeverReturningCalls(built, neverReturns)
        do found[entry] <- calls
      let changed =
        built
        |> Array.filter (fun b ->
          match found.TryGetValue b.EntryPoint with
          | true, calls -> rejudgeCallsOf b calls
          | _ -> rejudgeCallsOf b [||])
      for b in changed do restartToLower b
      not (Array.isEmpty changed)
    | _ ->
      false

  /// Builds the functions that turn up once every builder is done, or ends the
  /// recovery when none does, once the fragments are judged, as judgeFragments
  /// tells, and that leaves nothing to build either. Looking for more may give
  /// up a guess, which builds the function again that the guess had cut.
  let buildMoreOrTerminate () =
    match findMoreCandidates () with
    | [||] when hasUnsettled () ->
      ()
    | [||] ->
      if rejudgeCalls () then ()
      elif isIdentifying && stopIdentifying () then ()
      elif not isIdentifying && resumeIdentifying () then ()
      elif judgeFragments () then ()
      else terminateWorkers ()
    | nextCandidates ->
      startBuilding nextCandidates |> ignore

  /// Checks if the given builder has left out the code at the given address as
  /// lying past where the next function starts, as its function runs on into
  /// the code there.
  let leavesOut (builder: ICFGBuildable<_, _>) addr =
    builder.Context.BlocksPastBoundary
    |> Seq.exists (fun range -> range.IsIncluding addr)

  /// Checks if the function of the given builder runs on into the function at
  /// the given address, which it calls as its tail there.
  let runsOnInto (builder: ICFGBuildable<_, _>) addr =
    let runsOn bbl = builder.Context.RunsOnInto(bbl, addr)
    getTailCalls builder
    |> Array.exists (fun (target, blocks) ->
      target = addr && Array.exists runsOn blocks)

  /// Checks if the function of the given builder reaches the code of the
  /// guess of the identification at the given address, which bounds it: it
  /// leaves out code there, or runs on into it.
  let reachesGuess builder guess =
    leavesOut builder guess || runsOnInto builder guess

  /// Finds the guess of the identification that bounds the function of the
  /// given builder, if the function reaches its code, as reachesGuess tells,
  /// as a function does that calls one which the recovery has found to return
  /// since the guess.
  let tryFindRunIntoGuess (builder: ICFGBuildable<_, _>) =
    match builder.NextFunctionAddress with
    | Some next
      when identifiedGuesses.Contains next && reachesGuess builder next ->
      Some next
    | _ ->
      None

  /// Gives up the given guess of the identification, which the function of the
  /// given builder runs on into, and builds the function again to take in the
  /// code there, before the given result counts. The function keeps what it
  /// found of its return before, which its callers know, to compare it with
  /// what it finds this time. A guess that a worker builds, or is yet to,
  /// bounds the function until it reports. The function stops until then, and
  /// builds again as giveUpGuess tells, since it would only run into the guess
  /// again before that, and forever if it is more urgent than the guess.
  let rebuildPastGuess (builder: ICFGBuildable<_, _>) guess result =
    match result with
    | MoveOnButReloadCallers prevStatus ->
      builder.Context.NonReturningStatus <- prevStatus
    | _ ->
      ()
    refuteEntry guess
    if isRefutedGuess guess then
      builder.Stop()
      taskStream.MakeUrgent guess
    else
      jumpTables.Forget builder.EntryPoint
      restartBuilder builder

  /// Checks if the fragment of the given builder holds the code at the entry
  /// of a fragment within its range that came to light after it started to
  /// build, where it would have stopped. The manager checks as the fragment
  /// reports, as no fragment that comes to light restarts one being built,
  /// and no fragment comes to light while the manager handles a report.
  let reachesNewFragment (builder: ICFGBuildable<_, _>) =
    let ctx = builder.Context
    ctx.IsFragmentUnit
    && findFragmentEntriesWithin builder.EntryPoint
       |> Array.exists (fun entry ->
         not (Array.contains entry ctx.FragmentStops)
         && holdsCodeAt builder entry)

  /// Builds again the fragment of the given builder, which holds the code of a
  /// fragment that came to light after it started to build, before the given
  /// result counts, to stop there. The fragment keeps what it found of its
  /// return before, which its callers know, to compare it with what it finds
  /// this time.
  let rebuildAtNewFragment (builder: ICFGBuildable<_, _>) result =
    match result with
    | MoveOnButReloadCallers prevStatus ->
      builder.Context.NonReturningStatus <- prevStatus
    | _ ->
      ()
    restartBuilder builder

  /// Builds again the fragments that go on into the retired one at the given
  /// entry, but the retired ones, which take in its code from then on.
  let restartFragmentsEntering entry =
    for caller in dependenceMap.GetConfirmedCallers entry do
      match tryGetBuildable caller with
      | Some fragment when builders.IsLiveFragment caller ->
        restartBuilderIfNotInProgress fragment
      | _ ->
        ()

  /// Retires the fragments that no function reaches any longer, once every
  /// builder is done, as the watch over them tells, as when the function that
  /// left its range for one builds again in a range that has changed since: a
  /// fragment that nothing reaches stops no fragment, and the identification
  /// reads none of it, so that what is left is what the recovery builds had
  /// the fragment never come to light. Any fragment around one where others
  /// have met may have a part in that, so this checks those each time.
  let retireUnreachedFragments () =
    for entry in overlapStarts do fragmentWatch.Note entry
    let unreached = fragmentWatch.TakeUnreached()
    for entry in unreached do builders.Retire entry
    for entry in unreached do restartFragmentsEntering entry

  /// Returns where the given fragments start to overlap, but those that failed
  /// to build.
  let findOverlapStarts fragments =
    fragments
    |> Array.choose builders.TryGetFragmentContext
    |> Array.map _.CFG
    |> FragmentOverlap.findStarts

  /// Lets a fragment start at the given address, where others start to overlap,
  /// and builds those again, which go on into it from then on. It gets the
  /// entry mode of the given fragment around it.
  let startFragmentAtOverlap around addr =
    builders.TryGetOrCreateFragmentBuilder(msgbox, addr, around) |> ignore
    if builders.IsRetired addr then builders.Revive addr else ()
    tryGetBuildable addr |> Option.iter restartBuilderIfNotInProgress
    fragmentWatch.Note addr
    restartFragmentsHolding addr

  /// Splits the fragments that overlap amid their ranges, as FragmentOverlap
  /// tells, once every builder is done, so that no two hold the same code, but
  /// that in a part that a compiler split off, out of their ranges, and that
  /// which a call returns to, as a fragment ends at no entry past a call. This
  /// looks around the fragments alone that have been built since the last time,
  /// and starts a fragment at the same address only once, lest one that retires
  /// come back forever.
  let splitOverlappingFragments () =
    let around =
      builtFragments
      |> Seq.sort
      |> Seq.map builders.FindFragmentsAround
      |> Seq.distinct
      |> Seq.toArray
    builtFragments.Clear()
    for fragments in around do
      if fragments.Length > 1 then
        let start = fragments[0]
        let next = findNextFunctionAddress start
        for addr in findOverlapStarts fragments do
          if addr > start
             && Option.forall (fun next -> addr < next) next
             && not (builders.IsLiveFragment addr)
             && overlapStarts.Add addr
          then startFragmentAtOverlap start addr
          else ()
      else
        ()

  /// Retires the builders of the functions that calls led to whose building
  /// failed, once every builder is done, if no function calls them any
  /// longer, as when only code that a bogus entry of a jump table led to did:
  /// the recovery lists no function there, so none bounds the function before
  /// it, which builds again if it reached the code there.
  let retireUncalledFailures () =
    for addr in Seq.toArray failedCallees do
      if builders[addr].BuilderState <> Invalid then
        failedCallees.Remove addr |> ignore
      elif not (dependenceMap.HasCaller addr) then
        failedCallees.Remove addr |> ignore
        builders.Retire addr
        restartFunctionCutAt addr
      else
        ()

  /// Checks if the code before the presumed function at the given address, of
  /// the function that it bounds or of a fragment in between, reaches its
  /// code, as reachesGuess tells of a guess. A builder that failed tells
  /// nothing.
  let isReachedFromBefore entry =
    findBuildersBefore entry
    |> Array.exists (fun builder ->
      builder.BuilderState = Finished && reachesGuess builder entry)

  /// Takes the presumed functions for fragments again that no jump shows to
  /// be functions any longer, once every builder is done, as the watch over
  /// them tells, or that the code before them reaches, so that what the
  /// recovery presumes in the end does not hang on what it has seen on the
  /// way.
  let doubtUnfoundedPresumptions () =
    for entry in fragmentWatch.TakeUnfounded isReachedFromBefore do
      doubtPresumed builders[entry]

  /// Gives up the guesses of the identification that the functions they bound
  /// reach, once every builder is done, as handleResultOrGiveUp does as each
  /// function reports: a function that finished before a guess came to light
  /// reports no more.
  let giveUpReachedGuesses () =
    for guess in Seq.toArray identifiedGuesses do
      match tryFindHostOf guess |> Option.bind tryGetBuildable with
      | Some builder when identifiedGuesses.Contains guess ->
        if builder.BuilderState = Finished
           && builder.NextFunctionAddress = Some guess
           && reachesGuess builder guess
        then rebuildPastGuess builder guess MoveOn
        else ()
      | _ ->
        ()

  /// Tells whether every builder has finished or failed, or which have been
  /// forced to finish where every other has, going through only the builders
  /// that may have left either state since the last time.
  let getTerminationStatus () =
    unsettled.RemoveWhere(fun addr -> isSettled addr) |> ignore
    let isForceFinished addr = builders[addr].BuilderState = ForceFinished
    if unsettled.Count = 0 then
      AllDone
    elif Seq.forall isForceFinished unsettled then
      unsettled
      |> Seq.sort
      |> Seq.map (fun addr -> builders[addr])
      |> Seq.toArray
      |> ForceTerminated
    else
      YetDone

  let terminateIfAllDone () =
    match getTerminationStatus () with
    | AllDone ->
      retireUncalledFailures ()
      if hasUnsettled () then () else doubtUnfoundedPresumptions ()
      if hasUnsettled () then () else retireUnreachedFragments ()
      if hasUnsettled () then () else giveUpReachedGuesses ()
      if hasUnsettled () then () else splitOverlappingFragments ()
      if hasUnsettled () then ()
      elif not (rebuildRevised ()) then buildMoreOrTerminate ()
      else ()
#if CFGDEBUG
      dbglog ManagerTid "Termination" "All done."
#endif
    | ForceTerminated blds ->
      blds
      |> Array.iter (fun builder ->
#if CFGDEBUG
        dbglog ManagerTid "Restart" $"{builder.EntryPoint:x}"
#endif
        reInitialize builder
        scheduleCFGBuilding builder.EntryPoint)
    | YetDone ->
      checkAndResolveCyclicDependencies ()

  let rec consumeUntilPendingReset (builder: ICFGBuildable<_, _>) =
    match tryTakeDelayedRequest builder with
    | Some(NotifyCalleeSuccess(calleeAddr, calleeInfo)) ->
#if CFGDEBUG
      dbglog ManagerTid (nameof NotifyCalleeSuccess) $"{calleeAddr:x}"
#endif
      rechargeActionQueue builder.Context calleeAddr calleeInfo |> ignore
      consumeUntilPendingReset builder
    | Some Rollback ->
#if CFGDEBUG
      dbglog ManagerTid (nameof Rollback) $"{builder.EntryPoint:x}"
#endif
      rollback builder
      delayedRequests.Remove builder.EntryPoint |> ignore
    | Some(NotifyCalleeChange(calleeAddr, calleeInfo)) ->
#if CFGDEBUG
      dbglog ManagerTid (nameof NotifyCalleeChange)
      <| $"{calleeAddr:x} @ {builder.EntryPoint:x}"
#endif
      builder.Context.ActionQueue.Push(UpdateCallEdges(calleeAddr, calleeInfo))
      consumeUntilPendingReset builder
    | Some ResetBuilder ->
#if CFGDEBUG
      dbglog ManagerTid (nameof ResetBuilder) $"{builder.EntryPoint:x}"
#endif
      restartBuilder builder
    | None ->
      (* if the builder has a jump table, then it is safer to restart the whole
         process instead of incrementally updating the CFG because the
         under-approximated CFG can introduce a bogus edge in some rare cases
         where we have some bogus dataflows due to the under-approximation,
         making our switch table identification wrong (e.g., the switch table
         size is over-approximated or it has a wrong base address). *)
      if jumpTables.HasJumpTable builder.EntryPoint then restartBuilder builder
      else scheduleCFGBuilding builder.EntryPoint

  /// Returns true if there was a consumed request.
  let consumeDelayedRequests (builder: ICFGBuildable<_, _>) =
    if not (delayedRequests.ContainsKey builder.EntryPoint) then false
    else consumeUntilPendingReset builder; true

  /// Conditionally updates the builder based on its state. If the builder is
  /// currently building, then it will send a delayed request to the builder to
  /// update itself after the current building process is done. N.B. the
  /// BuilderState is not a reliable indicator of the builder's status
  /// especially when the manager is handling the result of the builder. Thus,
  /// this function should be only used for builders that are not currently
  /// handled by the manager.
  let updateCallers (callee: ICFGBuildable<_, _>) caller =
    let calleeAddr = callee.EntryPoint
    let calleeInfo = callee.Context.ToCalleeInfo()
    if (caller: ICFGBuildable<_, _>).BuilderState <> InProgress then
#if CFGDEBUG
      dbglog ManagerTid "ReloadDueCalleeChange"
      <| $"{callee.EntryPoint:x} -> {caller.EntryPoint:x}"
#endif
      (* We restart the caller builder if it has a jump table as the
         under-approximated CFG can introduce a bogus edge in some rare cases
         as described in the `consumeUntilPendingReset` function. *)
      if jumpTables.HasJumpTable caller.EntryPoint then
        restartBuilder caller
      else
        if isBuilderFinished caller then reInitialize caller else ()
        caller.Context.ActionQueue.Push(UpdateCallEdges(calleeAddr, calleeInfo))
        scheduleCFGBuilding caller.EntryPoint
    else
#if CFGDEBUG
      dbglog ManagerTid "ReloadDueCalleeChange"
      <| $"{callee.EntryPoint:x} -> {caller.EntryPoint:x} (delayed)"
#endif
      NotifyCalleeChange(calleeAddr, calleeInfo) |> delayRequest caller

  /// Analyzes gaps and returns true if there was a meaningful gap to analyze so
  /// that we have to resume the building process. While the identification
  /// may still find functions, a function with a jump table waits for it.
  let analyzeGaps (builder: ICFGBuildable<_, _>) =
    if isIdentifying then
      if builder.Context.JumpTables.Count > 0 then
        functionsAwaitingGaps.Add builder.EntryPoint |> ignore
      else
        ()
      false
    else
      match tryFindGap builder with
      | Some addr ->
        startGapAnalysis builder addr
        scheduleCFGBuilding builder.EntryPoint
        true
      | None ->
        false

  /// Finalizes a callee that has been successfully built. It propagates the
  /// success to its callers who are waiting for the builder.
  let finalizeBuilder (builder: ICFGBuildable<_, _>) entryPoint =
    assert (not (delayedRequests.ContainsKey builder.EntryPoint))
#if CFGDEBUG
    let nextFnAddrOpt = builder.NextFunctionAddress
    if builder.Context.JumpTables.Count > 0 then
      let gap = builder.Context.AnalyzeGap nextFnAddrOpt
      if Array.isEmpty gap then
        dbglog ManagerTid "Gap" $"none @ {builder.EntryPoint:x}"
      else
        gap
        |> Array.iter (fun range ->
          dbglog ManagerTid "Gap" $"{range} @ {builder.EntryPoint:x}")
    else
      ()
#endif
    builder.Finalize()
    if not builder.Context.IsFragmentUnit then ()
    else builtFragments.Add entryPoint |> ignore
    dependenceMap.Confirm entryPoint
    |> Array.iter (notifySuccessToCaller entryPoint builder.CalleeInfo)

  /// Checks if the function of the given builder holds a call of the given
  /// callee that takes it to pop another number of bytes than the given one.
  let mistakesPops callee pops (caller: ICFGBuildable<_, _>) =
    caller.Context.CFG.Vertices
    |> Array.exists (fun v ->
      let bbl = v.VData.Internals
      bbl.IsAbstract
      && bbl.AbstractContent.EntryPoint = callee
      && bbl.AbstractContent.UnwindingBytes <> pops)

  /// Builds again the functions that called the function of the given builder
  /// before it was built through, if it pops another number of bytes than they
  /// were told, except those that hold no call of it with the wrong number.
  /// They got on while the recovery took the function to be done, to get out of
  /// a cycle of calls, and had only an earlier build to go by, if any.
  let restartMistakenCallers (builder: ICFGBuildable<_, _>) =
    let callee = builder.EntryPoint
    let pops = builder.Context.ToCalleeInfo().Unwinding
    if builder.CalleeInfo.Unwinding = pops then
      ()
    else
      for addr in dependenceMap.GetConfirmedCallers callee do
        let caller = builders[addr]
        match caller.BuilderState with
        | Invalid | ForceFinished -> ()
        | Finished when not (mistakesPops callee pops caller) -> ()
        | _ -> restartBuilderIfNotInProgress caller

  /// Checks if the function of the given builder has turned out to return less
  /// than the recovery told its callers when it was last built: never, or only
  /// for some arguments. A function does so once at most, so that functions
  /// that call each other do not build each other again forever.
  let isLowered (builder: ICFGBuildable<_, _>) =
    let told = builder.CalleeInfo.Status
    let status = builder.Context.NonReturningStatus
    told <> UnknownNoRet
    && told <> NoRet
    && told <> status
    && (status = NoRet || told = NotNoRet)
    && loweredFunctions.Add builder.EntryPoint

  let reloadCallersAndFinalizeBuilder builder entryPoint =
    for callerAddr in dependenceMap.GetConfirmedCallers entryPoint do
      updateCallers builder builders[callerAddr]
    finalizeBuilder builder entryPoint

  /// Notes that the building of the function at the given address failed, if
  /// a call led to it rather than a guess: such a function bounds those around
  /// it only while a function calls it.
  let noteFailedCallee addr =
    if dependenceMap.HasCaller addr
       && not (guessedEntries.Contains addr)
       && not (builders.IsFragment addr)
       && not (builders.IsPresumed addr) then
      failedCallees.Add addr |> ignore
    else
      ()

  /// Forgets what the recovery knows of the builder at the given address, which
  /// the table has replaced with one that builds the code in another
  /// instruction set.
  let noteReplaced addr =
    jumpTables.Forget addr
    delayedRequests.Remove addr |> ignore
    failedCallees.Remove addr |> ignore
    fragmentWatch.NoteLosing addr
    dependenceMap.RemoveCallEdgesFrom addr
    noteGuessChange ()

  /// Builds the function at the given address anew in the instruction set that
  /// a call has said it starts in while a guess was building it in the other
  /// one, telling whether it does: the function failed as the guess was wrong
  /// about the instruction set, which tells nothing of the code, nor of the
  /// functions that call it.
  let rebuildAsStated addr =
    match statedModes.TryGetValue addr with
    | true, mode when builders.ReplaceMisled(msgbox, addr, mode) ->
      noteReplaced addr
      scheduleCFGBuilding addr
      true
    | _ ->
      false

  let handleResult entryPoint result =
    let builder = builders[entryPoint]
    workingSet.Remove entryPoint |> ignore
    match result with
    | MoveOn ->
#if CFGDEBUG
      dbglog ManagerTid (nameof MoveOn) $"{entryPoint:x}"
#endif
      builder.StartVerifying()
      if consumeDelayedRequests builder || analyzeGaps builder then
        ()
      elif isLowered builder then
        finalizeBuilder builder entryPoint
        for caller in dependenceMap.GetConfirmedCallers entryPoint do
          restartToLower builders[caller]
      else
        restartMistakenCallers builder
        finalizeBuilder builder entryPoint
    | MoveOnButReloadCallers prevStatus ->
#if CFGDEBUG
      dbglog ManagerTid (nameof MoveOnButReloadCallers)
      <| $"{entryPoint:x}, prev: {prevStatus}"
#endif
      builder.StartVerifying()
      if consumeDelayedRequests builder || analyzeGaps builder then
        (* Recover the previous status in order to detect the change again. *)
        builder.Context.NonReturningStatus <- prevStatus
      else
        reloadCallersAndFinalizeBuilder builder entryPoint
    | Wait ->
#if CFGDEBUG
      dbglog ManagerTid (nameof Wait) $"{entryPoint:x}"
#endif
      builder.Stop()
      consumeDelayedRequests builder |> ignore
    | StopAndReload ->
#if CFGDEBUG
      dbglog ManagerTid (nameof StopAndReload) $"{entryPoint:x}"
#endif
      restartBuilder builder
    | FailStop e ->
#if CFGDEBUG
      dbglog ManagerTid (nameof FailStop)
      <| $"{entryPoint:x}: {ErrorCase.toMessage e}"
#endif
      (* invalid builder will be auto-reloaded later *)
      if builder.BuilderState = Invalid || rebuildAsStated entryPoint then
        ()
      else
        noteFailedCallee entryPoint
        rollback builder

  /// Handles the result of a builder, or gives up the guess that a function
  /// starts where it does, which a function refuted while it was building, or
  /// the guess of the identification that bounds the function of the builder,
  /// which the function reaches, as tryFindRunIntoGuess tells, building the
  /// function again to take in the code there. A function that waits for
  /// another may reach it all the same, and gets on with it at once instead
  /// of waiting. A fragment that holds the code of one that came to light
  /// since it started, as reachesNewFragment tells, builds again likewise.
  let handleResultOrGiveUp entryPoint result =
    let builder = builders[entryPoint]
    if isRefutedGuess entryPoint then
      workingSet.Remove entryPoint |> ignore
      giveUpGuess builder
    else
      match tryFindRunIntoGuess builder, result with
      | Some guess, (MoveOn | MoveOnButReloadCallers _ | Wait) ->
        workingSet.Remove entryPoint |> ignore
        rebuildPastGuess builder guess result
      | None, (MoveOn | MoveOnButReloadCallers _ | Wait)
        when reachesNewFragment builder ->
        workingSet.Remove entryPoint |> ignore
        rebuildAtNewFragment builder result
      | _ ->
        handleResult entryPoint result

  /// Has the watch check the presumed function that bounds what the given
  /// builder has built once every builder is done, if the builder reaches its
  /// code.
  let noteReachedPresumption (builder: ICFGBuildable<_, _>) =
    match builder.NextFunctionAddress with
    | Some next when builders.IsPresumed next && reachesGuess builder next ->
      fragmentWatch.Note next
    | _ ->
      ()

  /// Handles the result of a builder, unless the recovery has been aborted.
  let reportResult entryPoint result =
    building.Remove entryPoint |> ignore
    tailCallsCache.Remove entryPoint |> ignore
    if fatalErrors.Count > 0 then
      ()
    else
      try
        noteReachedPresumption builders[entryPoint]
        handleResultOrGiveUp entryPoint result
        if workingSet.Count = 0 then terminateIfAllDone () else ()
      with e ->
        abort e

  /// Records an exception that a builder raised. A critical one, such as
  /// running out of memory, says nothing about the function, so it aborts the
  /// whole recovery instead.
  let reportException entryPoint e =
    if Terminator.isCritical e then
      abort e
    else
      failures.Add { EntryPoint = entryPoint; Exception = e }
      reportResult entryPoint (FailStop ErrorCase.UnexpectedError)

  /// Notes the instruction set that a call says the function at the given
  /// address starts in, building the function anew in that set in place of a
  /// guess that failed in the other one, which tells nothing of the code, or
  /// that fails later, as rebuildAsStated tells.
  let noteEntryMode addr mode =
    builders.NoteEntryMode(addr, mode)
    if builders.ReplaceFailedGuess(msgbox, addr, mode) then
      noteReplaced addr
    elif guessedEntries.Contains addr then
      statedModes.TryAdd(addr, mode) |> ignore
    else
      ()

  /// Adds the dependency of the caller on the callee, building the callee if
  /// it is yet to be, and returns the status of the callee.
  let addDependency caller callee =
    builders.InheritEntryMode(callee, caller)
    let builder = builders.TryGetBuilder callee
    match builder with
    | Ok(:? ICFGBuildable<'FnCtx, 'GlCtx> as builder)
      when builder.Activation.IsDeactivated ->
      assert builder.BuilderState.IsFinished
      builder.Activation <- Activated
      reInitialize builder
      scheduleCFGBuilding callee
      dependenceMap.AddDependency(caller, callee, true)
    | _ ->
      scheduleCFGBuilding callee
      dependenceMap.AddDependency(caller, callee, not <| isFinished callee)
      taskStream.MakeUrgent callee
    toCalleeStatus builder

  /// Brings back the given retired fragment, as a function or a fragment leaves
  /// its range for it, building it again, as it may have gone on into
  /// fragments that have retired since.
  let reviveFragment entry =
    builders.Revive entry
    tryGetBuildable entry |> Option.iter restartBuilderIfNotInProgress

  /// Presumes that a function starts where the fragment at the given entry
  /// does, as a jump shows, unless it has turned out none before, or has
  /// failed to build, or the recovery knows every function. The fragment
  /// builds again as a function if it has built, or is building.
  let presumeFunction entry =
    match tryGetBuildable entry with
    | Some builder when builders.IsLiveFragment entry
                        && builder.BuilderState <> Invalid
                        && not (doubtedEntries.Contains entry)
                        && not builders.IsClosed ->
      builders.Presume entry
      restartPromoted entry
    | _ ->
      ()

  /// Adds the dependency of the caller on the fragment that it enters at the
  /// given entry, building the fragment on its own if nothing is built there
  /// yet, or bringing it back if it has retired and the caller does so, as
  /// the watch over the fragments tells, and presuming it a function if the
  /// given flag tells that a jump of the caller shows one there. A fragment
  /// that comes to light or back makes the fragments that hold its code build
  /// again.
  let addFragmentDependency caller entry showsFunction =
    let wasLive = builders.IsLiveFragment entry
    let bounded = forgetFailedFunctionAt entry
    builders.TryGetOrCreateFragmentBuilder(msgbox, entry, caller) |> ignore
    if builders.IsRetired entry
       && builders.IsFragment entry
       && fragmentWatch.BringsBack(caller, entry) then
      reviveFragment entry
    else
      ()
    if showsFunction then presumeFunction entry else ()
    fragmentWatch.Note entry
    if bounded then restartFunctionCutAt entry else ()
    if not wasLive && builders.IsLiveFragment entry then
      restartFragmentsHolding entry
    else
      ()
    addDependency caller entry

  /// Starts building the function at the given address, unless its builder is
  /// being built or done with, or no builder is there to build, as when an
  /// external function sits at the address.
  let startBuilding entryPoint =
    match builders.TryGetOrCreateBuilder(msgbox, entryPoint) with
    | Some builder when not (isBusyOrDone builder) ->
      strategy.OnCreate builder.Context
      assignCFGBuildingTaskNow builder
    | _ ->
      ()

  /// Starts building the functions that the recovery targets from the outset.
  /// If none of them starts anything, no builder will ever report a result to
  /// end the recovery on, so this goes on as when every builder is done: the
  /// identification and the strategy may still find more to build.
  let startRecovery targets =
    try
      Array.iter startBuilding targets
      if workingSet.Count = 0 then terminateIfAllDone () else ()
    with e ->
      abort e

  /// Returns the builder of the external function that the given reference
  /// names, noting it for the next revision if it is new, as a jump to where
  /// it starts may call it as its tail from then on.
  let getOrCreateExternalBuilder (reference: ExternalFunctionReference) name =
    let addr = reference.ReferenceAddress
    match builders.TryGetBuilder addr with
    | Ok _ -> ()
    | Error _ -> changesSinceRevision.NoteNew addr
    builders.GetOrCreateExternalBuilder(reference, name)

  let rec schedule (inbox: IAgentMessageReceivable<_>) =
    while not inbox.IsCancelled do
      match inbox.Receive() with
      | StartBuilding entryPoint ->
        startBuilding entryPoint
      | StartRecovery targets ->
        startRecovery targets
      | NoteEntryMode(addr, mode) ->
        noteEntryMode addr mode
      | AddDependency(caller, callee, ch) ->
        proveEntry callee
        addDependency caller callee |> ch.Reply
      | AddTailCallDependency(caller, callee, ch) ->
        addDependency caller callee |> ch.Reply
      | AddFragmentDependency(caller, entry, showsFunction, ch) ->
        addFragmentDependency caller entry showsFunction |> ch.Reply
      | ProveEntry(addr, ch) ->
        proveEntry addr |> ch.Reply
      | ReportCFGResult(entryPoint, result) ->
        reportResult entryPoint result
      | ReportCFGException(entryPoint, e) ->
        reportException entryPoint e
      | GetCalleeStatus(addr, ch) ->
        builders.TryGetBuilder addr
        |> toCalleeStatus
        |> ch.Reply
      | IsFunctionEntry(addr, ch) ->
        isFunctionEntry addr |> ch.Reply
      | IsKnownFunctionEntry(addr, ch) ->
        isKnownFunctionEntry addr |> ch.Reply
      | IsCalledByOther(callee, caller, ch) ->
        isCalledByOther callee caller |> ch.Reply
      | GetFragmentEntriesWithin(addr, ch) ->
        findFragmentEntriesWithin addr |> ch.Reply
      | GetExternalCalleeStatus(reference, name, ch) ->
        getOrCreateExternalBuilder reference name
        |> Ok
        |> toCalleeStatus
        |> ch.Reply
      | GetNextFunctionAddress(addr, ch) ->
        findNextFunctionAddress addr |> ch.Reply
      | GetPreviousFunctionAddress(addr, ch) ->
        builders.TryFindBoundingEntryBefore addr |> ch.Reply
      | JumpTable req ->
        jumpTables.Handle req
      | AccessGlobalContext(accessor, ch) ->
        ch.Reply <| accessor globalCtx
      | UpdateGlobalContext updater ->
        try globalCtx <- updater globalCtx
        with e -> abort e

  /// Creates a scheduler without an identification that finds more functions
  /// in what the recovery builds.
  new(builders, strategy, taskStream, dependenceMap) =
    TaskScheduler(builders, strategy, taskStream, dependenceMap, None)

  /// Functions whose recovery raised an unexpected exception. This is only
  /// valid after the scheduler has stopped.
  member _.Failures with get() = failures.ToArray()

  /// Errors that aborted the whole recovery. This is only valid after the
  /// scheduler has stopped.
  member _.FatalErrors with get() = fatalErrors.ToArray()

  /// The global context that the recovery has built up. This is only valid
  /// after the scheduler has stopped.
  member _.GlobalContext with get() = globalCtx

  /// Starts the scheduler and returns the command message box.
  member _.Start(token) =
    msgbox <- Agent<_>.Start(schedule, token)
    msgbox

  /// Terminates the scheduler.
  member _.Terminate() = terminateWorkers ()

  /// Posts a `StartRecovery` message to the msgbox to start building the
  /// functions that the recovery targets from the outset.
  member _.StartRecovery targets = StartRecovery targets |> msgbox.Post

  /// Posts a command to the msgbox.
  member _.PostCommand cmd = msgbox.Post cmd

  /// Lets the identification read the function that the given builder has
  /// built with the given result, if it reads functions as soon as they are
  /// built, and the builder has built its function while it identifies, rather
  /// than a fragment, which may retire once every builder is done. The
  /// worker that built the function calls this on its own thread before it
  /// reports the result, so that the identification reads the function before
  /// the manager finalizes the builder, which has its blocks let go of what
  /// they hold. The identification may end meanwhile, which costs no more than
  /// a read that no round asks for.
  member _.ReadBuilt(builder: ICFGBuildable<_, _>, result) =
    match eagerIdentification, result with
    | Some eager, (MoveOn | MoveOnButReloadCallers _)
      when isIdentifying && not builder.Context.IsFragmentUnit ->
      (* A resumed builder may still have released blocks. Eager readers
         expect their statements even if no analysis needed them again. *)
      for v in builder.Context.CFG.Vertices do
        if not v.VData.HoldsStatements then v.VData.IR |> ignore else ()
      eager.ReadBuilt(Function.OfContext builder.Context)
    | _ ->
      ()
