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

open B2R2
open B2R2.FrontEnd
open B2R2.FrontEnd.BinFile
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.DataFlow

/// Represents the channel through which the builders of functions ask the task
/// manager. It is the same for every function, so the builders share one.
type internal ManagerChannel<'FnCtx, 'GlCtx>
  public(manager: Agent<TaskManagerCommand<'FnCtx, 'GlCtx>>) =

  let post req = manager.Post <| JumpTable req
  let ask req = manager.PostAndReply(fun _ ch -> JumpTable(req ch))

  /// Gets the mailbox of the task manager.
  member _.Manager with get() = manager

  interface IManagerAccessible<'FnCtx, 'GlCtx> with
    member _.StartBuilding(addr) = manager.Post <| StartBuilding addr

    member _.NoteEntryMode(addr, mode) =
      manager.Post <| NoteEntryMode(addr, mode)

    member _.AddDependency(caller, callee) =
      manager.PostAndReply(fun _ ch ->
        AddDependency(caller, callee, ch))

    member _.AddTailCallDependency(caller, callee) =
      manager.PostAndReply(fun _ ch ->
        AddTailCallDependency(caller, callee, ch))

    member _.AddFragmentDependency(caller, entry, showsFunction) =
      manager.PostAndReply(fun _ ch ->
        AddFragmentDependency(caller, entry, showsFunction, ch))

    member _.ProveEntry(addr) =
      manager.PostAndReply(fun _ ch -> ProveEntry(addr, ch))

    member _.GetCalleeStatus(addr) =
      manager.PostAndReply(fun _ ch -> GetCalleeStatus(addr, ch))

    member _.IsFunctionEntry(addr) =
      manager.PostAndReply(fun _ ch -> IsFunctionEntry(addr, ch))

    member _.IsKnownFunctionEntry(addr) =
      manager.PostAndReply(fun _ ch -> IsKnownFunctionEntry(addr, ch))

    member _.IsCalledByOther(callee, caller) =
      manager.PostAndReply(fun _ ch -> IsCalledByOther(callee, caller, ch))

    member _.GetFragmentEntriesWithin(addr) =
      manager.PostAndReply(fun _ ch -> GetFragmentEntriesWithin(addr, ch))

    member _.GetExternalCalleeStatus(reference, name) =
      manager.PostAndReply(fun _ ch ->
        GetExternalCalleeStatus(reference, name, ch))

    member _.GetNextFunctionAddress(addr) =
      manager.PostAndReply(fun _ ch -> GetNextFunctionAddress(addr, ch))

    member _.GetPreviousFunctionAddress(addr) =
      manager.PostAndReply(fun _ ch -> GetPreviousFunctionAddress(addr, ch))

    member _.GetGlobalContext accessor =
      let mutable v = Unchecked.defaultof<_>
      manager.PostAndReply(fun _ ch ->
        let fn = fun glCtx -> (v <- accessor glCtx)
        AccessGlobalContext(fn, ch))
      v

    member _.UpdateGlobalContext(updater) =
      manager.Post <| UpdateGlobalContext updater

  interface IJumpTableChannel with
    member _.NotifyRecovery(fnAddr, jmptbl) =
      ask (fun ch -> NotifyRecovery(fnAddr, jmptbl, ch))

    member _.NotifyBogusEntry(fnAddr, tblAddr, idx) =
      ask (fun ch -> NotifyBogusEntry(fnAddr, tblAddr, idx, ch))

    member _.CancelRecovery(fnAddr, insAddr, tblAddr) =
      post <| CancelRecovery(fnAddr, insAddr, tblAddr)

    member _.ReportSuccess(fnAddr, tblAddr, idx, nextAddr, isFPTab) =
      ask (fun ch ->
        ReportSuccess(fnAddr, tblAddr, idx, nextAddr, isFPTab, ch))

/// Represents the main builder for an internal function. This is responsible
/// for building the function CFG while maintaining its internal state. By
/// "internal", we mean that the function is defined within the target binary as
/// opposed to external (library) functions.
type internal InternalFnCFGBuilder<'FnCtx, 'GlCtx>
  public(ctx, nextFnAddr, channel: ManagerChannel<'FnCtx, 'GlCtx>) =

  /// Internal builder state.
  let mutable state = Initialized

  let mutable nextFnAddr = nextFnAddr

  let mutable activation = Activated

  let mutable calleeInfo = CalleeInfo.Unknown

  /// The function that the builder has made of what it built since it last
  /// finished, as each round of identification asks every finished builder
  /// for its function, while most stay the same from round to round.
  let mutable finishedFunction: Function | null = null

  let rec build (strategy: ICFGBuildingStrategy<_, _>) queue =
    if (queue: CFGActionQueue).IsEmpty() then
      strategy.OnFinish ctx
    elif state = Invalid then
      FailStop ErrorCase.UnexpectedError
    else
      let action = queue.Pop()
      match strategy.OnAction(ctx, queue, action) with
      | MoveOn -> build strategy queue
      | MoveOnButReloadCallers _ -> Terminator.impossible ()
      | Wait -> queue.Push action; Wait
      | StopAndReload -> StopAndReload
      | FailStop e -> FailStop e

  do ctx.ManagerChannel <- channel

  do ctx.JumpTableChannel <- channel

  /// Creates a builder of the function at the given entry point, with a fresh
  /// building context whose user context the given strategy creates.
  new(hdl, exnInfo, source: BlockSource, entryPoint, channel, strategy) =
    let name: string | null =
      match BinFileOps.tryResolveName (hdl: BinHandle).File entryPoint with
      | Ok name -> name
      | Error _ -> null
    let factory = BBLFactory(source, entryPoint)
    let strategy = strategy :> ICFGBuildingStrategy<'FnCtx, 'GlCtx>
    let fnCtx = strategy.CreateFunctionContext()
    let prio = strategy.ActionPrioritizer
    let ctx =
      CFGBuildingContext(hdl, exnInfo, entryPoint, name, factory, fnCtx, prio)
    InternalFnCFGBuilder(ctx, None, channel)

  interface ICFGBuildable<'FnCtx, 'GlCtx> with
    member _.BuilderState with get() = state

    member _.EntryPoint with get(): Addr = ctx.FunctionAddress

    member _.NextFunctionAddress
      with get() = nextFnAddr
       and set(v) = nextFnAddr <- v

    member _.Context with get() = ctx

    member _.CalleeInfo with get() = calleeInfo

    member _.Callers with get() = ctx.Callers

    member _.Activation with get() = activation and set(v) = activation <- v

    member _.IsExternal with get() = false

    member _.Authorize() =
      assert (state <> InProgress)
      state <- InProgress
      ctx.Fragments <- [||]

    member _.Stop() =
      assert (state = InProgress)
      (* Keep the CFG and incremental facts while waiting for callees.
         A resumed scan can parse and lift the blocks it needs again. *)
      ctx.ReleaseWhileWaiting()
      state <- Stopped

    member _.ForceFinish info =
      state <- ForceFinished
      calleeInfo <- info

    member _.StartVerifying() =
      assert (state = InProgress)
      state <- Verifying

    member _.Finalize() =
      assert (state = Verifying)
      state <- Finished
      calleeInfo <- ctx.ToCalleeInfo()
      finishedFunction <- null
      ctx.ReleaseRecoveryState()

    member _.ReInitialize() =
      assert (state = Finished || state = ForceFinished)
      state <- Initialized

    member _.Invalidate() = state <- Invalid

    member _.Build strategy =
      ctx.PrepareToBuild()
      ctx.ActionQueue.Push InitiateCFG
      build strategy ctx.ActionQueue

    member _.Reset contexts =
      state <- Initialized
      finishedFunction <- null
      ctx.Reset()
      contexts.ResetFunctionContext ctx.UserContext

    member _.ToFunction() =
      assert (state = Finished)
      match finishedFunction with
      | null ->
        let fn = Function.OfContext ctx
        finishedFunction <- fn
        fn
      | fn ->
        (* The promotion of fragments makes a fragment a function as it is. *)
        fn.IsFragment <- ctx.IsFragmentUnit
        fn.IsPresumed <- ctx.IsPresumed
        fn
