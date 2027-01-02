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
open B2R2.FrontEnd.BinFile

/// Represents the manager-side coordinator of jump table recovery. Jump tables
/// can be shared or overlapped by multiple functions, so this arbitrates them
/// across functions. This is not thread-safe, so it should be accessed only by
/// the TaskManager.
type internal JumpTableCoordinator<'FnCtx, 'GlCtx>
  public(builders: CFGBuilderTable<'FnCtx, 'GlCtx>,
         restartIfNotInProgress: ICFGBuildable<'FnCtx, 'GlCtx> -> unit) =

  let notes = JmpTableRecoveryNotebook()

  /// Functions that have recovered a jump table at least once.
  let hostFunctions = HashSet<Addr>()

  /// Restarts the functions that recover the tables of the given notes, the
  /// one that registered each and those waiting on it, but the given function,
  /// and tells whether the given function is one of them.
  let restartRecoverers fnAddr (recovered: JmpTableRecoveryNote list) =
    let hosts = HashSet<Addr>()
    for note in recovered do
      hosts.Add note.HostFunctionAddr |> ignore
      hosts.UnionWith note.WaitingFunctions
    for host in hosts do
      if host <> fnAddr then restartIfNotInProgress builders[host] else ()
    hosts.Contains fnAddr

  /// Restarts the functions that recover the given phantom tables, which start
  /// within the entries of the table that the given function has registered.
  /// The given function reloads instead if it is one of them.
  let restartPhantomHosts fnAddr phantoms =
#if CFGDEBUG
    for note in phantoms do
      dbglog ManagerTid "JumpTable phantom"
      <| notes.GetNoteString note.StartingPoint
#endif
    if restartRecoverers fnAddr phantoms then StopRecoveryButReload
    else GoRecovery

  /// Decides what the given function does after registering its table.
  let proceedAfterRegistration fnAddr (jmptbl: JmpTableInfo) result =
#if CFGDEBUG
    dbglog ManagerTid "JumpTable registered"
    <| notes.GetNoteString jmptbl.TableAddress
#endif
    match result with
    | RegisteredOverPhantoms phantoms ->
      restartPhantomHosts fnAddr phantoms
    | _ ->
      assert (result = RegistrationSucceeded)
      GoRecovery

  let transferOwnership fnAddr oldFnAddr (jmptbl: JmpTableInfo) =
#if CFGDEBUG
    dbglog ManagerTid "JumpTable shared"
    <| $"change owner from {oldFnAddr:x} to {fnAddr:x}"
#endif
    let waitingFunctions = notes.Unregister(jmptbl.TableAddress, oldFnAddr)
    restartIfNotInProgress builders[oldFnAddr]
    let result = notes.Register(fnAddr, jmptbl)
    notes.AddWaitingFunction(jmptbl.TableAddress, oldFnAddr)
    for waitingFnAddr in waitingFunctions do
      notes.AddWaitingFunction(jmptbl.TableAddress, waitingFnAddr)
    proceedAfterRegistration fnAddr jmptbl result

  /// Selects which of the two given functions that share the given table owns
  /// it, whichever of them registers it first, lest each take it over from
  /// the other in turn, restarting the other each time. Two that jump through
  /// the table from jumps of their own, as a compiler copies the jump of a
  /// switch, leave it to the one with the lower jump. Two that hold the same
  /// jump, as one does that jumps into the code of the other and builds it as
  /// a fragment of its own, leave it to the one that starts below the jump,
  /// the closer one if both do, whose range holds the jump.
  let selectOwner fnAddr oldFnAddr (jmptbl: JmpTableInfo) =
    let oldInsAddr = notes.GetIndBranchAddress jmptbl.TableAddress
    if jmptbl.InsAddr <> oldInsAddr then
      if jmptbl.InsAddr < oldInsAddr then fnAddr else oldFnAddr
    else
      let smallerFnAddr = min oldFnAddr fnAddr
      let largerFnAddr = max oldFnAddr fnAddr
      if jmptbl.InsAddr < largerFnAddr then smallerFnAddr else largerFnAddr

  let shareByFunctions fnAddr oldFnAddr (jmptbl: JmpTableInfo) =
#if CFGDEBUG
    dbglog ManagerTid "JumpTable failed"
    <| $"{jmptbl.InsAddr:x}:{jmptbl.TableAddress:x} shared by two funcs."
#endif
    let ownerFnAddr = selectOwner fnAddr oldFnAddr jmptbl
    if oldFnAddr = ownerFnAddr then
#if CFGDEBUG
      dbglog ManagerTid "JumpTable shared"
      <| $"keep owner {oldFnAddr:x}; continue waiter {fnAddr:x}"
#endif
      notes.AddWaitingFunction(jmptbl.TableAddress, fnAddr)
      GoRecovery
    else
      assert (fnAddr = ownerFnAddr)
      transferOwnership fnAddr oldFnAddr jmptbl

  let shareByInstructions fnAddr (jmptbl: JmpTableInfo) =
#if CFGDEBUG
    let insAddr = jmptbl.InsAddr
    dbglog ManagerTid "JumpTable failed"
    <| $"{insAddr:x}:{jmptbl.TableAddress:x}) shared by two instrs."
#endif
    (* We found two different jmp instructions for the same jump table, in
       which case we cannot decide which one is wrong. Thus, we just ignore
       this error, meaning that we ignore the later found one. *)
    (* Instead, we add the instruction to the waiting list of the owning
       function's own jump table so that the edges can be added after the
       table is recovered by the first instruction. We deliberately keep this
       list in the function context (not in the global note) so that it is
       discarded together with the CFG whenever the builder is rolled back. *)
    let ctx = builders[fnAddr].Context
    match ctx.JumpTables.TryGetValue jmptbl.TableAddress with
    | true, ownerTbl ->
      if List.contains jmptbl.InsAddr ownerTbl.WaitingInstructions then
        ()
      else
        ownerTbl.WaitingInstructions <-
          jmptbl.InsAddr :: ownerTbl.WaitingInstructions
      StopRecoveryAndContinue
    | false, _ ->
      (* The note tells of an earlier build, which read the other instruction
         first, while this one is the first to come this time. *)
      notes.HandOver jmptbl
      GoRecovery

  /// Ends the table of the given note before the given table, which starts
  /// within it. The functions recovering the old table start over if a walk of
  /// it has reached past its new end, as they hold entries it no longer has,
  /// however far their current walk has come.
  let rec resolveOverlap fnAddr (jmptbl: JmpTableInfo) oldNote =
    let oldTblAddr, newTblAddr = oldNote.StartingPoint, jmptbl.TableAddress
#if CFGDEBUG
    let str = notes.GetNoteString oldNote.StartingPoint
    dbglog ManagerTid "JumpTable overlap"
    <| $"{jmptbl.InsAddr:x}:{newTblAddr:x} overlapped with ({str})"
#endif
    if not (notes.EndBefore(oldTblAddr, newTblAddr)) then
#if CFGDEBUG
      dbglog ManagerTid "JumpTable" $"overlap resolved and continue"
#endif
      registerNote fnAddr jmptbl
    else
#if CFGDEBUG
      dbglog ManagerTid "JumpTable rollback"
      <| $"changed potential endpoint to {oldNote.PotentialEndPoint:x}"
#endif
      restartRecoverers fnAddr [ oldNote ] |> ignore
      StopRecoveryButReload

  and registerNote fnAddr jmptbl =
    match notes.Register(fnAddr, jmptbl) with
    | RegistrationSucceeded
    | RegisteredOverPhantoms _ as result ->
      proceedAfterRegistration fnAddr jmptbl result
    | SharedByFunctions oldFnAddr ->
      shareByFunctions fnAddr oldFnAddr jmptbl
    | SharedByInstructions ->
      shareByInstructions fnAddr jmptbl
    | OverlappingNote oldNote ->
      resolveOverlap fnAddr jmptbl oldNote
    | PhantomStart ->
#if CFGDEBUG
      dbglog ManagerTid "JumpTable phantom"
      <| $"{jmptbl.InsAddr:x}:{jmptbl.TableAddress:x} ignored"
#endif
      StopRecoveryAndContinue
    | GivenUp ->
#if CFGDEBUG
      dbglog ManagerTid "JumpTable given up"
      <| $"{jmptbl.InsAddr:x}:{jmptbl.TableAddress:x} @ {fnAddr:x} ignored"
#endif
      StopRecoveryAndContinue

  /// Registers the given table in place of the given ones, which do not start
  /// where the recovery has inferred. Their jumps have to find another start as
  /// their functions build again, the given function among them if it holds the
  /// table of another jump.
  let registerOver fnAddr (jmptbl: JmpTableInfo) refuted =
    for note in refuted do
      let hostAddr = note.HostFunctionAddr
      for waitingFnAddr in notes.Unregister(note.StartingPoint, hostAddr) do
        restartIfNotInProgress builders[waitingFnAddr]
      if hostAddr <> fnAddr then restartIfNotInProgress builders[hostAddr]
      else ()
    let isMisplaced note =
      note.HostFunctionAddr = fnAddr && note.InsAddr <> jmptbl.InsAddr
    let decision = registerNote fnAddr jmptbl
    if Array.exists isMisplaced refuted then StopRecoveryButReload
    else decision

  /// Registers the given table, unless it starts within the entries that the
  /// range check of another table admits, in which case its function learns
  /// where those entries end. A table whose start the recovery has inferred
  /// does not start before that of an earlier jump ends, either, so its start
  /// is unknown if nothing tells where that one does, or if the code of another
  /// jump computes its table to start there.
  let register fnAddr (jmptbl: JmpTableInfo) =
    match notes.TryFindHolder jmptbl, notes.TryFindEarlierTable(fnAddr, jmptbl)
      with
    | Some(holder, tableEnd), _
    | None, Some(holder, Some tableEnd) ->
#if CFGDEBUG
      dbglog ManagerTid "JumpTable overlap"
      <| $"{jmptbl.InsAddr:x}:{jmptbl.TableAddress:x} lies before {tableEnd:x}"
#endif
      let isOwn = holder.HostFunctionAddr = fnAddr
      Overlapping(tableEnd, isOwn && holder.InsAddr < jmptbl.InsAddr)
    | None, Some(_, None) ->
      StartUnknown
    | None, None when notes.IsStartTaken jmptbl ->
      StartUnknown
    | None, None ->
      notes.FindRefutedTables(fnAddr, jmptbl) |> registerOver fnAddr jmptbl

  /// Checks if the given function recovers the given table only as far as the
  /// recovery has inferred that it starts there, while the code of another jump
  /// has turned out to compute it. What the function finds there, before it
  /// builds again, tells nothing of the table then.
  let hasLostTable fnAddr tblAddr =
    match builders[fnAddr].Context.JumpTables.TryGetValue tblAddr with
    | true, jmptbl -> notes.IsStartTaken jmptbl
    | false, _ -> false

  let markBogus fnAddr tblAddr idx =
    let currentIdx = notes.GetPotentialEndPointIndex tblAddr
    if idx > 0 && (idx - 1) <= currentIdx then
#if CFGDEBUG
      dbglog ManagerTid "BogusJumpTableEntry"
      <| $"{tblAddr:x}:[{idx}] @ {fnAddr:x} is bogus so set the idx to {idx-1}"
#endif
      notes.SetPotentialEndPointByIndex(tblAddr, idx - 1)
      true
    elif idx = 0 && idx < currentIdx then
#if CFGDEBUG
      dbglog ManagerTid "BogusJumpTableEntry"
      <| $"{tblAddr:x}:[{idx}] @ {fnAddr:x} is bogus so set the idx to 0"
#endif
      notes.SetPotentialEndPointByIndex(tblAddr, 0)
      true
    else
#if CFGDEBUG
      dbglog ManagerTid "BogusJumpTableEntry"
      <| $"{tblAddr:x}:[{idx}] @ {fnAddr:x} is bogus but didn't rollback"
#endif
      false

  let cancel fnAddr insAddr tblAddr =
#if CFGDEBUG
    dbglog ManagerTid "JumpTable canceled" $"{insAddr:x} @ {fnAddr:x}"
#endif
    notes.Unregister(tblAddr, fnAddr) |> ignore

  /// Checks if the given target lies within a fragment that carries on the
  /// frame that the indirect branch of the given table runs in, such as the
  /// cold part that a compiler splits off the function of the branch. The FDE
  /// of such a part either starts mid-frame or, when the function runs without
  /// a frame, tells the part by where it lies.
  let isWithinFragment fnAddr tblAddr target =
    match builders[fnAddr].Context.BinHandle.File with
    | :? ELFBinFile as elf ->
      let insAddr = notes.GetIndBranchAddress tblAddr
      let cfa = elf.TryFindCFARegOffset insAddr
      let isPart = elf.IsWithinSplitOffPart(insAddr, target)
      (elf.IsWithinFragment target || isPart)
      && cfa.IsSome
      && cfa = elf.TryFindCFARegOffset target
    | _ ->
      false

  /// Checks if the given target lies past the given function, within the
  /// section that holds the function, which ends the function when no other
  /// is known to follow it.
  let isWithinSectionOf fnAddr target =
    let file = builders[fnAddr].Context.BinHandle.File
    match BinFileOps.tryFindSectionByAddr file fnAddr with
    | Ok sec -> fnAddr < target && target < sec.Address + sec.Size
    | Error _ -> false

  /// Returns the address that a case of a table of the function at the given
  /// address lies past: the entry of the function, or, for a fragment, the
  /// entry of the closest function below it, as the fragment lies amid the
  /// code of a function that starts anywhere down to there.
  let findTableFloor fnAddr =
    if builders.IsFragment fnAddr then
      builders.TryFindBoundingEntryBefore fnAddr |> Option.defaultValue 0UL
    else
      fnAddr

  let isExpandable fnAddr tblAddr nextJumpTarget isFPTab =
    match builders[fnAddr].NextFunctionAddress with
    | _ when builders[fnAddr].Context.EntersFragmentAt nextJumpTarget ->
      (* The function branches there itself, as the range check of a switch
         goes to its default, wherever GCC lays that. *)
      true
    | Some nextFnAddr ->
      (* A hole in the table points to the end of the function, which is where
         the next function begins if no padding lies between the two. The next
         function can be an import, which has no builder to ask, so we go by
         its address alone. *)
      isFPTab (* Since we are handling a function pointer table, we just go *)
      || (findTableFloor fnAddr < nextJumpTarget
          && nextJumpTarget <= nextFnAddr)
      || isWithinFragment fnAddr tblAddr nextJumpTarget
    | None ->
      isWithinSectionOf fnAddr nextJumpTarget

  let confirm fnAddr tblAddr idx nextJumpTarget isFPTab =
#if CFGDEBUG
    let next = nextJumpTarget |> Option.map (fun addr -> $"{addr:x}")
    dbglog ManagerTid "JumpTable success"
    <| $"{tblAddr:x}[{idx}] @ {fnAddr:x} -> {next}"
#endif
    hostFunctions.Add fnAddr |> ignore
    notes.SetConfirmedEndPoint(tblAddr, idx)
    match nextJumpTarget with
    | Some target when notes.IsExpandable(tblAddr, idx + 1) ->
      isExpandable fnAddr tblAddr target isFPTab
    | Some _ ->
      false
    | None ->
      (* The slot after the entry holds no entry, so the table ends here. *)
      notes.SetPotentialEndPointByIndex(tblAddr, idx)
      false

  /// Checks if the function of the given builder no longer holds the indirect
  /// jump of the given table, as a function that has come to light since the
  /// function took the jump in starts at or before the jump. What the function
  /// has found of the table then tells nothing of the table.
  let losesJump (builder: ICFGBuildable<'FnCtx, 'GlCtx>) tblAddr =
    match builder.Context.JumpTables.TryGetValue tblAddr with
    | true, jmptbl ->
      match builder.NextFunctionAddress with
      | Some next -> next <= jmptbl.InsAddr
      | None -> false
    | false, _ ->
      false

  /// Gives the given table up for the given function, so that the function
  /// ignores it from now on, and another that holds its indirect jump may own
  /// it. The functions waiting on the note of the function start over to
  /// register the table anew.
  let giveUp fnAddr tblAddr =
    for waitingFnAddr in notes.GiveUp(tblAddr, fnAddr) do
      restartIfNotInProgress builders[waitingFnAddr]

  /// Handles a jump table recovery request from a function builder.
  member _.Handle req =
    match req with
    | NotifyRecovery(fnAddr, jmptbl, ch) ->
      ch.Reply <| register fnAddr jmptbl
    | NotifyBogusEntry(fnAddr, tblAddr, idx, ch) ->
      let hasLost = hasLostTable fnAddr tblAddr
      let hasNote = notes.HasNote tblAddr
      ch.Reply(hasLost || hasNote && markBogus fnAddr tblAddr idx)
    | CancelRecovery(fnAddr, insAddr, tblAddr) ->
      cancel fnAddr insAddr tblAddr
    | ReportSuccess(fnAddr, tblAddr, idx, nextTarget, isFPTab, ch) ->
      let hasNote = notes.HasNote tblAddr && not (hasLostTable fnAddr tblAddr)
      ch.Reply(hasNote && confirm fnAddr tblAddr idx nextTarget isFPTab)

  /// Rolls back the jump table entry that the builder was recovering, if any,
  /// by shrinking the table to the entries before it, or by marking the table
  /// as a phantom if the entry was its first. A builder whose function no
  /// longer holds the indirect jump of the table gives the table up instead,
  /// as its failure tells nothing of the table, and so does one that fails at
  /// the first entry of a table whose start the recovery has inferred, as
  /// another may start there. Returns true if there was such an entry.
  member _.Rollback(builder: ICFGBuildable<'FnCtx, 'GlCtx>) =
    match List.tryHead builder.Context.JumpTableRecoveryStatus with
    | None ->
      false
    | Some(tblAddr, _) when not (notes.HasNote tblAddr) ->
      false
    | Some(tblAddr, _) when hasLostTable builder.EntryPoint tblAddr ->
      true
    | Some(tblAddr, idx) when losesJump builder tblAddr
                              || (idx = 0 && notes.IsStartInferred tblAddr) ->
#if CFGDEBUG
      dbglog ManagerTid "Rollback for jump table"
      <| $"{tblAddr:x}[{idx}] @ {builder.EntryPoint:x} is given up"
#endif
      giveUp builder.EntryPoint tblAddr
      true
    | Some(tblAddr, 0) ->
#if CFGDEBUG
      dbglog ManagerTid "Rollback for jump table"
      <| $"{tblAddr:x}[0] @ {builder.EntryPoint:x} is a phantom"
#endif
      (* No entry is left, so no table starts there. *)
      notes.MarkPhantom tblAddr
      true
    | Some(tblAddr, idx) ->
#if CFGDEBUG
      dbglog ManagerTid "Rollback for jump table"
      <| $"{tblAddr:x}[{idx}] @ {builder.EntryPoint:x}"
#endif
      notes.SetPotentialEndPointByIndex(tblAddr, idx - 1)
      true

  /// Forgets what the given function has found of its jump tables, as its
  /// range has grown: an entry past where the range ended, which ended a
  /// table before it or made the table a phantom, may lie within it now. The
  /// function registers its tables anew as it builds again, and the functions
  /// waiting on their notes start over.
  member _.Forget(fnAddr: Addr) =
    for tblAddr in notes.GetTablesOf fnAddr do
      for waitingFnAddr in notes.Unregister(tblAddr, fnAddr) do
        restartIfNotInProgress builders[waitingFnAddr]

  /// Has the function ever recovered a jump table? This stays true even after
  /// the function is rebuilt from scratch.
  member _.HasJumpTable fnAddr = hostFunctions.Contains fnAddr
