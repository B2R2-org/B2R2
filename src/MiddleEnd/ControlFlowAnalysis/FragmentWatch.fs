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

/// Represents the watch that the task manager keeps over the ways into the
/// fragments and the presumed functions, which the recovery builds only as
/// long as something goes there: a fragment, as long as a function reaches
/// it, and a presumed function, as long as a jump shows that a function starts
/// there. The watch notes the entries that may have lost a way as builders
/// start over or fail, so that the check, which runs each time every builder
/// is done, goes through those alone rather than every fragment, as most stay
/// as they are from one check to the next.
type internal FragmentWatch<'FnCtx, 'GlCtx>
  public(builders: CFGBuilderTable<'FnCtx, 'GlCtx>,
         dependenceMap: FunctionDependenceMap) =

  /// The entries of the fragments and the presumed functions that may have
  /// lost a way since the last check, or that have come to light since.
  let toCheck = HashSet<Addr>()

  /// The fragments that have come back once as a jump leaves for them within
  /// the range of its code.
  let broughtBack = HashSet<Addr>()

  /// Checks if the builder at the given address builds a fragment or a
  /// presumed function, which has a place in the recovery only as long as
  /// something goes there.
  let isUnproven addr = builders.IsFragment addr || builders.IsPresumed addr

  let note addr = if isUnproven addr then toCheck.Add addr |> ignore else ()

  /// Checks if the builder at the given address has built what it builds, so
  /// that what it enters is reached.
  let hasBuilt addr =
    let builder = builders[addr]
    builder.BuilderState = Finished || builder.BuilderState = ForceFinished

  /// Checks if the builder at the given address has built a function, which
  /// has not retired.
  let isBuiltFunction addr =
    not (builders.IsFragment addr)
    && not (builders.IsRetired addr)
    && hasBuilt addr

  /// Checks if the builder at the given caller address enters the fragment at
  /// the given entry as it leaves its range, below its entry or past where
  /// the range ends, as a function always does, which it does whether a
  /// fragment starts there or not, rather than as a fragment goes on into
  /// another one where it reaches its entry amid its range.
  let entersIndependently caller entry =
    not (builders.IsFragment caller)
    || entry < caller
    || Option.exists (fun next -> entry >= next)
                     builders[caller].NextFunctionAddress

  /// Checks if the builder at the given caller address leaves for the fragment
  /// at the given entry within its range, as the rules of the architecture
  /// tell that a function starts there.
  let leavesWithinRangeFor caller entry =
    builders[caller].Context.LeavesWithinRangeFor entry

  /// Searches the callers of the given entry, and those of the callers that
  /// the given function passes on, and so on, for one that the function takes
  /// for the answer. The function gets a caller along with what it calls and
  /// the function that passes a caller on.
  let existsAncestor entry judge =
    let visited = HashSet<Addr>([ entry ])
    let pending = Stack<Addr>([ entry ])
    let passOn caller = if visited.Add caller then pending.Push caller else ()
    let mutable found = false
    while not found && pending.Count > 0 do
      let callee = pending.Pop()
      found <-
        dependenceMap.ExistsConfirmedCaller(callee, fun caller ->
          judge passOn caller callee)
    found

  /// Checks if a function reaches the code that the builder at the given
  /// address has built, as it is the function itself, or a fragment that the
  /// function enters in any way, or that another such fragment does. One that
  /// has retired reaches nothing, whatever calls it.
  let isCodeReached addr =
    if builders.IsFragment addr then
      existsAncestor addr (fun passOn caller _ ->
        if not (hasBuilt caller) then
          false
        elif builders.IsFragment caller then
          passOn caller
          false
        else
          isBuiltFunction caller)
    else
      isBuiltFunction addr

  /// Checks if fragments meet at the given entry, as FragmentOverlap tells of
  /// those around it that a function reaches, as isCodeReached tells: two that
  /// it takes to hold their code go on into the entry, so that both would hold
  /// the code there if no fragment started there.
  let startsOverlap entry =
    let around = builders.FindFragmentsAround entry
    let isAround caller = System.Array.BinarySearch(around, caller) >= 0
    let findCallers entry =
      dependenceMap.GetConfirmedCallers entry
      |> Array.filter (fun caller -> hasBuilt caller && isCodeReached caller)
    let isEntered entry =
      findCallers entry
      |> Array.exists (fun caller ->
        not (isAround caller) || leavesWithinRangeFor caller entry)
    let callersOf = findCallers >> Array.filter isAround
    let needed = FragmentOverlap.findNeeded around callersOf isEntered
    needed.Contains entry

  /// Checks if a function reaches the fragment at the given entry, as code that
  /// it reaches, as isCodeReached tells, leaves its range for the fragment, as
  /// entersIndependently tells, or leaves for it within the range, as
  /// leavesWithinRangeFor tells, or as fragments meet there. A fragment that
  /// only another one enters, where it reaches the entry amid its range, is
  /// reached by none. It makes no difference whether the code that leaves for
  /// the fragment is itself reached amid a range, as it would leave that range
  /// just as well if no fragment started where it does.
  let isReached entry =
    dependenceMap.ExistsConfirmedCaller(entry, fun caller ->
      hasBuilt caller
      && (entersIndependently caller entry
          || leavesWithinRangeFor caller entry)
      && isCodeReached caller)
    || startsOverlap entry

  /// Checks if the function at the given caller address jumps to the given
  /// entry as code of another function: from past the entry, or over the
  /// function closest below the entry, whose range alone would hold the entry
  /// if no function started there, so that its own jump there would tell
  /// nothing.
  let jumpsFromAfar caller entry =
    caller > entry
    || builders.TryFindBoundingEntryBefore entry
       |> Option.exists (fun host -> caller < host)

  /// Checks if a function still shows that one starts at the given entry, as
  /// TailCallEvidence tells, jumping there from afar, as jumpsFromAfar tells.
  /// A presumed function counts only if another one shows it in turn, up to a
  /// function that is known to be one, so that no two show each other.
  let isShown entry =
    existsAncestor entry (fun passOn caller callee ->
      if not (isBuiltFunction caller)
         || not (builders[caller].Context.ShowsFunctionAt callee)
         || not (jumpsFromAfar caller callee) then
        false
      elif builders.IsPresumed caller then
        passOn caller
        false
      else
        true)

  /// Checks if the builder at the given caller address brings back the retired
  /// fragment at the given entry as it enters it: it leaves its range for the
  /// fragment, which it does whether one starts there or not, rather than goes
  /// on into it amid its range, or it leaves for it within the range. The
  /// latter brings a fragment back only once: the rules may tell it by the way
  /// to the jump, which runs through the code of the fragment itself once that
  /// has retired, so that the two would bring each other about forever.
  member _.BringsBack(caller, entry) =
    entersIndependently caller entry
    || leavesWithinRangeFor caller entry && broughtBack.Add entry

  /// Notes the fragment or the presumed function at the given entry, if one is
  /// there, as one to check: it has come to light, or the code before it
  /// reaches its code.
  member _.Note(entry: Addr) = note entry

  /// Notes that the builder at the given address is about to forget what it
  /// calls, as it starts over or fails, so that what it calls may have lost a
  /// way.
  member _.NoteLosing(addr: Addr) =
    note addr
    dependenceMap.IterCallees(addr, note)

  /// Returns the presumed functions, among the entries to check, that no
  /// function shows to be one any longer, as isShown tells, or that the code
  /// before them reaches, as the given check tells, in order, leaving only
  /// the fragments to check.
  member _.TakeUnfounded isReachedFromBefore =
    let entries = toCheck |> Seq.filter builders.IsPresumed |> Seq.toArray
    for entry in entries do toCheck.Remove entry |> ignore
    entries
    |> Array.filter (fun entry ->
      not (isShown entry) || isReachedFromBefore entry)
    |> Array.sort

  /// Returns the fragments that no function reaches any longer, as isReached
  /// tells, in order: those among the entries to check, and those that only
  /// such fragments enter. This leaves to check the presumed functions, and
  /// what the returned fragments enter, as the fragments that take in their
  /// code may reach it amid their ranges.
  member _.TakeUnreached() =
    let unreached = HashSet<Addr>()
    let pending = Stack<Addr>(toCheck |> Seq.filter builders.IsFragment)
    for entry in pending do toCheck.Remove entry |> ignore
    while pending.Count > 0 do
      let entry = pending.Pop()
      if builders.IsLiveFragment entry
         && not (unreached.Contains entry)
         && not (isReached entry) then
        unreached.Add entry |> ignore
        dependenceMap.IterConfirmedCallees(entry, fun callee ->
          pending.Push callee)
      else
        ()
    for entry in unreached do dependenceMap.IterConfirmedCallees(entry, note)
    unreached |> Seq.sort |> Seq.toArray
