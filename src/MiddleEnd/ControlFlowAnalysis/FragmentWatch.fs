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
/// fragments, which the recovery builds only as long as a function reaches
/// them. The watch notes the fragments that may have lost a way as builders
/// start over or fail, so that the check, which runs each time every builder
/// is done, goes through those alone rather than every fragment, as most stay
/// as they are from one check to the next.
type internal FragmentWatch<'FnCtx, 'GlCtx>
  public(builders: CFGBuilderTable<'FnCtx, 'GlCtx>,
         dependenceMap: FunctionDependenceMap) =

  /// The entries of the fragments that may have lost a way since the last
  /// check, or that have come to light since.
  let toCheck = HashSet<Addr>()

  let note addr =
    if builders.IsFragment addr then toCheck.Add addr |> ignore else ()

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

  /// Checks if a function reaches the fragment at the given entry, as it
  /// leaves its range for it, or for a fragment that leaves its own for it in
  /// turn, and so on, as entersIndependently tells: a fragment that only
  /// fragments enter, where they reach its entry amid their ranges, is
  /// reached by none of them.
  let isReached entry =
    existsAncestor entry (fun passOn caller callee ->
      if not (hasBuilt caller) || not (entersIndependently caller callee) then
        false
      elif builders.IsFragment caller then
        passOn caller
        false
      else
        isBuiltFunction caller)

  /// Checks if the builder at the given caller address enters the fragment at
  /// the given entry whether a fragment starts there or not, as it leaves its
  /// range for it, rather than as a fragment goes on into another one where
  /// it reaches its entry amid its range.
  member _.EntersIndependently(caller, entry) = entersIndependently caller entry

  /// Notes the fragment at the given entry, if one is there, as one to check,
  /// as it has come to light.
  member _.Note(entry: Addr) = note entry

  /// Notes that the builder at the given address is about to forget what it
  /// calls, as it starts over or fails, so that what it calls may have lost a
  /// way.
  member _.NoteLosing(addr: Addr) =
    note addr
    dependenceMap.IterCallees(addr, note)

  /// Returns the fragments that no function reaches any longer, as isReached
  /// tells, in order: those among the entries to check, and those that only
  /// such fragments enter, leaving none to check.
  member _.TakeUnreached() =
    let unreached = HashSet<Addr>()
    let pending = Stack<Addr>(toCheck)
    toCheck.Clear()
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
    unreached |> Seq.sort |> Seq.toArray
