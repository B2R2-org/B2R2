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

/// Represents a way that the code of a function or of a fragment goes on into
/// a fragment, as the last building of the code left it.
type internal FragmentWay =
  { /// Where the function or the fragment that goes there starts.
    Unit: Addr
    /// Where the instruction lies that goes there.
    Source: Addr
    /// How the instruction that goes there goes there.
    Kind: FragmentWayKind
    /// Whether the instruction leaves the stack pointer where the function or
    /// the fragment entered.
    KeepsEntryStack: bool
    /// Whether the instruction leaves the function or the fragment for code
    /// within its range, as the rules of the architecture tell that a function
    /// starts there.
    LeavesWithinRange: bool }

/// Holds the bounds that the promotion of fragments keeps to as it tells the
/// range of the parts that a compiler split off functions from the layout of
/// the fragments.
[<AutoOpen>]
module private SplitOffRegionBounds =
  /// How many functions may go on into a part that a compiler split off a
  /// function, itself or through other parts: the function, and another one
  /// whose code the compiler has merged with that of the function.
  [<Literal>]
  let MaxPartOwners = 2

  /// How many fragments a run needs to hold, and how many functions need to
  /// enter them, at least, to tell the range of the parts that a compiler
  /// split off functions, rather than a few functions that the recovery knows
  /// only as fragments, which happen to lie next to one another.
  [<Literal>]
  let MinSplitOffRun = 3

/// Represents the stage of the CFG recovery that promotes fragments to
/// functions, once the recovery is done building: it reads what the recovery
/// has built and builds nothing anew. A fragment that it promotes is a function
/// from then on, which every way into it calls as its tail, while the rest stay
/// fragments, which the end of the recovery joins to what goes on into them. It
/// first tells the range of the parts that a compiler split off functions from
/// the layout of the fragments, where it promotes none, as such a part looks
/// like a function where its function runs without a frame. It promotes a
/// fragment elsewhere only on evidence that holds whatever the architecture:
/// every way into the fragment is a jump out of the range of a function that
/// always goes there, which leaves the stack pointer where the function
/// entered, so that the code there returns to the caller of the function as a
/// function does, unless the code shows otherwise: a function reaches the entry
/// of the fragment within its range, as a function keeps its code in one piece
/// from its entry on, the fragment goes back into the range of what goes on
/// into it, it breaks the calling convention, which a function keeps, or it is
/// a trampoline through which the ways into it call a function, as a stub that
/// a linker lays between a jump and a function out of its reach is. Nor is it
/// one where the call frame information tells that it lies amid a function, as
/// a routine that hand-written code keeps in a function of its own ends the
/// range of that function short of code that it jumps to. The stage judges the
/// presumed functions by the same evidence, which the recovery has built as
/// functions already: it proves one that the evidence tells to be a function,
/// and finds the others unfounded. A recovery that knows every function up
/// front promotes none.
type FragmentPromotion<'FnCtx, 'GlCtx>
  public(builders: CFGBuilderTable<'FnCtx, 'GlCtx>) =
  /// Returns the entry and the context of the given builder, if it has built
  /// its function or fragment through and has not retired.
  let tryGetBuiltContext (builder: IFunctionBuilder) =
    match builder with
    | :? ICFGBuildable<'FnCtx, 'GlCtx> as built
      when built.BuilderState = Finished
           && not (builders.IsRetired built.EntryPoint) ->
      Some(built.EntryPoint, built.Context)
    | _ ->
      None

  /// The contexts of the functions and the fragments that the recovery has
  /// built, by their entries.
  let contexts =
    builders.Values |> Array.choose tryGetBuiltContext |> dict

  /// Checks if a fragment or a presumed function starts at the given address,
  /// which the stage judges, rather than a function known to be one. All of
  /// them count as fragments in what the stage tells of them.
  let isFragment addr = builders.IsFragment addr || builders.IsPresumed addr

  /// Where the fragments start that the recovery has built, in order.
  let fragments =
    contexts.Keys |> Seq.filter isFragment |> Seq.sort |> Seq.toArray

  /// The ways into each fragment that the recovery has built, by the entry of
  /// the fragment.
  let ways =
    let ways = Dictionary<Addr, List<FragmentWay>>()
    for entry in fragments do ways[entry] <- List()
    let add entry (noted: FragmentWays) =
      for struct (src, target, kind) in noted.Ways do
        match ways.TryGetValue target with
        | true, into ->
          into.Add
            { Unit = entry
              Source = src
              Kind = kind
              KeepsEntryStack = noted.KeepsEntryStack src
              LeavesWithinRange = noted.LeavesWithinRange src }
        | false, _ ->
          ()
    for KeyValue(entry, ctx: CFGBuildingContext<_, _>) in contexts do
      match ctx.FragmentWays with
      | null -> ()
      | noted -> add entry noted
    ways

  /// Checks if the code at the given entry runs on into the function after
  /// it, which starts at the given address: the false way of a conditional
  /// jump, which the code leaves out as lying past its range, or code that
  /// runs on into the entry as it calls the function as its tail.
  let runsOnInto entry next =
    let ctx = contexts[entry]
    ctx.BlocksPastBoundary |> Seq.exists (fun range -> range.Min = next)
    || ctx.CFG.Vertices
       |> Array.exists (fun v ->
         let bbl = v.VData.Internals
         bbl.IsAbstract
         && bbl.BlockAddress = next
         && ctx.CFG.GetPreds v
            |> Array.exists (fun pred ->
              ctx.RunsOnInto(pred.VData, next)))

  /// Returns where the range of the function or the fragment at the given
  /// entry ends, if anywhere: where the function after it starts, or, if its
  /// code runs on into that function, where the range of that one ends, as
  /// the two are one piece of code.
  let rec findRangeEnd entry =
    match builders.TryFindBoundingEntryAfter entry with
    | Some next when contexts.ContainsKey next && runsOnInto entry next ->
      findRangeEnd next
    | next ->
      next

  /// Where the range of each function or fragment ends that goes on into a
  /// fragment, as findRangeEnd tells, by its entry.
  let rangeEnds = Dictionary<Addr, Addr option>()

  /// Checks if the given target lies out of the range of the function or the
  /// fragment at the given entry: below its entry, or at or past where its
  /// range ends, as findRangeEnd tells.
  let liesOutOfRange entry target =
    let rangeEnd =
      match rangeEnds.TryGetValue entry with
      | true, rangeEnd ->
        rangeEnd
      | false, _ ->
        let rangeEnd = findRangeEnd entry
        rangeEnds[entry] <- rangeEnd
        rangeEnd
    target < entry || rangeEnd |> Option.exists (fun e -> target >= e)

  /// Returns what goes on into the fragment at the given entry, and what goes
  /// on into the fragments among those in turn, as far as the ways reach.
  let collectAncestors entry =
    let ancestors = HashSet<Addr>()
    let pending = Stack<Addr>([ entry ])
    while pending.Count > 0 do
      match ways.TryGetValue(pending.Pop()) with
      | true, into ->
        for way in into do
          if ancestors.Add way.Unit && isFragment way.Unit then
            pending.Push way.Unit
          else
            ()
      | false, _ ->
        ()
    ancestors

  /// What goes on into each fragment that goes on into other fragments, and so
  /// on, as collectAncestors tells, by the entry of the fragment.
  let ancestorsOf = Dictionary<Addr, HashSet<Addr>>()

  /// Returns what goes on into the fragment at the given entry, and so on, as
  /// collectAncestors tells, collecting it but once.
  let findAncestors entry =
    match ancestorsOf.TryGetValue entry with
    | true, ancestors ->
      ancestors
    | false, _ ->
      let ancestors = collectAncestors entry
      ancestorsOf[entry] <- ancestors
      ancestors

  /// Checks if the given target lies out of the range of everything that goes
  /// on into the fragment at the given entry, as collectAncestors tells: a
  /// fragment that runs as part of a function goes into another function
  /// only out of the range of that function, while a veneer that branches
  /// back into the function that jumps to it goes into its middle.
  let leavesAncestors entry target =
    findAncestors entry |> Seq.forall (fun unit -> liesOutOfRange unit target)

  /// Returns the functions that go on into the fragment at the given entry,
  /// themselves or through other fragments.
  let findOwners entry =
    findAncestors entry |> Seq.filter (isFragment >> not) |> Seq.toArray

  /// Checks if the given way into the fragment at the given entry jumps there
  /// as a function calls its tail, as the given check tells which functions
  /// or fragments jump as functions do by now: a jump that always goes there,
  /// leaving its range, or leaving within it as the rules of the architecture
  /// tell, with the stack pointer where its function entered. A conditional
  /// jump to code where no function is known to start is how code enters a
  /// part split off its function, or an error path that hand-written code
  /// shares, so it tells nothing, unless the rules of the architecture tell
  /// that it may call a function there as its tail.
  let jumpsAsTail jumpsAsFunction entry (way: FragmentWay) =
    jumpsAsFunction way.Unit
    && (way.Kind = FragmentWayKind.Jump
        || way.Kind = FragmentWayKind.CondTailCall)
    && way.KeepsEntryStack
    && (way.LeavesWithinRange || liesOutOfRange way.Unit entry)

  /// Checks if the given way into the fragment at the given entry calls it as
  /// its tail, as jumpsAsTail tells, leaving the range of what goes on into
  /// it as well, if it is a fragment, as leavesAncestors tells.
  let callsAsTail jumpsAsFunction entry (way: FragmentWay) =
    jumpsAsTail jumpsAsFunction entry way
    && (not (isFragment way.Unit) || leavesAncestors way.Unit entry)

  /// Checks if the code of the function whose range holds the given entry
  /// reaches the entry itself: one of its blocks holds the entry.
  let isReachedWithinRange entry =
    match builders.TryFindBoundingEntryBefore entry with
    | Some host when contexts.ContainsKey host ->
      contexts[host].CFG.Vertices
      |> Array.exists (fun v ->
        let bbl = v.VData.Internals
        not bbl.IsAbstract && bbl.Range.IsIncluding entry)
    | _ ->
      false

  /// Returns where the code of the fragment at the given entry goes on into
  /// other fragments, and where the code of those goes on into others in turn.
  let collectReached entry =
    let reached = HashSet<Addr>()
    let pending = Stack<Addr>([ entry ])
    while pending.Count > 0 do
      match contexts[pending.Pop()].FragmentWays with
      | null ->
        ()
      | noted ->
        for struct (_, target, _) in noted.Ways do
          if reached.Add target && ways.ContainsKey target then
            pending.Push target
          else
            ()
    reached

  /// Checks if the given target lies in the range of what goes on into the
  /// fragment at the given entry by the given way, past where that starts: up
  /// to where its range ends, but no further than the fragment, if the way
  /// leaves for it within the range.
  let liesInRangeOf entry (way: FragmentWay) target =
    target > way.Unit
    && not (liesOutOfRange way.Unit target)
    && (not way.LeavesWithinRange || target < entry)

  /// Checks if the code of the fragment at the given entry, or that of the
  /// fragments that it goes on into, goes back into the range of something
  /// that goes on into it, past where that starts. A function goes into
  /// another function only at its entry, so such a fragment is a piece of
  /// the code that goes on into it, as a veneer that a linker puts past the
  /// next function is, which branches back into its function.
  let goesBackIntoRange entry =
    let reached = collectReached entry
    ways[entry]
    |> Seq.exists (fun way -> reached |> Seq.exists (liesInRangeOf entry way))

  /// Checks if the evidence of the ways into the fragment at the given entry
  /// and of its code tells a function there, as the given check tells which
  /// functions or fragments jump as functions do by now: every way into it
  /// jumps there as a function calls its tail, and one at least calls it as
  /// its tail, out of the range of what goes on into it, which proves that a
  /// function starts there, even if another way goes there from a fragment
  /// within the range of what goes on into that, as an error path that both
  /// __divsi3 and __aeabi_idivmod of libgcc go to jumps to __aeabi_idiv0,
  /// which lies past __aeabi_idivmod. No function reaches its entry within
  /// its range, it keeps the calling convention, it is no trampoline, and it
  /// goes back into the range of nothing that goes on into it.
  let isTailCallTarget jumpsAsFunction entry =
    let into = ways[entry]
    Seq.forall (jumpsAsTail jumpsAsFunction entry) into
    && Seq.exists (callsAsTail jumpsAsFunction entry) into
    && not (isReachedWithinRange entry)
    && not contexts[entry].BreaksCallingConvention
    && not contexts[entry].IsTrampoline
    && not (goesBackIntoRange entry)

  /// Checks if the fragment at the given entry runs on the stack as the
  /// function that goes on into it got it, as the given check tells which
  /// functions or fragments jump as functions do by now: every way into it,
  /// however it goes there, leaves the stack pointer where something that
  /// jumps as a function does entered, so that a jump of the fragment that
  /// keeps the stack pointer where the fragment entered does as a jump of the
  /// function would, as an error path that __divsi3 of libgcc branches to
  /// jumps to __aeabi_idiv0.
  let runsWithoutFrame jumpsAsFunction entry =
    let into = ways[entry]
    into.Count > 0
    && into
       |> Seq.forall (fun way ->
         way.KeepsEntryStack && jumpsAsFunction way.Unit)

  /// Finds the least set of fragments that the given check keeps to, as it
  /// tells, given which functions or fragments jump as functions do by now,
  /// whether a fragment is a function: the functions, the fragments found,
  /// and the fragments that run without a frame, as runsWithoutFrame tells.
  /// Taking a fragment for a function, or for one that runs without a frame,
  /// makes its jumps those of a function, which may make the fragments that
  /// they go to functions in turn, so the search goes over the fragments
  /// again until it finds no more. Each find only adds to what jumps as a
  /// function does, so the set does not hang on the order.
  let findLeastSet check =
    let found = HashSet<Addr>()
    let frameless = HashSet<Addr>()
    let jumpsAsFunction entry =
      not (isFragment entry)
      || found.Contains entry
      || frameless.Contains entry
    let mutable changed = true
    while changed do
      changed <- false
      for entry in fragments do
        if not (frameless.Contains entry)
           && runsWithoutFrame jumpsAsFunction entry then
          frameless.Add entry |> ignore
          changed <- true
        else
          ()
        if not (found.Contains entry) && check jumpsAsFunction entry then
          found.Add entry |> ignore
          changed <- true
        else
          ()
    found

  /// The fragments that the evidence of the ways into them and of their code
  /// tells functions, as isTailCallTarget tells, wherever they lie.
  let tailCallTargets = lazy findLeastSet isTailCallTarget

  /// Tells from which side functions go on into the fragment at the given
  /// entry, as findOwners tells, if it may be a part that a compiler split off
  /// one: Some true if from code above it alone, Some false if from code below
  /// it alone, and None if from both sides, or if none does, or more do than
  /// MaxPartOwners tells, as a part belongs to its function alone.
  let trySideOfPart entry =
    let owners = findOwners entry
    if Array.isEmpty owners || owners.Length > MaxPartOwners then None
    elif owners |> Array.forall (fun owner -> owner > entry) then Some true
    elif owners |> Array.forall (fun owner -> owner < entry) then Some false
    else None

  /// Returns where the functions and the fragments start, in order, each with
  /// the side that trySideOfPart tells of a fragment.
  let listSides () =
    contexts.Keys
    |> Seq.sort
    |> Seq.map (fun entry ->
      struct (entry, if isFragment entry then trySideOfPart entry else None))
    |> Seq.toArray

  /// Returns the runs of the given functions and fragments, which listSides
  /// lists, that hold more fragments entered from the given side than anything
  /// else, each as the entries of those fragments in order. A run starts at
  /// the first of them, goes on for as long as they outnumber the rest, and
  /// ends at the one up to which they do so the most: functions that the
  /// compiler took for cold as a whole lie among the parts, up to eight in a
  /// row in PostgreSQL.
  let findRuns listed side =
    let runs = List<Addr[]>()
    let members = List<Addr>()
    let mutable lead = 0
    let mutable best = struct (0, 0)
    let close () =
      let struct (_, length) = best
      if length > 0 then runs.Add(members.GetRange(0, length).ToArray()) else ()
      members.Clear()
      lead <- 0
      best <- struct (0, 0)
    for struct (entry, sideOfEntry) in listed do
      if sideOfEntry = Some side then
        members.Add entry
        lead <- lead + 1
        let struct (bestLead, _) = best
        if lead > bestLead then best <- struct (lead, members.Count) else ()
      elif lead > 1 then
        lead <- lead - 1
      else
        close ()
    close ()
    runs

  /// Checks if functions out of the given run go on into most of its fragments,
  /// as findOwners tells, as the functions that a compiler split parts off lie
  /// apart from the parts, while functions that call their neighbors as their
  /// tails, which the recovery knows only as fragments, lie among them.
  let isEnteredFromOutside (members: Addr[]) =
    let first, last = members[0], Array.last members
    let isOutside owner = owner < first || owner > last
    let entered =
      members
      |> Array.filter (findOwners >> Array.forall isOutside)
      |> Array.length
    entered > members.Length - entered

  /// Checks if at least as many functions as MinSplitOffRun tells go on into
  /// the fragments of the given run, as findOwners tells: a compiler splits a
  /// part off each function of its own, while functions that a single function
  /// jumps to, as a dispatch does, may lie one after another as well.
  let hasDistinctOwners (members: Addr[]) =
    members
    |> Seq.collect findOwners
    |> Seq.distinct
    |> Seq.length
    >= MinSplitOffRun

  /// Checks if the fragments of the given run are mostly none of the
  /// tailCallTargets: a compiler splits a part off a function to go there on
  /// a condition, mostly, or within the frame of the function, so the parts
  /// of a run are mostly not entered as a function is, while functions that
  /// functions apart call as their tails, one each, are all entered so.
  let isMostlyNoTailCallTargets (members: Addr[]) =
    let targets =
      members |> Array.filter tailCallTargets.Value.Contains |> Array.length
    let others = members.Length - targets
    others >= MinSplitOffRun && others > targets

  /// The range of the parts that a compiler split off functions, if the
  /// layout of the fragments tells one: GNU ld lays them together, ahead of
  /// the code of the functions that they belong to, or past it, so they make
  /// the longest run of fragments that findRuns finds, entered mostly from
  /// out of the run, as isEnteredFromOutside tells, from distinct functions,
  /// as hasDistinctOwners tells, mostly not as functions are entered, as
  /// isMostlyNoTailCallTargets tells, which holds at least MinSplitOffRun
  /// fragments. A part split off a function that runs without a frame looks
  /// like a function that the function calls as its tail, and no call frame
  /// information may tell it.
  let splitOffRegion =
    lazy
      let listed = listSides ()
      Seq.append (findRuns listed true) (findRuns listed false)
      |> Seq.filter (fun members ->
        members.Length >= MinSplitOffRun
        && isEnteredFromOutside members
        && hasDistinctOwners members
        && isMostlyNoTailCallTargets members)
      |> Seq.sortBy (fun members -> -members.Length, members[0])
      |> Seq.tryHead
      |> Option.map (fun members -> members[0], Array.last members)

  /// Checks if the fragment at the given entry lies in the range of the parts
  /// that a compiler split off functions, as splitOffRegion tells.
  let isInSplitOffRegion entry =
    splitOffRegion.Value
    |> Option.exists (fun (first, last) -> first <= entry && entry <= last)

  /// Checks if the call frame information tells that the fragment at the given
  /// entry lies amid a function: a frame that starts elsewhere covers the
  /// entry, and describes the code there, as the function goes there from
  /// within the frame, and the code of the fragment ends within it.
  let liesAmidFrame entry =
    let ctx = contexts[entry]
    match FrameEvidence.tryFindFrameAround ctx.BinHandle entry with
    | Some frame ->
      ways[entry] |> Seq.exists (fun way -> frame.IsIncluding way.Source)
      && ctx.CFG.Vertices
         |> Array.forall (fun v ->
           let bbl = v.VData.Internals
           bbl.IsAbstract
           || frame.Min <= bbl.Range.Min && bbl.Range.Max <= frame.Max)
    | None ->
      false

  /// Checks if the fragment at the given entry is a function, as the given
  /// check tells which functions or fragments jump as functions do by now:
  /// it lies out of the range of the parts that a compiler split off
  /// functions, the evidence of the ways into it and of its code tells a
  /// function there, as isTailCallTarget tells, and no call frame information
  /// tells that it lies amid a function, as liesAmidFrame does.
  let isPromotable jumpsAsFunction entry =
    not (isInSplitOffRegion entry)
    && isTailCallTarget jumpsAsFunction entry
    && not (liesAmidFrame entry)

  /// The fragments to promote, as the least set that isPromotable keeps to, as
  /// findLeastSet finds it.
  let promotable =
    lazy
      if builders.IsClosed then HashSet<Addr>()
      else findLeastSet isPromotable

  /// Returns the presumed functions that the evidence tells to be none, in
  /// order.
  member _.FindUnfounded() =
    fragments
    |> Array.filter (fun entry ->
      builders.IsPresumed entry && not (promotable.Value.Contains entry))

  /// Promotes the fragments that are functions, and proves the presumed
  /// functions that are ones, returning the entries of the former in order,
  /// as the latter are functions to the recovery already.
  member _.Run() =
    fragments
    |> Array.filter promotable.Value.Contains
    |> Array.filter builders.Promote
