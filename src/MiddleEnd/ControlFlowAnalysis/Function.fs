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
open B2R2.FrontEnd
open B2R2.FrontEnd.BinFile
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph

/// Joins to the CFG of a function the fragments that it enters, which the
/// recovery builds on their own.
[<AutoOpen>]
module private FragmentJoin =
  /// Checks if the given vertex of the given CFG stands for the fragment at
  /// its address, as the given check tells: an abstract vertex that a jump
  /// leads to as it would to a tail.
  let isFragmentJump isFragment (g: LowUIRCFG) (v: IVertex<LowUIRBasicBlock>) =
    let bbl = v.VData.Internals
    bbl.IsAbstract
    && isFragment bbl.PPoint.Address
    && g.GetPredEdges v |> Array.exists (fun e -> e.Label = TailCallEdge)

  /// Returns the fragments that the given CFG enters, and those that they
  /// enter in turn, as the given function finds the context of each, in the
  /// order of their entries.
  let collectFragments (cfg: LowUIRCFG) (tryGetFragment: Addr -> _ option) =
    let isFragment = tryGetFragment >> Option.isSome
    let found = SortedList<Addr, CFGBuildingContext<_, _>>()
    let rec visit (g: LowUIRCFG) =
      for v in g.Vertices do
        let entry = v.VData.Internals.PPoint.Address
        if isFragmentJump isFragment g v && not (found.ContainsKey entry) then
          let fragment = Option.get (tryGetFragment entry)
          found[entry] <- fragment
          visit fragment.CFG
        else
          ()
    visit cfg
    found

  /// Copies the vertices and the edges of the given CFG into the joined one,
  /// returning the copy of each vertex.
  let copyInto (joined: LowUIRCFG) (g: LowUIRCFG) =
    let copies = Dictionary<IVertex<_>, IVertex<_>>(HashIdentity.Reference)
    for v in g.Vertices do copies[v] <- joined.AddVertex v.VData
    for e in g.Edges do
      joined.AddEdge(copies[e.First], copies[e.Second], e.Label)
    copies

  /// Returns the copy of the block that starts the fragment at the given
  /// entry, among the given copies of its vertices, if it has one.
  let tryFindRoot entry (copies: Dictionary<IVertex<_>, IVertex<_>>) =
    copies
    |> Seq.tryFind (fun (KeyValue(v: IVertex<LowUIRBasicBlock>, _)) ->
      let bbl = v.VData.Internals
      not bbl.IsAbstract && bbl.PPoint = ProgramPoint(entry, 0))
    |> Option.map (fun (KeyValue(_, copy)) -> copy)

  /// Returns the kind of the edge from the given vertex into the fragment at
  /// the given entry, which it enters: the true edge of a conditional jump to
  /// it, the edge of an indirect jump to one of its cases, the edge of a jump,
  /// or the edge on into the code past the vertex, which runs on into the
  /// fragment as it ends where the fragment starts, the false edge if it ends
  /// in a conditional jump.
  let edgeKindInto entry (v: IVertex<LowUIRBasicBlock>) =
    let ins = v.VData.Internals.LastInstruction
    let runsOn = ins.Address + uint64 ins.Extent = entry
    if not ins.IsBranch then FallThroughEdge
    elif ins.IsCondBranch && runsOn then InterCJmpFalseEdge
    elif ins.IsCondBranch then InterCJmpTrueEdge
    elif ins.IsIndirectBranch then IndirectJmpEdge
    else InterJmpEdge

  /// Joins to the given CFG the fragments that it enters, and those that they
  /// enter in turn, as the given function finds the CFG of each, whose jumps
  /// to them go on into their code. No two of them hold the same code, as a
  /// fragment ends where the next one starts, so each joins as it is, in the
  /// order of their entries. This returns the joined CFG along with the
  /// contexts of the fragments that it joined.
  let join (cfg: LowUIRCFG) (tryGetFragment: Addr -> _ option) =
    let joined = LowUIRCFG.create cfg.ImplementationType
    let fragments = collectFragments cfg tryGetFragment
    let copies = copyInto joined cfg
    joined.SetRoots(cfg.Roots |> Array.map (fun r -> copies[r]))
    let roots = Dictionary<Addr, IVertex<LowUIRBasicBlock>>()
    for KeyValue(entry, fragment) in fragments do
      copyInto joined fragment.CFG
      |> tryFindRoot entry
      |> Option.iter (fun root -> roots[entry] <- root)
    let isJump = isFragmentJump roots.ContainsKey joined
    for jump in joined.Vertices |> Array.filter isJump do
      let entry = jump.VData.Internals.PPoint.Address
      let root = roots[entry]
      for e in joined.GetPredEdges jump do
        if joined.HasEdge(e.First, root) then ()
        else joined.AddEdge(e.First, root, edgeKindInto entry e.First)
      joined.RemoveVertex jump
    LowUIRCFG.trimExcess joined
    joined, Seq.toArray fragments.Values

/// Represents a function in a binary, which is one continuous chunk of code,
/// along with its fragments out of the chunk, which its CFG holds as well: the
/// parts that a compiler splits off it, such as GCC cold parts, and any code
/// that it jumps to where no function starts, which may be code of another
/// function too, as hand-written code shares its code. A jump to where
/// another function starts calls that function as its tail.
type Function(entryPoint,
              name: string | null,
              cfg,
              isNoRet,
              callees,
              callers,
              jmptbls,
              isExtern,
              references: Lazy<AddressReference[]> | null) =

  /// The binary to collect the references from, unless they came along.
  let mutable referredBinary: BinHandle | null = null

  let mutable tracksCallClobbers = true

  let mutable collected: AddressReference[] | null = null

  let mutable fragments: AddrRange[] = [||]

  let mutable isFragment = false

  let mutable isPresumed = false

  let mutable globalPointerUses: GlobalPointerUse[] = [||]

  /// Creates a function without a CFG nor callees, as for an external
  /// function, which has no code to build one from, nor any reference.
  new(entryPoint, name, noret, callers, jmptbls, isExtern) =
    let dummy = LowUIRCFG.create Persistent
    Function(entryPoint,
             name,
             dummy,
             noret,
             null,
             callers,
             jmptbls,
             isExtern,
             null)

  /// Returns the entry point address of the function.
  member _.EntryPoint with get(): Addr = entryPoint

  /// Returns the unique ID of the function. A binary can have multiple
  /// functions with the same name, but they will have different IDs.
  member _.ID with get(): string = Addr.toFuncName entryPoint

  /// Returns the name of the function.
  member _.Name
    with get(): string =
      match name with
      | null -> Addr.toFuncName entryPoint
      | name -> name

  /// Returns the control flow graph of the function.
  member _.CFG with get(): LowUIRCFG = cfg

  /// Returns the non-returning status of this function.
  member _.NoRet with get(): NonReturningStatus = isNoRet

  /// Returns the mapping from a callsite to its callee kind.
  member _.Callees with get(): SortedList<CallSite, CalleeKind> = callees

  /// Callers of this function.
  member _.Callers with get(): HashSet<Addr> = callers

  /// Returns the jump tables associated with this function.
  member _.JumpTables with get(): JmpTableInfo[] = jmptbls

  /// Checks if this function is an external function.
  member _.IsExternal with get(): bool = isExtern

  /// Returns the constant addresses that the instructions of this function
  /// read or write, sorted by the address of the instruction. The first access
  /// computes them along a constant propagation over the whole CFG, which
  /// raises whatever that raises.
  member this.References
    with get(): AddressReference[] =
      match references with
      | null -> lock this this.CollectReferences
      | references -> references.Value

  /// Returns the ranges of the fragments of this function that its CFG holds,
  /// in address order, merged where they overlap or touch: the parts that a
  /// compiler split off it, such as GCC cold parts, as the call frame
  /// information tells them, the pieces of its code past a hole, code that it
  /// does not reach, which may hold another function, and the code out of its
  /// range that it jumps to where no function starts.
  member _.Fragments
    with get(): AddrRange[] = fragments
     and internal set v = fragments <- v

  /// Returns what this function does to the global variables that may hold
  /// pointers to code, if the recovery tracks that.
  member internal _.GlobalPointerUses
    with get(): GlobalPointerUse[] = globalPointerUses
     and set v = globalPointerUses <- v

  /// Tells whether this is a fragment that the recovery builds on its own,
  /// which is no function: code that a function jumps to where no function
  /// starts. The identification takes its code for covered, but no function
  /// for starting at its entry.
  member internal _.IsFragment
    with get(): bool = isFragment
     and set v = isFragment <- v

  /// Tells whether the recovery only presumes that this is a function, as a
  /// jump shows, while nothing has proved it yet.
  member internal _.IsPresumed
    with get(): bool = isPresumed
     and set v = isPresumed <- v

  /// Tells whether nothing has proved that a function starts at the entry of
  /// this one, as this is a fragment or a presumed function. An identification
  /// that reads a presumed function as it reads a fragment finds the evidence
  /// that proves it, and takes nothing for proved that may yet turn out none.
  member internal _.IsUnproven with get() = isFragment || isPresumed

  /// Finds the fragments that the blocks of the function of the given context
  /// lie in, as the call frame information of an ELF image tells them: the
  /// ranges of the FDEs of the parts split off the function.
  static member private FindFragments(ctx: CFGBuildingContext<_, _>) =
    match ctx.BinHandle.File with
    | :? ELFBinFile as elf ->
      let isPart = FrameEvidence.isInPart elf ctx.FunctionAddress
      ctx.CFG.Vertices
      |> Array.choose (fun v ->
        let bbl = v.VData.Internals
        if not bbl.IsAbstract && isPart bbl.Range.Min then
          elf.TryFindFDERange bbl.Range.Min
        else
          None)
      |> Array.distinct
    | _ ->
      [||]

  /// Merges the given ranges, in address order, where they overlap or touch.
  static member private Merge(ranges: AddrRange[]) =
    ranges
    |> Array.sortBy _.Min
    |> Array.fold (fun merged (range: AddrRange) ->
      match merged with
      | (last: AddrRange) :: rest when range.Min <= last.Max + 1UL ->
        AddrRange.create last.Min (max last.Max range.Max) :: rest
      | _ ->
        range :: merged) []
    |> List.rev
    |> List.toArray

  /// Returns the jump tables that the given context has built so far, sharing
  /// one empty array among the functions without any.
  static member private CollectJumpTables(ctx: CFGBuildingContext<_, _>) =
    let tables = ctx.JumpTables
    if tables.Count = 0 then
      [||]
    else
      tables.Values |> Seq.map JmpTableInfo.leadByLowestJump |> Seq.toArray

  /// Creates a function of what the given context has built so far.
  static member internal OfContext(ctx: CFGBuildingContext<_, _>) =
    let fn =
      Function(ctx.FunctionAddress,
               ctx.KnownName,
               ctx.CFG,
               ctx.NonReturningStatus,
               ctx.IntraCallTable.Callees,
               ctx.Callers,
               Function.CollectJumpTables ctx,
               false,
               null)
    fn.CollectReferencesFrom(ctx.BinHandle, ctx.ForgetsWrittenSlots)
    fn.Fragments <-
      Array.append (Function.FindFragments ctx) ctx.Fragments
      |> Function.Merge
    fn.IsFragment <- ctx.IsFragmentUnit
    fn.IsPresumed <- ctx.IsPresumed
    fn.GlobalPointerUses <- ctx.GlobalPointerUses
    fn

  /// Creates a function of what the given context has built, joined with the
  /// fragments that it enters, as the given function finds their contexts,
  /// whose code its CFG holds as well, if it enters any. A jump to a fragment
  /// goes on into the code there, and the fragment adds its jump tables, its
  /// callees, and its code to the fragments of the function.
  static member internal TryJoin(ctx: CFGBuildingContext<_, _>,
                                 tryGetFragment) =
    let isFragment = tryGetFragment >> Option.isSome
    if ctx.CFG.Vertices |> Array.exists (isFragmentJump isFragment ctx.CFG) then
      let cfg, fragments = join ctx.CFG tryGetFragment
      let callees = SortedList<_, _>(ctx.IntraCallTable.Callees)
      for fragment in fragments do
        for KeyValue(callsite, callee) in fragment.IntraCallTable.Callees do
          if callees.ContainsKey callsite then ()
          else callees.Add(callsite, callee)
      let jmptbls =
        Array.append [| ctx |] fragments
        |> Array.collect Function.CollectJumpTables
      let fn =
        Function(ctx.FunctionAddress,
                 ctx.KnownName,
                 cfg,
                 ctx.NonReturningStatus,
                 callees,
                 ctx.Callers,
                 jmptbls,
                 false,
                 ctx.References)
      let code =
        fragments
        |> Array.collect (fun f -> f.CFG.Vertices)
        |> Array.choose (fun v ->
          let bbl = v.VData.Internals
          if bbl.IsAbstract then None else Some bbl.Range)
      fn.Fragments <-
        Array.concat [ Function.FindFragments ctx; ctx.Fragments; code ]
        |> Function.Merge
      Some fn
    else
      None

  /// Collects the references of the function unless another thread has done so
  /// meanwhile.
  member private _.CollectReferences() =
    match collected with
    | null ->
      let refs =
        match referredBinary with
        | null -> [||]
        | hdl -> AddressReference.collect hdl entryPoint tracksCallClobbers cfg
      collected <- refs
      refs
    | refs ->
      refs

  /// Has the function collect its references from the given binary once they
  /// are asked for, which the recovery never does, letting each call write the
  /// stack slots that its callee may write if the given flag tells so. A big
  /// binary has as many functions as would make closures for this costly.
  member internal _.CollectReferencesFrom(hdl: BinHandle, tracksCalls) =
    referredBinary <- hdl
    tracksCallClobbers <- tracksCalls

  interface ILinkage with
    member _.IsExternal with get() = isExtern
