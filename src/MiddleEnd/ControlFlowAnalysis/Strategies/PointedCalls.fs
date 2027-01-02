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

/// Tells where the calls go that go through global variables that point to
/// code, once the recovery has built every function. Such a variable holds what
/// the binary holds there, or what some function stores in it, or passes to one
/// that does, as git passes set_die_routine the handler that die then calls.
[<RequireQualifiedAccess>]
module internal B2R2.MiddleEnd.ControlFlowAnalysis.Strategies.PointedCalls

open System.Collections.Generic
open System.Runtime.CompilerServices
open B2R2
open B2R2.FrontEnd
open B2R2.FrontEnd.BinFile
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies.FunctionIdentificationCommon
open B2R2.MiddleEnd.DataFlow

/// Represents what the judgement reads of a function.
type private FunctionFacts =
  { /// The entry point of the function.
    Entry: Addr
    /// The CFG of the function.
    CFG: LowUIRCFG
    /// Maps each call site of the function to its callee.
    Callees: SortedList<CallSite, CalleeKind>
    /// What the function does to the variables.
    Uses: GlobalPointerUse[] }

/// Represents what all the functions of a binary do to the global variables
/// that may hold pointers to code.
type private PointerFacts =
  { /// Maps each variable to what stores in it, each with its function.
    Stores: Dictionary<Addr, List<struct (Addr * GlobalPointerUseKind)>>
    /// The variables that the code calls through.
    Called: HashSet<Addr>
    /// The variables that the code names, rather than reaches by a pointer.
    Named: SortedSet<Addr>
    /// The functions, each by its entry and its CFG.
    Functions: struct (Addr * LowUIRCFG)[]
    /// Maps each function that stores an argument in a variable to the
    /// functions that call it.
    Callers: Lazy<Dictionary<Addr, List<FunctionFacts>>> }

let private addTo (map: Dictionary<_, List<_>>) key value =
  match map.TryGetValue key with
  | true, values -> values.Add value
  | _ -> map[key] <- List [ value ]

/// Finds the functions that store an argument in a variable, as the given
/// stores tell.
let private findSetters (stores: Dictionary<_, List<_>>) =
  stores.Values
  |> Seq.collect (Seq.choose (fun struct (entry, kind) ->
    match kind with
    | GlobalPointerUseKind.StoreArgument _ -> Some entry
    | _ -> None))
  |> HashSet

/// Adds the given function to the callers of the given callee, unless it is the
/// last one added there, as it may hold several calls to the callee.
let private addCaller (callers: Dictionary<_, List<FunctionFacts>>) callee fn =
  match callers.TryGetValue callee with
  | true, fns when System.Object.ReferenceEquals(fns[fns.Count - 1], fn) -> ()
  | true, fns -> fns.Add fn
  | _ -> callers[callee] <- List [ fn ]

/// Maps each function that one of the given stores has store its argument in a
/// variable to those of the given functions that call it. Few functions do so,
/// while a binary may hold a million calls.
let private mapCallers stores fns =
  let setters: HashSet<Addr> = findSetters stores
  let callers = Dictionary<Addr, List<_>>()
  for fn in fns do
    for i in 0 .. fn.Callees.Count - 1 do
      match fn.Callees.GetValueAtIndex i with
      | RegularCallee callee when setters.Contains callee ->
        addCaller callers callee fn
      | _ ->
        ()
  callers

/// Notes a use of a global variable by the function at the given entry. One
/// whose variable is only assumed tells of a variable that the code calls
/// through, but does not tell where other variables lie.
let private noteUse facts entry (use': GlobalPointerUse) =
  if use'.IsAssumed then () else facts.Named.Add use'.Slot |> ignore
  match use'.Kind with
  | GlobalPointerUseKind.Call ->
    facts.Called.Add use'.Slot |> ignore
  | kind ->
    addTo facts.Stores use'.Slot (struct (entry, kind))

/// Propagates constants through the given CFG afresh, as the recovery has let
/// go of what it knew of a function once it was done. Callees preserve what the
/// calling convention has them preserve, even those that the recovery runs on
/// past their end, as they end with the very call that is to be judged.
let private propagateConstants hdl entry (cfg: LowUIRCFG) =
  let provider = RegisterInitialValueProvider.createForFunction hdl entry
  let cp = ConstantPropagation(hdl, cfg.Vertices, provider, entry)
  cp.State.TrustsConvention <- true
  (cp :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
  cp.State

/// Reads what the function of the given CFG, which starts at the given entry,
/// stores in global variables, telling whether that is an argument only of the
/// given variables, as it takes another analysis.
let private readStores hdl entry (called: HashSet<Addr>) (cfg: LowUIRCFG) =
  let untouched =
    lazy
      let uva = UntouchedValueAnalysis(hdl, cfg.Vertices, entry)
      (uva :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
      uva
  let constants = lazy propagateConstants hdl entry cfg
  let tryFindArgument slot pp src =
    if called.Contains slot then
      GlobalPointers.tryFindArgument untouched pp src
    else
      None
  let stores = GlobalPointers.collectStores hdl constants tryFindArgument cfg
  for v in cfg.Vertices do v.VData.ReleaseStatements()
  stores

/// What each function stores in global variables, by its CFG, along with the
/// variables that it was read for, with the counts of its vertices and edges,
/// as reading it takes a constant propagation over the whole function, while
/// most functions stay the same from round to round.
let private storesByCFG =
  ConditionalWeakTable<LowUIRCFG,
                       int * int * (GlobalPointerUse[] * HashSet<Addr>)>()

/// Lists the addresses that a store in the given variable may name, which
/// names the first of the variables that it writes.
let private findStoreAddresses (hdl: BinHandle) slot =
  let width = uint64 (WordSize.toByteWidth hdl.ISA.WordSize)
  let last = VariableWriters.MaxStoreWidth - width
  [| for offset in 0UL .. width .. last -> slot - offset |]

/// Finds where Intel code may name a variable that it calls through, or None if
/// its bytes do not tell.
let private findPlaces hdl facts =
  facts.Called
  |> Seq.collect (findStoreAddresses hdl)
  |> Seq.distinct
  |> Seq.toArray
  |> AddressMentions.tryFindAny hdl

/// Gives what readStores reads, reading it anew only once the function has
/// changed, or once the code turns out to call through a variable in which it
/// stores what may be an argument.
let private readStoresOnce hdl facts entry cfg =
  let called = facts.Called
  let read cfg = readStores hdl entry called cfg, called
  let stores, asked = readCFGOnce storesByCFG read cfg
  let isOpen (store: GlobalPointerUse) =
    store.Kind.IsStoreUnknown
    && called.Contains store.Slot
    && not (asked.Contains store.Slot)
  if Array.exists isOpen stores then
    storesByCFG.Remove cfg |> ignore
    readCFGOnce storesByCFG read cfg |> fst
  else
    stores

/// Reads what each function that may store in one of the given variables, which
/// are in order, stores in global variables, given the places in the code that
/// may name one of them, or None if its bytes do not tell.
let private readStoresIn hdl facts slots places =
  let mayStore cfg =
    match places with
    | Some places ->
      holdsAnyOf places cfg
      && VariableWriters.mayWriteAny hdl slots places cfg
    | None ->
      true
  facts.Functions
  |> ParallelArray.choose (fun struct (entry, cfg) ->
    if mayStore cfg then
      ValueSome(struct (entry, readStoresOnce hdl facts entry cfg))
    else
      ValueNone)

/// Notes what Intel code stores in the variables that it calls through, which
/// only the functions that may store in one of them tell. The other
/// architectures note it as the recovery builds each function.
let private noteStores hdl facts =
  let slots = facts.Called |> Seq.toArray |> Array.sort
  for entry, stores in readStoresIn hdl facts slots (findPlaces hdl facts) do
    for store in stores do noteUse facts entry store

/// Gathers what the given functions do to the global variables that may hold
/// pointers to code.
let private gatherFacts (hdl: BinHandle) fns =
  let stores = Dictionary()
  let facts =
    { Stores = stores
      Called = HashSet()
      Named = SortedSet()
      Functions = fns |> Array.map (fun fn -> struct (fn.Entry, fn.CFG))
      Callers = lazy mapCallers stores fns }
  for fn in fns do
    for use' in fn.Uses do noteUse facts fn.Entry use'
  if hdl.ISA.Arch = Architecture.Intel && facts.Called.Count > 0 then
    noteStores hdl facts
  else
    ()
  facts

/// Reads the addresses that the data of the binary holds: wherever a relocation
/// writes one if the loader relocates the binary, or else every word that names
/// one.
let private readDataPointers (hdl: BinHandle) =
  let file = hdl.File
  let size = WordSize.toByteWidth hdl.ISA.WordSize
  let wordsOf (section: BinSection) =
    if section.Size < uint64 size then
      Seq.empty
    else
      let last = section.Address + section.Size - uint64 size
      seq { section.Address .. uint64 size .. last }
      |> Seq.choose (fun addr ->
        match hdl.TryReadUInt(addr, size) with
        | Ok value when value <> 0UL && file.IsValidAddr value -> Some value
        | _ -> None)
  if file.IsBaseRelative then
    relocatedValues file
  else
    BinFileOps.getSections file
    |> Seq.filter (fun s -> s.Kind <> CodeSection)
    |> Seq.collect wordsOf

/// The addresses that the data of each binary holds.
let private dataPointers = ConditionalWeakTable<BinHandle, Lazy<_>>()

let private dataPointersOf hdl: SortedSet<Addr> =
  let make hdl = lazy (readDataPointers hdl |> SortedSet)
  dataPointers.GetValue(hdl, make).Value

/// Checks if the code or the data of the binary holds an address from lo up to
/// hi for others to reach what lies there.
let private isHeld hdl facts lo hi =
  (dataPointersOf hdl).GetViewBetween(lo, hi).Count > 0
  || TakenAddresses.isAnyWithin hdl facts.Functions lo hi

/// Notes the variables right below the given one that Intel code stores in, as
/// it may name one that it does not call through.
let private noteNeighbors hdl facts slot =
  let width = uint64 (WordSize.toByteWidth (hdl: BinHandle).ISA.WordSize)
  let low = slot - VariableWriters.MaxStoreWidth
  match AddressMentions.tryFindWithin hdl low (slot - 1UL) with
  | Some _ as places ->
    let neighbors = [| low .. width .. slot - width |]
    for _, stores in readStoresIn hdl facts neighbors places do
      for store in stores do
        if store.IsAssumed then () else facts.Named.Add store.Slot |> ignore
  | None ->
    ()

/// Finds the lowest address at which an object that holds the given variable
/// may start: past the variable that the code names right below it, or else
/// where the section starts.
let private findLowestStart (hdl: BinHandle) facts slot =
  noteNeighbors hdl facts slot
  let below = facts.Named.GetViewBetween(0UL, slot - 1UL)
  let start =
    match BinFileOps.tryFindSectionByAddr hdl.File slot with
    | Ok section -> section.Address
    | Error _ -> slot
  if below.Count > 0 then max start (below.Max + 1UL) else start

/// Checks if another binary may name the given variable, as the symbols of the
/// binary export it.
let private isExported (hdl: BinHandle) slot =
  match hdl.File.SymbolTable with
  | Some table ->
    match table.TryFindSymbolByAddr slot with
    | Ok symbol -> symbol.Binding <> LocalBinding
    | Error _ -> false
  | None ->
    false

/// Checks if others than the instructions that name the given variable may
/// write it: through a pointer to it, or to the object that holds it, or from
/// another binary.
let private isReachable hdl facts slot =
  isExported hdl slot || isHeld hdl facts (findLowestStart hdl facts slot) slot

/// Reads what each call in the given function passes the one at the given entry
/// in the given variable, if the code of the caller alone tells.
let private readPassed hdl caller entry kind =
  let state = propagateConstants hdl caller.Entry caller.CFG
  let passed =
    caller.CFG.Vertices
    |> Array.filter (fun v ->
      let bbl = v.VData.Internals
      bbl.IsAbstract && bbl.AbstractContent.EntryPoint = entry)
    |> Array.map (fun v ->
      match PassedArgument.tryFind state caller.CFG v kind with
      | Some(ConstantDomain.Const bv) -> Some(bv.ToUInt64())
      | _ -> None)
  for v in caller.CFG.Vertices do v.VData.ReleaseStatements()
  passed

/// What the calls in each function pass, by its CFG, with the counts of its
/// vertices and edges, as reading it takes a constant propagation over the
/// whole function, while most functions stay the same from round to round.
let private passedByCFG = ConditionalWeakTable<LowUIRCFG, _>()

/// Gives what readPassed reads, reading it anew only once the caller has
/// changed.
let private passedBy hdl caller entry kind: Addr option[] =
  let known: Dictionary<struct (Addr * VarKind), _> =
    readCFGOnce passedByCFG (fun _ -> Dictionary()) caller.CFG
  match known.TryGetValue(struct (entry, kind)) with
  | true, passed ->
    passed
  | _ ->
    let passed = readPassed hdl caller entry kind
    known[struct (entry, kind)] <- passed
    passed

/// Finds what each call of the function at the given entry passes it in the
/// given variable, if the code of its caller alone tells.
let private findPassed hdl facts entry kind =
  match facts.Callers.Value.TryGetValue entry with
  | true, callers ->
    callers
    |> Seq.toArray
    |> Array.collect (fun caller -> passedBy hdl caller entry kind)
  | _ ->
    [||]

/// Reads what the given variable holds as the program starts, unless that is up
/// to another binary: what the loader writes there if it relocates the
/// variable, or else what the binary holds, which is zero for one in .bss.
let private readInitialValue (hdl: BinHandle) slot =
  match hdl.File.Relocations with
  | Some relocs when BinFileOps.isRelocationAddr hdl.File slot ->
    relocs.TryComputeRelocationValue slot |> Result.toOption
  | _ ->
    match hdl.TryReadUInt(slot, WordSize.toByteWidth hdl.ISA.WordSize) with
    | Ok value -> Some value
    | Error _ -> Some 0UL

/// Finds each address that the given variable may hold, or None in place of
/// one that the code does not tell, as far as the code that names the variable
/// tells. A variable that holds nothing yet is called through only once
/// something stores in it.
let private findValues (hdl: BinHandle) facts slot =
  let stored =
    match facts.Stores.TryGetValue slot with
    | true, stores -> stores.ToArray()
    | _ -> [||]
  stored
  |> Array.collect (fun struct (entry, kind) ->
    match kind with
    | GlobalPointerUseKind.StoreCode code ->
      [| Some code |]
    | GlobalPointerUseKind.StoreArgument arg ->
      match findPassed hdl facts entry arg with
      | [||] -> [| None |]
      | passed -> passed
    | _ ->
      [| None |])
  |> Array.append [| readInitialValue hdl slot |]
  |> Array.filter ((<>) (Some 0UL))

/// Represents what a search for the functions that global variables point to
/// has found, along with what it has found it by.
type PointedFunctions =
  { /// The entries of the functions.
    Entries: Addr[]
    /// The places in the code that may name a variable that the code calls
    /// through, or None if its bytes do not tell.
    Places: Addr[] option
    /// The functions that store an argument in a variable.
    Setters: HashSet<Addr> }

/// Checks if the given search may find more once it goes through the given
/// functions as well: one that calls through a variable, that may store in one,
/// or that calls a function that stores its argument in one.
let mayFindMore search (added: seq<Function>) =
  let passesArgument (fn: Function) =
    fn.Callees.Values
    |> Seq.exists (function
      | RegularCallee callee -> search.Setters.Contains callee
      | _ -> false)
  let holdsPlace (fn: Function) =
    match search.Places with
    | Some places -> holdsAnyOf places fn.CFG
    | None -> true
  added
  |> Seq.exists (fun fn ->
    not (Array.isEmpty fn.GlobalPointerUses)
    || holdsPlace fn
    || passesArgument fn)

/// Finds the functions that the given ones call through global variables that
/// point to code: each address that such a variable may hold, as far as the
/// code tells. Nothing but a function starts at the address that a call goes
/// to, so the code there needs no more to show for it.
let findFunctions hdl (fns: Function[]) =
  let facts =
    fns
    |> Array.filter (fun fn -> not fn.IsExternal)
    |> Array.map (fun fn ->
      { Entry = fn.EntryPoint
        CFG = fn.CFG
        Callees = fn.Callees
        Uses = fn.GlobalPointerUses })
    |> gatherFacts hdl
  let entries =
    facts.Called
    |> Seq.collect (findValues hdl facts)
    |> Seq.choose id
    |> Seq.distinct
    |> Seq.toArray
  { Entries = entries
    Places = findPlaces hdl facts
    Setters = findSetters facts.Stores }

/// Checks if nothing but what findValues finds may end up in the given
/// variable: no one else writes it, nor calls a function that stores its
/// argument there.
/// This goes through what functions do with the addresses that they hold, so it
/// is worth asking only of a variable whose values never return.
let private holdsNothingElse hdl facts slot =
  let setters =
    match facts.Stores.TryGetValue slot with
    | true, stores ->
      stores.ToArray()
      |> Array.choose (fun struct (entry, kind) ->
        if kind.IsStoreArgument then Some entry else None)
    | _ ->
      [||]
  not (Array.exists (fun entry -> isHeld hdl facts entry entry) setters)
  && not (isReachable hdl facts slot)

/// Finds the calls through global variables that never return, by the entries
/// of the functions of the given builders that hold them, given which functions
/// never return.
let findNeverReturning hdl (built: ICFGBuildable<_, _>[]) neverReturns =
  let facts =
    built
    |> Array.map (fun b ->
      { Entry = b.EntryPoint
        CFG = b.Context.CFG
        Callees = b.Context.IntraCallTable.Callees
        Uses = b.Context.GlobalPointerUses })
    |> gatherFacts hdl
  let verdicts = Dictionary<Addr, bool>()
  let judge slot =
    match verdicts.TryGetValue slot with
    | true, verdict ->
      verdict
    | _ ->
      let verdict =
        match findValues hdl facts slot with
        | [||] ->
          false
        | values ->
          Array.forall (Option.exists neverReturns) values
          && holdsNothingElse hdl facts slot
      verdicts[slot] <- verdict
      verdict
  built
  |> Array.choose (fun b ->
    let calls =
      b.Context.GlobalPointerUses
      |> Array.filter (fun u -> u.Kind.IsCall && judge u.Slot)
      |> Array.map _.Instruction
    if Array.isEmpty calls then None else Some(b.EntryPoint, calls))
