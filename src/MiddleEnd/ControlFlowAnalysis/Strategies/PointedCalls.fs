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

let private noteUse facts entry (use': GlobalPointerUse) =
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
/// stores in global variables.
let private readStores hdl entry (cfg: LowUIRCFG) =
  let untouched =
    lazy
      let uva = UntouchedValueAnalysis(hdl, cfg.Vertices, entry)
      (uva :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
      uva
  let constants = lazy propagateConstants hdl entry cfg
  let stores = GlobalPointers.collectStores hdl constants untouched cfg
  for v in cfg.Vertices do v.VData.ReleaseStatements()
  stores

/// What each function stores in global variables, by its CFG, with the counts
/// of its vertices and edges, as reading it takes a constant propagation over
/// the whole function, while most functions stay the same from round to round.
let private storesByCFG = ConditionalWeakTable<LowUIRCFG, _>()

/// The widest store of Intel code: one of a ZMM register.
[<Literal>]
let private MaxStoreWidth = 64UL

/// Lists the addresses that a store in the given variable may name, which
/// names the first of the variables that it writes.
let private findStoreAddresses (hdl: BinHandle) slot =
  let width = uint64 (WordSize.toByteWidth hdl.ISA.WordSize)
  [| for offset in 0UL .. width .. MaxStoreWidth - width -> slot - offset |]

/// Finds where Intel code may name a variable that it calls through, or None if
/// its bytes do not tell.
let private findPlaces hdl facts =
  facts.Called
  |> Seq.collect (findStoreAddresses hdl)
  |> Seq.distinct
  |> Seq.toArray
  |> AddressMentions.tryFindAny hdl

/// Notes what Intel code stores in the variables that it calls through, which
/// the functions whose bytes may name one of them tell. The other architectures
/// note it as the recovery builds each function.
let private noteStores hdl facts =
  let holdsPlace =
    match findPlaces hdl facts with
    | Some places -> holdsAnyOf places
    | None -> fun _ -> true
  facts.Functions
  |> Array.filter (fun struct (_, cfg) -> holdsPlace cfg)
  |> ParallelArray.map (fun struct (entry, cfg) ->
    struct (entry, readCFGOnce storesByCFG (readStores hdl entry) cfg))
  |> Array.iter (fun struct (entry, stores) ->
    for store in stores do noteUse facts entry store)

/// Gathers what the given functions do to the global variables that may hold
/// pointers to code.
let private gatherFacts (hdl: BinHandle) fns =
  let stores = Dictionary()
  let facts =
    { Stores = stores
      Called = HashSet()
      Functions = fns |> Array.map (fun fn -> struct (fn.Entry, fn.CFG))
      Callers = lazy mapCallers stores fns }
  for fn in fns do
    for use' in fn.Uses do noteUse facts fn.Entry use'
  if hdl.ISA.Arch = Architecture.Intel && facts.Called.Count > 0 then
    noteStores hdl facts
  else
    ()
  facts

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
