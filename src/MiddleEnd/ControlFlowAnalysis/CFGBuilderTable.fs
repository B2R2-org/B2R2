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
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis.ExternalFunctionLoader

/// Represents the table of the function builders that the CFG recovery keeps,
/// one for each function by its entry point, including the functions defined
/// outside of the binary. The table makes the builder of a function when the
/// function is first asked for. It is not thread-safe, so only the task
/// manager updates it while the recovery runs.
type CFGBuilderTable<'FnCtx, 'GlCtx>
  public(hdl, exnInfo, irBlkOptimizer, strategy, ?knowsAllEntries) =

  let builders = SortedList<Addr, IFunctionBuilder>()

  /// Whether the recovery knows every function up front, which none does that
  /// finds more of them as it goes.
  let knowsAllEntries = defaultArg knowsAllEntries false

  /// Whether the table makes no more builders of functions that the binary
  /// defines, as the recovery knows every function, whose builders it holds.
  let mutable isClosed = false

  /// The instruction set a function starts in when nothing says which: the
  /// one the ISA names, or in a raw image the one BinHandle picks, which an odd
  /// base address makes Thumb. Only 32-bit ARM has a choice, and every other
  /// ISA reads its one instruction set under the name of ARM.
  let defaultEntryMode =
    match (hdl: BinHandle).ISA with
    | ARM32 when hdl.File.Format = FileFormat.RawBinary ->
      if hdl.NewLiftingUnit().IsThumb then ARM32Mode.Thumb else ARM32Mode.ARM
    | ARM32 ->
      hdl.ISA.ARM32Mode
    | _ ->
      ARM32Mode.ARM

  /// Makes the collector of the instructions in the given instruction set,
  /// which parses at any address from any thread.
  let newCollector mode =
    let unit = hdl.NewLiftingUnit()
    unit.IsThumb <- (mode = ARM32Mode.Thumb)
    LinearSweepInstructionCollector(hdl, unit) :> IInstructionCollectable

  /// Makes the parser of the instructions in the given instruction set, which
  /// keeps none of what it parses. Each function keeps those that it parsed
  /// only until it is done, and its BBLs those they hold, which is what lets
  /// the recovery of a big binary not hold every instruction of it at once.
  let newParser mode =
    let collector = newCollector mode
    fun addr ->
      match collector.ParseInstructionCandidate addr with
      | Ok(OnlyOne ins) -> Ok ins
      | Ok _ -> Error ErrorCase.ParsingFailure
      | Error e -> Error e

  let newBlockSource mode = BlockSource(hdl, newParser mode, irBlkOptimizer)

  let armSource = lazy newBlockSource ARM32Mode.ARM

  let thumbSource = lazy newBlockSource ARM32Mode.Thumb

  /// Returns where the functions that start in the given instruction set have
  /// their instructions parsed and lifted.
  let blockSourceOf mode =
    if mode = ARM32Mode.Thumb then thumbSource.Value else armSource.Value

  /// The collection of the instructions in the instruction set that functions
  /// start in when nothing says otherwise, which the recovery does not use.
  /// Making it starts sweeping the whole binary, so the table makes it once
  /// asked for.
  let defaultInstrs =
    lazy InstructionCollection(newCollector defaultEntryMode)

  /// The instruction sets that functions are known to start in, noted before
  /// their builders are made.
  let entryModes = Dictionary<Addr, ARM32Mode>()

  let entryModeOf addr =
    match entryModes.TryGetValue addr with
    | true, mode -> mode
    | false, _ -> defaultEntryMode

  /// Returns the builder of a function that the binary defines, or None for an
  /// external function, which has nothing to build.
  let tryAsBuildable (builder: IFunctionBuilder) =
    match builder with
    | :? ICFGBuildable<'FnCtx, 'GlCtx> as builder -> Some builder
    | _ -> None

  let asBuildable addr builder =
    match tryAsBuildable builder with
    | Some builder -> builder
    | None -> invalidOp $"Nothing builds the external function at {addr:x}."

  /// The functions that turned out to start nowhere, whose builders stay but
  /// bound no function around them.
  let retired = HashSet<Addr>()

  /// The fragments that functions enter as they leave their ranges for code
  /// where no function is known to start, whose builders build them on their
  /// own, but bound no function around them. A fragment that no function
  /// reaches any longer retires, as a function that turns out to start no
  /// function does.
  let fragments = HashSet<Addr>()

  /// The fragments that a jump shows to be functions, as TailCallEvidence
  /// tells, before the recovery has built every way into them: each builds as
  /// a function and bounds those around it like one, while what goes on into
  /// it notes how it does, as it does of a fragment, so that the promotion of
  /// fragments proves it a function in the end, or tells that it is none.
  let presumed = HashSet<Addr>()

  /// The addresses where a call or the identification proved that a function
  /// starts, which may hold no builder yet, as a call has its callee built
  /// later on.
  let provenEntries = HashSet<Addr>()

  /// The operands of calls and jumps that stand for external functions, which
  /// lie amid the code of a function, and so bound none around them.
  let operands = HashSet<Addr>()

  /// Checks if the builder at the given address bounds the functions around
  /// it.
  let isBounding addr =
    not (retired.Contains addr
         || fragments.Contains addr
         || operands.Contains addr)

  /// Checks if a fragment that has not retired starts at the given address.
  let isLiveFragment addr =
    fragments.Contains addr && not (retired.Contains addr)

  /// Returns the index of the last builder below the given address, or -1 if
  /// none is.
  let indexBelow (addr: Addr) =
    let keys = builders.Keys
    let mutable lo = 0
    let mutable hi = keys.Count - 1
    while lo <= hi do
      let mid = lo + (hi - lo) / 2
      if keys[mid] < addr then lo <- mid + 1 else hi <- mid - 1
    hi

  /// Returns the index of the closest builder at or before the given index
  /// that bounds the functions around it, or -1 if none does.
  let rec boundingIndexAtOrBefore idx =
    if idx >= 0 && not (isBounding builders.Keys[idx]) then
      boundingIndexAtOrBefore (idx - 1)
    else
      idx

  /// Returns where the closest builder at or after the given index that bounds
  /// the functions around it starts, if any does.
  let rec tryBoundingEntryAtOrAfter idx =
    if idx >= builders.Count then
      None
    elif not (isBounding builders.Keys[idx]) then
      tryBoundingEntryAtOrAfter (idx + 1)
    else
      Some builders.Keys[idx]

  /// Sets the next function of the builder at the given index, where its range
  /// ends: the closest builder past it that bounds the functions around it.
  let refreshNextAt idx =
    builders.Values[idx].NextFunctionAddress <-
      tryBoundingEntryAtOrAfter (idx + 1)

  /// Sets the next functions of the builders whose ranges the builder at the
  /// given index may end, as it comes or goes, or changes what it bounds: its
  /// own, that of the closest function before it, and those of the fragments
  /// in between, whose ranges end where that of the function does.
  let refreshNextAround idx =
    refreshNextAt idx
    let prevFunction = boundingIndexAtOrBefore (idx - 1)
    if prevFunction >= 0 then refreshNextAt prevFunction else ()
    for i in prevFunction + 1 .. idx - 1 do
      if fragments.Contains builders.Keys[i] then refreshNextAt i else ()

  /// Has the builder at the given address build what the sets of fragments
  /// and presumed functions tell from now on, whatever it built before, which
  /// changes the ranges around it as well.
  let refreshUnitAt addr =
    match tryAsBuildable builders[addr] with
    | Some builder ->
      builder.Context.IsFragmentUnit <- fragments.Contains addr
      builder.Context.IsPresumed <- presumed.Contains addr
    | None ->
      ()
    refreshNextAround (builders.IndexOfKey addr)

  /// The channel to the task manager that the builders share, once the table
  /// has made any.
  let mutable channel: ManagerChannel<'FnCtx, 'GlCtx> | null = null

  let channelTo managerMsgbox =
    match channel with
    | known when not (isNull known)
                 && obj.ReferenceEquals(known.Manager, managerMsgbox) ->
      known
    | _ ->
      let made = ManagerChannel managerMsgbox
      channel <- made
      made

  /// Makes a builder of the code at the given address, which the table does
  /// not hold yet.
  let newInternalBuilder managerMsgbox addr =
    let mode = entryModeOf addr
    let builder =
      InternalFnCFGBuilder(hdl,
                           exnInfo,
                           blockSourceOf mode,
                           addr,
                           channelTo managerMsgbox,
                           strategy) :> ICFGBuildable<'FnCtx, 'GlCtx>
    builder.Context.EntryMode <- mode
    builder.Context.KnowsAllEntries <- knowsAllEntries
    builder

  let getOrCreateInternalBuilder managerMsgbox addr =
    match builders.TryGetValue addr with
    | true, builder ->
      tryAsBuildable builder
    | false, _ when isClosed ->
      None
    | false, _ ->
      let builder = newInternalBuilder managerMsgbox addr
      builders[addr] <- builder
      refreshNextAround (builders.IndexOfKey addr)
      Some builder

  /// Checks if the builder at the given address failed to build a function
  /// that nothing proved to start there, as a guess does.
  let isFailedGuess addr (builder: IFunctionBuilder) =
    builder.BuilderState = Invalid
    && not (fragments.Contains addr)
    && not (provenEntries.Contains addr)

  /// Gets the builder at the given address, or makes one of the fragment
  /// there that the given function enters, which bounds no function around
  /// it, but ends where the next function starts, and starts in the
  /// instruction set of that function, as a jump keeps it. A fragment is
  /// no function, so the table makes one even when it makes no more
  /// functions, and in place of a builder that failed to build a function
  /// that nothing proved to start there, whose failure tells nothing of the
  /// fragment, as a guess may have failed in another instruction set. Where a
  /// function proved to start, the table keeps its builder, failed or not, or
  /// makes it if it has none yet, so that the code there is a function
  /// whether the call or the jump comes first, and stays one.
  let getOrCreateFragmentBuilder managerMsgbox addr jumper =
    match builders.TryGetValue addr with
    | true, builder when not (isFailedGuess addr builder) ->
      tryAsBuildable builder
    | false, _ when provenEntries.Contains addr && not isClosed ->
      getOrCreateInternalBuilder managerMsgbox addr
    | _ ->
      retired.Remove addr |> ignore
      entryModes[addr] <- entryModeOf jumper
      let builder = newInternalBuilder managerMsgbox addr
      builder.Context.IsFragmentUnit <- true
      fragments.Add addr |> ignore
      builders[addr] <- builder
      refreshNextAround (builders.IndexOfKey addr)
      Some builder

  let isOwnFunctionSlot slot =
    BinFileOps.tryGetInternalFunctionAddr hdl.File slot |> Result.isOk

  /// Gets the status of the known function of the given name, by what the
  /// libraries of the format of the binary export.
  let getNoReturnStatusFromKnownFunc symbol =
    match hdl.File.Format with
    | FileFormat.PEBinary -> PE.getNoReturnStatusFromKnownFunc symbol
    | FileFormat.MachBinary -> Mach.getNoReturnStatusFromKnownFunc symbol
    | _ -> ELF.getNoReturnStatusFromKnownFunc hdl.Conventions.Calling symbol

  /// The imports that never return as far as the code that calls them tells,
  /// of those that no name tells anything of.
  let nonReturningImports =
    NonReturningImports.findIn hdl (fun symbol ->
      getNoReturnStatusFromKnownFunc symbol = NotNoRet)

  let getNoReturnStatus symbol =
    if nonReturningImports.Contains symbol then NoRet
    else getNoReturnStatusFromKnownFunc symbol

  let addExternalBuilder (reference: ExternalFunctionReference) symbol name =
    let isNoRet = getNoReturnStatus symbol
    let builder = ExternalFnCFGBuilder(hdl, reference, name, isNoRet)
    builders[reference.ReferenceAddress] <- builder
    builder :> IFunctionBuilder

  /// Tags the symbol with the kind of the reference, for a reference to a
  /// function that this binary defines itself, so that the reference does not
  /// take the name of the function it refers to.
  let tagOwnSymbol reference symbol =
    match reference with
    | PLTTrampoline _ -> symbol + "@plt"
    | RelocationSlot _ | RelocatedOperand _ -> symbol + "@got"

  let getOrCreateExternalBuilder (reference: ExternalFunctionReference) name =
    match builders.TryGetValue reference.ReferenceAddress with
    | true, builder ->
      builder
    | false, _ ->
      match reference with
      | RelocationSlot slot when isOwnFunctionSlot slot ->
        addExternalBuilder reference name (tagOwnSymbol reference name)
      | RelocatedOperand operand ->
        operands.Add operand |> ignore
        addExternalBuilder reference name name
      | _ ->
        addExternalBuilder reference name name

  /// Finds the symbol that an import stub refers to when its slot resolves to
  /// a function of this binary. An ifunc slot names no symbol, but the ifunc
  /// symbol sits at the address of its resolver, which is where we find it.
  let tryFindOwnSymbol file (entry: BinImport) fnAddr =
    if entry.Name <> "" then
      Some entry.Name
    else
      match BinFileOps.tryResolveName file fnAddr with
      | Ok name when name <> "" -> Some name
      | _ -> None

  /// Adds the builder for an import stub whose slot resolves to a function of
  /// this binary. The stub only refers to that function, which the loader may
  /// still interpose on or an ifunc resolver may pick, so it is an import all
  /// the same, tagged so as not to take the name of the function itself.
  let addOwnImportBuilder file entry fnAddr stubAddr =
    let reference = PLTTrampoline stubAddr
    match tryFindOwnSymbol file entry fnAddr with
    | Some symbol ->
      let name = tagOwnSymbol reference symbol
      addExternalBuilder reference symbol name |> ignore
    | None ->
      addExternalBuilder reference "" (Addr.toFuncName stubAddr) |> ignore

  let loadFromImportTable (file: IBinFile) (tbl: IImportTable) =
    for entry in tbl.Imports do
      match entry.TrampolineAddress with
      | Some stubAddr ->
        match BinFileOps.tryGetInternalFunctionAddr file entry.TableAddress with
        | Ok fnAddr ->
          addOwnImportBuilder file entry fnAddr stubAddr
        | Error _ ->
          let reference = PLTTrampoline stubAddr
          addExternalBuilder reference entry.Name entry.Name |> ignore
      | None ->
        ()

  /// Splits off the instruction set that a 32-bit ARM binary states in the
  /// lowest bit of a function address, which it sets for Thumb, from where the
  /// function starts. A raw image states nothing that way, as its addresses
  /// are wherever it was loaded.
  let trySplitEntry addr =
    let isRaw = hdl.File.Format = FileFormat.RawBinary
    match hdl.ISA with
    | ARM32 when not isRaw && addr % 2UL = 1UL ->
      Some(addr - 1UL, ARM32Mode.Thumb)
    | _ ->
      None

  /// Notes the instruction set that the function at the given address starts
  /// in, unless a builder or a note for the function came first.
  let noteEntryMode addr mode =
    if builders.ContainsKey addr || entryModes.ContainsKey addr then ()
    else entryModes[addr] <- mode

  (* Load external function builders from the import (PLT/linkage) table. *)
  do match hdl.File.ImportTable with
     | Some tbl -> loadFromImportTable hdl.File tbl
     | _ -> ()

  /// Retrieves the builder of the function at the given address, which the
  /// binary defines. This raises an exception for an external function.
  member _.Item with get(addr: Addr) = asBuildable addr builders[addr]

  /// Retrieves all function builders, including those of external functions.
  member _.Values with get() = builders.Values |> Seq.toArray

  /// The instructions in the instruction set that functions start in when
  /// nothing says otherwise, whose collection starts sweeping the binary once
  /// first asked for.
  member _.Instructions with get() = defaultInstrs.Value

  /// Whether the table makes no more builders of functions that the binary
  /// defines.
  member internal _.IsClosed with get() = isClosed

  /// Whether the table has made the collection of instructions, which sweeps
  /// the binary.
  member internal _.HasInstructionCollection
    with get() = defaultInstrs.IsValueCreated

  /// Returns the context of the fragment at the given address, if a builder
  /// has finished building one there, which has not retired.
  member internal _.TryGetFragmentContext(addr: Addr) =
    if fragments.Contains addr && not (retired.Contains addr) then
      match builders[addr] with
      | :? ICFGBuildable<'FnCtx, 'GlCtx> as fragment
        when fragment.BuilderState = Finished -> Some fragment.Context
      | _ -> None
    else
      None

  /// Returns the functions that the builders have built, in the order of their
  /// entries, each joined with the fragments that it enters, whose code its
  /// CFG holds as well. A fragment is no function of its own, and neither is
  /// what lies wholly within another function.
  member this.ToFunctions() =
    let tryGetFragment addr = this.TryGetFragmentContext addr
    builders.Values
    |> Seq.filter (fun builder ->
      builder.BuilderState = Finished
      && not (fragments.Contains builder.EntryPoint))
    |> Seq.map (fun builder ->
      match builder with
      | :? ICFGBuildable<'FnCtx, 'GlCtx> as built ->
        Function.TryJoin(built.Context, tryGetFragment)
        |> Option.defaultWith builder.ToFunction
      | _ ->
        builder.ToFunction())
    |> Seq.toArray
    |> FunctionContainment.dropContained

  /// Returns where the function at the given address starts, and notes the
  /// instruction set that the address states for the builder to come.
  member internal _.RegisterEntry(addr: Addr) =
    match trySplitEntry addr with
    | Some(entry, mode) ->
      entryModes[entry] <- mode
      entry
    | None ->
      addr

  /// Notes the instruction set that the function at the given address starts
  /// in, which a call switching instruction sets says, unless a builder or a
  /// note for the function came first.
  member internal _.NoteEntryMode(addr, mode) = noteEntryMode addr mode

  /// Makes a builder anew of the function at the given address, which a call
  /// says starts in the given instruction set, in place of a builder that
  /// failed in the other one, telling whether it did: a call tells more than
  /// the guess that led to the other instruction set.
  member internal _.ReplaceMisled(managerMsgbox, addr, mode) =
    match tryAsBuildable builders[addr] with
    | Some misled when misled.Context.EntryMode <> mode ->
      entryModes[addr] <- mode
      retired.Remove addr |> ignore
      builders[addr] <- newInternalBuilder managerMsgbox addr
      refreshNextAround (builders.IndexOfKey addr)
      true
    | _ ->
      false

  /// Replaces the builder at the given address as ReplaceMisled does, if it is
  /// that of a guess that failed, which tells nothing of the code.
  member internal this.ReplaceFailedGuess(managerMsgbox, addr, mode) =
    match builders.TryGetValue addr with
    | true, builder when isFailedGuess addr builder ->
      this.ReplaceMisled(managerMsgbox, addr, mode)
    | _ ->
      false

  /// Notes that the callee starts in the instruction set of its caller, as a
  /// call that does not switch instruction sets says, unless a builder or a
  /// note for the callee came first.
  member internal _.InheritEntryMode(callee, caller) =
    noteEntryMode callee (entryModeOf caller)

  /// Returns where the closest builder before the given address starts that
  /// bounds the functions around it, if any, whose next function the builder
  /// at the address is.
  member internal _.TryFindPrecedingEntry(addr: Addr) =
    match boundingIndexAtOrBefore (builders.IndexOfKey addr - 1) with
    | idx when idx >= 0 -> Some builders.Keys[idx]
    | _ -> None

  /// Gets or creates the builder of the function at the given address. This
  /// returns None if an external function sits at the address, as there is
  /// nothing to build, or if the table is closed and no function is known to
  /// start there.
  member internal _.TryGetOrCreateBuilder(managerMsgbox, addr) =
    getOrCreateInternalBuilder managerMsgbox addr

  /// Gets the builder at the given address, or makes one of the fragment that
  /// the given function enters there, which bounds no function around it, in
  /// place of one that failed to build a function that nothing proved to
  /// start there, unless a function proved to start there, whose builder it
  /// keeps, or makes if it has none yet. This returns None if an external
  /// function sits at the address.
  member internal _.TryGetOrCreateFragmentBuilder(managerMsgbox, addr, jumper) =
    getOrCreateFragmentBuilder managerMsgbox addr jumper

  /// Checks if the builder at the given address builds a fragment rather than
  /// a function.
  member internal _.IsFragment(addr: Addr) = fragments.Contains addr

  /// Checks if the builder at the given address builds a presumed function,
  /// which a jump shows to be one, though nothing has proved it yet.
  member internal _.IsPresumed(addr: Addr) = presumed.Contains addr

  /// Checks if a call or the identification proved that a function starts at
  /// the given address.
  member internal _.IsProven(addr: Addr) = provenEntries.Contains addr

  /// Checks if a builder at the given address bounds the functions around it.
  member internal _.IsBounding(addr: Addr) =
    builders.ContainsKey addr && isBounding addr

  /// Checks if the builder at the given address has retired.
  member internal _.IsRetired(addr: Addr) = retired.Contains addr

  /// Checks if a fragment that has not retired starts at the given address.
  member internal _.IsLiveFragment(addr: Addr) = isLiveFragment addr

  /// Returns where the fragments that have not retired start between the
  /// closest function below the given address and the address: those whose
  /// ranges hold the address.
  member internal _.FindFragmentsBefore(addr: Addr) =
    let idx = indexBelow addr
    [| boundingIndexAtOrBefore idx + 1 .. idx |]
    |> Array.map (fun i -> builders.Keys[i])
    |> Array.filter isLiveFragment

  /// Returns where the fragments that have not retired start past the given
  /// address and below the given end, if any, in order.
  member internal _.FindFragmentEntriesWithin(addr: Addr, until: Addr option) =
    let isBelowEnd key = Option.forall (fun e -> key < e) until
    let entries = List<Addr>()
    let mutable idx = indexBelow (addr + 1UL) + 1
    while idx < builders.Count && isBelowEnd builders.Keys[idx] do
      if isLiveFragment builders.Keys[idx] then entries.Add builders.Keys[idx]
      else ()
      idx <- idx + 1
    entries.ToArray()

  /// Returns where the fragments that have not retired start between the
  /// closest function below the one at the given address and the next function,
  /// in order.
  member internal this.FindFragmentsAround(addr: Addr) =
    let next = builders[addr].NextFunctionAddress
    this.FindFragmentEntriesWithin(addr, next)
    |> Array.append (this.FindFragmentsBefore(addr + 1UL))

  /// Takes the fragment at the given address for a function from now on, as
  /// a function proves to start there, so that it bounds the functions around
  /// it, even if the fragment had retired, telling whether it was a fragment,
  /// which a presumed function there was not, as it builds as a function
  /// already. The proof stays, so that a jump there that comes before the
  /// builder of the function gets that builder rather than a fragment.
  member internal _.Promote(addr: Addr) =
    provenEntries.Add addr |> ignore
    let wasFragment = fragments.Remove addr
    if wasFragment then retired.Remove addr |> ignore else ()
    if presumed.Remove addr || wasFragment then refreshUnitAt addr else ()
    wasFragment

  /// Takes the fragment at the given address for a presumed function, which
  /// builds as a function and bounds those around it from now on.
  member internal _.Presume(addr: Addr) =
    fragments.Remove addr |> ignore
    presumed.Add addr |> ignore
    refreshUnitAt addr

  /// Takes the presumed function at the given address for a fragment again,
  /// as it turns out that nothing shows a function there after all.
  member internal _.Demote(addr: Addr) =
    presumed.Remove addr |> ignore
    fragments.Add addr |> ignore
    refreshUnitAt addr

  /// Closes the table to functions other than those whose builders it holds,
  /// if the recovery knows every function up front, so that it makes no
  /// builder where no function is known to start. The table of a recovery
  /// that finds functions as it goes stays open.
  member internal _.CloseEntries() =
    if knowsAllEntries then isClosed <- true else ()

  /// Gets or creates an external function builder for the given reference.
  member internal _.GetOrCreateExternalBuilder(reference, name) =
    getOrCreateExternalBuilder reference name

  /// Retires the builder of the function at the given address, which turns out
  /// to start no function: the builder stays, but the function before it
  /// reaches as far as the one after it.
  member internal _.Retire(addr: Addr) =
    if retired.Add addr then refreshNextAround (builders.IndexOfKey addr)
    else ()

  /// Returns where the closest builder below the given address starts that
  /// bounds the functions around it, if any does: the function that the code
  /// at the address lies amid, once every function is known.
  member internal _.TryFindBoundingEntryBefore(addr: Addr) =
    match boundingIndexAtOrBefore (indexBelow addr) with
    | -1 -> None
    | b -> Some builders.Keys[b]

  /// Returns where the closest builder past the given address starts that
  /// bounds the functions around it, if any does, whether or not a builder
  /// starts at the address.
  member internal _.TryFindBoundingEntryAfter(addr: Addr) =
    tryBoundingEntryAtOrAfter (indexBelow addr + 1)
    |> Option.bind (fun entry ->
      if entry > addr then Some entry
      else tryBoundingEntryAtOrAfter (builders.IndexOfKey entry + 1))

  /// Brings back the builder of the function at the given address, which turns
  /// out to start a function after all, to bound the functions around it.
  member internal _.Revive(addr: Addr) =
    if retired.Remove addr then refreshNextAround (builders.IndexOfKey addr)
    else ()

  /// Tries to retrieve the builder of the function at the given address, which
  /// may be an external function.
  member _.TryGetBuilder(addr: Addr) =
    match builders.TryGetValue addr with
    | true, builder -> Ok builder
    | false, _ -> Error ErrorCase.ItemNotFound
