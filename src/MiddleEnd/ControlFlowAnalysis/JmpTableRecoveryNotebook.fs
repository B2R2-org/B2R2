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
open System.Runtime.CompilerServices
open B2R2
open B2R2.Collections

[<assembly: InternalsVisibleTo("B2R2.MiddleEnd.API.Tests")>]
do ()

/// Represents a global collection of jump table recovery notes. This is not
/// thread-safe, so it should be accessed only by TaskManager.
type internal JmpTableRecoveryNotebook() =
  let notes = SortedList<Addr, JmpTableRecoveryNote>()

  /// Starting points of the notes whose tables do not start there, which we
  /// call phantoms. We keep their notes for the functions still recovering
  /// them, but no table starts at a phantom, and none is cut short at one.
  let phantoms = HashSet<Addr>()

  /// The tables whose notes each function holds, by the address of the
  /// function.
  let tablesByHost = Dictionary<Addr, HashSet<Addr>>()

  /// Pairs of a table and a function that has given the table up, as it no
  /// longer holds the indirect jump of the table. The function ignores the
  /// table from then on, but another function may own it.
  let givenUp = HashSet<struct (Addr * Addr)>()

  /// Checks if a table of the given function that starts amid the one of the
  /// given note, where its code computes it to or where the recovery has only
  /// inferred, as the given flag tells, ends that one. An inferred start may
  /// turn out wrong, while the end of a table never moves back up, so it ends
  /// no table of another function, which ends by itself where its entries lead
  /// out of that function.
  let mayEnd fnAddr isStartInferred note =
    not isStartInferred || note.HostFunctionAddr = fnAddr

  let findOverlap fnAddr (jmptbl: JmpTableInfo) =
    let addr = jmptbl.TableAddress
    notes.Values
    |> Seq.tryFind (fun note ->
      note.StartingPoint <= addr
      && addr <= note.PotentialEndPoint
      && mayEnd fnAddr jmptbl.IsStartInferred note)

  let updatePotentialEndPoint note newPoint =
    if note.PotentialEndPoint > newPoint then note.PotentialEndPoint <- newPoint
    else ()

  let syncConfirmedEndPoint note newPoint =
    if note.ConfirmedEndPoint > newPoint then note.ConfirmedEndPoint <- newPoint
    else ()

  /// Computes the exclusive end of the range held by the given note.
  let tryGetHeldEnd note =
    note.GuardBoundedEntryCount
    |> Option.map (fun n -> note.StartingPoint + uint64 (n * note.EntrySize))

  let markPhantom note =
    phantoms.Add note.StartingPoint |> ignore
    updatePotentialEndPoint note note.StartingPoint
    syncConfirmedEndPoint note note.StartingPoint

  /// Marks the notes that start after addr and before heldEnd as phantoms, and
  /// returns them, if their tables have no held range of their own. A table
  /// with a held range ends the search, unless it is a phantom already.
  let rec markPhantomsWithin heldEnd addr acc =
    match SortedList.tryFindNextKey addr notes with
    | Some key when key < heldEnd ->
      let note = notes[key]
      match note.GuardBoundedEntryCount with
      | None ->
        markPhantom note
        markPhantomsWithin heldEnd key (note :: acc)
      | Some _ when phantoms.Contains key ->
        markPhantomsWithin heldEnd key acc
      | Some _ ->
        acc
    | _ ->
      acc

  let rec tryFindPreviousLiveKey addr =
    match SortedList.tryFindPreviousKey addr notes with
    | Some key when phantoms.Contains key -> tryFindPreviousLiveKey key
    | key -> key

  /// Finds the last entry of the table of the given note that lies before the
  /// given address, where another table starts, by the size of its own entries
  /// rather than those of the other table.
  let lastEntryBefore note addr = addr - uint64 note.EntrySize

  let rec tryFindNextLiveKey addr =
    match SortedList.tryFindNextKey addr notes with
    | Some key when phantoms.Contains key -> tryFindNextLiveKey key
    | key -> key

  /// Ends the last table before the given address, where that of the given note
  /// starts, as well as those before it that it does not end itself, as its
  /// start is inferred.
  let rec endTablesBefore note addr =
    match tryFindPreviousLiveKey addr with
    | Some key ->
      let prev = notes[key]
      if mayEnd note.HostFunctionAddr note.IsStartInferred prev then
        updatePotentialEndPoint prev (lastEntryBefore prev note.StartingPoint)
      else
        ()
      if prev.IsStartInferred then endTablesBefore note key else ()
    | None ->
      ()

  /// Finds where the first table past the given address starts that ends the
  /// one of the given note.
  let rec tryFindEnd note addr =
    match tryFindNextLiveKey addr with
    | Some key ->
      let next = notes[key]
      if mayEnd next.HostFunctionAddr next.IsStartInferred note then Some key
      else tryFindEnd note key
    | None ->
      None

  let syncAfterRegistration tblAddr note =
    endTablesBefore note tblAddr
    match tryFindEnd note tblAddr with
    | Some ub -> updatePotentialEndPoint note (lastEntryBefore note ub)
    | None -> ()

  let registerAnew fnAddr jmptbl =
    let tblAddr = jmptbl.TableAddress
    let potentialEndPoint =
      if jmptbl.IsSingleEntry then tblAddr else System.UInt64.MaxValue
    let note =
      { HostFunctionAddr = fnAddr
        InsAddr = jmptbl.InsAddr
        BaseAddr = jmptbl.JumpBase
        EntrySize = jmptbl.EntrySize
        StartingPoint = tblAddr
        ConfirmedEndPoint = tblAddr
        ReachedEndPoint = tblAddr
        PotentialEndPoint = potentialEndPoint
        GuardBoundedEntryCount = jmptbl.GuardBoundedEntryCount
        IsStartInferred = jmptbl.IsStartInferred
        WaitingFunctions = HashSet() }
    notes[tblAddr] <- note
    match tablesByHost.TryGetValue fnAddr with
    | true, tables -> tables.Add tblAddr |> ignore
    | false, _ -> tablesByHost[fnAddr] <- HashSet [ tblAddr ]
    let phantomNotes =
      match tryGetHeldEnd note with
      | Some heldEnd -> markPhantomsWithin heldEnd tblAddr []
      | None -> []
    syncAfterRegistration tblAddr note
    if List.isEmpty phantomNotes then RegistrationSucceeded
    else RegisteredOverPhantoms phantomNotes

  /// Returns the notes of the tables of the given function but the phantoms.
  let notesOf (fnAddr: Addr) =
    match tablesByHost.TryGetValue fnAddr with
    | true, tables ->
      tables
      |> Seq.filter (phantoms.Contains >> not)
      |> Seq.map (fun tblAddr -> notes[tblAddr])
    | false, _ ->
      Seq.empty

  /// Checks if the table of the first of the given jumps of the given function
  /// lies before that of the second, as the compiler lays out the code below
  /// the entry of a function, a part split off it, after the rest.
  let isLaidBefore (fnAddr: Addr) (insAddr: Addr) (otherInsAddr: Addr) =
    match insAddr < fnAddr, otherInsAddr < fnAddr with
    | false, true -> true
    | true, false -> false
    | _ -> insAddr < otherInsAddr

  /// Creates a new note for a newly found jump table, and returns it. When we
  /// detect overlapping jump tables, we return the problematic jump table note,
  /// which should be reverted.
  member _.Register(fnAddr, jmptbl) =
    let tblAddr = jmptbl.TableAddress
    if phantoms.Contains tblAddr then
      PhantomStart
    elif givenUp.Contains(struct (tblAddr, fnAddr)) then
      GivenUp
    elif notes.ContainsKey tblAddr then
      (* Duplicate registeration is possible due to rollback. *)
      let note = notes[tblAddr]
      match note.HostFunctionAddr = fnAddr, note.InsAddr = jmptbl.InsAddr with
      | true, true ->
        RegistrationSucceeded
      | true, false ->
        SharedByInstructions
      | false, true ->
        SharedByFunctions note.HostFunctionAddr
      | false, false ->
        (* Distinct jumps can legitimately share one table. Reassigning it
           by each jump's address would restart the other owner indefinitely. *)
        note.WaitingFunctions.Add fnAddr |> ignore
        RegistrationSucceeded
    else
      match findOverlap fnAddr jmptbl with
      | Some note ->
        OverlappingNote note (* Return the overlapping note. *)
      | None ->
        registerAnew fnAddr jmptbl

  /// Leaves the note of the given table, which another jump of the same
  /// function registered, to the jump of the table.
  member _.HandOver(jmptbl: JmpTableInfo) =
    let tblAddr = jmptbl.TableAddress
    notes[tblAddr] <- { notes[tblAddr] with InsAddr = jmptbl.InsAddr }

  /// Finds the table before the given one that holds its start, along with
  /// where the entries that the range check of that table admits end, if the
  /// given table starts within them, past the first, without a range check of
  /// its own. Such a table does not start where its code computes it to: the
  /// computation has folded the smallest index into the address of the table.
  member _.TryFindHolder(jmptbl: JmpTableInfo) =
    let tblAddr = jmptbl.TableAddress
    match jmptbl.GuardBoundedEntryCount, tryFindPreviousLiveKey tblAddr with
    | None, Some key ->
      tryGetHeldEnd notes[key]
      |> Option.filter (fun heldEnd -> tblAddr < heldEnd)
      |> Option.map (fun heldEnd -> notes[key], heldEnd)
    | _ ->
      None

  /// Finds the last table among those of the given function whose jumps come
  /// before that of the given one, if the recovery has inferred the given table
  /// to start no later than that one does, which it never does then. This also
  /// returns where the entries that the range check of the found table admits
  /// end, if it has one.
  member _.TryFindEarlierTable(fnAddr, jmptbl: JmpTableInfo) =
    if jmptbl.IsStartInferred then
      notesOf fnAddr
      |> Seq.filter (fun note ->
        note.StartingPoint >= jmptbl.TableAddress
        && isLaidBefore fnAddr note.InsAddr jmptbl.InsAddr)
      |> Seq.sortByDescending _.StartingPoint
      |> Seq.tryHead
      |> Option.map (fun note -> note, tryGetHeldEnd note)
    else
      None

  /// Checks if the recovery has only inferred where the given table starts.
  member _.IsStartInferred tblAddr = notes[tblAddr].IsStartInferred

  /// Checks if the recovery has only inferred the given table to start where
  /// the code of another jump computes a table to.
  member _.IsStartTaken(jmptbl: JmpTableInfo) =
    match notes.TryGetValue jmptbl.TableAddress with
    | true, note ->
      jmptbl.IsStartInferred
      && not note.IsStartInferred
      && note.InsAddr <> jmptbl.InsAddr
    | false, _ ->
      false

  /// Finds the tables that do not start where the recovery has inferred, as the
  /// given table of the given function shows: that of another jump at the same
  /// address, if the code of the given one computes that address, those of
  /// later jumps of the function that start no later, and that of the same
  /// jump, if it started elsewhere before.
  member _.FindRefutedTables(fnAddr, jmptbl: JmpTableInfo) =
    let tblAddr = jmptbl.TableAddress
    let isRefuted note =
      if note.InsAddr = jmptbl.InsAddr then
        note.StartingPoint <> tblAddr
      else
        note.StartingPoint <= tblAddr
        && isLaidBefore fnAddr jmptbl.InsAddr note.InsAddr
    let own = notesOf fnAddr |> Seq.filter isRefuted
    let atStart =
      match notes.TryGetValue tblAddr with
      | true, note when not jmptbl.IsStartInferred
                        && note.InsAddr <> jmptbl.InsAddr -> [ note ]
      | _ -> []
    Seq.append own atStart
    |> Seq.filter _.IsStartInferred
    |> Seq.distinctBy _.StartingPoint
    |> Seq.toArray

  /// Marks the given jump table as a phantom, since its first entry has turned
  /// out not to be one.
  member _.MarkPhantom tblAddr = markPhantom notes[tblAddr]

  /// Unregisters the given jump table note associated with the given function
  /// address. This means, we later found out that the jump table is really not
  /// a jump table.
  member _.Unregister(tblAddr, fnAddr) =
    match notes.TryGetValue tblAddr with
    | true, note when note.HostFunctionAddr = fnAddr ->
      notes.Remove tblAddr |> ignore
      phantoms.Remove tblAddr |> ignore
      match tablesByHost.TryGetValue fnAddr with
      | true, tables -> tables.Remove tblAddr |> ignore
      | false, _ -> ()
      note.WaitingFunctions |> Seq.toArray
    | _ ->
      Array.empty

  /// Gets the tables whose notes the given function holds.
  member _.GetTablesOf(fnAddr: Addr) =
    match tablesByHost.TryGetValue fnAddr with
    | true, tables -> Seq.toArray tables
    | false, _ -> [||]

  /// Gives the given jump table up for the given function, which no longer
  /// holds its indirect jump, unregistering the note of the table if the
  /// function has registered it. Returns the functions waiting on the note.
  member this.GiveUp(tblAddr, fnAddr) =
    givenUp.Add(struct (tblAddr, fnAddr)) |> ignore
    this.Unregister(tblAddr, fnAddr)

  /// Records another function that recovers the same jump table without owning
  /// its global recovery note.
  member _.AddWaitingFunction(tblAddr, fnAddr) =
    notes[tblAddr].WaitingFunctions.Add(fnAddr) |> ignore

  /// Checks if the given index is expandable within the jump table.
  member _.IsExpandable(tblAddr, idx) =
    let note = notes[tblAddr]
    let target = note.StartingPoint + (uint64 idx * uint64 note.EntrySize)
    target <= note.PotentialEndPoint

  /// Gets the confirmed end point of the jump table.
  member _.GetConfirmedEndPoint tblAddr = notes[tblAddr].ConfirmedEndPoint

  /// Checks if a note of the given table is kept, which a function that owned
  /// it may have forgotten while another recovers the table.
  member _.HasNote tblAddr = notes.ContainsKey tblAddr

  /// Sets the confirmed end point of the jump table.
  member _.SetConfirmedEndPoint(tblAddr, idx) =
    let note = notes[tblAddr]
    let newEndPoint = note.StartingPoint + uint64 (idx * note.EntrySize)
    note.ConfirmedEndPoint <- newEndPoint
    note.ReachedEndPoint <- max note.ReachedEndPoint newEndPoint

  /// Gets the index of the last entry that the potential end point of the jump
  /// table holds, capped at the largest int for a table bounded by nothing, or
  /// -1 if the end point lies before the table.
  member _.GetPotentialEndPointIndex tblAddr =
    let note = notes[tblAddr]
    if note.PotentialEndPoint < note.StartingPoint then
      -1
    else
      let span = note.PotentialEndPoint - note.StartingPoint
      int (min (span / uint64 note.EntrySize) (uint64 System.Int32.MaxValue))

  /// Sets the potential end point of the jump table by giving the currently
  /// confirmed index.
  member _.SetPotentialEndPointByIndex(tblAddr, confirmedIdx) =
    let note = notes[tblAddr]
    let newPoint = note.StartingPoint + uint64 (confirmedIdx * note.EntrySize)
    updatePotentialEndPoint note newPoint
    syncConfirmedEndPoint note newPoint

  /// Sets the potential end point of the jump table by giving the currently
  /// confirmed address.
  member _.SetPotentialEndPointByAddr(tblAddr, confirmedAddr) =
    updatePotentialEndPoint notes[tblAddr] confirmedAddr
    syncConfirmedEndPoint notes[tblAddr] confirmedAddr

  /// Ends the jump table at its last entry before the given address, where
  /// another table starts, and tells whether a walk of the table has reached
  /// past that entry, or is on its way there: the functions recovering the
  /// table then hold entries that it no longer has.
  member _.EndBefore(tblAddr, addr) =
    let note = notes[tblAddr]
    let lastEntry = lastEntryBefore note addr
    updatePotentialEndPoint note lastEntry
    syncConfirmedEndPoint note lastEntry
    note.ReachedEndPoint + uint64 note.EntrySize > lastEntry

  /// Gets the indirect branch address that is associated with the given jump
  /// table address.
  member _.GetIndBranchAddress tblAddr = notes[tblAddr].InsAddr

  /// Gets the string representation of the note.
  member _.GetNoteString tblAddr =
    let n = notes[tblAddr]
    let confirmed = n.ConfirmedEndPoint
    $"{n.InsAddr:x} => {tblAddr:x}, {confirmed:x}, {n.PotentialEndPoint:x}"

/// Represents the result of jump table registration.
and [<Struct>] internal JmpTableRegistrationResult =
  /// Registration has succeeded.
  | RegistrationSucceeded
  /// Registration has succeeded, but the entries that the range check of the
  /// table admits hold the starts of other tables, which have no range check
  /// of their own. We mark those as phantoms and return their notes.
  | RegisteredOverPhantoms of phantoms: JmpTableRecoveryNote list
  /// Two functions claim the same jump instruction. Return the previous
  /// owner so the coordinator can resolve the function boundary.
  | SharedByFunctions of oldFnAddr: Addr
  /// Registration has failed because there are two different branches sharing
  /// the same table.
  | SharedByInstructions
  /// Registration has failed because there is an overlapping table. We return
  /// the address of the overlapping table.
  | OverlappingNote of note: JmpTableRecoveryNote
  /// Registration has failed because the table starts at a phantom.
  | PhantomStart
  /// Registration has failed because the function has given the table up.
  | GivenUp

  override this.ToString() =
    match this with
    | RegistrationSucceeded ->
      "RegistrationSucceeded"
    | RegisteredOverPhantoms phantoms ->
      let starts =
        phantoms
        |> List.map (fun n -> $"0x{n.StartingPoint:x}")
        |> String.concat "; "
      $"RegisteredOverPhantoms [{starts}]"
    | SharedByFunctions oldFnAddr ->
      $"SharedByFunctions 0x{oldFnAddr:x}"
    | SharedByInstructions ->
      "SharedByInstructions"
    | OverlappingNote note ->
      $"OverlappingNote 0x{note.StartingPoint:x}"
    | PhantomStart ->
      "PhantomStart"
    | GivenUp ->
      "GivenUp"

/// Represents a note (or a recovery state) for jump table recovery.
and internal JmpTableRecoveryNote =
  { /// Address of the host function that contains the indirect
    /// jump instruction.
    HostFunctionAddr: Addr
    /// Indirect jump instruction address.
    InsAddr: Addr
    /// Base address used to compute the final jump target.
    BaseAddr: Addr
    /// Jump table entry size.
    EntrySize: int
    /// Starting point of the jump table.
    StartingPoint: Addr
    /// Confirmed end point of the jump table. We use inclusive range.
    mutable ConfirmedEndPoint: Addr
    /// The furthest end point that a walk of the jump table has confirmed. A
    /// function walks a table from its first entry again as it builds on, and
    /// the entries that an earlier walk reached stay in its CFG until it starts
    /// over, so this does not move back with the confirmed end point. We use
    /// inclusive range.
    mutable ReachedEndPoint: Addr
    /// Potential end point (the upperbound) of the jump table. We use inclusive
    /// range.
    mutable PotentialEndPoint: Addr
    /// The number of entries held for overlap checks, if known.
    GuardBoundedEntryCount: int option
    /// Indicates whether the recovery has inferred where the table starts.
    IsStartInferred: bool
    /// Functions that recover this table while another function owns its note.
    WaitingFunctions: HashSet<Addr> }
