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

/// Finds the imports that never return by the code that calls them, as a name
/// tells it only of the well-known ones. A compiler that knows that a callee
/// never returns lays no code for its return. So the code of a function may end
/// with a call of it, where its frame ends, and what lies past any other call
/// of it is code that something else leads to. A frame may also end with a call
/// of a callee that returns, where the compiler takes the code past the call
/// for unreachable, but then code that only a return leads to lies past other
/// calls of it.
module internal B2R2.MiddleEnd.ControlFlowAnalysis.NonReturningImports

open System
open System.Buffers.Binary
open System.Collections.Generic
open B2R2
open B2R2.FrontEnd
open B2R2.FrontEnd.BinFile

/// Represents a range of a binary that the file holds the bytes of.
type MemoryRegion =
  { /// Address of the first byte.
    Start: Addr
    /// Bytes of the range.
    Bytes: ReadOnlyMemory<byte> }

/// Represents what tells how the code of an x86 or x86-64 binary calls its
/// imports, and what leads to its code.
type CallerCode =
  { /// Handle of the binary, which parses the padding past a call.
    Handle: BinHandle
    /// Regions of the code.
    Code: MemoryRegion[]
    /// Regions of the data, which may hold jump tables.
    Data: MemoryRegion[]
    /// Frames of the functions and of the parts split off them.
    Frames: BinExceptionFrame[]
    /// Address that the entries of the tables of position-independent x86 code
    /// are relative to, if the binary has such.
    GOTBase: Addr option
    /// Addresses that the binary holds as they are, or has the loader compute.
    Pointers: seq<Addr> }

/// Adds the given displacement to the given address, which wraps around in the
/// address space of the binary.
let private displace (hdl: BinHandle) (addr: Addr) (disp: int) =
  let target = addr + uint64 (int64 disp)
  if hdl.ISA.WordSize = WordSize.Bit32 then target &&& 0xFFFFFFFFUL else target

let private readInt32 (span: ReadOnlySpan<byte>) offset =
  BinaryPrimitives.ReadInt32LittleEndian(span.Slice(offset, 4))

/// Notes that a call of the import of the given name would return to the given
/// address.
let private noteCall (calls: Dictionary<string, List<Addr>>) name site =
  match calls.TryGetValue name with
  | true, sites -> sites.Add site
  | false, _ -> calls[name] <- List [ site ]

/// Notes the calls of the given stubs that the given region holds.
let private noteCallsIn hdl (stubs: IReadOnlyDictionary<_, _>) calls region =
  let span = region.Bytes.Span
  for i in 0 .. span.Length - 5 do
    if span[i] = 0xE8uy then
      let site = region.Start + uint64 i + 5UL
      match stubs.TryGetValue(displace hdl site (readInt32 span (i + 1))) with
      | true, name -> noteCall calls name site
      | false, _ -> ()
    else
      ()

/// Maps the name of each of the given stubs that the code calls to where the
/// calls of it would return.
let private findCalls code stubs =
  let calls = Dictionary()
  for region in code.Code do noteCallsIn code.Handle stubs calls region
  calls

/// Returns the length and the displacement of the direct jump at the given
/// offset of the given bytes, or a length of zero if none is there.
let private readJump (span: ReadOnlySpan<byte>) offset =
  let b = span[offset]
  let rest = span.Length - offset
  if (b = 0xEBuy || b &&& 0xF0uy = 0x70uy) && rest >= 2 then
    struct (2, int (sbyte span[offset + 1]))
  elif b = 0xE9uy && rest >= 5 then
    struct (5, readInt32 span (offset + 1))
  elif b = 0x0Fuy && rest >= 6 && span[offset + 1] &&& 0xF0uy = 0x80uy then
    struct (6, readInt32 span (offset + 2))
  else
    struct (0, 0)

/// Adds those of the given addresses that a direct jump in the given region
/// goes to.
let private addJumpTargets hdl (addrs: HashSet<Addr>) found region =
  let span = region.Bytes.Span
  for i in 0 .. span.Length - 2 do
    let struct (length, disp) = readJump span i
    if length > 0 then
      let target = displace hdl (region.Start + uint64 (i + length)) disp
      if addrs.Contains target then (found: HashSet<Addr>).Add target |> ignore
      else ()
    else
      ()

let private contains (addr: Addr) region =
  region.Start <= addr && addr < region.Start + uint64 region.Bytes.Length

/// Adds the addresses of data that x86-64 code in the given region computes
/// relative to itself, as it does that of a jump table: LEA with a REX prefix.
let private addNamedData code (found: HashSet<Addr>) region =
  let span = region.Bytes.Span
  for i in 0 .. span.Length - 7 do
    if span[i + 1] = 0x8Duy
       && span[i] &&& 0xFBuy = 0x48uy
       && span[i + 2] &&& 0xC7uy = 0x05uy then
      let next = region.Start + uint64 i + 7UL
      let target = displace code.Handle next (readInt32 span (i + 3))
      let isData = Array.exists (contains target) code.Data
      if isData then found.Add target |> ignore else ()
    else
      ()

/// Adds those of the given addresses that the jump table at the given address
/// leads to, which holds offsets from itself, up to the given end or to the
/// first entry that leads out of the code.
let private addOffsetTargets code (addrs: HashSet<Addr>) found table tableEnd =
  let region = Array.find (contains table) code.Data
  let span = region.Bytes.Span
  let last = min (uint64 span.Length) (tableEnd - region.Start) |> int
  let mutable offset = int (table - region.Start)
  while offset <= last - 4 do
    let target = displace code.Handle table (readInt32 span offset)
    if addrs.Contains target then (found: HashSet<Addr>).Add target |> ignore
    else ()
    if Array.exists (contains target) code.Code then offset <- offset + 4
    else offset <- last

/// Adds those of the given addresses that a jump table of x86-64 code leads
/// to. No table goes on past the next data whose address the code computes.
let private addCasesOf64 code addrs found =
  let named = HashSet<Addr>()
  for region in code.Code do addNamedData code named region
  let tables = Seq.toArray named |> Array.sort
  for i in 0 .. tables.Length - 1 do
    let next = if i + 1 < tables.Length then tables[i + 1] else UInt64.MaxValue
    addOffsetTargets code addrs found tables[i] next

/// Adds those of the given addresses that an entry of a jump table of
/// position-independent x86 code leads to, as an offset from the GOT.
let private addCasesOf32 code (addrs: HashSet<Addr>) gotBase found =
  for region in code.Data do
    let span = region.Bytes.Span
    for i in 0 .. 4 .. span.Length - 4 do
      let target = displace code.Handle gotBase (readInt32 span i)
      if addrs.Contains target then (found: HashSet<Addr>).Add target |> ignore
      else ()

/// Returns those of the given addresses that a jump table leads to, or that
/// the binary holds as a pointer, as a table of labels does.
let private findCases code (addrs: HashSet<Addr>) =
  let found = HashSet<Addr>()
  match code.Handle.ISA.WordSize, code.GOTBase with
  | WordSize.Bit64, _ -> addCasesOf64 code addrs found
  | _, Some gotBase -> addCasesOf32 code addrs gotBase found
  | _ -> ()
  for pointer in code.Pointers do
    if addrs.Contains pointer then found.Add pointer |> ignore else ()
  found

/// Returns the given address and those past it that the code gets to by doing
/// nothing, in the reverse order: the starts of the instructions of the padding
/// there, and of the one past it, which may do nothing as well.
let rec private followPadding (unit: LiftingUnit) (addr: Addr) acc =
  match unit.TryParseInstruction addr with
  | Ok ins when ins.IsNop ->
    followPadding unit (addr + uint64 ins.Length) (addr :: acc)
  | _ ->
    addr :: acc

/// Represents what leads to the code past the calls of some imports, other
/// than a return of them.
type private Clues =
  { /// Code whose clues these are.
    Code: CallerCode
    /// Where the code past each call starts, before and after any padding.
    Starts: Dictionary<Addr, Addr list>
    /// Where direct jumps go.
    Jumped: HashSet<Addr>
    /// Where the handlers of exceptions start.
    Handlers: HashSet<Addr>
    /// Where jump tables and pointers lead.
    Cases: Lazy<HashSet<Addr>> }

let private collectClues code (sites: Addr[]) =
  let unit = code.Handle.NewLiftingUnit()
  let starts = Dictionary()
  for site in sites do starts[site] <- followPadding unit site []
  let addrs = starts.Values |> Seq.concat |> HashSet
  let jumped = HashSet()
  for region in code.Code do addJumpTargets code.Handle addrs jumped region
  let handlers =
    code.Frames
    |> Seq.collect _.Handlers
    |> Seq.choose _.Handler
    |> HashSet
  { Code = code
    Starts = starts
    Jumped = jumped
    Handlers = handlers
    Cases = lazy (findCases code addrs) }

/// Checks if what lies past a call at the given address traps, or jumps to the
/// start of a handler, where only an exception leads: clang leaves such code
/// past a call that never returns.
let private isDeadEnd clues site =
  match Array.tryFind (contains site) clues.Code.Code with
  | None ->
    false
  | Some region ->
    let span = region.Bytes.Slice(int (site - region.Start)).Span
    let struct (length, disp) = readJump span 0
    let target = displace clues.Code.Handle (site + uint64 length) disp
    span[0] = 0xCCuy
    || span[0] = 0xF4uy
    || (span.Length > 1 && span[0] = 0x0Fuy && span[1] = 0x0Buy)
    || (length > 0 && clues.Handlers.Contains target)

/// Checks if something other than a return leads to the code past the call at
/// the given address.
let private isLedToOtherwise clues site =
  let isIn (addrs: HashSet<Addr>) =
    clues.Starts[site] |> List.exists addrs.Contains
  isIn clues.Jumped
  || isIn clues.Handlers
  || isDeadEnd clues site
  || isIn clues.Cases.Value

/// Returns those of the names of the given stubs that never return.
let find code stubs =
  let ends = code.Frames |> Seq.map (fun f -> f.FunctionEnd + 1UL) |> HashSet
  let suspects =
    findCalls code stubs
    |> Seq.map (fun (KeyValue(name, sites)) ->
      name, sites.Count, sites.FindAll(fun site -> not (ends.Contains site)))
    |> Seq.filter (fun (_, count, others) -> others.Count < count)
    |> Seq.map (fun (name, _, others) -> name, others.ToArray())
    |> Seq.toArray
  if Array.isEmpty suspects then
    HashSet<string>()
  else
    let clues = suspects |> Array.collect snd |> collectClues code
    suspects
    |> Array.filter (snd >> Array.forall (isLedToOtherwise clues))
    |> Array.map fst
    |> HashSet

/// Returns the bytes that the file holds of each section that the given
/// function picks.
let private regionsOf (hdl: BinHandle) isPicked =
  let bytes = hdl.File.RawBytes
  BinFileOps.getSections hdl.File
  |> Seq.filter isPicked
  |> Seq.choose (fun sec ->
    match sec.Offset with
    | Some offset when sec.FileSize > 0UL
                       && offset <= uint64 bytes.Length
                       && sec.FileSize <= uint64 bytes.Length - offset ->
      let bytes = bytes.Slice(int offset, int sec.FileSize)
      Some { Start = sec.Address; Bytes = bytes }
    | _ ->
      None)
  |> Seq.toArray

/// Returns the addresses that the given regions hold in words as wide as an
/// address.
let private readWords (hdl: BinHandle) regions =
  let width = WordSize.toByteWidth hdl.ISA.WordSize
  regions
  |> Seq.collect (fun region ->
    seq { 0 .. width .. region.Bytes.Length - width }
    |> Seq.map (fun i ->
      let span = region.Bytes.Span.Slice i
      if width = 4 then uint64 (BinaryPrimitives.ReadUInt32LittleEndian span)
      else BinaryPrimitives.ReadUInt64LittleEndian span))

/// Returns the addresses that the given binary holds as they are, or that its
/// relocations tell if the loader decides where the binary goes.
let private findPointers (hdl: BinHandle) data =
  if hdl.File.IsBaseRelative then
    BinFileOps.getRelocations hdl.File
    |> Seq.choose (fun reloc ->
      BinFileOps.tryComputeRelocationValue hdl.File reloc.Address
      |> Result.toOption)
  else
    readWords hdl data

let private tryFindGOTBase (hdl: BinHandle) =
  [ ".got.plt"; ".got" ]
  |> List.tryPick (BinFileOps.tryFindSectionByName hdl.File >> Result.toOption)
  |> Option.map _.Address

/// Maps the stubs of the imports of the given binary that the given function
/// picks by their names to those names.
let private findStubs (hdl: BinHandle) isPicked =
  let stubs = Dictionary<Addr, string>()
  for import in BinFileOps.getImports hdl.File do
    match import.TrampolineAddress with
    | Some stub when import.Name <> "" && isPicked import.Name ->
      stubs[stub] <- import.Name
    | _ ->
      ()
  stubs

/// Returns the names of the imports of the given binary that never return as
/// far as its code tells, of those that the given function picks. Only x86 and
/// x86-64 ELF binaries with frames tell.
let findIn (hdl: BinHandle) isPicked =
  let frames = BinFileOps.getExceptionFrames hdl.File
  match hdl.File.Format, hdl.ISA with
  | FileFormat.ELFBinary, Intel when not frames.IsEmpty ->
    let data = regionsOf hdl (fun sec -> sec.Kind = BinSectionKind.DataSection)
    let code = regionsOf hdl (fun sec -> sec.Kind = BinSectionKind.CodeSection)
    find
      { Handle = hdl
        Code = code
        Data = data
        Frames = Seq.toArray frames
        GOTBase = tryFindGOTBase hdl
        Pointers = findPointers hdl data } (findStubs hdl isPicked)
  | _ ->
    HashSet<string>()
