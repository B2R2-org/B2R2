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

/// Finds where Intel code may name an address, by its bytes alone, which takes
/// far less than following what its registers hold.
[<RequireQualifiedAccess>]
module internal B2R2.MiddleEnd.ControlFlowAnalysis.Strategies.AddressMentions

open System
open System.Buffers.Binary
open System.Collections.Generic
open System.Runtime.CompilerServices
open B2R2
open B2R2.FrontEnd
open B2R2.FrontEnd.BinFile
open B2R2.MiddleEnd.DataFlow

/// The most bytes that an instruction holds past a displacement from the PC,
/// which counts from the end of the instruction: an immediate.
[<Literal>]
let private MaxImmediate = 4UL

/// Finds where the GOT lies as the code sees it, which is where the dynamic
/// section says, or else where the part that the linkage table reads starts.
let private readGOT (file: IBinFile) =
  let tryFindSection name =
    BinFileOps.tryFindSectionByName file name
    |> Result.toOption
    |> Option.filter (fun section -> section.Size > 0UL)
    |> Option.map _.Address
  let fromDynamicSection =
    match file with
    | :? ELFBinFile as elf -> elf.PLTGOTAddress
    | _ -> None
  fromDynamicSection
  |> Option.orElseWith (fun () -> tryFindSection ".got.plt")
  |> Option.orElseWith (fun () -> tryFindSection ".got")

/// Where the GOT of each binary lies, which every store in its code asks for.
let private gotByFile = ConditionalWeakTable<IBinFile, Lazy<Addr option>>()

/// Finds the address that 32-bit PIC of the given binary counts from to name an
/// address: where its GOT lies, if it has one.
let tryFindGOT file = gotByFile.GetValue(file, fun f -> lazy readGOT f).Value

/// Represents a search for where code names an address.
type private Search =
  { /// Tells whether the code is that of x64.
    Is64: bool
    /// The address that 32-bit PIC counts from, if the code is such.
    GOTBase: Addr option
    /// The lowest address to look for.
    Low: Addr
    /// The highest address to look for.
    High: Addr
    /// Takes each address that the code may name, along with where.
    OnFound: Addr -> Addr -> unit }

/// Hands each address to look for that the four bytes at the given place may
/// name to the given function: as it is, as a displacement from the PC, or from
/// the GOT.
let inline private iterNamed search place (value: uint32) act =
  let handOn addr =
    if search.Low <= addr && addr <= search.High then act addr else ()
  handOn (uint64 value)
  if search.Is64 then
    let fromPC = place + 4UL + uint64 (int64 (int32 value))
    if fromPC <= search.High && fromPC + MaxImmediate >= search.Low then
      for immediate in 0UL .. MaxImmediate do handOn (fromPC + immediate)
    else
      ()
  else
    match search.GOTBase with
    | Some got -> handOn ((got + uint64 value) &&& 0xffffffffUL)
    | None -> ()

/// The most bytes that isOnlyRead looks at before a place.
[<Literal>]
let private MaxLead = 6

/// How many bytes of code to go through at once, few enough to stay out of the
/// heap of large objects.
[<Literal>]
let private ChunkSize = 65536

/// Checks if the byte before the given position tells of an operand in memory
/// that takes the four bytes there as its displacement, and the one before that
/// of an instruction that only reads the operand: one that loads it, compares
/// it, or calls or jumps to what it holds. EVEX code gives its opcodes another
/// meaning.
let private isOnlyRead (bytes: byte[]) pos =
  if pos < 2 || pos >= MaxLead && bytes[pos - MaxLead] = 0x62uy then
    false
  else
    let modRM = bytes[pos - 1]
    let reg = (modRM >>> 3) &&& 7uy
    let hasBase = modRM >>> 6 = 2uy && modRM &&& 7uy <> 4uy
    (* With a base, 7 may as well be a mov of an immediate to a register. *)
    if modRM &&& 0xc7uy <> 0x05uy && not (hasBase && reg <> 7uy) then
      false
    else
      match bytes[pos - 2] with
      | 0x39uy | 0x3buy | 0x85uy | 0x8buy -> true
      | 0x81uy | 0x83uy -> reg = 7uy
      | 0xffuy -> reg = 2uy || reg = 4uy
      | _ -> false

/// Goes through the given number of bytes of the given chunk, which is the code
/// at the given address, from the given position on, but for the places that an
/// instruction only reads, as it neither writes the variable there nor hands on
/// where it lies.
let private searchChunk search (chunk: byte[]) start lead count =
  for i in lead .. count - 4 do
    let bytes = ReadOnlySpan(chunk, i, 4)
    let value = BinaryPrimitives.ReadUInt32LittleEndian bytes
    let place = start + uint64 i
    iterNamed search place value (fun addr ->
      if isOnlyRead chunk i then () else search.OnFound addr place)

/// Goes through the code of the given size at the given address, chunk by
/// chunk. What comes right before the first place of a chunk leads it.
let rec private searchCode search (file: IBinFile) chunk start lead size =
  let count = int (min size (uint64 (Array.length chunk)))
  file.Slice(start, count).CopyTo(Span chunk)
  searchChunk search chunk start lead count
  if uint64 count < size then
    let step = uint64 (count - 3 - MaxLead)
    searchCode search file chunk (start + step) MaxLead (size - step)
  else
    ()

let private isCode (file: IBinFile) (section: BinSection) =
  section.Kind = CodeSection
  && section.Size >= 4UL
  && AddrRange.create section.Address (section.Address + section.Size - 1UL)
     |> file.IsRangeMappedToFile

/// Goes through the code of the given binary, handing each address from lo up
/// to hi that its bytes may name to the given function, along with where, but
/// for those that an instruction only reads.
let private scan (hdl: BinHandle) lo hi act =
  let is64 = hdl.ISA.WordSize = WordSize.Bit64
  let search =
    { Is64 = is64
      GOTBase = if is64 then None else tryFindGOT hdl.File
      Low = lo
      High = hi
      OnFound = act }
  let chunk = Array.zeroCreate ChunkSize
  for section in BinFileOps.getSections hdl.File do
    if isCode hdl.File section then
      searchCode search hdl.File chunk section.Address 0 section.Size
    else
      ()

/// Represents where the code of a binary names the data that it may change.
type private Mentions =
  { /// The lowest address of the data.
    Low: Addr
    /// The highest address of the data.
    High: Addr
    /// Each address that the code names, in order.
    Named: Addr[]
    /// The place that names the address at the same position.
    Places: Addr[] }

let private readMentions (hdl: BinHandle) =
  let file = hdl.File
  let sections =
    BinFileOps.getSections file
    |> Seq.filter (fun s ->
      s.Size > 0UL && LoaderOnlyMemory.mayChange file s.Address)
    |> Seq.toArray
  if Array.isEmpty sections then
    { Low = 1UL; High = 0UL; Named = [||]; Places = [||] }
  else
    let low = sections |> Array.map _.Address |> Array.min
    let high =
      sections |> Array.map (fun s -> s.Address + s.Size - 1UL) |> Array.max
    let named, places = List<Addr>(), List<Addr>()
    scan hdl low high (fun addr place ->
      named.Add addr
      places.Add place)
    let named, places = named.ToArray(), places.ToArray()
    Array.Sort(named, places)
    { Low = low; High = high; Named = named; Places = places }

/// Where the code of each binary names its data, as the rounds of
/// identification ask for more and more variables.
let private mentionsByBinary =
  ConditionalWeakTable<BinHandle, Lazy<Mentions>>()

let private mentionsOf hdl =
  mentionsByBinary.GetValue(hdl, fun hdl -> lazy readMentions hdl).Value

/// Hands the places that name an address from lo up to hi to the given set.
let private collectPlaces mentions lo hi (places: HashSet<Addr>) =
  let pos = Array.BinarySearch(mentions.Named, lo)
  let mutable pos = if pos < 0 then ~~~pos else pos
  while pos > 0 && mentions.Named[pos - 1] = lo do pos <- pos - 1
  while pos < mentions.Named.Length && mentions.Named[pos] <= hi do
    places.Add mentions.Places[pos] |> ignore
    pos <- pos + 1

/// Checks if the bytes of the given binary tell where its code names an address
/// from lo up to hi. Code of another architecture builds an address of several
/// instructions, and an address close to the GOT takes a displacement of one
/// byte.
let private canTell (hdl: BinHandle) lo hi =
  let isNear got = lo <= got + 0x80UL && got <= hi + 0x80UL
  match hdl.ISA.Arch, hdl.ISA.WordSize with
  | Architecture.Intel, WordSize.Bit64 -> true
  | Architecture.Intel, _ -> not (Option.exists isNear (tryFindGOT hdl.File))
  | _ -> false

/// Finds the places in the code of the given binary that may name an address
/// from lo up to hi, in order, or None if its bytes do not tell.
let tryFindWithin hdl lo hi =
  if canTell hdl lo hi then
    let mentions = mentionsOf hdl
    let places = HashSet<Addr>()
    if mentions.Low <= lo && hi <= mentions.High then
      collectPlaces mentions lo hi places
    else
      scan hdl lo hi (fun _ place -> places.Add place |> ignore)
    Some(places |> Seq.toArray |> Array.sort)
  else
    None

/// Finds the places in the code of the given binary that may name one of the
/// given variables, in order, or None if its bytes do not tell.
let tryFindAny hdl (addrs: Addr[]) =
  if Array.isEmpty addrs then
    Some [||]
  elif canTell hdl (Array.min addrs) (Array.max addrs) then
    let mentions = mentionsOf hdl
    let places = HashSet<Addr>()
    for addr in addrs do collectPlaces mentions addr addr places
    Some(places |> Seq.toArray |> Array.sort)
  else
    None
