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

/// Parses the x64 table-based exception data: the RUNTIME_FUNCTION array in
/// `.pdata` (located via the exception data directory) and the UNWIND_INFO it
/// references in `.xdata`. We recover per-function ranges and the personality
/// (exception handler) routine; the compact register-restore unwind codes are
/// intentionally ignored. 32-bit x86 PEs have no such table (they use runtime
/// stack-based SEH), so this yields no frames for them.
module internal B2R2.FrontEnd.BinFile.PE.ExceptionData

open System
open B2R2
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.BinFile.PE.Helper
open B2R2.FrontEnd.BinFile.PE.PEUtils

/// UNWIND_INFO has an exception handler (UNW_FLAG_EHANDLER).
let [<Literal>] private EHandler = 0x1uy

/// UNWIND_INFO has a termination handler (UNW_FLAG_UHANDLER).
let [<Literal>] private UHandler = 0x2uy

/// UNWIND_INFO chains to another RUNTIME_FUNCTION (UNW_FLAG_CHAININFO).
let [<Literal>] private ChainInfo = 0x4uy

/// Low-29-bit mask for the classic (FH3) C++ FuncInfo magic number.
let [<Literal>] private MagicMask = 0x1FFFFFFF

/// FH3 FuncInfo magic numbers (pre-VS2015, VS2015, and VS2017+ variants).
let private fh3Magics = [| 0x19930520; 0x19930521; 0x19930522 |]

/// The invariant reading context shared by the parse helpers: the binary
/// reader, the section headers (for RVA-to-file-offset mapping), and the image
/// base. The section byte span is threaded separately because it is a ref
/// struct and cannot live in a record.
type private Ctx =
  { Reader: IBinReader
    Secs: SectionHeader[]
    BaseAddr: Addr }

/// Returns the file offset the given RVA reads at, or -1 where no section
/// holds bytes for it. Nearly every reader below wants both the answer and
/// the offset, and one scan of the section table gives them both.
let private offsetOf ctx rva =
  if rva > 0 then tryGetRawOffset ctx.Secs rva else -1

/// Returns whether the RVA maps into one of the file's sections.
let private isValidRva ctx rva = offsetOf ctx rva >= 0

/// A per-function exception frame descriptor recovered from `.pdata`/`.xdata`.
type internal FrameInfo =
  { /// Start address of the function (inclusive).
    FuncStart: Addr
    /// End address of the function (exclusive).
    FuncEnd: Addr
    /// Address of the personality (exception/termination handler) routine, if
    /// the UNWIND_INFO declares one.
    Personality: Addr option
    /// Guarded regions and their handlers (populated by later phases).
    Handlers: (Addr * Addr * Addr option) list
    /// Whether the entry chains to another, which is what marks its range as
    /// the carrying on of a function rather than a function of its own.
    IsChained: bool }

/// Resolves the file offset of the handler data area (the ExceptionHandler RVA
/// followed by handler-specific data) for the UNWIND_INFO at the given RVA,
/// following CHAININFO chains up to a small depth bound. Returns None when no
/// handler is present.
let rec private resolveHandlerData ctx (span: ByteSpan) unwindRva depth =
  let off = if depth > 8 then -1 else offsetOf ctx unwindRva
  if off < 0 then
    None
  else
    let flags = span[off] >>> 3
    let codeCount = int span[off + 2]
    let dataOff = off + 4 + ((codeCount + 1) &&& ~~~1) * 2
    if (flags &&& ChainInfo) <> 0uy then
      let chainedUnwind = ctx.Reader.ReadInt32(span, dataOff + 8)
      resolveHandlerData ctx span chainedUnwind (depth + 1)
    elif (flags &&& (EHandler ||| UHandler)) <> 0uy then
      Some dataOff
    else
      None

/// Parses a C scope table (used by __C_specific_handler and the SEH GS handler
/// for `__try`/`__except`/`__finally`) at the given handler-data offset. Each
/// record guards [Begin, End) and, for `__except`, jumps to a target on an
/// exception (`__finally` has a zero target and is cleanup-only). We accept the
/// table only when every guarded region lies within the function, which cleanly
/// rejects the C++ FuncInfo pointer or GS data carried by other personalities.
let private parseScopeTable ctx (span: ByteSpan) off funcBeginRva funcEndRva =
  let count = ctx.Reader.ReadInt32(span, off)
  if count <= 0 || count > 0xFFFF || off + 4 + count * 16 > span.Length then
    []
  else
    let records = ResizeArray<Addr * Addr * Addr option>()
    let mutable valid = true
    let mutable i = 0
    while valid && i < count do
      let e = off + 4 + i * 16
      let blockBegin = ctx.Reader.ReadInt32(span, e)
      let blockEnd = ctx.Reader.ReadInt32(span, e + 4)
      let target = ctx.Reader.ReadInt32(span, e + 12)
      if blockBegin >= funcBeginRva
        && blockEnd <= funcEndRva
        && blockBegin < blockEnd then
        let handler =
          if target = 0 then None else Some(addrFromRVA ctx.BaseAddr target)
        records.Add(addrFromRVA ctx.BaseAddr blockBegin,
                    addrFromRVA ctx.BaseAddr blockEnd - 1UL,
                    handler)
      else
        valid <- false
      i <- i + 1
    if valid then List.ofSeq records else []

/// Returns whether the RVA lies in a section that holds code. A FuncInfo is
/// data the compiler lays beside the unwind information, so what names one in
/// code is something else read as its RVA, such as the frame offset the GS
/// handler's data starts with.
let private isInCode ctx rva =
  match findMappedSectionIndex ctx.Secs rva with
  | -1 ->
    false
  | idx ->
    let chr = ctx.Secs[idx].SectionCharacteristics
    chr.HasFlag SectionCharacteristics.MemExecute

/// Derives the guarded code range [begin, end) of a try block from the
/// IP-to-state map, spanning the IPs whose state lies in [low, high]. Returns
/// None when the map is absent or no IP falls in the range.
let private deriveTryRange ctx (span: ByteSpan) funcEndRva mapRva nIP low high =
  let mapOff = if nIP <= 0 then -1 else offsetOf ctx mapRva
  if mapOff < 0 then
    None
  else
    let mutable beginRva = Int32.MaxValue
    let mutable endRva = 0
    let mutable i = 0
    while i < nIP do
      let e = mapOff + i * 8
      let ip = ctx.Reader.ReadInt32(span, e)
      let state = ctx.Reader.ReadInt32(span, e + 4)
      if state >= low && state <= high then
        let next =
          if i + 1 < nIP then ctx.Reader.ReadInt32(span, mapOff + (i + 1) * 8)
          else funcEndRva
        if ip < beginRva then beginRva <- ip else ()
        if next > endRva then endRva <- next else ()
      else
        ()
      i <- i + 1
    if beginRva = Int32.MaxValue then None else Some(beginRva, endRva)

/// Returns the addresses a try block guards, out of the RVA range the
/// IP-to-state map gave for it. A block the map named no IP of is one whose
/// guarded range is the whole of the function it sits in.
let private toBlockRange ctx funcBeginRva funcEndRva range =
  match range with
  | Some(b, e) ->
    addrFromRVA ctx.BaseAddr b, addrFromRVA ctx.BaseAddr e - 1UL
  | None ->
    let start = addrFromRVA ctx.BaseAddr funcBeginRva
    start, addrFromRVA ctx.BaseAddr funcEndRva - 1UL

/// Reads the catch-handler code addresses (dispOfHandler) of a HandlerType
/// array, one record (20 bytes on x64) per catch clause.
let private readCatchHandlers ctx (span: ByteSpan) handlerArrayRva nCatch =
  let handlers = ResizeArray<Addr option>()
  let arrOff =
    if nCatch > 0 && nCatch <= 0xFFFF then offsetOf ctx handlerArrayRva else -1
  if arrOff >= 0 then
    let mutable k = 0
    while k < nCatch do
      let dispOfHandler = ctx.Reader.ReadInt32(span, arrOff + k * 20 + 12)
      handlers.Add(
        if dispOfHandler = 0 then None
        else Some(addrFromRVA ctx.BaseAddr dispOfHandler))
      k <- k + 1
  else
    ()
  handlers

/// Parses a classic (FH3) C++ FuncInfo, yielding one handler record per catch
/// clause: the try block's guarded range and the catch handler address. Returns
/// [] when the data is not an FH3 FuncInfo (e.g., FH4 or a GS-only handler).
let private parseFuncInfo ctx span funcBeginRva funcEndRva funcInfoRva =
  let fi = offsetOf ctx funcInfoRva
  if fi < 0 then
    []
  else
    let magic = ctx.Reader.ReadInt32(span = span, offset = fi) &&& MagicMask
    if not (Array.contains magic fh3Magics) then
      []
    else
      let nTry = ctx.Reader.ReadInt32(span, fi + 12)
      let dispTryMap = ctx.Reader.ReadInt32(span, fi + 16)
      let nIP = ctx.Reader.ReadInt32(span, fi + 20)
      let dispIP2State = ctx.Reader.ReadInt32(span, fi + 24)
      let tryMapOff =
        if nTry <= 0 || nTry > 0xFFFF then -1 else offsetOf ctx dispTryMap
      if tryMapOff < 0 then
        []
      else
        let records = ResizeArray<Addr * Addr * Addr option>()
        let mutable t = 0
        while t < nTry do
          let tb = tryMapOff + t * 20
          let tryLow = ctx.Reader.ReadInt32(span, tb)
          let tryHigh = ctx.Reader.ReadInt32(span, tb + 4)
          let nCatch = ctx.Reader.ReadInt32(span, tb + 12)
          let dispHandler = ctx.Reader.ReadInt32(span, tb + 16)
          let bStart, bEnd =
            deriveTryRange ctx span funcEndRva dispIP2State nIP tryLow tryHigh
            |> toBlockRange ctx funcBeginRva funcEndRva
          for handler in readCatchHandlers ctx span dispHandler nCatch do
            records.Add(bStart, bEnd, handler)
          t <- t + 1
        List.ofSeq records

/// Reads an FH4 compressed unsigned integer at pos, advancing pos past it. The
/// run of low set bits in the first byte gives the encoded length (1-5 bytes).
let private readUnsigned (span: ByteSpan) (pos: byref<int>) =
  if pos < 0 || pos + 5 > span.Length then
    pos <- span.Length
    0
  elif (int span[pos] &&& 0b1) = 0 then
    let v = int span[pos] >>> 1
    pos <- pos + 1
    v
  elif (int span[pos] &&& 0b11) = 0b01 then
    let v = (int span[pos] ||| (int span[pos + 1] <<< 8)) >>> 2
    pos <- pos + 2
    v
  elif (int span[pos] &&& 0b111) = 0b011 then
    let v =
      (int span[pos]
       ||| (int span[pos + 1] <<< 8)
       ||| (int span[pos + 2] <<< 16)) >>> 3
    pos <- pos + 3
    v
  elif (int span[pos] &&& 0b1111) = 0b0111 then
    let v =
      uint32 span[pos] ||| (uint32 span[pos + 1] <<< 8)
      ||| (uint32 span[pos + 2] <<< 16) ||| (uint32 span[pos + 3] <<< 24)
    pos <- pos + 4
    int (v >>> 4)
  else
    let v =
      uint32 span[pos + 1] ||| (uint32 span[pos + 2] <<< 8)
      ||| (uint32 span[pos + 3] <<< 16) ||| (uint32 span[pos + 4] <<< 24)
    pos <- pos + 5
    int v

/// Computes the guarded RVA range [begin, end) covering states in [low, high]
/// from a decoded IP-to-state map (falls back to the whole function).
let private rangeFromIp2State entries funcBeginRva funcEndRva low high =
  let mutable b = Int32.MaxValue
  let mutable e = 0
  for j in 0 .. (entries: ResizeArray<int * int>).Count - 1 do
    let ip, state = entries[j]
    if state >= low && state <= high then
      let next =
        if j + 1 < entries.Count then fst entries[j + 1] else funcEndRva
      if ip < b then b <- ip else ()
      if next > e then e <- next else ()
    else
      ()
  if b = Int32.MaxValue then funcBeginRva, funcEndRva else b, e

/// Decodes the FH4 IP-to-state map into (IP RVA, state) pairs. IPs are
/// delta-encoded from the function start; states are stored as state + 1.
let private decodeIP2State ctx (span: ByteSpan) funcBeginRva mapRva =
  let entries = ResizeArray<int * int>()
  let offset = offsetOf ctx mapRva
  if offset >= 0 then
    let mutable p = offset
    let count = readUnsigned span &p
    let mutable ip = 0
    let mutable j = 0
    while j < count && j < 0x10000 do
      ip <- ip + readUnsigned span &p
      let state = readUnsigned span &p
      entries.Add(funcBeginRva + ip, state)
      j <- j + 1
  else
    ()
  entries

/// Checks if the span holds the given number of bytes at the given offset.
/// What only looks like FH4 data, such as the GS data of a frame read as the
/// RVA of a FuncInfo, can name records that run past the end of the file.
let private fits (span: ByteSpan) offset size =
  offset >= 0 && offset + size <= span.Length

/// Reads the catch-handler code addresses of an FH4 HandlerMap4 (a compressed
/// count followed by variable-length HandlerType4 records). A record that the
/// file ends inside ends the map.
let private parseHandlerMap4 ctx (span: ByteSpan) handlerArrayRva =
  let handlers = ResizeArray<Addr option>()
  let offset = offsetOf ctx handlerArrayRva
  if offset >= 0 then
    let mutable p = offset
    let count = readUnsigned span &p
    let mutable k = 0
    while k < count && k < 0x10000 && fits span p 1 do
      let header = int span[p]
      p <- p + 1
      if (header &&& 0b1) <> 0 then readUnsigned span &p |> ignore else ()
      if (header &&& 0b10) <> 0 then p <- p + 4 else ()
      if (header &&& 0b100) <> 0 then readUnsigned span &p |> ignore else ()
      if fits span p 4 then
        let disp = ctx.Reader.ReadInt32(span, p)
        p <- p + 4
        handlers.Add(
          if disp = 0 || not (isValidRva ctx disp) then None
          else Some(addrFromRVA ctx.BaseAddr disp))
        let nCont = (header >>> 4) &&& 0b11
        let contIsRva = (header &&& 0b1000) <> 0
        let mutable c = 0
        while c < nCont do
          if contIsRva then p <- p + 4 else readUnsigned span &p |> ignore
          c <- c + 1
        k <- k + 1
      else
        p <- span.Length
  else
    ()
  handlers

/// Parses a compressed (FH4) C++ FuncInfo4, yielding one handler record per
/// catch clause. Returns [] when the data is not a usable FH4 FuncInfo.
let private parseFuncInfo4 ctx span funcBeginRva funcEndRva funcInfoRva =
  let start = offsetOf ctx funcInfoRva
  if not (fits span start 1) then
    []
  else
    let mutable p = start
    let header = (span: ByteSpan)[p] |> int
    p <- p + 1
    if (header &&& 0b10000000) <> 0 || (header &&& 0b10000) = 0 then
      []
    else
      if (header &&& 0b100) <> 0 then readUnsigned span &p |> ignore else ()
      if (header &&& 0b1000) <> 0 then p <- p + 4 else ()
      let tryMapOff =
        if fits span p 8 then offsetOf ctx (ctx.Reader.ReadInt32(span, p))
        else -1
      if tryMapOff < 0 then
        []
      else
        let dispIP2State = ctx.Reader.ReadInt32(span, p + 4)
        let ip2state = decodeIP2State ctx span funcBeginRva dispIP2State
        let records = ResizeArray<Addr * Addr * Addr option>()
        let mutable tp = tryMapOff
        let nTry = readUnsigned span &tp
        let mutable t = 0
        while t < nTry && t < 0x10000 && fits span tp 1 do
          let tryLow = readUnsigned span &tp
          let tryHigh = readUnsigned span &tp
          readUnsigned span &tp |> ignore (* catchHigh, unused *)
          if fits span tp 4 then
            let dispHandler = ctx.Reader.ReadInt32(span, tp)
            tp <- tp + 4
            let b, e =
              rangeFromIp2State ip2state funcBeginRva funcEndRva tryLow tryHigh
            let bStart, bEnd =
              addrFromRVA ctx.BaseAddr b, addrFromRVA ctx.BaseAddr e - 1UL
            for handler in parseHandlerMap4 ctx span dispHandler do
              records.Add(bStart, bEnd, handler)
            t <- t + 1
          else
            tp <- span.Length
        List.ofSeq records

/// Returns whether every handler the records name lies in code, which is
/// where a catch handler has to be. The RVAs read off something that only
/// looks like a FuncInfo land all over the address space instead.
let private handlersInCode ctx records =
  records
  |> List.forall (fun (_, _, handler) ->
    match handler with
    | Some addr -> isInCode ctx (int (addr - ctx.BaseAddr))
    | None -> true)

/// The personality routine and the handlers one entry's unwind information
/// names. A function whose unwind data carries no handler at all has neither.
/// Otherwise the scope table is read first, and where a function has no scopes
/// its handlers are described by a FuncInfo instead, in either of the two
/// layouts the compiler emits, provided what names it points at data and it
/// names handlers in code alone.
let private parseHandlerInfo ctx (span: ByteSpan) unwindRva beginRva endRva =
  match resolveHandlerData ctx span unwindRva 0 with
  | Some dataOff ->
    let p = addrFromRVA ctx.BaseAddr (ctx.Reader.ReadInt32(span, dataOff))
    let scope = parseScopeTable ctx span (dataOff + 4) beginRva endRva
    let fiRva = ctx.Reader.ReadInt32(span, dataOff + 4)
    let h =
      if not (List.isEmpty scope) then
        scope
      elif isInCode ctx fiRva then
        []
      else
        let fh =
          match parseFuncInfo ctx span beginRva endRva fiRva with
          | [] -> parseFuncInfo4 ctx span beginRva endRva fiRva
          | fh3 -> fh3
        if handlersInCode ctx fh then fh else []
    Some p, h
  | None ->
    None, []

/// Returns where the RUNTIME_FUNCTION array sits in the file and how many
/// entries it holds, or none where the file names no such table or names one
/// that lands nowhere. An object file has no optional header to name one in.
let private tryFindFunctionTable ctx (pe: PE) =
  match pe.Header.OptionalHeader with
  | None ->
    None
  | Some hdr ->
    let dir = hdr.Directory DirectoryKind.ExceptionTable
    let offset = if dir.Size = 0 then -1 else offsetOf ctx dir.RVA
    if offset < 0 then
      None
    else
      Some(offset, dir.Size / 12)

/// Returns whether the UNWIND_INFO at the given RVA chains to another one.
/// A range whose entry chains carries a function on from where its previous
/// range left off, and so is the start of nothing.
let private isChainedEntry ctx (span: ByteSpan) unwindRva =
  let off = offsetOf ctx unwindRva
  if off < 0 then
    false
  else
    let flags = span[off] >>> 3
    (flags &&& ChainInfo) <> 0uy

let parse (pe: PE) (bytes: byte[]) =
  let frames = ResizeArray<FrameInfo>()
  let ctx =
    { Reader = pe.BinReader
      Secs = pe.SectionHeaders
      BaseAddr = pe.BaseAddr }
  match tryFindFunctionTable ctx pe with
  | None ->
    frames
  | Some(pdataOff, count) ->
    let span = ReadOnlySpan bytes
    let mutable i = 0
    while i < count do
      let entryOff = pdataOff + i * 12
      let beginRva = ctx.Reader.ReadInt32(span, entryOff)
      if beginRva <> 0 then
        let endRva = ctx.Reader.ReadInt32(span, entryOff + 4)
        let unwindRva = ctx.Reader.ReadInt32(span, entryOff + 8)
        let personality, handlers =
          parseHandlerInfo ctx span unwindRva beginRva endRva
        frames.Add
          { FuncStart = addrFromRVA ctx.BaseAddr beginRva
            FuncEnd = addrFromRVA ctx.BaseAddr endRva
            Personality = personality
            Handlers = handlers
            IsChained = isChainedEntry ctx span unwindRva }
      else
        ()
      i <- i + 1
    frames
