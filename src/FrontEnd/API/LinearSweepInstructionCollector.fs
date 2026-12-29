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

namespace B2R2.FrontEnd

open System.Threading
open B2R2
open B2R2.FrontEnd.BinFile

/// Represents what parses instructions on demand, at any address, with a unit
/// of its own. An instruction right past the last one may lie in an IT block of
/// Thumb that the unit is inside, while one anywhere else lies in none,
/// whatever the last one left behind.
type private OnDemandParser(liftingUnit: LiftingUnit) =
  /// Where the last instruction ends, which no instruction starts at if there
  /// is none or it did not parse.
  let mutable lastEnd = System.UInt64.MaxValue

  /// Parses the instruction at the given address.
  member _.TryParse(addr: Addr) =
    if addr <> lastEnd then liftingUnit.ITState <- 0uy else ()
    let result = liftingUnit.TryParseInstruction(addr = addr)
    match result with
    | Ok ins -> lastEnd <- addr + uint64 ins.Length
    | Error _ -> lastEnd <- System.UInt64.MaxValue
    result

/// Represents a linear sweep instruction collector, which is the most basic
/// instruction collector performing linear sweep disassembly.
type LinearSweepInstructionCollector(hdl: BinHandle, liftingUnit: LiftingUnit) =
  (* On-demand parsing can run on any thread while the sweep is in flight, and a
     LiftingUnit is not thread-safe, so each thread keeps its own instead of
     building one per call. Each reads the encoding the given unit reads, which
     need not be the one BinHandle picks. *)
  let newOnDemandParser () =
    let unit = hdl.NewLiftingUnit()
    unit.IsThumb <- liftingUnit.IsThumb
    unit.ISAMode <- liftingUnit.ISAMode
    OnDemandParser unit

  let onDemandParsers = new ThreadLocal<OnDemandParser>(newOnDemandParser)

  let rec update updateFn (token: CancellationToken) (ptr: BinFilePointer) =
    if ptr.CanReadFileBytes && not token.IsCancellationRequested then
      match liftingUnit.TryParseInstruction(ptr = ptr) with
      | Ok ins ->
        updateFn (ptr.Addr, OnlyOne ins)
        update updateFn token (ptr.Advance ins.Length)
      | Error _ ->
        let shiftAmount = liftingUnit.InstructionAlignment
        update updateFn token (ptr.Advance shiftAmount)
    else
      ()

  new(hdl: BinHandle) =
    LinearSweepInstructionCollector(hdl, hdl.NewLiftingUnit())

  interface IInstructionCollectable with
    member _.Collect(updateFn, token) =
      let ptr = BinFileOps.getDefaultCodePointer liftingUnit.File
      update updateFn token ptr

    member _.ParseInstructionCandidate addr =
      match onDemandParsers.Value.TryParse addr with
      | Ok ins -> Ok(OnlyOne ins)
      | Error _ -> Error ErrorCase.ParsingFailure
