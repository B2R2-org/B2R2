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


namespace B2R2.MiddleEnd.ControlFlowAnalysis.Strategies

open System.Runtime.CompilerServices
open B2R2
open B2R2.FrontEnd
open B2R2.FrontEnd.BinFile
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies.FunctionIdentificationCommon

/// Provides whether the call frames that the exception table of an Intel
/// binary tells of cover its code, as GCC and clang emit one for every
/// function of an ELF image, but for a handful of the C runtime and libgcc,
/// while a binary built without unwind tables leaves most of its code bare.
[<RequireQualifiedAccess>]
module internal FrameCoverage =
  /// The most runs of code outside every frame that a binary may hold and
  /// still have its frames cover its code, unless it has more than a hundred
  /// frames for each: the C runtime and libgcc leave up to two in the ELF
  /// images of GCC and clang.
  let [<Literal>] private MaxUncoveredRuns = 4

  /// How many times the size of the code outside every frame the code sections
  /// of a binary have at least if its frames cover its code. However much code
  /// lies outside, it makes a single run if nothing with a frame lies amid it,
  /// as the code of an object built without unwind tables does.
  let [<Literal>] private MinCodePerUncovered = 10UL

  /// Lists the ranges of the given code ranges that no frame covers.
  let private findUncovered (codeRanges: AddrRange[]) (frames: AddrRange[]) =
    [ for code in codeRanges do
        let mutable cur = code.Min
        for f in frames do
          if f.Max >= cur && f.Min <= code.Max then
            if f.Min > cur then yield AddrRange.create cur (f.Min - 1UL)
            else ()
            cur <- max cur (f.Max + 1UL)
          else
            ()
        if cur <= code.Max then yield AddrRange.create cur code.Max else () ]

  /// Counts the bytes of code rather than padding that the given range holds,
  /// those of instructions that are no padding and those that do not parse, up
  /// to where they outnumber the given limit.
  let private countCode hdl (lu: LiftingUnit) limit (range: AddrRange) =
    let rec count size (addr: Addr) =
      if addr > range.Max || size > limit then
        size
      else
        match lu.TryParseInstruction addr with
        | Ok ins when IntelCode.isPadding ins ->
          count size (addr + uint64 ins.Length)
        | Ok ins ->
          match IntelCode.tryFindPaddingEnd hdl lu ins with
          | Some next ->
            count size next
          | None ->
            count (size + uint64 ins.Length) (addr + uint64 ins.Length)
        | Error _ ->
          count (size + 1UL) (addr + 1UL)
    count 0UL range.Min

  /// Tells whether the given range holds code, as countCode counts it, unless
  /// its bytes are all zero.
  let private holdsCode (hdl: BinHandle) lu (range: AddrRange) =
    let isZero (addr: Addr) =
      hdl.TryReadUInt(addr, 1) |> Result.exists ((=) 0UL)
    countCode hdl lu 0UL range > 0UL
    && not (Seq.forall isZero (seq { range.Min .. range.Max }))

  /// Computes whether the frames of the given binary cover its code, as
  /// coversCode tells.
  let private computeCoverage (hdl: BinHandle) =
    let frames =
      BinFileOps.getExceptionFrames hdl.File
      |> Seq.filter (fun f -> f.FunctionStart <= f.FunctionEnd)
      |> Seq.map (fun f -> AddrRange.create f.FunctionStart f.FunctionEnd)
      |> Seq.sortBy (fun r -> r.Min)
      |> Seq.toArray
    if Array.isEmpty frames then
      false
    else
      let lu = hdl.NewLiftingUnit()
      let codeRanges = findCodeRanges hdl.File
      let runs =
        findUncovered codeRanges frames
        |> List.filter (holdsCode hdl lu)
      let codeSize = codeRanges |> Array.sumBy (fun r -> r.Count)
      let limit = codeSize / MinCodePerUncovered
      runs.Length <= max MaxUncoveredRuns (frames.Length / 100)
      && List.sumBy (countCode hdl lu limit) runs <= limit

  /// Whether the frames of each binary cover its code, computed once for each,
  /// as every function of the binary may ask.
  let private coverageByBinary = ConditionalWeakTable<BinHandle, Lazy<bool>>()

  /// Checks if the frames that the exception table of the given binary tells
  /// of cover its code, leaving out only a few runs of it, which hold little
  /// of it.
  let coversCode hdl =
    let coverage =
      coverageByBinary.GetValue(hdl, fun hdl -> lazy (computeCoverage hdl))
    coverage.Value
