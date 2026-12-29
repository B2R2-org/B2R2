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

/// Provides where the parts lie that a compiler splits off functions, as far as
/// the call frame information tells.
module internal B2R2.FrontEnd.BinFile.ELF.SplitOffParts

open System.Collections.Generic
open B2R2
open B2R2.FrontEnd.BinFile.DWARF

/// Represents how a linker lays out the parts that GCC splits off functions.
type PartLayout =
  /// The linker gathers the parts in the given regions, as GNU ld does.
  | Gathered of regions: AddrRange[]
  /// The linker leaves the parts among the functions, as lld does, each right
  /// before its function where GCC gives every function a section of its own.
  | Scattered
  /// No part tells. The given regions are where parts would lie, if any.
  | Unknown of regions: AddrRange[]

/// Returns where the FDEs begin that come right after another one in the given
/// order, that of .eh_frame, but begin below it, as that of a part does.
let private findBelowPrevious (fdes: FDE[]) =
  fdes
  |> Array.pairwise
  |> Array.filter (fun (previous, fde) -> fde.PCBegin < previous.PCBegin)
  |> Array.map (fun (_, fde) -> fde.PCBegin)
  |> HashSet

/// Counts how many of the given addresses, from the first on, the region of the
/// parts holds, which ends where those that may be of parts, as the given
/// predicate tells, outnumber the others by the most.
let private countInRegion mayBePart (addrs: Addr[]) =
  let mutable lead = 0
  let mutable most = 0
  let mutable count = 0
  for i in 0 .. addrs.Length - 1 do
    lead <- if mayBePart addrs[i] then lead + 1 else lead - 1
    if lead > most then
      most <- lead
      count <- i + 1
    else
      ()
  count

/// Finds the regions where a linker gathers the parts that GCC splits off
/// functions, each from the first to the last FDE in it, given which section
/// holds an address. GCC emits the FDE of a part right after that of its
/// function, and GNU ld lays the parts below all functions of a section, as it
/// places .text.unlikely ahead of .text. The region also holds functions that
/// GCC takes for cold as a whole, any number of which may come first, so all
/// FDEs of the section count.
let private findRegions (fdes: FDE[]) sectionOf =
  let belowPrevious = findBelowPrevious fdes
  fdes
  |> Array.map _.PCBegin
  |> Array.distinct
  |> Array.sort
  |> Array.groupBy sectionOf
  |> Array.choose (fun (_, addrs) ->
    match countInRegion belowPrevious.Contains addrs with
    | 0 -> None
    | count -> Some(AddrRange.create addrs[0] addrs[count - 1]))

/// Checks if any of the given regions holds the given address.
let isInAny (regions: AddrRange[]) addr =
  regions |> Array.exists (fun region -> region.IsIncluding addr)

/// Finds where the FDEs begin that are of parts for sure, in the given order,
/// that of .eh_frame: they start amid the frame of a function, and come right
/// after the FDE of one above in the same section. That of the PLT starts so
/// as well, but the PLT is a section of its own.
let private findSureParts (fdes: FDE[]) sectionOf =
  fdes
  |> Array.pairwise
  |> Array.filter (fun (previous, fde) ->
    fde.StartsMidFrame
    && fde.PCBegin < previous.PCBegin
    && sectionOf fde.PCBegin = sectionOf previous.PCBegin)
  |> Array.map (fun (_, fde) -> fde.PCBegin)

/// Finds how the linker has laid out the parts that GCC splits off functions,
/// given which section holds an address: where most of the parts that are ones
/// for sure lie tells where the others do, whose FDEs start as those of
/// functions do.
let findLayout (exns: ExceptionFrame) sectionOf =
  let fdes = [| for cfi in exns do yield! cfi.FDEs |]
  let regions = findRegions fdes sectionOf
  let gathered, scattered =
    findSureParts fdes sectionOf |> Array.partition (isInAny regions)
  if scattered.Length > gathered.Length then Scattered
  elif gathered.Length > 0 then Gathered regions
  else Unknown regions
