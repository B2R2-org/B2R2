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

open B2R2.FrontEnd
open B2R2.FrontEnd.BinLifter

/// Provides the address that a call returns to.
[<RequireQualifiedAccess>]
module ReturnAddress =
  /// Returns the address control comes back to after the given call: right
  /// after it, or past its delay slot, which ran before the callee did, where
  /// it has one, as the call then spans its slot.
  let ofCall (callIns: IInstruction) = callIns.Address + uint64 callIns.Extent

  /// Checks if the given instruction is a call that would return right past the
  /// code that the call frame information covering it describes, if any does. A
  /// compiler lets no code run on from one such range into the next, which
  /// describes another function or a part split off one, so such a call never
  /// returns. A range that ends amid the call tells nothing, as it does not
  /// describe the code there: Chrome has some that cover only the first eight
  /// bytes of a function.
  let leavesFrame (hdl: BinHandle) (ins: IInstruction) =
    match hdl.File with
    | :? BinFile.ELFBinFile as elf when ins.IsCall ->
      match elf.TryFindFDERange ins.Address with
      | Some range -> ofCall ins = range.Max + 1UL
      | None -> false
    | _ ->
      false
