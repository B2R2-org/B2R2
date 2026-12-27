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
open B2R2.MiddleEnd.ControlFlowGraph

/// Represents where the code of a function reads data, as the given function
/// adds what a block reads to a set. This goes through each block once: gap
/// analysis asks for it at every gap of a function, which may have thousands
/// of them, while the code of a gap adds but a few blocks.
type internal DataReads(addReads: HashSet<Addr> -> LowUIRBasicBlock -> unit) =
  let addrs = HashSet<Addr>()

  let newBlocks = List<LowUIRBasicBlock>()

  /// Gets the addresses that the blocks read which this has taken in.
  member _.Addresses
    with get() =
      for bbl in newBlocks do addReads addrs bbl
      newBlocks.Clear()
      addrs

  /// Takes in a block that the CFG has taken in.
  member _.Add(bbl: LowUIRBasicBlock) = newBlocks.Add bbl

  /// Drops a block that the CFG drops, unless something has asked for what it
  /// reads since the CFG took it in: such a block goes only as a scan cuts it,
  /// and its parts read the same.
  member _.Remove(bbl: LowUIRBasicBlock) = newBlocks.Remove bbl |> ignore
