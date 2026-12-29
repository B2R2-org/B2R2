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

/// Blocks are only inserted or replaced until the factory resets. Probe
/// a byte column before reading the full point from a candidate block.
/// Zero marks an empty slot, so a miss needs no deleted-slot handling.
type internal CompactBlockIndex() =
  let mutable tags = Array.zeroCreate<byte> 4
  let mutable blocks = Array.zeroCreate<LowUIRBasicBlock | null> 4
  let mutable count = 0

  let position (point: ProgramPoint) =
    let hash = System.HashCode.Combine(point.Address, point.Position)
    let tag = byte ((hash >>> 24) ||| 1)
    let mask = tags.Length - 1
    let mutable i = hash &&& mask
    while tags[i] <> 0uy
          && (tags[i] <> tag
              || (nonNull blocks[i]).Internals.PPoint <> point) do
      i <- (i + 1) &&& mask
    struct (i, tag)

  let put i tag block =
    tags[i] <- tag
    blocks[i] <- block

  let grow () =
    let old = blocks
    tags <- Array.zeroCreate (2 * old.Length)
    blocks <- Array.zeroCreate tags.Length
    for block in old do
      match block with
      | null ->
        ()
      | b ->
        let struct (i, tag) = position b.Internals.PPoint
        put i tag b

  let insert point (block: LowUIRBasicBlock) replace =
    assert (point = block.Internals.PPoint)
    let struct (i, tag) = position point
    if tags[i] <> 0uy then
      if replace then blocks[i] <- block else ()
      false
    else
      if count = tags.Length * 3 / 4 then
        grow ()
        let struct (slot, t) = position point
        put slot t block
      else
        put i tag block
      count <- count + 1
      true

  member _.Count = count

  member _.Values =
    seq {
      for block in blocks do
        match block with
        | null -> ()
        | b -> yield b
    }

  member _.Item
    with get point =
      let struct (i, _) = position point
      match blocks[i] with
      | null -> raise (KeyNotFoundException())
      | block -> block

  member _.Replace(point, block) = insert point block true |> ignore

  member _.TryAdd(point, block) = insert point block false

  member _.ContainsKey point =
    let struct (i, _) = position point
    tags[i] <> 0uy

  member _.TryGetValue point =
    let struct (i, _) = position point
    match blocks[i] with
    | null -> false, Unchecked.defaultof<_>
    | b -> true, b
