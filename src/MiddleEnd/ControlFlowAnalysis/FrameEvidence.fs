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

/// Provides what the call frame information of a binary tells against a
/// function that code seems to show.
module internal B2R2.MiddleEnd.ControlFlowAnalysis.FrameEvidence

open B2R2.FrontEnd
open B2R2.FrontEnd.BinFile

/// Finds the range of the frame of an ELF image that covers the given address
/// but starts elsewhere, as that of a function does where the address lies amid
/// the function. A frame may end amid a function that it does not describe,
/// though, as lld puts a function in place of the last jump of a jump table
/// that clang lays out for control-flow integrity, but leaves the frame of the
/// table as it was. The exception index of 32-bit ARM code tells nothing, as it
/// holds no end of a function, so that a function without an entry seems to lie
/// amid the one before it.
let tryFindFrameAround (hdl: BinHandle) addr =
  match hdl.File with
  | :? ELFBinFile as elf when not hdl.ISA.IsARM32 ->
    elf.TryFindFDERange addr |> Option.filter (fun range -> range.Min <> addr)
  | _ ->
    None

/// Checks if the call frame information of an ELF image tells that the code at
/// the given address, past where the given function starts, is that of another
/// function, or of a part split off another one, as lld leaves such parts right
/// before their functions, and thus right past other ones: a frame covers it
/// that starts past where the function does. A frame that starts before the
/// function tells nothing, as tryFindFrameAround tells why, and neither does
/// the exception index of 32-bit ARM code.
let isInLaterFrame (hdl: BinHandle) fnAddr addr =
  match hdl.File with
  | :? ELFBinFile as elf when not hdl.ISA.IsARM32 ->
    elf.TryFindFDERange addr
    |> Option.exists (fun range -> range.Min > fnAddr)
  | _ ->
    false

/// Checks if the given address lies in a part that a compiler split off the
/// function at the given entry, as the call frame information of an ELF image
/// tells: in the frame that comes where that of such a part does, or in one
/// that starts amid the frame of a function, other than that of the function
/// itself.
let isInPart (elf: ELFBinFile) fnAddr addr =
  elf.IsWithinSplitOffPart(fnAddr, addr)
  || (elf.IsWithinFragment addr
      && elf.TryFindFDERange addr <> elf.TryFindFDERange fnAddr)

/// Finds where the code of a part that a compiler split off the function at
/// the given entry has to end, given an address in the part or past its end,
/// if the part lies below the function: where the next frame starts, as each
/// part has a frame of its own. A part may end without a jump or a return,
/// where the compiler finds its code unreachable. This reads no end of a frame,
/// which a linker may leave wrong, as tryFindFrameAround tells.
let tryFindPartLimit (hdl: BinHandle) fnAddr addr =
  match hdl.File with
  | :? ELFBinFile as elf when addr < fnAddr && not hdl.ISA.IsARM32 ->
    match elf.TryFindFDEStartsAround addr with
    | Some(struct (start, next)) when isInPart elf fnAddr start -> Some next
    | _ -> None
  | _ ->
    None
