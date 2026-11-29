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

open System.Collections.Generic
open System.Text.RegularExpressions
open B2R2
open B2R2.FrontEnd
open B2R2.FrontEnd.BinFile
open B2R2.FrontEnd.BinLifter
open B2R2.MiddleEnd.ControlFlowAnalysis

[<AutoOpen>]
module private SymbolFunctionIdentification =
  /// Returns the function symbols that the given binary defines.
  let definedFunctionSymbols (file: IBinFile) =
    match file.SymbolTable with
    | Some table ->
      table.Symbols
      |> Seq.filter (fun s -> s.Kind = FunctionSymbol && s.IsDefined)
      |> Seq.toArray
    | None ->
      [||]

  /// Checks if the given function symbol names a part that a compiler split
  /// off a function, such as foo.cold or foo.cold.1, as GCC and Clang name
  /// one.
  let isSplitOffPart (s: BinSymbol) = Regex.IsMatch(s.Name, @"\.cold(\.\d+)?$")

  /// Returns where functions start: where the function symbols and the other
  /// structures of the binary that name functions say, along with its entry
  /// point, except where a part split off a function starts.
  let findEntries (hdl: BinHandle) =
    let file = hdl.File
    let addrs = HashSet(BinFileOps.getFunctionAddresses file)
    file.EntryPoint
    |> Option.iter (fun addr ->
      if file.Format <> FileFormat.RawBinary && addr = 0UL then ()
      else addrs.Add addr |> ignore)
    for s in definedFunctionSymbols file do
      if isSplitOffPart s then addrs.Remove s.Address |> ignore else ()
    Seq.toArray addrs

  /// The most bytes of code that a stretch of a code section may hold outside
  /// every function symbol when the symbols name every function, as code
  /// written by hand may leave a label of its own outside, such as the eight
  /// bytes at L_movmem_2mod4_end in the libgcc of SH4.
  let [<Literal>] MaxCodeOutsideSymbols = 16UL

  /// Returns where the code of the given function symbol starts, which a
  /// symbol of 32-bit ARM states along with its instruction set, setting the
  /// lowest bit for Thumb.
  let codeStartOf (hdl: BinHandle) (s: BinSymbol) =
    if hdl.ISA.IsARM32 then s.Address &&& ~~~1UL else s.Address

  /// Returns the extents of the given function symbols within the given code
  /// section, in order: each runs from where its symbol starts for as many
  /// bytes as the symbol says, or up to the next one if it says none.
  let extentsIn hdl (sec: BinSection) (syms: BinSymbol[]) =
    let secEnd = sec.Address + sec.Size
    let starts =
      syms
      |> Array.map (fun s -> codeStartOf hdl s, Option.defaultValue 0UL s.Size)
      |> Array.filter (fun (addr, _) -> sec.Address <= addr && addr < secEnd)
      |> Array.groupBy fst
      |> Array.map (fun (addr, sized) -> addr, Array.max (Array.map snd sized))
      |> Array.sortBy fst
    starts
    |> Array.mapi (fun i (addr, size) ->
      if size > 0UL then addr, addr + size
      elif i + 1 < starts.Length then addr, fst starts[i + 1]
      else addr, secEnd)

  /// Returns the stretches of the given code section that none of the given
  /// extents, which come in order, covers.
  let findUncovered (sec: BinSection) (extents: (Addr * Addr)[]) =
    let secEnd = sec.Address + sec.Size
    let last, holes =
      extents
      |> Array.fold (fun (cur, holes) (s, e) ->
        let holes = if s > cur then (cur, s) :: holes else holes
        max cur e, holes) (sec.Address, [])
    if last < secEnd then (last, secEnd) :: holes else holes

  /// Checks if the given instruction, of which the given number of bytes lie
  /// in the stretch at hand, pads between functions: a nop, a trap, or zeros.
  let isPadding (hdl: BinHandle) (ins: IInstruction) len =
    ins.IsNop
    || ins.IsInterrupt
    || hdl.ReadBytes(ins.Address, len) |> Array.forall (fun b -> b = 0uy)

  /// Counts the bytes of code from the given address up to the given end,
  /// leaving out what pads between functions. A byte that decodes as nothing
  /// counts as code unless it is zero.
  let rec countCode hdl (lu: LiftingUnit) (addr: Addr) endAddr count =
    if addr >= endAddr then
      count
    else
      match lu.TryParseInstruction addr with
      | Ok ins ->
        let len = min (uint64 ins.Length) (endAddr - addr)
        let count = if isPadding hdl ins (int len) then count else count + len
        countCode hdl lu (addr + len) endAddr count
      | Error _ ->
        let isZero = (hdl: BinHandle).ReadBytes(addr, 1)[0] = 0uy
        let count = if isZero then count else count + 1UL
        countCode hdl lu (addr + 1UL) endAddr count

  /// Checks if the given stretch holds more code than MaxCodeOutsideSymbols.
  let holdsCode hdl lu (start, endAddr) =
    countCode hdl lu start endAddr 0UL > MaxCodeOutsideSymbols

  /// Checks if the function symbols of the given binary cover its code, but
  /// for padding and for a few bytes in a place.
  let coversCode (hdl: BinHandle) (structure: IBinStructure) =
    let syms = definedFunctionSymbols hdl.File
    let lu = hdl.NewLiftingUnit()
    structure.Sections
    |> Seq.filter (fun sec -> sec.Kind = CodeSection)
    |> Seq.collect (fun sec -> extentsIn hdl sec syms |> findUncovered sec)
    |> Seq.exists (holdsCode hdl lu)
    |> not

  /// Checks if the symbol table of the given binary names every function: the
  /// binary is an ELF that keeps its symbol table, and its function symbols
  /// cover its code, but for padding and for a few bytes in a place. They do
  /// not where a tool such as strip -x has removed some of them, which leaves
  /// the symbol table in place. Of the symbols of the formats, only one of an
  /// ELF tells how far its function reaches.
  let namesEveryFunction (hdl: BinHandle) =
    let file = hdl.File
    match file.Structure with
    | Some structure when file.Format = FileFormat.ELFBinary ->
      not (BinFileOps.isStripped file) && coversCode hdl structure
    | _ ->
      false

/// Represents the identification of function entry points from a symbol table
/// that names every function, as that of a binary that is not stripped does.
/// Functions start where its function symbols, the other structures of the
/// binary that name functions, and its entry point say, and nowhere else, so
/// the call frame information, which a stripped binary falls back on, tells
/// nothing more. GCC names each part that it splits off a function, such as
/// foo.cold, a function of its own, yet the part carries on its function and
/// starts none.
type SymbolFunctionIdentification(hdl: BinHandle) =
  /// Checks if the symbol table of the given binary names every function, so
  /// that this identification serves the binary.
  static member NamesEveryFunction(hdl: BinHandle) = namesEveryFunction hdl

  interface IExhaustiveFunctionIdentifiable with
    member _.Identify() = findEntries hdl
