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

  /// Returns where the code that the given address of a symbol or a function
  /// names starts, which 32-bit ARM states along with its instruction set,
  /// setting the lowest bit for Thumb.
  let toCodeStart (hdl: BinHandle) addr =
    if hdl.ISA.IsARM32 then addr &&& ~~~1UL else addr

  /// Checks if the given symbol only marks what kind of bytes follow, as a
  /// mapping symbol of 32-bit ARM, AArch64, or RISC-V does, such as $x.
  let isMappingSymbol (s: BinSymbol) = s.Name.StartsWith "$"

  /// Returns where the given binary names code: where its symbols start, other
  /// than mapping symbols, where its other structures name functions, and
  /// where its import stubs start.
  let collectNames (hdl: BinHandle) =
    let file = hdl.File
    let names = HashSet<Addr>()
    for s in BinFileOps.getSymbols file do
      if s.IsDefined && not (isMappingSymbol s) then
        names.Add(toCodeStart hdl s.Address) |> ignore
      else
        ()
    for addr in BinFileOps.getFunctionAddresses file do
      names.Add(toCodeStart hdl addr) |> ignore
    for entry in BinFileOps.getImports file do
      entry.TrampolineAddress |> Option.iter (names.Add >> ignore)
    names

  /// Checks if the given address lies in a code section, rather than in one
  /// of linkage stubs, such as a PLT, which the linker gives call frame
  /// information of its own.
  let isInCodeSection (structure: IBinStructure) addr =
    match structure.TryFindSectionByAddr addr with
    | Ok sec -> sec.Kind = CodeSection
    | Error _ -> false

  /// Checks if every function that the call frame information of the given
  /// binary knows of starts where the binary names code.
  let namesEveryFrame hdl (structure: IBinStructure) =
    let names = collectNames hdl
    BinFileOps.getExceptionFrames (hdl: BinHandle).File
    |> Seq.forall (fun frame ->
      let addr = toCodeStart hdl frame.FunctionStart
      names.Contains addr || not (isInCodeSection structure addr))

  /// Checks if the given binary names every function: it is a Mach-O image
  /// that lists where its functions start, or an ELF that keeps its symbol
  /// table, and every function that its call frame information knows of
  /// starts where it names code. A tool such as strip -x removes symbols but
  /// leaves the call frame information, which then tells of functions that no
  /// symbol names. A binary without call frame information leaves nothing to
  /// check its symbols against, which then name every function as far as
  /// anything tells. An ELF linker keeps a symbol of every function, local
  /// ones as well, unless a tool strips them, whereas strip keeps the list of
  /// function starts that ld64 writes.
  let namesEveryFunction (hdl: BinHandle) =
    match hdl.File, hdl.File.Structure with
    | :? MachBinFile as mach, _ ->
      mach.ListsFunctionStarts
    | file, Some structure when file.Format = FileFormat.ELFBinary ->
      not (BinFileOps.isStripped file) && namesEveryFrame hdl structure
    | _ ->
      false

/// Represents the identification of function entry points from a symbol table
/// that names every function, as that of a binary that is not stripped does, or
/// from the list of function starts that a Mach-O image keeps even when
/// stripped. Functions start where its function symbols, the other structures
/// of the binary that name functions, and its entry point say, and nowhere
/// else, so the call frame information, which a stripped binary falls back on,
/// adds no function, though it shows whether the symbols name every function.
/// GCC names each part that it splits off a function, such as foo.cold, a
/// function of its own, yet the part carries on its function and starts none.
type SymbolFunctionIdentification(hdl: BinHandle) =
  /// Checks if the symbol table of the given binary names every function, so
  /// that this identification serves the binary.
  static member NamesEveryFunction(hdl: BinHandle) = namesEveryFunction hdl

  interface IExhaustiveFunctionIdentifiable with
    member _.Identify() = findEntries hdl
