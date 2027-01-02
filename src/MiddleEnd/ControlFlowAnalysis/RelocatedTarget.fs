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
open System.Runtime.CompilerServices
open B2R2
open B2R2.FrontEnd
open B2R2.FrontEnd.BinFile
open B2R2.FrontEnd.BinLifter

/// Represents what a direct call or jump reaches whose operand the loader
/// relocates, so that the file holds no target for it. 32-bit x86 code that is
/// built without PIC, or written by hand, has such operands in a shared library
/// or a PIE.
[<Struct; RequireQualifiedAccess>]
type internal RelocatedTarget =
  /// The code at this address of the binary: a function that the binary
  /// defines, or the trampoline of an import.
  | InBinary of addr: Addr
  /// The import of this name, which has no trampoline. The first operand in the
  /// binary that reaches the import stands for it.
  | Import of operand: Addr * name: string
with
  override this.ToString() =
    match this with
    | InBinary addr -> $"{addr:x}"
    | Import(operand, name) -> $"{name} by {operand:x}"

/// Provides what direct calls and jumps reach whose operands the loader
/// relocates.
[<RequireQualifiedAccess>]
module internal RelocatedTarget =
  /// Checks if the loader may relocate the operands of direct calls and jumps
  /// of the given binary.
  let private mayRelocateOperands (hdl: BinHandle) =
    hdl.File.Format = FileFormat.ELFBinary && hdl.ISA.IsX86

  /// Finds the symbol that the loader has the operand at the given address
  /// reach.
  let private tryFindSymbol (hdl: BinHandle) operand =
    if BinFileOps.isRelocationAddr hdl.File operand then
      match BinFileOps.tryResolveRelocationValue hdl.File operand with
      | Ok(BinRelocationValue.Bound name) -> ValueSome name
      | _ -> ValueNone
    else
      ValueNone

  /// Collects what the operands of the given binary reach for the name of each
  /// import, so that every call of an import leads to the same place.
  let private collectImports (hdl: BinHandle) =
    let targets = Dictionary<string, RelocatedTarget>()
    for import in BinFileOps.getImports hdl.File do
      match import.TrampolineAddress with
      | Some addr ->
        targets.TryAdd(import.Name, RelocatedTarget.InBinary addr) |> ignore
      | None ->
        ()
    for reloc in BinFileOps.getRelocations hdl.File |> Seq.sortBy _.Address do
      match tryFindSymbol hdl reloc.Address with
      | ValueSome name ->
        targets.TryAdd(name, RelocatedTarget.Import(reloc.Address, name))
        |> ignore
      | ValueNone ->
        ()
    targets

  /// What the operands of each binary reach by the names of imports, collected
  /// once for each, as every function of the binary may ask.
  let private importsByBinary =
    ConditionalWeakTable<BinHandle, Lazy<Dictionary<string, RelocatedTarget>>>()

  let private findImport hdl name =
    let imports =
      importsByBinary.GetValue(hdl, fun hdl -> lazy (collectImports hdl))
    imports.Value[name]

  /// Checks if the loader relocates the operand of a direct call or jump at the
  /// given address. The bytes that the file holds there have the call or jump
  /// reach its own operand, where no code starts.
  let isOperand hdl addr =
    mayRelocateOperands hdl && (tryFindSymbol hdl addr).IsSome

  /// Finds what the given direct call or jump reaches, if the loader relocates
  /// its operand, which ends the instruction.
  let tryFind (hdl: BinHandle) (ins: IInstruction) =
    if mayRelocateOperands hdl then
      let operand = ins.Address + uint64 ins.Length - 4UL
      match tryFindSymbol hdl operand with
      | ValueSome name ->
        match BinFileOps.tryGetInternalFunctionAddr hdl.File operand with
        | Ok addr -> ValueSome(RelocatedTarget.InBinary addr)
        | Error _ -> ValueSome(findImport hdl name)
      | ValueNone ->
        ValueNone
    else
      ValueNone
