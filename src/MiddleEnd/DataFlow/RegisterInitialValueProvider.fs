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

namespace B2R2.MiddleEnd.DataFlow

open System.Runtime.CompilerServices
open B2R2
open B2R2.BinIR.LowUIR
open B2R2.FrontEnd
open B2R2.FrontEnd.BinFile
open B2R2.FrontEnd.BinLifter

/// Provides the initial values of registers for a data-flow analysis.
[<RequireQualifiedAccess>]
module RegisterInitialValueProvider =
  type private IntelRegisterInitialValueProvider(hdl: BinHandle) =
    let dsBase = Intel.Register.toRegID Intel.Register.DSBase
    interface IRegisterInitialValueProvider with
      member _.TryGetInitialValue rid =
        if rid = dsBase then
          Some(BitVector.Zero(hdl.RegisterFactory.GetRegType rid))
        else
          None

  type private DefaultRegisterInitialValueProvider() =
    interface IRegisterInitialValueProvider with
      member _.TryGetInitialValue _ = None

  /// Gives the MIPS zero register zero, which it always holds: the lifter
  /// keeps it from being written, so it holds its initial value throughout.
  type private MIPSRegisterInitialValueProvider(hdl: BinHandle) =
    let zero = MIPS.Register.toRegID MIPS.Register.R0
    interface IRegisterInitialValueProvider with
      member _.TryGetInitialValue rid =
        if rid = zero then
          Some(BitVector.Zero(hdl.RegisterFactory.GetRegType rid))
        else
          None

  /// Gives t9 the address of the function on entry, which is where the MIPS
  /// PIC calling convention has a caller put it, and where the function finds
  /// gp from.
  type private MIPSFunctionInitialValueProvider(hdl: BinHandle, entry: Addr) =
    let registers = MIPSRegisterInitialValueProvider hdl
    let t9 = MIPS.Register.toRegID MIPS.Register.R25
    interface IRegisterInitialValueProvider with
      member _.TryGetInitialValue rid =
        if rid = t9 then
          Some(BitVector(entry, hdl.RegisterFactory.GetRegType rid))
        else
          (registers :> IRegisterInitialValueProvider).TryGetInitialValue rid

  /// Gives t12 the address of the function on entry, which is where the Alpha
  /// calling standard has a caller put it, and where the function finds gp
  /// from.
  type private AlphaFunctionInitialValueProvider(hdl: BinHandle, entry: Addr) =
    let t12 = Alpha.Register.toRegID Alpha.Register.R27
    interface IRegisterInitialValueProvider with
      member _.TryGetInitialValue rid =
        if rid = t12 then
          Some(BitVector(entry, hdl.RegisterFactory.GetRegType rid))
        else
          None

  /// Reads the address that the two RISCV instructions at the given address,
  /// auipc and addi, put in gp.
  let private tryReadGPLoad (hdl: BinHandle) addr =
    match hdl.TryReadUInt((addr: Addr), 4), hdl.TryReadUInt(addr + 4UL, 4) with
    | Ok auipc, Ok addi when auipc &&& 0xfffUL = 0x197UL
                             && addi &&& 0xfffffUL = 0x18193UL ->
      let high = int64 (int32 (uint32 auipc &&& 0xfffff000u))
      let low = int64 (int32 (uint32 addi) >>> 20)
      Some(addr + uint64 (high + low))
    | _ ->
      None

  /// Finds the function that the instruction at the given address calls.
  let private tryFindCallee (hdl: BinHandle) addr =
    match hdl.NewLiftingUnit().TryParseInstruction(addr = addr) with
    | Ok ins when ins.IsCall ->
      match ins.DirectBranchTarget() with
      | true, callee -> Some callee
      | _ -> None
    | _ ->
      None

  /// Finds the global pointer of a RISCV binary, which the startup code puts
  /// in gp, as the linker makes the code reach small data through it: the code
  /// at the entry point loads it first, as that of musl does, or calls the
  /// function that does, load_gp in glibc.
  let private tryFindGP (hdl: BinHandle) =
    hdl.File.EntryPoint
    |> Option.bind (fun entry ->
      tryReadGPLoad hdl entry
      |> Option.orElseWith (fun () ->
        tryFindCallee hdl entry |> Option.bind (tryReadGPLoad hdl)))

  /// The global pointer of each RISCV binary, which every function asks for.
  let private globalPointers = ConditionalWeakTable<BinHandle, Lazy<_>>()

  /// Gives the RISCV zero register zero, which it always holds: the lifter
  /// keeps it from being written, so it holds its initial value throughout.
  /// Gives gp the global pointer, which no code but the startup code writes.
  type private RISCVRegisterInitialValueProvider(hdl: BinHandle) =
    let zero = RISCV.Register.toRegID RISCV.Register.X0
    let gp = RISCV.Register.toRegID RISCV.Register.X3
    let pointer = globalPointers.GetValue(hdl, fun h -> lazy tryFindGP h)
    interface IRegisterInitialValueProvider with
      member _.TryGetInitialValue rid =
        let rt = hdl.RegisterFactory.GetRegType rid
        if rid = zero then
          Some(BitVector.Zero rt)
        elif rid = gp then
          pointer.Value |> Option.map (fun addr -> BitVector(addr, rt))
        else
          None

  /// Finds the address that DT_PLTGOT gives, as loaded.
  let private tryFindPLTGOT (hdl: BinHandle) =
    match hdl.File with
    | :? ELFBinFile as elf -> elf.PLTGOTAddress
    | _ -> None

  /// Gives the PA-RISC zero register, GR0, zero, which it always holds: the
  /// lifter puts it onto itself where an instruction writes it, so it holds
  /// its initial value throughout. Gives DP the address that DT_PLTGOT gives,
  /// from which the code reaches its data, as nothing but the startup code
  /// writes DP.
  type private PARISCRegisterInitialValueProvider(hdl: BinHandle) =
    let zero = PARISC.Register.toRegID PARISC.Register.GR0
    let dp = PARISC.Register.toRegID PARISC.Register.GR27
    interface IRegisterInitialValueProvider with
      member _.TryGetInitialValue rid =
        let rt = hdl.RegisterFactory.GetRegType rid
        if rid = zero then
          Some(BitVector.Zero rt)
        elif rid = dp then
          tryFindPLTGOT hdl |> Option.map (fun addr -> BitVector(addr, rt))
        else
          None

  /// Gives GR19 the address that DT_PLTGOT gives on entry to a function, which
  /// is where PIC finds its GOT from. The code may use GR19 for anything else
  /// past there.
  type private PARISCFunctionInitialValueProvider(hdl: BinHandle) =
    let registers = PARISCRegisterInitialValueProvider hdl
    let gotPointer = PARISC.Register.toRegID PARISC.Register.GR19
    interface IRegisterInitialValueProvider with
      member _.TryGetInitialValue rid =
        if rid = gotPointer then
          let rt = hdl.RegisterFactory.GetRegType rid
          tryFindPLTGOT hdl |> Option.map (fun addr -> BitVector(addr, rt))
        else
          (registers :> IRegisterInitialValueProvider).TryGetInitialValue rid

  /// Gives r2 the TOC pointer of 64-bit PowerPC code, which every function of
  /// the binary finds there on entry, as its callers keep it there.
  type private PPC64RegisterInitialValueProvider(toc: Addr) =
    let r2 = PPC.Register.toRegID PPC.Register.R2
    interface IRegisterInitialValueProvider with
      member _.TryGetInitialValue rid =
        if rid = r2 then Some(BitVector(toc, 64<rt>)) else None

  /// Finds the TOC pointer of a 64-bit PowerPC binary, which the ABI puts
  /// 0x8000 bytes past the start of .got, so that a load with a signed offset
  /// of 16 bits reaches 64 KiB of the TOC.
  let private tryFindTOC (hdl: BinHandle) =
    match BinFileOps.tryFindSectionByName hdl.File ".got" with
    | Ok got -> Some(got.Address + 0x8000UL)
    | Error _ -> None

  let private createForPPC (hdl: BinHandle): IRegisterInitialValueProvider =
    match hdl.ISA.WordSize, tryFindTOC hdl with
    | WordSize.Bit64, Some toc -> PPC64RegisterInitialValueProvider(toc)
    | _ -> DefaultRegisterInitialValueProvider()

  /// Creates the architecture-specific provider of initial values for a binary.
  let create (hdl: BinHandle): IRegisterInitialValueProvider =
    match hdl.RegisterFactory.ISA.Arch with
    | Architecture.Intel -> IntelRegisterInitialValueProvider(hdl)
    | Architecture.MIPS -> MIPSRegisterInitialValueProvider(hdl)
    | Architecture.RISCV -> RISCVRegisterInitialValueProvider(hdl)
    | Architecture.PPC -> createForPPC hdl
    | Architecture.PARISC -> PARISCRegisterInitialValueProvider(hdl)
    | _ -> DefaultRegisterInitialValueProvider()

  /// Creates the architecture-specific provider of initial values for the
  /// function at the given entry, which may hold what the binary as a whole
  /// does not tell.
  let createForFunction (hdl: BinHandle) entry: IRegisterInitialValueProvider =
    match hdl.RegisterFactory.ISA.Arch with
    | Architecture.MIPS -> MIPSFunctionInitialValueProvider(hdl, entry)
    | Architecture.Alpha -> AlphaFunctionInitialValueProvider(hdl, entry)
    | Architecture.PARISC -> PARISCFunctionInitialValueProvider(hdl)
    | _ -> create hdl

  /// Returns the initial value of a regular register variable.
  let tryGetInitialVarValue (provider: IRegisterInitialValueProvider) =
    function
    | Regular rid -> provider.TryGetInitialValue rid
    | _ -> None
