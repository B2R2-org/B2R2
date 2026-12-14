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

namespace B2R2.FrontEnd.TMS320C6000

open B2R2
open B2R2.FrontEnd.BinLifter

/// Represents an instruction for TMS320C6000.
type Instruction
  internal(addr,
           numBytes,
           op,
           opr,
           funit,
           oprSize,
           isParallel,
           lifter: ILiftable) =

  /// Address of this instruction.
  member _.Address with get(): Addr = addr

  /// Length of this instruction in bytes.
  member _.Length with get(): uint32 = numBytes

  /// Opcode.
  member _.Opcode with get(): Opcode = op

  /// Operands.
  member _.Operands with get(): Operands = opr

  /// Functional Units.
  member _.FunctionalUnit with get(): FunctionalUnit = funit

  /// Operation Size.
  member _.OperationSize with get(): RegType = oprSize

  /// Parallel bit. If this is true, this instruction will get executed in
  /// parallel with the previous instruction. Note that this is not exactly the
  /// same as the P bit used in the processor.
  member _.IsParallel with get(): bool = isParallel

  interface IInstruction with

    member _.Address with get() = addr

    member _.Length with get() = numBytes

    member _.Extent with get() = numBytes

    member _.IsBranch =
      match op with
      | _ -> false

    member _.IsModeChanging = false

    member _.IsDirectBranch = Terminator.futureFeature ()

    member _.IsIndirectBranch = Terminator.futureFeature ()

    member _.IsCondBranch = Terminator.futureFeature ()

    member _.IsCJmpOnTrue = Terminator.futureFeature ()

    member _.IsCall = Terminator.futureFeature ()

    member _.IsRET = Terminator.futureFeature ()

    member _.IsPush = Terminator.futureFeature ()

    member _.IsPop = Terminator.futureFeature ()

    member _.IsInterrupt = Terminator.futureFeature ()

    member _.IsExit = Terminator.futureFeature ()

    member _.IsNop = Terminator.futureFeature ()

    member _.IsInlinedAssembly = false

    member this.IsTerminator _ =
      let ins = this :> IInstruction
      ins.IsBranch || ins.IsInterrupt || ins.IsExit

    member _.DirectBranchTarget(_addr: byref<Addr>) =
      Terminator.futureFeature ()

    member _.IndirectTrampolineAddr(_addr: byref<Addr>) =
      Terminator.futureFeature ()

    member _.MemoryDereferences(_: byref<Addr[]>) = Terminator.futureFeature ()

    member _.Immediate(_v: byref<int64>) = Terminator.futureFeature ()

    member _.GetNextInstrAddrs() = Terminator.futureFeature ()

    member _.InterruptNum(_num: byref<int64>) = Terminator.futureFeature ()

    member this.Translate builder = lifter.Lift(this, builder).Stream.ToStmts()

    member this.TranslateToList builder = lifter.Lift(this, builder).Stream

    member this.Disasm builder = lifter.Disasm(this, builder).ToString()

    member this.Disasm() =
      let builder = StringDisasmBuilder(false, null, WordSize.Bit32)
      lifter.Disasm(this, builder).ToString()

    member this.Decompose builder = lifter.Disasm(this, builder).ToAsmWords()

  interface IOperandExpressible with
    member this.OperandExprs() = lifter.Express this

and internal ILiftable =
  abstract Lift: Instruction * ILowUIRBuilder -> ILowUIRBuilder
  abstract Disasm: Instruction * IDisasmBuilder -> IDisasmBuilder
  abstract Express: Instruction -> OperandExpr[]
