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

namespace B2R2.FrontEnd.SH4

open B2R2
open B2R2.FrontEnd.BinLifter

/// Represents an instruction for SH4.
type Instruction internal(addr, numBytes, op, opr, lifter: ILiftable) =

  let mutable delaySlot: Instruction option = None

  let mutable undecodableSlot = false

  (* The delayed branches, which run the instruction after them before they
     transfer control. *)
  let isDelayedBranch () =
    match op with
    | Opcode.BFS | Opcode.BTS | Opcode.BRA | Opcode.BRAF | Opcode.BSR
    | Opcode.BSRF | Opcode.JMP | Opcode.JSR | Opcode.RTS | Opcode.RTE -> true
    | _ -> false

  (* Whether this writes SR, as LDC Rm, SR and LDC.L @Rm+, SR do. *)
  let writesSR () =
    match opr with
    | TwoOperands(_, OpReg(Regdir Register.SR)) -> true
    | _ -> false

  (* Whether this reads memory at an address taken from the PC. *)
  let readsPCRelative () =
    match opr with
    | TwoOperands(OpReg(PCRelDisp _), _) -> true
    | _ -> false

  (* The instructions that may not sit in a delay slot, which the processor
     meets with a slot illegal instruction exception: those that change the
     PC, and the PC-relative MOV and MOVA. *)
  let isSlotIllegal () =
    match op with
    | Opcode.BF | Opcode.BT | Opcode.TRAPA | Opcode.MOVA -> true
    | Opcode.LDC | Opcode.LDCL -> writesSR ()
    | Opcode.MOVW | Opcode.MOVL -> readsPCRelative ()
    | _ -> isDelayedBranch ()

  (* A delay slot that holds what may not sit there, or bytes that hold no
     instruction, raises a slot illegal instruction exception. *)
  let faultsInSlot () =
    match delaySlot with
    | Some slot -> slot.IsSlotIllegal
    | None -> undecodableSlot

  (* A delayed branch whose slot faults goes nowhere, as RTE goes back to
     what an exception interrupted. *)
  let isExit () = faultsInSlot () || op = Opcode.RTE

  let isBranch () =
    match op with
    | Opcode.BF | Opcode.BT -> true
    | _ -> isDelayedBranch () && not (isExit ())

  let isCondBranch () =
    match op with
    | Opcode.BF | Opcode.BT | Opcode.BFS | Opcode.BTS -> isBranch ()
    | _ -> false

  let isCall () =
    match op with
    | Opcode.BSR | Opcode.BSRF | Opcode.JSR -> isBranch ()
    | _ -> false

  (* The width of the displacement a branch holds, which SH4 scales by two
     and measures from four past the branch. *)
  let tryGetDispWidth () =
    match op with
    | Opcode.BF | Opcode.BT | Opcode.BFS | Opcode.BTS -> ValueSome 8
    | Opcode.BRA | Opcode.BSR -> ValueSome 12
    | _ -> ValueNone

  let signExtend width v =
    let signBit = 1 <<< (width - 1)
    (v &&& (signBit - 1)) - (v &&& signBit)

  let tryGetTarget () =
    match tryGetDispWidth (), opr with
    | ValueSome width, OneOperand(OpReg(PCRelative disp)) when isBranch () ->
      let scaled = uint32 (signExtend width disp * 2)
      ValueSome(uint64 (uint32 addr + 4u + scaled))
    | _ ->
      ValueNone

  (* MOV, ADD, and CMP/EQ sign-extend their eight-bit immediate, which the
     logical instructions and TRAPA take as it is. *)
  let tryImmediate () =
    match op, opr with
    | (Opcode.MOV | Opcode.ADD | Opcode.CMPEQ),
      TwoOperands(OpReg(Imm c), _) -> Some(int64 (signExtend 8 c))
    | _, OneOperand(OpReg(Imm c))
    | _, TwoOperands(OpReg(Imm c), _) -> Some(int64 c)
    | _ -> None

  (* A delayed branch goes on past its delay slot, which it runs on that way
     too. *)
  let fallThrough () =
    if isDelayedBranch () then addr + 4UL else addr + uint64 numBytes

  /// Address of this instruction.
  member _.Address with get(): Addr = addr

  /// Length of this instruction in bytes.
  member _.Length with get(): uint32 = numBytes

  //// Opcode.
  member _.Opcode with get(): Opcode = op

  //// Operands.
  member _.Operands with get(): Operands = opr

  /// Whether this is a delayed branch, which runs the instruction after it,
  /// in its delay slot, before it transfers control.
  member _.HasDelaySlot with get(): bool = isDelayedBranch ()

  /// Whether this may not sit in a delay slot: the processor raises a slot
  /// illegal instruction exception where it does.
  member _.IsSlotIllegal with get(): bool = isSlotIllegal ()

  /// <summary>
  /// The instruction in the delay slot of this branch, which the branch runs
  /// after reading what decides it and before making it, and so lifts as
  /// part of itself. None where the branch has no delay slot, or where the
  /// bytes after it were not given or hold no instruction (see
  /// HasUndecodableSlot); a branch whose bytes end before its slot still
  /// disassembles, but is not lifted (see MissingDelaySlotException). Only the
  /// parser sets it, on the instruction it has just read.
  /// </summary>
  member _.DelaySlot
    with get(): Instruction option = delaySlot
     and internal set v = delaySlot <- v

  /// Whether the bytes right after this delayed branch, where its delay slot
  /// is, hold no instruction, which the processor meets there with a slot
  /// illegal instruction exception. Only the parser sets it.
  member _.HasUndecodableSlot
    with get(): bool = undecodableSlot
     and internal set v = undecodableSlot <- v

  /// Whether the delay slot of this branch raises a slot illegal instruction
  /// exception, so that neither the branch nor its slot runs.
  member internal _.FaultsInSlot with get(): bool = faultsInSlot ()

  /// Lifts this instruction into the statements the builder holds.
  member internal this.LiftInto(builder: LowUIRBuilder) =
    lifter.Lift(this, builder) |> ignore

  member private this.AddBranchTargetIfExist addrs =
    match (this :> IInstruction).DirectBranchTarget() with
    | false, _ -> addrs
    | true, target -> Array.append addrs [| target |]

  interface IInstruction with
    member _.Address with get() = addr
    member _.Length with get() = numBytes

    (* Bytes that hold no instruction take up the slot all the same, a
       halfword as every SH4 instruction does. *)
    member _.Extent with get() =
      match delaySlot with
      | Some slot -> numBytes + slot.Length
      | None when undecodableSlot -> numBytes + 2u
      | None -> numBytes

    member _.IsBranch = isBranch ()
    member _.IsModeChanging = false
    member _.IsDirectBranch = tryGetTarget () |> ValueOption.isSome

    member _.IsIndirectBranch =
      isBranch () && (tryGetTarget () |> ValueOption.isNone)

    member _.IsCondBranch = isCondBranch ()

    (* The lifter puts the target of every conditional branch on the side
       that its condition holds, BF testing T clear as BT tests it set. *)
    member _.IsCJmpOnTrue = isCondBranch ()

    member _.IsCall = isCall ()
    member _.IsRET = op = Opcode.RTS && isBranch ()
    member _.IsPush = false
    member _.IsPop = false
    member _.IsInterrupt = op = Opcode.TRAPA
    member _.IsExit = isExit ()
    member _.IsNop = op = Opcode.NOP
    member _.IsInlinedAssembly = false
    (* A delayed branch carries its delay slot, so it ends the block itself,
       and the instruction after it ends nothing. *)
    member _.IsTerminator _ =
      match op with
      | Opcode.BF | Opcode.BT | Opcode.TRAPA -> true
      | _ -> isDelayedBranch ()

    member _.DirectBranchTarget(target: byref<Addr>) =
      match tryGetTarget () with
      | ValueSome t ->
        target <- t
        true
      | ValueNone ->
        false

    (* BRAF, BSRF, JMP, JSR, and RTS go where registers say, never through
       memory. *)
    member _.IndirectTrampolineAddr(_addr: byref<Addr>) = false

    member _.MemoryDereferences _ = Terminator.futureFeature ()

    (* The immediate of an instruction, which no branch has: a branch holds a
       displacement. *)
    member _.Immediate(v: byref<int64>) =
      let imm = if isBranch () then None else tryImmediate ()
      match imm with
      | Some c ->
        v <- c
        true
      | None ->
        false

    member this.GetNextInstrAddrs() =
      let fallThrough = [| fallThrough () |]
      if isCall () || isCondBranch () then
        this.AddBranchTargetIfExist fallThrough
      elif isBranch () || isExit () then
        this.AddBranchTargetIfExist [||]
      else
        fallThrough

    member _.InterruptNum _ = Terminator.futureFeature ()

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
