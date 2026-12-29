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

open B2R2
open B2R2.FrontEnd
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.M68K

/// Provides what m68k code tells on its own of where a function starts. The
/// ABI of Linux passes every argument on the stack and leaves nothing for a
/// callee in a data or an address register, so code that reads one before it
/// writes it, other than to save it for its caller, runs on what code above
/// left there and starts no function. A function first sets up its frame,
/// saving the registers that it preserves, linking a frame pointer or taking
/// room on the stack, and the code above a function runs into nothing past
/// it: it returns, jumps, traps, or pads with a nop.
module internal M68KCode =
  /// Tells whether the code of the given length right above the address
  /// decodes as one instruction that satisfies the predicate.
  let private decodesAbove (lu: LiftingUnit) (addr: Addr) pred len =
    match lu.TryParseInstruction(addr - len) with
    | Ok ins -> uint64 ins.Length = len && pred (ins :?> Instruction)
    | Error _ -> false

  /// Tells whether an instruction that ends right at the address satisfies
  /// the predicate, at any length that it decodes at, as nothing tells where
  /// the instruction above an address starts.
  let private hasAbove lu (addr: Addr) pred =
    [ 2UL .. 2UL .. 10UL ]
    |> List.exists (fun len -> len <= addr && decodesAbove lu addr pred len)

  /// Tells whether the memory operand adds an index to the PC.
  let private isIndexedOnPC mem =
    match mem with
    | Indexed indexed -> indexed.Base = Some Register.PC && indexed.Index.IsSome
    | _ -> false

  /// Tells whether the instruction jumps through a table right past it, as
  /// GCC dispatches a switch: it jumps to the PC plus an index.
  let private isTableJump (ins: Instruction) =
    match ins.Opcode, ins.Operands with
    | Opcode.JMP, OneOperand(OpMem mem) -> isIndexedOnPC mem
    | _ -> false

  /// Tells whether a function preserves the register for its caller: D2 to D7
  /// and A2 to A6.
  let private isPreserved (reg: Register) =
    (reg >= Register.D2 && reg <= Register.D7)
    || (reg >= Register.A2 && reg <= Register.A6)

  /// Tells whether the instruction saves registers that its function
  /// preserves on the stack.
  let private saves (ins: Instruction) =
    match ins.Opcode, ins.Operands with
    | Opcode.MOVEM, TwoOperands(OpRegList _, OpMem(PreDec Register.A7)) ->
      true
    | Opcode.MOVE, TwoOperands(OpReg reg, OpMem(PreDec Register.A7)) ->
      ins.Size = OperandSize.Long && isPreserved reg
    | _ ->
      false

  /// Returns the registers that address the memory operand.
  let private regsOfMem mem =
    match mem with
    | Direct reg | PostInc reg | PreDec reg | Disp(_, reg) ->
      [ reg ]
    | Indexed indexed ->
      let index = indexed.Index |> Option.map _.Reg |> Option.toList
      Option.toList indexed.Base @ index

  /// Returns the registers that the operand names.
  let rec private regsOf opr =
    match opr with
    | OpReg reg -> [ reg ]
    | OpMem mem -> regsOfMem mem
    | OpRegList regs -> List.ofArray regs
    | OpRegPair(reg1, reg2) | OpMemPair(reg1, reg2) -> [ reg1; reg2 ]
    | OpBitField(f, spec) -> regsOf f @ regsOf spec.Offset @ regsOf spec.Width
    | _ -> []

  /// Tells whether the instruction only writes the register that it names as
  /// where its result goes, rather than reading it as well, as a move does,
  /// or a clear past the first instruction. A clear that comes first counts as
  /// reading its register, as code in the middle of a function clears one
  /// right past a jump much as a function starts to, and a function that does
  /// starts with what it returns, which the code above would leave.
  let private writesOnly (ins: Instruction) isFirst =
    match ins.Opcode with
    | Opcode.MOVE | Opcode.MOVEA | Opcode.MOVEQ | Opcode.LEA -> true
    | Opcode.CLR -> not isFirst
    | _ -> false

  /// Returns the registers that the operand where the result of the
  /// instruction goes reads: those that address it, and the register that it
  /// names unless the instruction only writes it.
  let private readsOfDest ins isFirst opr =
    match opr with
    | OpReg _ when writesOnly ins isFirst -> []
    | _ -> regsOf opr

  /// Returns the registers that the instruction reads, given whether it comes
  /// first.
  let private readsOf (ins: Instruction) isFirst =
    match ins.Operands with
    | NoOperand -> []
    | OneOperand opr -> readsOfDest ins isFirst opr
    | TwoOperands(src, dst) -> regsOf src @ readsOfDest ins isFirst dst
    | ThreeOperands(a, b, c) -> regsOf a @ regsOf b @ regsOf c
    | FourOperands(a, b, c, d) -> regsOf a @ regsOf b @ regsOf c @ regsOf d

  /// Returns the register that the instruction names as where its result goes,
  /// if any.
  let private writesOf (ins: Instruction) =
    match ins.Operands with
    | OneOperand(OpReg reg) -> [ reg ]
    | TwoOperands(_, OpReg reg) -> [ reg ]
    | ThreeOperands(_, _, OpReg reg) -> [ reg ]
    | _ -> []

  /// Returns the registers that the instruction reads and those that it
  /// writes, given whether it comes first, leaving out what it saves for its
  /// caller: the registers that it pushes, or the frame pointer that it links.
  let private effectOf (ins: Instruction) isFirst =
    match ins.Opcode, ins.Operands with
    | _ when saves ins -> [], []
    | Opcode.LINK, TwoOperands(OpReg reg, _) -> [], [ reg ]
    | _ -> readsOf ins isFirst, writesOf ins

  /// Tells whether the register holds what code computes with: a data or an
  /// address register other than the stack pointer.
  let private isGeneral (reg: Register) =
    reg >= Register.D0 && reg <= Register.A6

  /// The most instructions that the reading of where a function may start goes
  /// through.
  let [<Literal>] private MaxLeadLength = 6

  /// Tells whether the code from the address reads a data or an address
  /// register that it has not written, other than to save it, before it
  /// changes the flow, within the given number of instructions. Code that does
  /// not decode may read anything.
  let rec private readsLeftover (lu: LiftingUnit) written addr count =
    if count = 0 then
      false
    else
      match lu.TryParseInstruction(addr: Addr) with
      | Ok ins ->
        let isFirst = count = MaxLeadLength
        let reads, writes = effectOf (ins :?> Instruction) isFirst
        let isLeftover reg = isGeneral reg && not (Set.contains reg written)
        if List.exists isLeftover reads then
          true
        elif ins.IsBranch || ins.IsInterrupt || ins.IsExit then
          false
        else
          let written = Set.union written (Set.ofList writes)
          readsLeftover lu written (addr + uint64 ins.Length) (count - 1)
      | Error _ ->
        true

  /// Tells whether the instruction takes room on the stack: it moves the stack
  /// pointer down by a constant.
  let private allocates (ins: Instruction) =
    let sp = Register.A7
    match ins.Opcode, ins.Operands with
    | Opcode.LEA, TwoOperands(OpMem(Disp(disp, src)), OpReg dst) ->
      src = sp && dst = sp && disp < 0s
    | (Opcode.SUBQ | Opcode.SUBA), TwoOperands(OpImm _, OpReg dst) ->
      dst = sp
    | _ ->
      false

  /// Tells whether the instruction sets up the frame of a function: it saves
  /// registers that the function preserves, links a frame pointer, or takes
  /// room on the stack.
  let private setsUpFrame (ins: Instruction) =
    ins.Opcode = Opcode.LINK || saves ins || allocates ins

  /// Tells whether code that ends with the instruction runs into nothing past
  /// it: it returns, jumps, traps, or pads with a nop.
  let private endsFlow (ins: Instruction) =
    let i = ins :> IInstruction
    i.IsRET || i.IsExit || i.IsNop
    || ins.Opcode = Opcode.BRA || ins.Opcode = Opcode.JMP

  /// Tells whether the code at the address shows a function starting there,
  /// given whether it starts its section: no table that a jump right above
  /// goes through starts there, as GCC lays out a switch, it reads no
  /// register that code above may have left, and it sets up a frame first or
  /// lies where no code runs into it.
  let showsEntry (lu: LiftingUnit) isSectionStart (addr: Addr) =
    match lu.TryParseInstruction(addr) with
    | Ok ins ->
      not (hasAbove lu addr isTableJump)
      && not (readsLeftover lu Set.empty addr MaxLeadLength)
      && (setsUpFrame (ins :?> Instruction)
          || isSectionStart
          || hasAbove lu addr endsFlow)
    | Error _ ->
      false

  /// Tells whether the indexed operand adds no more than a displacement to the
  /// PC, as one of the full extension format may.
  let private isPlainPCDisp (indexed: IndexedMem) =
    indexed.Base = Some Register.PC
    && indexed.Index.IsNone
    && indexed.OuterDisp.IsNone

  /// Returns the address that the memory operand of the instruction names as a
  /// displacement from the PC, if it does.
  let private tryPCRelative (ins: Instruction) mem =
    match mem with
    | Disp(disp, Register.PC) ->
      Some(ins.TargetOf(int32 disp))
    | Indexed indexed when isPlainPCDisp indexed ->
      Some(ins.TargetOf(indexed.BaseDisp))
    | _ ->
      None

  /// Returns the address that the operand of a LEA or a PEA names, which it
  /// takes as it is rather than reads: one that the PC gives, or, given that
  /// the binary stays where it is linked, one that it names absolutely.
  let private tryEffectiveAddress isFixedBase (ins: Instruction) opr =
    match opr with
    | OpMem mem -> tryPCRelative ins mem
    | OpAddr addr when isFixedBase -> Some addr
    | _ -> None

  /// Returns the address that the instruction takes as a constant, if any: the
  /// effective address that a LEA or a PEA computes, or, given that the binary
  /// stays where it is linked, a long immediate that it moves or compares, as
  /// code does that stores or passes a function pointer. Code that the loader
  /// may place anywhere holds no address as an immediate.
  let tryTakenAddress isFixedBase (ins: Instruction) =
    match ins.Opcode, ins.Operands with
    | Opcode.PEA, OneOperand opr | Opcode.LEA, TwoOperands(opr, _) ->
      tryEffectiveAddress isFixedBase ins opr
    | Opcode.MOVEQ, _ ->
      None
    | _, TwoOperands(OpImm imm, _) when isFixedBase ->
      if ins.Size = OperandSize.Long then Some(uint64 (uint32 imm)) else None
    | _ ->
      None

  /// Tells whether the operand reads an argument that the caller pushed, right
  /// above the return address.
  let private isArgument opr =
    match opr with
    | OpMem(Disp(disp, Register.A7)) -> disp >= 4s && disp <= 16s
    | _ -> false

  /// Tells whether the instruction reads an argument of its function. A LEA or
  /// a PEA takes the address of its operand and reads nothing, as `lea
  /// (16,sp),sp` does, which pops what code pushed for a call that returns.
  let private readsArgument (ins: Instruction) =
    match ins.Opcode, ins.Operands with
    | (Opcode.LEA | Opcode.PEA), _ -> false
    | _, OneOperand a -> isArgument a
    | _, TwoOperands(a, b) -> isArgument a || isArgument b
    | _ -> false

  /// Tells whether the instruction starts a function on its own, where code
  /// right above may run on into a label there: it sets up a frame or reads
  /// an argument.
  let private startsOnItsOwn ins = setsUpFrame ins || readsArgument ins

  /// Tells whether a function starts at the address, right below the given
  /// instruction with which a recovered function ends, or a nop that pads it.
  /// A return, a trap or a nop ends the code above, while a jump may jump over
  /// a label of its own, so the code past a jump has to start a function on
  /// its own. The code past a call or a table jump starts nothing, as the call
  /// may return and the table lies right past its jump.
  let startsPastCode (lu: LiftingUnit) (above: Instruction) (addr: Addr) =
    match lu.TryParseInstruction(addr) with
    | Ok ins ->
      let i = above :> IInstruction
      if isTableJump above then false
      elif i.IsRET || i.IsExit || i.IsNop then true
      elif endsFlow above then startsOnItsOwn (ins :?> Instruction)
      else false
    | Error _ ->
      false

  /// The most instructions that the reading of whether code frees stack that
  /// it has not taken goes through.
  let [<Literal>] private MaxFreeingLength = 8

  /// Returns how far pushing or popping an operand of the given size moves the
  /// stack pointer, if the size tells, as m68k keeps the pointer even.
  let private trySlotSize (size: OperandSize) =
    match size with
    | OperandSize.Byte | OperandSize.Word -> Some 2L
    | OperandSize.Long -> Some 4L
    | _ -> None

  /// Tells whether the operand pushes onto the stack or pops off it.
  let private isStackSlot opr =
    match opr with
    | OpMem(PreDec Register.A7) | OpMem(PostInc Register.A7) -> true
    | _ -> false

  /// Returns how far the operand moves the stack pointer up, given the size
  /// of a slot: down by a slot where it pushes, and up where it pops.
  let private moveOf slot opr =
    match opr with
    | OpMem(PreDec Register.A7) -> -slot
    | OpMem(PostInc Register.A7) -> slot
    | _ -> 0L

  /// Returns how far the instruction moves the stack pointer up by pushing or
  /// popping its operands, if it tells: it writes the stack pointer no other
  /// way, and the size of what it pushes or pops is known.
  let private tryMoveByOperands (ins: Instruction) =
    match ins.Operands, trySlotSize ins.Size with
    | TwoOperands(_, OpReg Register.A7), _ ->
      None
    | OneOperand opr, Some slot ->
      Some(moveOf slot opr)
    | TwoOperands(src, dst), Some slot ->
      Some(moveOf slot src + moveOf slot dst)
    | OneOperand opr, None when isStackSlot opr ->
      None
    | TwoOperands(src, dst), None when isStackSlot src || isStackSlot dst ->
      None
    | _ ->
      Some 0L

  /// Returns how far the instruction moves the stack pointer up, down being
  /// negative, if the instruction alone tells: it takes room or frees it by a
  /// constant, links a frame, saves or restores registers, or pushes or pops
  /// its operands.
  let private tryStackMove (ins: Instruction) =
    let sp = Register.A7
    let slot = trySlotSize ins.Size
    match ins.Opcode, ins.Operands with
    | (Opcode.ADDQ | Opcode.ADDA), TwoOperands(OpImm n, OpReg r) when r = sp ->
      Some n
    | (Opcode.SUBQ | Opcode.SUBA), TwoOperands(OpImm n, OpReg r) when r = sp ->
      Some -n
    | Opcode.LEA, TwoOperands(OpMem(Disp(d, r)), OpReg dst) when r = sp ->
      if dst = sp then Some(int64 d) else Some 0L
    | Opcode.PEA, _ ->
      Some -4L
    | Opcode.LINK, TwoOperands(_, OpImm d) ->
      Some(d - 4L)
    | Opcode.UNLK, _ ->
      None
    | Opcode.MOVEM, TwoOperands(OpRegList regs, OpMem(PreDec r)) when r = sp ->
      slot |> Option.map (fun s -> -s * int64 regs.Length)
    | Opcode.MOVEM, TwoOperands(OpMem(PostInc r), OpRegList regs) when r = sp ->
      slot |> Option.map (fun s -> s * int64 regs.Length)
    | _ ->
      tryMoveByOperands ins

  /// Tells whether the code from the address frees stack that it has not
  /// taken before it branches, within the given number of instructions, given
  /// how far it has moved the stack pointer up so far: it moves the pointer up
  /// past where it was. A call leaves the stack pointer as it finds it, as the
  /// caller pops what it pushes, while code that moves the pointer in a way
  /// that the instruction alone does not tell, or that does not decode, frees
  /// nothing as far as it shows.
  let rec private freesUntaken (lu: LiftingUnit) addr moved count =
    if count = 0 then
      false
    else
      match lu.TryParseInstruction(addr: Addr) with
      | Ok ins when ins.IsCall ->
        freesUntaken lu (addr + uint64 ins.Length) moved (count - 1)
      | Ok ins when ins.IsBranch || ins.IsInterrupt || ins.IsExit ->
        false
      | Ok ins ->
        match tryStackMove (ins :?> Instruction) with
        | Some move when moved + move > 0L ->
          true
        | Some move ->
          freesUntaken lu (addr + uint64 ins.Length) (moved + move) (count - 1)
        | None ->
          false
      | Error _ ->
        false

  /// Tells whether the code at the address would show a function starting
  /// there, were the code right above it to end the flow, as a call does that
  /// never returns: it starts a function on its own, as the code past a jump
  /// has to, and frees no stack that it has not taken, as code past a call
  /// that returns does to pop the arguments of the call, which no function
  /// does before it returns.
  let showsEntryPastFlowEnd (lu: LiftingUnit) (addr: Addr) =
    match lu.TryParseInstruction(addr) with
    | Ok ins ->
      startsOnItsOwn (ins :?> Instruction)
      && not (freesUntaken lu addr 0L MaxFreeingLength)
    | Error _ ->
      false

  /// Tells whether the code from the address up to the given end jumps or
  /// branches to an address from lo up to hi, reading one instruction after
  /// another and skipping a halfword that decodes as none, as code that the
  /// recovery has yet to build may still go there.
  let jumpsInto (lu: LiftingUnit) (addr: Addr) codeEnd lo hi =
    let mutable cur = addr
    let mutable found = false
    while not found && cur < codeEnd do
      match lu.TryParseInstruction(cur) with
      | Ok ins ->
        match ins.DirectBranchTarget() with
        | true, t when not ins.IsCall && lo <= t && t <= hi -> found <- true
        | _ -> ()
        cur <- cur + uint64 ins.Length
      | Error _ ->
        cur <- cur + 2UL
    found
