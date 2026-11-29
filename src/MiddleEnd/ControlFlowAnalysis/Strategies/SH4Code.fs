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
open B2R2
open B2R2.BinIR
open B2R2.BinIR.LowUIR
open B2R2.FrontEnd
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.SH4
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.DataFlow

/// Provides what SH4 code tells on its own of where a function starts. The
/// ABI of Linux hands a function its arguments in R4 to R7 and in FR4 to FR11,
/// the address to return to in PR, the stack pointer in R15 and the thread
/// pointer in GBR, along with the modes of FPSCR, and has it save R8 to R14,
/// FR12 to FR15 and PR before it changes any of them, for its caller. Code
/// that reads another register before it writes it, such as T, on which code
/// branches, or changes one that it has to save without having saved it, as a
/// call changes PR, runs on what code above left there and starts no function.
/// A function first sets up its frame, saving registers or taking room on the
/// stack, or lies where no code runs into it: the code above returns or
/// jumps, past its delay slot, or pads with a nop.
module internal SH4Code =
  /// Returns the IDs of the registers from the first up to the last, which
  /// SH4 numbers one after another.
  let private idsFrom (first: Register) (last: Register) =
    [ int first .. int last ] |> List.map RegisterID.create

  /// The most instructions that the reading of where a function may start goes
  /// through.
  let [<Literal>] private MaxLeadLength = 24

  /// The stack pointer.
  let private sp = Register.toRegID Register.R15

  /// Adds the registers that the expression reads to the set.
  let rec private addReads (reads: HashSet<RegisterID>) e =
    match e with
    | Var(RegisterID = rid) ->
      reads.Add rid |> ignore
    | BinOp(Left = e1; Right = e2) | RelOp(Left = e1; Right = e2) ->
      addReads reads e1
      addReads reads e2
    | UnOp(Operand = e) | Cast(Operand = e) | Extract(Operand = e)
    | Load(Addr = e) ->
      addReads reads e
    | Ite(Cond = c; TrueExpr = e1; FalseExpr = e2) ->
      addReads reads c
      addReads reads e1
      addReads reads e2
    | RoundCtrl(Mode = mode; Body = body) ->
      addReads reads mode
      addReads reads body
    | ExprList(Elements = es) ->
      for e in es do addReads reads e
    | _ ->
      ()

  /// Substitutes the definitions of the temporaries of an instruction for
  /// them, given what each holds.
  let rec private resolve (temps: Dictionary<int, Expr>) e =
    match e with
    | TempVar(Index = n) when temps.ContainsKey n -> resolve temps temps[n]
    | _ -> e

  /// Tells whether the number, read as signed in its own width, is negative.
  let private isNegative (n: BitVector) =
    (n.ToUInt64() >>> (int n.Length - 1)) &&& 1UL = 1UL

  /// Tells whether the value moves the stack pointer down by a constant,
  /// taking room on the stack, as ADD of a negative immediate does, or the
  /// push of a register.
  let private allocates temps e =
    match resolve temps e with
    | BinOp(Op = BinOpType.ADD
            Left = Var(RegisterID = rid)
            Right = Num(Value = n)) ->
      rid = sp && isNegative n
    | BinOp(Op = BinOpType.SUB
            Left = Var(RegisterID = rid)
            Right = Num(Value = n)) ->
      rid = sp && not (isNegative n)
    | _ ->
      false

  /// Tells whether the address is one that the stack pointer gives.
  let rec private isOnStack temps e =
    match resolve temps e with
    | Var(RegisterID = rid) ->
      rid = sp
    | BinOp(Op = (BinOpType.ADD | BinOpType.SUB); Left = e1; Right = e2) ->
      isOnStack temps e1 || isOnStack temps e2
    | _ ->
      false

  /// Returns the registers whose bits the expression puts side by side, if it
  /// does nothing else, as a register alone does, or a pair of them, which
  /// FMOV moves when FPSCR says to move pairs, as FR12 and FR13 for DR12.
  let rec private tryJoinedRegs e =
    match e with
    | Var(RegisterID = rid) ->
      Some [ rid ]
    | Cast(Kind = CastKind.ZeroExt; Operand = e)
    | BinOp(Op = BinOpType.SHL; Left = e; Right = Num _) ->
      tryJoinedRegs e
    | BinOp(Op = BinOpType.OR; Left = e1; Right = e2) ->
      match tryJoinedRegs e1, tryJoinedRegs e2 with
      | Some rids1, Some rids2 -> Some(rids1 @ rids2)
      | _ -> None
    | _ ->
      None

  /// Represents what an instruction does with registers: the ones that it
  /// reads before it writes them, the ones that it writes, the ones that it
  /// saves on the stack, and whether it takes room on the stack.
  type private Effect =
    { Reads: HashSet<RegisterID>
      Writes: HashSet<RegisterID>
      Saves: HashSet<RegisterID>
      mutable Allocates: bool }

  /// Notes what the statement does with registers in the effect, given what
  /// the temporaries of the instruction hold so far.
  let private note (eff: Effect) (temps: Dictionary<int, Expr>) stmt =
    let addNew e =
      let reads = HashSet<RegisterID>()
      addReads reads e
      reads.ExceptWith eff.Writes
      eff.Reads.UnionWith reads
    match stmt with
    | Put(Dst = TempVar(Index = n); Src = src) ->
      addNew src
      temps[n] <- src
    | Put(Dst = Var(RegisterID = rid); Src = src) ->
      addNew src
      if rid = sp && allocates temps src then eff.Allocates <- true else ()
      eff.Writes.Add rid |> ignore
    | Store(Addr = addr; Value = v) when isOnStack temps addr ->
      addNew addr
      match tryJoinedRegs v with
      | Some rids -> eff.Saves.UnionWith rids
      | None -> addNew v
    | Store(Addr = addr; Value = v) ->
      addNew addr
      addNew v
    | InterJmp(Target = e) | Jmp(Target = e) ->
      addNew e
    | CJmp(Cond = c; TrueTarget = t; FalseTarget = f)
    | InterCJmp(Cond = c; TrueTarget = t; FalseTarget = f) ->
      addNew c
      addNew t
      addNew f
    | _ ->
      ()

  /// Returns the register that the instruction subtracts from itself with the
  /// borrow, if it does, as GCC does to take the negated T, which reads
  /// nothing of what the register holds, while its IR reads the register.
  let private tryNegatingT (ins: IInstruction) =
    let ins = ins :?> Instruction
    match ins.Opcode, ins.Operands with
    | Opcode.SUBC, TwoOperands(OpReg(Regdir src), OpReg(Regdir dst))
      when src = dst ->
      Some(Register.toRegID dst)
    | _ ->
      None

  /// Returns what the instruction does with registers, as its IR tells, along
  /// with that of its delay slot, which the IR of a delayed branch holds.
  let private effectOf (lu: LiftingUnit) (ins: IInstruction) =
    let eff =
      { Reads = HashSet()
        Writes = HashSet()
        Saves = HashSet()
        Allocates = false }
    let temps = Dictionary<int, Expr>()
    for stmt in lu.LiftInstruction ins do note eff temps stmt done
    match tryNegatingT ins with
    | Some rid -> eff.Reads.Remove rid |> ignore
    | None -> ()
    eff

  /// The registers that hold what a function receives from its caller: its
  /// arguments, the address to return to, the stack pointer, the thread
  /// pointer, and the modes of FPSCR.
  let private received =
    [ idsFrom Register.R4 Register.R7
      idsFrom Register.R15 Register.R15
      idsFrom Register.GBR Register.GBR
      idsFrom Register.PR Register.PR
      idsFrom Register.FPSCR Register.FPSCR
      idsFrom Register.FR4 Register.FR11
      idsFrom Register.DR4 Register.DR10 ]
    |> List.concat
    |> HashSet

  /// The registers that a function saves before it changes them.
  let private preserved =
    [ idsFrom Register.R8 Register.R14
      idsFrom Register.PR Register.PR
      idsFrom Register.FR12 Register.FR15
      idsFrom Register.DR12 Register.DR14 ]
    |> List.concat
    |> HashSet

  /// Tells whether the instruction reads a register that it has not received
  /// and that the code on the way to it has not written, or changes one that
  /// it has to save without having saved it.
  let private isLeftoverUse eff (written: Set<_>) (saved: Set<_>) =
    eff.Reads
    |> Seq.exists (fun r -> not (received.Contains r || written.Contains r))
    || eff.Writes
       |> Seq.exists (fun r -> preserved.Contains r && not (saved.Contains r))

  /// Returns where the code goes past the instruction, given the registers
  /// written so far: nowhere past a call, as the callee may never return, as
  /// error does for a status other than zero, while GCC places a literal pool
  /// right past such a call, which reads as code that reads what it never
  /// wrote; past a branch, to its direct target, and past the instruction,
  /// along with its delay slot, as well if it branches on a condition;
  /// nowhere past an indirect jump or a trap; and to the next one otherwise.
  /// SH4 calls through registers, so the instruction alone tells nothing of
  /// the callee.
  let private successorsOf (ins: IInstruction) written =
    let next = ins.Address + uint64 ins.Extent
    if ins.IsCall then
      []
    elif ins.IsBranch then
      let target =
        match ins.DirectBranchTarget() with
        | true, t -> [ t, written ]
        | false, _ -> []
      if ins.IsCondBranch then (next, written) :: target else target
    elif ins.IsInterrupt then
      []
    else
      [ next, written ]

  /// Tells whether the code from the given start, along any way that it goes
  /// within MaxLeadLength instructions, reads a register that code above left,
  /// or changes one that it has to save without having saved it. Code that
  /// does not decode may do anything, and so may code that exits: a delayed
  /// branch whose slot faults, which no compiler emits, or RTE, which only an
  /// exception handler holds.
  let private readsLeftover (lu: LiftingUnit) (start: Addr) =
    let work = Stack<Addr * Set<RegisterID> * Set<RegisterID>>()
    let visited = HashSet<Addr>()
    let mutable found = false
    work.Push(start, Set.empty, Set.empty)
    while not found && work.Count > 0 && visited.Count < MaxLeadLength do
      let addr, written, saved = work.Pop()
      if visited.Add addr then
        match lu.TryParseInstruction addr with
        | Ok ins when ins.IsExit ->
          found <- true
        | Ok ins ->
          let eff = effectOf lu ins
          let saved = Set.union saved (Set.ofSeq eff.Saves)
          if isLeftoverUse eff written saved then
            found <- true
          else
            let written = Set.union written (Set.ofSeq eff.Writes)
            for next, written in successorsOf ins written do
              work.Push(next, written, saved)
        | Error _ ->
          found <- true
      else
        ()
    found

  /// Tells whether the instruction sets up the frame of a function: it saves
  /// a register that it has to save on the stack, or takes room there.
  let private setsUpFrame lu ins =
    let eff = effectOf lu ins
    eff.Allocates || eff.Saves |> Seq.exists preserved.Contains

  /// Tells whether the code at the address returns right away, as an empty
  /// function does, or as a word of a literal pool may read.
  let returnsAt (lu: LiftingUnit) (addr: Addr) =
    match lu.TryParseInstruction addr with
    | Ok ins -> ins.IsRET
    | Error _ -> false

  /// The registers that hold what a function returns.
  let private returned =
    [ Register.R0; Register.FR0 ] |> List.map Register.toRegID |> HashSet

  /// Tells whether the code at the address returns right away, setting what
  /// it returns in the delay slot of its return, as an accessor does.
  let returnsValueAt (lu: LiftingUnit) (addr: Addr) =
    match lu.TryParseInstruction addr with
    | Ok ins when ins.IsRET ->
      (effectOf lu ins).Writes |> Seq.exists returned.Contains
    | _ ->
      false

  /// Tells whether code that ends with the instruction runs into nothing past
  /// it: it returns or jumps, or pads with a nop.
  let private leaves (ins: IInstruction) =
    ins.IsNop
    || ins.IsExit
    || (ins.IsBranch && not ins.IsCondBranch && not ins.IsCall)

  /// Tells whether the code right above the address runs into nothing past
  /// it: a nop pads up to the address, or an instruction that leaves ends with
  /// its delay slot right there.
  let private hasFlowEndAbove (lu: LiftingUnit) (addr: Addr) =
    let endsAt len =
      len <= addr
      && match lu.TryParseInstruction(addr - len) with
         | Ok ins -> uint64 ins.Extent = len && leaves ins
         | Error _ -> false
    endsAt 2UL || endsAt 4UL

  /// Tells whether the code at the address reads no register that code above
  /// may have left, nor changes one that it has to save before saving it.
  /// Code that starts with a nop pads functions apart rather than starts one.
  let startsCleanly lu (addr: Addr) =
    match (lu: LiftingUnit).TryParseInstruction(addr) with
    | Ok ins when not ins.IsNop -> not (readsLeftover lu addr)
    | _ -> false

  /// Tells whether the code at the address shows a function starting there,
  /// given whether it starts its section: it starts cleanly, and it sets up a
  /// frame first or lies where no code runs into it, as it starts its section
  /// or the code above ends the flow.
  let showsEntry lu isSectionStart (addr: Addr) =
    startsCleanly lu addr
    && (isSectionStart
        || hasFlowEndAbove lu addr
        || match (lu: LiftingUnit).TryParseInstruction(addr) with
           | Ok ins -> setsUpFrame lu ins
           | Error _ -> false)

  /// Tells whether the instruction loads a long word through R0 and moves R0
  /// past it, as FMOV does for each half of a double.
  let private loadsPastR0 (ins: Instruction) =
    match ins.Opcode, ins.Operands with
    | (Opcode.FMOV | Opcode.FMOVS | Opcode.MOVL),
      TwoOperands(OpReg(RegIndirPostInc Register.R0), _) ->
      true
    | _ ->
      false

  /// The most instructions past MOVA that the counting of the long words that
  /// the code loads through R0 goes through.
  let [<Literal>] private MaxLoadLength = 32

  /// R0, which MOVA sets.
  let private r0 = Register.toRegID Register.R0

  /// Tells whether the code runs on past the instruction to the next one with
  /// R0 as it was: a branch on a condition may fall through, to its delay slot
  /// if it has one, while any other branch leaves, as does a trap, and any
  /// other instruction runs on unless it writes R0.
  let private keepsR0 lu (ins: IInstruction) =
    if ins.IsBranch then
      ins.IsCondBranch
    else
      not (ins.IsInterrupt || ins.IsExit)
      && not ((effectOf lu ins).Writes.Contains r0)

  /// Tells whether the delay slot of the given branch, which runs before the
  /// branch leaves, loads a long word through R0.
  let private loadsPastR0InSlot (lu: LiftingUnit) (ins: IInstruction) =
    match lu.TryParseInstruction(ins.Address + uint64 ins.Length) with
    | Ok slot -> loadsPastR0 (slot :?> Instruction)
    | Error _ -> false

  /// Counts the long words that MOVA, the given instruction, takes the address
  /// of: one, or as many as the code past it loads through R0, which it sets,
  /// as a double takes two, on the way that falls through each branch on a
  /// condition, up to where the code changes R0 otherwise or leaves, past the
  /// delay slot of a branch that leaves.
  let private countWordsAtMOVA (lu: LiftingUnit) (ins: Instruction) =
    let rec count n steps (addr: Addr) =
      if steps = MaxLoadLength then
        n
      else
        match lu.TryParseInstruction addr with
        | Ok next when loadsPastR0 (next :?> Instruction) ->
          count (n + 1UL) (steps + 1) (addr + uint64 next.Length)
        | Ok next when keepsR0 lu next ->
          count n (steps + 1) (addr + uint64 next.Length)
        | Ok next when next.IsBranch && loadsPastR0InSlot lu next ->
          n + 1UL
        | _ ->
          n
    max (count 0UL 0 (ins.Address + uint64 ins.Length)) 1UL

  /// Returns where the instruction reads data that the PC gives, along with
  /// the size of the data: a long word or a halfword of a literal pool, which
  /// MOV.L or MOV.W loads, or a table or a pool, whose address MOVA takes, as
  /// long words, to which GCC aligns one.
  let tryReadData lu (ins: Instruction) =
    let longWordAt d = (ins.Address &&& ~~~3UL) + 4UL + uint64 d * 4UL
    match ins.Opcode, ins.Operands with
    | Opcode.MOVL, TwoOperands(OpReg(PCRelDisp(d, _)), _) ->
      Some(longWordAt d, 4UL)
    | Opcode.MOVA, TwoOperands(OpReg(PCRelDisp(d, _)), _) ->
      Some(longWordAt d, 4UL * countWordsAtMOVA lu ins)
    | Opcode.MOVW, TwoOperands(OpReg(PCRelDisp(d, _)), _) ->
      Some(ins.Address + 4UL + uint64 d * 2UL, 2UL)
    | _ ->
      None

  /// Tells whether the code from the address up to the given end branches or
  /// jumps directly to an address from lo up to hi, reading one instruction
  /// after another, as code that the recovery has yet to build may still go
  /// there. It skips a halfword that decodes as none, and the data of the
  /// given reads, by their addresses with their sizes, as a word of a literal
  /// pool, often a negative offset, reads as a branch.
  let jumpsInto lu reads (addr: Addr) codeEnd lo hi =
    let mutable cur = addr
    let mutable found = false
    while not found && cur < codeEnd do
      match (reads: Dictionary<Addr, uint64>).TryGetValue cur with
      | true, size ->
        cur <- cur + size
      | false, _ ->
        match (lu: LiftingUnit).TryParseInstruction(cur) with
        | Ok ins ->
          match ins.DirectBranchTarget() with
          | true, t when not ins.IsCall && lo <= t && t < hi -> found <- true
          | _ -> ()
          cur <- cur + uint64 ins.Length
        | Error _ ->
          cur <- cur + 2UL
    found

  /// Returns the word that the given lifted instruction loads from a literal
  /// pool, where only the loader writes, as MOV.L loads a long word from an
  /// address that the PC gives.
  let tryLoadedLiteral hdl (lifted: LiftedInstruction) =
    lifted.Stmts
    |> Array.tryPick (function
      | Put(Src = Load(Type = 32<rt>; Addr = Num(Value = n))) ->
        LoaderOnlyMemory.tryRead hdl (n.ToUInt64()) 32<rt>
        |> Option.map (fun bv -> bv.ToUInt64())
      | _ ->
        None)
