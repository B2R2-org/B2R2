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
open B2R2.ABI
open B2R2.BinIR
open B2R2.BinIR.LowUIR
open B2R2.Collections
open B2R2.FrontEnd
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.Intel
open B2R2.MiddleEnd.ControlFlowGraph

/// Provides what the function identification and the CFG recovery of Intel
/// code read off the code itself: whether the code at an address may start a
/// function, what pads code, which code addresses instructions take, which
/// jumps go through pointers to functions, and which functions fail fast.
[<RequireQualifiedAccess>]
module internal IntelCode =
  /// The most instructions that the check of a start goes through.
  let [<Literal>] private MaxLeadLength = 16

  /// Tells whether the instruction pads code: int3, which MSVC pads with, or
  /// a nop of any form.
  let isPadding (ins: IInstruction) =
    ins.IsNop || (ins :?> Instruction).Opcode = Opcode.INT3

  /// Returns where the ud2 at the address ends, if it follows the given
  /// instruction, an int3, as Chrome crashes on purpose with int3 and then
  /// ud2, which no code runs on into, as nothing runs on past int3.
  let tryFindCrashEnd (lu: LiftingUnit) (above: IInstruction) (addr: Addr) =
    if (above :?> Instruction).Opcode <> Opcode.INT3 then
      None
    else
      match lu.TryParseInstruction addr with
      | Ok ins when (ins :?> Instruction).Opcode = Opcode.UD2 ->
        Some(addr + uint64 ins.Length)
      | _ ->
        None

  /// Tells whether the instruction is the nop of two bytes, xchg ax,ax, that
  /// MSVC starts a function of x64 with when its first instruction heads a
  /// loop, so that a hot patch, which writes over the first two bytes of a
  /// function, leaves the loop alone.
  let private isHotPatchNop (hdl: BinHandle) (ins: IInstruction) =
    match hdl.ISA with
    | X64 ->
      hdl.File.Format = BinFile.FileFormat.PEBinary
      && ins.IsNop
      && ins.Length = 2u
    | _ ->
      false

  /// Returns the registers that a function may read memory through as it
  /// starts: the stack pointer, the bases of FS and GS, which the system sets
  /// for each thread, for any code to reach the block of its thread, and the
  /// registers that pass arguments, ECX and EDX for fastcall and thiscall on
  /// x86, and on x64 those that the calling convention of the binary passes
  /// them in: the four of Windows, or the six of System V, which every other
  /// OS follows, as a method of an ELF image reads its object through RDI.
  let private entryPointerRegs (hdl: BinHandle) =
    let regs, argRegs =
      match hdl.ISA with
      | X64 ->
        let args = hdl.Conventions.Calling.IntArgs
        [ Register.RSP ], args |> Seq.collect ArgLocation.toRegisters
      | _ ->
        [ Register.ESP; Register.ECX; Register.EDX ], Seq.empty
    Register.FSBase :: Register.GSBase :: regs
    |> Seq.map Register.toRegID
    |> Seq.append argRegs
    |> HashSet

  /// Collects the address expressions of the loads in the given expression.
  let rec private collectLoadAddrs acc e =
    match e with
    | Load(Addr = a) ->
      collectLoadAddrs (a :: acc) a
    | BinOp(Left = l; Right = r) | RelOp(Left = l; Right = r) ->
      collectLoadAddrs (collectLoadAddrs acc l) r
    | UnOp(Operand = o) | Cast(Operand = o) | Extract(Operand = o) ->
      collectLoadAddrs acc o
    | Ite(Cond = c; TrueExpr = t; FalseExpr = f) ->
      collectLoadAddrs (collectLoadAddrs (collectLoadAddrs acc c) t) f
    | _ ->
      acc

  /// Collects the address expressions that the given statement reads memory
  /// or writes it through.
  let private addrsOf stmt =
    match stmt with
    | Put(Src = e) | InterJmp(Target = e) -> collectLoadAddrs [] e
    | Store(Addr = a; Value = v) -> a :: collectLoadAddrs [] v
    | InterCJmp(Cond = c) | CJmp(Cond = c) -> collectLoadAddrs [] c
    | _ -> []

  /// Lists the registers in the given set.
  let private toList (rset: RegisterSet) =
    let regs = List<int>()
    rset.Iterate regs.Add
    regs

  /// Collects the registers that the given expression reads, along with those
  /// that the values of the temporaries it reads came from.
  let rec private collectRegs (temps: Dictionary<int, RegisterSet>) rset e =
    AST.updateRegsUses rset e
    match e with
    | TempVar(Index = n) ->
      match temps.TryGetValue n with
      | true, regs -> (rset: RegisterSet).Union regs
      | false, _ -> ()
    | BinOp(Left = l; Right = r) ->
      collectRegs temps rset l
      collectRegs temps rset r
    | UnOp(Operand = o) | Cast(Operand = o) | Extract(Operand = o) ->
      collectRegs temps rset o
    | _ ->
      ()

  /// Tells whether the statement reaches memory through a register that the
  /// code has not set, the given temporaries standing for the registers that
  /// their values came from.
  let private reachesThroughLeftover (allowed: HashSet<_>) written temps stmt =
    addrsOf stmt
    |> List.exists (fun a ->
      let rset = RegisterSet()
      collectRegs temps rset a
      toList rset
      |> Seq.exists (fun r ->
        let rid = RegisterID.create r
        not (allowed.Contains rid)
        && not ((written: HashSet<RegisterID>).Contains rid)))

  /// Notes what the statement writes: a register, along with the registers
  /// that share its bits, or a temporary, along with the registers that its
  /// value comes from.
  let private noteWrites (hdl: BinHandle) written temps stmt =
    match stmt with
    | Put(Dst = Var(RegisterID = rid)) ->
      (written: HashSet<RegisterID>).Add rid |> ignore
      for a in hdl.RegisterFactory.GetRegisterIDAliases rid do
        written.Add a |> ignore
    | Put(Dst = TempVar(Index = n); Src = src) ->
      let rset = RegisterSet()
      collectRegs temps rset src
      (temps: Dictionary<int, RegisterSet>)[n] <- rset
    | _ ->
      ()

  /// Tells whether the statement is one that code which starts a function
  /// does not run: a trap, an interrupt, or an instruction that the lifter
  /// takes for undefined, as data read as code often holds.
  let private isUnusualAtStart stmt =
    match stmt with
    | SideEffect(Effect = Interrupt _)
    | SideEffect(Effect = Terminate)
    | SideEffect(Effect = Breakpoint)
    | SideEffect(Effect = UndefinedInstruction)
    | SideEffect(Effect = UnsupportedInstruction) -> true
    | _ -> false

  /// Checks the code from the given address on, up to the end of its first
  /// block, telling whether all of it parses, none of it does what code that
  /// starts a function does not, and it reaches memory through no register
  /// but those it sets first and those that pass a function what it reads,
  /// as code in the middle of a function reaches its frame through EBP, and
  /// data read as code reaches memory through whatever EAX holds.
  let rec private checkLead hdl (lu: LiftingUnit) allowed written temps n addr =
    if n >= MaxLeadLength then
      true
    else
      match lu.TryParseInstruction(addr: Addr) with
      | Ok ins ->
        let stmts = lu.LiftInstruction ins
        let isClean =
          stmts
          |> Array.forall (fun stmt ->
            let leftover = reachesThroughLeftover allowed written temps stmt
            noteWrites hdl written temps stmt
            not leftover && not (isUnusualAtStart stmt))
        let next = addr + uint64 ins.Length
        if not isClean then false
        elif ins.IsTerminator null then true
        else checkLead hdl lu allowed written temps (n + 1) next
      | Error _ ->
        false

  /// Tells whether the code at the given address may start a function: it is
  /// no padding, but for the nop that guards a loop from a hot patch, and its
  /// first block checks out, as checkLead tells.
  let startsCleanly hdl (lu: LiftingUnit) addr =
    match lu.TryParseInstruction(addr: Addr) with
    | Ok ins when not (isPadding ins) || isHotPatchNop hdl ins ->
      let allowed = entryPointerRegs hdl
      let written = HashSet<RegisterID>()
      let temps = Dictionary<int, RegisterSet>()
      checkLead hdl lu allowed written temps 0 addr
    | _ ->
      false

  /// Returns the addresses that the memory operands of the given instruction
  /// may reach by their displacements: the address that a displacement holds,
  /// and the one whose offset from the given base address it holds, as x64
  /// code of MSVC reaches the tables of a switch from the image base. A
  /// displacement from RIP reaches only the address it holds from the next
  /// instruction.
  let addrsByDisplacement (baseAddr: Addr) (ins: IInstruction) =
    let ops = (ins :?> Instruction).Operands
    [| for i in 0 .. ops.Count - 1 do
         match ops[i] with
         | OprMem(ValueSome Register.RIP, _, ValueSome disp, _) ->
           ins.Address + uint64 ins.Length + uint64 disp
         | OprMem(_, _, ValueSome disp, _) ->
           uint64 (uint32 disp)
           baseAddr + uint64 disp
         | _ ->
           () |]

  /// Tells whether the given instruction reads a byte by a displacement, as
  /// code that reads the byte that picks the entry of a jump table does.
  let readsByteByDisplacement (ins: IInstruction) =
    let ins = ins :?> Instruction
    match ins.Opcode, ins.Operands with
    | Opcode.MOVZX, TwoOperands(_, OprMem(_, _, ValueSome _, size)) ->
      size = 8<rt>
    | _ ->
      false

  /// Tells whether the given instruction is a jump that a REX.W marks, as
  /// MSVC marks an indirect jump that calls a function as its tail, for the
  /// unwinder to take it for the end of an epilog, and no jump to a case of a
  /// switch.
  let isMarkedTailJump (ins: IInstruction) =
    let ins = ins :?> Instruction
    ins.Opcode = Opcode.JMP
    && (ins.REXPrefix &&& REXPrefix.REXW) = REXPrefix.REXW

  /// Tells whether the given instruction is an indirect jump that reads where
  /// it goes from memory by no scaled index, as one through a pointer to a
  /// function does, unlike one through a jump table of 32-bit code, which
  /// MSVC reads by a scaled index.
  let readsPointerToJump (ins: IInstruction) =
    let ins = ins :?> Instruction
    match ins.Opcode, ins.Operands with
    | Opcode.JMP, OneOperand(OprMem(_, ValueNone, _, _)) -> true
    | _ -> false

  /// Returns the IDs of the register, and of its parts, where the given
  /// indirect jump finds where it goes, if it is one that a register tells.
  let tryGetJumpRegisters (hdl: BinHandle) (ins: IInstruction) =
    let ins = ins :?> Instruction
    match ins.Opcode, ins.Operands with
    | Opcode.JMP, OneOperand(OprReg r) ->
      let rid = Register.toRegID r
      let rids = HashSet(hdl.RegisterFactory.GetRegisterIDAliases rid)
      rids.Add rid |> ignore
      Some rids
    | _ ->
      None

  /// Tells whether the given instruction writes a register of the given ones.
  let writesAny (rids: HashSet<RegisterID>) (ins: LiftedInstruction) =
    ins.Stmts
    |> Array.exists (fun stmt ->
      match stmt with
      | Put(Dst = Var(RegisterID = rid)) -> rids.Contains rid
      | _ -> false)

  /// Tells whether the given instruction reads a pointer into a register: it
  /// moves there what it reads from memory by no scaled index, as code reads
  /// a pointer to a function off an object, unlike an entry of a jump table.
  let readsPointer (ins: IInstruction) =
    let ins = ins :?> Instruction
    match ins.Opcode, ins.Operands with
    | Opcode.MOV, TwoOperands(OprReg _, OprMem(_, ValueNone, _, _)) -> true
    | _ -> false

  /// Returns the code address that the given instruction takes, if it takes
  /// one: what LEA puts together through RIP, on x64, or an immediate that a
  /// relocation of the given file writes, on x86, as code passes a callback.
  let tryTakenAddress (file: BinFile.IBinFile) (ins: IInstruction) =
    let ins = ins :?> Instruction
    let next = ins.Address + uint64 ins.Length
    let isRelocated () =
      match file.Relocations with
      | Some relocs ->
        [ ins.Address .. next - 1UL ] |> List.exists relocs.IsRelocationAddr
      | None ->
        false
    match ins.Opcode, ins.Operands with
    | Opcode.LEA, TwoOperands(_, OprMem(ValueSome Register.RIP, _, disp, _)) ->
      disp |> ValueOption.map (fun d -> next + uint64 d) |> ValueOption.toOption
    | _, OneOperand(OprImm(v, _))
    | _, TwoOperands(_, OprImm(v, _)) when isRelocated () ->
      Some(uint64 v)
    | _ ->
      None

  /// The most bytes past its entry within which a fail-fast routine issues
  /// __fastfail.
  let [<Literal>] private FastFailReach = 64

  /// The most instructions that a fail-fast routine runs before it first
  /// branches, on whether the system ends a process on __fastfail.
  let [<Literal>] private MaxFastFailLead = 8

  /// The most instructions that a fail-fast routine runs to set the code that
  /// it passes __fastfail.
  let [<Literal>] private MaxFastFailSetup = 2

  /// The feature, PF_FASTFAIL_AVAILABLE, by which IsProcessorFeaturePresent
  /// tells whether the system ends a process on __fastfail.
  let [<Literal>] private FastFailFeature = 0x17L

  /// The vector of the interrupt by which __fastfail ends the process.
  let [<Literal>] private FastFailVector = 0x29L

  /// Tells whether the bytes of int 0x29 lie within reach of the given entry,
  /// which rules out cheaply the functions that issue no __fastfail.
  let private holdsFastFail (hdl: BinHandle) (entry: Addr) =
    match hdl.TryReadBytes(entry, FastFailReach) with
    | Ok bytes ->
      let rec scan i =
        i + 1 < bytes.Length
        && ((bytes[i] = 0xcduy && bytes[i + 1] = 0x29uy) || scan (i + 1))
      scan 0
    | Error _ ->
      false

  /// Returns the slot that the given file imports IsProcessorFeaturePresent
  /// through, if it does.
  let private tryFindFeatureQuerySlot (file: BinFile.IBinFile) =
    BinFile.BinFileOps.getImports file
    |> Seq.tryFind (fun imp -> imp.Name = "IsProcessorFeaturePresent")
    |> Option.map (fun imp -> imp.TableAddress)

  /// Parses the instructions from the given address on, up to the first that
  /// branches, but no more than the given number, returning them from the
  /// last back.
  let rec private parseLeadBackward (lu: LiftingUnit) addr n acc =
    match lu.TryParseInstruction(addr: Addr) with
    | Ok ins when n > 0 ->
      if ins.IsBranch then ins :: acc
      else parseLeadBackward lu (addr + uint64 ins.Length) (n - 1) (ins :: acc)
    | _ ->
      acc

  /// Tells whether the given instruction calls through the given slot.
  let private callsThrough (hdl: BinHandle) slot (ins: IInstruction) =
    ins.IsCall
    && addrsByDisplacement hdl.File.BaseAddress ins |> Array.contains slot

  /// Tells whether the given instruction passes PF_FASTFAIL_AVAILABLE, as x86
  /// code pushes it, and as x64 code puts it in ECX.
  let private passesFastFailFeature (ins: IInstruction) =
    let ins = ins :?> Instruction
    match ins.Opcode, ins.Operands with
    | Opcode.PUSH, OneOperand(OprImm(v, _)) ->
      v = FastFailFeature
    | Opcode.MOV, TwoOperands(OprReg Register.ECX, OprImm(v, _)) ->
      v = FastFailFeature
    | _ ->
      false

  /// Tells whether the given instruction tests EAX against itself, as code
  /// tests what a call returns.
  let private testsEAX (ins: IInstruction) =
    let ins = ins :?> Instruction
    match ins.Opcode, ins.Operands with
    | Opcode.TEST, TwoOperands(OprReg Register.EAX, OprReg Register.EAX) ->
      true
    | _ ->
      false

  /// Tells whether the code from the given address on issues __fastfail by
  /// int 0x29, past no more than the given number of instructions, which set
  /// the code that it passes.
  let rec private issuesFastFail (lu: LiftingUnit) addr n =
    match lu.TryParseInstruction(addr: Addr) with
    | Ok ins ->
      match (ins :?> Instruction).Opcode, (ins :?> Instruction).Operands with
      | Opcode.INT, OneOperand(OprImm(v, _)) ->
        v = FastFailVector
      | _ ->
        n > 0
        && not ins.IsBranch
        && issuesFastFail lu (addr + uint64 ins.Length) (n - 1)
    | Error _ ->
      false

  /// Tells whether the code from the given address on, right past a call to
  /// IsProcessorFeaturePresent, tests what the call returns, jumps elsewhere
  /// when it is false, and issues __fastfail right away when it is true.
  let private failsFastOnFeature (lu: LiftingUnit) addr =
    match lu.TryParseInstruction(addr: Addr) with
    | Ok test when testsEAX test ->
      let jzAddr = addr + uint64 test.Length
      match lu.TryParseInstruction jzAddr with
      | Ok jz when (jz :?> Instruction).Opcode = Opcode.JZ ->
        issuesFastFail lu (jzAddr + uint64 jz.Length) MaxFastFailSetup
      | _ ->
        false
    | _ ->
      false

  /// Tells whether the code at the given entry, before it first branches,
  /// passes PF_FASTFAIL_AVAILABLE to IsProcessorFeaturePresent through the
  /// given slot, and issues __fastfail when the call returns true.
  let private failsFastAt hdl lu slot entry =
    match parseLeadBackward lu entry MaxFastFailLead [] with
    | call :: arg :: _ when callsThrough hdl slot call ->
      passesFastFailFeature arg
      && failsFastOnFeature lu (call.Address + uint64 call.Length)
    | _ ->
      false

  /// Tells whether the function at the given entry is a fail-fast routine of
  /// the CRT of MSVC, such as __scrt_fastfail, which only a PE image holds:
  /// right as it starts, it asks IsProcessorFeaturePresent whether the system
  /// ends a process on __fastfail, and if so, it issues __fastfail by int 0x29.
  /// MSVC declares such a routine to return never, although its code goes on,
  /// for a system that lacks __fastfail, to report the failure otherwise and
  /// to return.
  let isFailFastRoutine (hdl: BinHandle) (lu: LiftingUnit) entry =
    hdl.File.Format = BinFile.FileFormat.PEBinary
    && holdsFastFail hdl entry
    && tryFindFeatureQuerySlot hdl.File
       |> Option.exists (fun slot -> failsFastAt hdl lu slot entry)
