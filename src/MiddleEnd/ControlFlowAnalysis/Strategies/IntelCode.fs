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
open B2R2.Collections
open B2R2.FrontEnd
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.Intel

/// Provides what the function identification of Intel code reads off the code
/// itself: whether the code at an address may start a function, what pads
/// code, and which code addresses instructions take.
[<RequireQualifiedAccess>]
module internal IntelCode =
  /// The most instructions that the check of a start goes through.
  let [<Literal>] private MaxLeadLength = 16

  /// Tells whether the instruction pads code: int3, which MSVC pads with, or
  /// a nop of any form.
  let isPadding (ins: IInstruction) =
    ins.IsNop || (ins :?> Instruction).Opcode = Opcode.INT3

  /// Returns the registers that a function may read memory through as it
  /// starts: the stack pointer, and the registers that pass arguments, ECX
  /// and EDX for fastcall and thiscall on x86, and the four of x64.
  let private entryPointerRegs (hdl: BinHandle) =
    let regs =
      match hdl.ISA with
      | X64 ->
        [ Register.RSP; Register.RCX; Register.RDX; Register.R8; Register.R9 ]
      | _ ->
        [ Register.ESP; Register.ECX; Register.EDX ]
    regs |> List.map Register.toRegID |> HashSet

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
  /// no padding, and its first block checks out, as checkLead tells.
  let startsCleanly hdl (lu: LiftingUnit) addr =
    match lu.TryParseInstruction(addr: Addr) with
    | Ok ins when not (isPadding ins) ->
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
