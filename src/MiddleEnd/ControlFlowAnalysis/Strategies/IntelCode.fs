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

open System.Collections.Concurrent
open System.Collections.Generic
open System.Runtime.CompilerServices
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

  /// Tells whether the instruction reads as a nop, moving a register to
  /// itself, but clears the upper half of the register, as a move of 32 bits
  /// does on x64: a function may do so first with an argument of 32 bits.
  let private clearsUpperHalf (hdl: BinHandle) (ins: IInstruction) =
    let intel = ins :?> Instruction
    hdl.ISA.IsX64
    && ins.IsNop
    && intel.Opcode = Opcode.MOV
    && (intel.REXPrefix &&& REXPrefix.REXW) <> REXPrefix.REXW

  /// Tells whether the instruction is a nop that GCC and Clang align code
  /// with.
  let isAligningNop hdl (ins: IInstruction) =
    ins.IsNop && not (clearsUpperHalf hdl ins)

  /// Returns where the given instruction leads, if it is a jump that only leads
  /// over the nops right past it, by which GNU as aligns 32-bit code in place
  /// of many nops. A function that does nothing but call the next one as its
  /// tail reads the same, but is aligned itself, while code that needs padding
  /// is not aligned where it ends.
  let tryFindPaddingEnd hdl (lu: LiftingUnit) (ins: IInstruction) =
    let isAligned (addr: Addr) = addr % 16UL = 0UL
    let rec holdsNops (addr: Addr) until =
      if addr >= until then
        addr = until
      else
        match lu.TryParseInstruction addr with
        | Ok ins when isAligningNop hdl ins ->
          holdsNops (addr + uint64 ins.Length) until
        | _ ->
          false
    let next = ins.Address + uint64 ins.Length
    match ins.DirectBranchTarget() with
    | true, target when not ins.IsCall
                        && not ins.IsCondBranch
                        && not (isAligned ins.Address)
                        && isAligned target
                        && next < target
                        && holdsNops next target ->
      Some target
    | _ ->
      None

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
  /// registers that pass arguments: on x86, ECX and EDX for fastcall and
  /// thiscall, and EAX, too, for GCC, which passes there the first argument of
  /// a function that only its own file calls, and on x64 those that the calling
  /// convention of the binary passes them in: the four of Windows, or the six
  /// of System V, which every other OS follows, as a method of an ELF image
  /// reads its object through RDI.
  let private entryPointerRegs (hdl: BinHandle) =
    let regs, argRegs =
      match hdl.ISA with
      | X64 ->
        let args = hdl.Conventions.Calling.IntArgs
        [ Register.RSP ], args |> Seq.collect ArgLocation.toRegisters
      | _ when hdl.File.Format = BinFile.FileFormat.PEBinary ->
        [ Register.ESP; Register.ECX; Register.EDX ], Seq.empty
      | _ ->
        [ Register.ESP; Register.EAX; Register.ECX; Register.EDX ], Seq.empty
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

  /// What the code of a possible function has done since it started.
  type private Lead =
    { /// How far below where the stack pointer points as the code starts each
      /// variable points that counts from there.
      Depths: Dictionary<Expr, int64>
      /// The registers that the code has saved.
      Saved: HashSet<RegisterID>
      /// The registers that the code has set.
      Written: HashSet<RegisterID> }

  /// Copies the given lead, for the code to go two ways.
  let private copyLead lead =
    { Depths = Dictionary(lead.Depths)
      Saved = HashSet(lead.Saved)
      Written = HashSet(lead.Written) }

  /// Reads the given displacement as a signed number.
  let private toSigned (n: BitVector) = BitVector.SExt(n, 64<rt>).ToInt64()

  /// Finds how far below where the stack pointer points as the code starts the
  /// given expression points, if it counts from there.
  let rec private tryGetDepth lead e =
    match e with
    | Var _ | TempVar _ ->
      match lead.Depths.TryGetValue e with
      | true, depth -> Some depth
      | false, _ -> None
    | BinOp(Op = BinOpType.ADD; Left = l; Right = Num(Value = n)) ->
      tryGetDepth lead l |> Option.map (fun d -> d - toSigned n)
    | BinOp(Op = BinOpType.SUB; Left = l; Right = Num(Value = n)) ->
      tryGetDepth lead l |> Option.map (fun d -> d + toSigned n)
    | _ ->
      None

  /// Checks if a function has to preserve the given register, other than the
  /// stack pointer.
  let private isPreserved (hdl: BinHandle) rid =
    hdl.Conventions.Calling.IsCalleeSaved rid
    && not (hdl.RegisterFactory.IsStackPointer rid)

  /// Collects the registers whose values the given statement reads for
  /// anything but to store a whole one of them, as code does to save it.
  let private collectReads rset stmt =
    match stmt with
    | Store(Addr = e; Value = Var _)
    | Put(Src = e)
    | InterJmp(Target = e) ->
      AST.updateRegsUses rset e
    | Store(Addr = a; Value = v) ->
      AST.updateRegsUses rset a
      AST.updateRegsUses rset v
    | _ ->
      ()

  /// Tells whether the statements of an instruction read what a register that
  /// a function has to preserve holds as the code starts, but to save it: that
  /// is of the caller, so only code amid a function reads it, where the
  /// function has put something there. The code may read it once it has saved
  /// it, as a variable that no code has set may lie there, and an instruction
  /// that sets the register may only seem to read it, as an SBB of the
  /// register with itself does or a move to its lowest byte.
  let private readsLeftover hdl lead stmts =
    let rset = RegisterSet()
    stmts |> Array.iter (collectReads rset)
    let isSet rid =
      stmts
      |> Array.exists (function
        | Put(Dst = Var(RegisterID = dst)) -> dst = rid
        | _ -> false)
    toList rset
    |> Seq.map RegisterID.create
    |> Seq.exists (fun rid ->
      isPreserved hdl rid && not (isSet rid)
      && not (lead.Saved.Contains rid || lead.Written.Contains rid))

  /// Tells whether the statement breaks what the calling convention asks of a
  /// function as it starts: it overwrites a register that the function has to
  /// preserve before the code has saved it, or saves it above where the stack
  /// pointer points as the code starts, in the frame of the caller, where only
  /// what the code put in the register since may go, as an argument of a tail
  /// call does, or it writes right there, where the return address lies, or
  /// moves the stack pointer above it. Notes what the statement saves and sets.
  let private breaksConvention (hdl: BinHandle) lead stmt =
    match stmt with
    | Store(Addr = addr; Value = value) ->
      let savesFirst =
        match value with
        | Var(RegisterID = rid) -> isPreserved hdl rid && lead.Saved.Add rid
        | _ -> false
      tryGetDepth lead addr
      |> Option.exists (fun depth -> depth = 0L || depth < 0L && savesFirst)
    | Put(Dst = dst; Src = src) ->
      let depth = tryGetDepth lead src
      match depth with
      | Some depth -> lead.Depths[dst] <- depth
      | None -> lead.Depths.Remove dst |> ignore
      match dst with
      | Var(RegisterID = rid) when hdl.RegisterFactory.IsStackPointer rid ->
        depth |> Option.exists (fun depth -> depth < 0L)
      | Var(RegisterID = rid) ->
        lead.Written.Add rid |> ignore
        isPreserved hdl rid && not (lead.Saved.Contains rid)
      | _ ->
        false
    | _ ->
      false

  /// Checks if the statement stands for what the lifter does not tell of, such
  /// as the registers that CPUID sets.
  let private isSideEffect stmt =
    match stmt with
    | SideEffect _ -> true
    | _ -> false

  /// Returns the statements by which the function at the given address moves
  /// its return address to a register, if it only does that and returns, as
  /// the thunks do that 32-bit x86 code calls to read the PC.
  let private tryReadPCThunk (hdl: BinHandle) (lu: LiftingUnit) addr =
    match lu.TryParseInstruction(addr: Addr) with
    | Ok ins when hdl.ISA.IsX86 ->
      let intel = ins :?> Instruction
      match intel.Opcode, intel.Operands with
      | Opcode.MOV,
        TwoOperands(OprReg _, OprMem(ValueSome Register.ESP, _, _, _)) ->
        match lu.TryParseInstruction(addr + uint64 ins.Length) with
        | Ok next when next.IsRET -> Some(lu.LiftInstruction ins)
        | _ -> None
      | _ ->
        None
    | _ ->
      None

  /// Checks if the instruction leaves what each register holds in a register:
  /// it is a nop, or exchanges two registers, as Clang keeps RBX in another
  /// one while CPUID sets it.
  let private keepsRegisters (ins: IInstruction) =
    let intel = ins :?> Instruction
    match intel.Opcode, intel.Operands with
    | Opcode.XCHG, TwoOperands(OprReg _, OprReg _) -> true
    | _ -> ins.IsNop

  /// Checks if the instruction calls the one right past it, as 32-bit code does
  /// to read the PC.
  let private callsNext (ins: IInstruction) =
    ins.IsCall
    && ins.DirectBranchTarget() = (true, ins.Address + uint64 ins.Length)

  /// The most instructions that returnsOnItsOwn goes through.
  let [<Literal>] private MaxLeafLength = 64

  /// Checks if a way through the code at the given address calls nothing and
  /// returns, popping nothing but the return address, so that a call to the
  /// code returns, whatever the recovery knows of it.
  let private returnsOnItsOwn (lu: LiftingUnit) addr =
    let visited = HashSet<Addr>()
    let rec returns (addr: Addr) =
      if visited.Count >= MaxLeafLength || not (visited.Add addr) then
        false
      else
        match lu.TryParseInstruction addr with
        | Ok ins when ins.IsRET ->
          ins.Length = 1u
        | Ok ins when ins.IsCall ->
          false
        | Ok ins ->
          let next = addr + uint64 ins.Length
          match ins.DirectBranchTarget() with
          | true, target ->
            returns target || ins.IsCondBranch && returns next
          | false, _ ->
            not (ins.IsTerminator null) && returns next
        | Error _ ->
          false
    returns addr

  /// Finds where code goes on past the given instruction, along with the
  /// statements that it runs on the way there, the given ones of the
  /// instruction itself at first: nowhere if the code leaves the function
  /// there or calls another one, but the call only reads the PC, or returns
  /// as returnsOnItsOwn tells.
  let private findWaysOn hdl lu (ins: IInstruction) stmts =
    let next = ins.Address + uint64 ins.Length
    match ins.DirectBranchTarget() with
    | _ when keepsRegisters ins ->
      [ [||], next ]
    | _ when not (ins.IsTerminator null) ->
      [ stmts, next ]
    | _ when callsNext ins ->
      [ stmts, next ]
    | true, target when ins.IsCall ->
      match tryReadPCThunk hdl lu target with
      | Some stmts -> [ stmts, next ]
      | None when returnsOnItsOwn lu target -> [ [||], next ]
      | None -> []
    | true, target when ins.IsCondBranch ->
      [ [||], next; [||], target ]
    | true, target ->
      [ [||], target ]
    | _ ->
      []

  /// Checks if code calls a function that another image holds at the given
  /// address.
  let private isExternal (hdl: BinHandle) addr =
    BinFile.BinFileOps.isInImportTable hdl.File addr

  /// The most instructions that callsUnknown goes through.
  let [<Literal>] private MaxCalleeLength = 256

  /// Checks if the code at the given address calls a function that its
  /// compiler knows nothing of, as one that another image holds or that a
  /// pointer leads to, on its own or through the functions it calls. Goes not
  /// through the given addresses, which it has gone through.
  let rec private callsUnknown hdl (lu: LiftingUnit) visited addr =
    if (visited: HashSet<Addr>).Count >= MaxCalleeLength
       || not (visited.Add addr) then
      false
    else
      match lu.TryParseInstruction addr with
      | Ok ins ->
        let next = addr + uint64 ins.Length
        match ins.DirectBranchTarget() with
        | true, target ->
          isExternal hdl target
          || callsUnknown hdl lu visited target
          || (ins.IsCall || ins.IsCondBranch)
             && callsUnknown hdl lu visited next
        | _ when ins.IsTerminator null ->
          ins.IsCall
        | _ ->
          callsUnknown hdl lu visited next
      | Error _ ->
        false

  /// Checks if the given instruction calls a function that needs the stack
  /// aligned with sixteen bytes, as one does that calls one that its compiler
  /// knows nothing of. GCC calls a function of the same file that needs no
  /// aligned stack with the stack as is.
  let private callsWithStackAligned hdl lu (ins: IInstruction) =
    match ins.DirectBranchTarget() with
    | true, callee when ins.IsCall ->
      isExternal hdl callee || callsUnknown hdl lu (HashSet()) callee
    | _ ->
      ins.IsCall

  /// Checks if the stack pointer points where the given instruction needs it,
  /// as far as the code tells where that is: a ret needs it where the return
  /// address lies, which leaves the stack unaligned as the code starts, and a
  /// call may need it aligned, as callsWithStackAligned tells.
  let private hasStackFor (hdl: BinHandle) lu lead (ins: IInstruction) =
    let sp = hdl.RegisterFactory.StackPointer.Value
    let addrSize = int64 (WordSize.toByteWidth hdl.ISA.WordSize)
    match tryGetDepth lead (hdl.RegisterFactory.GetRegVar sp) with
    | Some depth when ins.IsRET ->
      depth = 0L
    | Some depth ->
      (depth + addrSize) % 16L = 0L || not (callsWithStackAligned hdl lu ins)
    | None ->
      true

  /// Forgets where the registers point that a function need not preserve, as
  /// the callee of a call may change them.
  let private forgetVolatile (hdl: BinHandle) lead =
    for e in Seq.toArray lead.Depths.Keys do
      match e with
      | Var(RegisterID = rid)
        when isPreserved hdl rid || hdl.RegisterFactory.IsStackPointer rid -> ()
      | _ -> lead.Depths.Remove e |> ignore

  /// The most instructions that the check of the calling convention goes
  /// through.
  let [<Literal>] private MaxConventionLength = 128

  /// Checks the code from the given address on, along every way up to where
  /// findWaysOn tells of none, but not through the given addresses, which it
  /// has gone through, telling whether the code does nothing that
  /// readsLeftover and breaksConvention tell of, and has the stack where it
  /// needs it.
  let rec private checkConvention hdl (lu: LiftingUnit) visited lead addr =
    if (visited: HashSet<Addr>).Count >= MaxConventionLength
       || not (visited.Add addr) then
      true
    else
      match lu.TryParseInstruction addr with
      | Ok ins ->
        let stmts = lu.LiftInstruction ins
        match findWaysOn hdl lu ins stmts with
        | _ when readsLeftover hdl lead stmts ->
          false
        | _ when ins.IsCall
                 && not (callsNext ins)
                 && not (hasStackFor hdl lu lead ins) ->
          false
        | _ when Array.exists isSideEffect stmts ->
          true
        | [] ->
          hasStackFor hdl lu lead ins
        | ways ->
          ways
          |> List.forall (fun (stmts, next) ->
            let lead = if ways.Tail.IsEmpty then lead else copyLead lead
            if ins.IsCall then forgetVolatile hdl lead else ()
            not (Array.exists (breaksConvention hdl lead) stmts)
            && checkConvention hdl lu visited lead next)
      | Error _ ->
        false

  /// Tells whether the code at the given address does first what the calling
  /// convention of GCC and Clang asks of a function, as checkConvention tells.
  /// Code amid a function leaves that out, as the start of the function has
  /// done it already: the code that catches an exception, for instance, or the
  /// code past a call that its compiler did not know never to return.
  let private followsConvention (hdl: BinHandle) lu addr =
    let lead = { Depths = Dictionary(); Saved = HashSet(); Written = HashSet() }
    let sp = hdl.RegisterFactory.StackPointer.Value
    lead.Depths[hdl.RegisterFactory.GetRegVar sp] <- 0L
    checkConvention hdl lu (HashSet()) lead addr

  /// The most instructions that endsInCall goes through.
  let [<Literal>] private MaxCallerLength = 32

  /// Checks if the function at the given address does nothing but calling one
  /// that never returns, as the given predicate tells, with no branch on the
  /// way, as the one does that Clang makes to terminate a program from the code
  /// that catches an exception.
  let endsInCall (lu: LiftingUnit) neverReturns addr =
    let rec check n (addr: Addr) =
      match lu.TryParseInstruction addr with
      | Ok ins when n < MaxCallerLength ->
        let next = addr + uint64 ins.Length
        match ins.DirectBranchTarget() with
        | true, callee when ins.IsCall ->
          neverReturns callee || check (n + 1) next
        | _ when ins.IsTerminator null ->
          false
        | _ ->
          check (n + 1) next
      | _ ->
        false
    check 0 addr

  /// Tells whether the given instruction pushes a register that a function has
  /// to preserve.
  let private pushesPreserved (hdl: BinHandle) (ins: Instruction) =
    match ins.Opcode, ins.Operands with
    | Opcode.PUSH, OneOperand(OprReg r) -> isPreserved hdl (Register.toRegID r)
    | _ -> false

  /// Tells whether the instruction at the given address saves a register for
  /// the caller of a function, as a function does first that uses one: it
  /// pushes a register that a function has to preserve.
  let savesRegister hdl (lu: LiftingUnit) addr =
    match lu.TryParseInstruction(addr: Addr) with
    | Ok ins -> pushesPreserved hdl (ins :?> Instruction)
    | Error _ -> false

  /// Tells whether the instruction at the given address readies the frame of a
  /// function: it pushes a register that a function has to preserve, or moves
  /// the stack pointer down.
  let readiesFrame (hdl: BinHandle) (lu: LiftingUnit) addr =
    let isSP r = hdl.RegisterFactory.IsStackPointer(Register.toRegID r)
    match lu.TryParseInstruction(addr: Addr) with
    | Ok ins ->
      let ins = ins :?> Instruction
      match ins.Opcode, ins.Operands with
      | Opcode.SUB, TwoOperands(OprReg r, OprImm _) ->
        isSP r
      | Opcode.LEA,
        TwoOperands(OprReg r, OprMem(ValueSome b, ValueNone, ValueSome d, _)) ->
        isSP r && isSP b && d < 0L
      | _ ->
        pushesPreserved hdl ins
    | Error _ ->
      false

  /// Checks the code at the given address, as startsCleanly tells.
  let private checkStart hdl (lu: LiftingUnit) addr =
    match lu.TryParseInstruction(addr: Addr) with
    | Ok ins when not (isPadding ins)
                  || isHotPatchNop hdl ins
                  || clearsUpperHalf hdl ins ->
      let allowed = entryPointerRegs hdl
      let written = HashSet<RegisterID>()
      let temps = Dictionary<int, RegisterSet>()
      checkLead hdl lu allowed written temps 0 addr
      && (hdl.File.Format = BinFile.FileFormat.PEBinary
          || followsConvention hdl lu addr)
    | _ ->
      false

  /// Whether the code at each address of each binary starts cleanly, as far as
  /// anything has asked: checking it takes lifting, while many functions jump
  /// to the same code, and each asks again whenever it is built anew.
  let private cleanStartsByBinary =
    ConditionalWeakTable<BinHandle, ConcurrentDictionary<Addr, bool>>()

  /// Tells whether the code at the given address may start a function: it is
  /// no padding, but for the nop that guards a loop from a hot patch and the
  /// move that clears half a register, and its first block checks out, as
  /// checkLead tells, and as followsConvention does unless MSVC made it. The
  /// bytes of the binary alone decide it, so it is checked but once.
  let startsCleanly hdl lu addr =
    let cleanStarts = cleanStartsByBinary.GetOrCreateValue hdl
    match cleanStarts.TryGetValue addr with
    | true, isClean -> isClean
    | false, _ -> cleanStarts.GetOrAdd(addr, checkStart hdl lu addr)

  /// Checks if the code at the given address jumps back there directly, along
  /// a way that runs through no call, as a loop does.
  let startsLoop (lu: LiftingUnit) addr =
    let visited = HashSet<Addr>()
    let rec comesBack (cur: Addr) =
      if visited.Count >= MaxConventionLength || not (visited.Add cur) then
        cur = addr
      else
        match lu.TryParseInstruction cur with
        | Ok ins when not (ins.IsCall || ins.IsRET || ins.IsExit) ->
          let next = cur + uint64 ins.Length
          match ins.DirectBranchTarget() with
          | true, target ->
            comesBack target || ins.IsCondBranch && comesBack next
          | false, _ ->
            not ins.IsBranch && comesBack next
        | _ ->
          false
    comesBack addr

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

  /// Tells whether the given instruction reads memory by a scaled index, as
  /// code reads an entry of a jump table.
  let private readsByScaledIndex (ins: Instruction) =
    match ins.Operands with
    | OneOperand(OprMem(_, ValueSome _, _, _))
    | TwoOperands(_, OprMem(_, ValueSome _, _, _)) -> true
    | _ -> false

  /// Tells whether the given instructions, of a block that ends with an
  /// indirect jump, end a function before the jump, so that the jump calls a
  /// function as its tail: they pop a register that the function has to
  /// preserve, or the frame pointer along with the frame, as code does only
  /// where it gives them back to the caller, and read no entry of a table,
  /// as code may do past a part of a function that has a frame of its own.
  let endsFrameBeforeJump (hdl: BinHandle) (instrs: IInstruction[]) =
    let instrs = instrs |> Array.map (fun ins -> ins :?> Instruction)
    let restores (ins: Instruction) =
      match ins.Opcode, ins.Operands with
      | Opcode.POP, OneOperand(OprReg r) ->
        isPreserved hdl (Register.toRegID r)
      | Opcode.LEAVE, _ ->
        true
      | _ ->
        false
    Array.exists restores instrs
    && not (Array.exists readsByScaledIndex instrs)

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
