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

open System
open System.Collections.Concurrent
open System.Collections.Generic
open B2R2
open B2R2.ABI
open B2R2.FrontEnd
open B2R2.FrontEnd.BinLifter
open B2R2.BinIR
open B2R2.BinIR.LowUIR
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis

/// Holds the statements that calls in a binary run before they return, by what
/// tells apart the callees that leave their callers otherwise, so that the
/// summaries of the calls share them: a big binary makes millions of calls,
/// and hardly a few hundred kinds of them.
type private SharedCallEffects(hdl: BinHandle | null) =
  (* The functions of a binary share the sets of registers, so one that is the
     same object is all there is to compare. A set that is not shared makes one
     more kind of callee, of which there are only so many. *)
  let comparer =
    { new IEqualityComparer<struct (Set<RegisterID> * int * bool)> with
        member _.Equals(struct (r1, n1, e1), struct (r2, n2, e2)) =
          obj.ReferenceEquals(r1, r2) && n1 = n2 && e1 = e2

        member _.GetHashCode(struct (regs, unwinding, isExternal)) =
          let hash = LanguagePrimitives.PhysicalHash regs
          HashCode.Combine(hash, unwinding, isExternal) }

  let maxKinds = 4096

  let known =
    ConcurrentDictionary<struct (Set<RegisterID> * int * bool), Stmt[]> comparer

  let unknown = ConcurrentDictionary<struct (int * bool), Stmt[]>()

  /// Gets the binary whose calls these are.
  member _.BinHandle with get() = hdl

  /// Finds the statements for a callee that the given information tells about,
  /// or makes them with the given function for the first such callee.
  member _.FindKnown(info: CalleeInfo, make: unit -> Stmt[]) =
    let key = struct (info.Clobbered, info.Unwinding, info.IsExternal)
    match known.TryGetValue key with
    | true, stmts -> stmts
    | false, _ when known.Count >= maxKinds -> make ()
    | false, _ -> known.GetOrAdd(key, make ())

  /// Finds the statements for a callee that nothing tells about, whose call
  /// pops the given number of bytes, and saves the TOC pointer or not, or
  /// makes them with the given function for the first such call.
  member _.FindUnknown(unwindingBytes, savesTOC, make: unit -> Stmt[]) =
    let key = struct (unwindingBytes, savesTOC)
    match unknown.TryGetValue key with
    | true, stmts -> stmts
    | false, _ -> unknown.GetOrAdd(key, make ())

/// Represents a base class for summarizing a function in a lightweight manner.
/// One can extend this class to implement a more sophisticated function
/// summarizer.
type FunctionSummarizer<'FnCtx, 'GlCtx>() =
  let retrieveStackAdjustment (ins: IInstruction) =
    match ins.Immediate() with
    | true, v -> int v
    | false, _ -> 0

  /// Picks the amount that most of the given ones agree on, the least one if as
  /// many agree on another, or zero if there is none.
  let pickMostCommon amounts =
    match amounts with
    | [||] ->
      0
    | [| amount |] ->
      amount
    | _ ->
      amounts
      |> Array.countBy id
      |> Array.minBy (fun (amount, count) -> struct (-count, amount))
      |> fst

  let intReturnValueDef (hdl: BinHandle) =
    let retReg =
      hdl.Conventions.Calling.IntReturnRegister
      |> hdl.RegisterFactory.GetRegVar
    let rt = hdl.ISA.WordSize |> WordSize.toRegType
    let e = AST.undef rt "ret"
    [| (retReg, e) |]

  /// Collects the definitions that leave the given register variable undefined
  /// under the given name. A concatenated register variable, such as ST0 or
  /// XMM0, cannot be a definition target, so we define each of the chunks it
  /// concatenates.
  let rec undefinedDefs name acc e =
    match e with
    | BinOp(Op = BinOpType.CONCAT; Left = hi; Right = lo) ->
      undefinedDefs name (undefinedDefs name acc hi) lo
    | _ ->
      (e, AST.undef (Expr.typeOf e) name) :: acc

  /// Collects the definitions of the registers that hold a floating-point
  /// return value, both halves of a double that takes two registers.
  let floatReturnValueDef (hdl: BinHandle) =
    ArgLocation.toRegisters hdl.Conventions.Calling.FloatReturnLocation
    |> List.map hdl.RegisterFactory.GetRegVar
    |> List.fold (undefinedDefs "ret") []
    |> List.toArray

  /// Makes the definitions that invalidate the given registers, which are the
  /// caller-saved registers that a callee may modify.
  let callerSavedValueDefs (hdl: BinHandle) (clobbered: Set<RegisterID>) =
    clobbered
    |> Seq.map hdl.RegisterFactory.GetRegVar
    |> Seq.fold (undefinedDefs "caller-saved") []
    |> List.toArray

  /// Returns how many bytes of the stack the return address of a call takes,
  /// which the return pops. A link register takes none.
  let returnAddressSize (hdl: BinHandle) rt =
    match hdl.Conventions.Calling.ReturnAddressLocation with
    | OnStack -> RegType.toByteWidth rt |> int64
    | InRegister _ -> 0L

  /// Makes the definition that moves the stack pointer past what the callee
  /// pops, if it pops anything.
  let stackPointerDef (hdl: BinHandle) unwindingAmount =
    match hdl.RegisterFactory.StackPointer with
    | Some sp ->
      let rt = hdl.RegisterFactory.GetRegType sp
      let shift = returnAddressSize hdl rt + int64 unwindingAmount
      if shift = 0L then
        [||]
      else
        let sp = hdl.RegisterFactory.GetRegVar sp
        let e = AST.binop BinOpType.ADD sp (AST.num (BitVector(shift, rt)))
        [| (sp, e) |]
    | None ->
      [||]

  let toRegExpr (hdl: BinHandle) register =
    Intel.Register.toRegID register
    |> hdl.RegisterFactory.GetRegVar

  /// Finds the register that an x86 thunk reading the PC loads the return
  /// address into: mov reg, [esp]; ret. A function too short for it may end
  /// the bytes of the binary, so that reading as much there fails.
  let tryFindLiveRegFromGetPCThunk (hdl: BinHandle) (addr: Addr) =
    match hdl.TryReadUInt(addr, 4) with
    | Ok 0xc324048bUL -> Some(toRegExpr hdl Intel.Register.EAX)
    | Ok 0xc3241c8bUL -> Some(toRegExpr hdl Intel.Register.EBX)
    | Ok 0xc3240c8bUL -> Some(toRegExpr hdl Intel.Register.ECX)
    | Ok 0xc324148bUL -> Some(toRegExpr hdl Intel.Register.EDX)
    | Ok 0xc324348bUL -> Some(toRegExpr hdl Intel.Register.ESI)
    | Ok 0xc3243c8bUL -> Some(toRegExpr hdl Intel.Register.EDI)
    | Ok 0xc3242c8bUL -> Some(toRegExpr hdl Intel.Register.EBP)
    | _ -> None

  let genFreshStackVarExpr hdl =
    let rt = (hdl: BinHandle).ISA.WordSize |> WordSize.toRegType
    let spId = hdl.RegisterFactory.StackPointer.Value
    let sp = hdl.RegisterFactory.GetRegVar spId
    AST.load Endian.Little rt sp (* [rsp] *)

  /// Finds the register that a SPARC thunk reading the PC adds %o7 to:
  /// retl; add %o7, %rd, %rd, which gives rd the address of the call, as the
  /// call links it into %o7.
  let tryFindSPARCGetPCThunkReg (hdl: BinHandle) (addr: Addr) =
    if hdl.ReadUInt(addr, 4) = 0x81c3e008UL then
      let add = hdl.ReadUInt(addr + 4UL, 4)
      let rd = (add >>> 25) &&& 0x1fUL
      if add &&& 0xc1ffffe0UL = 0x8003c000UL && add &&& 0x1fUL = rd then
        enum<SPARC.Register> (int rd) |> SPARC.Register.toRegID |> Some
      else
        None
    else
      None

  let initializeLiveVarMap hdl funcAddr =
    match (hdl: BinHandle).ISA with
    | X86 ->
      match tryFindLiveRegFromGetPCThunk hdl funcAddr with
      | Some var ->
        let e = genFreshStackVarExpr hdl
        [| (var, e) |]
      | None ->
        [||]
    | SPARC ->
      match tryFindSPARCGetPCThunkReg hdl funcAddr with
      | Some rid ->
        let var = hdl.RegisterFactory.GetRegVar rid
        let link = SPARC.Register.toRegID SPARC.Register.O7
        let e = AST.binop BinOpType.ADD var (hdl.RegisterFactory.GetRegVar link)
        [| (var, e) |]
      | None ->
        [||]
    | _ ->
      [||]

  /// Finds how far into the frame of a caller 64-bit PowerPC code keeps its
  /// TOC pointer: 40 bytes under ELFv1, whose functions have descriptors in
  /// .opd, and 24 under ELFv2.
  let tocSaveOffset (hdl: BinHandle) =
    match BinFile.BinFileOps.tryFindSectionByName hdl.File ".opd" with
    | Ok _ -> 40UL
    | Error _ -> 24UL

  /// Makes the store that saves the TOC pointer of 64-bit PowerPC code in the
  /// frame of the caller, as the stub that a direct call to another module
  /// goes through does, which is where the caller reloads r2 from after such
  /// a call. An indirect call loads the TOC of its callee into r2, so the
  /// caller saves its own before the call, with no stub.
  let tocSaveDefs (hdl: BinHandle) =
    match hdl.ISA with
    | PPC64 ->
      let reg r = hdl.RegisterFactory.GetRegVar(PPC.Register.toRegID r)
      let offset = AST.num (BitVector(tocSaveOffset hdl, 64<rt>))
      let slot = AST.binop BinOpType.ADD (reg PPC.Register.R1) offset
      [| AST.store hdl.ISA.Endian slot (reg PPC.Register.R2) |]
    | _ ->
      [||]

  /// Makes the definition that leaves the return address in ra past a call of
  /// Alpha code, as the callee returns through ra, which is where GCC finds gp
  /// again from right past the call.
  let returnLinkDefs (hdl: BinHandle) (returnAddress: Addr) =
    match hdl.ISA with
    | Alpha ->
      let rid = Alpha.Register.toRegID Alpha.Register.R26
      let ra = hdl.RegisterFactory.GetRegVar rid
      [| AST.put ra (AST.num (BitVector(returnAddress, 64<rt>))) |]
    | _ ->
      [||]

  let computeLiveDefs hdl liveVarDefs calleeInfo =
    let unwindingAmount, clobbered = calleeInfo.Unwinding, calleeInfo.Clobbered
    if calleeInfo.IsExternal then
      [| yield! intReturnValueDef hdl
         yield! floatReturnValueDef hdl
         yield! callerSavedValueDefs hdl clobbered
         yield! stackPointerDef hdl unwindingAmount |]
    elif not (Array.isEmpty calleeInfo.ExitDefs) then
      (* What the callee leaves in the stack pointer is defined by what it read
         as it was entered, such as the amount that _chkstk takes in EAX, so
         that comes before what the callee clobbers. *)
      [| yield! calleeInfo.ExitDefs
         yield! intReturnValueDef hdl
         yield! floatReturnValueDef hdl
         yield! callerSavedValueDefs hdl clobbered |]
    else
      [| if Array.isEmpty liveVarDefs then
           yield! intReturnValueDef hdl
           yield! floatReturnValueDef hdl
           yield! callerSavedValueDefs hdl clobbered
         else
           yield! liveVarDefs
         yield! stackPointerDef hdl unwindingAmount |]

  /// Checks if the given call links where the calling convention keeps the
  /// return address, as a call of a function that keeps the convention does.
  /// GCC for Alpha calls the routines that divide, such as __remq, through t9
  /// rather than ra, and they leave every register as it was but t12, where
  /// they return.
  let linksByConvention (hdl: BinHandle) (ins: IInstruction) =
    match hdl.ISA, hdl.Conventions.Calling.ReturnAddressLocation with
    | Alpha, InRegister link ->
      match (ins :?> Alpha.Instruction).Operands with
      | Alpha.ThreeOperands(Alpha.OprReg r, _, _) ->
        Alpha.Register.toRegID r = link
      | _ ->
        true
    | _ ->
      true

  /// Makes the store that saves the TOC pointer of 64-bit PowerPC code if the
  /// given call names its callee, which a direct call to code that no symbol
  /// names reaches through a stub, as one to another module does.
  let directCallTOCSaveDefs hdl (callIns: IInstruction) =
    if fst (callIns.DirectBranchTarget()) then tocSaveDefs hdl else [||]

  /// Statements that put a value in a variable, one for each pair of them
  /// that a summary has put so far.
  let puts = ConcurrentDictionary<struct (Expr * Expr), Stmt>()

  let newPut =
    Func<struct (Expr * Expr), Stmt>(fun (struct (d, s)) -> AST.put d s)

  /// Makes the statement that puts the given value in the given variable,
  /// sharing it among summaries, as every summary of a call puts the same
  /// values in the registers that its callee may modify, and a big binary
  /// makes millions of calls.
  let put (dst, src) = puts.GetOrAdd(struct (dst, src), newPut)

  /// Statements that calls run before they return, for the binary that the
  /// summarizer has seen last.
  let mutable effects = SharedCallEffects(null)

  let effectsIn hdl =
    let shared = effects
    if obj.ReferenceEquals(shared.BinHandle, hdl) then
      shared
    else
      let shared = SharedCallEffects hdl
      effects <- shared
      shared

  /// Finds the statements that a call of the given callee runs before it
  /// returns, sharing them among the calls whose callees leave their callers
  /// the same, as nearly all do that keep the calling convention.
  let findEffects hdl callee calleeInfo =
    let liveVarDefs = initializeLiveVarMap hdl callee
    let make () =
      [| yield! computeLiveDefs hdl liveVarDefs calleeInfo |> Array.map put
         yield! tocSaveDefs hdl |]
    if Array.isEmpty calleeInfo.ExitDefs && Array.isEmpty liveVarDefs then
      (effectsIn hdl).FindKnown(calleeInfo, make)
    else
      make ()

  /// Finds the statements that a call of a callee that nothing tells about,
  /// made with the given instruction, runs before it returns, which leave
  /// unknown every register that the calling convention lets a callee modify,
  /// as an external callee does, and pop the given number of bytes, and save
  /// the TOC pointer for a direct call, as the stub that it may go through
  /// does. A callee that the call links to elsewhere than the convention says
  /// keeps a convention of its own, so its statements only pop the bytes.
  let findUnknownEffects hdl callIns unwindingBytes =
    if linksByConvention hdl callIns then
      let clobbered = ClobberedRegisters.ofCallingConvention hdl
      let tocSaves = directCallTOCSaveDefs hdl callIns
      let savesTOC = not (Array.isEmpty tocSaves)
      let make () =
        [| yield! intReturnValueDef hdl |> Array.map put
           yield! floatReturnValueDef hdl |> Array.map put
           yield! callerSavedValueDefs hdl clobbered |> Array.map put
           yield! stackPointerDef hdl unwindingBytes |> Array.map put
           yield! tocSaves |]
      (effectsIn hdl).FindUnknown(unwindingBytes, savesTOC, make)
    else
      stackPointerDef hdl unwindingBytes |> Array.map put

  /// Makes the definition that the given call leaves in the link register as
  /// it returns, as returnLinkDefs does, unless the call links elsewhere than
  /// the convention says.
  let linkDefsPast hdl callIns =
    if linksByConvention hdl callIns then
      returnLinkDefs hdl (ReturnAddress.ofCall callIns)
    else
      [||]

  let addrTypeOf (hdl: BinHandle) = WordSize.toRegType hdl.ISA.WordSize

  let jumpTo hdl (returnAddress: Addr) =
    let target = AST.num (BitVector(returnAddress, addrTypeOf hdl))
    AST.interjmp target InterJmpKind.Base

  /// Checks if the given rundown runs the given statements and then only jumps
  /// to the given address, where the call returns.
  let onlyReturnsTo hdl returnAddress (effects: Stmt[]) (rundown: Stmt[]) =
    let isReturn = function
      | InterJmp(Target = Num(Value = n); Kind = InterJmpKind.Base) ->
        n.Length = addrTypeOf hdl && n.ToUInt64() = returnAddress
      | _ ->
        false
    let rec isSameFrom i =
      i = effects.Length
      || (obj.ReferenceEquals(effects[i], rundown[i]) && isSameFrom (i + 1))
    rundown.Length = effects.Length + 1
    && isReturn rundown[effects.Length]
    && isSameFrom 0

  (* Nothing tells which registers a callee takes that nothing tells about, so
     it writes through none, rather than through every one that happens to hold
     a pointer as the call starts. *)
  let writesNothing = PointerWritesOf Map.empty

  /// Computes how many bytes are unwound by this function.
  abstract ComputeUnwindingAmount:
    ctx: CFGBuildingContext<'FnCtx, 'GlCtx> -> int

  /// Summarizes the function at `callee` using LowUIR, which the function of
  /// the given context calls with the given instruction.
  abstract Summarize:
       ctx: CFGBuildingContext<'FnCtx, 'GlCtx>
     * callee: Addr
     * calleeInfo: CalleeInfo
     * IInstruction
    -> Rundown<LowUIR.Stmt>

  /// Computes how many bytes are unwound in a simplistic way, assuming that
  /// "ret NN" instructions are used. They may disagree, as a bogus one does
  /// that the bytes in the middle of an instruction make, so this takes what
  /// most of them tell, whichever order the CFG gives them in.
  default _.ComputeUnwindingAmount ctx =
    LowUIRCFG.findOwnExits ctx.CFG
    |> Array.choose (fun v ->
      let blk = v.VData.Internals
      if blk.IsAbstract || ctx.GapAnalysisVertices.Contains blk.PPoint then None
      elif blk.LastInstruction.IsRET then Some blk.LastInstruction
      else None)
    |> Array.map retrieveStackAdjustment
    |> pickMostCommon

  /// Simply over-approximates the function semantics. Particularly, we are
  /// interested in several well-known "getpc" functions for x86.
  default _.Summarize(ctx, callee, calleeInfo, callInstruction) =
    let hdl = ctx.BinHandle
    let returnAddress = ReturnAddress.ofCall callInstruction
    [| yield! findEffects hdl callee calleeInfo
       yield! returnLinkDefs hdl returnAddress
       jumpTo hdl returnAddress |]

  interface IFunctionSummarizable<'FnCtx, 'GlCtx> with
    member this.Summarize(ctx, callee, calleeInfo, ins) =
      let hdl = ctx.BinHandle
      let returnAddress = ReturnAddress.ofCall ins
      let rundown = this.Summarize(ctx, callee, calleeInfo, ins)
      let effects = findEffects hdl callee calleeInfo
      if onlyReturnsTo hdl returnAddress effects rundown then
        ReturningCallSummary(callee,
                             calleeInfo.Unwinding,
                             effects,
                             returnAddress,
                             addrTypeOf hdl,
                             calleeInfo.IsExternal,
                             calleeInfo.Status,
                             calleeInfo.PointerWrites)
      else
        FunctionSummary(callee,
                        calleeInfo.Unwinding,
                        rundown,
                        calleeInfo.IsExternal,
                        calleeInfo.Status,
                        calleeInfo.PointerWrites)

    member _.MakeUnknownFunctionSummary(hdl, callIns, unwindingBytes) =
      let returnAddress = ReturnAddress.ofCall callIns
      let effects = findUnknownEffects hdl callIns unwindingBytes
      match linkDefsPast hdl callIns with
      | [||] ->
        ReturningCallSummary(0UL,
                             unwindingBytes,
                             effects,
                             returnAddress,
                             addrTypeOf hdl,
                             false,
                             NotNoRet,
                             writesNothing)
      | links ->
        let jump = [| jumpTo hdl returnAddress |]
        let rundown = Array.concat [ effects; links; jump ]
        FunctionSummary(0UL,
                        unwindingBytes,
                        rundown,
                        false,
                        NotNoRet,
                        writesNothing)

    member this.ComputeUnwindingAmount ctx = this.ComputeUnwindingAmount ctx
