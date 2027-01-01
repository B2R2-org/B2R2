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

namespace B2R2.MiddleEnd.DataFlow.Tests

open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd.Intel
open B2R2.BinIR
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.DataFlow
open B2R2.MiddleEnd.DataFlow.LowUIRSensitiveDataFlow
open B2R2.MiddleEnd.SSA
open B2R2.MiddleEnd.ControlFlowGraph

[<TestClass>]
type DataFlowTests() =
  let stackProbe () =
    let code =
      [ "89e0" (* mov eax, esp *)
        "2d00c00100" (* sub eax, 0x1c000 *)
        "81ec00100000" (* sub esp, 0x1000 *)
        "c7042400000000" (* mov [esp], 0 *)
        "39c4" (* cmp esp, eax *)
        "75ef" (* jne 7 *)
        "89e1" (* mov ecx, esp *)
        "ba2a000000" (* mov edx, 42 *)
        "89542404" (* mov [esp+4], edx *)
        "8b5c2404" (* mov ebx, [esp+4] *)
        "85ff" (* test edi, edi *)
        "7408" (* je 0x33 *)
        "895c2404" (* mov [esp+4], ebx *)
        "eb01" (* jmp 0x32, keeping the join one block past the store *)
        "90" (* nop *)
        "47" (* inc edi *)
        "8b742404" (* mov esi, [esp+4] *)
        "c3" ]
      |> String.concat ""
      |> ByteArray.ofHexString
    let brew =
      Binaries.Binary(code, Architecture.Intel, WordSize.Bit32)
      |> Binaries.loadOne
    let cfg = brew.Functions[0UL].CFG
    let at addr =
      cfg.FindVertexBy(fun v -> v.VData.Internals.PPoint.Address = addr)
    brew.BinHandle, cfg, at

  let isRegular (v: VarPoint) =
    match v.VarKind with
    | Regular _ -> true
    | _ -> false

  let reg addr idx reg =
    { ProgramPoint = ProgramPoint(addr, idx)
      VarKind = Regular(Register.toRegID reg) }

  let mkConst (v: uint32) rt = BitVector(v, rt) |> ConstantDomain.Const

  let rec findVarDefFromStmts (stmts: _[]) vaddr idx addr kind =
    if idx < stmts.Length then
      match stmts[idx] with
      | (pp: ProgramPoint), SSA.Def(v, _) when v.Kind = kind ->
        if pp.Address = addr then Some v
        else findVarDefFromStmts stmts vaddr (idx + 1) addr kind
      | _, SSA.Phi(v, _) when v.Kind = kind ->
        if vaddr = addr then Some v
        else findVarDefFromStmts stmts vaddr (idx + 1) addr kind
      | _ ->
        findVarDefFromStmts stmts vaddr (idx + 1) addr kind
    else
      None

  let rec findSSAVarDef (ssaCFG: SSACFG) vidx addr kind =
    if vidx < ssaCFG.Vertices.Length then
      let v = ssaCFG.Vertices[vidx]
      let stmts = v.VData.Internals.Statements
      findVarDefFromStmts stmts v.VData.Internals.PPoint.Address 0 addr kind
      |> function
        | Some v -> v
        | None -> findSSAVarDef ssaCFG (vidx + 1) addr kind
    else
      failwith $"variable {kind} @ {addr:x} not found"

  let ssaReg ssaCFG r addr rt =
    let rid = Register.toRegID r
    let rstr = Register.toString r
    let k = SSA.RegVar(rt, rid, rstr)
    let v = findSSAVarDef ssaCFG 0 addr k
    SSASparseDataFlow.SSAVarPoint.RegularSSAVar
    <| { Kind = k; Identifier = v.Identifier }

  let ssaRegInitial r rt =
    let rid = Register.toRegID r
    let rstr = Register.toString r
    let k = SSA.RegVar(rt, rid, rstr)
    SSASparseDataFlow.SSAVarPoint.RegularSSAVar
    <| { Kind = k; Identifier = 0 }

  let ssaStk ssaCFG offset addr rt =
    let kind = SSA.StackVar(rt, offset)
    let v = findSSAVarDef ssaCFG 0 addr kind
    SSASparseDataFlow.SSAVarPoint.RegularSSAVar
    <| { Kind = v.Kind; Identifier = v.Identifier }

  /// Returns what the given SSA graph defines RBP as at the given address.
  let findRBPDefAt (g: SSACFG) addr =
    let rbp = Register.toRegID Register.RBP
    g.Vertices
    |> Array.collect (fun v -> v.VData.Internals.Statements)
    |> Array.pick (fun (pp, stmt) ->
      match stmt with
      | SSA.Def({ Kind = SSA.RegVar(_, rid, _) }, e)
        when pp.Address = addr && rid = rbp -> Some e
      | _ -> None)

  let irReg addr idx r =
    let rid = Register.toRegID r
    let pp = ProgramPoint(addr, idx)
    let varKind = Regular rid
    { ProgramPoint = pp; VarKind = varKind }

  let irStk addr idx offset =
    let pp = ProgramPoint(addr, idx)
    let varKind = StackLocal offset
    { ProgramPoint = pp; VarKind = varKind }

  let spp addr idx: SensitiveProgramPoint<int> =
    { ProgramPoint = ProgramPoint(addr, idx); ExecutionContext = 0 }

  let svp addr idx varKind: SensitiveVarPoint<int> =
    { SensitiveProgramPoint = spp addr idx; VarKind = varKind }

  let mkUntouchedReg r =
    Regular(Register.toRegID r)
    |> UntouchedValueDomain.RegisterTag
    |> UntouchedValueDomain.Untouched

  let cmp vp c = vp, c

  /// Computes constant propagation on the function at zero of the given brew
  /// without the block at the given address, then adds the block back and
  /// computes again, as CFG recovery would.
  let computeWithLateVertex (brew: MiddleEnd.BinaryBrew<_, _>) addr =
    let cfg = brew.Functions[0UL].CFG
    let late =
      cfg.FindVertexBy(fun b -> b.VData.Internals.PPoint.Address = addr)
    let preds, succs = cfg.GetPredEdges late, cfg.GetSuccEdges late
    cfg.RemoveVertex late
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    let dfa = cp :> IDataFlowComputable<_, _, _>
    dfa.Compute cfg |> ignore
    let v = cfg.AddVertex late.VData
    for e in preds do cfg.AddEdge(e.First, v, e.Label)
    for e in succs do cfg.AddEdge(v, e.Second, e.Label)
    cp.State.MarkVertexAsPending v
    for e in succs do cp.State.MarkVertexAsPending e.Second
    dfa.Compute cfg |> ignore
    cp.State

  /// Computes constant propagation on sample 7 without the block at 0x1d, then
  /// adds the block back and computes again, as CFG recovery would.
  let computeWithLateBlock () =
    computeWithLateVertex (Binaries.loadOne Binaries.sample7) 0x1DUL

  /// Computes constant propagation on the function at zero of the given brew
  /// without the edge from the block at program point `src` to the one at
  /// `dst`, then adds the edge back and computes again, marking its
  /// destination pending, as CFG recovery would.
  let computeWithLateEdge (brew: MiddleEnd.BinaryBrew<_, _>) src dst =
    let cfg = brew.Functions[0UL].CFG
    let at (pp: ProgramPoint) =
      cfg.FindVertexBy(fun b -> b.VData.Internals.PPoint = pp)
    let late = cfg.FindEdge(at src, at dst)
    cfg.RemoveEdge late
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    let dfa = cp :> IDataFlowComputable<_, _, _>
    dfa.Compute cfg |> ignore
    cfg.AddEdge(late.First, late.Second, late.Label)
    cp.State.MarkVertexAsPending late.Second
    dfa.Compute cfg |> ignore
    cp.State

  /// Loads MIPS code at 0x400000 that stores one in the slot at 0x10(sp) and
  /// two in the one at 0x14(sp), hands the address of the first to the
  /// function at 0x400034, which runs the given code, and loads the slots into
  /// v0 at 0x400020 and v1 at 0x400024 once the callee returns. The function
  /// saves ra at 0x1c(sp), above the slots, and restores it at 0x400028.
  let loadCallWithSlotAddress callee =
    [ "27bdffe0" (* addiu sp, sp, -0x20 *)
      "afbf001c" (* sw ra, 0x1c(sp) *)
      "24010001" (* addiu at, zero, 1 *)
      "a3a10010" (* sb at, 0x10(sp) *)
      "24010002" (* addiu at, zero, 2 *)
      "a3a10014" (* sb at, 0x14(sp) *)
      "04110006" (* bal 0x400034 *)
      "27a40010" (* addiu a0, sp, 0x10 *)
      "93a20010" (* lbu v0, 0x10(sp) *)
      "93a30014" (* lbu v1, 0x14(sp) *)
      "8fbf001c" (* lw ra, 0x1c(sp) *)
      "03e00008" (* jr ra *)
      "27bd0020" (* addiu sp, sp, 0x20 *) ]
    @ callee
    |> String.concat ""
    |> Binaries.loadMIPSAt 0x400000UL

  /// Computes constant propagation on the function at zero that the given
  /// x86 code starts with, written as the hex of its bytes.
  let computeX86 (code: string list) =
    let code = String.concat "" code |> ByteArray.ofHexString
    let brew =
      Binaries.Binary(code, Architecture.Intel, WordSize.Bit32)
      |> Binaries.loadOne
    let cfg = brew.Functions[0UL].CFG
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    (cp :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
    cp.State

  /// Reads what EAX holds past the instruction at the given address, which
  /// puts there what it loads.
  let readEAXAt addr (state: LowUIRSparseDataFlow.State<_>) =
    state.GetAbsValue(irReg addr 1 Register.EAX)

  /// Finds the definitions of the global variable of the given type at 0x5000
  /// that the instructions read, by the addresses of the ones that read it.
  let findDefsAt0x5000 rt (state: LowUIRSparseDataFlow.State<_>) =
    let kind = Global(rt, 0x5000UL)
    [ for KeyValue(u, def) in state.UseDefMap do
        if u.VarKind = kind then
          u.ProgramPoint.Address, def.ProgramPoint.Address
        else
          () ]

  /// Computes constant propagation on the function at 0x400000 of the given
  /// brew.
  let computeCallerAt0x400000 (brew: MiddleEnd.BinaryBrew<_, _>) =
    let cfg = brew.Functions[0x400000UL].CFG
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    (cp :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
    cp.State

  /// Reads what v0 and v1 hold once loaded in the given state of the code that
  /// loadCallWithSlotAddress loads.
  let readSlotsAfterCall (state: LowUIRSparseDataFlow.State<_>) =
    let valueAt addr r =
      let rid = FrontEnd.MIPS.Register.toRegID r
      let vp = { ProgramPoint = ProgramPoint(addr, 1); VarKind = Regular rid }
      state.GetAbsValue vp
    let v0 = valueAt 0x400020UL FrontEnd.MIPS.Register.R2
    let v1 = valueAt 0x400024UL FrontEnd.MIPS.Register.R3
    v0, v1

  /// Computes constant propagation on the code that loadCallWithSlotAddress
  /// loads with the given callee, and returns what v0 and v1 hold once loaded.
  let computeSlotsAfterCall callee =
    loadCallWithSlotAddress callee
    |> computeCallerAt0x400000
    |> readSlotsAfterCall

  /// Finds what the stack slot that the instruction at the given address reads
  /// holds as if no call wrote it, in the given state.
  let readSlotBeyondCalls (state: LowUIRSparseDataFlow.State<_>) addr =
    state.UseDefMap
    |> Seq.pick (fun (KeyValue(u, def)) ->
      match u.VarKind with
      | StackLocal _ when u.ProgramPoint.Address = addr -> Some def
      | _ -> None)
    |> state.TryGetAbsValueBeyondCalls

  /// Loads MIPS code at 0x400000 that stores one in the slot at 0x10(sp),
  /// hands its address to the function at 0x400040 three times in a loop,
  /// and loads the slot into v0 at 0x40002c once the loop ends. The callee
  /// writes a byte through the address.
  let loadLoopCallWithSlotAddress () =
    [ "27bdffe0" (* addiu sp, sp, -0x20 *)
      "afbf001c" (* sw ra, 0x1c(sp) *)
      "afb00018" (* sw s0, 0x18(sp) *)
      "24010001" (* addiu at, zero, 1 *)
      "a3a10010" (* sb at, 0x10(sp) *)
      "24100003" (* addiu s0, zero, 3 *)
      "04110009" (* bal 0x400040 *)
      "27a40010" (* addiu a0, sp, 0x10 *)
      "2610ffff" (* addiu s0, s0, -1 *)
      "1600fffc" (* bnez s0, 0x400018 *)
      "00000000" (* nop *)
      "93a20010" (* lbu v0, 0x10(sp) *)
      "8fb00018" (* lw s0, 0x18(sp) *)
      "8fbf001c" (* lw ra, 0x1c(sp) *)
      "03e00008" (* jr ra *)
      "27bd0020" (* addiu sp, sp, 0x20 *)
      "03e00008" (* jr ra *)
      "a0800000" (* sb zero, 0(a0) *) ]
    |> String.concat ""
    |> Binaries.loadMIPSAt 0x400000UL

#if !EMULATION
  let registerEquality () =
    (* cmp eax, ebx; jne 9; mov ecx, eax; mov edx, ebx; ret; ret *)
    let code = ByteArray.ofHexString "39d8750589c189dac3c3"
    Binaries.Binary(code, Architecture.Intel, WordSize.Bit32)
    |> Binaries.loadOne

  [<TestMethod>]
  member _.``Reaching Definitions Test 1``() =
    let brew = Binaries.loadOne Binaries.sample1
    let cfg = brew.Functions[0UL].CFG
    let dfa = ReachingDefinitionAnalysis() :> IDataFlowComputable<_, _, _>
    let state = dfa.Compute cfg
    let v = cfg.FindVertexBy(fun b -> b.VData.Internals.PPoint.Address = 0xEUL)
    (* v is the second vertex of the CFG. *)
    let rd = state.GetAbsValue v
    let ins = rd.Ins |> Set.filter isRegular
    let solution =
      [ reg 0x0UL 1 Register.EDX
        reg 0x4UL 1 Register.ESP
        reg 0x5UL 1 Register.ESI
        reg 0x5UL 2 Register.OF
        reg 0x5UL 3 Register.CF
        reg 0x5UL 4 Register.SF
        reg 0x5UL 5 Register.ZF
        reg 0x5UL 6 Register.PF
        reg 0x5UL 7 Register.AF
        reg 0x7UL 1 Register.ECX
        reg 0xAUL 4 Register.CF
        reg 0xAUL 5 Register.OF
        reg 0xAUL 6 Register.AF
        reg 0xAUL 7 Register.SF
        reg 0xAUL 8 Register.ZF
        reg 0xAUL 11 Register.PF ]
    Assert.AreEqual(Set.ofList solution, ins)
#endif

  [<TestMethod>]
  member _.``Reaching Definitions Test 2``() =
    let brew = Binaries.loadOne Binaries.sample4
    let cfg = brew.Functions[0UL].CFG
    let dfa = ReachingDefinitionAnalysis() :> IDataFlowComputable<_, _, _>
    let state = dfa.Compute cfg
    let v = cfg.FindVertexBy(fun b -> b.VData.Internals.PPoint.Address = 0x21UL)
    (* The sole definition of ECX lives in the innermost block, so it reaches
       the exit block only after two rounds of propagation. *)
    let rd = state.GetAbsValue v
    let ecx = Regular(Register.toRegID Register.ECX)
    let ins = rd.Ins |> Set.filter (fun vp -> vp.VarKind = ecx)
    Assert.AreEqual(Set.singleton (reg 0x15UL 1 Register.ECX), ins)

  [<TestMethod>]
  member _.``Reaching Definitions Test 3``() =
    let brew = Binaries.loadOne Binaries.sample4
    let cfg = brew.Functions[0UL].CFG
    let at addr =
      cfg.FindVertexBy(fun b -> b.VData.Internals.PPoint.Address = addr)
    let dfa = ReachingDefinitionAnalysis() :> IDataFlowComputable<_, _, _>
    dfa.Compute cfg |> ignore
    cfg.RemoveEdge(at 0x15UL, at 0xEUL)
    (* Cutting the back edge strands the sole definition of ECX, so reusing the
       instance must not carry the answer of the older graph over. *)
    let state = dfa.Compute cfg
    let rd = state.GetAbsValue(at 0x21UL)
    let ecx = Regular(Register.toRegID Register.ECX)
    let ins = rd.Ins |> Set.filter (fun vp -> vp.VarKind = ecx)
    Assert.AreEqual<Set<VarPoint>>(Set.empty, ins)

  [<TestMethod>]
  member _.``Use-Def Test 1``() =
    let brew = Binaries.loadOne Binaries.sample1
    let cfg = brew.Functions[0UL].CFG
    let chain = DataFlowChain.compute cfg IRLevel
    let vp = reg 0xEUL 1 Register.EDX
    let res = chain.UseDefChain |> Map.find vp |> Set.toArray
    let solution = [| reg 0x0UL 1 Register.EDX |]
    CollectionAssert.AreEqual(solution, res)

  [<TestMethod>]
  member _.``Use-Def Test 2``() =
    let brew = Binaries.loadOne Binaries.sample1
    let cfg = brew.Functions[0UL].CFG
    let chain = DataFlowChain.compute cfg DisasmLevel
    let vp = reg 0xEUL 0 Register.EDX
    let res = chain.UseDefChain |> Map.find vp |> Set.toArray
    let solution = [| reg 0x0UL 0 Register.EDX |]
    CollectionAssert.AreEqual(solution, res)

#if !EMULATION
  [<TestMethod>]
  member _.``Use-Def Test 3``() =
    let brew = Binaries.loadOne Binaries.sample1
    let cfg = brew.Functions[0UL].CFG
    let chain = DataFlowChain.compute cfg IRLevel
    let vp = reg 0x1AUL 1 Register.EDX
    let res = chain.UseDefChain |> Map.find vp |> Set.toArray
    let solution = [| reg 0x12UL 3 Register.EDX; reg 0x1AUL 3 Register.EDX |]
    CollectionAssert.AreEqual(solution, res)
#endif

  [<TestMethod>]
  member _.``SSA Constant Propagation Test 1``() =
    let brew = Binaries.loadOne Binaries.sample2
    let cfg = brew.Functions[0UL].CFG
    let lifter = SSALifterFactory.Create brew.BinHandle
    let promoter = SSAPromoterFactory.Create brew.BinHandle
    let g = (lifter.Lift cfg |> promoter.Promote).Graph
    let cp = SSAConstantPropagation brew.BinHandle
    let dfa = cp :> IDataFlowComputable<_, _, _>
    let state = dfa.Compute g
    [ ssaRegInitial Register.RSP 64<rt> |> cmp <| mkConst 0x80000000u 64<rt>
      ssaRegInitial Register.RBP 64<rt> |> cmp <| ConstantDomain.NotAConst
      ssaReg g Register.RSP 0x4UL 64<rt> |> cmp <| mkConst 0x7ffffff8u 64<rt>
      ssaReg g Register.RBP 0x5UL 64<rt> |> cmp <| mkConst 0x7ffffff8u 64<rt>
      ssaStk g (8 + 0xc) 0x11UL 32<rt> |> cmp <| mkConst 0x2u 32<rt>
      ssaStk g (8 + 0x8) 0x18UL 32<rt> |> cmp <| mkConst 0x3u 32<rt>
      ssaStk g (8 + 0xc) 0x21UL 32<rt> |> cmp <| mkConst 0x3u 32<rt>
      ssaStk g (8 + 0x8) 0x28UL 32<rt> |> cmp <| mkConst 0x2u 32<rt>
      ssaStk g (8 + 0xc) 0x2fUL 32<rt> |> cmp <| ConstantDomain.NotAConst
      ssaStk g (8 + 0x8) 0x2fUL 32<rt> |> cmp <| ConstantDomain.NotAConst
      ssaReg g Register.RAX 0x32UL 64<rt> |> cmp <| ConstantDomain.NotAConst
      ssaReg g Register.RDX 0x2fUL 64<rt> |> cmp <| ConstantDomain.NotAConst
      ssaReg g Register.RAX 0x35UL 64<rt> |> cmp <| ConstantDomain.NotAConst
      ssaReg g Register.RBP 0x3bUL 64<rt> |> cmp <| ConstantDomain.NotAConst
      ssaReg g Register.RSP 0x3bUL 64<rt> |> cmp <| mkConst 0x80000000u 64<rt>
      ssaReg g Register.RSP 0x3CUL 64<rt> |> cmp <| mkConst 0x80000008u 64<rt> ]
    |> List.iter (fun (var, ans) ->
      let out = state.GetAbsValue var
      Assert.AreEqual<ConstantDomain.Lattice>(ans, out))

  [<TestMethod>]
  member _.``SSA Def Lookup Test``() =
    let brew = Binaries.loadOne Binaries.sample2
    let cfg = brew.Functions[0UL].CFG
    let lifter = SSALifterFactory.Create brew.BinHandle
    let promoter = SSAPromoterFactory.Create brew.BinHandle
    let g = (lifter.Lift cfg |> promoter.Promote).Graph
    let cp = SSAConstantPropagation brew.BinHandle
    let rid = Register.toRegID Register.RSP
    let kind = SSA.RegVar(64<rt>, rid, Register.toString Register.RSP)
    (* Asking before Compute must answer None rather than trip over the SSA
       edges that the analysis has yet to build. *)
    let early = cp.State.TryGetSSADef { Kind = kind; Identifier = 1 }
    Assert.AreEqual<bool>(true, Option.isNone early)
    (cp :> IDataFlowComputable<_, _, _>).Compute g |> ignore
    let var = findSSAVarDef g 0 0x4UL kind
    Assert.AreEqual<bool>(true, cp.State.TryGetSSADef var |> Option.isSome)

  [<TestMethod>]
  member _.``SSA Constant Propagation Test 2``() =
    let brew = Binaries.loadOne Binaries.sample5
    let cfg = brew.Functions[0UL].CFG
    let lifter = SSALifterFactory.Create brew.BinHandle
    let promoter = SSAPromoterFactory.Create brew.BinHandle
    let g = (lifter.Lift cfg |> promoter.Promote).Graph
    let cp = SSAConstantPropagation brew.BinHandle
    let dfa = cp :> IDataFlowComputable<_, _, _>
    let state = dfa.Compute g
    (* A value read from memory is unknown, so joining it with a constant
       must not come out as that constant. *)
    [ ssaReg g Register.RAX 0x18UL 64<rt> |> cmp <| ConstantDomain.NotAConst
      ssaReg g Register.RBX 0x30UL 64<rt> |> cmp <| ConstantDomain.NotAConst ]
    |> List.iter (fun (var, ans) ->
      let out = state.GetAbsValue var
      Assert.AreEqual<ConstantDomain.Lattice>(ans, out))

  [<TestMethod>]
  member _.``SSA Constant Propagation Test 3``() =
    let brew = Binaries.loadOne Binaries.sample6
    let cfg = brew.Functions[0UL].CFG
    let lifter = SSALifterFactory.Create brew.BinHandle
    let promoter = SSAPromoterFactory.Create brew.BinHandle
    let g = (lifter.Lift cfg |> promoter.Promote).Graph
    let cp = SSAConstantPropagation brew.BinHandle
    let state = (cp :> IDataFlowComputable<_, _, _>).Compute g
    (* EAX comes in from the caller on one path, so joining it with 3 must
       not come out as 3. *)
    let vp = ssaReg g Register.EAX 0x9UL 32<rt>
    let out = state.GetAbsValue vp
    Assert.AreEqual<ConstantDomain.Lattice>(ConstantDomain.NotAConst, out)

#if !EMULATION
  [<TestMethod>]
  member _.``Constant Propagation Test 1``() =
    let brew = Binaries.loadOne Binaries.sample2
    let hdl = brew.BinHandle
    let cfg = brew.Functions[0UL].CFG
    let varDfa = ConstantPropagation(hdl, cfg.Vertices)
    let dfa = varDfa :> IDataFlowComputable<_, _, _>
    let state = dfa.Compute cfg
    let rbp = -8 (* stack offset of old rbp *)
    [ irStk 0xbUL 1 rbp |> cmp <| ConstantDomain.Undef
      irStk 0x11UL 1 (rbp - 0xc) |> cmp <| mkConst 0x2u 32<rt>
      irStk 0x18UL 1 (rbp - 0x8) |> cmp <| mkConst 0x3u 32<rt>
      irStk 0x21UL 1 (rbp - 0xc) |> cmp <| mkConst 0x3u 32<rt>
      irStk 0x28UL 1 (rbp - 0x8) |> cmp <| mkConst 0x2u 32<rt>
      irReg 0x2fUL 1 Register.RDX |> cmp <| ConstantDomain.NotAConst ]
    |> List.iter (fun (vp, ans) ->
      let out = state.GetAbsValue vp
      Assert.AreEqual<ConstantDomain.Lattice>(ans, out))

  [<TestMethod>]
  member _.``Constant Propagation Test 2``() =
    let brew = Binaries.loadOne Binaries.sample6
    let cfg = brew.Functions[0UL].CFG
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    let state = (cp :> IDataFlowComputable<_, _, _>).Compute cfg
    (* Same as above, on the LowUIR framework: the phi at 0x9 joins the
       caller's EAX with 3. *)
    let vp = irReg 0x9UL 0 Register.EAX
    let out = state.GetAbsValue vp
    Assert.AreEqual<ConstantDomain.Lattice>(ConstantDomain.NotAConst, out)
#endif

  [<TestMethod>]
  member _.``Evaluate only the queried definition and reuse its value``() =
    (* mov eax, 1; mov ebx, 2; ret *)
    let code = ByteArray.ofHexString "b801000000bb02000000c3"
    let brew =
      Binaries.Binary(code, Architecture.Intel, WordSize.Bit32)
      |> Binaries.loadOne
    let cfg = brew.Functions[0UL].CFG
    let mutable evaluations = []
    let scheme =
      { new LowUIRSparseDataFlow.IScheme<ConstantDomain.Lattice> with
          member _.GetBaseCase _ = ConstantDomain.NotAConst
          member _.EvalExpr(pp, _) =
            evaluations <- pp :: evaluations
            ConstantDomain.NotAConst }
    let lattice = ConstantDomain.createLattice ()
    let state =
      LowUIRSparseDataFlow.State(brew.BinHandle, lattice, scheme, true)
    for v in cfg.Vertices do state.MarkVertexAsPending v
    LowUIRSparseDataFlow.compute cfg state |> ignore
    Assert.AreEqual<ProgramPoint list>([], evaluations)
    let vp = irReg 0x5UL 1 Register.EBX
    Assert.AreEqual(ConstantDomain.NotAConst, state.GetAbsValue vp)
    LowUIRSparseDataFlow.compute cfg state |> ignore
    Assert.AreEqual(ConstantDomain.NotAConst, state.GetAbsValue vp)
    Assert.AreEqual<ProgramPoint list>([ vp.ProgramPoint ], evaluations)

  [<TestMethod>]
  member _.``Constant Propagation Test 3``() =
    let brew = Binaries.loadOne Binaries.sample9
    let cfg = brew.Functions[0UL].CFG
    (* Gap analysis makes 0x8 a root as well, after which no root dominates
       0xa alone. Both of its predecessors still clear ECX before it. *)
    let v8 = cfg.FindVertexBy(fun v -> v.VData.Internals.PPoint.Address = 0x8UL)
    cfg.AddRoot v8
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    let state = (cp :> IDataFlowComputable<_, _, _>).Compute cfg
    let out = state.GetAbsValue(irReg 0xaUL 1 Register.EAX)
    Assert.AreEqual<ConstantDomain.Lattice>(mkConst 0u 32<rt>, out)

  [<TestMethod>]
  member _.``Constant Propagation Test 4``() =
    let brew = Binaries.loadOne Binaries.sample11
    let cfg = brew.Functions[0UL].CFG
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    let state = (cp :> IDataFlowComputable<_, _, _>).Compute cfg
    (* Only the loader writes the image, so both loads of ECX read the word
       that it holds at 0x16, and the phi at 0x6 joins one constant. *)
    let out = state.GetAbsValue(irReg 0x13UL 1 Register.EAX)
    Assert.AreEqual<ConstantDomain.Lattice>(mkConst 0x12345678u 32<rt>, out)

  [<TestMethod>]
  member _.``Constant Propagation Test 5``() =
    let brew = Binaries.loadAt 0x80000000UL Binaries.sample12
    let cfg = brew.Functions[0x80000000UL].CFG
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    let state = (cp :> IDataFlowComputable<_, _, _>).Compute cfg
    (* The argument comes from the caller, not from the image, although the
       data flow names its slot by an address that the image covers. *)
    let out = state.GetAbsValue(irReg 0x80000000UL 1 Register.EAX)
    Assert.AreEqual<ConstantDomain.Lattice>(ConstantDomain.NotAConst, out)

  [<TestMethod>]
  member _.``Constant Propagation Test 6``() =
    let brew = Binaries.loadAt 0x7fffffe0UL Binaries.sample13
    let cfg = brew.Functions[0x7fffffe0UL].CFG
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    let state = (cp :> IDataFlowComputable<_, _, _>).Compute cfg
    (* The store writes the stack, which lies wherever the stack pointer
       points, so the load still reads the word that the image holds. *)
    let out = state.GetAbsValue(irReg 0x7fffffe8UL 1 Register.EAX)
    Assert.AreEqual<ConstantDomain.Lattice>(mkConst 0x12345678u 32<rt>, out)

  /// MIPS reads zero from its zero register, whose initial value no
  /// instruction replaces.
  [<TestMethod>]
  member _.``Constant Propagation reads the MIPS zero register as zero``() =
    (* addiu v0, zero, 6 ; jr ra ; nop *)
    let brew = Binaries.loadMIPSAt 0x400000UL "2402000603e0000800000000"
    let cfg = brew.Functions[0x400000UL].CFG
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    let state = (cp :> IDataFlowComputable<_, _, _>).Compute cfg
    let v0 = Regular(FrontEnd.MIPS.Register.toRegID FrontEnd.MIPS.Register.R2)
    let vp = { ProgramPoint = ProgramPoint(0x400000UL, 1); VarKind = v0 }
    let six = mkConst 6u 32<rt>
    Assert.AreEqual<ConstantDomain.Lattice>(six, state.GetAbsValue vp)

  /// A MIPS PIC function finds gp from t9, which holds its own address on
  /// entry when the data flow is told which function it runs in.
  [<TestMethod>]
  member _.``Constant Propagation gives t9 the MIPS function address``() =
    (* lui gp, 0x1 ; addu gp, gp, t9 ; jr ra ; nop *)
    let hex = "3c1c00010399e02103e0000800000000"
    let brew = Binaries.loadMIPSAt 0x400000UL hex
    let hdl = brew.BinHandle
    let cfg = brew.Functions[0x400000UL].CFG
    let gp = Regular(FrontEnd.MIPS.Register.toRegID FrontEnd.MIPS.Register.R28)
    let vp = { ProgramPoint = ProgramPoint(0x400004UL, 1); VarKind = gp }
    let provider = RegisterInitialValueProvider.createForFunction hdl 0x400000UL
    let cp = ConstantPropagation(hdl, cfg.Vertices, provider)
    let state = (cp :> IDataFlowComputable<_, _, _>).Compute cfg
    let gpValue = mkConst 0x410000u 32<rt>
    Assert.AreEqual<ConstantDomain.Lattice>(gpValue, state.GetAbsValue vp)

  /// A register that holds an address outside the GOT may walk memory in a
  /// loop, and a CFG that still lacks the way back shows only its first pass,
  /// so a load through it reads nothing, though the register holds a
  /// constant and only the loader writes where it points.
  [<TestMethod>]
  member _.``Constant Propagation loads nothing outside the GOT``() =
    (* lui v1, 0x40 ; lw v0, 0x10(v1) ; jr ra ; nop ; .word 0x12345678 *)
    let hex = "3c0300408c62001003e000080000000012345678"
    let brew = Binaries.loadMIPSAt 0x400000UL hex
    let cfg = brew.Functions[0x400000UL].CFG
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    let state = (cp :> IDataFlowComputable<_, _, _>).Compute cfg
    let v0 = Regular(FrontEnd.MIPS.Register.toRegID FrontEnd.MIPS.Register.R2)
    let vp = { ProgramPoint = ProgramPoint(0x400004UL, 1); VarKind = v0 }
    let top = ConstantDomain.NotAConst
    Assert.AreEqual<ConstantDomain.Lattice>(top, state.GetAbsValue vp)

  /// A load through a byte that the code loads through an argument reads
  /// what no one knows, rather than nothing yet, which a phi would drop for a
  /// constant that another path brings.
  [<TestMethod>]
  member _.``Constant Propagation loads nothing through a loaded byte``() =
    (* lbu v1, 0(a0) ; lw v0, 0(v1) ; jr ra ; nop *)
    let hex = "908300008c62000003e0000800000000"
    let brew = Binaries.loadMIPSAt 0x400000UL hex
    let cfg = brew.Functions[0x400000UL].CFG
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    let state = (cp :> IDataFlowComputable<_, _, _>).Compute cfg
    let v0 = Regular(FrontEnd.MIPS.Register.toRegID FrontEnd.MIPS.Register.R2)
    let vp = { ProgramPoint = ProgramPoint(0x400004UL, 1); VarKind = v0 }
    let top = ConstantDomain.NotAConst
    Assert.AreEqual<ConstantDomain.Lattice>(top, state.GetAbsValue vp)

  /// CFG recovery hands new blocks over in no particular order, so a load
  /// through gp may come before the block that sets gp. It then reads nothing
  /// yet, rather than what no one knows, and reads the GOT once gp is known.
  [<TestMethod>]
  member _.``Constant Propagation loads through gp that it learns late``() =
    (* lui gp, 0x43 ; b 0x400530 ; addiu gp, gp, -0x7ff0 ; nop
       lw v0, -0x7fe8(gp) ; jr ra ; nop *)
    let hex = "3c1c004310000002279c8010000000008f82801803e0000800000000"
    let hdl = Binaries.loadPatchedMIPS "elf_mips32" 0x520 hex
    let cfg = MiddleEnd.BinaryBrew(hdl).Functions[0x400520UL].CFG
    let lateFirst =
      cfg.Vertices
      |> Array.sortByDescending _.VData.Internals.BlockAddress
    let cp = ConstantPropagation(hdl, lateFirst)
    let state = (cp :> IDataFlowComputable<_, _, _>).Compute cfg
    let v0 = Regular(FrontEnd.MIPS.Register.toRegID FrontEnd.MIPS.Register.R2)
    let vp = { ProgramPoint = ProgramPoint(0x400530UL, 1); VarKind = v0 }
    let gotEntry = mkConst 0x400520u 32<rt>
    Assert.AreEqual<ConstantDomain.Lattice>(gotEntry, state.GetAbsValue vp)

  /// A write to some of the bytes of a global variable leaves the rest of it
  /// as it was, so the variable no longer holds a value that one write tells.
  [<TestMethod>]
  member _.``Constant Propagation mixes no widths of a global``() =
    [ "c7050050000001020304" (* mov dword ptr [0x5000], 0x4030201 *)
      "c6050050000009" (* mov byte ptr [0x5000], 9 *)
      "a100500000" (* mov eax, [0x5000] *)
      "c3" (* ret *) ]
    |> computeX86
    |> readEAXAt 0x11UL
    |> fun v -> Assert.AreEqual<_>(ConstantDomain.NotAConst, v)

  [<TestMethod>]
  member _.``Constant Propagation sees a write amid a global``() =
    [ "c7050050000001020304" (* mov dword ptr [0x5000], 0x4030201 *)
      "c6050250000009" (* mov byte ptr [0x5002], 9 *)
      "a100500000" (* mov eax, [0x5000] *)
      "c3" (* ret *) ]
    |> computeX86
    |> readEAXAt 0x11UL
    |> fun v -> Assert.AreEqual<_>(ConstantDomain.NotAConst, v)

  [<TestMethod>]
  member _.``Constant Propagation keeps a global past its neighbor``() =
    [ "c7050050000001020304" (* mov dword ptr [0x5000], 0x4030201 *)
      "c7050450000002000000" (* mov dword ptr [0x5004], 2 *)
      "a100500000" (* mov eax, [0x5000] *)
      "c3" (* ret *) ]
    |> computeX86
    |> readEAXAt 0x14UL
    |> fun v -> Assert.AreEqual<_>(mkConst 0x4030201u 32<rt>, v)

  [<TestMethod>]
  member _.``Constant Propagation reads a part of a global``() =
    [ "c7050050000001020304" (* mov dword ptr [0x5000], 0x4030201 *)
      "0fb60502500000" (* movzx eax, byte ptr [0x5002] *)
      "c3" (* ret *) ]
    |> computeX86
    |> readEAXAt 0xaUL
    |> fun v -> Assert.AreEqual<_>(mkConst 3u 32<rt>, v)

  /// The byte at the lowest address of a big-endian value is its highest one.
  [<TestMethod>]
  member _.``Constant Propagation reads a part of a big-endian global``() =
    let code =
      [ "23fc0102030400005000" (* move.l #0x1020304, 0x5000.l *)
        "7000" (* moveq #0, d0 *)
        "103900005002" (* move.b 0x5002.l, d0 *)
        "4e75" (* rts *) ]
      |> String.concat ""
      |> ByteArray.ofHexString
    let brew =
      Binaries.Binary(code, Architecture.M68K, WordSize.Bit32)
      |> Binaries.loadOne
    let cfg = brew.Functions[0UL].CFG
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    (cp :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
    let d0 = FrontEnd.M68K.Register.toRegID FrontEnd.M68K.Register.D0
    let stmts = cfg.Roots[0] |> cp.State.GetStmtInfos
    let pp =
      stmts
      |> Array.findBack (fun (stmt, pp) ->
        match stmt with
        | LowUIR.Put(Dst = LowUIR.Var(RegisterID = rid)) ->
          rid = d0 && pp.Address = 0xcUL
        | _ ->
          false)
      |> snd
    let v = cp.State.GetAbsValue { ProgramPoint = pp; VarKind = Regular d0 }
    Assert.AreEqual<_>(mkConst 3u 32<rt>, v)

  /// The complete maps tell the same definitions of a global variable as the
  /// lookups on demand: the last write that overlaps it on the way.
  [<TestMethod>]
  member _.``Full maps link a global to the writes that overlap it``() =
    [ "c7050050000001020304" (* mov dword ptr [0x5000], 0x4030201 *)
      "a100500000" (* mov eax, [0x5000] *)
      "85c0" (* test eax, eax *)
      "7407" (* je 0x1a *)
      "c6050350000009" (* mov byte ptr [0x5003], 9 *)
      "a100500000" (* mov eax, [0x5000] *)
      "c3" (* ret *) ]
    |> computeX86
    |> fun state ->
      let phi = 0x1aUL
      Assert.AreEqual<_>([ 0xaUL, 0x0UL; phi, phi ],
                         findDefsAt0x5000 32<rt> state |> List.sort
                         |> List.filter (fun (u, d) -> u <> phi || d = phi))
      let join =
        state.PhiInfos.Keys
        |> Seq.find (fun v -> v.VData.Internals.PPoint.Address = phi)
      let phis = state.PhiInfos[join]
      let operands = phis[Global(32<rt>, 0x5000UL)].Values
      let writers = operands |> Seq.map _.ProgramPoint.Address |> Seq.sort
      Assert.AreEqual<_>([ 0x0UL; 0x13UL ], List.ofSeq writers)

  /// Any function may write a global variable, with no pointer to it from its
  /// caller, so a call leaves nothing known of it.
  [<TestMethod>]
  member _.``Constant Propagation forgets a global across a call``() =
    [ "c7050050000001000000" (* mov dword ptr [0x5000], 1 *)
      "e806000000" (* call 0x15 *)
      "a100500000" (* mov eax, [0x5000] *)
      "c3" (* ret *)
      "c3" (* ret *) ]
    |> computeX86
    |> readEAXAt 0xfUL
    |> fun v -> Assert.AreEqual<_>(ConstantDomain.NotAConst, v)

  /// What only the loader writes stays as it is across a call, as a raw image
  /// does, which is code as a whole.
  [<TestMethod>]
  member _.``Constant Propagation keeps read-only memory across a call``() =
    [ "a100000000" (* mov eax, [0] *)
      "e806000000" (* call 0x10 *)
      "a100000000" (* mov eax, [0] *)
      "c3" (* ret *)
      "c3" (* ret *) ]
    |> computeX86
    |> readEAXAt 0xaUL
    |> fun v -> Assert.AreEqual<_>(mkConst 0xa1u 32<rt>, v)

  [<TestMethod>]
  member _.``Constant Propagation forgets a global at a store anywhere``() =
    [ "c7050050000001000000" (* mov dword ptr [0x5000], 1 *)
      "c70102000000" (* mov dword ptr [ecx], 2 *)
      "a100500000" (* mov eax, [0x5000] *)
      "c3" (* ret *) ]
    |> computeX86
    |> readEAXAt 0x10UL
    |> fun v -> Assert.AreEqual<_>(ConstantDomain.NotAConst, v)

  [<TestMethod>]
  member _.``Constant Propagation keeps a global past a store on the stack``() =
    [ "c7050050000001000000" (* mov dword ptr [0x5000], 1 *)
      "c74424fc02000000" (* mov dword ptr [esp-4], 2 *)
      "a100500000" (* mov eax, [0x5000] *)
      "c3" (* ret *) ]
    |> computeX86
    |> readEAXAt 0x12UL
    |> fun v -> Assert.AreEqual<_>(mkConst 1u 32<rt>, v)

  /// A block that writes anywhere leaves nothing known of a global variable
  /// even where the analysis meets it only after it has read the variable.
  [<TestMethod>]
  member _.``Constant Propagation forgets a global at a late store``() =
    let code =
      [ "c7050050000001000000" (* mov dword ptr [0x5000], 1 *)
        "85c0" (* test eax, eax *)
        "7406" (* je 0x14 *)
        "c70102000000" (* mov dword ptr [ecx], 2 *)
        "a100500000" (* mov eax, [0x5000] *)
        "c3" (* ret *) ]
      |> String.concat ""
      |> ByteArray.ofHexString
    let brew =
      Binaries.Binary(code, Architecture.Intel, WordSize.Bit32)
      |> Binaries.loadOne
    let v = computeWithLateVertex brew 0xeUL |> readEAXAt 0x14UL
    Assert.AreEqual<_>(ConstantDomain.NotAConst, v)

  [<TestMethod>]
  member _.``Full maps link a global to the call that may write it``() =
    [ "c7050050000001000000" (* mov dword ptr [0x5000], 1 *)
      "e806000000" (* call 0x15 *)
      "a100500000" (* mov eax, [0x5000] *)
      "c3" (* ret *)
      "c3" (* ret *) ]
    |> computeX86
    |> fun state ->
      let kind = Global(32<rt>, 0x5000UL)
      let def = state.UseDefMap[{ ProgramPoint = ProgramPoint(0xfUL, 1)
                                  VarKind = kind }]
      Assert.AreEqual<bool>(true, def.ProgramPoint.HasCallSite)
      let reader =
        state.PerVertexIncomingDefs.Keys
        |> Seq.find (fun v -> v.VData.Internals.PPoint.Address = 0xfUL)
      Assert.AreEqual<VarPoint>(def, state.PerVertexIncomingDefs[reader][kind])

  [<TestMethod>]
  member _.``Constant Propagation names a global reached from the PC``() =
    let brew =
      [ "c705f64f000001000000" (* mov dword ptr [rip+0x4ff6], 1, 0x5000 *)
        "8b05f04f0000" (* mov eax, [rip+0x4ff0], 0x5000 *)
        "c3" (* ret *) ]
      |> String.concat ""
      |> Binaries.loadX64
    let cfg = brew.Functions[0UL].CFG
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    (cp :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
    let v = cp.State.GetAbsValue(irReg 0xaUL 1 Register.RAX)
    Assert.AreEqual<_>(mkConst 1u 64<rt>, v)

  /// The startup code of a RISC-V program loads the global pointer into gp
  /// first, or calls the function that does.
  [<TestMethod>]
  member _.``The startup code tells the RISCV global pointer``() =
    let readGP (code: string list) =
      let brew = Binaries.loadRISCVAt 0x10000UL (String.concat "" code)
      let provider = RegisterInitialValueProvider.create brew.BinHandle
      FrontEnd.RISCV.Register.toRegID FrontEnd.RISCV.Register.X3
      |> provider.TryGetInitialValue
    let load =
      [ "97210000" (* auipc gp, 2 *)
        "938101ff" (* addi gp, gp, -0x10 *)
        "67800000" (* ret *) ]
    let call =
      [ "ef008000" (* jal ra, 0x10008 *)
        "67800000" (* ret *) ]
    Assert.AreEqual<_>(Some(BitVector(0x11ff0UL, 64<rt>)), readGP load)
    Assert.AreEqual<_>(Some(BitVector(0x11ff8UL, 64<rt>)), readGP (call @ load))
    Assert.AreEqual<_>(None, readGP call)

  /// PA-RISC code reaches its data from DP, which holds the address that
  /// DT_PLTGOT gives throughout, while GR19 does only on entry to a function.
  [<TestMethod>]
  member _.``DT_PLTGOT tells the PA-RISC data pointers``() =
    let hdl = Binaries.loadPARISC "elf_parisc"
    let throughout = RegisterInitialValueProvider.create hdl
    let onEntry = RegisterInitialValueProvider.createForFunction hdl 0x10000UL
    let pltgot = Some(BitVector(0x12000UL, 32<rt>))
    let valueOf (provider: IRegisterInitialValueProvider) r =
      FrontEnd.PARISC.Register.toRegID r |> provider.TryGetInitialValue
    let dp, gr19 = FrontEnd.PARISC.Register.GR27, FrontEnd.PARISC.Register.GR19
    let both = [ dp; gr19 ]
    Assert.AreEqual<_>([ pltgot; None ], List.map (valueOf throughout) both)
    Assert.AreEqual<_>([ pltgot; pltgot ], List.map (valueOf onEntry) both)

  /// A callee may write through the address of a slot that its caller hands
  /// it, so the caller no longer knows what it stored in the bytes that the
  /// callee writes there, though it does know what it stored past them.
  [<TestMethod>]
  member _.``Constant Propagation forgets the bytes that a callee writes``() =
    let callee =
      [ "03e00008" (* jr ra *)
        "a0800000" (* sb zero, 0(a0) *) ]
    let v0, v1 = computeSlotsAfterCall callee
    Assert.AreEqual<ConstantDomain.Lattice>(ConstantDomain.NotAConst, v0)
    Assert.AreEqual<ConstantDomain.Lattice>(mkConst 2u 32<rt>, v1)

  /// Checks that a released state holds no statement, and that it gives what
  /// it gave before once every vertex is pending again, as CFG recovery brings
  /// back the state of a function that it released. What the callee writes
  /// rests on the facts of the stack that the vertices note when pending.
  [<TestMethod>]
  member _.``Constant Propagation computes again after a release``() =
    let callee =
      [ "03e00008" (* jr ra *)
        "a0800000" (* sb zero, 0(a0) *) ]
    let brew = loadCallWithSlotAddress callee
    let cfg = brew.Functions[0x400000UL].CFG
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    let dfa = cp :> IDataFlowComputable<_, _, _>
    dfa.Compute cfg |> ignore
    cp.State.Release()
    Assert.AreEqual<int>(0, cp.State.StmtOfBBLs.Count)
    for v in cfg.Vertices do cp.State.MarkVertexAsPending v
    dfa.Compute cfg |> ignore
    let v0, v1 = readSlotsAfterCall cp.State
    Assert.AreEqual<ConstantDomain.Lattice>(ConstantDomain.NotAConst, v0)
    Assert.AreEqual<ConstantDomain.Lattice>(mkConst 2u 32<rt>, v1)

  /// A slot stays as it was across a callee that writes nothing through the
  /// address of the slot.
  [<TestMethod>]
  member _.``Constant Propagation keeps a slot a callee does not write``() =
    let callee =
      [ "03e00008" (* jr ra *)
        "00000000" (* nop *) ]
    let v0, v1 = computeSlotsAfterCall callee
    Assert.AreEqual<ConstantDomain.Lattice>(mkConst 1u 32<rt>, v0)
    Assert.AreEqual<ConstantDomain.Lattice>(mkConst 2u 32<rt>, v1)

  /// A data flow that tracks no call clobbers keeps every slot across a call,
  /// even one whose callee writes through the address of the slot.
  [<TestMethod>]
  member _.``Constant Propagation can keep every slot across calls``() =
    let callee =
      [ "03e00008" (* jr ra *)
        "a0800000" (* sb zero, 0(a0) *) ]
    let brew = loadCallWithSlotAddress callee
    let cfg = brew.Functions[0x400000UL].CFG
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    cp.State.TracksCallClobbers <- false
    (cp :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
    let v0, v1 = readSlotsAfterCall cp.State
    Assert.AreEqual<ConstantDomain.Lattice>(mkConst 1u 32<rt>, v0)
    Assert.AreEqual<ConstantDomain.Lattice>(mkConst 2u 32<rt>, v1)

  /// A callee that writes through the address of a slot at an index may write
  /// the slots from there up to the ones in which its caller saves registers.
  [<TestMethod>]
  member _.``Constant Propagation forgets slots a callee indexes from``() =
    let callee =
      [ "00854021" (* addu t0, a0, a1 *)
        "03e00008" (* jr ra *)
        "a1000000" (* sb zero, 0(t0) *) ]
    let v0, v1 = computeSlotsAfterCall callee
    Assert.AreEqual<ConstantDomain.Lattice>(ConstantDomain.NotAConst, v0)
    Assert.AreEqual<ConstantDomain.Lattice>(ConstantDomain.NotAConst, v1)

  /// MIPS copies a register by oring it with zero, so `move a0, sp` hands the
  /// callee the address of the slot at 0(sp) as well.
  [<TestMethod>]
  member _.``Constant Propagation forgets a slot that an or hands on``() =
    let state =
      [ "27bdffe0" (* addiu sp, sp, -0x20 *)
        "afbf001c" (* sw ra, 0x1c(sp) *)
        "24010001" (* addiu at, zero, 1 *)
        "a3a10000" (* sb at, 0(sp) *)
        "04110005" (* bal 0x400028 *)
        "03a02025" (* or a0, sp, zero *)
        "93a20000" (* lbu v0, 0(sp) *)
        "8fbf001c" (* lw ra, 0x1c(sp) *)
        "03e00008" (* jr ra *)
        "27bd0020" (* addiu sp, sp, 0x20 *)
        "03e00008" (* jr ra *)
        "a0800000" (* sb zero, 0(a0) *) ]
      |> String.concat ""
      |> Binaries.loadMIPSAt 0x400000UL
      |> computeCallerAt0x400000
    let v0 = FrontEnd.MIPS.Register.toRegID FrontEnd.MIPS.Register.R2
    let pp = ProgramPoint(0x400018UL, 1)
    let loaded = state.GetAbsValue { ProgramPoint = pp; VarKind = Regular v0 }
    Assert.AreEqual<ConstantDomain.Lattice>(ConstantDomain.NotAConst, loaded)

  /// MIPS builds a constant too wide for an immediate with lui and ori, as
  /// the size of a big frame and the offset of a slot in it, and reaches the
  /// slot through the register that it adds the stack pointer to.
  [<TestMethod>]
  member _.``Constant Propagation finds a slot that ori offsets``() =
    let state =
      [ "3c010001" (* lui at, 0x1 *)
        "34210020" (* ori at, at, 0x20 *)
        "03a1e823" (* subu sp, sp, at *)
        "24030007" (* addiu v1, zero, 7 *)
        "3c080001" (* lui t0, 0x1 *)
        "35080010" (* ori t0, t0, 0x10 *)
        "011d4021" (* addu t0, t0, sp *)
        "ad030000" (* sw v1, 0(t0) *)
        "3c090001" (* lui t1, 0x1 *)
        "35290010" (* ori t1, t1, 0x10 *)
        "013d4821" (* addu t1, t1, sp *)
        "8d220000" (* lw v0, 0(t1) *)
        "3c010001" (* lui at, 0x1 *)
        "34210020" (* ori at, at, 0x20 *)
        "03a1e821" (* addu sp, sp, at *)
        "03e00008" (* jr ra *)
        "00000000" (* nop *) ]
      |> String.concat ""
      |> Binaries.loadMIPSAt 0x400000UL
      |> computeCallerAt0x400000
    let v0 = FrontEnd.MIPS.Register.toRegID FrontEnd.MIPS.Register.R2
    let pp = ProgramPoint(0x40002cUL, 1)
    let loaded = state.GetAbsValue { ProgramPoint = pp; VarKind = Regular v0 }
    Assert.AreEqual<ConstantDomain.Lattice>(mkConst 7u 32<rt>, loaded)

  /// An address that an instruction reaches from the stack pointer goes into
  /// another register for the code to pass on or to walk, and a walk in a loop
  /// that the CFG does not show yet would make the register look as if it held
  /// one slot, so a load through it reads no slot.
  [<TestMethod>]
  member _.``Constant Propagation reads no slot through a taken address``() =
    let state =
      [ "27bdffe0" (* addiu sp, sp, -0x20 *)
        "afa00008" (* sw zero, 8(sp) *)
        "27a40008" (* addiu a0, sp, 8 *)
        "8c820000" (* lw v0, 0(a0) *)
        "03e00008" (* jr ra *)
        "27bd0020" (* addiu sp, sp, 0x20 *) ]
      |> String.concat ""
      |> Binaries.loadMIPSAt 0x400000UL
      |> computeCallerAt0x400000
    let v0 = FrontEnd.MIPS.Register.toRegID FrontEnd.MIPS.Register.R2
    let pp = ProgramPoint(0x40000cUL, 1)
    let loaded = state.GetAbsValue { ProgramPoint = pp; VarKind = Regular v0 }
    Assert.AreEqual<ConstantDomain.Lattice>(ConstantDomain.NotAConst, loaded)

  [<TestMethod>]
  member _.``Evaluate a frame pointer definition only on demand``() =
    (* mov ebp, ebx; mov ecx, ebp; ret *)
    let code = ByteArray.ofHexString "89dd89e9c3"
    let brew =
      Binaries.Binary(code, Architecture.Intel, WordSize.Bit32)
      |> Binaries.loadOne
    let cfg = brew.Functions[0UL].CFG
    let value = BitVector(42u, 32<rt>)
    let mutable reads = 0
    let provider =
      { new IRegisterInitialValueProvider with
          member _.TryGetInitialValue rid =
            if rid = Register.toRegID Register.EBX then
              reads <- reads + 1
              Some value
            else
              None }
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices, provider)
    let compute () =
      (cp :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
    let ebp = Register.toRegID Register.EBP
    let reg = brew.BinHandle.RegisterFactory.GetRegVar ebp
    let query () = cp.State.EvaluateAddressExpr(ProgramPoint(2UL, 1), reg)
    compute ()
    Assert.AreEqual(0, reads)
    Assert.AreEqual(AddressDomain.Offset value, query ())
    compute ()
    Assert.AreEqual(AddressDomain.Offset value, query ())
    Assert.AreEqual(1, reads)

  /// What a register holds on entry is no known address, so a register that
  /// holds either that or the address of a slot holds no known one, and the
  /// store through it names no slot.
  [<TestMethod>]
  member _.``Address domain knows no register on entry``() =
    let brew =
      [ "27bdffe0" (* addiu sp, sp, -0x20 *)
        "14800003" (* bnez a0, 0x400014 *)
        "00000000" (* nop *)
        "24080008" (* addiu t0, zero, 8 *)
        "011d2021" (* addu a0, t0, sp *)
        "ac800000" (* sw zero, 0(a0) *)
        "03e00008" (* jr ra *)
        "27bd0020" (* addiu sp, sp, 0x20 *) ]
      |> String.concat ""
      |> Binaries.loadMIPSAt 0x400000UL
    let state = computeCallerAt0x400000 brew
    let a0 = FrontEnd.MIPS.Register.toRegID FrontEnd.MIPS.Register.R4
    let a0Var = brew.BinHandle.RegisterFactory.GetRegVar a0
    let addr = state.EvaluateAddressExpr(ProgramPoint(0x400014UL, 1), a0Var)
    Assert.AreEqual<AddressDomain.Lattice>(AddressDomain.NotAConst, addr)

  /// A slot that a callee may write still tells what it holds if the callee
  /// does not: what the function stores there before the call.
  [<TestMethod>]
  member _.``Constant Propagation finds a slot as if no call wrote it``() =
    let callee =
      [ "03e00008" (* jr ra *)
        "a0800000" (* sb zero, 0(a0) *) ]
    let state = loadCallWithSlotAddress callee |> computeCallerAt0x400000
    let slot = readSlotBeyondCalls state 0x400020UL
    let expected = Some(mkConst 1u 8<rt>)
    Assert.AreEqual<ConstantDomain.Lattice option>(expected, slot)

  /// A call in a loop may write a slot that the loop reads back in, so the
  /// slot reaches the call both from before the loop and from the call itself.
  [<TestMethod>]
  member _.``Constant Propagation finds a slot past a call in a loop``() =
    let state = loadLoopCallWithSlotAddress () |> computeCallerAt0x400000
    let v0 = FrontEnd.MIPS.Register.toRegID FrontEnd.MIPS.Register.R2
    let pp = ProgramPoint(0x40002cUL, 1)
    let loaded = state.GetAbsValue { ProgramPoint = pp; VarKind = Regular v0 }
    let slot = readSlotBeyondCalls state 0x40002cUL
    let expected = Some(mkConst 1u 8<rt>)
    Assert.AreEqual<ConstantDomain.Lattice>(ConstantDomain.NotAConst, loaded)
    Assert.AreEqual<ConstantDomain.Lattice option>(expected, slot)

  /// RISCV reads zero from x0, whose initial value no instruction replaces.
  [<TestMethod>]
  member _.``Constant Propagation reads the RISCV zero register as zero``() =
    (* c.li a0, 6 ; c.jr ra *)
    let brew = Binaries.loadRISCVAt 0x10000UL "19458280"
    let cfg = brew.Functions[0x10000UL].CFG
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    let state = (cp :> IDataFlowComputable<_, _, _>).Compute cfg
    let a0 = FrontEnd.RISCV.Register.X10
    let a0 = Regular(FrontEnd.RISCV.Register.toRegID a0)
    let vp = { ProgramPoint = ProgramPoint(0x10000UL, 1); VarKind = a0 }
    let six = mkConst 6u 64<rt>
    Assert.AreEqual<ConstantDomain.Lattice>(six, state.GetAbsValue vp)

  /// RISCV puts x0 onto itself at every jump that links nothing, which leaves
  /// what x0 holds as it is, so x0 is still zero where such a jump meets the
  /// way around it.
  [<TestMethod>]
  member _.``Address domain keeps the RISCV zero register past a jump``() =
    let brew =
      [ "19c1" (* c.beqz a0, 0x10006 *)
        "8545" (* c.li a1, 1 *)
        "11a0" (* c.j 0x10008 *)
        "8945" (* c.li a1, 2 *)
        "91c1" (* 0x10008: c.beqz a1, 0x1000c *)
        "0145" (* c.li a0, 0 *)
        "8280" (* c.jr ra *) ]
      |> String.concat ""
      |> Binaries.loadRISCVAt 0x10000UL
    let cfg = brew.Functions[0x10000UL].CFG
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    (cp :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
    let state = cp.State
    let x0 = FrontEnd.RISCV.Register.toRegID FrontEnd.RISCV.Register.X0
    let x0Var = brew.BinHandle.RegisterFactory.GetRegVar x0
    let addr = state.EvaluateAddressExpr(ProgramPoint(0x10008UL, 1), x0Var)
    let zero = AddressDomain.Const(BitVector.Zero 64<rt>)
    Assert.AreEqual<AddressDomain.Lattice>(zero, addr)

  /// A function writes a slot of its own before it reads the slot, so a way on
  /// which nothing writes the slot is one on which the function never reads
  /// it, as the way past a call that the CFG cannot tell never returns. The
  /// slot holds what the other ways write.
  [<TestMethod>]
  member _.``Constant Propagation reads no slot along a way that skips it``() =
    let brew =
      [ "0111" (* c.addi sp, -32 *)
        "19c1" (* c.beqz a0, 0x10008 *)
        "9d45" (* c.li a1, 7 *)
        "2ee4" (* c.sdsp a1, 8(sp) *)
        "2265" (* 0x10008: c.ldsp a0, 8(sp) *)
        "0561" (* c.addi sp, 32 *)
        "8280" (* c.jr ra *) ]
      |> String.concat ""
      |> Binaries.loadRISCVAt 0x10000UL
    let cfg = brew.Functions[0x10000UL].CFG
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    let state = (cp :> IDataFlowComputable<_, _, _>).Compute cfg
    let a0 = FrontEnd.RISCV.Register.toRegID FrontEnd.RISCV.Register.X10
    let vp = { ProgramPoint = ProgramPoint(0x10008UL, 1); VarKind = Regular a0 }
    let seven = mkConst 7u 64<rt>
    Assert.AreEqual<ConstantDomain.Lattice>(seven, state.GetAbsValue vp)

  /// SPARC V9 biases its stack and frame pointers by 2047 bytes below the
  /// stack, so a slot that the code reaches 2039 bytes past the frame pointer
  /// lies 8 bytes below the stack on entry, in the frame of the function.
  [<TestMethod>]
  member _.``Constant Propagation finds a SPARC slot past the bias``() =
    let brew =
      [ "9de3bf50" (* save %sp, -176, %sp *)
        "82102007" (* mov 7, %g1 *)
        "c277a7f7" (* 0x10008: stx %g1, [%fp + 2039] *)
        "81c7e008" (* ret *)
        "81e80000" (* restore *) ]
      |> String.concat ""
      |> Binaries.loadSPARCAt 0x10000UL
    let cfg = brew.Functions[0x10000UL].CFG
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    let state = (cp :> IDataFlowComputable<_, _, _>).Compute cfg
    let vp = irStk 0x10008UL 1 -8
    let seven = mkConst 7u 64<rt>
    Assert.AreEqual<ConstantDomain.Lattice>(seven, state.GetAbsValue vp)

  /// PA-RISC reads zero from GR0, whose initial value no instruction
  /// replaces: LDI is LDO off GR0.
  [<TestMethod>]
  member _.``Constant Propagation reads the PA-RISC zero register as zero``() =
    (* ldi 6, r26 ; bv r0(rp) ; nop *)
    let brew = Binaries.loadPARISCAt 0x10000UL "341a000ce840c00008000240"
    let cfg = brew.Functions[0x10000UL].CFG
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    let state = (cp :> IDataFlowComputable<_, _, _>).Compute cfg
    let r26 = FrontEnd.PARISC.Register.GR26
    let r26 = Regular(FrontEnd.PARISC.Register.toRegID r26)
    let vp = { ProgramPoint = ProgramPoint(0x10000UL, 2); VarKind = r26 }
    let six = mkConst 6u 32<rt>
    Assert.AreEqual<ConstantDomain.Lattice>(six, state.GetAbsValue vp)

  [<TestMethod>]
  member _.``Meeting constants respects top, bottom and conflicts``() =
    let lattice = ConstantDomain.createLattice ()
    let x, y = mkConst 42u 32<rt>, mkConst 43u 32<rt>
    let top, bot = ConstantDomain.NotAConst, lattice.Bottom
    for a, b, expected in [ x, top, x; x, x, x; x, y, bot; x, bot, bot ] do
      let check (expected, actual) =
        Assert.AreEqual<ConstantDomain.Lattice>(expected, actual)
      check (expected, lattice.Meet(a, b))
      check (expected, lattice.Meet(b, a))

  [<TestMethod>]
  member _.``Equality refines both registers in either operand order``() =
    for init in [ "b82a000000"; "bb2a000000" ] do
      let code =
        [ init (* mov eax or ebx, 42 *)
          "39d8" (* cmp eax, ebx *)
          "7505" (* jne 0xe *)
          "89c1" (* mov ecx, eax *)
          "89da" (* mov edx, ebx *)
          "c3c3" ]
        |> String.concat ""
        |> ByteArray.ofHexString
      let brew =
        Binaries.Binary(code, Architecture.Intel, WordSize.Bit32)
        |> Binaries.loadOne
      let cfg = brew.Functions[0UL].CFG
      let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
      let analysis = cp :> IDataFlowComputable<_, _, _>
      let check () =
        analysis.Compute cfg |> ignore
        for addr, reg in [ 9UL, Register.ECX; 11UL, Register.EDX ] do
          let actual = cp.State.GetAbsValue(irReg addr 1 reg)
          Assert.AreEqual<ConstantDomain.Lattice>(mkConst 42u 32<rt>, actual)
      check ()
      let at addr =
        cfg.FindVertexBy(fun v -> v.VData.Internals.PPoint.Address = addr)
      let entry, exit = at 14UL, at 9UL
      cfg.AddEdge(entry, exit, InterJmpEdge)
      cp.State.MarkVertexAsPending exit
      analysis.Compute cfg |> ignore
      let addr, reg =
        if init = "b82a000000" then 11UL, Register.EDX
        else 9UL, Register.ECX
      let unknown = cp.State.GetAbsValue(irReg addr 1 reg)
      Assert.AreEqual<ConstantDomain.Lattice>(ConstantDomain.NotAConst, unknown)
      cfg.RemoveEdge(cfg.FindEdge(entry, exit))
      cp.State.MarkVertexAsPending exit
      check ()

  [<TestMethod>]
  member _.``A register equality defines both operands at block entry``() =
    let brew = registerEquality ()
    let cfg = brew.Functions[0UL].CFG
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    (cp :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
    let check addr reg =
      let def = cp.State.UseDefMap[irReg addr 1 reg]
      Assert.AreEqual<VarPoint>(irReg 4UL 0 reg, def)
      match cp.State.TryGetSSADef(cp.State.GetSSAVar def) with
      | Some(SSA.Pi _) -> ()
      | _ -> Assert.Fail "Missing register pi"
    check 4UL Register.EAX
    check 6UL Register.EBX

  [<TestMethod>]
  member _.``Equal registers retain their distinct origins``() =
    let brew = registerEquality ()
    let cfg = brew.Functions[0UL].CFG
    let uva = UntouchedValueAnalysis(brew.BinHandle, cfg.Vertices)
    let state = (uva :> IDataFlowComputable<_, _, _>).Compute cfg
    let check addr dst src =
      let actual = state.GetAbsValue(irReg addr 1 dst)
      Assert.AreEqual<UntouchedValueDomain.Lattice>(mkUntouchedReg src, actual)
    check 4UL Register.ECX Register.EAX
    check 6UL Register.EDX Register.EBX

  [<TestMethod>]
  member _.``The equal exit of a stack probe recovers esp``() =
    let hdl, cfg, at = stackProbe ()
    let spp = StackPointerPropagation(hdl, cfg.Vertices)
    let state = (spp :> IDataFlowComputable<_, _, _>).Compute cfg
    let ecx = state.GetAbsValue(irReg 0x18UL 1 Register.ECX)
    let expected = AddressDomain.StackAddr(BitVector(-0x1c000L, 32<rt>))
    Assert.AreEqual<AddressDomain.Lattice>(expected, ecx)
    let atExit = ProgramPoint(0x18UL, 0)
    let exit = at 0x18UL
    let stmts = spp.State.GetStmtInfos exit
    Assert.AreEqual(atExit, snd stmts[0])
    let sp = irReg 0x18UL 0 Register.ESP
    match spp.State.TryGetSSADef(spp.State.GetSSAVar sp) with
    | Some(SSA.Pi(d, s, SSA.RelOp(RelOpType.EQ, _, SSA.Var x, SSA.Var y))) ->
      Assert.AreEqual(s, x)
      Assert.AreNotEqual(d, s)
      Assert.AreEqual(Regular(Register.toRegID Register.EAX),
                      spp.State.SSAVarToVp[y].VarKind)
    | _ ->
      Assert.Fail "Missing stack pointer pi"
    (* A later edge into the exit bypasses the comparison. *)
    cfg.AddEdge(at 0UL, exit, InterJmpEdge)
    spp.State.MarkVertexAsPending exit
    let state = (spp :> IDataFlowComputable<_, _, _>).Compute cfg
    let ecx = state.GetAbsValue(irReg 0x18UL 1 Register.ECX)
    Assert.AreEqual<AddressDomain.Lattice>(AddressDomain.NotAConst, ecx)

  [<TestMethod>]
  member _.``A bypass changes a block entry from pi to phi and back``() =
    let hdl, cfg, at = stackProbe ()
    let entry, exit = at 0UL, at 0x18UL
    let spp = StackPointerPropagation(hdl, cfg.Vertices)
    let analysis = spp :> IDataFlowComputable<_, _, _>
    let definition () =
      analysis.Compute cfg |> ignore
      let sp = spp.State.GetSSAVar(irReg 0x18UL 0 Register.ESP)
      spp.State.TryGetSSADef sp
    match definition () with
    | Some(SSA.Pi _) -> ()
    | _ -> Assert.Fail "Expected a pi on the equal edge"
    cfg.AddEdge(entry, exit, InterJmpEdge)
    spp.State.MarkVertexAsPending exit
    match definition () with
    | Some(SSA.Phi(_, ids)) -> Assert.AreEqual(2, ids.Length)
    | _ -> Assert.Fail "Expected a phi joining both edges"
    cfg.RemoveEdge(cfg.FindEdge(entry, exit))
    spp.State.MarkVertexAsPending exit
    match definition () with
    | Some(SSA.Pi _) -> ()
    | _ -> Assert.Fail "Expected a pi after removing the bypass"

  [<TestMethod>]
  member _.``A bypass retires the pi but keeps upstream SSA definitions``() =
    let hdl, cfg, at = stackProbe ()
    let exit = at 0x18UL
    let spp = StackPointerPropagation(hdl, cfg.Vertices)
    let analysis = spp :> IDataFlowComputable<_, _, _>
    let state = spp.State
    analysis.Compute cfg |> ignore
    let incoming = irReg 0UL 1 Register.EAX
    let before = state.GetSSAVar incoming
    let sp = irReg 0x18UL 0 Register.ESP
    let oldPi = state.GetSSAVar sp
    cfg.AddEdge(at 0UL, exit, InterJmpEdge)
    state.MarkVertexAsPending exit
    analysis.Compute cfg |> ignore
    Assert.AreEqual<bool>(true, state.SSAVarToVp.ContainsKey before)
    Assert.AreEqual<bool>(false, state.SSAVarToVp.ContainsKey oldPi)
    let peer = irReg 0x18UL 0 Register.EAX
    Assert.AreEqual<bool>(false, state.UseDefMap.ContainsKey peer)
    cfg.RemoveEdge(cfg.FindEdge(at 0UL, exit))
    state.MarkVertexAsPending exit
    analysis.Compute cfg |> ignore
    let ecx = state.GetAbsValue(irReg 0x18UL 1 Register.ECX)
    let expected = AddressDomain.StackAddr(BitVector(-0x1c000L, 32<rt>))
    Assert.AreEqual<AddressDomain.Lattice>(expected, ecx)
    Assert.AreEqual<bool>(true, state.SSAVarToVp.ContainsKey before)

  [<TestMethod>]
  member _.``Peeking at a pi predecessor leaves the statement map intact``() =
    let _, _, at = stackProbe ()
    let cache = LowUIRStmtCache()
    let pred = at 7UL
    let stmts = cache.PeekStmtInfos pred
    Assert.AreEqual<bool>(true, stmts.Length > 0)
    Assert.AreEqual(0, cache.StmtOfBBLs.Count)
    let cached = cache.GetStmtInfos pred
    Assert.AreSame(cached, cache.PeekStmtInfos pred)
    let _, owner = cache.StmtOfBBLs[snd stmts[0]]
    Assert.AreSame(pred, owner)

  [<TestMethod>]
  member _.``A changed pi renames only dependent stack accesses``() =
    let hdl, cfg, at = stackProbe ()
    let entry, exit = at 0UL, at 0x18UL
    let cp = ConstantPropagation(hdl, cfg.Vertices)
    let analysis = cp :> IDataFlowComputable<_, _, _>
    let state = cp.State
    let reload = irReg 0x23UL 1 Register.EBX
    let slot = irStk 0x23UL 1 (-0x1c000 + 4)
    let phi = irStk 0x33UL 0 (-0x1c000 + 4)
    let hasPhi () = state.TryGetPhiOperands phi |> Option.isSome
    let compute () =
      state.MarkVertexAsPending exit
      analysis.Compute cfg |> ignore
      state.GetAbsValue reload
    let known = mkConst 42u 32<rt>
    Assert.AreEqual<ConstantDomain.Lattice>(known, compute ())
    Assert.AreEqual<bool>(true, hasPhi ())
    let independent = state.GetSSAVar(irReg 0x1AUL 1 Register.EDX)
    cfg.AddEdge(entry, exit, InterJmpEdge)
    let unknown = ConstantDomain.NotAConst
    Assert.AreEqual<ConstantDomain.Lattice>(unknown, compute ())
    Assert.AreEqual<bool>(false, state.UseDefMap.ContainsKey slot)
    Assert.AreEqual<bool>(false, hasPhi ())
    Assert.AreEqual<bool>(true, state.SSAVarToVp.ContainsKey independent)
    cfg.RemoveEdge(cfg.FindEdge(entry, exit))
    Assert.AreEqual<ConstantDomain.Lattice>(known, compute ())
    Assert.AreEqual<bool>(true, state.UseDefMap.ContainsKey slot)
    Assert.AreEqual<bool>(true, hasPhi ())
    Assert.AreEqual<bool>(true, state.SSAVarToVp.ContainsKey independent)

  [<TestMethod>]
  member _.``Demanded stack loads follow a bypass through a loop``() =
    let hdl, cfg, at = stackProbe ()
    let entry, exit = at 0UL, at 0x18UL
    let join = at 0x33UL
    cfg.AddEdge(join, at 0x2BUL, InterJmpEdge)
    let cp = ConstantPropagation(hdl, cfg.Vertices)
    cp.State.TracksCallClobbers <- false
    let compute (analysis: ConstantPropagation) =
      (analysis :> IDataFlowComputable<_, _, _>).Compute cfg
    let reload = irReg 0x23UL 1 Register.EBX
    let load = irReg 0x33UL 1 Register.ESI
    let check order =
      cp.State.MarkVertexAsPending exit
      let state = compute cp
      let fresh = ConstantPropagation(hdl, cfg.Vertices)
      fresh.State.TracksCallClobbers <- false
      fresh.State.UseDefMap |> ignore
      let expected = compute fresh
      for vp in order do
        Assert.AreEqual<ConstantDomain.Lattice>(expected.GetAbsValue vp,
                                                state.GetAbsValue vp)
    check [ load; reload ]
    for _ in 1..2 do
      cfg.AddEdge(entry, exit, InterJmpEdge)
      check [ reload; load ]
      cfg.RemoveEdge(cfg.FindEdge(entry, exit))
      check [ load; reload ]
    (* The synthetic back edge carries the stack change of the return.
       Once removed, both loads read the saved constant again. *)
    cfg.RemoveEdge(cfg.FindEdge(join, at 0x2BUL))
    cp.State.MarkVertexAsPending(at 0x2BUL)
    check [ load; reload ]
    let value = cp.State.GetAbsValue load
    Assert.AreEqual<ConstantDomain.Lattice>(mkConst 42u 32<rt>, value)
    let slot = irStk 0x33UL 1 (-0x1c000 + 4)
    Assert.AreEqual<bool>(true, cp.State.UseDefMap.ContainsKey slot)

  [<TestMethod>]
  member _.``Repeated pi changes agree with fresh analysis at a loop``() =
    let hdl, cfg, at = stackProbe ()
    let entry, exit = at 0UL, at 0x18UL
    let join = at 0x33UL
    cfg.AddEdge(join, at 0x2BUL, InterJmpEdge)
    let make () = ConstantPropagation(hdl, cfg.Vertices)
    let compute (cp: ConstantPropagation) =
      (cp :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
      cp.State
    let cp = make ()
    let state = compute cp
    let check () =
      state.MarkVertexAsPending exit
      compute cp |> ignore
      let fresh = compute (make ())
      Assert.AreEqual(fresh.UseDefMap.Count, state.UseDefMap.Count)
      for KeyValue(useVp, def) in fresh.UseDefMap do
        Assert.AreEqual(def, state.UseDefMap[useVp])
        let expected = fresh.GetAbsValue def
        Assert.AreEqual<ConstantDomain.Lattice>(expected, state.GetAbsValue def)
      let load = irReg 0x33UL 1 Register.ESI
      Assert.AreEqual<ConstantDomain.Lattice>(fresh.GetAbsValue load,
                                              state.GetAbsValue load)
    for _ in 1..2 do
      cfg.AddEdge(entry, exit, InterJmpEdge)
      check ()
      cfg.RemoveEdge(cfg.FindEdge(entry, exit))
      check ()

  [<TestMethod>]
  member _.``A bypass drops a load address even if its value stays unknown``() =
    let hdl, cfg, at = stackProbe ()
    let entry, exit = at 0UL, at 0x18UL
    let spp = StackPointerPropagation(hdl, cfg.Vertices)
    let state = spp.State
    let slot = irStk 0x33UL 1 (-0x1c000 + 4)
    let load = irReg 0x33UL 1 Register.ESI
    let check known =
      state.MarkVertexAsPending exit
      (spp :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
      Assert.AreEqual<bool>(known, state.UseDefMap.ContainsKey slot)
      let unknown = AddressDomain.NotAConst
      Assert.AreEqual<AddressDomain.Lattice>(unknown, state.GetAbsValue load)
    check true
    cfg.AddEdge(entry, exit, InterJmpEdge)
    check false
    cfg.RemoveEdge(cfg.FindEdge(entry, exit))
    check true

  [<TestMethod>]
  member _.``Revisiting an unchanged exit preserves stack bindings``() =
    let hdl, cfg, at = stackProbe ()
    let exit = at 0x18UL
    let cp = ConstantPropagation(hdl, cfg.Vertices)
    let analysis = cp :> IDataFlowComputable<_, _, _>
    analysis.Compute cfg |> ignore
    let state = cp.State
    let slot = irStk 0x33UL 1 (-0x1c000 + 4)
    let before = state.GetSSAVar state.UseDefMap[slot]
    state.MarkVertexAsPending exit
    analysis.Compute cfg |> ignore
    Assert.AreEqual(before, state.GetSSAVar state.UseDefMap[slot])
    let reload = state.GetAbsValue(irReg 0x33UL 1 Register.ESI)
    Assert.AreEqual<ConstantDomain.Lattice>(mkConst 42u 32<rt>, reload)

  /// cvttsd2si lifts into a RoundCtrl, which names how to round its body and
  /// moves no stack pointer, so the propagation reads through it and finds
  /// pop rbp handing back the stack pointer it got on entry.
  [<TestMethod>]
  member _.``Stack Pointer Propagation reads through a rounding mode``() =
    let brew = Binaries.loadOne Binaries.sample14
    let cfg = brew.Functions[0UL].CFG
    let spp = StackPointerPropagation(brew.BinHandle, cfg.Vertices)
    let state = (spp :> IDataFlowComputable<_, _, _>).Compute cfg
    let rsp = state.GetAbsValue(irReg 0x8UL 2 Register.RSP)
    let entry = AddressDomain.StackAddr(BitVector.Zero 64<rt>)
    Assert.AreEqual<AddressDomain.Lattice>(entry, rsp)

  /// The same on SSA, which promotion runs before it turns loads of the stack
  /// into variables of their slots.
  [<TestMethod>]
  member _.``SSA Stack Pointer Propagation reads through a rounding mode``() =
    let brew = Binaries.loadOne Binaries.sample14
    let cfg = brew.Functions[0UL].CFG
    let g = (SSALifterFactory.Create brew.BinHandle).Lift(cfg).Graph
    let spp = SSAStackPointerPropagation brew.BinHandle
    let state = (spp :> IDataFlowComputable<_, _, _>).Compute g
    let rsp = state.GetAbsValue(ssaReg g Register.RSP 0x8UL 64<rt>)
    let entry = AddressDomain.StackAddr(BitVector.Zero 64<rt>)
    Assert.AreEqual<AddressDomain.Lattice>(entry, rsp)

  /// A rounding mode in the block leaves promotion free to turn the load that
  /// pop rbp makes into the slot that push rbp writes.
  [<TestMethod>]
  member _.``SSA promotion reaches the stack past a rounding mode``() =
    let brew = Binaries.loadOne Binaries.sample14
    let cfg = brew.Functions[0UL].CFG
    let lifter = SSALifterFactory.Create brew.BinHandle
    let promoter = SSAPromoterFactory.Create brew.BinHandle
    let g = (lifter.Lift cfg |> promoter.Promote).Graph
    let restored =
      match findRBPDefAt g 0x8UL with
      | SSA.Var { Kind = SSA.StackVar(64<rt>, 8) } -> true
      | _ -> false
    Assert.AreEqual<bool>(true, restored)

  /// The SSA form defines a global variable anew where a call or a store
  /// anywhere may write it, or a store for a part of it does.
  [<TestMethod>]
  member _.``SSA promotion defines a global where anything may write it``() =
    let set = "c7050050000001020304" (* mov dword ptr [0x5000], 0x4030201 *)
    let read = "a100500000" (* mov eax, [0x5000] *)
    let valueAfter (write: string) =
      let code =
        [ set; write; read; "c3c3" ]
        |> String.concat ""
        |> ByteArray.ofHexString
      let brew =
        Binaries.Binary(code, Architecture.Intel, WordSize.Bit32)
        |> Binaries.loadOne
      let hdl = brew.BinHandle
      let lifter = SSALifterFactory.Create hdl
      let promoter = SSAPromoterFactory.Create hdl
      let g = (lifter.Lift brew.Functions[0UL].CFG |> promoter.Promote).Graph
      let cp = SSAConstantPropagation hdl
      let state = (cp :> IDataFlowComputable<_, _, _>).Compute g
      let addr = uint64 ((set + write).Length / 2)
      state.GetAbsValue(ssaReg g Register.EAX addr 32<rt>)
    let call = "e806000000" (* call past the ret *)
    let storeAnywhere = "c70102000000" (* mov dword ptr [ecx], 2 *)
    let storePart = "c6050250000009" (* mov byte ptr [0x5002], 9 *)
    let storeNext = "c7050450000002000000" (* mov dword ptr [0x5004], 2 *)
    let known = mkConst 0x4030201u 32<rt>
    Assert.AreEqual<_>(ConstantDomain.NotAConst, valueAfter call)
    Assert.AreEqual<_>(ConstantDomain.NotAConst, valueAfter storeAnywhere)
    Assert.AreEqual<_>(ConstantDomain.NotAConst, valueAfter storePart)
    Assert.AreEqual<_>(known, valueAfter storeNext)

  /// The lifters of ARM name the stack pointer otherwise than the register
  /// factory does.
  [<TestMethod>]
  member _.``SSA promotion reaches the stack of AArch64 code``() =
    let isa = ISA(Architecture.ARMv8, Endian.Little, WordSize.Bit64)
    let code =
      [ "ff8300d1" (* sub sp, sp, #0x20 *)
        "e00700f9" (* str x0, [sp, #8] *)
        "e10740f9" (* ldr x1, [sp, #8] *)
        "ff830091" (* add sp, sp, #0x20 *)
        "c0035fd6" (* ret *) ]
      |> String.concat ""
      |> ByteArray.ofHexString
    let brew =
      MiddleEnd.BinaryBrew(FrontEnd.BinHandle.LoadRawImage(code, isa))
    let hdl = brew.BinHandle
    let promoter = SSAPromoterFactory.Create hdl
    let lifted = (SSALifterFactory.Create hdl).Lift brew.Functions[0UL].CFG
    let slots =
      (promoter.Promote lifted).Graph.Vertices
      |> Array.collect (fun v -> v.VData.Internals.Statements)
      |> Array.choose (function
        | _, SSA.Def({ Kind = SSA.StackVar(_, offset) }, _) -> Some offset
        | _ -> None)
    CollectionAssert.AreEqual([| 0x18 |], slots)

  /// RISC-V builds the address of a global variable in a register, which names
  /// the variable only once the CFG is complete.
  [<TestMethod>]
  member _.``SSA promotion names a global through a register``() =
    let brew =
      [ "b7070100" (* lui a5, 0x10 *)
        "13077000" (* li a4, 7 *)
        "23aae700" (* sw a4, 0x14(a5) *)
        "03a54701" (* lw a0, 0x14(a5) *)
        "67800000" (* ret *)
        "00000000" (* the variable *) ]
      |> String.concat ""
      |> Binaries.loadRISCVAt 0x10000UL
    let hdl = brew.BinHandle
    let cfg = brew.Functions[0x10000UL].CFG
    let lift (promoter: ISSAPromotable) =
      let g = ((SSALifterFactory.Create hdl).Lift cfg |> promoter.Promote).Graph
      g.Vertices
      |> Array.collect (fun v -> v.VData.Internals.Statements)
      |> Array.exists (function
        | _, SSA.Def({ Kind = SSA.GlobalVar(_, addr) }, _) -> addr = 0x10014UL
        | _ -> false)
    let observer =
      { new ISSAStackPointerObserver with
          member _.Observe(_, _, _) = () }
    let ofPartial = SSAPromoterFactory.Create(hdl, observer)
    Assert.AreEqual<bool>(true, lift (SSAPromoterFactory.Create hdl))
    Assert.AreEqual<bool>(false, lift ofPartial)

  /// A stack slot whose address the function hands on holds nothing known past
  /// a call, while the one that the function keeps to itself holds its value.
  [<TestMethod>]
  member _.``SSA promotion defines a slot handed on where a call may write``() =
    let brew =
      [ "4883ec28" (* sub rsp, 0x28 *)
        "48c744240801000000" (* mov qword ptr [rsp+8], 1 *)
        "48c744241802000000" (* mov qword ptr [rsp+0x18], 2 *)
        "488d7c2418" (* lea rdi, [rsp+0x18] *)
        "e80f000000" (* call 0x2f *)
        "488b442408" (* mov rax, [rsp+8] *)
        "488b4c2418" (* mov rcx, [rsp+0x18] *)
        "4883c428" (* add rsp, 0x28 *)
        "c3" (* ret *)
        "c3" (* ret *) ]
      |> String.concat ""
      |> Binaries.loadX64
    let hdl = brew.BinHandle
    let promoter = SSAPromoterFactory.Create hdl
    let lifted = (SSALifterFactory.Create hdl).Lift brew.Functions[0UL].CFG
    let g = (promoter.Promote lifted).Graph
    let cp = SSAConstantPropagation hdl
    let state = (cp :> IDataFlowComputable<_, _, _>).Compute g
    let valueOf r addr = state.GetAbsValue(ssaReg g r addr 64<rt>)
    Assert.AreEqual<_>(mkConst 1u 64<rt>, valueOf Register.RAX 0x20UL)
    Assert.AreEqual<_>(ConstantDomain.NotAConst, valueOf Register.RCX 0x25UL)

  [<TestMethod>]
  member _.``SSA Var Abstract Value Lookup Test``() =
    let brew = Binaries.loadOne Binaries.sample2
    let cfg = brew.Functions[0UL].CFG
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    (cp :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
    let state = cp.State
    for v in cfg.Vertices do
      if v.VData.Internals.IsAbstract then ()
      else state.GetTerminatorInSSA v |> ignore
    let known = state.SSAVarToVp.Keys |> Seq.head
    (* A variable coming in from outside the function never gets registered,
       but it holds what the analysis assumes on entry, which is zero for the
       base of DS. One that the analysis never defined at all has no value, so
       the lookup must answer None instead of throwing. *)
    let dsBase =
      { known with
          Kind = SSA.RegVar(64<rt>, Register.toRegID Register.DSBase, "DSBase")
          Identifier = 0 }
    let stray = { known with Identifier = System.Int32.MaxValue }
    let hit = state.TryGetAbsValueOfSSAVar known
    let entry = state.TryGetAbsValueOfSSAVar dsBase
    let miss = state.TryGetAbsValueOfSSAVar stray
    let zero = mkConst 0u 64<rt>
    Assert.AreEqual<bool>(true, Option.isSome hit)
    Assert.AreEqual<ConstantDomain.Lattice option>(Some zero, entry)
    Assert.AreEqual<bool>(true, Option.isNone miss)

  [<TestMethod>]
  member _.``SSA Phi Operand Lookup Test``() =
    let brew = Binaries.loadOne Binaries.sample10
    let cfg = brew.Functions[0UL].CFG
    let at addr =
      cfg.FindVertexBy(fun v -> v.VData.Internals.PPoint.Address = addr)
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    (cp :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
    let state = cp.State
    let join = at 0xaUL
    match state.GetTerminatorInSSA join with
    | SSA.Jmp(SSA.InterJmp(SSA.Var phi)) ->
      (* Each operand of the phi of ECX is the definition from its own edge. *)
      let defAddrFrom pred =
        state.TryGetSSAPhiOperand(phi, at pred, join)
        |> Option.map (fun v -> state.SSAVarToVp[v].ProgramPoint.Address)
      let actual = [ defAddrFrom 0x4UL; defAddrFrom 0x8UL ]
      let expected = [ Some 0x4UL; Some 0x8UL ]
      Assert.AreEqual<Addr option list>(expected, actual)
    | terminator ->
      Assert.Fail $"Unexpected terminator: {terminator}"

  [<TestMethod>]
  member _.``Untouched Value Analysis 1``() =
    let brew = Binaries.loadOne Binaries.sample3
    let cfg = brew.Functions[0UL].CFG
    let roots = cfg.Roots
    let uva = UntouchedValueAnalysis(brew.BinHandle, roots)
    let dfa = uva :> IDataFlowComputable<_, _, _>
    cfg |> DiGraph.iterVertex uva.State.MarkVertexAsPending
    let state = dfa.Compute cfg
    let rbp = -8 (* stack offset of old rbp *)
    [ irStk 0xcUL 1 (rbp - 0x14) |> cmp <| mkUntouchedReg Register.RDI
      irStk 0xfUL 1 (rbp - 0x18) |> cmp <| mkUntouchedReg Register.RSI
      irStk 0x15UL 1 (rbp - 0x10) |> cmp <| mkUntouchedReg Register.RDI
      irStk 0x1eUL 1 (rbp - 0xc) |> cmp <| UntouchedValueDomain.Touched
      irReg 0x32UL 1 Register.RCX |> cmp <| UntouchedValueDomain.Touched
      irReg 0x35UL 1 Register.RDX |> cmp <| UntouchedValueDomain.Touched
      irReg 0x38UL 1 Register.RSI |> cmp <| UntouchedValueDomain.Touched
      irReg 0x3bUL 1 Register.RAX |> cmp <| mkUntouchedReg Register.RDI ]
    |> List.iter (fun (vp, ans) ->
      let out = state.GetAbsValue vp
      Assert.AreEqual<UntouchedValueDomain.Lattice>(ans, out))

  [<TestMethod>]
  member _.``Untouched Value Analysis 2``() =
    let brew = Binaries.loadOne Binaries.sample8
    let cfg = brew.Functions[0UL].CFG
    let uva = UntouchedValueAnalysis(brew.BinHandle, cfg.Roots)
    let dfa = uva :> IDataFlowComputable<_, _, _>
    cfg |> DiGraph.iterVertex uva.State.MarkVertexAsPending
    let state = dfa.Compute cfg
    (* EAX takes the first argument, four bytes above the stack pointer at
       entry, which the function never writes. *)
    let arg =
      StackLocal 4
      |> UntouchedValueDomain.RegisterTag
      |> UntouchedValueDomain.Untouched
    let out = state.GetAbsValue(irReg 0x0UL 1 Register.EAX)
    Assert.AreEqual<UntouchedValueDomain.Lattice>(arg, out)

  /// MIPS copies a register by oring it with the zero register, which leaves
  /// the value untouched.
  [<TestMethod>]
  member _.``Untouched Value Analysis passes a value through the zero``() =
    (* move s0, a0 ; jr ra ; nop *)
    let brew = Binaries.loadMIPSAt 0x400000UL "0080802503e0000800000000"
    let cfg = brew.Functions[0x400000UL].CFG
    let uva = UntouchedValueAnalysis(brew.BinHandle, cfg.Roots)
    let dfa = uva :> IDataFlowComputable<_, _, _>
    cfg |> DiGraph.iterVertex uva.State.MarkVertexAsPending
    let state = dfa.Compute cfg
    let regOf r = Regular(FrontEnd.MIPS.Register.toRegID r)
    let s0 = regOf FrontEnd.MIPS.Register.R16
    let vp = { ProgramPoint = ProgramPoint(0x400000UL, 1); VarKind = s0 }
    let a0 =
      regOf FrontEnd.MIPS.Register.R4
      |> UntouchedValueDomain.RegisterTag
      |> UntouchedValueDomain.Untouched
    Assert.AreEqual<UntouchedValueDomain.Lattice>(a0, state.GetAbsValue vp)

  /// SPARC V9 widens an int by shifting it by zero, as clang does to the
  /// status that verror passes on to error_tail, which leaves the value
  /// untouched.
  [<TestMethod>]
  member _.``Untouched Value Analysis passes a value through a shift by 0``() =
    (* sra %o0, 0, %o1 ; retl ; nop *)
    let brew = Binaries.loadSPARCAt 0x10000UL "933a200081c3e00801000000"
    let cfg = brew.Functions[0x10000UL].CFG
    let uva = UntouchedValueAnalysis(brew.BinHandle, cfg.Roots)
    let dfa = uva :> IDataFlowComputable<_, _, _>
    cfg |> DiGraph.iterVertex uva.State.MarkVertexAsPending
    let state = dfa.Compute cfg
    let regOf r = Regular(FrontEnd.SPARC.Register.toRegID r)
    let o1 = regOf FrontEnd.SPARC.Register.O1
    let vp = { ProgramPoint = ProgramPoint(0x10000UL, 1); VarKind = o1 }
    let o0 =
      regOf FrontEnd.SPARC.Register.O0
      |> UntouchedValueDomain.RegisterTag
      |> UntouchedValueDomain.Untouched
    Assert.AreEqual<UntouchedValueDomain.Lattice>(o0, state.GetAbsValue vp)

  /// A callee that writes through the address of a slot at an index may write
  /// the slots from there up to the ones in which its caller saves registers,
  /// but not those, so ra comes back as the caller saved it.
  [<TestMethod>]
  member _.``Untouched Value Analysis keeps saves above a slot it hands on``() =
    let callee =
      [ "00854021" (* addu t0, a0, a1 *)
        "03e00008" (* jr ra *)
        "a1000000" (* sb zero, 0(t0) *) ]
    let brew = loadCallWithSlotAddress callee
    let cfg = brew.Functions[0x400000UL].CFG
    let uva = UntouchedValueAnalysis(brew.BinHandle, cfg.Roots)
    let dfa = uva :> IDataFlowComputable<_, _, _>
    cfg |> DiGraph.iterVertex uva.State.MarkVertexAsPending
    let state = dfa.Compute cfg
    let ra = Regular(FrontEnd.MIPS.Register.toRegID FrontEnd.MIPS.Register.R31)
    let vp = { ProgramPoint = ProgramPoint(0x400028UL, 1); VarKind = ra }
    let saved =
      ra
      |> UntouchedValueDomain.RegisterTag
      |> UntouchedValueDomain.Untouched
    Assert.AreEqual<UntouchedValueDomain.Lattice>(saved, state.GetAbsValue vp)

  [<TestMethod>]
  member _.``Sensitive Constant Propagation EvalExpr 1``() =
    let brew = Binaries.loadOne Binaries.sample1
    let scheme =
      { new LowUIRSensitiveDataFlow.IScheme<int> with
          member _.DefaultExecutionContext = 0
          member _.TryComputeExecutionContext(_, exeCtx, _, _) = Some exeCtx
          member _.OnVertexNewlyAnalyzed _ = ()
          member _.OnRemoveVertex _ = () }
    let cp = LowUIRSensitiveConstantPropagation(brew.BinHandle, scheme)
    let spp: LowUIRSensitiveDataFlow.SensitiveProgramPoint<int> =
      { ProgramPoint = ProgramPoint(0x1234UL, 0); ExecutionContext = 0 }
    let n42 = LowUIR.AST.num (BitVector(42u, 32<rt>))
    let n8 = LowUIR.AST.num (BitVector(8u, 32<rt>))
    [ n42, mkConst 42u 32<rt>
      LowUIR.AST.add n42 n8, mkConst 50u 32<rt>
      LowUIR.AST.pcvar 32<rt> "EIP", mkConst 0x1234u 32<rt> ]
    |> List.iter (fun (e, ans) ->
      let out = cp.EvalExpr(spp, e)
      Assert.AreEqual<ConstantDomain.Lattice>(ans, out))

  [<TestMethod>]
  member _.``Sensitive Data Flow Chains 1``() =
    let brew = Binaries.loadOne Binaries.sample3
    let cfg = brew.Functions[0UL].CFG
    let scheme =
      { new LowUIRSensitiveDataFlow.IScheme<int> with
          member _.DefaultExecutionContext = 0
          member _.TryComputeExecutionContext(_, exeCtx, _, _) = Some exeCtx
          member _.OnVertexNewlyAnalyzed _ = ()
          member _.OnRemoveVertex _ = () }
    let cp = LowUIRSensitiveConstantPropagation(brew.BinHandle, scheme)
    let state = cp.State
    for root in cfg.Roots do state.MarkEdgeAsPending(null, root)
    for e in cfg.Edges do state.MarkEdgeAsPending(e.First, e.Second)
    (cp :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
    (* Reading a stack slot registers a use of that slot. *)
    Assert.AreEqual(state.UseDefMap.ContainsKey(svp 0x32UL 1 (StackLocal -12)),
                    true)
    (* The destination of a Put is a definition, never a use of itself. *)
    let rbp = Regular(Register.toRegID Register.RBP)
    Assert.AreEqual(state.UseDefMap.ContainsKey(svp 0x5UL 1 rbp), false)

#if !EMULATION
  [<TestMethod>]
  member _.``Sensitive Constant Propagation Test 1``() =
    let brew = Binaries.loadOne Binaries.sample6
    let cfg = brew.Functions[0UL].CFG
    let scheme =
      { new LowUIRSensitiveDataFlow.IScheme<int> with
          member _.DefaultExecutionContext = 0
          member _.TryComputeExecutionContext(_, exeCtx, _, _) = Some exeCtx
          member _.OnVertexNewlyAnalyzed _ = ()
          member _.OnRemoveVertex _ = () }
    let cp = LowUIRSensitiveConstantPropagation(brew.BinHandle, scheme)
    let state = cp.State
    for root in cfg.Roots do state.MarkEdgeAsPending(null, root)
    for e in cfg.Edges do state.MarkEdgeAsPending(e.First, e.Second)
    (cp :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
    (* The path that skips 0x4 brings in the caller's EAX, so the read at 0x9
       must not see 3. *)
    let eax = brew.BinHandle.RegisterFactory.GetRegVar "EAX"
    let out = cp.EvalExpr(spp 0x9UL 2, eax)
    Assert.AreEqual<ConstantDomain.Lattice>(ConstantDomain.NotAConst, out)
#endif

  [<TestMethod>]
  member _.``Sparse Data Flow Phi Test 1``() =
    let brew = Binaries.loadOne Binaries.sample1
    let cfg = brew.Functions[0UL].CFG
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    (cp :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
    (* A temporary never outlives its instruction, so a block that starts an
       instruction has no temporary coming in to join. *)
    let tempPhis =
      [ for KeyValue(v, phiInfo) in cp.State.PhiInfos do
          if v.VData.Internals.PPoint.Position = 0 then
            yield! Seq.filter VarKind.isTemporary phiInfo.Keys
          else
            () ]
    Assert.AreEqual<VarKind list>([], tempPhis)

#if !EMULATION
  [<TestMethod>]
  member _.``Sparse Data Flow Phi Test 2``() =
    let brew = Binaries.loadOne Binaries.sample6
    let cfg = brew.Functions[0UL].CFG
    let at addr =
      cfg.FindVertexBy(fun b -> b.VData.Internals.PPoint.Address = addr)
    let taken = cfg.FindEdge(at 0x0UL, at 0x9UL)
    cfg.RemoveEdge taken
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    let dfa = cp :> IDataFlowComputable<_, _, _>
    dfa.Compute cfg |> ignore
    cfg.AddEdge(taken.First, taken.Second, taken.Label)
    cp.State.MarkVertexAsPending taken.Second
    (* Bringing the taken branch back places a phi at 0x9, a vertex that has
       already run. The phi must still join both of its operands, including
       the caller's EAX. *)
    let state = dfa.Compute cfg
    let out = state.GetAbsValue(irReg 0x9UL 0 Register.EAX)
    Assert.AreEqual<ConstantDomain.Lattice>(ConstantDomain.NotAConst, out)

  [<TestMethod>]
  member _.``Sparse Data Flow Phi Test 3``() =
    let state = computeWithLateBlock ()
    (* The late block passes on the 5 from 0x3 only until its own store of 7
       shows up, so the phi at 0x4b must never join that 5. *)
    let out = state.GetAbsValue(irStk 0x4BUL 0 -12)
    Assert.AreEqual<ConstantDomain.Lattice>(mkConst 7u 32<rt>, out)

  [<TestMethod>]
  member _.``Sparse Data Flow Phi Test 4``() =
    let state = computeWithLateBlock ()
    (* The late block stops passing on the 5 from 0xb once its own store shows
       up, but the block at 0x43 still does, so the phi at 0x4b remains a use
       of that store. *)
    let uses = state.DefUseMap[irStk 0xBUL 1 -8]
    Assert.AreEqual<bool>(true, uses.Contains(irStk 0x4BUL 0 -8))

  [<TestMethod>]
  member _.``Sparse Data Flow feeds a new phi to an undominated join``() =
    let brew =
      [ "31c9" (* 00: xor ecx, ecx *)
        "85ff" (* 02: test edi, edi *)
        "7506" (* 04: jne 0xc *)
        "31c9" (* 06: xor ecx, ecx *)
        "85d2" (* 08: test edx, edx *)
        "7409" (* 0a: je 0x15 *)
        "89c8" (* 0c: mov eax, ecx *)
        "b902000000" (* 0e: mov ecx, 2 *)
        "ebf3" (* 13: jmp 0x8 *)
        "c3" (* 15: ret *) ]
      |> String.concat ""
      |> Binaries.loadX64
    let src, dst = ProgramPoint(0xCUL, 0), ProgramPoint(0x8UL, 0)
    let state = computeWithLateEdge brew src dst
    (* The jump back to 0x8 brings a phi there, which 0x8 then passes on to the
       phi at 0xc in place of the zero from 0x6. The phi at 0xc must take it,
       though 0x8 does not dominate 0xc, as the jump at 0x4 reaches it too. *)
    let rcx = Regular(Register.toRegID Register.RCX)
    let ecx = state.GetAbsValueOfUse(ProgramPoint(0xCUL, 1), rcx)
    Assert.AreEqual<ConstantDomain.Lattice>(ConstantDomain.NotAConst, ecx)

  [<TestMethod>]
  member _.``Sparse Data Flow relinks the reads below a new phi``() =
    let brew =
      [ "31c9" (* 00: xor ecx, ecx *)
        "85ff" (* 02: test edi, edi *)
        "7504" (* 04: jne 0xa *)
        "85d2" (* 06: test edx, edx *)
        "740b" (* 08: je 0x15 *)
        "89c8" (* 0a: mov eax, ecx *)
        "ffca" (* 0c: dec edx *)
        "b902000000" (* 0e: mov ecx, 2 *)
        "ebf1" (* 13: jmp 0x6 *)
        "c3" (* 15: ret *) ]
      |> String.concat ""
      |> Binaries.loadX64
    let src, dst = ProgramPoint(0xAUL, 0), ProgramPoint(0x6UL, 0)
    let state = computeWithLateEdge brew src dst
    (* The jump back to 0x6 brings a phi there, and so another at 0xa, which
       has run before. The read at 0xa must turn to that phi. *)
    let rcx = Regular(Register.toRegID Register.RCX)
    let ecx = state.GetAbsValueOfUse(ProgramPoint(0xAUL, 1), rcx)
    Assert.AreEqual<ConstantDomain.Lattice>(ConstantDomain.NotAConst, ecx)

  [<TestMethod>]
  member _.``Sparse Data Flow places a phi that a new phi needs``() =
    let brew =
      [ "31c9" (* 00: xor ecx, ecx *)
        "85ff" (* 02: test edi, edi *)
        "750c" (* 04: jne 0x12 *)
        "85ed" (* 06: test ebp, ebp *)
        "7516" (* 08: jne 0x20 *)
        "85f6" (* 0a: test esi, esi *)
        "7511" (* 0c: jne 0x1f *)
        "85d2" (* 0e: test edx, edx *)
        "7411" (* 10: je 0x23 *)
        "85db" (* 12: test ebx, ebx *)
        "7509" (* 14: jne 0x1f *)
        "ffca" (* 16: dec edx *)
        "b902000000" (* 18: mov ecx, 2 *)
        "ebef" (* 1d: jmp 0xe *)
        "90" (* 1f: nop *)
        "89c8" (* 20: mov eax, ecx *)
        "c3" (* 22: ret *)
        "c3" (* 23: ret *) ]
      |> String.concat ""
      |> Binaries.loadX64
    let src, dst = ProgramPoint(0x16UL, 0), ProgramPoint(0xEUL, 0)
    let state = computeWithLateEdge brew src dst
    (* The jump back to 0xe brings a phi there, and so another at 0x12, which
       in turn needs one at 0x1f, where 0x12 and 0xa join, and that one needs
       another at 0x20, where 0x1f and 0x6 join. Neither 0x20 nor any vertex
       before it has changed, yet the read there must take the phi. *)
    let rcx = Regular(Register.toRegID Register.RCX)
    let ecx = state.GetAbsValueOfUse(ProgramPoint(0x20UL, 1), rcx)
    Assert.AreEqual<ConstantDomain.Lattice>(ConstantDomain.NotAConst, ecx)

  [<TestMethod>]
  member _.``Sparse Data Flow places the phis of a register read late``() =
    let brew =
      [ "31c9" (* 00: xor ecx, ecx *)
        "85d2" (* 02: test edx, edx *)
        "7409" (* 04: je 0xf *)
        "b905000000" (* 06: mov ecx, 5 *)
        "ffca" (* 0b: dec edx *)
        "ebf3" (* 0d: jmp 0x2 *)
        "89c8" (* 0f: mov eax, ecx *)
        "c3" (* 11: ret *) ]
      |> String.concat ""
      |> Binaries.loadX64
    let state = computeWithLateVertex brew 0xFUL
    (* Nothing reads ecx until the block at 0xf shows up, so the loop at 0x2
       has had no phi for it, which the read now needs. *)
    let rcx = Regular(Register.toRegID Register.RCX)
    let ecx = state.GetAbsValueOfUse(ProgramPoint(0xFUL, 1), rcx)
    Assert.AreEqual<ConstantDomain.Lattice>(ConstantDomain.NotAConst, ecx)

  [<TestMethod>]
  member _.``A queried join follows a late back edge and its removal``() =
    let brew =
      [ "b901000000" (* 00: mov ecx, 1 *)
        "b902000000" (* 05: mov ecx, 2 *)
        "85ff" (* 0a: test edi, edi *)
        "75f7" (* 0c: jne 5 *)
        "c3" ]
      |> String.concat ""
      |> Binaries.loadX64
    let cfg = brew.Functions[0UL].CFG
    let loop = cfg.FindVertexBy(fun v -> v.VData.Internals.PPoint.Address = 5UL)
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    let state = cp.State
    state.TracksCallClobbers <- false
    (* No statement reads RCX. Only the query requests this join. *)
    let phi = irReg 5UL 0 Register.RCX
    let check count =
      state.MarkVertexAsPending loop
      (cp :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
      let defs = state.TryGetPhiOperands phi |> Option.defaultValue [||]
      Assert.AreEqual<int>(count, defs.Length)
    let label = cfg.FindEdge(loop, loop).Label
    cfg.RemoveEdge(cfg.FindEdge(loop, loop))
    check 0
    let entry = state.GetSSAVar(irReg 0UL 1 Register.RCX)
    for _ in 1..2 do
      cfg.AddEdge(loop, loop, label)
      check 2
      let old = state.GetSSAVar phi
      cfg.RemoveEdge(cfg.FindEdge(loop, loop))
      check 0
      Assert.AreEqual<bool>(false, state.SSAVarToVp.ContainsKey old)
      Assert.AreEqual<bool>(true, state.SSAVarToVp.ContainsKey entry)

  [<TestMethod>]
  member _.``Enumerating uses skips unread joins until queried``() =
    let brew = Binaries.loadX64 "b901000000b90200000085ff75f7c3"
    let cfg = brew.Functions[0UL].CFG
    let loop = cfg.FindVertexBy(fun v -> v.VData.Internals.PPoint.Address = 5UL)
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    let state = cp.State
    state.TracksCallClobbers <- false
    state.UseDefMap |> ignore
    (cp :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
    let phi = irReg 5UL 0 Register.RCX
    let entry = irReg 0UL 1 Register.RCX
    let uses = state.DefUseMap
    let phis = state.PhiInfos
    let hasPhi () =
      phis.ContainsKey loop && phis[loop].ContainsKey phi.VarKind
    Assert.AreEqual<bool>(false, hasPhi ())
    Assert.AreEqual<bool>(false, uses[entry].Contains phi)
    Assert.AreEqual<bool>(true, state.TryGetPhiOperands(phi).IsSome)
    Assert.AreEqual<bool>(true, hasPhi ())
    Assert.AreEqual<bool>(true, uses[entry].Contains phi)

  [<TestMethod>]
  member _.``Block maps share straight edges and merge used definitions``() =
    let code = "b90100000085ff7407ba02000000eb05ba0300000089d0c3"
    let brew = Binaries.loadX64 code
    let cfg = brew.Functions[0UL].CFG
    let block addr =
      cfg.FindVertexBy(fun v -> v.VData.Internals.PPoint.Address = addr)
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    let state = cp.State
    state.TracksCallClobbers <- false
    (cp :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
    let uses = state.DefUseMap
    let ins = state.PerVertexIncomingDefs
    let outs = state.PerVertexOutgoingDefs
    let common = irReg 0UL 1 Register.RCX
    let left = irReg 9UL 1 Register.RDX
    let phi = irReg 21UL 0 Register.RDX
    let merged = ins[block 21UL]
    Assert.AreEqual<VarPoint>(common, merged[common.VarKind])
    Assert.AreEqual<VarPoint>(phi, merged[phi.VarKind])
    Assert.AreEqual<bool>(true, uses[left].Contains phi)
    Assert.AreSame(outs[block 0UL], ins[block 9UL])

  [<TestMethod>]
  member _.``Block maps skip unread kinds until a direct query``() =
    let brew = Binaries.loadX64 "b901000000b90200000085ff75f7c3"
    let cfg = brew.Functions[0UL].CFG
    let loop = cfg.FindVertexBy(fun v -> v.VData.Internals.PPoint.Address = 5UL)
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    let state = cp.State
    state.TracksCallClobbers <- false
    (cp :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
    let ins = state.PerVertexIncomingDefs
    let phi = irReg 5UL 0 Register.RCX
    let hasPhi () =
      let phis = state.PhiInfos
      phis.ContainsKey loop && phis[loop].ContainsKey phi.VarKind
    Assert.AreEqual<bool>(false, hasPhi ())
    Assert.AreEqual<bool>(true, state.TryGetPhiOperands(phi).IsSome)
    Assert.AreEqual<VarPoint>(phi, ins[loop][phi.VarKind])

  [<TestMethod>]
  member _.``Mutually recursive phis share their only external definition``() =
    (* Both loop entries see the same edx from the entry block. *)
    let code =
      [ "ba0100000085ff7504" (* mov edx, 1; test edi, edi; jne B *)
        "85f67504" (* A: test esi, esi; jne exit *)
        "85c975f8" (* B: test ecx, ecx; jne A *)
        "89d0ba02000000c3" ] (* exit: mov eax, edx; mov edx, 2; ret *)
      |> String.concat ""
    let brew = Binaries.loadX64 code
    let cfg = brew.Functions[0UL].CFG
    let block addr =
      cfg.FindVertexBy(fun v -> v.VData.Internals.PPoint.Address = addr)
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    let entry = irReg 0UL 1 Register.RDX
    let check expected =
      cp.State.MarkVertexAsPending(block 13UL)
      (cp :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
      for addr in [ 9UL; 13UL; 17UL ] do
        let def = cp.State.TryGetIncomingDef(block addr, entry.VarKind)
        Assert.AreEqual(Some(expected addr), def)
    check (fun _ -> entry)
    (* A second external definition makes both loop phis necessary. *)
    let a, b, exit = block 9UL, block 13UL, block 17UL
    cfg.AddEdge(exit, b, cfg.FindEdge(a, b).Label)
    check (fun addr -> irReg addr 0 Register.RDX)
    cfg.RemoveEdge(cfg.FindEdge(exit, b))
    check (fun _ -> entry)

  [<TestMethod>]
  member _.``Nested phi cycles agree with the block maps``() =
    (* A merges two definitions and a back edge from C. Within the
       larger cycle, C and D only forward the value of A. *)
    let code =
      [ "ba0100000085ff7505" (* mov edx, 1; test edi, edi; jne A *)
        "ba02000000" (* mov edx, 2 *)
        "85f67504" (* A: test esi, esi; jne D *)
        "85c975f8" (* C: test ecx, ecx; jne A *)
        "85ff75f8" (* D: test edi, edi; jne C *)
        "89d0c3" ] (* mov eax, edx; ret *)
      |> String.concat ""
    let brew = Binaries.loadX64 code
    let cfg = brew.Functions[0UL].CFG
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    (cp :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
    let phi = irReg 14UL 0 Register.RDX
    let check addr =
      let v = cfg.FindVertexBy(fun v -> v.VData.Internals.PPoint.Address = addr)
      let def = cp.State.TryGetIncomingDef(v, phi.VarKind)
      Assert.AreEqual(Some phi, def)
      let ins = cp.State.PerVertexIncomingDefs
      Assert.AreEqual<VarPoint>(phi, ins[v][phi.VarKind])
    check 26UL
    check 18UL
    check 22UL

  [<TestMethod>]
  member _.``Block maps update a loop join with no downstream read``() =
    let code =
      [ "89d085ff7407" (* Read edx before the branch. *)
        "ba02000000eb05" (* 06: mov edx, 2 *)
        "ba03000000" (* 0d: mov edx, 3 *)
        "85f675fcc3" ] (* 12: loop without reading edx *)
      |> String.concat ""
    let brew = Binaries.loadX64 code
    let cfg = brew.Functions[0UL].CFG
    let block addr =
      cfg.FindVertexBy(fun v -> v.VData.Internals.PPoint.Address = addr)
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    let state = cp.State
    state.TracksCallClobbers <- false
    let ins = state.PerVertexIncomingDefs
    let outs = state.PerVertexOutgoingDefs
    let loop, right = block 18UL, block 13UL
    let phi = irReg 18UL 0 Register.RDX
    let left = irReg 6UL 1 Register.RDX
    let check expected =
      state.MarkVertexAsPending loop
      (cp :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
      Assert.AreEqual<VarPoint>(expected, ins[loop][phi.VarKind])
      Assert.AreEqual<VarPoint>(expected, outs[block 22UL][phi.VarKind])
      let actual = state.TryGetIncomingDef(loop, phi.VarKind)
      Assert.AreEqual(Some expected, actual)
      let hasPhi = state.TryGetPhiOperands(phi).IsSome
      Assert.AreEqual<bool>((expected = phi), hasPhi)
    check phi
    let edge = cfg.FindEdge(right, loop)
    cfg.RemoveEdge edge
    check left
    cfg.AddEdge(right, loop, edge.Label)
    check phi

  [<TestMethod>]
  member _.``Full maps keep a queried phi until its back edge leaves``() =
    let brew = Binaries.loadX64 "b901000000b90200000085ff75f7c3"
    let cfg = brew.Functions[0UL].CFG
    let loop = cfg.FindVertexBy(fun v -> v.VData.Internals.PPoint.Address = 5UL)
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    let state = cp.State
    state.TracksCallClobbers <- false
    let compute () =
      state.MarkVertexAsPending loop
      (cp :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
    compute ()
    let phi = irReg 5UL 0 Register.RCX
    let entry = irReg 0UL 1 Register.RCX
    let body = irReg 5UL 1 Register.RCX
    Assert.AreEqual<bool>(true, state.TryGetPhiOperands(phi).IsSome)
    let name = state.GetSSAVar phi
    let ins, outs = state.PerVertexIncomingDefs, state.PerVertexOutgoingDefs
    let uses = state.DefUseMap
    Assert.AreEqual(phi, ins[loop][phi.VarKind])
    Assert.AreEqual(body, outs[loop][phi.VarKind])
    Assert.AreEqual<bool>(true, uses[entry].Contains phi)
    Assert.AreEqual<bool>(true, uses[body].Contains phi)
    Assert.AreEqual(name, state.GetSSAVar phi)
    cfg.RemoveEdge(cfg.FindEdge(loop, loop))
    compute ()
    Assert.AreEqual(entry, ins[loop][phi.VarKind])
    Assert.AreEqual<bool>(false, uses[entry].Contains phi)
    Assert.AreEqual<bool>(false, state.SSAVarToVp.ContainsKey name)

  [<TestMethod>]
  [<DataRow(true)>]
  [<DataRow(false)>]
  member _.``Removing a back edge restores register and stack values``(track) =
    let brew =
      [ "b901000000" (* 00: mov ecx, 1 *)
        "4883ec10" (* 05: sub rsp, 16 *)
        "ffc1" (* 09: inc ecx *)
        "85ff" (* 0b: test edi, edi *)
        "75f6" (* 0d: jne 5 *)
        "4889c8" (* 0f: mov rax, rcx *)
        "4889e2" (* 12: mov rdx, rsp *)
        "c3" ]
      |> String.concat ""
      |> Binaries.loadX64
    let cfg = brew.Functions[0UL].CFG
    let loop = cfg.FindVertexBy(fun v -> v.VData.Internals.PPoint.Address = 5UL)
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    let state = cp.State
    state.TracksCallClobbers <- track
    let rcx = Regular(Register.toRegID Register.RCX)
    let rsp = Register.toRegID Register.RSP
    let reg = brew.BinHandle.RegisterFactory.GetRegVar rsp
    let check count stack =
      state.MarkVertexAsPending loop
      (cp :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
      let c = state.GetAbsValueOfUse(ProgramPoint(0xFUL, 1), rcx)
      let sp = state.EvaluateAddressExpr(ProgramPoint(0x12UL, 1), reg)
      Assert.AreEqual<ConstantDomain.Lattice>(count, c)
      Assert.AreEqual<AddressDomain.Lattice>(stack, sp)
    let label = cfg.FindEdge(loop, loop).Label
    let slot = AddressDomain.StackAddr(BitVector(-16L, 64<rt>))
    for _ in 1..2 do
      check ConstantDomain.NotAConst AddressDomain.NotAConst
      cfg.RemoveEdge(cfg.FindEdge(loop, loop))
      check (mkConst 2u 64<rt>) slot
      cfg.AddEdge(loop, loop, label)

  [<TestMethod>]
  [<DataRow(true)>]
  [<DataRow(false)>]
  member _.``Sparse Data Flow reads late past a definition that left``(track) =
    let brew =
      [ "31c9" (* 00: xor ecx, ecx *)
        "85d2" (* 02: test edx, edx *)
        "7406" (* 04: je 0xc *)
        "b905000000" (* 06: mov ecx, 5 *)
        "c3" (* 0b: ret *)
        "89c8" (* 0c: mov eax, ecx *)
        "c3" (* 0e: ret *) ]
      |> String.concat ""
      |> Binaries.loadX64
    let cfg = brew.Functions[0UL].CFG
    let at addr =
      cfg.FindVertexBy(fun b -> b.VData.Internals.PPoint.Address = addr)
    let read = at 0xCUL
    let preds = cfg.GetPredEdges read
    cfg.RemoveVertex read
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    cp.State.TracksCallClobbers <- track
    let dfa = cp :> IDataFlowComputable<_, _, _>
    dfa.Compute cfg |> ignore
    let def = at 0x6UL
    let old = cp.State.GetSSAVar(irReg 0x6UL 1 Register.RCX)
    cp.State.MarkVertexAsRemoval def
    cfg.RemoveVertex def
    let v = cfg.AddVertex read.VData
    for e in preds do cfg.AddEdge(e.First, v, e.Label)
    cp.State.MarkVertexAsPending v
    dfa.Compute cfg |> ignore
    if not track then
      Assert.AreEqual<bool>(false, cp.State.SSAVarToVp.ContainsKey old)
    else
      ()
    (* The block at 0x6 put 5 in ecx before anything read it, and it has left
       since, so the zero of 0x0 alone reaches the read that comes late. *)
    let rcx = Regular(Register.toRegID Register.RCX)
    let ecx = cp.State.GetAbsValueOfUse(ProgramPoint(0xCUL, 1), rcx)
    Assert.AreEqual<ConstantDomain.Lattice>(mkConst 0u 64<rt>, ecx)

  [<TestMethod>]
  member _.``Sparse Data Flow rejoins a grown operand in an instruction``() =
    let brew =
      [ "0010a0e3" (* 00: mov r1, #0 *)
        "000081e2" (* 04: add r0, r1, #0 *)
        "000052e3" (* 08: cmp r2, #0 *)
        "0000a013" (* 0c: movne r0, #0 *)
        "0030a0e1" (* 10: mov r3, r0 *)
        "0510a0e3" (* 14: mov r1, #5 *)
        "012052e2" (* 18: subs r2, r2, #1 *)
        "f8ffff1a" (* 1c: bne 0x4 *)
        "1eff2fe1" (* 20: bx lr *) ]
      |> String.concat ""
      |> Binaries.loadARMv7
    let src, dst = ProgramPoint(0x1CUL, 2), ProgramPoint(0x4UL, 0)
    let state = computeWithLateEdge brew src dst
    (* The jump back to 0x4 leaves r1 unknown there, and so the r0 that 0x4
       defines. The phi that the predicated move at 0xc leaves inside its
       instruction must take the grown r0 in, though it still joins the same
       definition. *)
    let r0 = Regular(FrontEnd.ARM32.Register.toRegID FrontEnd.ARM32.Register.R0)
    let value = state.GetAbsValueOfUse(ProgramPoint(0x10UL, 1), r0)
    Assert.AreEqual<ConstantDomain.Lattice>(ConstantDomain.NotAConst, value)

  [<TestMethod>]
  member _.``Removing a pending block preserves the new owner``() =
    let brew = Binaries.loadOne Binaries.sample7
    let cfg = brew.Functions[0UL].CFG
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    let dfa = cp :> IDataFlowComputable<_, _, _>
    dfa.Compute cfg |> ignore
    let old =
      cfg.FindVertexBy(fun b -> b.VData.Internals.PPoint.Address = 0x4BUL)
    cp.State.MarkVertexAsRemoval old
    cfg.RemoveVertex old
    let replacement = cfg.AddVertex old.VData
    let stmts = cp.State.GetStmtInfos replacement
    cp.State.MarkVertexAsPending old
    dfa.Compute cfg |> ignore
    for _, pp in stmts do
      let _, owner = cp.State.StmtOfBBLs[pp]
      Assert.AreSame(replacement, owner)

  [<TestMethod>]
  member _.``Sparse Data Flow Removal Test 1``() =
    let brew = Binaries.loadOne Binaries.sample7
    let cfg = brew.Functions[0UL].CFG
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    let dfa = cp :> IDataFlowComputable<_, _, _>
    dfa.Compute cfg |> ignore
    let join =
      cfg.FindVertexBy(fun b -> b.VData.Internals.PPoint.Address = 0x4BUL)
    cp.State.MarkVertexAsRemoval join
    cfg.RemoveVertex join
    dfa.Compute cfg |> ignore
    (* The phi at 0x4b leaves the graph with its vertex, so the store at 0x31
       is no longer used there. *)
    let uses = cp.State.DefUseMap[irStk 0x31UL 1 -12]
    Assert.AreEqual<bool>(false, uses.Contains(irStk 0x4BUL 0 -12))
#endif

  [<TestMethod>]
  member _.``What a function gets reaches its entry past jumps back there``() =
    (* push rbx; test rdi, rdi; je 9; pop rbx; jmp 0; pop rbx; ret: a function
       that calls itself as its tail jumps back to where it starts, with the
       stack pointer where the function got it. *)
    let brew = Binaries.loadX64 "534885ff74035bebf75bc3"
    let hdl, cfg = brew.BinHandle, brew.Functions[0UL].CFG
    let sp = Register.toRegID Register.RSP
    let init = LowUIRAddress.initialValue hdl |> Option.map snd
    let evaluate (cp: ConstantPropagation) =
      (cp :> IDataFlowComputable<_, _, _>).Compute cfg |> ignore
      cp.State.EvaluateAddressExpr(ProgramPoint(0UL, 1),
                                   hdl.RegisterFactory.GetRegVar sp)
    let told = ConstantPropagation(hdl, cfg.Vertices, entryPoint = 0UL)
    let untold = ConstantPropagation(hdl, cfg.Vertices)
    Assert.AreEqual<AddressDomain.Lattice option>(init, Some(evaluate told))
    Assert.AreEqual<AddressDomain.Lattice option>(init, Some(evaluate untold))

  [<TestMethod>]
  member _.``Sparse Data Flow Reset Test 1``() =
    let brew = Binaries.loadOne Binaries.sample1
    let cfg = brew.Functions[0UL].CFG
    let cp = ConstantPropagation(brew.BinHandle, cfg.Vertices)
    let state = cp.State
    for v in cfg.Vertices do state.MarkVertexAsRemoval v
    state.Reset()
    (* A reset state must not invalidate the discarded graph's vertices. *)
    Assert.AreEqual<bool>(false, fst <| state.DequeueVertexForRemoval())

  [<TestMethod>]
  member _.``Sensitive Data Flow Reset Test 1``() =
    let brew = Binaries.loadOne Binaries.sample3
    let cfg = brew.Functions[0UL].CFG
    let scheme =
      { new LowUIRSensitiveDataFlow.IScheme<int> with
          member _.DefaultExecutionContext = 0
          member _.TryComputeExecutionContext(_, exeCtx, _, _) = Some exeCtx
          member _.OnVertexNewlyAnalyzed _ = ()
          member _.OnRemoveVertex _ = () }
    let cp = LowUIRSensitiveConstantPropagation(brew.BinHandle, scheme)
    let state = cp.State
    for v in cfg.Vertices do state.TryMarkVertexAsRemoval v |> ignore
    state.Reset()
    (* A reset state must not invalidate the discarded graph's vertices. *)
    Assert.AreEqual<bool>(true, Seq.isEmpty state.VerticesForRemoval)
