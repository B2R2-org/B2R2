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

/// Builds the operands of an instruction as trees that follow its A64
/// disassembly: the operands in the order it writes them, a shift or an
/// extension written after an operand folded into that operand, and the parts
/// of a memory operand in the order it writes them.
module internal B2R2.FrontEnd.ARM64.OperandExprs

open B2R2
open B2R2.FrontEnd.BinLifter

let private reg r = OperandExpr.Reg(Register.toString r)

let private imm (v: int64) = OperandExpr.Imm(uint64 v)

let private sym name = OperandExpr.Sym name

let private op kind operands = OperandExpr.Op(kind, operands)

/// A vector register with the arrangement written after it, as in v0.4s.
let private arranged r vec =
  let spec = sym (Disasm.simdVectorToString vec)
  op (OperatorKind.Custom "arrangement") [| reg r; spec |]

let private ofSIMDReg simd =
  match simd with
  | ScalarReg r -> reg r
  | VecReg(r, vec)
  | VecRegWithIdx(r, vec, _) -> arranged r vec

let private withIndex simd expr =
  match simd with
  | VecRegWithIdx(_, _, idx) ->
    op OperatorKind.Index [| expr; imm (int64 idx) |]
  | _ ->
    expr

/// The registers of a list, of which a list of four is written as a range of
/// its first and its last.
let private listElems simds =
  match simds with
  | [ s1; _; _; s4 ] ->
    let range = [| ofSIMDReg s1; ofSIMDReg s4 |]
    [| op (OperatorKind.Range) range |]
  | _ ->
    simds |> List.map ofSIMDReg |> List.toArray

let private simdList simds =
  let list = op OperatorKind.RegList (listElems simds)
  match simds with
  | s :: _ -> withIndex s list
  | [] -> list

let private amount amt =
  match amt with
  | Imm i -> imm i
  | Reg r -> reg r

let private shifted expr (s, amt) =
  let kind = OperatorKind.Shift(Disasm.shiftOperationToString s)
  op kind [| expr; amount amt |]

/// An extension, whose amount goes unwritten when it is zero.
let private extended expr (ext, amt) =
  let kind = OperatorKind.Shift(Disasm.extToString ext)
  match amt with
  | None
  | Some 0L -> op kind [| expr |]
  | Some i -> op kind [| expr; imm i |]

/// A shift or an extension after an operand, where LSL #0 goes unwritten.
let private regOffset expr regOff =
  match regOff with
  | ShiftOffset(ShiftOp.LSL, Imm 0L) -> expr
  | ShiftOffset s -> shifted expr s
  | ExtRegOffset e -> extended expr e

/// A shift or an extension of the index register of an address, where a zero
/// amount is written (see Disasm.memRegOffString).
let private memRegOffset expr regOff =
  match regOff with
  | ShiftOffset s ->
    shifted expr s
  | ExtRegOffset(ext, Some 0L) ->
    op (OperatorKind.Shift(Disasm.extToString ext)) [| expr; imm 0L |]
  | ExtRegOffset e ->
    extended expr e

let private index r regOff =
  match regOff with
  | Some regOff -> memRegOffset (reg r) regOff
  | None -> reg r

/// The target of a PC-relative operand, as the disassembly writes it.
let private label (ins: Instruction) offset =
  let pc = Disasm.processAddrExn64 ins ins.Address
  imm (int64 pc + offset)

let private immAddress ins mode offset =
  match offset with
  | BaseOffset(r, (None | Some 0L)) when Disasm.omitsZeroOffset ins mode ->
    reg r
  | BaseOffset(r, disp) ->
    op OperatorKind.Add [| reg r; imm (defaultArg disp 0L) |]
  | Lbl offset ->
    label ins offset

let private address ins mode offset =
  match offset with
  | ImmOffset offset ->
    immAddress ins mode offset
  | RegOffset(rn, rm, regOff) ->
    op OperatorKind.Add [| reg rn; index rm regOff |]

/// A post-indexed address, as in [x0], #4: the base the access is at, and the
/// step the base then moves by.
let private postIndexed offset =
  let baseExpr, step =
    match offset with
    | ImmOffset(BaseOffset(r, disp)) -> reg r, imm (defaultArg disp 0L)
    | ImmOffset(Lbl _) -> Terminator.impossible ()
    | RegOffset(rn, rm, regOff) -> reg rn, index rm regOff
  op OperatorKind.PostIndex [| baseExpr; step |]

/// A PC-relative label, which is a memory access for the loads and the
/// prefetches that read at it, but not for the branches, ADR and ADRP.
let private literal (ins: Instruction) offset =
  let target = label ins offset
  match ins.Opcode with
  | Opcode.ADR | Opcode.ADRP -> target
  | _ when (ins :> IInstruction).IsBranch -> target
  | _ -> OperandExpr.Deref target

let private memory ins mode =
  match mode with
  | BaseMode offset ->
    OperandExpr.Deref(address ins mode offset)
  | PreIdxMode offset ->
    let addr = address ins mode offset
    OperandExpr.Deref(op OperatorKind.WriteBack [| addr |])
  | PostIdxMode offset ->
    OperandExpr.Deref(postIndexed offset)
  | LiteralMode(ImmOffset(Lbl offset)) ->
    literal ins offset
  | LiteralMode offset ->
    address ins mode offset

let private ofOperand ins opr =
  match opr with
  | OprRegister r -> reg r
  | OprSIMD simd -> ofSIMDReg simd |> withIndex simd
  | OprSIMDList simds -> simdList simds
  | OprImm c -> imm c
  | OprFPImm f -> OperandExpr.FImm f
  | OprNZCV v -> imm (int64 v)
  | OprMemory mode -> memory ins mode
  | OprOption o -> sym (Disasm.optToString o)
  | OprPstate p -> sym (Disasm.pStToString p)
  | OprSysReg key -> OperandExpr.Reg(Disasm.sysRegName key)
  | OprSysOp enc -> sym (Disasm.sysOpName enc)
  | OprHintOpt h -> sym (Disasm.hintOptToString h)
  | OprPrfOp p -> sym (Disasm.prfOpToString p)
  | OprCond c -> sym (Disasm.condToString (Some c))
  | OprFbits v
  | OprLSB v -> imm (int64 v)
  | OprShift _
  | OprExtReg _ -> Terminator.impossible ()

/// Adds an operand to the trees built so far, the newest first: a shift or an
/// extension wraps the operand it follows, and what goes unwritten is left
/// out.
let private push ins exprs opr =
  match opr, exprs with
  | OprShift(ShiftOp.LSL, Imm 0L), _
  | OprExtReg None, _ -> exprs
  | OprShift s, prev :: rest -> shifted prev s :: rest
  | OprExtReg(Some regOff), prev :: rest -> regOffset prev regOff :: rest
  | OprRegister r, _ when Disasm.isRET ins && r = R.X30 -> exprs
  | _ -> ofOperand ins opr :: exprs

let private toList operands =
  match operands with
  | NoOperand -> []
  | OneOperand o1 -> [ o1 ]
  | TwoOperands(o1, o2) -> [ o1; o2 ]
  | ThreeOperands(o1, o2, o3) -> [ o1; o2; o3 ]
  | FourOperands(o1, o2, o3, o4) -> [ o1; o2; o3; o4 ]
  | FiveOperands(o1, o2, o3, o4, o5) -> [ o1; o2; o3; o4; o5 ]

/// DC writes the operation it names ahead of its register, as an operand.
let private withDataCacheOp (ins: Instruction) exprs =
  match SysOp.tryOfDataCacheOpcode ins.Opcode with
  | Some e -> sym (e.Name.ToLowerInvariant()) :: exprs
  | None -> exprs

/// The operands of the instruction as trees.
let ofInstruction (ins: Instruction) =
  toList ins.Operands
  |> List.fold (push ins) []
  |> List.rev
  |> withDataCacheOp ins
  |> List.toArray
