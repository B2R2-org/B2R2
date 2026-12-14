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

/// Builds the operands of an instruction as trees that follow its disassembly:
/// the operands in the order it writes them, a shift folded into the operand
/// it shifts, and the address of a memory operand in the order it writes its
/// parts.
module internal B2R2.FrontEnd.ARM32.OperandExprs

open B2R2
open B2R2.FrontEnd.BinLifter

let private op kind operands = OperandExpr.Op(kind, operands)

let private imm (v: uint64) = OperandExpr.Imm v

/// A register, with the "!" of a block transfer that writes it back.
let private regOf ins isRegList r =
  let expr = OperandExpr.Reg(Register.toString r)
  if Disasm.writesBack ins isRegList then op OperatorKind.WriteBack [| expr |]
  else expr

let private reg ins r = regOf ins false r

let private regList (ins: Instruction) regs =
  let regs = List.map (regOf ins true) regs |> List.toArray
  let list = op OperatorKind.RegList regs
  if ins.Caret then op (OperatorKind.Custom "caret") [| list |] else list

let private simdReg ins = function
  | Vector v -> reg ins v
  | Scalar(v, None) -> op (OperatorKind.Custom "alllanes") [| reg ins v |]
  | Scalar(v, Some i) -> op OperatorKind.Index [| reg ins v; imm (uint64 i) |]

let private simdList ins regs =
  op OperatorKind.RegList (List.map (simdReg ins) regs |> List.toArray)

let private simd ins = function
  | SFReg s -> simdReg ins s
  | OneReg s -> simdList ins [ s ]
  | TwoRegs(s1, s2) -> simdList ins [ s1; s2 ]
  | ThreeRegs(s1, s2, s3) -> simdList ins [ s1; s2; s3 ]
  | FourRegs(s1, s2, s3, s4) -> simdList ins [ s1; s2; s3; s4 ]

/// A special register, with the fields it names, such as the nzcvq of
/// apsr_nzcvq.
let private specReg ins r = function
  | None ->
    reg ins r
  | Some f ->
    let fields = OperandExpr.Sym((Disasm.flagToString f).TrimStart '_')
    op (OperatorKind.Custom "fields") [| reg ins r; fields |]

/// The shift of an operand, written after it: RRX shifts by no amount it
/// writes, and the others by an immediate.
let private shifted operands (shiftOp, Imm amount) =
  let kind = OperatorKind.Shift(Disasm.srTypeToString shiftOp)
  if shiftOp = ShiftOp.RRX then op kind operands
  else op kind (Array.append operands [| imm (uint64 amount) |])

let private withShift expr = function
  | Some shift when Disasm.isShiftShown shift -> shifted [| expr |] shift
  | _ -> expr

/// An offset added to or subtracted from a base, as its sign says.
let private offsetFrom sign baseExpr offset =
  match sign with
  | Some Minus -> op OperatorKind.Sub [| baseExpr; offset |]
  | _ -> op OperatorKind.Add [| baseExpr; offset |]

/// A step standing alone after a post-indexed access, negated when the
/// disassembly writes it with a minus.
let private signed sign step =
  match sign with
  | Some Minus -> op OperatorKind.Neg [| step |]
  | _ -> step

/// A post-indexed address: the base the access is at, and the step the base
/// moves by afterwards.
let private postIndexed baseExpr step =
  op OperatorKind.PostIndex [| baseExpr; step |]

/// An immediate offset. A post-indexed access writes a zero one, without its
/// sign; the others leave it out.
let private immOffset ins isPost (r, sign, offset) =
  let v = defaultArg offset 0L
  if isPost then
    let sign = if v = 0L then None else sign
    postIndexed (reg ins r) (signed sign (imm (uint64 v)))
  elif v = 0L then
    reg ins r
  else
    offsetFrom sign (reg ins r) (imm (uint64 v))

let private regOffset ins isPost (b, sign, r, shift) =
  let offset = withShift (reg ins r) shift
  if isPost then postIndexed (reg ins b) (signed sign offset)
  else offsetFrom sign (reg ins b) offset

/// A base with the alignment SIMD writes after a colon, and the register it
/// moves by, which makes the access a post-indexed one.
let private alignOffset ins (b, align, r) =
  let baseExpr =
    match align with
    | Some a -> op (OperatorKind.Custom "align") [| reg ins b; imm (uint64 a) |]
    | None -> reg ins b
  match r with
  | Some r -> postIndexed baseExpr (reg ins r)
  | None -> baseExpr

/// The address an offset forms, which the access reads or writes at.
let private address ins isPost = function
  | ImmOffset(r, sign, v) -> immOffset ins isPost (r, sign, v)
  | RegOffset(b, sign, r, shift) -> regOffset ins isPost (b, sign, r, shift)
  | AlignOffset(b, align, r) -> alignOffset ins (b, align, r)

/// A label, which the disassembly writes as the address it names: alone for
/// a branch, and as the address read from otherwise.
let private literal (ins: Instruction) lbl =
  let target =
    Disasm.processAddrExn32 ins ins.Address
    |> Disasm.calculateRelativePC ins lbl
    |> imm
  if (ins :> IInstruction).IsBranch then target else OperandExpr.Deref target

let private memory ins = function
  | OffsetMode o ->
    OperandExpr.Deref(address ins false o)
  | PreIdxMode o ->
    OperandExpr.Deref(op OperatorKind.WriteBack [| address ins false o |])
  | PostIdxMode o ->
    OperandExpr.Deref(address ins true o)
  | UnIdxMode(r, opt) ->
    let access = OperandExpr.Deref(reg ins r)
    op (OperatorKind.Custom "option") [| access; imm (uint64 opt) |]
  | LiteralMode lbl ->
    literal ins lbl

/// A barrier option, by its name, or by its number where it has no name.
let private barrier opt =
  if Disasm.optKind opt = AsmWordKind.String then
    OperandExpr.Sym(Disasm.optToString opt)
  else
    imm (uint64 opt)

/// The tree of an operand that stands on its own, or None for one that the
/// disassembly does not write.
let private standalone ins = function
  | OprReg r -> Some(reg ins r)
  | OprSpecReg(r, flag) -> Some(specReg ins r flag)
  | OprRegList regs -> Some(regList ins regs)
  | OprSIMD s -> Some(simd ins s)
  | OprImm v -> Some(imm (uint64 v))
  | OprFPImm f -> Some(OperandExpr.FImm f)
  | OprMemory mode -> Some(memory ins mode)
  | OprOption opt -> Some(barrier opt)
  | OprIflag flag -> Some(OperandExpr.Sym(Disasm.iFlagToString flag))
  | OprEndian e -> Some(OperandExpr.Sym(Disasm.endToString e))
  | OprCond c when Disasm.condToString c = "" -> None
  | OprCond c -> Some(OperandExpr.Sym(Disasm.condToString c))
  | OprHintOpt h -> Some(OperandExpr.Sym(Disasm.hintOptToString h))
  | OprShift _ | OprRegShift _ | GoToLabel _ -> None

/// The operand the next shift applies to, taken off the trees built so far.
let private shiftee acc =
  match acc with
  | prev :: rest -> [| prev |], rest
  | [] -> [||], []

/// Adds an operand to the trees built so far, most recent first. A shift
/// joins the operand before it, which is what it shifts.
let private addOperand ins acc opr =
  match opr with
  | OprShift shift when Disasm.isShiftShown shift ->
    let operands, rest = shiftee acc
    shifted operands shift :: rest
  | OprRegShift(s, r) ->
    let operands, rest = shiftee acc
    let kind = OperatorKind.Shift(Disasm.srTypeToString s)
    op kind (Array.append operands [| reg ins r |]) :: rest
  | _ ->
    match standalone ins opr with
    | Some expr -> expr :: acc
    | None -> acc

let private operandList = function
  | NoOperand -> []
  | OneOperand o1 -> [ o1 ]
  | TwoOperands(o1, o2) -> [ o1; o2 ]
  | ThreeOperands(o1, o2, o3) -> [ o1; o2; o3 ]
  | FourOperands(o1, o2, o3, o4) -> [ o1; o2; o3; o4 ]
  | FiveOperands(o1, o2, o3, o4, o5) -> [ o1; o2; o3; o4; o5 ]
  | SixOperands(o1, o2, o3, o4, o5, o6) -> [ o1; o2; o3; o4; o5; o6 ]

/// The operands of the instruction as trees.
let ofInstruction (ins: Instruction) =
  operandList ins.Operands
  |> List.fold (addOperand ins) []
  |> List.rev
  |> List.toArray
