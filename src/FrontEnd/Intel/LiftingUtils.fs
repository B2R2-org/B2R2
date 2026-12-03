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

module internal B2R2.FrontEnd.Intel.LiftingUtils

open B2R2
open B2R2.BinIR
open B2R2.BinIR.LowUIR
open B2R2.BinIR.LowUIR.AST.InfixOp
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.BinLifter.LiftingUtils

/// Assigns to the given target, shadowing the plain assignment operator. A
/// direct target is written exactly as given; a sized one is an instruction
/// operand written under Intel's operand-size rules, which perform
/// zero-padding when necessary (see Intel Manual 3.4.1.1). In 64-bit mode the
/// operand size determines the number of valid bits: 64-bit operands generate
/// a 64-bit result in the destination general-purpose register, 32-bit
/// operands a 32-bit result zero-extended to 64 bits, and 8- and 16-bit
/// operands leave the upper 56 or 48 bits of the register unmodified.
let inline (:=) target src =
  match target with
  | AssignTarget.Direct dst -> AST.assign dst src
  | AssignTarget.Sized(size, dst) -> assignSized size dst src

let numInsLen (ins: Instruction) (bld: ILowUIRBuilder) =
  numU32 ins.Length bld.RegType

let numOprSize = function
  | 8<rt> | 16<rt> | 32<rt> | 64<rt> | 128<rt> | 256<rt> | 512<rt> as rt ->
    numI32 (int rt) rt
  | _ ->
    raise InvalidOperandSizeException

let inline is64bit (bld: ILowUIRBuilder) = bld.RegType = 64<rt>

let is64REXW bld (ins: Instruction) =
  is64bit bld && REXPrefix.hasW ins.REXPrefix

#if DEBUG
let assert32 bld = if is64bit bld then raise InvalidISAException else ()
#endif

let inline getOperationSize (i: Instruction) = i.MainOperationSize

let inline getEffAddrSz (i: Instruction) = i.PointerSize

let inline getImmValue (imm: Operand) =
  if imm.Kind = OperandKind.Imm then imm.Value
  else raise InvalidOperandException

let inline isConst (e: Expr) =
  match e with
  | Num _ -> true
  | _ -> false

let private getMemExpr128 expr =
  match expr with
  | Load(Endian = e
         Type = 128<rt>
         Addr = BinOp(Op = BinOpType.ADD; Left = b; Right = Num(Value = n)))
  | Load(Endian = e
         Type = 128<rt>
         Addr = BinOp(Op = BinOpType.ADD; Left = Num(Value = n); Right = b)) ->
    let off1 = AST.num n
    let off2 = BitVector.Add(n, BitVector(8, n.Length)) |> AST.num
    struct (AST.load e 64<rt> (b .+ off2), AST.load e 64<rt> (b .+ off1))
  | Load(Endian = e; Type = 128<rt>; Addr = expr) ->
    let qwordAt8 = AST.load e 64<rt> (expr .+ numI32 8 (Expr.typeOf expr))
    struct (qwordAt8, AST.load e 64<rt> expr)
  | _ ->
    raise InvalidOperandException

let private getMemExpr256 expr =
  match expr with
  | Load(Endian = e
         Type = 256<rt>
         Addr = BinOp(Op = BinOpType.ADD; Left = b; Right = Num(Value = n)))
  | Load(Endian = e
         Type = 256<rt>
         Addr = BinOp(Op = BinOpType.ADD; Left = Num(Value = n); Right = b)) ->
    let off1 = AST.num n
    let off2 = BitVector.Add(n, BitVector(8, n.Length)) |> AST.num
    let off3 = BitVector.Add(n, BitVector(16, n.Length)) |> AST.num
    let off4 = BitVector.Add(n, BitVector(24, n.Length)) |> AST.num
    let qwordAtOffset4 = AST.load e 64<rt> (b .+ off4)
    let qwordAtOffset3 = AST.load e 64<rt> (b .+ off3)
    let qwordAtOffset2 = AST.load e 64<rt> (b .+ off2)
    let qwordAtOffset1 = AST.load e 64<rt> (b .+ off1)
    struct (qwordAtOffset4, qwordAtOffset3, qwordAtOffset2, qwordAtOffset1)
  | Load(Endian = e; Type = 256<rt>; Addr = expr) ->
    let qwordAt24 = AST.load e 64<rt> (expr .+ numI32 24 (Expr.typeOf expr))
    let qwordAt16 = AST.load e 64<rt> (expr .+ numI32 16 (Expr.typeOf expr))
    let qwordAt8 = AST.load e 64<rt> (expr .+ numI32 8 (Expr.typeOf expr))
    struct (qwordAt24, qwordAt16, qwordAt8, AST.load e 64<rt> expr)
  | _ ->
    raise InvalidOperandException

let private getMemExpr512 expr =
  match expr with
  | Load(Endian = e
         Type = 512<rt>
         Addr = BinOp(Op = BinOpType.ADD; Left = b; Right = Num(Value = n)))
  | Load(Endian = e
         Type = 512<rt>
         Addr = BinOp(Op = BinOpType.ADD; Left = Num(Value = n); Right = b)) ->
    let off1 = AST.num n
    let off2 = BitVector.Add(n, BitVector(8, n.Length)) |> AST.num
    let off3 = BitVector.Add(n, BitVector(16, n.Length)) |> AST.num
    let off4 = BitVector.Add(n, BitVector(24, n.Length)) |> AST.num
    let off5 = BitVector.Add(n, BitVector(32, n.Length)) |> AST.num
    let off6 = BitVector.Add(n, BitVector(40, n.Length)) |> AST.num
    let off7 = BitVector.Add(n, BitVector(48, n.Length)) |> AST.num
    let off8 = BitVector.Add(n, BitVector(56, n.Length)) |> AST.num
    let qword8 = AST.load e 64<rt> (b .+ off8)
    let qword7 = AST.load e 64<rt> (b .+ off7)
    let qword6 = AST.load e 64<rt> (b .+ off6)
    let qword5 = AST.load e 64<rt> (b .+ off5)
    let qword4 = AST.load e 64<rt> (b .+ off4)
    let qword3 = AST.load e 64<rt> (b .+ off3)
    let qword2 = AST.load e 64<rt> (b .+ off2)
    let qword1 = AST.load e 64<rt> (b .+ off1)
    struct (qword8, qword7, qword6, qword5, qword4, qword3, qword2, qword1)
  | Load(Endian = e; Type = 512<rt>; Addr = expr) ->
    let qword56 = AST.load e 64<rt> (expr .+ numI32 56 (Expr.typeOf expr))
    let qword48 = AST.load e 64<rt> (expr .+ numI32 48 (Expr.typeOf expr))
    let qword40 = AST.load e 64<rt> (expr .+ numI32 40 (Expr.typeOf expr))
    let qword32 = AST.load e 64<rt> (expr .+ numI32 32 (Expr.typeOf expr))
    let qword24 = AST.load e 64<rt> (expr .+ numI32 24 (Expr.typeOf expr))
    let qword16 = AST.load e 64<rt> (expr .+ numI32 16 (Expr.typeOf expr))
    let qword8 = AST.load e 64<rt> (expr .+ numI32 8 (Expr.typeOf expr))
    let qword = AST.load e 64<rt> expr
    struct (qword56, qword48, qword40, qword32, qword24, qword16, qword8, qword)
  | _ ->
    raise InvalidOperandException

let isSegReg = function
  | Register.CS
  | Register.DS
  | Register.SS
  | Register.ES
  | Register.FS
  | Register.GS -> true
  | _ -> false

let isMemOpr (o: Operand) = o.Kind = OperandKind.Mem

/// Tells whether the given segment adds a base to the addresses it covers.
/// 64-bit mode takes the base of CS, DS, ES, and SS as zero, leaving only FS
/// and GS a base of their own.
let private hasSegBase bld seg =
  not (is64bit bld) || seg = R.FS || seg = R.GS

let private segRegToBase = function
  | R.CS -> R.CSBase
  | R.DS -> R.DSBase
  | R.ES -> R.ESBase
  | R.FS -> R.FSBase
  | R.GS -> R.GSBase
  | R.SS -> R.SSBase
  | _ -> Terminator.impossible ()

/// Adds a segment's base to an effective address.
let private withSegBase bld seg e =
  let bse = regVar bld (segRegToBase seg)
  let baseSize = Expr.typeOf bse
  if Expr.typeOf e = baseSize then bse .+ e
  else bse .+ AST.zext baseSize e

let private ldMem (ins: Instruction) bld oprSize e =
  match Prefix.getSegment ins.Prefixes with
  | Some s when hasSegBase bld s -> withSegBase bld s e
  | _ -> e
  |> AST.loadLE oprSize

let private numOfAddrSz (ins: Instruction) (bld: ILowUIRBuilder) n =
  let pref = ins.Prefixes
  let sz =
    if bld.RegType = 32<rt> then
      if Prefix.hasAddrSz pref then 16<rt> else 32<rt>
    elif Prefix.hasAddrSz pref then
      32<rt>
    else
      64<rt>
  numI64 n sz

let inline private sIdx ins bld (struct (r, s: Scale)) =
  match s with
  | Scale.X1 -> regVar bld r
  | Scale.X2 -> regVar bld r << numOfAddrSz ins bld 1L
  | Scale.X4 -> regVar bld r << numOfAddrSz ins bld 2L
  | Scale.X8 -> regVar bld r << numOfAddrSz ins bld 3L
  | _ -> Terminator.impossible ()

let private transMem ins bld useTmpVar b index disp oprSize =
  let address =
    match b, index, (disp: Displacement voption) with
    | ValueNone, ValueNone, ValueSome d ->
      numOfAddrSz ins bld d
    | ValueNone, ValueSome i, ValueSome d ->
      let e = (sIdx ins bld i) .+ (numOfAddrSz ins bld d)
      if not useTmpVar then
        e
      else
        let tAddress = tmpVar bld bld.RegType
        append bld {
          direct tAddress := e
        }
        tAddress
    | ValueSome b, ValueNone, ValueNone ->
      regVar bld b
    | ValueSome R.RIP, ValueNone, ValueSome d -> (* RIP-relative addressing *)
      let pc =
#if EMULATION
        numOfAddrSz ins bld (int64 (ins: Instruction).Address)
#else
        regVar bld R.RIP
#endif
      let e = pc .+ numOfAddrSz ins bld (d + int64 (ins: Instruction).Length)
      if not useTmpVar then
        e
      else
        let tAddress = tmpVar bld bld.RegType
        append bld {
          direct tAddress := e
        }
        tAddress
    | ValueSome b, ValueNone, ValueSome d ->
      let e = regVar bld b .+ (numOfAddrSz ins bld d)
      if not useTmpVar then
        e
      else
        let tAddress = tmpVar bld bld.RegType
        append bld {
          direct tAddress := e
        }
        tAddress
    | ValueSome b, ValueSome i, ValueNone ->
      let e = regVar bld b .+ (sIdx ins bld i)
      if not useTmpVar then
        e
      else
        let tAddress = tmpVar bld bld.RegType
        append bld {
          direct tAddress := e
        }
        tAddress
    | ValueSome b, ValueSome i, ValueSome d ->
      let e = regVar bld b .+ (sIdx ins bld i) .+ (numOfAddrSz ins bld d)
      if not useTmpVar then
        e
      else
        let tAddress = tmpVar bld bld.RegType
        append bld {
          direct tAddress := e
        }
        tAddress
    | _, _, _ ->
      raise InvalidOperandException
  ldMem ins bld oprSize address

/// Translates an operand to an expression. The operand readers here read the
/// fields directly rather than through the case patterns, which allocate a
/// choice value per match; every lifted instruction comes through them.
let transOpr ins bld useTmpVar (o: Operand) =
  match o.Kind with
  | OperandKind.Reg ->
    regVar bld o.Register
  | OperandKind.Mem ->
    transMem ins bld useTmpVar o.MemBase o.MemIndex o.MemDisp o.Size
  | OperandKind.Imm ->
    numI64 o.Value (getOperationSize ins)
  | OperandKind.Relative ->
    numI64 o.Value bld.RegType
  | OperandKind.Absolute ->
    numU64 (uint64 o.Value) bld.RegType
  | _ ->
    Terminator.impossible ()

/// A general-purpose register operand of the given width, or the memory
/// operand of that width, as an expression.
let private transGpOpr ins bld useTmpVar (o: Operand) sz =
  match o.Kind with
  | OperandKind.Reg ->
    let r = o.Register
    if RegisterHelper.toRegType (bld: ILowUIRBuilder).WordSize r > 64<rt> then
      let e = pseudoRegVar bld r 1
      if sz = 64<rt> then e else AST.xtlo sz e
    else
      regVar bld r
  | OperandKind.Mem when o.Size = sz ->
    transMem ins bld useTmpVar o.MemBase o.MemIndex o.MemDisp sz
  | _ ->
    raise InvalidOperandException

/// A vector register operand, or the memory operand, as the expression the
/// given reader makes of the loaded value.
let inline private transVecOpr ins bld useTmpVar (o: Operand) regVar memExpr =
  match o.Kind with
  | OperandKind.Reg ->
    regVar bld o.Register
  | OperandKind.Mem ->
    transMem ins bld useTmpVar o.MemBase o.MemIndex o.MemDisp o.Size
    |> memExpr
  | _ ->
    raise InvalidOperandException

let transOpr16 ins bld useTmpVar opr = transGpOpr ins bld useTmpVar opr 16<rt>

let transOpr32 ins bld useTmpVar opr = transGpOpr ins bld useTmpVar opr 32<rt>

let transOpr64 ins bld useTmpVar opr = transGpOpr ins bld useTmpVar opr 64<rt>

let transOpr128 ins bld useTmpVar opr =
  transVecOpr ins bld useTmpVar opr pseudoRegVar128 getMemExpr128

let transOpr256 ins bld useTmpVar opr =
  transVecOpr ins bld useTmpVar opr pseudoRegVar256 getMemExpr256

let transOpr512 ins bld useTmpVar opr =
  transVecOpr ins bld useTmpVar opr pseudoRegVar512 getMemExpr512

/// Return a tuple (jump target expr, is pc-relative?)
let transJumpTargetOpr ins (bld: ILowUIRBuilder) useTmpVar pc =
  let oprs = (ins: Instruction).Operands
  if oprs.Count <> 1 then raise InvalidOperandException else ()
  let o = oprs[0]
  match o.Kind with
  | OperandKind.Absolute ->
    struct (numU64 (uint64 o.Value) bld.RegType, false)
  (* JMPABS of Intel APX, the one branch whose target is an immediate. *)
  | OperandKind.Imm ->
    struct (numU64 (uint64 o.Value) bld.RegType, false)
  | OperandKind.Relative ->
    let wordSize = bld.RegType
    let offset = numI64 o.Value wordSize |> AST.sext wordSize
    struct (pc .+ offset, true)
  | OperandKind.Reg ->
    struct (regVar bld o.Register, false)
  | OperandKind.Mem ->
    let e = transMem ins bld useTmpVar o.MemBase o.MemIndex o.MemDisp o.Size
    struct (e, false)
  | _ ->
    raise InvalidOperandException

/// The opmask register the instruction writes under, as a variable, or
/// ValueNone when it carries no opmask. EVEX.aaa of zero names no register, so
/// a caller must not read K0 here: K0 is all ones, and the "or in a constant
/// true" that makes reading it work leaves mask logic in the IR of every
/// unmasked instruction.
let opMaskVar bld (ins: Instruction) =
  match ins.OpMask with
  | ValueSome reg ->
    ValueSome(regVar bld reg)
  | ValueNone ->
    ValueNone

/// The lanes an EVEX embedded broadcast fills. The source names one element,
/// not a vector: the parser already sized the memory operand by that element,
/// so reading the operand reads exactly what the hardware reads, and every
/// lane is a copy of it. The element need not be as wide as the lane -- a
/// converting instruction reads a narrower one -- so the two are related here
/// rather than assumed equal. Nor need it be as narrow: a dot product or a
/// complex multiply reads its doubleword in bytes or words, so a wider element
/// is split into packs, low first, and the packs repeat.
let private broadcastToArr ins bld packSz oprSize elemSz opr =
  let elem = tmpVar bld elemSz
  append bld {
    direct elem := transOpr ins bld false opr
  }
  if elemSz > packSz then
    let per = elemSz / packSz
    let pack i = AST.extract elem packSz (i % per * int packSz)
    Array.init (oprSize / packSz) pack
  else
    let lane =
      if elemSz = packSz then elem
      else Array.create (packSz / elemSz) elem |> AST.revConcat
    Array.create (oprSize / packSz) lane

/// Splits each chunk into packSz-wide packs, chunk by chunk, into one array.
/// The chunks come low first, which is the order the packs go in.
let private packChunks packSz packNum (chunks: Expr[]) =
  let pos = int packSz
  let packs = Array.zeroCreate (chunks.Length * packNum)
  for c in 0 .. chunks.Length - 1 do
    for i in 0 .. packNum - 1 do
      packs[c * packNum + i] <- AST.extract chunks[c] packSz (i * pos)
  packs

/// Reads an operand in memory into one temporary per 64-bit chunk, low chunk
/// first. A packed operation picks its source apart lane by lane, so the load
/// has to be settled before the lanes name it. An operand narrower than a
/// chunk is a chunk of its own width.
let private memChunks ins bld oprSize opr =
  match oprSize with
  | 32<rt> | 64<rt> ->
    let opr = transOpr ins bld false opr
    let mem = tmpVar bld oprSize
    append bld {
      direct mem := AST.zext oprSize opr
    }
    [| mem |]
  | 128<rt> ->
    let struct (oB, oA) = transOpr128 ins bld false opr
    let struct (mB, mA) = tmpVars2 bld 64<rt>
    append bld {
      direct mA := oA
      direct mB := oB
    }
    [| mA; mB |]
  | 256<rt> ->
    let struct (oD, oC, oB, oA) = transOpr256 ins bld false opr
    let struct (mD, mC, mB, mA) = tmpVars4 bld 64<rt>
    append bld {
      direct mA := oA
      direct mB := oB
      direct mC := oC
      direct mD := oD
    }
    [| mA; mB; mC; mD |]
  | 512<rt> ->
    let struct (oH, oG, oF, oE, oD, oC, oB, oA) =
      transOpr512 ins bld false opr
    let struct (mD, mC, mB, mA) = tmpVars4 bld 64<rt>
    let struct (mH, mG, mF, mE) = tmpVars4 bld 64<rt>
    append bld {
      direct mA := oA
      direct mB := oB
      direct mC := oC
      direct mD := oD
      direct mE := oE
      direct mF := oF
      direct mG := oG
      direct mH := oH
    }
    [| mA; mB; mC; mD; mE; mF; mG; mH |]
  | _ ->
    raise InvalidOperandSizeException

/// Reads an operand that is not in memory as its 64-bit chunks, low chunk
/// first. A register names its halves already, so nothing has to be settled.
let private regChunks ins bld oprSize opr =
  match oprSize with
  | 32<rt> | 64<rt> ->
    [| transOpr ins bld false opr |]
  | 128<rt> ->
    let struct (oB, oA) = transOpr128 ins bld false opr
    [| oA; oB |]
  | 256<rt> ->
    let struct (oD, oC, oB, oA) = transOpr256 ins bld false opr
    [| oA; oB; oC; oD |]
  | 512<rt> ->
    let struct (oH, oG, oF, oE, oD, oC, oB, oA) =
      transOpr512 ins bld false opr
    [| oA; oB; oC; oD; oE; oF; oG; oH |]
  | _ ->
    raise InvalidOperandSizeException

let transOprToArr ins bld useTmpVars packSz packNum oprSize opr =
  (* An operand narrower than a chunk holds fewer packs than a chunk does. *)
  let packNum = if oprSize < 64<rt> then oprSize / packSz else packNum
  let exprArr =
    match opr, (ins: Instruction).BroadcastElemSize with
    | OprMem _, ValueSome elemSz ->
      broadcastToArr ins bld packSz oprSize elemSz opr
    | OprImm _, _ ->
      packChunks packSz (oprSize / packSz) [| transOpr ins bld false opr |]
    | OprMem _, _ ->
      packChunks packSz packNum (memChunks ins bld oprSize opr)
    | _, _ ->
      packChunks packSz packNum (regChunks ins bld oprSize opr)
  if useTmpVars then
    let tmps = Array.init (oprSize / packSz) (fun _ -> tmpVar bld packSz)
    Array.iter2 (fun e1 e2 -> append bld { direct e1 := e2 }) tmps exprArr
    tmps
  else
    exprArr

let private isMMXReg = function
  | OprReg r -> RegisterHelper.getKind r = RegisterHelper.Kind.MMX
  | _ -> false

let private convMMXToST = function
  | OprReg R.MM0 -> R.ST0
  | OprReg R.MM1 -> R.ST1
  | OprReg R.MM2 -> R.ST2
  | OprReg R.MM3 -> R.ST3
  | OprReg R.MM4 -> R.ST4
  | OprReg R.MM5 -> R.ST5
  | OprReg R.MM6 -> R.ST6
  | OprReg R.MM7 -> R.ST7
  | _ -> raise InvalidOperandException

let fillOnesToMMXHigh16 bld (ins: Instruction) =
  match ins.Operands with
  | TwoOperands(OprReg _ as o, _)
  | ThreeOperands(OprReg _ as o, _, _) ->
    append bld {
      direct (pseudoRegVar bld (convMMXToST o) 2) := AST.num BitVector.MaxUInt16
    }
  | _ ->
    ()

let assignPackedInstr ins bld useTmpVar packNum oprSize dst result =
  match oprSize with
  | 64<rt> when isMMXReg dst ->
    let dst = transOpr ins bld useTmpVar dst
    append bld {
      direct dst := result |> AST.revConcat
    }
    fillOnesToMMXHigh16 bld ins
  | 64<rt> ->
    let dst = transOpr ins bld useTmpVar dst
    append bld {
      direct dst := result |> AST.revConcat
    }
  | 128<rt> ->
    let struct (dstB, dstA) = transOpr128 ins bld useTmpVar dst
    append bld {
      direct dstA := AST.revConcatRange result 0 packNum
      direct dstB := AST.revConcatRange result packNum packNum
    }
  | 256<rt> ->
    let struct (dstD, dstC, dstB, dstA) =
      transOpr256 ins bld false dst
    append bld {
      direct dstA := AST.revConcatRange result 0 packNum
      direct dstB := AST.revConcatRange result (1 * packNum) packNum
      direct dstC := AST.revConcatRange result (2 * packNum) packNum
      direct dstD := AST.revConcatRange result (3 * packNum) packNum
    }
  | 512<rt> ->
    let struct (dstH, dstG, dstF, dstE, dstD, dstC, dstB, dstA) =
      transOpr512 ins bld false dst
    append bld {
      direct dstA := AST.revConcatRange result 0 packNum
      direct dstB := AST.revConcatRange result (1 * packNum) packNum
      direct dstC := AST.revConcatRange result (2 * packNum) packNum
      direct dstD := AST.revConcatRange result (3 * packNum) packNum
      direct dstE := AST.revConcatRange result (4 * packNum) packNum
      direct dstF := AST.revConcatRange result (5 * packNum) packNum
      direct dstG := AST.revConcatRange result (6 * packNum) packNum
      direct dstH := AST.revConcatRange result (7 * packNum) packNum
    }
  | _ ->
    raise InvalidOperandSizeException

/// Whether the encoding is an EVEX one, which is what brings a write mask, an
/// embedded broadcast and the 512-bit forms with it.
let isEVEXEncoded (ins: Instruction) =
  match ins.VEXInfo with
  | Some v -> Option.isSome v.EVEXPrx
  | None -> false

/// The destination's own lanes, which only a merging write reads back: an
/// instruction that zeroes what it masks off supplies a zero instead. A
/// destination in memory is the exception -- the bytes a mask leaves out keep
/// what they held whether or not {z} is set, so they are read back either way.
let private keptLanes ins bld packSz oprSize dst =
  if isMemOpr dst || not (ins: Instruction).IsZeroing then
    transOprToArr ins bld false packSz (64<rt> / packSz) oprSize dst
  else
    [||]

/// Writes the lanes an EVEX operation produced to its destination, under the
/// write mask the encoding carries: a lane the mask leaves out keeps what the
/// destination held, or takes zero under {z}. An instruction with no opmask
/// writes every lane, and gets no mask logic in its IR at all.
let assignEVEXPacked ins bld packSz oprSize dst result =
  let packNum = 64<rt> / packSz
  let result =
    match opMaskVar bld ins with
    | ValueNone ->
      result
    | ValueSome k ->
      let kept = keptLanes ins bld packSz oprSize dst
      let underMask i r =
        let old = if Array.isEmpty kept then AST.num0 packSz else kept[i]
        AST.ite (AST.extract k 1<rt> i) r old
      Array.mapi underMask result
  assignPackedInstr ins bld false packNum oprSize dst result

let getTwoOprs (ins: Instruction) =
  match ins.Operands with
  | TwoOperands(o1, o2) -> struct (o1, o2)
  | _ -> raise InvalidOperandException

let getThreeOprs (ins: Instruction) =
  match ins.Operands with
  | ThreeOperands(o1, o2, o3) -> struct (o1, o2, o3)
  | _ -> raise InvalidOperandException

/// The destination and the two sources an operation reads, whichever encoding
/// named them: a legacy form takes its first source from the destination,
/// which a VEX form names separately. Every operation written for the legacy
/// encoding can serve its VEX one through this.
let getDstAndSrcs (ins: Instruction) =
  match ins.Operands with
  | TwoOperands(o1, o2) -> struct (o1, o1, o2)
  | ThreeOperands(o1, o2, o3) -> struct (o1, o2, o3)
  | _ -> raise InvalidOperandException

/// The destination, the two sources and the immediate, whichever encoding
/// named them -- the same shim as getDstAndSrcs, for the operations that carry
/// an immediate as well.
let getDstSrcsImm (ins: Instruction) =
  match ins.Operands with
  | ThreeOperands(o1, o2, o3) -> struct (o1, o1, o2, o3)
  | FourOperands(o1, o2, o3, o4) -> struct (o1, o2, o3, o4)
  | _ -> raise InvalidOperandException

/// Whether the encoding is a VEX (or EVEX) one, which is what decides that the
/// register above the vector length is cleared rather than left standing.
let isVexEncoded (ins: Instruction) = Option.isSome ins.VEXInfo

/// Applies a lane-wise operation across the 128-bit lanes of two source
/// arrays. A 256-bit form of an operation the manual describes over 128 bits
/// -- a horizontal add, a saturating pack -- is two independent halves rather
/// than one long one, and this is what makes it so.
let perLane oprSize f (a: Expr[]) (b: Expr[]) =
  let lanes = max 1 (RegType.toBitWidth oprSize / 128)
  if lanes = 1 then
    f a b
  else
    let per = a.Length / lanes
    Array.init lanes (fun i ->
      f (Array.sub a (i * per) per) (Array.sub b (i * per) per))
    |> Array.concat

let getFourOprs (ins: Instruction) =
  match ins.Operands with
  | FourOperands(o1, o2, o3, o4) -> struct (o1, o2, o3, o4)
  | _ -> raise InvalidOperandException

let transOneOpr (ins: Instruction) bld =
  match ins.Operands with
  | OneOperand opr -> transOpr ins bld true opr
  | _ -> raise InvalidOperandException

let transReg bld useTmpVar expr =
  if useTmpVar then
    match expr with
    | Extract(Type = rt) ->
      let t = tmpVar bld rt
      append bld {
        direct t := expr
      }
      t
    | _ ->
      expr
  else
    expr

let transTwoOprs (ins: Instruction) bld useTmpVar =
  match ins.Operands with
  | TwoOperands(o1, o2) ->
    let o1 = transOpr ins bld useTmpVar o1
    let o2 = transOpr ins bld false o2 |> transReg bld useTmpVar
    struct (o1, o2)
  | _ ->
    raise InvalidOperandException

let transThreeOprs (ins: Instruction) bld useTmpVar =
  match ins.Operands with
  | ThreeOperands(o1, o2, o3) ->
    let opr1 = transOpr ins bld useTmpVar o1
    let opr2 = transOpr ins bld useTmpVar o2
    let opr3 = transOpr ins bld useTmpVar o3
    struct (opr1, opr2, opr3)
  | _ ->
    raise InvalidOperandException

/// The EVEX prefix of the instruction, where it has one.
let private getEVEXPrefix (ins: Instruction) =
  match ins.VEXInfo with
  | Some v -> v.EVEXPrx
  | None -> None

/// Whether an Intel APX instruction leaves the status flags as they were
/// (EVEX.NF). Intel APX spec 355828, 3.1.2.3.1.
let hasNF ins =
  match getEVEXPrefix ins with
  | Some e -> e.NF
  | None -> false

/// Whether an Intel APX instruction writes a new data destination, or, where
/// it has no destination to add, zeroes its destination above the operand
/// (EVEX.ND). Intel APX spec 355828, 3.1.2.3.1.
let hasND ins =
  match getEVEXPrefix ins with
  | Some e -> e.ND
  | None -> false

/// Writes a value to the whole register under the given destination,
/// zero-extended. That is how Intel APX writes a new data destination, and a
/// destination it zeroes the upper part of: unlike a legacy 8- or 16-bit
/// write, it never merges with the bits above the operand. Intel APX spec
/// 355828, 3.1.2.4.
let assignZeroUpper dst src =
  let reg = AST.unwrap dst
  AST.assign reg (AST.zext (Expr.typeOf reg) src)

/// A temporary holding the first source of an instruction with a new data
/// destination. The legacy form computes into that source; this one must
/// leave it alone, so the result builds up here until writeNDD moves it out.
let seedNDD ins bld o =
  let t = tmpVar bld (getOperationSize ins)
  append bld { direct t := transOpr ins bld false o }
  t

/// The destination a one-operand instruction computes into: its operand, or,
/// where Intel APX adds a new data destination, a temporary seeded with the
/// source.
let transDst (ins: Instruction) bld =
  match ins.Operands with
  | OneOperand o -> transOpr ins bld true o
  | TwoOperands(_, o) -> seedNDD ins bld o
  | _ -> raise InvalidOperandException

/// The destination a two-operand instruction computes into, read as transDst
/// reads it, and the source beside it.
let transDstSrc (ins: Instruction) bld =
  match ins.Operands with
  | TwoOperands(o1, o2) ->
    let dst = transOpr ins bld true o1
    struct (dst, transOpr ins bld false o2 |> transReg bld true)
  | ThreeOperands(_, o2, o3) ->
    let dst = seedNDD ins bld o2
    struct (dst, transOpr ins bld false o3 |> transReg bld true)
  | _ ->
    raise InvalidOperandException

/// Moves what an instruction with a new data destination computed into the
/// destination itself. Every other instruction has already written its result
/// in place, so this does nothing for them.
let writeNDD (ins: Instruction) bld result =
  if hasND ins then
    let ndd = transOpr ins bld false ins.Operands[0]
    append bld { assignZeroUpper ndd result }
  else
    ()

/// For x87 FPU Top register or x87 FPU Tag word sections.
let extractDstAssign e1 e2 =
  match e1 with
  | Extract(Operand = BinOp(Op = BinOpType.SHR
                            Type = 16<rt>
                            Left = BinOp(Op = BinOpType.AND
                                         Type = 16<rt>
                                         Left = (Var(Type = 16<rt>
                                                     RegisterID = rId) as e1)
                                         Right = mask)
                            Right = amt)
            Type = 8<rt>
            StartPos = 0) when int rId = 0x4F (* FSW *)
                              || int rId = 0x50 (* FTW *) ->
    direct e1 :=
      (e1 .& (AST.not mask)) .| (((AST.zext 16<rt> e2) << amt) .& mask)
  | _ ->
    raise InvalidAssignmentException

let maxNum rt =
  match rt with
  | 8<rt> -> BitVector.MaxUInt8
  | 16<rt> -> BitVector.MaxUInt16
  | 32<rt> -> BitVector.MaxUInt32
  | 64<rt> -> BitVector.MaxUInt64
  | _ -> raise InvalidOperandSizeException
  |> AST.num

let castNum newType e =
  match e with
  | Num(Value = n) -> BitVector.Cast(n, newType) |> AST.num
  | _ -> raise InvalidOperandException

let getMask oprSize =
  match oprSize with
  | 8<rt> -> numI64 0xffL oprSize
  | 16<rt> -> numI64 0xffffL oprSize
  | 32<rt> -> numI64 0xffffffffL oprSize
  | 64<rt> -> numI64 0xffffffffffffffffL oprSize
  | _ -> raise InvalidOperandSizeException

/// The three masks a SWAR population count folds a value through, one per
/// operand width.
let popCountMasks oprSize =
  match oprSize with
  | 8<rt> ->
    struct (numI32 0x55 8<rt>, numI32 0x33 8<rt>, numI32 0x0f 8<rt>)
  | 16<rt> ->
    struct (numI32 0x5555 16<rt>, numI32 0x3333 16<rt>, numI32 0x0f0f 16<rt>)
  | 32<rt> ->
    let m1 = numI32 0x55555555 32<rt>
    let m2 = numI32 0x33333333 32<rt>
    struct (m1, m2, numI32 0x0f0f0f0f 32<rt>)
  | 64<rt> ->
    let m1 = numU64 0x5555555555555555UL 64<rt>
    let m2 = numU64 0x3333333333333333UL 64<rt>
    struct (m1, m2, numU64 0x0f0f0f0f0f0f0f0fUL 64<rt>)
  | _ ->
    raise InvalidOperandSizeException

/// Smears the highest set bit of `x` down through every bit below it, by
/// doubling the shift until it covers the whole operand.
let smearHighBit bld oprSize x =
  let bits = RegType.toBitWidth oprSize
  let rec go step =
    if step < bits then
      append bld { direct x := x .| (x >> numI32 step oprSize) }
      go (step * 2)
    else
      ()
  go 1

/// Folds the per-byte counts a SWAR population count has built up into the
/// low byte of `x`.
let sumByteCounts bld oprSize x =
  let bits = RegType.toBitWidth oprSize
  let rec go step =
    if step < bits then
      append bld { direct x := x .+ (x >> numI32 step oprSize) }
      go (step * 2)
    else
      ()
  go 8

/// The number of bits set in `src`, counted by folding the value through the
/// SWAR masks above. `x` is a temporary of the operand's width, which the
/// count is built up in and left in the low bits of.
let buildPopCount bld oprSize x src =
  let struct (mask1, mask2, mask3) = popCountMasks oprSize
  append bld {
    direct x := src
    direct x := x .- ((x >> numI32 1 oprSize) .& mask1)
    direct x := ((x >> numI32 2 oprSize) .& mask2) .+ (x .& mask2)
    direct x := ((x >> numI32 4 oprSize) .+ x) .& mask3
  }
  sumByteCounts bld oprSize x
  x .& numI32 (RegType.toBitWidth oprSize * 2 - 1) oprSize

/// A half-precision value widened to a single-precision one. Nothing is lost:
/// a single covers every half's range and precision, and a half's subnormals
/// are ordinary numbers there -- which is why they are had by converting the
/// fraction as an integer and scaling it, rather than by normalizing it.
let halfToSingle h =
  let x = AST.zext 32<rt> h
  let sign = (x .& numI32 0x8000 32<rt>) << numI32 16 32<rt>
  let expo = (x >> numI32 10 32<rt>) .& numI32 0x1F 32<rt>
  let frac = x .& numI32 0x3FF 32<rt>
  let shifted = frac << numI32 13 32<rt>
  let sub =
    AST.fmul (AST.cast CastKind.SIntToFloat 32<rt> frac)
             (numI32 0x33800000 32<rt>)
  (* A signalling half widens to a QUIET float: the conversion quiets the NaN
     it passes on and keeps its payload, so the exponent and the fraction are
     not the whole of it. An infinity has no fraction and nothing to quiet. *)
  let quiet =
    AST.ite (frac == AST.num0 32<rt>)
            (AST.num0 32<rt>)
            (numI32 0x400000 32<rt>)
  let special = numI32 0x7F800000 32<rt> .| shifted .| quiet
  let normal = ((expo .+ numI32 112 32<rt>) << numI32 23 32<rt>) .| shifted
  let finite = AST.ite (expo == AST.num0 32<rt>) sub normal
  sign .| AST.ite (expo == numI32 31 32<rt>) special finite

/// The rounding direction a register form names with EVEX.b, which overrides
/// MXCSR for that instruction alone, or ValueNone where it names none.
let staticRounding (ins: Instruction) =
  match ins.VEXInfo with
  | Some { EVEXPrx = Some p } when p.RCDecor = StaticRounding ->
    match p.RC with
    | RN -> ValueSome RoundingMode.ToNearestEven
    | RD -> ValueSome RoundingMode.TowardNegative
    | RU -> ValueSome RoundingMode.TowardPositive
    | RZ -> ValueSome RoundingMode.TowardZero
  | _ ->
    ValueNone

/// <summary>
/// The direction MXCSR.RC names, as the mode expression a <c>RoundCtrl</c>
/// takes: the field's two bits are the IR's own encoding, so the read is a
/// shift and a mask and nothing more.
///
/// A rounding the IR performs needs none of this -- an expression no RoundCtrl
/// encloses is already rounded by whatever MXCSR holds. It is a rounding done
/// in integer arithmetic, as the narrowing to a half below is, that has to ask
/// outright.
/// </summary>
let mxcsrRounding bld =
  let rc = (regVar bld R.MXCSR >> numI32 13 32<rt>) .& numI32 3 32<rt>
  AST.xtlo RoundingMode.modeType rc

/// The direction an instruction rounds in, as the mode expression a rounding
/// done in integer arithmetic asks for: the one the instruction names with
/// EVEX.b, or else the one MXCSR holds.
let roundingDirection ins bld =
  match staticRounding ins with
  | ValueSome mode -> AST.roundingMode mode
  | ValueNone -> mxcsrRounding bld

/// Whether the direction in force is round-to-nearest and, where it is not,
/// whether it points away from zero for a value of this sign: the two things
/// every step of the narrowing below turns on.
let private halfDirection mode isNeg =
  let named m = AST.roundingMode m
  let toNearest = mode == named RoundingMode.ToNearestEven
  (* A directed rounding points away from zero for a negative value under
     round toward negative infinity and for a positive one under round toward
     positive infinity; the other two pairs point at it, as round toward zero
     does for either sign. *)
  let outward =
    AST.ite isNeg
            (mode == named RoundingMode.TowardNegative)
            (mode == named RoundingMode.TowardPositive)
  struct (toNearest, outward)

/// What is added to a single's fraction before its low thirteen bits are
/// dropped: half a step and the low bit of what survives for round to nearest
/// with ties to even, one short of a whole step for a direction pointing away
/// from zero, and nothing for one pointing at it.
let private halfBias frac toNearest outward =
  let odd = (frac >> numI32 13 32<rt>) .& AST.num1 32<rt>
  AST.ite toNearest
          (numI32 0x0FFF 32<rt> .+ odd)
          (AST.ite outward (numI32 0x1FFF 32<rt>) (AST.num0 32<rt>))

/// A value below the smallest normal half, which is not had by dropping bits:
/// it is scaled up to where a half's subnormals step by one and rounded there
/// as an integer. What is converted is the magnitude, so a direction pointing
/// away from zero is one pointing up whichever sign the value had.
let private halfSubnormal f toNearest outward =
  let magnitude = f .& numI32 0x7FFFFFFF 32<rt>
  let scaled = AST.fmul magnitude (numI32 0x4B800000 32<rt>)
  let mode =
    AST.ite toNearest
            (AST.roundingMode RoundingMode.ToNearestEven)
            (AST.ite outward
                     (AST.roundingMode RoundingMode.TowardPositive)
                     (AST.roundingMode RoundingMode.TowardNegative))
  AST.roundCtrl mode (AST.cast CastKind.FloatToSInt 32<rt> scaled)

/// <summary>
/// A single-precision value narrowed to a half. This is where every
/// half-precision operation ends: the arithmetic is done at single precision,
/// which is wide enough that rounding its answer to a half gives what
/// computing in half precision would have -- a single has more than twice a
/// half's significand, and two roundings are then as good as one.
///
/// <c>mode</c> is the direction, as an eight-bit expression in the
/// <see cref='T:B2R2.BinIR.RoundingMode'/> encoding, which is MXCSR.RC's own:
/// 0 to nearest with ties to even, 1 toward negative infinity, 2 toward
/// positive infinity, 3 toward zero. It is an expression rather than a
/// constant because the narrowing is built out of integer arithmetic rather
/// than out of an IR rounding, and so cannot be left to the control register
/// the way the single-precision arithmetic ahead of it is: what MXCSR holds is
/// not known while lifting, so the direction is read from it and the three
/// places the direction is felt are decided at run time. Those three are what
/// is added before the low thirteen bits are dropped, which way a value below
/// the smallest normal half is rounded to an integer, and whether one too
/// large becomes an infinity or the largest finite half.
/// </summary>
let singleToHalfWith mode f =
  let expo = (f >> numI32 23 32<rt>) .& numI32 0xFF 32<rt>
  let frac = f .& numI32 0x7FFFFF 32<rt>
  let sign = (f >> numI32 16 32<rt>) .& numI32 0x8000 32<rt>
  let struct (toNearest, outward) = halfDirection mode (AST.xthi 1<rt> f)
  let infinity = numI32 0x7C00 32<rt>
  let tooBig = AST.ite (toNearest .| outward) infinity (numI32 0x7BFF 32<rt>)
  let rounded = (frac .+ halfBias frac toNearest outward) >> numI32 13 32<rt>
  let normal = ((expo .- numI32 112 32<rt>) << numI32 10 32<rt>) .+ rounded
  let nan = numI32 0x7E00 32<rt> .| (frac >> numI32 13 32<rt>)
  let special = AST.ite (frac == AST.num0 32<rt>) infinity nan
  let toInt = halfSubnormal f toNearest outward
  let small = AST.ite (expo .<= numI32 112 32<rt>) toInt normal
  let finite = AST.ite (expo .>= numI32 143 32<rt>) tooBig small
  AST.xtlo 16<rt> (sign .| AST.ite (expo == numI32 255 32<rt>) special finite)

/// The narrowing every half-precision operation but VCVTPS2PH performs, which
/// rounds in the direction the instruction rounds in, as the arithmetic ahead
/// of it does.
let singleToHalf ins bld f = singleToHalfWith (roundingDirection ins bld) f

let sideEffects (ins: Instruction) bld name =
  lift bld ins {
#if EMULATION
    if bld.ConditionCodeOp <> ConditionCodeOp.TraceStart then
      direct (regVar bld R.CCOP) := numI32 (int bld.ConditionCodeOp) 8<rt>
    else
      ()
    bld.ConditionCodeOp <- ConditionCodeOp.TraceStart
#endif
    AST.sideEffect name
  }

/// An instruction that is valid but outside what this lifter models, left to
/// the emulator to report rather than silently mis-executed.
let unsupported ins bld = sideEffects ins bld UnsupportedInstruction

/// An encoding the architecture itself leaves undefined, illegal, or
/// reserved, so faulting is what the instruction means.
let undefined ins bld = sideEffects ins bld UndefinedInstruction

let hasStackPtr (ins: Instruction) =
  match ins.Operands with
  | OneOperand(OprReg Register.ESP)
  | OneOperand(OprReg Register.RSP)
  | OneOperand(OprMem(ValueSome Register.ESP, _, _, _))
  | OneOperand(OprMem(ValueSome Register.RSP, _, _, _))
  | OneOperand(OprMem(_, ValueSome(Register.ESP, _), _, _))
  | OneOperand(OprMem(_, ValueSome(Register.RSP, _), _, _)) -> true
  | _ -> false

/// Holds a small constant at each width an x86 operand can have. The flag
/// computations below need these at the operand's width, and written inline
/// each one costs a BitVector and a Num on every lift, with a fold on top of
/// that. They belong to the flag's definition rather than to the instruction,
/// so they are built once.
type private SizedNum(v: uint32) =
  let nums =
    [| numU32 v 8<rt>; numU32 v 16<rt>; numU32 v 32<rt>; numU32 v 64<rt> |]

  /// Returns the constant at the given operand width.
  member _.At size =
    match size with
    | 8<rt> -> nums[0]
    | 16<rt> -> nums[1]
    | 32<rt> -> nums[2]
    | 64<rt> -> nums[3]
    | _ -> numU32 v size

(* One shifted left by four: the carry out of the low nibble that AF reports. *)
let private afMask = SizedNum 0x10ul

(* The first two fold amounts of the parity computation. The third is one,
   which AST.num1 holds already. *)
let private pfFold4 = SizedNum 4ul

let private pfFold2 = SizedNum 2ul

let buildAF bld e1 e2 r size =
  let t1 = r <+> e1
  let t2 = t1 <+> e2
  let t3 = afMask.At size
  let t4 = t2 .& t3
  direct (regVar bld R.AF) := t4 == t3

let isExprZero e =
  match e with
  | Num(Value = bv) when bv.IsZero -> true
  | _ -> false

let buildPF bld r size cond =
  append bld {
    let pf = regVar bld R.PF
    let computedPF =
      if isExprZero r then
        AST.num1 1<rt>
      else
        let struct (t1, t2) = tmpVars2 bld size
        let s2 = r <+> (r >> pfFold4.At size)
        let s4 = t1 <+> (t1 >> pfFold2.At size)
        let s5 = t2 <+> (t2 >> AST.num1 size)
        append bld {
          direct t1 := s2
          direct t2 := s4
        }
        AST.unop UnOpType.NOT (AST.xtlo 1<rt> s5)
    match cond with
    | None -> direct pf := computedPF
    | Some cond -> direct pf := AST.ite cond pf computedPF
  }

let enumSZPFlags bld r size sf =
  append bld {
    direct (regVar bld R.SF) := sf
    direct (regVar bld R.ZF) := r == (AST.num0 size)
  }
  buildPF bld r size None

let enumASZPFlags bld e1 e2 r size sf =
  append bld {
    buildAF bld e1 e2 r size
  }
  enumSZPFlags bld r size sf

let enumEFLAGS bld e1 e2 e3 size cf ofl sf =
  append bld {
    direct (regVar bld R.CF) := cf
    direct (regVar bld R.OF) := ofl
    buildAF bld e1 e2 e3 size
    direct (regVar bld R.SF) := sf
    direct (regVar bld R.ZF) := e3 == (AST.num0 size)
  }
  buildPF bld e3 size None

/// CF on add.
let cfOnAdd e1 r = r .< e1

/// CF on sub.
let cfOnSub e1 e2 = e1 .< e2

/// OF and SF on add.
let osfOnAdd e1 e2 r bld =
  if e1 = e2 then
    let rHigh = tmpVar bld 1<rt>
    let e1High = AST.xthi 1<rt> e1
    append bld {
      direct rHigh := AST.xthi 1<rt> r
    }
    struct ((e1High <+> rHigh), rHigh)
  else
    let struct (t1, t2) = tmpVars2 bld 1<rt>
    let e1High = AST.xthi 1<rt> e1
    let e2High = AST.xthi 1<rt> e2
    let rHigh = AST.xthi 1<rt> r
    append bld {
      direct t1 := e1High
      direct t2 := rHigh
    }
    struct ((t1 == e2High) .& (t1 <+> t2), t2)

/// OF on sub.
let ofOnSub e1 e2 r = AST.xthi 1<rt> ((e1 <+> e2) .& (e1 <+> r))

#if EMULATION
let getCCSrc1 bld regType =
  match regType with
  | 8<rt> -> regVar bld R.CCSRC1B
  | 16<rt> -> regVar bld R.CCSRC1W
  | 32<rt> -> regVar bld R.CCSRC1D
  | 64<rt> -> regVar bld R.CCSRC1
  | _ -> Terminator.impossible ()

let getCCSrc2 bld regType =
  match regType with
  | 8<rt> -> regVar bld R.CCSRC2B
  | 16<rt> -> regVar bld R.CCSRC2W
  | 32<rt> -> regVar bld R.CCSRC2D
  | 64<rt> -> regVar bld R.CCSRC2
  | _ -> Terminator.impossible ()

let getCCDst bld regType =
  match regType with
  | 8<rt> -> regVar bld R.CCDSTB
  | 16<rt> -> regVar bld R.CCDSTW
  | 32<rt> -> regVar bld R.CCDSTD
  | 64<rt> -> regVar bld R.CCDST
  | _ -> Terminator.impossible ()

let setCCOperands2 bld src1 dst =
  append bld {
    let ccSrc1 = regVar bld R.CCSRC1
    let ccDst = regVar bld R.CCDST
    direct ccSrc1 := AST.zext bld.RegType src1
    direct ccDst := AST.zext bld.RegType dst
  }

let setCCOperands3 bld src1 src2 dst =
  append bld {
    let ccSrc1 = regVar bld R.CCSRC1
    let ccSrc2 = regVar bld R.CCSRC2
    let ccDst = regVar bld R.CCDST
    direct ccSrc1 := AST.zext bld.RegType src1
    direct ccSrc2 := AST.zext bld.RegType src2
    direct ccDst := AST.zext bld.RegType dst
  }

let setCCDst bld dst =
  append bld {
    let ccDst = regVar bld R.CCDST
    direct ccDst := AST.zext bld.RegType dst
  }

let setCCOp (bld: ILowUIRBuilder) =
  if bld.ConditionCodeOp <> ConditionCodeOp.TraceStart then
    append bld {
      direct (regVar bld R.CCOP) := numI32 (int bld.ConditionCodeOp) 8<rt>
    }
  else
    ()

let genDynamicFlagsUpdate bld =
  setCCOp bld
  append bld {
    AST.sideEffect FlagsUpdate
  }
  bld.ConditionCodeOp <- ConditionCodeOp.EFlags

/// The EFLAGS bit a flag register stands for, which is how X86FLAG names it.
let private flagBit flag =
  match flag with
  | R.CF -> 0
  | R.PF -> 2
  | R.AF -> 4
  | R.ZF -> 6
  | R.SF -> 7
  | R.OF -> 11
  | _ -> Terminator.impossible ()

/// One flag where a block starts, where only what CCOP holds says which
/// operation the flags are owed by: worked out alone from that operation's
/// operands by the emulator's X86FLAG, rather than all six materialized for
/// the one read. The flag's own register goes along, as the value an
/// operation that leaves the flag alone, or no operation, leaves it with.
let lazyFlag bld flag =
  let args =
    [ numI32 (flagBit flag) 8<rt>
      regVar bld R.CCOP
      regVar bld R.CCDST
      regVar bld R.CCSRC1
      regVar bld R.CCSRC2
      regVar bld flag ]
  AST.app "X86FLAG" args 1<rt>

/// The carry out of an addition of a and b, a carry in or not, from its
/// result r: the majority of the two top bits and the carry into the top bit,
/// which the result's top bit gives away.
let cfOnAdc a b r = AST.xthi 1<rt> ((a .& b) .| ((a .| b) .& AST.not r))

/// The overflow of an addition of a and b, a carry in or not, from its result
/// r: the two addends agree in sign and the result does not.
let ofOnAdc a b r = AST.xthi 1<rt> ((a <+> r) .& (b <+> r))

/// The borrow out of a subtraction of b from a, a borrow in or not, from its
/// result r, as cfOnAdc works out a carry.
let cfOnSbb a b r =
  AST.xthi 1<rt> ((AST.not a .& b) .| ((AST.not a .| b) .& r))

/// The width an ADC or SBB worked at, and the three values it left: the
/// destination as it was, the source, and the result.
let private carryOperands bld ccOp =
  let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
  let rt = RegType.fromByteWidth size
  struct (rt, getCCSrc1 bld rt, getCCSrc2 bld rt, getCCDst bld rt)

/// Works out every flag an ADC or SBB left owed, into their registers.
let private settleCarryOp bld isAdc ccOp =
  let struct (rt, a, b, r) = carryOperands bld ccOp
  let struct (t1, t2, t3) = tmpVars3 bld rt
  append bld {
    direct t1 := a
    direct t2 := b
    direct t3 := r
  }
  let cf = if isAdc then cfOnAdc t1 t2 t3 else cfOnSbb t1 t2 t3
  let ofl = if isAdc then ofOnAdc t1 t2 t3 else ofOnSub t1 t2 t3
  enumEFLAGS bld t1 t2 t3 rt cf ofl (AST.xthi 1<rt> t3)
  bld.ConditionCodeOp <- ConditionCodeOp.EFlags

let getOFLazy (bld: ILowUIRBuilder) =
  let ccOp = bld.ConditionCodeOp
  match ccOp with
  | ConditionCodeOp.SUBB
  | ConditionCodeOp.SUBW
  | ConditionCodeOp.SUBD
  | ConditionCodeOp.SUBQ ->
    let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
    let regType = RegType.fromByteWidth size
    let struct (t1, t2, t3) = tmpVars3 bld regType
    let src1 = getCCSrc1 bld regType
    let dst = getCCDst bld regType
    append bld {
      direct t3 := dst
      direct t2 := src1
      direct t1 := t3 .+ t2
    }
    let sf = t3 ?< AST.num0 regType
    let cf = cfOnSub t1 t2
    let ofl = ofOnSub t1 t2 t3
    enumEFLAGS bld t1 t2 t3 regType cf ofl sf
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
    regVar bld R.OF
  | ConditionCodeOp.DECB
  | ConditionCodeOp.DECW
  | ConditionCodeOp.DECD
  | ConditionCodeOp.DECQ ->
    let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
    let regType = RegType.fromByteWidth size
    let struct (t1, t2, t3) = tmpVars3 bld regType
    let src1 = getCCSrc1 bld regType
    let dst = getCCDst bld regType
    append bld {
      direct t3 := dst
      direct t2 := src1
      direct t1 := t3 .+ t2
    }
    let sf = t3 ?< AST.num0 regType
    let cf = regVar bld R.CF
    let ofl = ofOnSub t1 t2 t3
    enumEFLAGS bld t1 t2 t3 regType cf ofl sf
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
    regVar bld R.OF
  | ConditionCodeOp.ADDB
  | ConditionCodeOp.ADDW
  | ConditionCodeOp.ADDD
  | ConditionCodeOp.ADDQ ->
    let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
    let regType = RegType.fromByteWidth size
    let struct (t1, t2, t3) = tmpVars3 bld regType
    let src1 = getCCSrc1 bld regType
    let dst = getCCDst bld regType
    append bld {
      direct t3 := dst
      direct t1 := src1
      direct t2 := t3 .- t1
    }
    let cf = cfOnAdd t1 t3
    let struct (ofl, sf) = osfOnAdd t1 t2 t3 bld
    enumEFLAGS bld t1 t2 t3 regType cf ofl sf
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
    regVar bld R.OF
  | ConditionCodeOp.INCB
  | ConditionCodeOp.INCW
  | ConditionCodeOp.INCD
  | ConditionCodeOp.INCQ ->
    let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
    let regType = RegType.fromByteWidth size
    let struct (t1, t2, t3) = tmpVars3 bld regType
    let src1 = getCCSrc1 bld regType
    let dst = getCCDst bld regType
    append bld {
      direct t3 := dst
      direct t1 := src1
      direct t2 := t3 .- t1
    }
    let cf = regVar bld R.CF
    let struct (ofl, sf) = osfOnAdd t1 t2 t3 bld
    enumEFLAGS bld t1 t2 t3 regType cf ofl sf
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
    regVar bld R.OF
  | ConditionCodeOp.SHLB
  | ConditionCodeOp.SHLW
  | ConditionCodeOp.SHLD
  | ConditionCodeOp.SHLQ ->
    let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
    let regType = RegType.fromByteWidth size
    let struct (t1, t2, t3) = tmpVars3 bld regType
    let src1 = getCCSrc1 bld regType
    let src2 = getCCSrc2 bld regType
    let dst = getCCDst bld regType
    let n0 = AST.num0 regType
    let n1 = AST.num1 regType
    let cond1 = src2 == n1
    let cond2 = src2 == n0
    let cf = regVar bld R.CF
    let sf = regVar bld R.SF
    let zf = regVar bld R.ZF
    let ofl = regVar bld R.OF
    let newOf = AST.xthi 1<rt> dst <+> cf
    append bld {
      direct t1 := src1
      direct t2 := src2
      direct t3 := dst
      direct cf := AST.ite cond2 cf (AST.xthi 1<rt> (t1 << (t2 .- n1)))
      direct ofl := AST.ite cond1 newOf ofl
      direct sf := AST.ite cond2 sf (AST.xthi 1<rt> t3)
    }
    buildPF bld dst regType (Some cond2)
    append bld {
      direct zf := AST.ite cond2 zf (t3 == n0)
    }
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
    regVar bld R.OF
  | ConditionCodeOp.SHRB
  | ConditionCodeOp.SHRW
  | ConditionCodeOp.SHRD
  | ConditionCodeOp.SHRQ ->
    let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
    let regType = RegType.fromByteWidth size
    let struct (t1, t2, t3) = tmpVars3 bld regType
    let src1 = getCCSrc1 bld regType
    let src2 = getCCSrc2 bld regType
    let dst = getCCDst bld regType
    let n0 = AST.num0 regType
    let n1 = AST.num1 regType
    let cond1 = src2 == n1
    let cond2 = src2 == n0
    let cf = regVar bld R.CF
    let sf = regVar bld R.SF
    let zf = regVar bld R.ZF
    let ofl = regVar bld R.OF
    append bld {
      direct t1 := src1
      direct t2 := src2
      direct t3 := dst
      direct cf := AST.ite cond2 cf (AST.xtlo 1<rt> (t1 ?>> (t2 .- n1)))
      direct ofl := AST.ite cond1 (AST.xthi 1<rt> t1) ofl
      direct sf := AST.ite cond2 sf (AST.xthi 1<rt> t3)
    }
    buildPF bld dst regType (Some cond2)
    append bld {
      direct zf := AST.ite cond2 zf (t3 == n0)
    }
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
    regVar bld R.OF
  | ConditionCodeOp.SARB
  | ConditionCodeOp.SARW
  | ConditionCodeOp.SARD
  | ConditionCodeOp.SARQ ->
    let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
    let regType = RegType.fromByteWidth size
    let struct (t1, t2, t3) = tmpVars3 bld regType
    let src1 = getCCSrc1 bld regType
    let src2 = getCCSrc2 bld regType
    let dst = getCCDst bld regType
    let n0 = AST.num0 regType
    let n1 = AST.num1 regType
    let cond1 = src2 == n1
    let cond2 = src2 == n0
    let cf = regVar bld R.CF
    let sf = regVar bld R.SF
    let zf = regVar bld R.ZF
    let ofl = regVar bld R.OF
    append bld {
      direct t1 := src1
      direct t2 := src2
      direct t3 := dst
      direct cf := AST.ite cond2 cf (AST.xtlo 1<rt> (t1 ?>> (t2 .- n1)))
      direct ofl := AST.ite cond1 AST.b0 ofl
      direct sf := AST.ite cond2 sf (AST.xthi 1<rt> t3)
    }
    buildPF bld dst regType (Some cond2)
    append bld {
      direct zf := AST.ite cond2 zf (t3 == n0)
    }
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
    regVar bld R.OF
  | ConditionCodeOp.LOGICB
  | ConditionCodeOp.LOGICW
  | ConditionCodeOp.LOGICD
  | ConditionCodeOp.LOGICQ
  | ConditionCodeOp.XORXX ->
    AST.b0
  | ConditionCodeOp.ADCB
  | ConditionCodeOp.ADCW
  | ConditionCodeOp.ADCD
  | ConditionCodeOp.ADCQ ->
    settleCarryOp bld true ccOp
    regVar bld R.OF
  | ConditionCodeOp.SBBB
  | ConditionCodeOp.SBBW
  | ConditionCodeOp.SBBD
  | ConditionCodeOp.SBBQ ->
    settleCarryOp bld false ccOp
    regVar bld R.OF
  | ConditionCodeOp.TraceStart ->
    lazyFlag bld R.OF
  | ConditionCodeOp.EFlags ->
    regVar bld R.OF
  | _ ->
    Terminator.futureFeature ()

let getSFLazy (bld: ILowUIRBuilder) =
  let ccOp = bld.ConditionCodeOp
  match ccOp with
  | ConditionCodeOp.SUBB
  | ConditionCodeOp.SUBW
  | ConditionCodeOp.SUBD
  | ConditionCodeOp.SUBQ
  | ConditionCodeOp.LOGICB
  | ConditionCodeOp.LOGICW
  | ConditionCodeOp.LOGICD
  | ConditionCodeOp.LOGICQ
  | ConditionCodeOp.ADDB
  | ConditionCodeOp.ADDW
  | ConditionCodeOp.ADDD
  | ConditionCodeOp.ADDQ
  | ConditionCodeOp.INCB
  | ConditionCodeOp.INCW
  | ConditionCodeOp.INCD
  | ConditionCodeOp.INCQ
  | ConditionCodeOp.DECB
  | ConditionCodeOp.DECW
  | ConditionCodeOp.DECD
  | ConditionCodeOp.DECQ ->
    let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
    let regType = RegType.fromByteWidth size
    let t = getCCDst bld regType
    t ?< AST.num0 regType
  | ConditionCodeOp.SHLB
  | ConditionCodeOp.SHLW
  | ConditionCodeOp.SHLD
  | ConditionCodeOp.SHLQ
  | ConditionCodeOp.SHRB
  | ConditionCodeOp.SHRW
  | ConditionCodeOp.SHRD
  | ConditionCodeOp.SHRQ
  | ConditionCodeOp.SARB
  | ConditionCodeOp.SARW
  | ConditionCodeOp.SARD
  | ConditionCodeOp.SARQ ->
    let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
    let regType = RegType.fromByteWidth size
    let t = getCCDst bld regType
    let cnt = getCCSrc2 bld regType
    AST.ite (cnt == AST.num0 regType) (regVar bld R.SF) (t ?< AST.num0 regType)
  | ConditionCodeOp.XORXX ->
    AST.b0
  | ConditionCodeOp.ADCB
  | ConditionCodeOp.ADCW
  | ConditionCodeOp.ADCD
  | ConditionCodeOp.ADCQ
  | ConditionCodeOp.SBBB
  | ConditionCodeOp.SBBW
  | ConditionCodeOp.SBBD
  | ConditionCodeOp.SBBQ ->
    let struct (rt, _, _, r) = carryOperands bld ccOp
    r ?< AST.num0 rt
  | ConditionCodeOp.TraceStart ->
    lazyFlag bld R.SF
  | ConditionCodeOp.EFlags ->
    regVar bld R.SF
  | _ ->
    Terminator.futureFeature ()

let getZFLazy (bld: ILowUIRBuilder) =
  let ccOp = bld.ConditionCodeOp
  match ccOp with
  | ConditionCodeOp.SUBB
  | ConditionCodeOp.SUBW
  | ConditionCodeOp.SUBD
  | ConditionCodeOp.SUBQ
  | ConditionCodeOp.LOGICB
  | ConditionCodeOp.LOGICW
  | ConditionCodeOp.LOGICD
  | ConditionCodeOp.LOGICQ
  | ConditionCodeOp.ADDB
  | ConditionCodeOp.ADDW
  | ConditionCodeOp.ADDD
  | ConditionCodeOp.ADDQ
  | ConditionCodeOp.INCB
  | ConditionCodeOp.INCW
  | ConditionCodeOp.INCD
  | ConditionCodeOp.INCQ
  | ConditionCodeOp.DECB
  | ConditionCodeOp.DECW
  | ConditionCodeOp.DECD
  | ConditionCodeOp.DECQ ->
    let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
    let regType = RegType.fromByteWidth size
    let t = getCCDst bld regType
    t == AST.num0 regType
  | ConditionCodeOp.SHLB
  | ConditionCodeOp.SHLW
  | ConditionCodeOp.SHLD
  | ConditionCodeOp.SHLQ
  | ConditionCodeOp.SHRB
  | ConditionCodeOp.SHRW
  | ConditionCodeOp.SHRD
  | ConditionCodeOp.SHRQ
  | ConditionCodeOp.SARB
  | ConditionCodeOp.SARW
  | ConditionCodeOp.SARD
  | ConditionCodeOp.SARQ ->
    let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
    let regType = RegType.fromByteWidth size
    let t = getCCDst bld regType
    let cnt = getCCSrc2 bld regType
    AST.ite (cnt == AST.num0 regType) (regVar bld R.ZF) (t == AST.num0 regType)
  | ConditionCodeOp.XORXX ->
    AST.b1
  | ConditionCodeOp.ADCB
  | ConditionCodeOp.ADCW
  | ConditionCodeOp.ADCD
  | ConditionCodeOp.ADCQ
  | ConditionCodeOp.SBBB
  | ConditionCodeOp.SBBW
  | ConditionCodeOp.SBBD
  | ConditionCodeOp.SBBQ ->
    let struct (rt, _, _, r) = carryOperands bld ccOp
    r == AST.num0 rt
  | ConditionCodeOp.TraceStart ->
    lazyFlag bld R.ZF
  | ConditionCodeOp.EFlags ->
    regVar bld R.ZF
  | _ ->
    Terminator.futureFeature ()

let getAFLazy (bld: ILowUIRBuilder) =
  let ccOp = bld.ConditionCodeOp
  match ccOp with
  | ConditionCodeOp.SUBB
  | ConditionCodeOp.SUBW
  | ConditionCodeOp.SUBD
  | ConditionCodeOp.SUBQ ->
    let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
    let regType = RegType.fromByteWidth size
    let struct (t1, t2, t3) = tmpVars3 bld regType
    let src1 = getCCSrc1 bld regType
    let dst = getCCDst bld regType
    append bld {
      direct t3 := dst
      direct t2 := src1
      direct t1 := t3 .+ t2
    }
    let sf = t3 ?< AST.num0 regType
    let cf = cfOnSub t1 t2
    let ofl = ofOnSub t1 t2 t3
    enumEFLAGS bld t1 t2 t3 regType cf ofl sf
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
    regVar bld R.AF
  | ConditionCodeOp.DECB
  | ConditionCodeOp.DECW
  | ConditionCodeOp.DECD
  | ConditionCodeOp.DECQ ->
    let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
    let regType = RegType.fromByteWidth size
    let struct (t1, t2, t3) = tmpVars3 bld regType
    let src1 = getCCSrc1 bld regType
    let dst = getCCDst bld regType
    append bld {
      direct t3 := dst
      direct t2 := src1
      direct t1 := t3 .+ t2
    }
    let sf = t3 ?< AST.num0 regType
    let cf = regVar bld R.CF
    let ofl = ofOnSub t1 t2 t3
    enumEFLAGS bld t1 t2 t3 regType cf ofl sf
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
    regVar bld R.AF
  | ConditionCodeOp.ADDB
  | ConditionCodeOp.ADDW
  | ConditionCodeOp.ADDD
  | ConditionCodeOp.ADDQ ->
    let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
    let regType = RegType.fromByteWidth size
    let struct (t1, t2, t3) = tmpVars3 bld regType
    let src1 = getCCSrc1 bld regType
    let dst = getCCDst bld regType
    append bld {
      direct t3 := dst
      direct t1 := src1
      direct t2 := t3 .- t1
    }
    let cf = cfOnAdd t1 t3
    let struct (ofl, sf) = osfOnAdd t1 t2 t3 bld
    enumEFLAGS bld t1 t2 t3 regType cf ofl sf
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
    regVar bld R.AF
  | ConditionCodeOp.INCB
  | ConditionCodeOp.INCW
  | ConditionCodeOp.INCD
  | ConditionCodeOp.INCQ ->
    let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
    let regType = RegType.fromByteWidth size
    let struct (t1, t2, t3) = tmpVars3 bld regType
    let src1 = getCCSrc1 bld regType
    let dst = getCCDst bld regType
    append bld {
      direct t3 := dst
      direct t1 := src1
      direct t2 := t3 .- t1
    }
    let cf = regVar bld R.CF
    let struct (ofl, sf) = osfOnAdd t1 t2 t3 bld
    enumEFLAGS bld t1 t2 t3 regType cf ofl sf
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
    regVar bld R.AF
  | ConditionCodeOp.SHLB
  | ConditionCodeOp.SHLW
  | ConditionCodeOp.SHLD
  | ConditionCodeOp.SHLQ
  | ConditionCodeOp.SHRB
  | ConditionCodeOp.SHRW
  | ConditionCodeOp.SHRD
  | ConditionCodeOp.SHRQ
  | ConditionCodeOp.SARB
  | ConditionCodeOp.SARW
  | ConditionCodeOp.SARD
  | ConditionCodeOp.SARQ
  | ConditionCodeOp.LOGICB
  | ConditionCodeOp.LOGICW
  | ConditionCodeOp.LOGICD
  | ConditionCodeOp.LOGICQ
  | ConditionCodeOp.XORXX ->
    regVar bld R.AF
  | ConditionCodeOp.ADCB
  | ConditionCodeOp.ADCW
  | ConditionCodeOp.ADCD
  | ConditionCodeOp.ADCQ ->
    settleCarryOp bld true ccOp
    regVar bld R.AF
  | ConditionCodeOp.SBBB
  | ConditionCodeOp.SBBW
  | ConditionCodeOp.SBBD
  | ConditionCodeOp.SBBQ ->
    settleCarryOp bld false ccOp
    regVar bld R.AF
  | ConditionCodeOp.TraceStart ->
    lazyFlag bld R.AF
  | ConditionCodeOp.EFlags ->
    regVar bld R.AF
  | _ ->
    Terminator.futureFeature ()

let getPFLazy (bld: ILowUIRBuilder) =
  let ccOp = bld.ConditionCodeOp
  match ccOp with
  | ConditionCodeOp.SUBB
  | ConditionCodeOp.SUBW
  | ConditionCodeOp.SUBD
  | ConditionCodeOp.SUBQ ->
    let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
    let regType = RegType.fromByteWidth size
    let struct (t1, t2, t3) = tmpVars3 bld regType
    let src1 = getCCSrc1 bld regType
    let dst = getCCDst bld regType
    append bld {
      direct t3 := dst
      direct t2 := src1
      direct t1 := t3 .+ t2
    }
    let sf = t3 ?< AST.num0 regType
    let cf = cfOnSub t1 t2
    let ofl = ofOnSub t1 t2 t3
    enumEFLAGS bld t1 t2 t3 regType cf ofl sf
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
    regVar bld R.PF
  | ConditionCodeOp.DECB
  | ConditionCodeOp.DECW
  | ConditionCodeOp.DECD
  | ConditionCodeOp.DECQ ->
    let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
    let regType = RegType.fromByteWidth size
    let struct (t1, t2, t3) = tmpVars3 bld regType
    let src1 = getCCSrc1 bld regType
    let dst = getCCDst bld regType
    append bld {
      direct t3 := dst
      direct t2 := src1
      direct t1 := t3 .+ t2
    }
    let sf = t3 ?< AST.num0 regType
    let cf = regVar bld R.CF
    let ofl = ofOnSub t1 t2 t3
    enumEFLAGS bld t1 t2 t3 regType cf ofl sf
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
    regVar bld R.PF
  | ConditionCodeOp.ADDB
  | ConditionCodeOp.ADDW
  | ConditionCodeOp.ADDD
  | ConditionCodeOp.ADDQ ->
    let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
    let regType = RegType.fromByteWidth size
    let struct (t1, t2, t3) = tmpVars3 bld regType
    let src1 = getCCSrc1 bld regType
    let dst = getCCDst bld regType
    append bld {
      direct t3 := dst
      direct t1 := src1
      direct t2 := t3 .- t1
    }
    let cf = cfOnAdd t1 t3
    let struct (ofl, sf) = osfOnAdd t1 t2 t3 bld
    enumEFLAGS bld t1 t2 t3 regType cf ofl sf
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
    regVar bld R.PF
  | ConditionCodeOp.INCB
  | ConditionCodeOp.INCW
  | ConditionCodeOp.INCD
  | ConditionCodeOp.INCQ ->
    let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
    let regType = RegType.fromByteWidth size
    let struct (t1, t2, t3) = tmpVars3 bld regType
    let src1 = getCCSrc1 bld regType
    let dst = getCCDst bld regType
    append bld {
      direct t3 := dst
      direct t1 := src1
      direct t2 := t3 .- t1
    }
    let cf = regVar bld R.CF
    let struct (ofl, sf) = osfOnAdd t1 t2 t3 bld
    enumEFLAGS bld t1 t2 t3 regType cf ofl sf
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
    regVar bld R.PF
  | ConditionCodeOp.SHLB
  | ConditionCodeOp.SHLW
  | ConditionCodeOp.SHLD
  | ConditionCodeOp.SHLQ ->
    let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
    let regType = RegType.fromByteWidth size
    let struct (t1, t2, t3) = tmpVars3 bld regType
    let src1 = getCCSrc1 bld regType
    let src2 = getCCSrc2 bld regType
    let dst = getCCDst bld regType
    let n0 = AST.num0 regType
    let n1 = AST.num1 regType
    let cond1 = src2 == n1
    let cond2 = src2 == n0
    let cf = regVar bld R.CF
    let sf = regVar bld R.SF
    let zf = regVar bld R.ZF
    let ofl = regVar bld R.OF
    let newOf = AST.xthi 1<rt> dst <+> cf
    append bld {
      direct t1 := src1
      direct t2 := src2
      direct t3 := dst
      direct cf := AST.ite cond2 cf (AST.xthi 1<rt> (t1 << (t2 .- n1)))
      direct ofl := AST.ite cond1 newOf ofl
      direct sf := AST.ite cond2 sf (AST.xthi 1<rt> t3)
    }
    buildPF bld dst regType (Some cond2)
    append bld {
      direct zf := AST.ite cond2 zf (t3 == n0)
    }
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
    regVar bld R.PF
  | ConditionCodeOp.SHRB
  | ConditionCodeOp.SHRW
  | ConditionCodeOp.SHRD
  | ConditionCodeOp.SHRQ ->
    let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
    let regType = RegType.fromByteWidth size
    let struct (t1, t2, t3) = tmpVars3 bld regType
    let src1 = getCCSrc1 bld regType
    let src2 = getCCSrc2 bld regType
    let dst = getCCDst bld regType
    let n0 = AST.num0 regType
    let n1 = AST.num1 regType
    let cond1 = src2 == n1
    let cond2 = src2 == n0
    let cf = regVar bld R.CF
    let sf = regVar bld R.SF
    let zf = regVar bld R.ZF
    let ofl = regVar bld R.OF
    append bld {
      direct t1 := src1
      direct t2 := src2
      direct t3 := dst
      direct cf := AST.ite cond2 cf (AST.xtlo 1<rt> (t1 ?>> (t2 .- n1)))
      direct ofl := AST.ite cond1 (AST.xthi 1<rt> t1) ofl
      direct sf := AST.ite cond2 sf (AST.xthi 1<rt> t3)
    }
    buildPF bld dst regType (Some cond2)
    append bld {
      direct zf := AST.ite cond2 zf (t3 == n0)
    }
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
    regVar bld R.PF
  | ConditionCodeOp.SARB
  | ConditionCodeOp.SARW
  | ConditionCodeOp.SARD
  | ConditionCodeOp.SARQ ->
    let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
    let regType = RegType.fromByteWidth size
    let struct (t1, t2, t3) = tmpVars3 bld regType
    let src1 = getCCSrc1 bld regType
    let src2 = getCCSrc2 bld regType
    let dst = getCCDst bld regType
    let n0 = AST.num0 regType
    let n1 = AST.num1 regType
    let cond1 = src2 == n1
    let cond2 = src2 == n0
    let cf = regVar bld R.CF
    let sf = regVar bld R.SF
    let zf = regVar bld R.ZF
    let ofl = regVar bld R.OF
    append bld {
      direct t1 := src1
      direct t2 := src2
      direct t3 := dst
      direct cf := AST.ite cond2 cf (AST.xtlo 1<rt> (t1 ?>> (t2 .- n1)))
      direct ofl := AST.ite cond1 AST.b0 ofl
      direct sf := AST.ite cond2 sf (AST.xthi 1<rt> t3)
    }
    buildPF bld dst regType (Some cond2)
    append bld {
      direct zf := AST.ite cond2 zf (t3 == n0)
    }
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
    regVar bld R.PF
  | ConditionCodeOp.LOGICB
  | ConditionCodeOp.LOGICW
  | ConditionCodeOp.LOGICD
  | ConditionCodeOp.LOGICQ ->
    let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
    let regType = RegType.fromByteWidth size
    let t = getCCDst bld regType
    append bld {
      direct (regVar bld R.SF) := AST.xthi 1<rt> t
      direct (regVar bld R.ZF) := t == (AST.num0 regType)
    }
    buildPF bld t regType None
    append bld {
      direct (regVar bld R.CF) := AST.b0
      direct (regVar bld R.OF) := AST.b0
    }
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
    regVar bld R.PF
  | ConditionCodeOp.XORXX ->
    AST.b1
  | ConditionCodeOp.ADCB
  | ConditionCodeOp.ADCW
  | ConditionCodeOp.ADCD
  | ConditionCodeOp.ADCQ ->
    settleCarryOp bld true ccOp
    regVar bld R.PF
  | ConditionCodeOp.SBBB
  | ConditionCodeOp.SBBW
  | ConditionCodeOp.SBBD
  | ConditionCodeOp.SBBQ ->
    settleCarryOp bld false ccOp
    regVar bld R.PF
  | ConditionCodeOp.TraceStart ->
    lazyFlag bld R.PF
  | ConditionCodeOp.EFlags ->
    regVar bld R.PF
  | _ ->
    Terminator.futureFeature ()

let getCFLazy (bld: ILowUIRBuilder) =
  let ccOp = bld.ConditionCodeOp
  match ccOp with
  | ConditionCodeOp.SUBB
  | ConditionCodeOp.SUBW
  | ConditionCodeOp.SUBD
  | ConditionCodeOp.SUBQ ->
    let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
    let regType = RegType.fromByteWidth size
    let src1 = getCCSrc1 bld regType
    let dst = getCCDst bld regType
    cfOnSub (dst .+ src1) src1
  | ConditionCodeOp.ADDB
  | ConditionCodeOp.ADDW
  | ConditionCodeOp.ADDD
  | ConditionCodeOp.ADDQ ->
    let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
    let regType = RegType.fromByteWidth size
    let src1 = getCCSrc1 bld regType
    let dst = getCCDst bld regType
    cfOnAdd src1 dst
  | ConditionCodeOp.INCB
  | ConditionCodeOp.INCW
  | ConditionCodeOp.INCD
  | ConditionCodeOp.INCQ
  | ConditionCodeOp.DECB
  | ConditionCodeOp.DECW
  | ConditionCodeOp.DECD
  | ConditionCodeOp.DECQ ->
    regVar bld R.CF
  | ConditionCodeOp.SHLB
  | ConditionCodeOp.SHLW
  | ConditionCodeOp.SHLD
  | ConditionCodeOp.SHLQ ->
    let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
    let regType = RegType.fromByteWidth size
    let src1 = getCCSrc1 bld regType
    let src2 = getCCSrc2 bld regType
    let n0 = AST.num0 regType
    let n1 = AST.num1 regType
    let cond2 = src2 == n0
    let cf = regVar bld R.CF
    AST.ite cond2 cf (AST.xthi 1<rt> (src1 << (src2 .- n1)))
  | ConditionCodeOp.SHRB
  | ConditionCodeOp.SHRW
  | ConditionCodeOp.SHRD
  | ConditionCodeOp.SHRQ ->
    let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
    let regType = RegType.fromByteWidth size
    let src1 = getCCSrc1 bld regType
    let src2 = getCCSrc2 bld regType
    let n0 = AST.num0 regType
    let n1 = AST.num1 regType
    let cond2 = src2 == n0
    let cf = regVar bld R.CF
    AST.ite cond2 cf (AST.xtlo 1<rt> (src1 ?>> (src2 .- n1)))
  | ConditionCodeOp.SARB
  | ConditionCodeOp.SARW
  | ConditionCodeOp.SARD
  | ConditionCodeOp.SARQ ->
    let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
    let regType = RegType.fromByteWidth size
    let src1 = getCCSrc1 bld regType
    let src2 = getCCSrc2 bld regType
    let n0 = AST.num0 regType
    let n1 = AST.num1 regType
    let cond2 = src2 == n0
    let cf = regVar bld R.CF
    AST.ite cond2 cf (AST.xtlo 1<rt> (src1 ?>> (src2 .- n1)))
  | ConditionCodeOp.LOGICB
  | ConditionCodeOp.LOGICW
  | ConditionCodeOp.LOGICD
  | ConditionCodeOp.LOGICQ
  | ConditionCodeOp.XORXX ->
    AST.b0
  | ConditionCodeOp.ADCB
  | ConditionCodeOp.ADCW
  | ConditionCodeOp.ADCD
  | ConditionCodeOp.ADCQ ->
    let struct (_, a, b, r) = carryOperands bld ccOp
    cfOnAdc a b r
  | ConditionCodeOp.SBBB
  | ConditionCodeOp.SBBW
  | ConditionCodeOp.SBBD
  | ConditionCodeOp.SBBQ ->
    let struct (_, a, b, r) = carryOperands bld ccOp
    cfOnSbb a b r
  | ConditionCodeOp.TraceStart ->
    lazyFlag bld R.CF
  | ConditionCodeOp.EFlags ->
    regVar bld R.CF
  | _ ->
    Terminator.futureFeature ()

/// Settles every flag the pending operation owes into the flag registers, for
/// an instruction that changes some flags and keeps the rest. Where the
/// operation is known as the instruction is lifted, the flags are worked out
/// right here; only at a block's start, where it is not, does this leave them
/// to a dynamic FlagsUpdate. That is a call into the emulator wherever it
/// runs, and a rotate right after an operation of its own block is common:
/// `rolw $8`, the byte swap of a 16-bit value, ran 3.5 million times in a
/// SQLite benchmark.
let settleFlags (bld: ILowUIRBuilder) =
  let ccOp = bld.ConditionCodeOp
  match ccOp with
  | ConditionCodeOp.EFlags ->
    ()
  | ConditionCodeOp.TraceStart ->
    genDynamicFlagsUpdate bld
  | ConditionCodeOp.LOGICB
  | ConditionCodeOp.LOGICW
  | ConditionCodeOp.LOGICD
  | ConditionCodeOp.LOGICQ ->
    let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
    let regType = RegType.fromByteWidth size
    let t = tmpVar bld regType
    append bld {
      direct t := getCCDst bld regType
      direct (regVar bld R.CF) := AST.b0
      direct (regVar bld R.OF) := AST.b0
    }
    enumSZPFlags bld t regType (AST.xthi 1<rt> t)
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
  | ConditionCodeOp.XORXX ->
    append bld {
      direct (regVar bld R.CF) := AST.b0
      direct (regVar bld R.OF) := AST.b0
      direct (regVar bld R.SF) := AST.b0
      direct (regVar bld R.ZF) := AST.b1
      direct (regVar bld R.PF) := AST.b1
    }
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
  | _ ->
    (* The getter of any other operation settles every flag it owes on the
       way to the one it is asked for. *)
    getOFLazy bld |> ignore
#endif
