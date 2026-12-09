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

module internal B2R2.FrontEnd.MIPS.Helper

open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.BinLifter.ParsingUtils

let getRegister = function
  | 0x0uy -> R.R0
  | 0x1uy -> R.R1
  | 0x2uy -> R.R2
  | 0x3uy -> R.R3
  | 0x4uy -> R.R4
  | 0x5uy -> R.R5
  | 0x6uy -> R.R6
  | 0x7uy -> R.R7
  | 0x8uy -> R.R8
  | 0x9uy -> R.R9
  | 0xAuy -> R.R10
  | 0xBuy -> R.R11
  | 0xCuy -> R.R12
  | 0xDuy -> R.R13
  | 0xEuy -> R.R14
  | 0xFuy -> R.R15
  | 0x10uy -> R.R16
  | 0x11uy -> R.R17
  | 0x12uy -> R.R18
  | 0x13uy -> R.R19
  | 0x14uy -> R.R20
  | 0x15uy -> R.R21
  | 0x16uy -> R.R22
  | 0x17uy -> R.R23
  | 0x18uy -> R.R24
  | 0x19uy -> R.R25
  | 0x1Auy -> R.R26
  | 0x1Buy -> R.R27
  | 0x1Cuy -> R.R28
  | 0x1Duy -> R.R29
  | 0x1Euy -> R.R30
  | 0x1Fuy -> R.R31
  | _ -> raise InvalidRegisterException

let getFRegister = function
  | 0x0uy -> R.F0
  | 0x1uy -> R.F1
  | 0x2uy -> R.F2
  | 0x3uy -> R.F3
  | 0x4uy -> R.F4
  | 0x5uy -> R.F5
  | 0x6uy -> R.F6
  | 0x7uy -> R.F7
  | 0x8uy -> R.F8
  | 0x9uy -> R.F9
  | 0xAuy -> R.F10
  | 0xBuy -> R.F11
  | 0xCuy -> R.F12
  | 0xDuy -> R.F13
  | 0xEuy -> R.F14
  | 0xFuy -> R.F15
  | 0x10uy -> R.F16
  | 0x11uy -> R.F17
  | 0x12uy -> R.F18
  | 0x13uy -> R.F19
  | 0x14uy -> R.F20
  | 0x15uy -> R.F21
  | 0x16uy -> R.F22
  | 0x17uy -> R.F23
  | 0x18uy -> R.F24
  | 0x19uy -> R.F25
  | 0x1Auy -> R.F26
  | 0x1Buy -> R.F27
  | 0x1Cuy -> R.F28
  | 0x1Duy -> R.F29
  | 0x1Euy -> R.F30
  | 0x1Fuy -> R.F31
  | _ -> raise InvalidRegisterException

let getCondition = function
  | 0x0u -> Condition.F
  | 0x1u -> Condition.UN
  | 0x2u -> Condition.EQ
  | 0x3u -> Condition.UEQ
  | 0x4u -> Condition.OLT
  | 0x5u -> Condition.ULT
  | 0x6u -> Condition.OLE
  | 0x7u -> Condition.ULE
  | 0x8u -> Condition.SF
  | 0x9u -> Condition.NGLE
  | 0xAu -> Condition.SEQ
  | 0xBu -> Condition.NGL
  | 0xCu -> Condition.LT
  | 0xDu -> Condition.NGE
  | 0xEu -> Condition.LE
  | 0xFu -> Condition.NGT
  | 0x11u -> Condition.OR
  | 0x12u -> Condition.UNE
  | 0x13u -> Condition.NE
  | 0x19u -> Condition.SOR
  | 0x1Au -> Condition.SUNE
  | 0x1Bu -> Condition.SNE
  | _ -> raise ParsingFailureException

/// The nine-bit offset a SPECIAL3 load or store holds, which the manual reads
/// as SIGNED. It is widened to sixteen here rather than left to memBaseOff,
/// which widens what it is given from sixteen and would therefore read every
/// negative offset as a large positive one.
let num9 b = Bits.extract b 15u 7u |> uint64 |> Bits.signExtend 9 16 |> uint32

let num16 b = Bits.extract b 15u 0u

let num26 b = Bits.extract b 25u 0u

let getRegFrom2521 b = getRegister (Bits.extract b 25u 21u |> byte)

let getRegFrom2016 b = getRegister (Bits.extract b 20u 16u |> byte)

let getRegFrom1511 b = getRegister (Bits.extract b 15u 11u |> byte)

let getFRegFrom2521 b = getFRegister (Bits.extract b 25u 21u |> byte)

let getFRegFrom2016 b = getFRegister (Bits.extract b 20u 16u |> byte)

let getFRegFrom2018 b = getFRegister (Bits.extract b 20u 18u |> byte)

let getFRegFrom1511 b = getFRegister (Bits.extract b 15u 11u |> byte)

let getFRegFrom106 b = getFRegister (Bits.extract b 10u 6u |> byte)

let getFRegFrom108 b = getFRegister (Bits.extract b 10u 8u |> byte)

let rs b = getRegFrom2521 b |> OpReg

let rt b = getRegFrom2016 b |> OpReg

let rd b = getRegFrom1511 b |> OpReg

let fs b = getFRegFrom1511 b |> OpReg

let ft b = getFRegFrom2016 b |> OpReg

let fd b = getFRegFrom106 b |> OpReg

let fr b = getFRegFrom2521 b |> OpReg

let cc10 b = Bits.extract b 10u 8u |> uint64 |> OpImm

let cc20 b = Bits.extract b 20u 18u |> uint64 |> OpImm

let sa b = Bits.extract b 10u 6u |> uint64 |> OpShiftAmount

let bp b = Bits.extract b 7u 6u |> uint64 |> OpImm

let bp64 b = Bits.extract b 8u 6u |> uint64 |> OpImm

(* FIMXE: hint on page 420 *)
let hint b = Bits.extract b 20u 16u |> uint64 |> OpImm

(* FIXME: sel on page 432 *)
let sel b = Bits.extract b 8u 6u |> uint64 |> OpImm

/// The CP0 select field, which is at the BOTTOM of the word rather than where
/// RDHWR's is. A CP0 register is named by a (rd, sel) pair, so decoding the
/// wrong three bits here produces a plausible instruction naming the wrong
/// register.
let sel0 b = Bits.extract b 2u 0u |> uint64 |> OpImm

/// GINVT's type field, which says what kind of translation to invalidate.
let ginvType b = Bits.extract b 9u 8u |> uint64 |> OpImm

let rel16 b =
  let off = num16 b |> uint64 <<< 2 |> Bits.signExtend 18 64 |> int64
  off + 4L |> Relative |> OpAddr

/// The instruction index of a J or JAL, shifted into place. It is not the
/// target: the architecture forms that by concatenating the upper bits of the
/// program counter with this field, so the address has to be known before it
/// can be resolved. See regionTarget.
let region b =
  num26 b <<< 2 |> uint64 |> Region |> OpAddr

let stype b =
  Bits.extract b 10u 6u |> uint64 |> OpImm (* FIXME: SType Field on page 533 *)

let imm16 b = num16 b |> uint64 |> OpImm

let imm16SignExt b = num16 b |> uint64 |> Bits.signExtend 16 64 |> OpImm

let memBaseOff b num accLength =
  let offset = num b |> uint64 |> Bits.signExtend 16 64 |> int64
  OpMem(getRegFrom2521 b, Imm offset, accLength)

let memBaseIdx b accLength =
  OpMem(getRegFrom2521 b, Reg(getRegFrom2016 b), accLength)

let posSize b =
  let msb = Bits.extract b 15u 11u
  let lsb = Bits.extract b 10u 6u
  lsb |> uint64 |> OpImm, msb + 1u - lsb |> uint64 |> OpImm

let posSize2 b =
  let msbd = Bits.extract b 15u 11u
  let lsb = Bits.extract b 10u 6u
  lsb |> uint64 |> OpImm, msbd + 1u |> uint64 |> OpImm

let posSize3 b =
  let msbminus32 = Bits.extract b 15u 11u
  let lsb = Bits.extract b 10u 6u
  lsb |> uint64 |> OpImm, msbminus32 + 33u - lsb |> uint64 |> OpImm

let posSize4 b =
  let msbminus32 = Bits.extract b 15u 11u
  let lsbminus32 = Bits.extract b 10u 6u
  let pos = lsbminus32 + 32u
  pos |> uint64 |> OpImm, msbminus32 + 33u - pos |> uint64 |> OpImm

let posSize5 b =
  let msbdminus32 = Bits.extract b 15u 11u
  let lsb = Bits.extract b 10u 6u
  lsb |> uint64 |> OpImm, msbdminus32 + 33u |> uint64 |> OpImm

let posSize6 b =
  let msbd = Bits.extract b 15u 11u
  let lsbminus32 = Bits.extract b 10u 6u
  lsbminus32 + 32u |> uint64 |> OpImm, msbd + 1u |> uint64 |> OpImm

/// A Release 6 compact branch takes its offset relative to the
/// instruction that FOLLOWS it -- `PC+4 + sign_extend(offset << 2)` --
/// which is the same base a delayed branch uses, so the `+ 4L` here means
/// what it means in rel16. What differs between the two is the delay slot,
/// and that belongs to the lifter, not to the operand.
let rel21 b =
  let off =
    Bits.extract b 20u 0u |> uint64 <<< 2 |> Bits.signExtend 23 64 |> int64
  off + 4L |> Relative |> OpAddr

let rel26 b =
  let off = num26 b |> uint64 <<< 2 |> Bits.signExtend 28 64 |> int64
  off + 4L |> Relative |> OpAddr

let getRel16 b = OneOperand(rel16 b)

let getRel26 b = OneOperand(rel26 b)

let getRsRel21 b = TwoOperands(rs b, rel21 b)

let getRtRel16 b = TwoOperands(rt b, rel16 b)

let getRtRtRel16 b = ThreeOperands(rt b, rt b, rel16 b)

/// JIC and JIALC jump to GPR[rt] plus a signed 16-bit offset, so the
/// offset is an immediate rather than an address: nothing about it is
/// relative to the program counter.
let getRtOff16 b = TwoOperands(rt b, imm16SignExt b)

let getRs b = OneOperand(rs b)

/// SIGRIE names a sixteen-bit code and nothing else.
let getImm16 b = OneOperand(imm16 b)

/// SDBBP names a twenty-bit one, which is every bit above its function
/// field.
let getCode20 b =
  OneOperand(Bits.extract b 25u 6u |> uint64 |> OpImm)

let getRd b = OneOperand(rd b)

let getTarget b = OneOperand(region b)

let getStype b = OneOperand(stype b)

let getRdRs b = TwoOperands(rd b, rs b)

let getRdRtRs b = ThreeOperands(rd b, rt b, rs b)

let getRdRsRt b = ThreeOperands(rd b, rs b, rt b)

let getRsRt b = TwoOperands(rs b, rt b)

let getRdRt b = TwoOperands(rd b, rt b)

let getRtRdSel b = ThreeOperands(rt b, rd b, sel b)

/// <summary>
/// Encodes the CP0 moves: rt, and the (rd, sel) pair naming a CP0 register.
///
/// The pair is written as two numbers rather than as a register name, because
/// what it names is not a general register and the two fields are separate in
/// the encoding.
/// </summary>
let getRtRdSel0 b =
  let rd = Bits.extract b 15u 11u |> uint64 |> OpImm
  ThreeOperands(rt b, rd, sel0 b)

/// DI, EI, DVP and EVP hand back what the register they change held, so the
/// one operand is a destination rather than a source.
let getRt b = OneOperand(rt b)

/// GINVT names what to invalidate as well as where.
let getRsType b = TwoOperands(rs b, ginvType b)

let getRsRtRel16 b = ThreeOperands(rs b, rt b, rel16 b) (* rs, rt, offset *)

let getRsRel16 b = TwoOperands(rs b, rel16 b)

let getRsImm16s b = TwoOperands(rs b, imm16SignExt b)

/// DAUI takes its immediate unshifted -- the << 16 belongs to the
/// operation, and DAHI and DATI shift the same field by 32 and 48.
let getRtRsImm16u b =
  ThreeOperands(rt b, rs b, num16 b |> uint64 |> OpImm)

let getRsImm16u b = TwoOperands(rs b, num16 b |> uint64 |> OpImm)

/// The PC-relative family's offsets are relative to the address of
/// the instruction ITSELF, not to the one after it -- there is no
/// delay slot in Release 6 for the `+ 4` of rel16 to account for.
let private relPC width shift b =
  let off =
    Bits.extract b (width - 1u) 0u |> uint64 <<< shift
    |> Bits.signExtend (int width + shift) 64 |> int64
  off |> Relative |> OpAddr

/// BC1EQZ and BC1NEZ test bit 0 of an FPR, so their first operand is a
/// float register where every older MIPS branch takes a general one.
/// The paired load-linked forms name two registers and a base with
/// no offset: the pair is at the base and nowhere else.
let getRtRdBase b accLength =
  ThreeOperands(rt b, rd b, OpMem(getRegFrom2521 b, Imm 0L, accLength))

let getFtRel16 b = TwoOperands(ft b, rel16 b)

let getRsOff19 b = TwoOperands(rs b, relPC 19u 2 b)

let getRsOff18 b = TwoOperands(rs b, relPC 18u 3 b)

let getRtImm16 b = TwoOperands(rt b, imm16 b)

let getRtRsImm16s b = ThreeOperands(rt b, rs b, imm16SignExt b)

let getRtRsImm16 b = ThreeOperands(rt b, rs b, imm16 b)

/// Reads <rt>, <rs>, <rt>: the running value of a CRC is an input as well as
/// the destination, so the register holding it is named twice.
let getRtRsRt b = ThreeOperands(rt b, rs b, rt b)

let getRtMemBaseOff b accLen = TwoOperands(rt b, memBaseOff b num16 accLen)

let getRtMemBaseOff9 b accLen = TwoOperands(rt b, memBaseOff b num9 accLen)

let getFtMemBaseOff b accLen = TwoOperands(ft b, memBaseOff b num16 accLen)

let getHintMemBaseOff b accLen = TwoOperands(hint b, memBaseOff b num16 accLen)

let getMemBaseOff b accLen = OneOperand(memBaseOff b num16 accLen)

/// <summary>
/// A coprocessor 2 register, control word or condition, which the word holds
/// as a number: "The interpretation of the Impl field is left entirely to the
/// Coprocessor 2 implementation" (MD00087 MFC2).
/// </summary>
let impl16 b = num16 b |> uint64 |> OpImm

/// The moves between a general register and coprocessor 2.
let getRtImpl b = TwoOperands(rt b, impl16 b)

/// The coprocessor 2 register a load or a store names, or the condition a
/// branch on one tests, in the field a general register would sit in.
let cop2Rt b = Bits.extract b 20u 16u |> uint64 |> OpImm

/// The loads and stores of a coprocessor 2 register before Release 6.
let getCop2MemBaseOff b accLen =
  TwoOperands(cop2Rt b, memBaseOff b num16 accLen)

/// The same at Release 6, which moved the four into COP2 with the base in
/// bits 15..11 and an eleven-bit offset below it.
let getCop2MemBaseOff11 b accLen =
  let offset =
    Bits.extract b 10u 0u |> uint64 |> Bits.signExtend 11 64 |> int64
  TwoOperands(cop2Rt b, OpMem(getRegFrom1511 b, Imm offset, accLen))

/// BC2EQZ and BC2NEZ: the condition they test, and the place.
let getCtRel16 b = TwoOperands(cop2Rt b, rel16 b)

/// COP2: the operation the coprocessor is handed, all twenty-five bits of it.
let getCofun b = OneOperand(Bits.extract b 24u 0u |> uint64 |> OpImm)

let getHintMemBaseOff9 b accLen = TwoOperands(hint b, memBaseOff b num9 accLen)

let getRdMemBaseIdx b accLen = TwoOperands(rd b, memBaseIdx b accLen)

let getFdMemBaseIdx b accLen = TwoOperands(fd b, memBaseIdx b accLen)

let getFsMemBaseIdx b accLen = TwoOperands(fs b, memBaseIdx b accLen)

let getHintMemBaseIdx b accLen = TwoOperands(hint b, memBaseIdx b accLen)

let getRdRtSa b = ThreeOperands(rd b, rt b, sa b)

/// LSA and DLSA take a two-bit scale in bits 7..6. The operation shifts by
/// sa2 + 1, and the +1 belongs to the lifter, so what is handed over here is
/// the field as encoded.
let getRdRsRtSa2 b =
  FourOperands(rd b, rs b, rt b, Bits.extract b 7u 6u |> uint64 |> OpImm)

let getRdRsCc b = ThreeOperands(rd b, rs b, cc20 b)

let getRdRsRtBp b = FourOperands(rd b, rs b, rt b, bp b)

let getRdRsRtBp64 b = FourOperands(rd b, rs b, rt b, bp64 b)

let getRtRsPosSize b = let p, s = posSize b in FourOperands(rt b, rs b, p, s)

let getRtRsPosSize2 b = let p, s = posSize2 b in FourOperands(rt b, rs b, p, s)

let getRtRsPosSize3 b = let p, s = posSize3 b in FourOperands(rt b, rs b, p, s)

let getRtRsPosSize4 b = let p, s = posSize4 b in FourOperands(rt b, rs b, p, s)

let getRtRsPosSize5 b = let p, s = posSize5 b in FourOperands(rt b, rs b, p, s)

let getRtRsPosSize6 b = let p, s = posSize6 b in FourOperands(rt b, rs b, p, s)

let getRtFs b = TwoOperands(rt b, fs b)

let getCcOff b =
  match Bits.extract b 20u 18u with
  | 0u -> OneOperand(rel16 b)
  | a -> TwoOperands(a |> uint64 |> OpImm, rel16 b)

let getFsFt b = TwoOperands(fs b, ft b)

let getFdFs b = TwoOperands(fd b, fs b)

let getFdFsRt b = ThreeOperands(fd b, fs b, rt b)

let getFdFsCc b = ThreeOperands(fd b, fs b, cc20 b)

let getCcFsFt b = ThreeOperands(cc10 b, fs b, ft b)

let getFdFsFt b = ThreeOperands(fd b, fs b, ft b)

/// ALNV.PS names a general-purpose register last: the alignment it applies is
/// the low three bits of that register rather than an encoded constant, which
/// is what lets one instruction serve every offset an unaligned array of
/// pairs can have.
let getFdFsFtRs b = FourOperands(fd b, fs b, ft b, rs b)

let getFdFrFsFt b = FourOperands(fd b, fr b, fs b, ft b)
