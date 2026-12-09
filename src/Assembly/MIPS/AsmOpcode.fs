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

/// <summary>
/// Encodes one instruction on the general registers into the word that means
/// it. Every encoder here takes the instruction as the source wrote it and
/// returns that word, so the families whose members differ only in a few bits
/// are one function applied to different bits rather than one function each.
/// </summary>
module internal B2R2.Assembly.MIPS.AsmOpcode

open B2R2.FrontEnd.MIPS
open B2R2.Assembly.MIPS.ParserHelper
open B2R2.Assembly.MIPS.AsmField

(* The instructions on the general registers. Their opcode field says only
   which of the four families they belong to; a function field of six bits at
   the bottom of the word says which member of it they are. *)
/// The instructions that take no operand at all, which the two fields left
/// over tell apart.
let private noOperand sa func ins =
  match ins.Operands with
  | NoOperand -> word 0u 0u 0u 0u sa func
  | _ -> wrongOperands ins

/// Encodes <rd>, <rt>, <sa>: a shift by a written distance. Which shift it is,
/// the field above the registers says as well as the function field.
let private shiftImm rs func ins =
  match ins.Operands with
  | ThreeOperands(Rg rd, Rg rt, Im sa) ->
    word 0u rs (gpr rt) (gpr rd) (unsigned 5 sa) func
  | _ ->
    wrongOperands ins

/// Encodes <rd>, <rt>, <rs>: a shift by a distance a register holds.
let private shiftReg sa func ins =
  match ins.Operands with
  | ThreeOperands(Rg rd, Rg rt, Rg rs) ->
    word 0u (gpr rs) (gpr rt) (gpr rd) sa func
  | _ ->
    wrongOperands ins

/// Encodes <rd>, <rs>, <rt>: the arithmetic and the logic on two registers.
let private threeReg func ins =
  match ins.Operands with
  | ThreeOperands(Rg rd, Rg rs, Rg rt) ->
    word 0u (gpr rs) (gpr rt) (gpr rd) 0u func
  | _ ->
    wrongOperands ins

/// Encodes <rs>, <rt>: the multiplies and the divides that write the pair of
/// registers a product too wide for one of them needs, and the trap that
/// compares two. The number a trap leaves behind for whatever handles it is not
/// printed by the disassembler, so nothing written here can say one and it
/// comes out as zero.
let private twoReg func ins =
  match ins.Operands with
  | TwoOperands(Rg rs, Rg rt) -> word 0u (gpr rs) (gpr rt) 0u 0u func
  | _ -> wrongOperands ins

/// Encodes <rs>, <rt> and <rd>, <rs>, <rt>: the unsigned divide, which is
/// written both ways and is a different instruction under each.
let private divideUnsigned ins =
  match ins.Operands with
  | TwoOperands(Rg rs, Rg rt) ->
    word 0u (gpr rs) (gpr rt) 0u 0u 0b011011u
  | ThreeOperands(Rg rd, Rg rs, Rg rt) ->
    word 0u (gpr rs) (gpr rt) (gpr rd) 0b00010u 0b011011u
  | _ ->
    wrongOperands ins

/// Encodes <rd>: the reads of the pair of registers a multiply writes.
let private readReg func ins =
  match ins.Operands with
  | OneOperand(Rg rd) -> word 0u 0u 0u (gpr rd) 0u func
  | _ -> wrongOperands ins

/// Encodes <rs>: the writes of that pair, and the jumps to a place a register
/// holds.
let private oneReg sa func ins =
  match ins.Operands with
  | OneOperand(Rg rs) -> word 0u (gpr rs) 0u 0u sa func
  | _ -> wrongOperands ins

/// Encodes <rd>, <rs>, <cc>: a move that happens only where the condition the
/// floating-point unit last tested holds, or only where it does not.
let private moveOnCondition tf ins =
  match ins.Operands with
  | ThreeOperands(Rg rd, Rg rs, Im cc) ->
    let rt = (unsigned 3 cc <<< 2) ||| tf
    word 0u (gpr rs) rt (gpr rd) 0u 0b000001u
  | _ ->
    wrongOperands ins

/// {<stype>}: how much of what came before has to have been seen before what
/// comes after may run. A source leaving it out asks for all of it, which is
/// the same as writing zero and is what the disassembler prints.
let private sync ins =
  match ins.Operands with
  | NoOperand -> word 0u 0u 0u 0u 0u 0b001111u
  | OneOperand(Im stype) -> word 0u 0u 0u 0u (unsigned 5 stype) 0b001111u
  | _ -> wrongOperands ins

/// Encodes <offset>(<base>): SYNCI, the one REGIMM member that names memory
/// (MD00087 SYNCI).
let private synci ins =
  match ins.Operands with
  | OneOperand(Mem(baseReg, offset)) ->
    immWord 0b000001u (gpr baseReg) 0b11111u (signed 16 offset)
  | _ ->
    wrongOperands ins

/// Encodes <rs>, <rt>: the multiplies that add what they yield to the pair of
/// registers a multiply writes rather than replacing it.
let private multiplyAccumulate func ins =
  match ins.Operands with
  | TwoOperands(Rg rs, Rg rt) -> word 0b011100u (gpr rs) (gpr rt) 0u 0u func
  | _ -> wrongOperands ins

/// <summary>
/// The SmartMIPS instructions that take two registers, which are written with
/// a base instruction's function code and a shift amount of their own.
///
/// MD00101 spends no function code on them: MULTP is MULTU's with 10001 in
/// the field the base architecture holds to zero, and MADDP and PPERM are
/// MADDU's with 10001 and 10010. That is what makes them the ASE and it is
/// also what lets an implementation that does not read those bits run one as
/// the other.
/// </summary>
let private polyTwoReg major func sa ins =
  match ins.Operands with
  | TwoOperands(Rg rs, Rg rt) -> word major (gpr rs) (gpr rt) 0u sa func
  | _ -> wrongOperands ins

/// MFLHXU, which names one register and shares MFLO's function code.
let private extendedRead ins =
  match ins.Operands with
  | OneOperand(Rg rd) -> word 0u 0u 0u (gpr rd) 0b00001u 0b010010u
  | _ -> wrongOperands ins

/// LWXS, the one SmartMIPS instruction with a function code to itself.
let private loadIndexScaled ins =
  match ins.Operands with
  | TwoOperands(Rg rd, MemIdx(baseReg, index)) ->
    word 0b011100u (gpr baseReg) (gpr index) (gpr rd) 0b00010u 0b001000u
  | _ ->
    wrongOperands ins

/// Encodes <rd>, <rs>, <rt>: the multiply that writes one register rather than
/// two.
let private multiplyToReg ins =
  match ins.Operands with
  | ThreeOperands(Rg rd, Rg rs, Rg rt) ->
    word 0b011100u (gpr rs) (gpr rt) (gpr rd) 0u 0b000010u
  | _ ->
    wrongOperands ins

/// Encodes <rd>, <rs>: counting the zeroes a word or a doubleword starts with.
/// The manual writes the destination into both of the fields the instructions
/// beside this one keep a register in.
let private countLeadingZeros func ins =
  match ins.Operands with
  | TwoOperands(Rg rd, Rg rs) ->
    word 0b011100u (gpr rs) (gpr rd) (gpr rd) 0u func
  | _ ->
    wrongOperands ins

/// The last bit of the field an extract reads, which follows from how long the
/// field is alone. What a doubleword adds to it is not kept in the encoding.
let private extractEnd bias _pos (size: uint32) = size - 1u - bias

/// The last bit of the field an insert writes, which follows from where the
/// field starts as well.
let private insertEnd bias pos (size: uint32) = pos + size - 1u - bias

/// Encodes <rt>, <rs>, <pos>, <size>: the instructions that read or write one
/// field of a register. What they hold is where the field starts and where it
/// ends, and every member of the family works the end out differently, so the
/// caller says how.
let private bitfield func lsbBias endOf ins =
  match ins.Operands with
  | FourOperands(Rg rt, Rg rs, Im pos, Im size) ->
    let pos, size = narrowed pos, narrowed size
    let msb = unsigned 5 (uint64 (endOf pos size))
    let lsb = unsigned 5 (uint64 (pos - lsbBias))
    word 0b011111u (gpr rs) (gpr rt) msb lsb func
  | _ ->
    wrongOperands ins

/// Encodes <rd>, <rt>: the instructions that shuffle the bytes or the bits of a
/// register, which the field a shift keeps its distance in tells apart.
let private shuffle func sa ins =
  match ins.Operands with
  | TwoOperands(Rg rd, Rg rt) -> word 0b011111u 0u (gpr rt) (gpr rd) sa func
  | _ -> wrongOperands ins

/// Encodes <rd>, <rs>, <rt>, <bp>: taking a run of bytes that straddles two
/// registers, which starts at the byte the last operand names.
let private align func width ins =
  match ins.Operands with
  | FourOperands(Rg rd, Rg rs, Rg rt, Im bp) ->
    let sa = 0b01000u ||| unsigned width bp
    word 0b011111u (gpr rs) (gpr rt) (gpr rd) sa func
  | _ ->
    wrongOperands ins

/// Encodes <rt>, <rd>, <sel>: reading one of the registers the hardware shows
/// to a program that cannot reach the ones the system keeps.
let private readHardware ins =
  match ins.Operands with
  | ThreeOperands(Rg rt, Rg rd, Im sel) ->
    word 0b011111u 0u (gpr rt) (gpr rd) (unsigned 3 sel) 0b111011u
  | _ ->
    wrongOperands ins

/// Encodes <rt>, <rs>, <imm>: the arithmetic that takes a written number, which
/// it reads as a signed one.
let private arithImm op ins =
  match ins.Operands with
  | ThreeOperands(Rg rt, Rg rs, Im value) ->
    immWord op (gpr rs) (gpr rt) (immediate16 value)
  | _ ->
    wrongOperands ins

/// Encodes <rt>, <rs>, <imm>: the logic that takes one, which it reads as a
/// count of bits set rather than as a number that may be below zero.
let private logicImm op ins =
  match ins.Operands with
  | ThreeOperands(Rg rt, Rg rs, Im value) ->
    immWord op (gpr rs) (gpr rt) (unsigned 16 value)
  | _ ->
    wrongOperands ins

/// Encodes <rt>, <imm>: writing a number into the upper half of a register,
/// which is how the halves of a whole word are written one after the other.
let private loadUpper ins =
  match ins.Operands with
  | TwoOperands(Rg rt, Im value) ->
    immWord 0b001111u 0u (gpr rt) (unsigned 16 value)
  | _ ->
    wrongOperands ins

let arithmeticEncoders () =
  [ Opcode.NOP, noOperand 0b00000u 0b000000u
    Opcode.SSNOP, noOperand 0b00001u 0b000000u
    Opcode.EHB, noOperand 0b00011u 0b000000u
    Opcode.PAUSE, noOperand 0b00101u 0b000000u
    Opcode.SLL, shiftImm 0u 0b000000u
    Opcode.SRL, shiftImm 0u 0b000010u
    Opcode.ROTR, shiftImm 1u 0b000010u
    Opcode.SRA, shiftImm 0u 0b000011u
    Opcode.DSLL, shiftImm 0u 0b111000u
    Opcode.DSRL, shiftImm 0u 0b111010u
    Opcode.DROTR, shiftImm 1u 0b111010u
    Opcode.DSRA, shiftImm 0u 0b111011u
    Opcode.DSLL32, shiftImm 0u 0b111100u
    Opcode.DSRL32, shiftImm 0u 0b111110u
    Opcode.DROTR32, shiftImm 1u 0b111110u
    Opcode.DSRA32, shiftImm 0u 0b111111u
    Opcode.SLLV, shiftReg 0u 0b000100u
    Opcode.SRLV, shiftReg 0u 0b000110u
    Opcode.ROTRV, shiftReg 1u 0b000110u
    Opcode.SRAV, shiftReg 0u 0b000111u
    Opcode.DSLLV, shiftReg 0u 0b010100u
    Opcode.DSRLV, shiftReg 0u 0b010110u
    Opcode.DROTRV, shiftReg 1u 0b010110u
    Opcode.DSRAV, shiftReg 0u 0b010111u
    Opcode.ADD, threeReg 0b100000u
    Opcode.ADDU, threeReg 0b100001u
    Opcode.SUB, threeReg 0b100010u
    Opcode.SUBU, threeReg 0b100011u
    Opcode.AND, threeReg 0b100100u
    Opcode.OR, threeReg 0b100101u
    Opcode.XOR, threeReg 0b100110u
    Opcode.NOR, threeReg 0b100111u
    Opcode.SLT, threeReg 0b101010u
    Opcode.SLTU, threeReg 0b101011u
    Opcode.DADD, threeReg 0b101100u
    Opcode.DADDU, threeReg 0b101101u
    Opcode.DSUB, threeReg 0b101110u
    Opcode.DSUBU, threeReg 0b101111u
    Opcode.MOVZ, threeReg 0b001010u
    Opcode.MOVN, threeReg 0b001011u
    Opcode.MULT, twoReg 0b011000u
    Opcode.MULTU, twoReg 0b011001u
    Opcode.DIV, twoReg 0b011010u
    Opcode.DMULT, twoReg 0b011100u
    Opcode.DMULTU, twoReg 0b011101u
    Opcode.DDIV, twoReg 0b011110u
    Opcode.DDIVU, twoReg 0b011111u
    Opcode.DIVU, divideUnsigned
    Opcode.MFHI, readReg 0b010000u
    Opcode.MFLO, readReg 0b010010u
    Opcode.MTHI, oneReg 0u 0b010001u
    Opcode.MTLO, oneReg 0u 0b010011u
    Opcode.MOVF, moveOnCondition 0u
    Opcode.MOVT, moveOnCondition 1u
    Opcode.SYNC, sync
    Opcode.SYNCI, synci
    Opcode.MADD, multiplyAccumulate 0b000000u
    Opcode.MADDU, multiplyAccumulate 0b000001u
    Opcode.MSUB, multiplyAccumulate 0b000100u
    Opcode.MSUBU, multiplyAccumulate 0b000101u
    Opcode.MULTP, polyTwoReg 0u 0b011001u 0b10001u
    Opcode.MADDP, polyTwoReg 0b011100u 0b000001u 0b10001u
    Opcode.PPERM, polyTwoReg 0b011100u 0b000001u 0b10010u
    Opcode.MFLHXU, extendedRead
    Opcode.MTLHX, oneReg 0b00001u 0b010011u
    Opcode.LWXS, loadIndexScaled
    Opcode.MUL, multiplyToReg
    Opcode.CLZ, countLeadingZeros 0b100000u
    Opcode.CLO, countLeadingZeros 0b100001u
    Opcode.DCLO, countLeadingZeros 0b100101u
    Opcode.DCLZ, countLeadingZeros 0b100100u
    Opcode.EXT, bitfield 0b000000u 0u (extractEnd 0u)
    Opcode.DEXTM, bitfield 0b000001u 0u (extractEnd 32u)
    Opcode.DEXTU, bitfield 0b000010u 32u (extractEnd 0u)
    Opcode.DEXT, bitfield 0b000011u 0u (extractEnd 0u)
    Opcode.INS, bitfield 0b000100u 0u (insertEnd 0u)
    Opcode.DINSM, bitfield 0b000101u 0u (insertEnd 32u)
    Opcode.DINSU, bitfield 0b000110u 32u (insertEnd 32u)
    Opcode.DINS, bitfield 0b000111u 0u (insertEnd 0u)
    Opcode.BITSWAP, shuffle 0b100000u 0b00000u
    Opcode.WSBH, shuffle 0b100000u 0b00010u
    Opcode.SEB, shuffle 0b100000u 0b10000u
    Opcode.SEH, shuffle 0b100000u 0b11000u
    Opcode.DBITSWAP, shuffle 0b100100u 0b00000u
    Opcode.DSBH, shuffle 0b100100u 0b00010u
    Opcode.DSHD, shuffle 0b100100u 0b00101u
    Opcode.ALIGN, align 0b100000u 2
    Opcode.DALIGN, align 0b100100u 3
    Opcode.RDHWR, readHardware
    Opcode.ADDI, arithImm 0b001000u
    Opcode.ADDIU, arithImm 0b001001u
    Opcode.SLTI, arithImm 0b001010u
    Opcode.SLTIU, arithImm 0b001011u
    Opcode.DADDI, arithImm 0b011000u
    Opcode.DADDIU, arithImm 0b011001u
    Opcode.AUI, arithImm 0b001111u
    Opcode.ANDI, logicImm 0b001100u
    Opcode.ORI, logicImm 0b001101u
    Opcode.XORI, logicImm 0b001110u
    Opcode.LUI, loadUpper ]

/// Encodes <rs>, <rt>, <place>: a compact branch comparing two registers.
/// The offset is the ordinary sixteen bits; what makes it compact is the
/// absence of a delay slot, which the encoding does not carry.
let private compactPair op ins =
  match ins.Operands with
  | ThreeOperands(Rg rs, Rg rt, Place distance) ->
    immWord op (gpr rs) (gpr rt) (branchOffset distance)
  | _ ->
    wrongOperands ins

/// Encodes <rt>, <place>: a compact branch comparing one register against
/// zero. Which one it is lies in what the rs field holds -- zero, or the same
/// register as rt -- so the rule that picks it apart at decode is inverted.
let private compactZero op sameReg ins =
  match ins.Operands with
  | TwoOperands(Rg rt, Place distance) ->
    let rs = if sameReg then gpr rt else 0u
    immWord op rs (gpr rt) (branchOffset distance)
  | _ ->
    wrongOperands ins

/// Encodes <rs>, <place>: the compact branches whose offset is twenty-one
/// bits, taking the register field a jump would use for its base.
let private compact21 op ins =
  match ins.Operands with
  | TwoOperands(Rg rs, Place distance) ->
    (op <<< 26) ||| (gpr rs <<< 21) ||| branchOffsetOf 21 distance
  | _ ->
    wrongOperands ins

/// Encodes <place>: the unconditional compact branches, whose offset is
/// twenty-six bits and reaches furthest of any branch.
let private compact26 op ins =
  match ins.Operands with
  | OneOperand(Place distance) ->
    (op <<< 26) ||| branchOffsetOf 26 distance
  | _ ->
    wrongOperands ins

/// Encodes <rt>, <offset>: the indexed jumps, whose offset is a number added
/// to a register rather than a distance from here.
let private jumpIndexed op ins =
  match ins.Operands with
  | TwoOperands(Rg rt, Im value) ->
    immWord op 0u (gpr rt) (immediate16 value)
  | _ ->
    wrongOperands ins

/// Encodes <rd>, <rs>, <rt> with a selector in bits 10..6: the multiplies and
/// divides that keep one half of the result in a general register, because
/// Release 6 has no HI and LO to put the other half in.
let private sop func sel ins =
  match ins.Operands with
  | ThreeOperands(Rg rd, Rg rs, Rg rt) ->
    word 0b000000u (gpr rs) (gpr rt) (gpr rd) sel func
  | _ ->
    wrongOperands ins

/// Encodes <rd>, <rs>, <rt>, <sa2>: the scaled address adds.
let private scaledAdd func ins =
  match ins.Operands with
  | FourOperands(Rg rd, Rg rs, Rg rt, Im sa) ->
    word 0b000000u (gpr rs) (gpr rt) (gpr rd) (unsigned 2 sa) func
  | _ ->
    wrongOperands ins

/// Encodes <rd>, <rs>, <rt>: the integer selects, which write zero where the
/// condition fails rather than leaving the destination alone.
let private selectReg func ins =
  match ins.Operands with
  | ThreeOperands(Rg rd, Rg rs, Rg rt) ->
    word 0b000000u (gpr rs) (gpr rt) (gpr rd) 0u func
  | _ ->
    wrongOperands ins

/// Encodes <rs>, <offset>: the PC-relative family, whose selector is a
/// variable-length field starting at bit 20, so the wider selectors are
/// written where the narrower ones leave room.
let private pcRel sel width ins =
  match ins.Operands with
  | TwoOperands(Rg rs, Place distance) ->
    let shift = if width = 18 then 3 else 2
    (0b111011u <<< 26) ||| (gpr rs <<< 21) ||| (sel <<< width)
    ||| pcRelOffset width shift distance
  | TwoOperands(Rg rs, Im value) ->
    (0b111011u <<< 26) ||| (gpr rs <<< 21) ||| (sel <<< width)
    ||| (unsigned width value)
  | _ ->
    wrongOperands ins

/// Encodes <rt>, <rs>, <imm> and <rs>, <imm>: the upper-immediate adds that
/// build a wide constant a half at a time.
let private upperImm op ins =
  match ins.Operands with
  | ThreeOperands(Rg rt, Rg rs, Im value) ->
    immWord op (gpr rs) (gpr rt) (unsigned 16 value)
  | TwoOperands(Rg rs, Im value) ->
    immWord 0b000001u (gpr rs) op (unsigned 16 value)
  | _ ->
    wrongOperands ins

/// Encodes <rt>, <rd>, (<base>): the paired linked load and conditional
/// store, which reach two adjacent words under one watch and so name two
/// registers and no distance. Bit 6 is what tells a paired form from the
/// single one that shares its function field.
let private linkedPair func ins =
  match ins.Operands with
  | ThreeOperands(Rg rt, Rg rd, Mem(baseReg, 0L)) ->
    word 0b011111u (gpr baseReg) (gpr rt) (gpr rd) 0b00001u func
  | _ ->
    wrongOperands ins

/// <summary>
/// Encodes &lt;rt&gt;, &lt;rs&gt;, &lt;rt&gt;: one step of a CRC.
///
/// The running value is named twice because it is an input as well as the
/// destination, so a source naming two different registers there is asking
/// for an instruction that does not exist rather than for one this cannot
/// encode.
/// </summary>
let private crc kind size ins =
  match ins.Operands with
  | ThreeOperands(Rg rt, Rg rs, Rg again) ->
    if gpr again <> gpr rt then
      fail "a CRC leaves its answer in the register it reads it from"
    else
      ()
    word 0b011111u (gpr rs) (gpr rt) 0u ((kind <<< 2) ||| size) 0b001111u
  | _ ->
    wrongOperands ins

/// The Release 6 rows. Release 6 is a different encoding space rather than an
/// extension of the earlier ones, and where a name is shared -- DIV, MOD and
/// the multiplies -- the release is what tells the two apart, because nothing
/// in the source text does.
let internal release6Encoders () =
  [ Opcode.CRC32B, crc 0b000u 0b00u
    Opcode.CRC32H, crc 0b000u 0b01u
    Opcode.CRC32W, crc 0b000u 0b10u
    Opcode.CRC32D, crc 0b000u 0b11u
    Opcode.CRC32CB, crc 0b001u 0b00u
    Opcode.CRC32CH, crc 0b001u 0b01u
    Opcode.CRC32CW, crc 0b001u 0b10u
    Opcode.CRC32CD, crc 0b001u 0b11u
    Opcode.BEQC, compactPair 0b001000u
    Opcode.BNEC, compactPair 0b011000u
    Opcode.BOVC, compactPair 0b001000u
    Opcode.BNVC, compactPair 0b011000u
    Opcode.BGEC, compactPair 0b010110u
    Opcode.BLTC, compactPair 0b010111u
    Opcode.BGEUC, compactPair 0b000110u
    Opcode.BLTUC, compactPair 0b000111u
    Opcode.BLEZC, compactZero 0b010110u false
    Opcode.BGEZC, compactZero 0b010110u true
    Opcode.BGTZC, compactZero 0b010111u false
    Opcode.BLTZC, compactZero 0b010111u true
    Opcode.BLEZALC, compactZero 0b000110u false
    Opcode.BGEZALC, compactZero 0b000110u true
    Opcode.BGTZALC, compactZero 0b000111u false
    Opcode.BLTZALC, compactZero 0b000111u true
    Opcode.BEQZALC, compactZero 0b001000u false
    Opcode.BNEZALC, compactZero 0b011000u false
    Opcode.BEQZC, compact21 0b110110u
    Opcode.BNEZC, compact21 0b111110u
    Opcode.BC, compact26 0b110010u
    Opcode.BALC, compact26 0b111010u
    Opcode.JIC, jumpIndexed 0b110110u
    Opcode.JIALC, jumpIndexed 0b111110u
    Opcode.MUL, sop 0b011000u 0b00010u
    Opcode.MUH, sop 0b011000u 0b00011u
    Opcode.MULU, sop 0b011001u 0b00010u
    Opcode.MUHU, sop 0b011001u 0b00011u
    Opcode.DIV, sop 0b011010u 0b00010u
    Opcode.MOD, sop 0b011010u 0b00011u
    Opcode.DIVU, sop 0b011011u 0b00010u
    Opcode.MODU, sop 0b011011u 0b00011u
    Opcode.DMUL, sop 0b011100u 0b00010u
    Opcode.DMUH, sop 0b011100u 0b00011u
    Opcode.DMULU, sop 0b011101u 0b00010u
    Opcode.DMUHU, sop 0b011101u 0b00011u
    Opcode.DDIV, sop 0b011110u 0b00010u
    Opcode.DMOD, sop 0b011110u 0b00011u
    Opcode.DDIVU, sop 0b011111u 0b00010u
    Opcode.DMODU, sop 0b011111u 0b00011u
    Opcode.LSA, scaledAdd 0b000101u
    Opcode.DLSA, scaledAdd 0b010101u
    Opcode.SELEQZ, selectReg 0b110101u
    Opcode.SELNEZ, selectReg 0b110111u
    Opcode.ADDIUPC, pcRel 0b00u 19
    Opcode.LWPC, pcRel 0b01u 19
    Opcode.LWUPC, pcRel 0b10u 19
    Opcode.LDPC, pcRel 0b110u 18
    Opcode.AUIPC, pcRel 0b11110u 16
    Opcode.ALUIPC, pcRel 0b11111u 16
    Opcode.DAUI, upperImm 0b011101u
    Opcode.DAHI, upperImm 0b00110u
    Opcode.DATI, upperImm 0b11110u
    Opcode.LLWP, linkedPair 0b110110u
    Opcode.LLDP, linkedPair 0b110111u
    Opcode.SCWP, linkedPair 0b100110u
    Opcode.SCDP, linkedPair 0b100111u
    Opcode.LLWPE, linkedPair 0b101110u
    Opcode.SCWPE, linkedPair 0b011110u ]

(* The privileged instructions. The system control coprocessor has a major
   opcode of its own; the loads and stores that name the other address space,
   and the two global invalidates, sit in SPECIAL3 alongside the bit-field
   instructions. *)
/// The COP0 major opcode, which every instruction below the EVA ones is in.
let [<Literal>] private COP0 = 0b010000u

/// The rs field a COP0 word has where it is one of the instructions the
/// manual groups under CO: the TLB family, the exception returns and WAIT.
/// Only bit 25 of it means anything, and it means "this is one of those".
let [<Literal>] private CO = 0b10000u

/// <summary>
/// Encodes &lt;rt&gt;, &lt;rd&gt;, &lt;sel&gt;: the moves between a general
/// register and a CP0 one.
///
/// The CP0 register is written as the (rd, sel) PAIR that names it rather
/// than as a register, because what it names is not a general register; sel
/// is at the very bottom of the word, where the other instructions of this
/// opcode keep a function field.
/// </summary>
let private moveCP0 rs ins =
  match ins.Operands with
  | ThreeOperands(Rg rt, Im rd, Im sel) ->
    word COP0 rs (gpr rt) (unsigned 5 rd) 0u (unsigned 3 sel)
  | _ ->
    wrongOperands ins

/// Encodes <rd>, <rt>: the moves between the current general registers and
/// the previous shadow set.
let private movePrevGPR rs ins =
  match ins.Operands with
  | TwoOperands(Rg rd, Rg rt) ->
    word COP0 rs (gpr rt) (gpr rd) 0u 0u
  | _ ->
    wrongOperands ins

/// <summary>
/// Encodes &lt;rt&gt;: the four instructions that turn something off or on
/// and hand back what it held.
///
/// One encoding covers all four. Which register it changes is written in the
/// field that holds rd elsewhere, together with the low three bits; bit 5
/// says whether to set or to clear.
/// </summary>
let private enableBit rd low sc ins =
  match ins.Operands with
  | OneOperand(Rg rt) ->
    word COP0 0b01011u (gpr rt) rd 0u ((sc <<< 5) ||| low)
  | _ ->
    wrongOperands ins

/// Encodes the instructions of the CO row, which take no operand: the TLB
/// family, the three exception returns and WAIT. ERETNC is ERET with bit 6
/// set, which is what `sa` holds here.
let private coRow sa func ins =
  match ins.Operands with
  | NoOperand ->
    word COP0 CO 0u 0u sa func
  | _ ->
    wrongOperands ins

/// <summary>
/// Encodes &lt;rt&gt;, &lt;offset&gt;(&lt;base&gt;): the EVA loads and
/// stores, which reach the other address space.
///
/// Their offset is nine bits where an ordinary load's is sixteen, and it sits
/// above the function field rather than filling the lower half of the word.
/// </summary>
let private special3Mem func ins =
  match ins.Operands with
  | TwoOperands(Rg rt, Mem(baseReg, offset)) ->
    (0b011111u <<< 26) ||| (gpr baseReg <<< 21) ||| (gpr rt <<< 16)
    ||| (signed 9 offset <<< 7) ||| func
  | _ ->
    wrongOperands ins

/// The same, for the ones that say what to do with a place where the others
/// name a register.
let private special3Hint func ins =
  match ins.Operands with
  | TwoOperands(Im hint, Mem(baseReg, offset)) ->
    (0b011111u <<< 26) ||| (gpr baseReg <<< 21) ||| (unsigned 5 hint <<< 16)
    ||| (signed 9 offset <<< 7) ||| func
  | _ ->
    wrongOperands ins

/// Encodes <hint>, <offset>(<base>): the pre-Release 6 cache operation, whose
/// offset is a whole sixteen bits because it has a major opcode to itself.
let private cacheOff16 ins =
  match ins.Operands with
  | TwoOperands(Im hint, Mem(baseReg, offset)) ->
    immWord 0b101111u (gpr baseReg) (unsigned 5 hint) (signed 16 offset)
  | _ ->
    wrongOperands ins

/// Encodes <rs> and <rs>, <type>: the two global invalidates, which are told
/// apart by the two bits above the function field.
let private globalInvalidate kind ins =
  match ins.Operands with
  | OneOperand(Rg rs) ->
    word 0b011111u (gpr rs) 0u 0u 0u ((kind <<< 6) ||| 0b111101u)
  | TwoOperands(Rg rs, Im ty) ->
    (0b011111u <<< 26) ||| (gpr rs <<< 21) ||| (unsigned 2 ty <<< 8)
    ||| (kind <<< 6) ||| 0b111101u
  | _ ->
    wrongOperands ins

/// The rows for everything the system control coprocessor holds, plus the
/// loads and stores that name the other address space.
let internal privilegedEncoders () =
  [ Opcode.MFC0, moveCP0 0b00000u
    Opcode.DMFC0, moveCP0 0b00001u
    Opcode.MFHC0, moveCP0 0b00010u
    Opcode.MTC0, moveCP0 0b00100u
    Opcode.DMTC0, moveCP0 0b00101u
    Opcode.MTHC0, moveCP0 0b00110u
    Opcode.RDPGPR, movePrevGPR 0b01010u
    Opcode.WRPGPR, movePrevGPR 0b01110u
    Opcode.DI, enableBit 0b01100u 0b000u 0u
    Opcode.EI, enableBit 0b01100u 0b000u 1u
    Opcode.EVP, enableBit 0b00000u 0b100u 0u
    Opcode.DVP, enableBit 0b00000u 0b100u 1u
    Opcode.TLBR, coRow 0u 0b000001u
    Opcode.TLBWI, coRow 0u 0b000010u
    Opcode.TLBINV, coRow 0u 0b000011u
    Opcode.TLBINVF, coRow 0u 0b000100u
    Opcode.TLBWR, coRow 0u 0b000110u
    Opcode.TLBP, coRow 0u 0b001000u
    Opcode.ERET, coRow 0u 0b011000u
    Opcode.ERETNC, coRow 0b00001u 0b011000u
    Opcode.DERET, coRow 0u 0b011111u
    Opcode.WAIT, coRow 0u 0b100000u
    Opcode.CACHE, cacheOff16
    Opcode.LWLE, special3Mem 0b011001u
    Opcode.LWRE, special3Mem 0b011010u
    Opcode.CACHEE, special3Hint 0b011011u
    Opcode.SBE, special3Mem 0b011100u
    Opcode.SHE, special3Mem 0b011101u
    Opcode.SCE, special3Mem 0b011110u
    Opcode.SWE, special3Mem 0b011111u
    Opcode.SWLE, special3Mem 0b100001u
    Opcode.SWRE, special3Mem 0b100010u
    Opcode.PREFE, special3Hint 0b100011u
    Opcode.LBUE, special3Mem 0b101000u
    Opcode.LHUE, special3Mem 0b101001u
    Opcode.LBE, special3Mem 0b101100u
    Opcode.LHE, special3Mem 0b101101u
    Opcode.LLE, special3Mem 0b101110u
    Opcode.LWE, special3Mem 0b101111u ]

/// The rows Release 6 changes: it moved the cache operation into SPECIAL3,
/// where the offset is nine bits, and added the global invalidates and the
/// paired forms of the EVA load-linked pair.
let internal privilegedR6Encoders () =
  [ Opcode.CACHE, special3Hint 0b100101u
    Opcode.GINVI, globalInvalidate 0b00u
    Opcode.GINVT, globalInvalidate 0b10u ]

(* The branches and the jumps. A branch holds how far the place it names is
   from the instruction after it; a jump holds one word of the region it sits
   in, which is as far as it reaches. *)
/// Encodes <place>: the branches that name a place and nothing else.
let private branchAlways op rs rt ins =
  match ins.Operands with
  | OneOperand(Place distance) -> immWord op rs rt (branchOffset distance)
  | _ -> wrongOperands ins

/// Encodes <rs>, <rt>, <place>: the branches that compare two registers.
let private branchOnPair op ins =
  match ins.Operands with
  | ThreeOperands(Rg rs, Rg rt, Place distance) ->
    immWord op (gpr rs) (gpr rt) (branchOffset distance)
  | _ ->
    wrongOperands ins

/// Encodes <rs>, <place>: a branch that compares one register against zero.
/// Which one it is lies partly in the opcode and partly in the field a branch
/// on two registers keeps the other of them in.
let private branchOnZero op rt ins =
  match ins.Operands with
  | TwoOperands(Rg rs, Place distance) ->
    immWord op (gpr rs) rt (branchOffset distance)
  | _ ->
    wrongOperands ins

/// Encodes <target>: a jump to a place in the region it sits in.
let private jump op ins =
  match ins.Operands with
  | OneOperand(Im target) -> immWord op 0u 0u (jumpTarget target)
  | _ -> wrongOperands ins

/// Encodes <rs> and <rd>, <rs>: a jump that keeps where it came from, which
/// names the register it keeps it in only where that is not the usual one.
let private jumpAndLink hint ins =
  match ins.Operands with
  | OneOperand(Rg rs) -> word 0u (gpr rs) 0u 31u hint 0b001001u
  | TwoOperands(Rg rd, Rg rs) -> word 0u (gpr rs) 0u (gpr rd) hint 0b001001u
  | _ -> wrongOperands ins

/// Encodes <rs>, <imm>: the trap that compares a register against a written
/// number.
/// Encodes <code>: SDBBP, whose operand fills every bit above its function
/// field for a debug handler to read out of the word.
let private debugBreak op func ins =
  match ins.Operands with
  | OneOperand(Im code) ->
    (op <<< 26) ||| (unsigned 20 code <<< 6) ||| func
  | _ ->
    wrongOperands ins

/// Encodes <code>: SIGRIE, whose operand is the lower half of the word.
let private reservedSignal ins =
  match ins.Operands with
  | OneOperand(Im code) ->
    immWord 0b000001u 0u 0b10111u (unsigned 16 code)
  | _ ->
    wrongOperands ins

let private trapImm rt ins =
  match ins.Operands with
  | TwoOperands(Rg rs, Im value) ->
    immWord 0b000001u (gpr rs) rt (immediate16 value)
  | _ ->
    wrongOperands ins

let branchEncoders () =
  [ Opcode.B, branchAlways 0b000100u 0u 0u
    Opcode.BAL, branchAlways 0b000001u 0u 0b10001u
    (* NAL is the same shape as BAL at the other condition: REGIMM, rs = 0,
       and the rt field naming BLTZAL. It takes an offset and no register,
       because the register the condition would read is the one that is
       always zero. *)
    Opcode.NAL, branchAlways 0b000001u 0u 0b10000u
    Opcode.BEQ, branchOnPair 0b000100u
    Opcode.BNE, branchOnPair 0b000101u
    Opcode.BEQL, branchOnPair 0b010100u
    Opcode.BLEZL, branchOnZero 0b010110u 0b00000u
    Opcode.BGTZL, branchOnZero 0b010111u 0b00000u
    Opcode.BLTZL, branchOnZero 0b000001u 0b00010u
    Opcode.BGEZL, branchOnZero 0b000001u 0b00011u
    Opcode.BLTZALL, branchOnZero 0b000001u 0b10010u
    Opcode.BGEZALL, branchOnZero 0b000001u 0b10011u
    Opcode.BNEL, branchOnPair 0b010101u
    Opcode.BLTZ, branchOnZero 0b000001u 0b00000u
    Opcode.BGEZ, branchOnZero 0b000001u 0b00001u
    Opcode.BLTZAL, branchOnZero 0b000001u 0b10000u
    Opcode.BGEZAL, branchOnZero 0b000001u 0b10001u
    Opcode.BLEZ, branchOnZero 0b000110u 0b00000u
    Opcode.BGTZ, branchOnZero 0b000111u 0b00000u
    Opcode.J, jump 0b000010u
    Opcode.JAL, jump 0b000011u
    Opcode.JALX, jump 0b011101u
    Opcode.JR, oneReg 0b00000u 0b001000u
    Opcode.JRHB, oneReg 0b10000u 0b001000u
    Opcode.JALR, jumpAndLink 0b00000u
    Opcode.JALRHB, jumpAndLink 0b10000u
    Opcode.SYSCALL, noOperand 0b00000u 0b001100u
    Opcode.BREAK, noOperand 0b00000u 0b001101u
    Opcode.TGE, twoReg 0b110000u
    Opcode.TGEU, twoReg 0b110001u
    Opcode.TLT, twoReg 0b110010u
    Opcode.TLTU, twoReg 0b110011u
    Opcode.TEQ, twoReg 0b110100u
    Opcode.TNE, twoReg 0b110110u
    Opcode.TGEI, trapImm 0b01000u
    Opcode.TGEIU, trapImm 0b01001u
    Opcode.TLTI, trapImm 0b01010u
    Opcode.TLTIU, trapImm 0b01011u
    Opcode.TEQI, trapImm 0b01100u
    Opcode.TNEI, trapImm 0b01110u
    (* SDBBP's code fills every bit above its function field; SIGRIE's is the
       lower half of the word, the way a written number usually is. *)
    Opcode.SDBBP, debugBreak 0b011100u 0b111111u
    Opcode.SIGRIE, reservedSignal ]

(* The loads and the stores. Every one of them reads memory at a distance from
   a register, and what says how wide the access is is the instruction rather
   than anything the source writes. *)
/// Encodes <rt>, <offset>(<base>): the loads and the stores of a general
/// register.
let private memory op ins =
  match ins.Operands with
  | TwoOperands(Rg rt, Mem(baseReg, offset)) ->
    immWord op (gpr baseReg) (gpr rt) (signed 16 offset)
  | _ ->
    wrongOperands ins

/// Encodes <ft>, <offset>(<base>): the loads and the stores of a floating-point
/// register, which name one where the others name a general register.
let private memoryFP op ins =
  match ins.Operands with
  | TwoOperands(Rg ft, Mem(baseReg, offset)) ->
    immWord op (gpr baseReg) (fpr ft) (signed 16 offset)
  | _ ->
    wrongOperands ins

/// Encodes <hint>, <offset>(<base>): the word that a place is about to be read
/// or written, which says what to do with it where the others name a register.
let private prefetch ins =
  match ins.Operands with
  | TwoOperands(Im hint, Mem(baseReg, offset)) ->
    immWord 0b110011u (gpr baseReg) (unsigned 5 hint) (signed 16 offset)
  | _ ->
    wrongOperands ins

let loadStoreEncoders () =
  [ Opcode.LB, memory 0b100000u
    Opcode.LH, memory 0b100001u
    Opcode.LWL, memory 0b100010u
    Opcode.LW, memory 0b100011u
    Opcode.LBU, memory 0b100100u
    Opcode.LHU, memory 0b100101u
    Opcode.LWR, memory 0b100110u
    Opcode.LWU, memory 0b100111u
    Opcode.SB, memory 0b101000u
    Opcode.SH, memory 0b101001u
    Opcode.SWL, memory 0b101010u
    Opcode.SW, memory 0b101011u
    Opcode.SDL, memory 0b101100u
    Opcode.SDR, memory 0b101101u
    Opcode.SWR, memory 0b101110u
    Opcode.LDL, memory 0b011010u
    Opcode.LDR, memory 0b011011u
    Opcode.LD, memory 0b110111u
    Opcode.SD, memory 0b111111u
    Opcode.LL, memory 0b110000u
    Opcode.LLD, memory 0b110100u
    Opcode.SC, memory 0b111000u
    Opcode.SCD, memory 0b111100u
    Opcode.LWC1, memoryFP 0b110001u
    Opcode.LDC1, memoryFP 0b110101u
    Opcode.SWC1, memoryFP 0b111001u
    Opcode.SDC1, memoryFP 0b111101u
    Opcode.PREF, prefetch ]

(* Coprocessor 2, whose registers, control words and conditions are the
   implementation's: each is written as the number the word holds. *)
/// The COP2 major opcode.
let [<Literal>] private COP2 = 0b010010u

/// Encodes <rt>, <impl>: the moves between a general register and
/// coprocessor 2, whose sixteen-bit Impl field names the other end.
let private moveCop2 rs ins =
  match ins.Operands with
  | TwoOperands(Rg rt, Im impl) -> immWord COP2 rs (gpr rt) (unsigned 16 impl)
  | _ -> wrongOperands ins

/// Encodes <place> and <cc>, <place>: the branches on a condition code of
/// coprocessor 2, which name the code only where it is not the first.
let private branchOnCop2 tf ins =
  match ins.Operands with
  | OneOperand(Place distance) ->
    immWord COP2 0b01000u tf (branchOffset distance)
  | TwoOperands(Im cc, Place distance) ->
    let rt = (unsigned 3 cc <<< 2) ||| tf
    immWord COP2 0b01000u rt (branchOffset distance)
  | _ ->
    wrongOperands ins

/// Encodes <ct>, <place>: Release 6's branches on a condition register of
/// coprocessor 2.
let private branchOnCop2Reg rs ins =
  match ins.Operands with
  | TwoOperands(Im ct, Place distance) ->
    immWord COP2 rs (unsigned 5 ct) (branchOffset distance)
  | _ ->
    wrongOperands ins

/// Encodes <cofun>: the operation coprocessor 2 is handed whole.
let private cop2Operation ins =
  match ins.Operands with
  | OneOperand(Im cofun) -> (COP2 <<< 26) ||| (1u <<< 25) ||| unsigned 25 cofun
  | _ -> wrongOperands ins

/// Encodes <rt>, <offset>(<base>): the loads and stores of a coprocessor 2
/// register before Release 6, each with a major opcode of its own.
let private memoryCop2 op ins =
  match ins.Operands with
  | TwoOperands(Im rt, Mem(baseReg, offset)) ->
    immWord op (gpr baseReg) (unsigned 5 rt) (signed 16 offset)
  | _ ->
    wrongOperands ins

/// The same at Release 6, which moved them into COP2 with the base in bits
/// 15..11 and an eleven-bit offset below it.
let private memoryCop2R6 rs ins =
  match ins.Operands with
  | TwoOperands(Im rt, Mem(baseReg, offset)) ->
    (COP2 <<< 26) ||| (rs <<< 21) ||| (unsigned 5 rt <<< 16)
    ||| (gpr baseReg <<< 11) ||| signed 11 offset
  | _ ->
    wrongOperands ins

/// The coprocessor 2 rows.
let cop2Encoders () =
  [ Opcode.MFC2, moveCop2 0b00000u
    Opcode.DMFC2, moveCop2 0b00001u
    Opcode.CFC2, moveCop2 0b00010u
    Opcode.MFHC2, moveCop2 0b00011u
    Opcode.MTC2, moveCop2 0b00100u
    Opcode.DMTC2, moveCop2 0b00101u
    Opcode.CTC2, moveCop2 0b00110u
    Opcode.MTHC2, moveCop2 0b00111u
    Opcode.BC2F, branchOnCop2 0u
    Opcode.BC2T, branchOnCop2 1u
    Opcode.BC2FL, branchOnCop2 2u
    Opcode.BC2TL, branchOnCop2 3u
    Opcode.COP2, cop2Operation
    Opcode.LWC2, memoryCop2 0b110010u
    Opcode.SWC2, memoryCop2 0b111010u
    Opcode.LDC2, memoryCop2 0b110110u
    Opcode.SDC2, memoryCop2 0b111110u ]

/// The coprocessor 2 rows Release 6 changes or adds.
let internal cop2R6Encoders () =
  [ Opcode.BC2EQZ, branchOnCop2Reg 0b01001u
    Opcode.BC2NEZ, branchOnCop2Reg 0b01101u
    Opcode.LWC2, memoryCop2R6 0b01010u
    Opcode.SWC2, memoryCop2R6 0b01011u
    Opcode.LDC2, memoryCop2R6 0b01110u
    Opcode.SDC2, memoryCop2R6 0b01111u ]

/// Encodes <rd>, <rs>: the Release 6 count-leading instructions, which keep a
/// one in the field a shift keeps its amount in.
let private countLeadingR6 func ins =
  match ins.Operands with
  | TwoOperands(Rg rd, Rg rs) -> word 0u (gpr rs) 0u (gpr rd) 1u func
  | _ -> wrongOperands ins

/// The rows Release 6 moved to another encoding, with the name and what the
/// source writes kept: the count-leading instructions and SDBBP went from
/// SPECIAL2 to SPECIAL, and the load-linked and store-conditional
/// instructions and PREF went into SPECIAL3 with a nine-bit offset. The
/// earlier encodings are Reserved Instructions there.
let internal movedR6Encoders () =
  [ Opcode.CLZ, countLeadingR6 0b010000u
    Opcode.CLO, countLeadingR6 0b010001u
    Opcode.DCLZ, countLeadingR6 0b010010u
    Opcode.DCLO, countLeadingR6 0b010011u
    Opcode.SDBBP, debugBreak 0u 0b001110u
    Opcode.LL, special3Mem 0b110110u
    Opcode.SC, special3Mem 0b100110u
    Opcode.LLD, special3Mem 0b110111u
    Opcode.SCD, special3Mem 0b100111u
    Opcode.PREF, special3Hint 0b110101u ]
