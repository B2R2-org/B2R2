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

module internal B2R2.FrontEnd.Intel.MMXLifter

open B2R2
open B2R2.BinIR.LowUIR
open B2R2.BinIR.LowUIR.AST.InfixOp
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.BinLifter.LiftingUtils
open B2R2.FrontEnd.Intel
open B2R2.FrontEnd.Intel.LiftingUtils

let private movdRegToReg ins bld r1 r2 =
  let tmp = tmpVar bld 32<rt>
  match RegisterHelper.getKind r1, RegisterHelper.getKind r2 with
  | RegisterHelper.Kind.XMM, _ ->
    append bld {
      direct (pseudoRegVar bld r1 1) := AST.zext 64<rt> (regVar bld r2)
      direct (pseudoRegVar bld r1 2) := AST.num0 64<rt>
    }
  | _, RegisterHelper.Kind.XMM ->
    append bld {
      direct tmp := AST.xtlo 32<rt> (pseudoRegVar bld r2 1)
      sized 32<rt> (regVar bld r1) := tmp
    }
  | RegisterHelper.Kind.MMX, _ ->
    append bld {
      direct (regVar bld r1) := AST.zext 64<rt> (regVar bld r2)
    }
    fillOnesToMMXHigh16 bld ins
  | _, RegisterHelper.Kind.MMX ->
    append bld {
      direct tmp := AST.xtlo 32<rt> (regVar bld r2)
      sized 32<rt> (regVar bld r1) := tmp
    }
  | _, _ ->
    Terminator.impossible ()

let private movdRegToMem bld dst r =
  match RegisterHelper.getKind r with
  | RegisterHelper.Kind.XMM ->
    append bld {
      direct dst := AST.xtlo 32<rt> (pseudoRegVar bld r 1)
    }
  | RegisterHelper.Kind.MMX ->
    append bld {
      direct dst := AST.xtlo 32<rt> (regVar bld r)
    }
  | _ ->
    Terminator.impossible ()

let private movdMemToReg ins bld src r =
  match RegisterHelper.getKind r with
  | RegisterHelper.Kind.XMM ->
    append bld {
      direct (pseudoRegVar bld r 1) := AST.zext 64<rt> src
      direct (pseudoRegVar bld r 2) := AST.num0 64<rt>
    }
  | RegisterHelper.Kind.MMX ->
    append bld {
      direct (regVar bld r) := AST.zext 64<rt> src
    }
    fillOnesToMMXHigh16 bld ins
  | _ ->
    Terminator.impossible ()

let movd (ins: Instruction) bld =
  lift bld ins {
    let struct (dst, src) = getTwoOprs ins
    match dst, src with
    | OprReg r1, OprReg r2 ->
      movdRegToReg ins bld r1 r2
    | OprMem _, OprReg r ->
      let dst = transOpr ins bld false dst
      movdRegToMem bld dst r
    | OprReg r, OprMem _ ->
      let src = transOpr ins bld false src
      movdMemToReg ins bld src r
    | _, _ ->
      raise InvalidOperandException
  }

let private movqRegToReg ins bld r1 r2 =
  match RegisterHelper.getKind r1, RegisterHelper.getKind r2 with
  | RegisterHelper.Kind.XMM, RegisterHelper.Kind.XMM ->
    append bld {
      direct (pseudoRegVar bld r1 1) := pseudoRegVar bld r2 1
      direct (pseudoRegVar bld r1 2) := AST.num0 64<rt>
    }
  | RegisterHelper.Kind.XMM, _ ->
    append bld {
      direct (pseudoRegVar bld r1 1) := regVar bld r2
      direct (pseudoRegVar bld r1 2) := AST.num0 64<rt>
    }
  | RegisterHelper.Kind.GP, RegisterHelper.Kind.XMM ->
    append bld {
      direct (regVar bld r1) := pseudoRegVar bld r2 1
    }
  | RegisterHelper.Kind.MMX, RegisterHelper.Kind.MMX
  | RegisterHelper.Kind.MMX, RegisterHelper.Kind.GP ->
    append bld {
      direct (regVar bld r1) := regVar bld r2
    }
    fillOnesToMMXHigh16 bld ins
  | RegisterHelper.Kind.GP, RegisterHelper.Kind.MMX ->
    append bld {
      direct (regVar bld r1) := regVar bld r2
    }
  | _ ->
    raise InvalidOperandException

let private movqRegToMem bld dst r =
  match RegisterHelper.getKind r with
  | RegisterHelper.Kind.XMM -> append bld { direct dst := pseudoRegVar bld r 1 }
  | RegisterHelper.Kind.MMX -> append bld { direct dst := regVar bld r }
  | _ -> raise InvalidOperandException

let private movqMemToReg ins bld src r =
  match RegisterHelper.getKind r with
  | RegisterHelper.Kind.XMM ->
    append bld {
      direct (pseudoRegVar bld r 1) := src
      direct (pseudoRegVar bld r 2) := AST.num0 64<rt>
    }
  | RegisterHelper.Kind.MMX ->
    append bld {
      direct (regVar bld r) := src
    }
    fillOnesToMMXHigh16 bld ins
  | _ ->
    raise InvalidOperandException

let movq (ins: Instruction) bld =
  lift bld ins {
    let struct (dst, src) = getTwoOprs ins
    match dst, src with
    | OprReg r1, OprReg r2 ->
      movqRegToReg ins bld r1 r2
    | OprMem _, OprReg r ->
      let dst = transOpr ins bld false dst
      movqRegToMem bld dst r
    | OprReg r, OprMem _ ->
      let src = transOpr ins bld false src
      movqMemToReg ins bld src r
    | _, _ ->
      raise InvalidOperandException
  }

let private saturateSignedDwordToSignedWord expr =
  let checkMin = AST.slt expr (numI32 -32768 32<rt>)
  let checkMax = AST.sgt expr (numI32 32767 32<rt>)
  let minNum = numI32 -32768 16<rt>
  let maxNum = numI32 32767 16<rt>
  AST.ite checkMin minNum (AST.ite checkMax maxNum (AST.xtlo 16<rt> expr))

let private saturateSignedWordToSignedByte expr =
  let checkMin = AST.slt expr (numI32 -128 16<rt>)
  let checkMax = AST.sgt expr (numI32 127 16<rt>)
  let minNum = numI32 -128 8<rt>
  let maxNum = numI32 127 8<rt>
  AST.ite checkMin minNum (AST.ite checkMax maxNum (AST.xtlo 8<rt> expr))

let private saturateSignedWordToUnsignedByte expr =
  let checkMin = AST.slt expr (numI32 0 16<rt>)
  let checkMax = AST.sgt expr (numI32 255 16<rt>)
  let minNum = numU32 0u 8<rt>
  let maxNum = numU32 0xffu 8<rt>
  AST.ite checkMin minNum (AST.ite checkMax maxNum (AST.xtlo 8<rt> expr))

let private saturateToSignedByte expr =
  let checkMin = AST.slt expr (numI32 0xff80 16<rt>)
  let checkMax = AST.sgt expr (numI32 0x7f 16<rt>)
  let minNum = numI32 0x80 8<rt>
  let maxNum = numI32 0x7f 8<rt>
  AST.ite checkMin minNum (AST.ite checkMax maxNum (AST.xtlo 8<rt> expr))

let private saturateToSignedWord expr =
  let checkMin = AST.slt expr (numI32 0xffff8000 32<rt>)
  let checkMax = AST.sgt expr (numI32 0x7fff 32<rt>)
  let minNum = numI32 0x8000 16<rt>
  let maxNum = numI32 0x7fff 16<rt>
  AST.ite checkMin minNum (AST.ite checkMax maxNum (AST.xtlo 16<rt> expr))

let private saturateToUnsignedByte expr =
  let checkMin = AST.slt expr (numI32 0 16<rt>)
  let checkMax = AST.sgt expr (numI32 0xff 16<rt>)
  let minNum = numU32 0u 8<rt>
  let maxNum = numU32 0xffu 8<rt>
  AST.ite checkMin minNum (AST.ite checkMax maxNum (AST.xtlo 8<rt> expr))

let private saturateToUnsignedWord expr =
  let checkMin = AST.slt expr (numI32 0 32<rt>)
  let checkMax = AST.sgt expr (numI32 0xffff 32<rt>)
  let minNum = numU32 0u 16<rt>
  let maxNum = numU32 0xffffu 16<rt>
  AST.ite checkMin minNum (AST.ite checkMax maxNum (AST.xtlo 16<rt> expr))

let private r128to256 = function
  | OprReg R.XMM0 -> R.YMM0
  | OprReg R.XMM1 -> R.YMM1
  | OprReg R.XMM2 -> R.YMM2
  | OprReg R.XMM3 -> R.YMM3
  | OprReg R.XMM4 -> R.YMM4
  | OprReg R.XMM5 -> R.YMM5
  | OprReg R.XMM6 -> R.YMM6
  | OprReg R.XMM7 -> R.YMM7
  | OprReg R.XMM8 -> R.YMM8
  | OprReg R.XMM9 -> R.YMM9
  | OprReg R.XMM10 -> R.YMM10
  | OprReg R.XMM11 -> R.YMM11
  | OprReg R.XMM12 -> R.YMM12
  | OprReg R.XMM13 -> R.YMM13
  | OprReg R.XMM14 -> R.YMM14
  | OprReg R.XMM15 -> R.YMM15
  | OprReg R.XMM16 -> R.YMM16
  | OprReg R.XMM17 -> R.YMM17
  | OprReg R.XMM18 -> R.YMM18
  | OprReg R.XMM19 -> R.YMM19
  | OprReg R.XMM20 -> R.YMM20
  | OprReg R.XMM21 -> R.YMM21
  | OprReg R.XMM22 -> R.YMM22
  | OprReg R.XMM23 -> R.YMM23
  | OprReg R.XMM24 -> R.YMM24
  | OprReg R.XMM25 -> R.YMM25
  | OprReg R.XMM26 -> R.YMM26
  | OprReg R.XMM27 -> R.YMM27
  | OprReg R.XMM28 -> R.YMM28
  | OprReg R.XMM29 -> R.YMM29
  | OprReg R.XMM30 -> R.YMM30
  | OprReg R.XMM31 -> R.YMM31
  | _ -> raise InvalidOperandException

let private r128to512 = function
  | OprReg R.XMM0 -> R.ZMM0
  | OprReg R.XMM1 -> R.ZMM1
  | OprReg R.XMM2 -> R.ZMM2
  | OprReg R.XMM3 -> R.ZMM3
  | OprReg R.XMM4 -> R.ZMM4
  | OprReg R.XMM5 -> R.ZMM5
  | OprReg R.XMM6 -> R.ZMM6
  | OprReg R.XMM7 -> R.ZMM7
  | OprReg R.XMM8 -> R.ZMM8
  | OprReg R.XMM9 -> R.ZMM9
  | OprReg R.XMM10 -> R.ZMM10
  | OprReg R.XMM11 -> R.ZMM11
  | OprReg R.XMM12 -> R.ZMM12
  | OprReg R.XMM13 -> R.ZMM13
  | OprReg R.XMM14 -> R.ZMM14
  | OprReg R.XMM15 -> R.ZMM15
  | OprReg R.XMM16 -> R.ZMM16
  | OprReg R.XMM17 -> R.ZMM17
  | OprReg R.XMM18 -> R.ZMM18
  | OprReg R.XMM19 -> R.ZMM19
  | OprReg R.XMM20 -> R.ZMM20
  | OprReg R.XMM21 -> R.ZMM21
  | OprReg R.XMM22 -> R.ZMM22
  | OprReg R.XMM23 -> R.ZMM23
  | OprReg R.XMM24 -> R.ZMM24
  | OprReg R.XMM25 -> R.ZMM25
  | OprReg R.XMM26 -> R.ZMM26
  | OprReg R.XMM27 -> R.ZMM27
  | OprReg R.XMM28 -> R.ZMM28
  | OprReg R.XMM29 -> R.ZMM29
  | OprReg R.XMM30 -> R.ZMM30
  | OprReg R.XMM31 -> R.ZMM31
  | _ -> raise InvalidOperandException

let private r256to512 = function
  | OprReg R.YMM0 -> R.ZMM0
  | OprReg R.YMM1 -> R.ZMM1
  | OprReg R.YMM2 -> R.ZMM2
  | OprReg R.YMM3 -> R.ZMM3
  | OprReg R.YMM4 -> R.ZMM4
  | OprReg R.YMM5 -> R.ZMM5
  | OprReg R.YMM6 -> R.ZMM6
  | OprReg R.YMM7 -> R.ZMM7
  | OprReg R.YMM8 -> R.ZMM8
  | OprReg R.YMM9 -> R.ZMM9
  | OprReg R.YMM10 -> R.ZMM10
  | OprReg R.YMM11 -> R.ZMM11
  | OprReg R.YMM12 -> R.ZMM12
  | OprReg R.YMM13 -> R.ZMM13
  | OprReg R.YMM14 -> R.ZMM14
  | OprReg R.YMM15 -> R.ZMM15
  | OprReg R.YMM16 -> R.ZMM16
  | OprReg R.YMM17 -> R.ZMM17
  | OprReg R.YMM18 -> R.ZMM18
  | OprReg R.YMM19 -> R.ZMM19
  | OprReg R.YMM20 -> R.ZMM20
  | OprReg R.YMM21 -> R.ZMM21
  | OprReg R.YMM22 -> R.ZMM22
  | OprReg R.YMM23 -> R.ZMM23
  | OprReg R.YMM24 -> R.ZMM24
  | OprReg R.YMM25 -> R.ZMM25
  | OprReg R.YMM26 -> R.ZMM26
  | OprReg R.YMM27 -> R.ZMM27
  | OprReg R.YMM28 -> R.ZMM28
  | OprReg R.YMM29 -> R.ZMM29
  | OprReg R.YMM30 -> R.ZMM30
  | OprReg R.YMM31 -> R.ZMM31
  | _ -> raise InvalidOperandException

let fillZeroHigh128 bld dst =
  append bld {
    let dst = r128to256 dst
    let dstC, dstD = pseudoRegVar bld dst 3, pseudoRegVar bld dst 4
    let n0 = AST.num0 64<rt>
    direct dstC := n0
    direct dstD := n0
  }

let fillZeroHigh256 bld dst =
  append bld {
    let dst = r256to512 dst
    let dstE, dstF, dstG, dstH =
      let pseudoRegVar = pseudoRegVar bld dst
      pseudoRegVar 3, pseudoRegVar 4, pseudoRegVar 5, pseudoRegVar 6
    let n0 = AST.num0 64<rt>
    direct dstE := n0
    direct dstF := n0
    direct dstG := n0
    direct dstH := n0
  }

let fillZeroFromVLToMaxVL bld dst vl maxVl =
  let n0 = AST.num0 64<rt>
  match dst with
  | OprReg _ ->
    match maxVl, vl with
    | 512, 128<rt> ->
      let dst = r128to512 dst
      let dstC, dstD, dstE, dstF, dstG, dstH =
        let regVar = pseudoRegVar bld dst
        regVar 3, regVar 4, regVar 5, regVar 6, regVar 7, regVar 8
      append bld {
        direct dstC := n0
        direct dstD := n0
        direct dstE := n0
        direct dstF := n0
        direct dstG := n0
        direct dstH := n0
      }
    | 512, 256<rt> ->
      let dst = r256to512 dst
      let dstE, dstF, dstG, dstH =
        let pseudoRegVar = pseudoRegVar bld dst
        pseudoRegVar 5, pseudoRegVar 6, pseudoRegVar 7, pseudoRegVar 8
      append bld {
        direct dstE := n0
        direct dstF := n0
        direct dstG := n0
        direct dstH := n0
      }
    | 512, 512<rt> ->
      ()
    | _ ->
      raise InvalidOperandSizeException
  | _ ->
    ()

let private buildPackedTwoOprs ins bld isFillZero packSz opFn dst src =
  lift bld (ins: Instruction) {
    let oprSize = getOperationSize ins
    let packNum = 64<rt> / packSz
    let src1 = transOprToArr ins bld true packSz packNum oprSize dst
    let src2 = transOprToArr ins bld true packSz packNum oprSize src
    let result = opFn oprSize src1 src2
    assignEVEXPacked ins bld packSz oprSize dst result
    if isFillZero then fillZeroFromVLToMaxVL bld dst oprSize 512 else ()
  }

let private buildPackedThreeOprs i bld isFillZero packSz opFn dst s1 s2 =
  lift bld (i: Instruction) {
    let oprSize = getOperationSize i
    let packNum = 64<rt> / packSz
    let src1 = transOprToArr i bld true packSz packNum oprSize s1
    let src2 = transOprToArr i bld true packSz packNum oprSize s2
    let result = opFn oprSize src1 src2
    assignEVEXPacked i bld packSz oprSize dst result
    if isFillZero then fillZeroFromVLToMaxVL bld dst oprSize 512 else ()
  }

let buildPackedInstr (ins: Instruction) bld isFillZero packSz opFn =
  match ins.Operands with
  | TwoOperands(o1, o2) ->
    buildPackedTwoOprs ins bld isFillZero packSz opFn o1 o2
  | ThreeOperands(o1, o2, o3) ->
    buildPackedThreeOprs ins bld isFillZero packSz opFn o1 o2 o3
  | _ ->
    raise InvalidOperandException

let private packWithSaturation (ins: Instruction) bld packSz opFn =
  lift bld ins {
    let oprSize = getOperationSize ins
    let sPackSz = packSz
    let sPackNum = 64<rt> / sPackSz
    let dPackSz = packSz / 2
    let dPackNum = 64<rt> / dPackSz
    let struct (dst, src1, src2) = getDstAndSrcs ins
    let src1 = transOprToArr ins bld true sPackSz sPackNum oprSize src1
    let src2 = transOprToArr ins bld true sPackSz sPackNum oprSize src2
    (* The pack runs within each 128-bit lane, so a 256-bit form interleaves
       the two sources twice rather than once. *)
    let result = perLane oprSize (opFn oprSize) src1 src2
    assignEVEXPacked ins bld dPackSz oprSize dst result
    if isVexEncoded ins then
      fillZeroFromVLToMaxVL bld dst oprSize 512
    else
      ()
  }

let private opPackssdw _ src1 src2 =
  Array.append src1 src2 |> Array.map saturateSignedDwordToSignedWord

let packssdw ins bld =
  packWithSaturation ins bld 32<rt> opPackssdw

let private opPacksswb _ src1 src2 =
  Array.append src1 src2 |> Array.map saturateSignedWordToSignedByte

let packsswb ins bld =
  packWithSaturation ins bld 16<rt> opPacksswb

let private opPackuswb _ src1 src2 =
  Array.append src1 src2 |> Array.map saturateSignedWordToUnsignedByte

let packuswb ins bld =
  packWithSaturation ins bld 16<rt> opPackuswb

/// The interleave PUNPCK performs. It runs within each 128-bit lane rather
/// than across the whole register: the elements of the two sources alternate,
/// taken from the low half of each lane or from its high half, with the first
/// source supplying the even positions.
let opUnpackData oprSize isHigh (src1: Expr[]) (src2: Expr[]) =
  let lanes = max 1 (RegType.toBitWidth oprSize / 128)
  let per = src1.Length / lanes
  let half = per / 2
  let lane l =
    let start = l * per + (if isHigh then half else 0)
    Array.init per (fun i ->
      if i % 2 = 0 then src1[start + i / 2] else src2[start + i / 2])
  Array.init lanes lane |> Array.concat

let unpackLowHighData (ins: Instruction) bld packSize isHigh =
  lift bld ins {
    let oprSz = getOperationSize ins
    let packNum = 64<rt> / packSize
    let struct (dst, src1, src2) = getThreeOprs ins
    let src1 = transOprToArr ins bld true packSize packNum oprSz src1
    let src2 = transOprToArr ins bld true packSize packNum oprSz src2
    let result = opUnpackData oprSz isHigh src1 src2
    assignEVEXPacked ins bld packSize oprSz dst result
    fillZeroFromVLToMaxVL bld dst oprSz 512
  }

let opUnpackHighData oprSize src1 src2 = opUnpackData oprSize true src1 src2

let opUnpackLowData oprSize src1 src2 = opUnpackData oprSize false src1 src2

/// A two-operand 128-bit packed op lowered as one SIMD intrinsic -- a
/// BinOp(APP, ...) the evaluator runs on a single Vector128 op -- instead of
/// the per-lane scalar decomposition: read dst/src as 128-bit, apply, and write
/// the halves back. The 128-bit intermediate rides the evaluator's wide path.
let packedBinIntrinsic (ins: Instruction) bld name =
  lift bld ins {
    let struct (dst, src1, src2) = getDstAndSrcs ins
    let struct (aB, aA) = transOpr128 ins bld false src1
    let struct (bB, bA) = transOpr128 ins bld false src2
    let struct (dstB, dstA) = transOpr128 ins bld false dst
    let t = tmpVar bld 128<rt>
    direct t := AST.app name [ AST.concat aB aA; AST.concat bB bA ] 128<rt>
    direct dstA := AST.xtlo 64<rt> t
    direct dstB := AST.xthi 64<rt> t
    if isVexEncoded ins then
      fillZeroFromVLToMaxVL bld dst 128<rt> 512
    else
      ()
  }

let punpckhbw ins bld =
  buildPackedInstr ins bld false 8<rt> opUnpackHighData

let punpckhwd ins bld =
  buildPackedInstr ins bld false 16<rt> opUnpackHighData

let punpckhdq ins bld =
  buildPackedInstr ins bld false 32<rt> opUnpackHighData

let punpcklbw ins bld =
  buildPackedInstr ins bld false 8<rt> opUnpackLowData

let punpcklwd ins bld =
  buildPackedInstr ins bld false 16<rt> opUnpackLowData

let punpckldq ins bld =
  buildPackedInstr ins bld false 32<rt> opUnpackLowData

let opP op _ = Array.map2 (op)

let paddb ins bld =
  buildPackedInstr ins bld false 8<rt> (opP (.+))

let paddw ins bld =
  buildPackedInstr ins bld false 16<rt> (opP (.+))

let paddd ins bld =
  buildPackedInstr ins bld false 32<rt> (opP (.+))

let opPaddsb oprSize src1 src2 =
  let src1 = src1 |> Array.map (AST.sext 16<rt>)
  let src2 = src2 |> Array.map (AST.sext 16<rt>)
  (opP (.+)) 16<rt> src1 src2 |> Array.map saturateToSignedByte

let paddsb ins bld = buildPackedInstr ins bld false 8<rt> opPaddsb

let opPaddsw oprSize src1 src2 =
  let src1 = src1 |> Array.map (AST.sext 32<rt>)
  let src2 = src2 |> Array.map (AST.sext 32<rt>)
  (opP (.+)) 32<rt> src1 src2 |> Array.map saturateToSignedWord

let paddsw ins bld =
  buildPackedInstr ins bld false 16<rt> opPaddsw

let opPaddusb oprSize src1 src2 =
  let src1 = src1 |> Array.map (AST.zext 16<rt>)
  let src2 = src2 |> Array.map (AST.zext 16<rt>)
  (opP (.+)) 16<rt> src1 src2 |> Array.map saturateToUnsignedByte

let paddusb ins bld =
  buildPackedInstr ins bld false 8<rt> opPaddusb

let opPaddusw oprSize src1 src2 =
  let src1 = src1 |> Array.map (AST.zext 32<rt>)
  let src2 = src2 |> Array.map (AST.zext 32<rt>)
  (opP (.+)) 32<rt> src1 src2 |> Array.map saturateToUnsignedWord

let paddusw ins bld =
  buildPackedInstr ins bld false 16<rt> opPaddusw

/// Pairs the sources up the way a horizontal operation reads them: the first
/// source's neighbouring elements, then the second's.
let private pairHorizon (src1: Expr[]) (src2: Expr[]) =
  let combined = Array.append src1 src2
  let comLen = Array.length combined
  let odd = Array.zeroCreate (comLen / 2)
  let even = Array.zeroCreate (comLen / 2)
  for i in 0 .. comLen - 1 do
    if i % 2 = 0 then odd[i / 2] <- combined[i] else even[i / 2] <- combined[i]
  odd, even

let packedHorizon (ins: Instruction) bld packSz opFn =
  lift bld ins {
    let oprSize = getOperationSize ins
    let struct (dst, src1, src2) = getDstAndSrcs ins
    let packNum = 64<rt> / packSz
    let src1 = transOprToArr ins bld true packSz packNum oprSize src1
    let src2 = transOprToArr ins bld true packSz packNum oprSize src2
    (* Each 128-bit lane pairs within itself, so a 256-bit form is two of
       these side by side rather than one twice as long. *)
    let lanes = max 1 (RegType.toBitWidth oprSize / 128)
    let per = src1.Length / lanes
    let result =
      Array.init lanes (fun i ->
        let a = Array.sub src1 (i * per) per
        let b = Array.sub src2 (i * per) per
        let x, y = pairHorizon a b
        opFn oprSize x y)
      |> Array.concat
    assignPackedInstr ins bld false packNum oprSize dst result
    if isVexEncoded ins then
      fillZeroFromVLToMaxVL bld dst oprSize 512
    else
      ()
  }

let phaddd ins bld = packedHorizon ins bld 32<rt> (opP (.+))

let phaddw ins bld = packedHorizon ins bld 16<rt> (opP (.+))

let phaddsw ins bld = packedHorizon ins bld 16<rt> opPaddsw

let psubb ins bld =
  buildPackedInstr ins bld false 8<rt> (opP (.-))

let psubw ins bld =
  buildPackedInstr ins bld false 16<rt> (opP (.-))

let psubd ins bld =
  buildPackedInstr ins bld false 32<rt> (opP (.-))

let opPsubsb oprSize src1 src2 =
  let src1 = src1 |> Array.map (AST.sext 16<rt>)
  let src2 = src2 |> Array.map (AST.sext 16<rt>)
  (opP (.-)) 16<rt> src1 src2 |> Array.map saturateToSignedByte

let psubsb ins bld = buildPackedInstr ins bld false 8<rt> opPsubsb

let opPsubsw oprSize src1 src2 =
  let src1 = src1 |> Array.map (AST.sext 32<rt>)
  let src2 = src2 |> Array.map (AST.sext 32<rt>)
  (opP (.-)) 32<rt> src1 src2 |> Array.map saturateToSignedWord

let psubsw ins bld =
  buildPackedInstr ins bld false 16<rt> opPsubsw

let opPsubusb _ src1 src2 =
  let src1 = src1 |> Array.map (AST.zext 16<rt>)
  let src2 = src2 |> Array.map (AST.zext 16<rt>)
  (opP (.-)) 16<rt> src1 src2 |> Array.map saturateToUnsignedByte

let psubusb ins bld =
  buildPackedInstr ins bld false 8<rt> opPsubusb

let opPsubusw _ src1 src2 =
  let src1 = src1 |> Array.map (AST.zext 32<rt>)
  let src2 = src2 |> Array.map (AST.zext 32<rt>)
  (opP (.-)) 32<rt> src1 src2 |> Array.map saturateToUnsignedWord

let psubusw ins bld =
  buildPackedInstr ins bld false 16<rt> opPsubusw

let phsubd ins bld = packedHorizon ins bld 32<rt> (opP (.-))

let phsubw ins bld = packedHorizon ins bld 16<rt> (opP (.-))

let phsubsw ins bld = packedHorizon ins bld 16<rt> opPsubsw

let opPmul resType extr extSz packSz src1 src2 =
  Array.map2 (fun e1 e2 -> extr extSz e1 .* extr extSz e2) src1 src2
  |> Array.map (resType packSz)

let opPmulhw _ = opPmul AST.xthi AST.sext 32<rt> 16<rt>

let pmulhw ins bld =
  buildPackedInstr ins bld false 16<rt> opPmulhw

/// PMULHRSW multiplies signed words as Q15 fractions and keeps the high half,
/// rounded rather than truncated: the product is shifted down by 14, one is
/// added, and the result shifted down once more. The single pair the format
/// cannot hold, -1.0 times -1.0, comes back as -1.0, which the truncation to
/// 16 bits gives for free.
let opPmulhrsw _ =
  Array.map2 (fun e1 e2 ->
    let product = (AST.sext 32<rt> e1) .* (AST.sext 32<rt> e2)
    let rounded = (product ?>> numI32 14 32<rt>) .+ AST.num1 32<rt>
    AST.xtlo 16<rt> (rounded ?>> AST.num1 32<rt>))

let pmulhrsw ins bld =
  buildPackedInstr ins bld false 16<rt> opPmulhrsw

let opPmullw _ = opPmul AST.xtlo AST.sext 32<rt> 16<rt>

let pmullw ins bld =
  buildPackedInstr ins bld false 16<rt> opPmullw

let opPmaddwd _ =
  let lowAndSExt expr = AST.xtlo 16<rt> expr |> AST.sext 32<rt>
  let highAndSExt expr = AST.xthi 16<rt> expr |> AST.sext 32<rt>
  let mulLow e1 e2 = lowAndSExt e1 .* lowAndSExt e2
  let mulHigh e1 e2 = highAndSExt e1 .* highAndSExt e2
  let packAdd e1 e2 = mulLow e1 e2 .+ mulHigh e1 e2
  Array.map2 packAdd

let pmaddwd ins bld =
  buildPackedInstr ins bld false 32<rt> opPmaddwd

/// PMADDUBSW multiplies each byte of the destination, taken unsigned, by the
/// byte beside it in the source, taken signed, and adds the two products that
/// share a word. A product fits a signed word on its own, but their sum need
/// not, so the pair is added at 32 bits and saturated back down.
let opPmaddubsw _ src1 src2 =
  let lowU e = AST.xtlo 8<rt> e |> AST.zext 32<rt>
  let highU e = AST.xthi 8<rt> e |> AST.zext 32<rt>
  let lowS e = AST.xtlo 8<rt> e |> AST.sext 32<rt>
  let highS e = AST.xthi 8<rt> e |> AST.sext 32<rt>
  let madd e1 e2 = (lowU e1 .* lowS e2) .+ (highU e1 .* highS e2)
  Array.map2 madd src1 src2 |> Array.map saturateToSignedWord

let pmaddubsw ins bld =
  buildPackedInstr ins bld false 16<rt> opPmaddubsw

/// PABSB/PABSW/PABSD replace each signed lane with its absolute value. The
/// most negative lane has no positive image, and the instruction leaves it as
/// it is rather than saturating -- negating it wraps back to itself, so one
/// expression covers that lane too. The destination is written, never read.
let private opPabs packSz src =
  let abs e = AST.ite (AST.slt e (AST.num0 packSz)) (AST.neg e) e
  src |> Array.map abs

let opPabsb _ _ src2 = opPabs 8<rt> src2

let opPabsw _ _ src2 = opPabs 16<rt> src2

let opPabsd _ _ src2 = opPabs 32<rt> src2

let pabsb ins bld = buildPackedInstr ins bld false 8<rt> opPabsb

let pabsw ins bld = buildPackedInstr ins bld false 16<rt> opPabsw

let pabsd ins bld = buildPackedInstr ins bld false 32<rt> opPabsd

let opPcmp packSz cmpOp =
  Array.map2 (fun e1 e2 ->
    AST.ite (cmpOp e1 e2) (getMask packSz) (AST.num0 packSz))

let opPcmpeqb _ = opPcmp 8<rt> (==)

let pcmpeqb ins bld =
  buildPackedInstr ins bld false 8<rt> opPcmpeqb

let opPcmpeqw _ = opPcmp 16<rt> (==)

let pcmpeqw ins bld =
  buildPackedInstr ins bld false 16<rt> opPcmpeqw

let opPcmpeqd _ = opPcmp 32<rt> (==)

let pcmpeqd ins bld =
  buildPackedInstr ins bld false 32<rt> opPcmpeqd

let opPcmpgtb _ = opPcmp 8<rt> AST.sgt

let pcmpgtb ins bld =
  buildPackedInstr ins bld false 8<rt> opPcmpgtb

let opPcmpgtw _ = opPcmp 16<rt> AST.sgt

let pcmpgtw ins bld =
  buildPackedInstr ins bld false 16<rt> opPcmpgtw

let opPcmpgtd _ = opPcmp 32<rt> AST.sgt

let pcmpgtd ins bld =
  buildPackedInstr ins bld false 32<rt> opPcmpgtd

let opPcmpgtq _ = opPcmp 64<rt> AST.sgt

let pcmpgtq ins bld =
  buildPackedInstr ins bld false 64<rt> opPcmpgtq

let opPand _ = Array.map2 (.&)

let pand ins bld = buildPackedInstr ins bld false 64<rt> opPand

let opPandn _ = Array.map2 (fun e1 e2 -> (AST.not e1) .& e2)

let pandn ins bld = buildPackedInstr ins bld false 64<rt> opPandn

let opPor _ = Array.map2 (.|)

let por ins bld = buildPackedInstr ins bld false 64<rt> opPor

let pxor (ins: Instruction) bld =
  lift bld ins {
    let oprSize = getOperationSize ins
    match oprSize with
    | 64<rt> ->
      let struct (dst, src) = transTwoOprs ins bld false
      direct dst := dst <+> src
      fillOnesToMMXHigh16 bld ins
    | 128<rt> ->
      let struct (dst, src) = getTwoOprs ins
      let struct (dstB, dstA) = transOpr128 ins bld false dst
      let struct (srcB, srcA) = transOpr128 ins bld false src
      direct dstA := dstA <+> srcA
      direct dstB := dstB <+> srcB
    | _ ->
      raise InvalidOperandSizeException
  }

let private opShiftPackedDataLogical oprSize packSz shift src1 src2 =
  let pNum = int (oprSize / packSz)
  let z = AST.num0 packSz
  match oprSize with
  | 64<rt> ->
    let count = AST.revConcat src2 |> AST.zext 64<rt>
    let cond = count .> (numI32 ((int packSz) - 1) 64<rt>)
    Array.map (fun e ->
      AST.ite cond z (AST.xtlo packSz (shift (AST.zext 64<rt> e) count))) src1
  | 128<rt> ->
    let count = AST.revConcat (Array.sub src2 0 (pNum / 2)) |> AST.zext 64<rt>
    let cond = count .> (numI32 ((int packSz) - 1) 64<rt>)
    Array.map (fun e ->
      AST.ite cond z (AST.xtlo packSz (shift (AST.zext 64<rt> e) count))) src1
  | _ ->
    raise InvalidOperandSizeException

let opPsllw oprSize = opShiftPackedDataLogical oprSize 16<rt> (<<)

let psllw ins bld = buildPackedInstr ins bld false 16<rt> opPsllw

let private opPslld oprSize = opShiftPackedDataLogical oprSize 32<rt> (<<)

let pslld ins bld = buildPackedInstr ins bld false 32<rt> opPslld

let private opPsllq oprSize = opShiftPackedDataLogical oprSize 64<rt> (<<)

let psllq ins bld = buildPackedInstr ins bld false 64<rt> opPsllq

let private opPsrlw oprSize = opShiftPackedDataLogical oprSize 16<rt> (>>)

let psrlw ins bld = buildPackedInstr ins bld false 16<rt> opPsrlw

let private opPsrld oprSize = opShiftPackedDataLogical oprSize 32<rt> (>>)

let psrld ins bld = buildPackedInstr ins bld false 32<rt> opPsrld

let private opPsrlq oprSize = opShiftPackedDataLogical oprSize 64<rt> (>>)

let psrlq ins bld = buildPackedInstr ins bld false 64<rt> opPsrlq

let private opShiftPackedDataRightArith oprSize packSz src1 src2 =
  let pNum = int (oprSize / packSz)
  match oprSize with
  | 64<rt> ->
    let count = AST.revConcat src2 |> AST.zext 64<rt>
    let cond = count .> (numI32 ((int packSz) - 1) 64<rt>)
    let count = AST.ite cond (numI32 (int packSz) 64<rt>) count
    Array.map (fun e -> AST.xtlo packSz ((AST.sext 64<rt> e) ?>> count)) src1
  | 128<rt> ->
    let count = AST.revConcat (Array.sub src2 0 (pNum / 2)) |> AST.zext 64<rt>
    let cond = count .> (numI32 ((int packSz) - 1) 64<rt>)
    let count = AST.ite cond (numI32 (int packSz) 64<rt>) count
    Array.map (fun e -> AST.xtlo packSz ((AST.sext 64<rt> e) ?>> count)) src1
  | _ ->
    raise InvalidOperandSizeException

let private opPsraw oprSize = opShiftPackedDataRightArith oprSize 16<rt>

let psraw ins bld = buildPackedInstr ins bld false 16<rt> opPsraw

let private opPsrad oprSize = opShiftPackedDataRightArith oprSize 32<rt>

let psrad ins bld = buildPackedInstr ins bld false 32<rt> opPsrad

/// Empties every x87 register and, as every MMX instruction does, puts TOP at
/// zero (Intel SDM Vol. 1, 9.5.1). The other MMX instructions also tag every
/// register valid, which this lifter leaves out: code going back to the x87
/// runs EMMS first, and that is the state it then finds.
let emms (ins: Instruction) bld =
  lift bld ins {
    extractDstAssign (regVar bld R.FTOP) (AST.num0 8<rt>)
    direct (regVar bld R.FTW) := maxNum 16<rt>
  }
