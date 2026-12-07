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

module internal B2R2.FrontEnd.Intel.GeneralLifter

open B2R2
open B2R2.BinIR
open B2R2.BinIR.LowUIR
open B2R2.BinIR.LowUIR.AST.InfixOp
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.BinLifter.LiftingUtils
open B2R2.FrontEnd.Intel
open B2R2.FrontEnd.Intel.RegGroup
open B2R2.FrontEnd.Intel.LiftingUtils

#if !EMULATION
let private undefCF = AST.undef 1<rt> "CF is undefined."

let private undefOF = AST.undef 1<rt> "OF is undefined."

let private undefAF = AST.undef 1<rt> "AF is undefined."

let private undefSF = AST.undef 1<rt> "SF is undefined."

let private undefZF = AST.undef 1<rt> "ZF is undefined."

let private undefPF = AST.undef 1<rt> "PF is undefined."
#endif

let private getInstrPtr bld = regVar bld (if is64bit bld then R.RIP else R.EIP)

let private getStackPtr bld = regVar bld (if is64bit bld then R.RSP else R.ESP)

let private getBasePtr bld = regVar bld (if is64bit bld then R.RBP else R.EBP)

let private getRegOfSize bld oprSize regGrp = regGrp oprSize |> regVar bld

let inline private getStackWidth wordSize oprSize =
  numI32 (RegType.toByteWidth oprSize) wordSize

/// Push the given expression to the stack, assuming that the expression does
/// not include stack pointer.
let private auxPush oprSize bld expr =
  append bld {
    let sp = getStackPtr bld
    direct sp := sp .- (getStackWidth bld.RegType oprSize)
    direct (AST.loadLE oprSize sp) := expr
  }

let private computePopSize oprSize = function
  | Var(RegisterID = id) when isSegReg (Register.ofRegID id) -> 16<rt>
  | _ -> oprSize

let private auxPop oprSize bld dst =
  append bld {
    let sp = getStackPtr bld
    direct dst := AST.loadLE (computePopSize oprSize dst) sp
    direct sp := sp .+ (getStackWidth bld.RegType oprSize)
  }

let private maskOffset offset oprSize =
  let offset = AST.zext oprSize offset
  match oprSize with
  | 16<rt> -> offset .& numU32 0xFu 16<rt>
  | 32<rt> -> offset .& numU32 0x1Fu 32<rt>
  | 64<rt> -> offset .& numU32 0x3Fu 64<rt>
  | _ -> raise InvalidOperandSizeException

let rec private isVar = function
  | Var _ | TempVar _ -> true
  | Extract(Operand = e) -> isVar e
  | _ -> false

let private calculateOffset offset oprSize =
  match offset with
  | Num _ ->
    numU32 0u oprSize, maskOffset offset oprSize
  | _ ->
    let offset = AST.zext oprSize offset
    match oprSize with
    | 16<rt> ->
      let scaledBlockOffset = numU32 2u 16<rt> .* (offset ./ numU32 16u 16<rt>)
      scaledBlockOffset, offset .& numU32 15u 16<rt>
    | 32<rt> ->
      let scaledBlockOffset = numU32 4u 32<rt> .* (offset ./ numU32 32u 32<rt>)
      scaledBlockOffset, offset .& numU32 31u 32<rt>
    | 64<rt> ->
      let scaledBlockOffset = numU32 4u 64<rt> .* (offset ./ numU32 32u 64<rt>)
      scaledBlockOffset, offset .& numU32 31u 64<rt>
    | _ ->
      raise InvalidOperandSizeException

let private strRepeat ins bld body cond =
  append bld {
    let lblExit = label bld "Exit"
    let lblCont = label bld "Continue"
    let lblNext = label bld "Next"
    let n0 = AST.num0 bld.RegType
    let cx = regVar bld (if is64bit bld then R.RCX else R.ECX)
    let pc = getInstrPtr bld
    let ninstAddr = pc .+ numInsLen ins bld
#if EMULATION
    (* The flags still owed by an earlier operation are the flags this leaves
       when its count is zero, so that operation is recorded before the count
       is tested, for whichever block comes next. *)
    setCCOp bld
    bld.ConditionCodeOp <- ConditionCodeOp.TraceStart
#endif
    AST.cjmp (cx == n0) (AST.jmpDest lblExit) (AST.jmpDest lblCont)
    AST.lmark lblCont
    body ins bld
    direct cx := cx .- AST.num1 bld.RegType
#if EMULATION
    setCCOp bld
    bld.ConditionCodeOp <- ConditionCodeOp.TraceStart
#endif
    match cond with
    | None ->
      AST.interjmp pc InterJmpKind.Base
    | Some cond ->
      AST.cjmp (cx == n0) (AST.jmpDest lblExit) (AST.jmpDest lblNext)
      AST.lmark lblNext
      AST.intercjmp cond ninstAddr pc
    AST.lmark lblExit
    (* We consider each individual loop from a REP-prefixed instruction as an
       independent basic block, because it is more intuitive and matches with
       the definition of basic block from text books. *)
    AST.interjmp ninstAddr InterJmpKind.Base
  }

#if EMULATION
/// The fewest elements an emulator is handed REP MOVS or REP STOS for: below
/// it, running the instruction once an element costs it less than the call.
let [<Literal>] private RepCallFloor = 16

/// REP MOVS or REP STOS as an emulator runs it: the call `name` names does the
/// repeating, given the element size and the width of rCX, rSI and rDI, and
/// moves as many elements at a time as memory lets it rather than one per run
/// of the instruction. It leaves the three registers where the elements it got
/// through leave them, which is short of the end only where it stopped at a
/// fault or went one element at a time, and the instruction then runs again
/// from there, as a CPU resumes it. A count below RepCallFloor runs the
/// `body` that moves one element instead, as the instruction otherwise does.
let private strRepeatCall (ins: Instruction) (bld: ILowUIRBuilder) body name =
  append bld {
    let lblExit = label bld "Exit"
    let lblCont = label bld "Continue"
    let lblOne = label bld "One"
    let lblMany = label bld "Many"
    let lblAgain = label bld "Again"
    let n0 = AST.num0 bld.RegType
    let cx = regVar bld (if is64bit bld then R.RCX else R.ECX)
    let pc = getInstrPtr bld
    let ninstAddr = pc .+ numInsLen ins bld
    let size = RegType.toByteWidth (getOperationSize ins)
    let width = RegType.toBitWidth bld.RegType
    let args = [ numI32 size 64<rt>; numI32 width 64<rt> ]
    let few = cx .< numI32 RepCallFloor bld.RegType
    setCCOp bld
    bld.ConditionCodeOp <- ConditionCodeOp.TraceStart
    AST.cjmp (cx == n0) (AST.jmpDest lblExit) (AST.jmpDest lblCont)
    AST.lmark lblCont
    AST.cjmp few (AST.jmpDest lblOne) (AST.jmpDest lblMany)
    AST.lmark lblOne
    body ins bld
    direct cx := cx .- AST.num1 bld.RegType
    AST.interjmp pc InterJmpKind.Base
    AST.lmark lblMany
    AST.extCall (AST.app name args 64<rt>)
    AST.cjmp (cx == n0) (AST.jmpDest lblExit) (AST.jmpDest lblAgain)
    AST.lmark lblAgain
    AST.interjmp pc InterJmpKind.Base
    AST.lmark lblExit
    AST.interjmp ninstAddr InterJmpKind.Base
  }
#endif

/// Repeats MOVS or STOS, whose `body` moves one element. An emulator has the
/// call `name` names do the repeating, unless an FS or GS override or an
/// address-size prefix asks for more than plain rSI and rDI.
let private strRepeatMove (ins: Instruction) (bld: ILowUIRBuilder) body name =
#if EMULATION
  let others = Prefix.FS ||| Prefix.GS ||| Prefix.ADDRSIZE
  if ins.Prefixes &&& others = Prefix.None then
    strRepeatCall ins bld body name
  else
    strRepeat ins bld body None
#else
  strRepeat ins bld body None
#endif

let aaa (ins: Instruction) bld =
  lift bld ins {
#if DEBUG
    assert32 bld
#endif
    let al = regVar bld R.AL
    let af = regVar bld R.AF
    let ax = regVar bld R.AX
    let cf = regVar bld R.CF
    let alAnd0f = al .& numI32 0x0f 8<rt>
    let cond1 = AST.gt alAnd0f (numI32 9 8<rt>)
    let cond = tmpVar bld 1<rt>
#if EMULATION
    direct cond := cond1 .| ((getAFLazy bld) == AST.b1)
#else
    direct cond := cond1 .| (af == AST.b1)
#endif
    direct ax := AST.ite cond (ax .+ numI32 0x106 16<rt>) ax
    direct af := AST.ite cond AST.b1 AST.b0
    direct cf := AST.ite cond AST.b1 AST.b0
    direct al := alAnd0f
#if !EMULATION
    direct (regVar bld R.OF) := undefOF
    direct (regVar bld R.SF) := undefSF
    direct (regVar bld R.ZF) := undefZF
    direct (regVar bld R.PF) := undefPF
#else
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
  }

/// Translates the base of AAD or AAM: its immediate, or 10 when the D5 0A or
/// D4 0A encoding leaves it implicit.
let private asciiAdjustBase (ins: Instruction) bld =
  match ins.Operands with
  | NoOperand -> numI32 10 8<rt>
  | _ -> transOneOpr ins bld |> AST.xtlo 8<rt>

let aad (ins: Instruction) bld =
  lift bld ins {
#if DEBUG
    assert32 bld
#endif
    let imm8 = asciiAdjustBase ins bld
    let al = regVar bld R.AL
    let ah = regVar bld R.AH
    let sf = AST.xthi 1<rt> al
    direct al := (al .+ (ah .* imm8)) .& (numI32 0xff 8<rt>)
    direct ah := AST.num0 8<rt>
    enumSZPFlags bld al 8<rt> sf
#if !EMULATION
    direct (regVar bld R.OF) := undefOF
    direct (regVar bld R.AF) := undefAF
    direct (regVar bld R.CF) := undefCF
#else
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
  }

let aam (ins: Instruction) bld =
  lift bld ins {
#if DEBUG
    assert32 bld
#endif
    let imm8 = asciiAdjustBase ins bld
    let al = regVar bld R.AL
    let ah = regVar bld R.AH
    let sf = AST.xthi 1<rt> al
    direct ah := al ./ imm8
    direct al := al .% imm8
    enumSZPFlags bld al 8<rt> sf
#if !EMULATION
    direct (regVar bld R.OF) := undefOF
    direct (regVar bld R.AF) := undefAF
    direct (regVar bld R.CF) := undefCF
#else
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
  }

let aas (ins: Instruction) bld =
  lift bld ins {
#if DEBUG
    assert32 bld
#endif
    let ax = regVar bld R.AX
    let al = regVar bld R.AL
    let af = regVar bld R.AF
    let cf = regVar bld R.CF
    let ah = regVar bld R.AH
    let alAnd0f = al .& numI32 0x0f 8<rt>
    let cond1 = AST.gt alAnd0f (numI32 9 8<rt>)
    let cond = tmpVar bld 1<rt>
#if EMULATION
    direct cond := cond1 .| ((getAFLazy bld) == AST.b1)
#else
    direct cond := cond1 .| (af == AST.b1)
#endif
    direct ax := AST.ite cond (ax .- numI32 6 16<rt>) ax
    direct ah := AST.ite cond (ah .- AST.num1 8<rt>) ah
    direct af := AST.ite cond AST.b1 AST.b0
    direct cf := AST.ite cond AST.b1 AST.b0
    direct al := alAnd0f
#if EMULATION
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
  }

/// AADD, AAND, AOR and AXOR, the remote atomic operations: each one updates
/// its memory operand atomically with the register beside it, and none of
/// them touches the flags.
let private remoteAtomic (ins: Instruction) bld op =
  lift bld ins {
    let struct (dst, src) = transTwoOprs ins bld true
    let oprSize = getOperationSize ins
    AST.sideEffect AtomicBegin
    sized oprSize dst := op dst src
    AST.sideEffect AtomicEnd
  }

let aadd ins bld = remoteAtomic ins bld (.+)

let aand ins bld = remoteAtomic ins bld (.&)

let aor ins bld = remoteAtomic ins bld (.|)

let axor ins bld = remoteAtomic ins bld (<+>)

#if EMULATION
/// The lazy operation an ADC or SBB oprSize wide leaves, `byteOp` naming its
/// byte form.
let private sizedOp (byteOp: ConditionCodeOp) oprSize =
  let k =
    match oprSize with
    | 8<rt> -> 0
    | 16<rt> -> 1
    | 32<rt> -> 2
    | 64<rt> -> 3
    | _ -> raise InvalidRegTypeException
  enum<ConditionCodeOp> (int byteOp + k)
#endif

let adc (ins: Instruction) bld =
  lift bld ins {
    let struct (dst, src) = transDstSrc ins bld
    let oprSize = getOperationSize ins
    let struct (t1, t2, t3, t4) = tmpVars4 bld oprSize
    direct t1 := dst
    direct t2 := AST.sext oprSize src
#if EMULATION
    direct t3 := t2 .+ AST.zext oprSize (getCFLazy bld)
    direct t4 := t1 .+ t3
    sized oprSize dst := t4
    (* The flags are owed by the addition, worked out where they are read
       from what went in and what came out (see cfOnAdc). *)
    setCCOperands3 bld t1 t2 t4
    bld.ConditionCodeOp <- sizedOp ConditionCodeOp.ADCB oprSize
#else
    let cf = regVar bld R.CF
    direct t3 := t2 .+ AST.zext oprSize cf
    direct t4 := t1 .+ t3
    sized oprSize dst := t4
    direct cf := (t3 .< t2) .| (t4 .< t1)
    let struct (ofl, sf) = osfOnAdd t1 t2 t4 bld
    direct (regVar bld R.OF) := ofl
    enumASZPFlags bld t1 t2 t4 oprSize sf
#endif
    writeNDD ins bld dst
  }

/// ADCX adds the source, the destination and CF, and writes the carry out back
/// to CF alone: OF, SF, ZF, AF and PF keep the values they already held. That
/// is the whole point of the instruction -- it lets a multiply-add loop carry
/// two independent chains at once, ADCX through CF and ADOX through OF.
let adcx (ins: Instruction) bld =
  lift bld ins {
    let struct (dst, src) = transDstSrc ins bld
    let oprSize = getOperationSize ins
    let cf = regVar bld R.CF
#if EMULATION
    (* Every flag but CF outlives this instruction, and while the flags are
       lazy they are still a promise about the operation that came before --
       a promise that names CF too. Settle it here, or the next reader of ZF
       would recompute CF along with it and undo the carry stored below. *)
    if bld.ConditionCodeOp <> ConditionCodeOp.EFlags then
      genDynamicFlagsUpdate bld
    else
      ()
#endif
    let struct (t1, t2, t3, t4) = tmpVars4 bld oprSize
    direct t1 := dst
    direct t2 := src
    direct t3 := t2 .+ AST.zext oprSize cf
    direct t4 := t1 .+ t3
    sized oprSize dst := t4
    (* The carry out of a three-way add: either the source plus the carry in
       wrapped, or adding the destination to that did. Never both -- the first
       can only wrap to zero, which leaves the second sum exact. *)
    direct cf := (t3 .< t2) .| (t4 .< t1)
    writeNDD ins bld dst
  }

let private atomicBeginIfLocked (ins: Instruction) bld =
  append bld {
    if Prefix.hasLock ins.Prefixes then AST.sideEffect AtomicBegin else ()
  }

let private atomicEndIfLocked (ins: Instruction) bld =
  append bld {
    if Prefix.hasLock ins.Prefixes then AST.sideEffect AtomicEnd else ()
  }

#if EMULATION
/// Sets the condition codes an ADD of an operation size leaves for the
/// emulator to work the flags out of, should anything read them.
let private setAddCCOp (bld: ILowUIRBuilder) oprSize =
  match oprSize with
  | 8<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.ADDB
  | 16<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.ADDW
  | 32<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.ADDD
  | 64<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.ADDQ
  | _ -> raise InvalidRegTypeException
#endif

/// Adds a value to itself, which is what an ADD whose two operands are the
/// same comes down to.
let private addSameOprs (ins: Instruction) bld oprSize o1 =
  append bld {
    let dst = transOpr ins bld false o1
    atomicBeginIfLocked ins bld
#if !EMULATION
    let struct (t1, t2) = tmpVars2 bld oprSize
    direct t1 := dst
    direct t2 := t1 .+ t1
    sized oprSize dst := t2
    if hasNF ins then
      ()
    else
      let struct (ofl, sf) = osfOnAdd t1 t1 t2 bld
      enumEFLAGS bld t1 t1 t2 oprSize (cfOnAdd t1 t2) ofl sf
#else
    let t = tmpVar bld oprSize
    direct t := dst
    sized oprSize dst := t .+ t
    if hasNF ins then
      ()
    else
      setCCOperands2 bld t dst
      setAddCCOp bld oprSize
#endif
  }

/// Adds the source to the destination, which is what every other ADD comes
/// down to.
let private addTwoOprs (ins: Instruction) bld oprSize dst src =
  append bld {
    atomicBeginIfLocked ins bld
#if !EMULATION
    let isSrcConst = isConst src
    let t1 = tmpVar bld oprSize
    let t2 = if isSrcConst then src else tmpVar bld oprSize
    let t3 = tmpVar bld oprSize
    direct t1 := dst
    if isSrcConst then () else direct t2 := src
    direct t3 := t1 .+ t2
    sized oprSize dst := t3
    if hasNF ins then
      ()
    else
      let struct (ofl, sf) = osfOnAdd t1 t2 t3 bld
      enumEFLAGS bld t1 t2 t3 oprSize (cfOnAdd t1 t3) ofl sf
#else
    let src =
      if isConst src then
        src
      else
        let t = tmpVar bld oprSize
        append bld { direct t := src }
        t
    sized oprSize dst := dst .+ src
    if hasNF ins then
      ()
    else
      setCCOperands2 bld src dst
      setAddCCOp bld oprSize
#endif
  }

let add (ins: Instruction) bld =
  lift bld ins {
    let oprSize = getOperationSize ins
    match ins.Operands with
    | TwoOperands(o1, o2) when o1 = o2 ->
      addSameOprs ins bld oprSize o1
    | _ ->
      let struct (dst, src) = transDstSrc ins bld
      addTwoOprs ins bld oprSize dst src
      writeNDD ins bld dst
    atomicEndIfLocked ins bld
  }

/// ADOX is ADCX with OF in place of CF: it adds the source, the destination
/// and OF, and writes the carry out back to OF alone. The two are meant to be
/// interleaved, one chain of each running through the same multiply-add loop,
/// which is why neither may disturb the other's flag.
let adox (ins: Instruction) bld =
  lift bld ins {
    let struct (dst, src) = transDstSrc ins bld
    let oprSize = getOperationSize ins
    let ofl = regVar bld R.OF
#if EMULATION
    (* See adcx: the flags ADOX preserves are still a promise about the
       operation before it, and that promise names OF too, so it has to be
       settled before OF is overwritten. Asking getOFLazy for the carry in
       would not do -- after a logic op it answers with the constant zero,
       which is the right value to read and no place to store one. *)
    if bld.ConditionCodeOp <> ConditionCodeOp.EFlags then
      genDynamicFlagsUpdate bld
    else
      ()
#endif
    let struct (t1, t2, t3, t4) = tmpVars4 bld oprSize
    direct t1 := dst
    direct t2 := src
    direct t3 := t2 .+ AST.zext oprSize ofl
    direct t4 := t1 .+ t3
    sized oprSize dst := t4
    direct ofl := (t3 .< t2) .| (t4 .< t1)
    writeNDD ins bld dst
  }

let ``and`` (ins: Instruction) bld =
  lift bld ins {
    let struct (dst, src) = transDstSrc ins bld
    let oprSize = getOperationSize ins
    let t = tmpVar bld oprSize
    atomicBeginIfLocked ins bld
    sized oprSize dst := dst .& AST.sext oprSize src
    if hasNF ins then
      ()
    else
#if EMULATION
      setCCDst bld dst
      match oprSize with
      | 8<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.LOGICB
      | 16<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.LOGICW
      | 32<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.LOGICD
      | 64<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.LOGICQ
      | _ -> raise InvalidRegTypeException
#else
      let sf = AST.xthi 1<rt> dst
      direct (regVar bld R.OF) := AST.b0
      direct (regVar bld R.CF) := AST.b0
      enumSZPFlags bld dst oprSize sf
      direct (regVar bld R.AF) := undefAF
#endif
    writeNDD ins bld dst
    atomicEndIfLocked ins bld
  }

let andn (ins: Instruction) bld =
  lift bld ins {
    let struct (dst, src1, src2) = transThreeOprs ins bld false
    let oprSize = getOperationSize ins
    let t = tmpVar bld oprSize
    direct t := (AST.not src1) .& src2
    sized oprSize dst := t
    if hasNF ins then
      ()
    else
      direct (regVar bld R.SF) := AST.extract dst 1<rt> (int oprSize - 1)
      direct (regVar bld R.ZF) := AST.eq dst (AST.num0 oprSize)
      direct (regVar bld R.OF) := AST.b0
      direct (regVar bld R.CF) := AST.b0
#if !EMULATION
      direct (regVar bld R.AF) := undefAF
      direct (regVar bld R.PF) := undefPF
#else
      bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
  }

let arpl (ins: Instruction) bld =
  lift bld ins {
#if DEBUG
    assert32 bld
#endif
    let struct (dst, src) = transTwoOprs ins bld false
    let struct (t1, t2) = tmpVars2 bld 16<rt>
    let mask = numI32 0xfffc 16<rt>
    let zF = regVar bld R.ZF
    direct t1 := dst .& numI32 0x3 16<rt>
    direct t2 := src .& numI32 0x3 16<rt>
    direct dst := AST.ite (t1 .< t2) ((dst .& mask) .| t2) dst
#if EMULATION
    (* ZF alone changes. The rest are settled first, or the next reader
       recomputes them from the operation before, and ZF with them. *)
    if bld.ConditionCodeOp <> ConditionCodeOp.EFlags then
      genDynamicFlagsUpdate bld
    else
      ()
#endif
    direct zF := t1 .< t2
#if EMULATION
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
  }

let bextr (ins: Instruction) bld =
  lift bld ins {
    let oprSize = getOperationSize ins
    let struct (dst, src1, src2) = transThreeOprs ins bld false
    let zF = regVar bld R.ZF
    let struct (tmp, mask, start, len) = tmpVars4 bld oprSize
    direct start := AST.zext oprSize (AST.extract src2 8<rt> 0)
    direct len := AST.zext oprSize (AST.extract src2 8<rt> 8)
    direct mask := AST.not (numI32 0 oprSize) << len
    direct tmp := AST.zext oprSize src1
    direct tmp := (tmp >> start) .& AST.not (mask)
    sized oprSize dst := tmp
    if hasNF ins then
      ()
    else
      direct zF := (dst == AST.num0 oprSize)
      direct (regVar bld R.CF) := AST.b0
      direct (regVar bld R.OF) := AST.b0
#if !EMULATION
      direct (regVar bld R.AF) := undefAF
      direct (regVar bld R.SF) := undefSF
      direct (regVar bld R.PF) := undefPF
#else
      bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
  }

let blsi (ins: Instruction) bld =
  lift bld ins {
    let oprSize = getOperationSize ins
    let struct (dst, src) = transTwoOprs ins bld false
    let tmp = tmpVar bld oprSize
    direct tmp := AST.neg src .& src
    if hasNF ins then
      ()
    else
      direct (regVar bld R.SF) := AST.xthi 1<rt> tmp
      direct (regVar bld R.ZF) := tmp == AST.num0 oprSize
      direct (regVar bld R.CF) := src != AST.num0 oprSize
      direct (regVar bld R.OF) := AST.b0
#if !EMULATION
      direct (regVar bld R.AF) := undefAF
      direct (regVar bld R.PF) := undefPF
#else
      bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
    sized oprSize dst := tmp
  }

/// BLSR clears the lowest set bit of the source. Like the rest of its family
/// it reports whether the source was zero in CF rather than in ZF, which
/// answers about the result.
let blsr (ins: Instruction) bld =
  lift bld ins {
    let oprSize = getOperationSize ins
    let struct (dst, src) = transTwoOprs ins bld false
    let tmp = tmpVar bld oprSize
    direct tmp := (src .- AST.num1 oprSize) .& src
    if hasNF ins then
      ()
    else
      direct (regVar bld R.SF) := AST.xthi 1<rt> tmp
      direct (regVar bld R.ZF) := tmp == AST.num0 oprSize
      direct (regVar bld R.CF) := src == AST.num0 oprSize
      direct (regVar bld R.OF) := AST.b0
#if !EMULATION
      direct (regVar bld R.AF) := undefAF
      direct (regVar bld R.PF) := undefPF
#else
      bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
    sized oprSize dst := tmp
  }

/// BLSMSK fills every bit below the lowest set one, and that bit too: the mask
/// of the bits the source's lowest set bit sits at or above.
let blsmsk (ins: Instruction) bld =
  lift bld ins {
    let oprSize = getOperationSize ins
    let struct (dst, src) = transTwoOprs ins bld false
    let tmp = tmpVar bld oprSize
    direct tmp := (src .- AST.num1 oprSize) <+> src
    if hasNF ins then
      ()
    else
      direct (regVar bld R.SF) := AST.xthi 1<rt> tmp
      direct (regVar bld R.ZF) := AST.b0
      direct (regVar bld R.CF) := src == AST.num0 oprSize
      direct (regVar bld R.OF) := AST.b0
#if !EMULATION
      direct (regVar bld R.AF) := undefAF
      direct (regVar bld R.PF) := undefPF
#else
      bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
    sized oprSize dst := tmp
  }

/// AMD's TBM instructions each join the source to its increment or to its
/// decrement, and take CF from that step alone: an increment carries out only
/// from a source of all ones, a decrement borrows only from zero. SF and ZF
/// follow the result, OF is cleared and AF and PF are left undefined, as the
/// BMI instructions above leave them (AMD64 APM Vol. 3). The source is read
/// once, so that one in memory is loaded once.
let private tbm (ins: Instruction) bld isInc op =
  lift bld ins {
    let oprSize = getOperationSize ins
    let struct (dst, src) = transTwoOprs ins bld false
    let struct (s, tmp) = tmpVars2 bld oprSize
    let one = AST.num1 oprSize
    let step = if isInc then s .+ one else s .- one
    let edge = if isInc then maxNum oprSize else AST.num0 oprSize
    direct s := src
    direct tmp := op s step
    direct (regVar bld R.SF) := AST.xthi 1<rt> tmp
    direct (regVar bld R.ZF) := tmp == AST.num0 oprSize
    direct (regVar bld R.CF) := s == edge
    sized oprSize dst := tmp
    direct (regVar bld R.OF) := AST.b0
#if !EMULATION
    direct (regVar bld R.AF) := undefAF
    direct (regVar bld R.PF) := undefPF
#else
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
  }

/// BLCFILL clears every bit below the lowest clear one.
let blcfill ins bld = tbm ins bld true (fun src inc -> src .& inc)

/// BLCI sets every bit but the lowest clear one.
let blci ins bld = tbm ins bld true (fun src inc -> src .| AST.not inc)

/// BLCIC isolates the lowest clear bit, as a set one.
let blcic ins bld = tbm ins bld true (fun src inc -> AST.not src .& inc)

/// BLCMSK masks the lowest clear bit and every bit below it.
let blcmsk ins bld = tbm ins bld true (fun src inc -> src <+> inc)

/// BLCS sets the lowest clear bit.
let blcs ins bld = tbm ins bld true (fun src inc -> src .| inc)

/// BLSFILL sets every bit below the lowest set one.
let blsfill ins bld = tbm ins bld false (fun src dec -> src .| dec)

/// BLSIC clears the lowest set bit and sets every other.
let blsic ins bld = tbm ins bld false (fun src dec -> AST.not src .| dec)

/// T1MSKC clears the trailing ones and sets every other bit.
let t1mskc ins bld = tbm ins bld true (fun src inc -> AST.not src .| inc)

/// TZMSK masks the trailing zeros.
let tzmsk ins bld = tbm ins bld false (fun src dec -> AST.not src .& dec)

let private bndmov64 (ins: Instruction) bld =
  lift bld ins {
    let struct (dst, src) = getTwoOprs ins
    let struct (dst1, dst2) = transOpr128 ins bld false dst
    let struct (src1, src2) = transOpr128 ins bld false src
    direct dst1 := src1
    direct dst2 := src2
  }

let private bndmov32Aux (ins: Instruction) bld =
  let struct (dst, src) = getTwoOprs ins
  match dst, src with
  | OprReg _, OprReg _ ->
    let struct (dst1, dst2) = transOpr128 ins bld false dst
    let struct (src1, src2) = transOpr128 ins bld false src
    append bld {
      direct dst1 := src1
      direct dst2 := src2
    }
  | OprReg _, OprMem _ ->
    let struct (dst1, dst2) = transOpr128 ins bld false dst
    let src = transOpr ins bld false src
    append bld {
      direct dst1 := AST.xthi 32<rt> src |> AST.zext 64<rt>
      direct dst2 := AST.xtlo 32<rt> src |> AST.zext 64<rt>
    }
  | OprMem _, OprReg _ ->
    let struct (src1, src2) = transOpr128 ins bld false src
    let dst = transOpr ins bld false dst
    append bld {
      direct dst := AST.concat (AST.xtlo 32<rt> src1) (AST.xtlo 32<rt> src2)
    }
  | _ ->
    raise InvalidOperandException

let bndmov32 (ins: Instruction) bld =
  lift bld ins {
    bndmov32Aux ins bld
  }

let bndmov ins bld =
  if is64bit bld then bndmov64 ins bld else bndmov32 ins bld

/// The flags a bit scan leaves undefined. Under EMULATION they are left as
/// their registers hold them, which their being undefined allows, and nothing
/// is owed any more -- the builder is the only thing asked for there, so its
/// type is named rather than left to be read off a use that compilation
/// removed.
let private setBitScanUndefFlags (bld: ILowUIRBuilder) =
#if !EMULATION
  append bld {
    direct (regVar bld R.CF) := undefCF
    direct (regVar bld R.OF) := undefOF
    direct (regVar bld R.AF) := undefAF
    direct (regVar bld R.SF) := undefSF
    direct (regVar bld R.PF) := undefPF
  }
#else
  bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif

#if EMULATION
/// The index of the lowest set bit of a nonzero `t`, or of the highest, which
/// temporary `x` counts up: the bits below the lowest, or the bits up to the
/// highest smeared down from it, less the one.
let private bitIndex bld oprSize isForward t x =
  let one = AST.num1 oprSize
  if isForward then
    buildPopCount bld oprSize x ((t .& AST.neg t) .- one)
  else
    append bld {
      direct x := t
    }
    smearHighBit bld oprSize x
    buildPopCount bld oprSize x x .- one

/// Scans for the lowest set bit, or the highest, without a loop: the index
/// comes from bitIndex, and ZF, the only flag defined, from the source; the
/// destination stays as it was where the source is zero.
let private liftBitScan (ins: Instruction) bld isForward =
  lift bld ins {
    let struct (dst, src) = transTwoOprs ins bld true
    let oprSize = getOperationSize ins
    let zf = regVar bld R.ZF
    let struct (t, x) = tmpVars2 bld oprSize
    direct t := src
    _if bld "Zero" (t == AST.num0 oprSize)
      (block {
        direct zf := AST.b1 })
      (block {
        direct zf := AST.b0
        sized oprSize dst := bitIndex bld oprSize isForward t x })
    setBitScanUndefFlags bld
  }
#else
/// Walks the source a bit at a time until a set bit turns up, and hands back
/// where it was. `isForward` says which end to start from and which way to
/// step; that, and nothing else, is what separates `bsf` from `bsr`.
let private liftBitScan (ins: Instruction) bld isForward =
  lift bld ins {
    let struct (dst, src) = transTwoOprs ins bld true
    let oprSize = getOperationSize ins
    let zf = regVar bld R.ZF
    let t = tmpVar bld oprSize
    let start =
      if isForward then AST.num0 oprSize
      else numOprSize oprSize .- AST.num1 oprSize
    let step =
      if isForward then t .+ AST.num1 oprSize else t .- AST.num1 oprSize
    _if bld "Zero" (src == AST.num0 oprSize)
      (block {
        direct zf := AST.b1
        direct dst := AST.undef oprSize "DEST is undefined." })
      (block {
        direct zf := AST.b0
        direct t := start
        _while bld "Loop" ((AST.xtlo 1<rt> (src >> t)) == AST.b0)
          (block {
            direct t := step })
        sized oprSize dst := t })
    setBitScanUndefFlags bld
  }
#endif

/// Scans for the least significant set bit.
let bsf (ins: Instruction) bld = liftBitScan ins bld true

/// Scans for the most significant set bit.
let bsr (ins: Instruction) bld = liftBitScan ins bld false

let bswap (ins: Instruction) bld =
  lift bld ins {
    let dst = transOneOpr ins bld
    let oprSize = getOperationSize ins
    let cnt = RegType.toByteWidth oprSize |> int
    let t = tmpVar bld oprSize
    let tmps = Array.init cnt (fun _ -> tmpVar bld 8<rt>)
    direct t := dst
    for i in 0 .. cnt - 1 do
      direct (tmps[i]) := AST.extract t 8<rt> (i * 8)
    done
    sized oprSize dst := AST.revConcat (Array.rev tmps)
  }

let private bit ins bitBase bitOffset oprSize =
  match bitBase with
  | Load(Endian = e; Type = t; Addr = expr) ->
    let effAddrSz = getEffAddrSz ins
    let addrOffset, bitOffset = calculateOffset bitOffset oprSize
    let addrOffset = AST.zext effAddrSz addrOffset
    AST.xtlo 1<rt> ((AST.load e t (expr .+ addrOffset)) >> bitOffset)
  | _ ->
    if isVar bitBase then
      AST.xtlo 1<rt> (bitBase >> maskOffset bitOffset oprSize)
    else
      raise InvalidExprException

let bt (ins: Instruction) bld =
  lift bld ins {
    let struct (bitBase, bitOffset) = transTwoOprs ins bld true
    let oprSize = getOperationSize ins
#if EMULATION
    direct (regVar bld R.ZF) := getZFLazy bld
#endif
    direct (regVar bld R.CF) := bit ins bitBase bitOffset oprSize
#if !EMULATION
    direct (regVar bld R.OF) := undefOF
    direct (regVar bld R.SF) := undefSF
    direct (regVar bld R.AF) := undefAF
    direct (regVar bld R.PF) := undefPF
#else
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
  }

let private setBit ins bitBase bitOffset oprSize setValue =
  match bitBase with
  | Load(Endian = e; Type = t; Addr = expr) ->
    let effAddrSz = getEffAddrSz ins
    let addrOffset, bitOffset = calculateOffset bitOffset oprSize
    let addrOffset = AST.zext effAddrSz addrOffset
    let mask = setValue << bitOffset
    let bit = (AST.zext oprSize AST.b1) << bitOffset
    let loadMem = AST.load e t (expr .+ addrOffset)
    direct loadMem := (loadMem .& (getMask oprSize .- bit)) .| mask
  | _ ->
    if isVar bitBase then
      let mask = setValue << maskOffset bitOffset oprSize
      let bit = (AST.zext oprSize AST.b1) << maskOffset bitOffset oprSize
      sized oprSize bitBase := (bitBase .& (getMask oprSize .- bit)) .| mask
    else
      raise InvalidExprException

let bitTest (ins: Instruction) bld setValue =
  lift bld ins {
    let struct (bitBase, bitOffset) = transTwoOprs ins bld true
    let oprSize = getOperationSize ins
    let setValue = AST.zext oprSize setValue
    atomicBeginIfLocked ins bld
#if EMULATION
    direct (regVar bld R.ZF) := getZFLazy bld
#endif
    direct (regVar bld R.CF) := bit ins bitBase bitOffset oprSize
    setBit ins bitBase bitOffset oprSize setValue
#if !EMULATION
    direct (regVar bld R.OF) := undefOF
    direct (regVar bld R.SF) := undefSF
    direct (regVar bld R.AF) := undefAF
    direct (regVar bld R.PF) := undefPF
#else
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
    atomicEndIfLocked ins bld
  }

let btc (ins: Instruction) bld =
  lift bld ins {
    let struct (bitBase, bitOffset) = transTwoOprs ins bld true
    let oprSize = getOperationSize ins
    atomicBeginIfLocked ins bld
#if !EMULATION
    let setValue = AST.zext oprSize (regVar bld R.CF |> AST.not)
#else
    let setValue = AST.zext oprSize (getCFLazy bld |> AST.not)
    direct (regVar bld R.ZF) := getZFLazy bld
#endif
    direct (regVar bld R.CF) := bit ins bitBase bitOffset oprSize
    setBit ins bitBase bitOffset oprSize setValue
#if !EMULATION
    direct (regVar bld R.OF) := undefOF
    direct (regVar bld R.SF) := undefSF
    direct (regVar bld R.AF) := undefAF
    direct (regVar bld R.PF) := undefPF
#else
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
    atomicEndIfLocked ins bld
  }

let btr ins bld = bitTest ins bld AST.b0

let bts ins bld = bitTest ins bld AST.b1

let bzhi (ins: Instruction) bld =
  lift bld ins {
    let struct (dst, src1, src2) = transThreeOprs ins bld false
    let oprSize = getOperationSize ins
    let n = tmpVar bld 8<rt>
    direct n := AST.xtlo 8<rt> src2
    let cond1 = n .< numI32 (RegType.toBitWidth oprSize) 8<rt>
    let cond2 = n .> numI32 ((RegType.toBitWidth oprSize) - 1) 8<rt>
    let tmp = AST.zext oprSize (numI32 (RegType.toBitWidth oprSize) 8<rt> .- n)
    let cf = regVar bld R.CF
    sized oprSize dst := AST.ite cond1 ((src1 << tmp) >> tmp) src1
    if hasNF ins then
      ()
    else
      direct cf := AST.ite cond2 AST.b1 AST.b0
      direct (regVar bld R.SF) := AST.xthi 1<rt> dst
      direct (regVar bld R.ZF) := dst == (AST.num0 oprSize)
      direct (regVar bld R.OF) := AST.b0
#if !EMULATION
      direct (regVar bld R.AF) := undefAF
      direct (regVar bld R.PF) := undefPF
#else
      bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
  }

let call (ins: Instruction) bld =
  lift bld ins {
    let pc = numU64 (ins: Instruction).Address bld.RegType
    let oprSize = getOperationSize ins
#if EMULATION
    setCCOp bld
    bld.ConditionCodeOp <- ConditionCodeOp.TraceStart
#endif
    let struct (target, ispcrel) = transJumpTargetOpr ins bld false pc
    if ispcrel || not (hasStackPtr ins) then
      auxPush oprSize bld (pc .+ numInsLen ins bld)
      AST.interjmp target InterJmpKind.IsCall
    else
      let t = tmpVar bld oprSize (* Use tmpvar because the target can use RSP *)
      direct t := target
      auxPush oprSize bld (pc .+ numInsLen ins bld)
      AST.interjmp t InterJmpKind.IsCall
    return NoEndMark
  }

let convBWQ (ins: Instruction) bld =
  lift bld ins {
    let opr = regVar bld (if is64bit bld then R.RAX else R.EAX)
    let oprSize = getOperationSize ins
    let src = AST.sext oprSize (AST.xtlo (oprSize / 2) opr)
    sized oprSize (AST.xtlo oprSize opr) := src
  }

/// Writes v to one flag by hand. CF is among the flags an operation computed
/// lazily may still owe, with the five this leaves alone, so under EMULATION
/// that promise is settled before CF is written (see adcx); DF and IF are no
/// part of it, and leave it as it stands.
let private writeFlag (ins: Instruction) bld flagReg v =
  lift bld ins {
#if EMULATION
    if flagReg = R.CF && bld.ConditionCodeOp <> ConditionCodeOp.EFlags then
      genDynamicFlagsUpdate bld
    else
      ()
#endif
    direct (regVar bld flagReg) := v
  }

let clearFlag (ins: Instruction) bld flagReg =
  writeFlag ins bld flagReg AST.b0

/// CMC turns CF over and leaves the other flags as they are, which under
/// EMULATION means settling them first (see writeFlag).
let cmc (ins: Instruction) bld =
  lift bld ins {
    let cf = regVar bld R.CF
#if EMULATION
    if bld.ConditionCodeOp <> ConditionCodeOp.EFlags then
      genDynamicFlagsUpdate bld
    else
      ()
#endif
    direct cf := AST.not cf
  }

let private getCondOfCMov opcode bld =
  match opcode with
  | Opcode.CMOVO ->
    regVar bld R.OF
  | Opcode.CMOVNO ->
    regVar bld R.OF == AST.b0
  | Opcode.CMOVB | Opcode.CMOVNAE ->
    regVar bld R.CF
  | Opcode.CMOVAE | Opcode.CMOVNC ->
    regVar bld R.CF == AST.b0
  | Opcode.CMOVZ | Opcode.CMOVE ->
    regVar bld R.ZF
  | Opcode.CMOVNZ ->
    regVar bld R.ZF == AST.b0
  | Opcode.CMOVBE | Opcode.CMOVNA ->
    (regVar bld R.CF) .| (regVar bld R.ZF)
  | Opcode.CMOVA | Opcode.CMOVNBE ->
    ((regVar bld R.CF) .| (regVar bld R.ZF)) == AST.b0
  | Opcode.CMOVS ->
    regVar bld R.SF
  | Opcode.CMOVNS ->
    regVar bld R.SF == AST.b0
  | Opcode.CMOVP ->
    regVar bld R.PF
  | Opcode.CMOVNP | Opcode.CMOVPO ->
    regVar bld R.PF == AST.b0
  | Opcode.CMOVL | Opcode.CMOVNGE ->
    regVar bld R.SF != regVar bld R.OF
  | Opcode.CMOVGE | Opcode.CMOVNL ->
    regVar bld R.SF == regVar bld R.OF
  | Opcode.CMOVLE ->
    (regVar bld R.ZF) .| (regVar bld R.SF != regVar bld R.OF)
  | Opcode.CMOVG ->
    (regVar bld R.ZF == AST.b0) .& (regVar bld R.SF == regVar bld R.OF)
  | _ ->
    raise InvalidOpcodeException

#if EMULATION
/// The sixteen conditions Jcc, SETcc and CMOVcc test, numbered as the low
/// four bits of their encodings.
type private Cond =
  | O = 0
  | NO = 1
  | B = 2
  | AE = 3
  | E = 4
  | NE = 5
  | BE = 6
  | A = 7
  | S = 8
  | NS = 9
  | P = 10
  | NP = 11
  | L = 12
  | GE = 13
  | LE = 14
  | G = 15

/// A condition after a compare or a subtraction, read straight from the two
/// values compared -- the result and the subtrahend left give the minuend
/// back -- where the flags it is defined over would take more to work out.
let private compareCond bld ccOp cond =
  let size = 1 <<< ((int ccOp - int ConditionCodeOp.SUBB) &&& 0b11)
  let rt = RegType.fromByteWidth size
  let b = getCCSrc1 bld rt
  let a = getCCDst bld rt .+ b
  match cond with
  | Cond.B -> a .< b
  | Cond.AE -> a .>= b
  | Cond.BE -> a .<= b
  | Cond.A -> a .> b
  | Cond.L -> a ?< b
  | Cond.GE -> a ?>= b
  | Cond.LE -> a ?<= b
  | Cond.G -> a ?> b
  | _ -> Terminator.impossible ()

/// A condition from the flags it is defined over, as they stand or are owed.
let private flagCond bld cond =
  match cond with
  | Cond.O -> getOFLazy bld
  | Cond.NO -> AST.not (getOFLazy bld)
  | Cond.B -> getCFLazy bld
  | Cond.AE -> AST.not (getCFLazy bld)
  | Cond.E -> getZFLazy bld
  | Cond.NE -> AST.not (getZFLazy bld)
  | Cond.BE -> getCFLazy bld .| getZFLazy bld
  | Cond.A -> AST.not (getCFLazy bld .| getZFLazy bld)
  | Cond.S -> getSFLazy bld
  | Cond.NS -> AST.not (getSFLazy bld)
  | Cond.P -> getPFLazy bld
  | Cond.NP -> AST.not (getPFLazy bld)
  | Cond.L -> getOFLazy bld != getSFLazy bld
  | Cond.GE -> getOFLazy bld == getSFLazy bld
  | Cond.LE -> (getOFLazy bld != getSFLazy bld) .| getZFLazy bld
  | Cond.G -> (getOFLazy bld == getSFLazy bld) .& AST.not (getZFLazy bld)
  | _ -> Terminator.impossible ()

/// Whether a condition orders the two values a compare took, as a less-than
/// or a greater-than does, signed or not.
let private isOrdering cond =
  match cond with
  | Cond.B | Cond.AE | Cond.BE | Cond.A -> true
  | Cond.L | Cond.GE | Cond.LE | Cond.G -> true
  | _ -> false

/// Whether a condition holds: an ordering after a compare straight from the
/// compared values, and anything else from the flags.
let private condLazy (bld: ILowUIRBuilder) cond =
  match bld.ConditionCodeOp with
  | ConditionCodeOp.SUBB | ConditionCodeOp.SUBW | ConditionCodeOp.SUBD
  | ConditionCodeOp.SUBQ when isOrdering cond ->
    compareCond bld bld.ConditionCodeOp cond
  | _ ->
    flagCond bld cond

let private getCondOfCMovLazy opcode bld =
  match opcode with
  | Opcode.CMOVO -> condLazy bld Cond.O
  | Opcode.CMOVNO -> condLazy bld Cond.NO
  | Opcode.CMOVB | Opcode.CMOVNAE -> condLazy bld Cond.B
  | Opcode.CMOVAE | Opcode.CMOVNC -> condLazy bld Cond.AE
  | Opcode.CMOVZ | Opcode.CMOVE -> condLazy bld Cond.E
  | Opcode.CMOVNZ -> condLazy bld Cond.NE
  | Opcode.CMOVBE | Opcode.CMOVNA -> condLazy bld Cond.BE
  | Opcode.CMOVA | Opcode.CMOVNBE -> condLazy bld Cond.A
  | Opcode.CMOVS -> condLazy bld Cond.S
  | Opcode.CMOVNS -> condLazy bld Cond.NS
  | Opcode.CMOVP -> condLazy bld Cond.P
  | Opcode.CMOVNP | Opcode.CMOVPO -> condLazy bld Cond.NP
  | Opcode.CMOVL | Opcode.CMOVNGE -> condLazy bld Cond.L
  | Opcode.CMOVGE | Opcode.CMOVNL -> condLazy bld Cond.GE
  | Opcode.CMOVLE -> condLazy bld Cond.LE
  | Opcode.CMOVG -> condLazy bld Cond.G
  | _ -> raise InvalidOpcodeException
#endif

/// The condition a conditional instruction tests, read off the flags as they
/// stand: through the lazy flags under emulation, and directly otherwise. It
/// is named by the CMOVcc that tests the same one.
let private getCondOf cmovOpcode bld =
#if EMULATION
  getCondOfCMovLazy cmovOpcode bld
#else
  getCondOfCMov cmovOpcode bld
#endif

/// CMOVcc. Its Intel APX form with a new data destination picks between its
/// two sources and writes the whole destination register either way, where
/// the legacy form leaves a 16-bit destination's upper part alone. Intel APX
/// spec 355828, 3.1.3.2.2.
let cmovcc (ins: Instruction) bld =
  lift bld ins {
    let oprSize = getOperationSize ins
    match ins.Operands with
    | ThreeOperands(o1, o2, o3) ->
      let src1 = transOpr ins bld false o2
      let src2 = transOpr ins bld false o3
      let cond = getCondOf ins.Opcode bld
      assignZeroUpper (transOpr ins bld false o1) (AST.ite cond src2 src1)
    | _ ->
      let struct (dst, src) = transTwoOprs ins bld false
      sized oprSize dst := AST.ite (getCondOf ins.Opcode bld) src dst
  }

/// The x86 condition code (Intel SDM Vol. 1, Appendix B) a CFCMOVcc or a
/// SETcc.zu of Intel APX tests.
let private condCodeOf = function
  | Opcode.CFCMOVO | Opcode.SETZUO -> 0
  | Opcode.CFCMOVNO | Opcode.SETZUNO -> 1
  | Opcode.CFCMOVB | Opcode.CFCMOVC | Opcode.CFCMOVNAE
  | Opcode.SETZUB | Opcode.SETZUC | Opcode.SETZUNAE -> 2
  | Opcode.CFCMOVAE | Opcode.CFCMOVNB | Opcode.CFCMOVNC
  | Opcode.SETZUAE | Opcode.SETZUNB | Opcode.SETZUNC -> 3
  | Opcode.CFCMOVE | Opcode.CFCMOVZ | Opcode.SETZUE | Opcode.SETZUZ -> 4
  | Opcode.CFCMOVNE | Opcode.CFCMOVNZ | Opcode.SETZUNE | Opcode.SETZUNZ -> 5
  | Opcode.CFCMOVBE | Opcode.CFCMOVNA | Opcode.SETZUBE | Opcode.SETZUNA -> 6
  | Opcode.CFCMOVA | Opcode.CFCMOVNBE | Opcode.SETZUA | Opcode.SETZUNBE -> 7
  | Opcode.CFCMOVS | Opcode.SETZUS -> 8
  | Opcode.CFCMOVNS | Opcode.SETZUNS -> 9
  | Opcode.CFCMOVP | Opcode.CFCMOVPE | Opcode.SETZUP | Opcode.SETZUPE -> 10
  | Opcode.CFCMOVNP | Opcode.CFCMOVPO | Opcode.SETZUNP | Opcode.SETZUPO -> 11
  | Opcode.CFCMOVL | Opcode.CFCMOVNGE | Opcode.SETZUL | Opcode.SETZUNGE -> 12
  | Opcode.CFCMOVGE | Opcode.CFCMOVNL | Opcode.SETZUGE | Opcode.SETZUNL -> 13
  | Opcode.CFCMOVLE | Opcode.CFCMOVNG | Opcode.SETZULE | Opcode.SETZUNG -> 14
  | Opcode.CFCMOVG | Opcode.CFCMOVNLE | Opcode.SETZUG | Opcode.SETZUNLE -> 15
  | _ -> raise InvalidOpcodeException

/// The CMOVcc that tests the x86 condition code given.
let private cmovOfCondCode = function
  | 0 -> Opcode.CMOVO
  | 1 -> Opcode.CMOVNO
  | 2 -> Opcode.CMOVB
  | 3 -> Opcode.CMOVAE
  | 4 -> Opcode.CMOVZ
  | 5 -> Opcode.CMOVNZ
  | 6 -> Opcode.CMOVBE
  | 7 -> Opcode.CMOVA
  | 8 -> Opcode.CMOVS
  | 9 -> Opcode.CMOVNS
  | 10 -> Opcode.CMOVP
  | 11 -> Opcode.CMOVNP
  | 12 -> Opcode.CMOVL
  | 13 -> Opcode.CMOVGE
  | 14 -> Opcode.CMOVLE
  | _ -> Opcode.CMOVG

/// CFCMOVcc, the conditionally faulting CMOVcc of Intel APX: an operand in
/// memory is touched only where the condition holds, so a fault it would raise
/// otherwise never happens. A register it writes takes the whole register,
/// and where the condition fails a register with nothing else to take is
/// cleared: the first source of the three-operand form, and zero otherwise.
/// A store to memory is simply left out. Intel APX spec 355828, 3.1.3.2.2.
let cfcmovcc (ins: Instruction) bld =
  lift bld ins {
    let oprSize = getOperationSize ins
    let cond = getCondOf (cmovOfCondCode (condCodeOf ins.Opcode)) bld
    match ins.Operands with
    | TwoOperands(o1, o2) when isMemOpr o1 ->
      let src = transOpr ins bld false o2
      _when bld "Store" cond
        (block {
          direct (transOpr ins bld false o1) := src })
    | TwoOperands(o1, o2) ->
      let t = tmpVar bld oprSize
      direct t := AST.num0 oprSize
      _when bld "Move" cond
        (block {
          direct t := transOpr ins bld false o2 })
      assignZeroUpper (transOpr ins bld false o1) t
    | ThreeOperands(o1, o2, o3) ->
      let t = tmpVar bld oprSize
      direct t := transOpr ins bld false o2
      _when bld "Move" cond
        (block {
          direct t := transOpr ins bld false o3 })
      assignZeroUpper (transOpr ins bld false o1) t
    | _ ->
      raise InvalidOperandException
  }

let cmp (ins: Instruction) bld =
  lift bld ins {
    let struct (src1, src2) = transTwoOprs ins bld false
    let oprSize = getOperationSize ins
#if EMULATION
    setCCOperands2 bld src2 (src1 .- src2)
    match oprSize with
    | 8<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.SUBB
    | 16<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.SUBW
    | 32<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.SUBD
    | 64<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.SUBQ
    | _ -> raise InvalidRegTypeException
#else
    let isRhsConst = isConst src2
    let t1 = tmpVar bld oprSize
    let t2 = if isRhsConst then AST.sext oprSize src2 else tmpVar bld oprSize
    let t3 = tmpVar bld oprSize
    direct t1 := src1
    if isRhsConst then () else direct t2 := AST.sext oprSize src2
    direct t3 := t1 .- t2
    let sf = AST.xthi 1<rt> t3
    enumEFLAGS bld t1 t2 t3 oprSize (cfOnSub t1 t2) (ofOnSub t1 t2 t3) sf
#endif
  }

/// The source condition of CCMPscc and CTESTscc. It is an x86 condition code,
/// save that the two which would test PF read always and never instead.
let private getSourceCond bld scc =
  match scc with
  | 0b1010 -> AST.b1
  | 0b1011 -> AST.b0
  | cc -> getCondOf (cmovOfCondCode cc) bld

/// Sets the flags a CMP sets, whether or not the emulator works its flags out
/// lazily: CCMPscc decides which flags to set only as it runs.
let private setCmpFlags bld oprSize src1 src2 =
  let struct (t1, t2, t3) = tmpVars3 bld oprSize
  append bld {
    direct t1 := src1
    direct t2 := AST.sext oprSize src2
    direct t3 := t1 .- t2
  }
  let sf = AST.xthi 1<rt> t3
  enumEFLAGS bld t1 t2 t3 oprSize (cfOnSub t1 t2) (ofOnSub t1 t2 t3) sf

/// Sets the flags a TEST sets, as setCmpFlags does those of a CMP.
let private setTestFlags bld oprSize src1 src2 =
  let t = tmpVar bld oprSize
  append bld {
    direct t := src1 .& AST.sext oprSize src2
    direct (regVar bld R.SF) := AST.xthi 1<rt> t
    direct (regVar bld R.ZF) := t == (AST.num0 oprSize)
    buildPF bld t oprSize None
    direct (regVar bld R.CF) := AST.b0
    direct (regVar bld R.OF) := AST.b0
#if !EMULATION
    direct (regVar bld R.AF) := undefAF
#endif
  }

/// Sets the default flags value a CCMPscc or CTESTscc carries: OF, SF, ZF and
/// CF from the bits of EVEX.[OF,SF,ZF,CF], PF from the one for CF, and AF
/// clear.
let private setDefaultFlags bld (dfv: uint8) =
  let bit n = if (dfv >>> n) &&& 1uy = 1uy then AST.b1 else AST.b0
  append bld {
    direct (regVar bld R.OF) := bit 3
    direct (regVar bld R.SF) := bit 2
    direct (regVar bld R.ZF) := bit 1
    direct (regVar bld R.CF) := bit 0
    direct (regVar bld R.PF) := bit 0
    direct (regVar bld R.AF) := AST.b0
  }

/// CCMPscc and CTESTscc, the conditional CMP and TEST of Intel APX. Where the
/// source condition holds they compare or test as CMP and TEST do; where it
/// does not, the flags take the default value the instruction carries. An
/// operand in memory is read either way, so the sources are read before the
/// condition picks. Intel APX spec 355828, 3.1.3.2.1.
let private condCompare (ins: Instruction) bld setFlags =
  lift bld ins {
    let struct (src1, src2) = transTwoOprs ins bld false
    let oprSize = getOperationSize ins
    let evex = ins.VEXInfo.Value.EVEXPrx.Value
    let struct (t1, t2) = tmpVars2 bld oprSize
    direct t1 := src1
    direct t2 := AST.sext oprSize src2
#if EMULATION
    (* Each branch below settles the flags it writes, and the CTEST one leaves
       AF alone; settle the lazy ones first, so that what it leaves is AF as
       the operation before left it. *)
    if bld.ConditionCodeOp <> ConditionCodeOp.EFlags then
      genDynamicFlagsUpdate bld
    else
      ()
#endif
    let cond = getSourceCond bld (int evex.SCC)
    _if bld "Compare" cond
      (block {
        setFlags bld oprSize t1 t2 })
      (block {
        setDefaultFlags bld evex.DFV })
#if EMULATION
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
  }

let ccmp ins bld = condCompare ins bld setCmpFlags

let ctest ins bld = condCompare ins bld setTestFlags

let private cmpsBody ins bld =
  let oprSize = getOperationSize ins
  let df = regVar bld R.DF
  let si = regVar bld (if is64bit bld then R.RSI else R.ESI)
  let di = regVar bld (if is64bit bld then R.RDI else R.EDI)
  let src1 = AST.loadLE oprSize si
  let src2 = AST.loadLE oprSize di
  let struct (t1, t2, t3) = tmpVars3 bld oprSize
  let amount = numI32 (RegType.toByteWidth oprSize) bld.RegType
  let sf = AST.xthi 1<rt> t3
  append bld {
    direct t1 := src1
    direct t2 := src2
    direct t3 := t1 .- t2
    direct si := AST.ite df (si .- amount) (si .+ amount)
    direct di := AST.ite df (di .- amount) (di .+ amount)
  }
  enumEFLAGS bld t1 t2 t3 oprSize (cfOnSub t1 t2) (ofOnSub t1 t2 t3) sf
#if EMULATION
  bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif

let cmps (ins: Instruction) bld =
  let pref = ins.Prefixes
  let zf = regVar bld R.ZF
  lift bld ins {
    if Prefix.hasREPZ pref then
      strRepeat ins bld cmpsBody (Some(zf == AST.b0))
      return NoEndMark
    elif Prefix.hasREPNZ pref then
      strRepeat ins bld cmpsBody (Some zf)
      return NoEndMark
    else
      cmpsBody ins bld
  }

let cmpxchg (ins: Instruction) bld =
  lift bld ins {
    let struct (dst, src) = transTwoOprs ins bld true
    let oprSize = getOperationSize ins
    atomicBeginIfLocked ins bld
    let t = tmpVar bld oprSize
    let r = tmpVar bld oprSize
    let acc = getRegOfSize bld oprSize grpEAX
    let tAcc = tmpVar bld oprSize
    let cond = tmpVar bld 1<rt>
    let lblEq = label bld "Equal"
    let lblNeq = label bld "NotEqual"
    let lblEnd = label bld "End"
    direct t := dst
    direct tAcc := acc
    direct r := tAcc .- t
    direct cond := tAcc == t
    AST.cjmp cond (AST.jmpDest lblEq) (AST.jmpDest lblNeq)
    AST.lmark lblEq
    direct (regVar bld R.ZF) := AST.b1
    sized oprSize dst := src
    AST.jmp (AST.jmpDest lblEnd)
    AST.lmark lblNeq
    direct (regVar bld R.ZF) := AST.b0
    sized oprSize acc := t
    AST.lmark lblEnd
    direct (regVar bld R.OF) := ofOnSub tAcc t r
    direct (regVar bld R.SF) := AST.xthi 1<rt> r
    buildAF bld tAcc t r oprSize
    buildPF bld r oprSize None
    direct (regVar bld R.CF) := cfOnSub tAcc t
    atomicEndIfLocked ins bld
#if EMULATION
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
  }

let private saveOprMem (bld: ILowUIRBuilder) expr =
  let sz = bld.RegType
  let t = tmpVar bld sz
  match expr with
  | Load(Endian = e; Type = rt; Addr = expr) ->
    append bld {
      direct t := AST.zext sz expr
    }
    AST.load e rt t
  | _ ->
    expr

/// Compares EDX:EAX against a 64-bit memory operand and swaps in ECX:EBX
/// when they match, which is what CMPXCHG8B comes down to.
let private cmpXchg8b ins bld oprSize zf cond =
  append bld {
    let lblEq = label bld "Equal"
    let lblNeq = label bld "NotEqual"
    let lblEnd = label bld "End"
    let dst = transOneOpr ins bld
    let orgDstMem = saveOprMem bld dst
    let eax = regVar bld R.EAX
    let ecx = regVar bld R.ECX
    let edx = regVar bld R.EDX
    let ebx = regVar bld R.EBX
    let t = tmpVar bld oprSize
    direct t := dst
    direct cond := AST.concat edx eax == t
    AST.cjmp cond (AST.jmpDest lblEq) (AST.jmpDest lblNeq)
    AST.lmark lblEq
    direct zf := AST.b1
    direct orgDstMem := AST.concat ecx ebx
    AST.jmp (AST.jmpDest lblEnd)
    AST.lmark lblNeq
    direct zf := AST.b0
    sized 32<rt> eax := AST.xtlo 32<rt> t
    sized 32<rt> edx := AST.xthi 32<rt> t
    direct orgDstMem := t
    AST.lmark lblEnd
  }

/// Compares RDX:RAX against a 128-bit memory operand and swaps in RCX:RBX
/// when they match, which is what CMPXCHG16B comes down to.
let private cmpXchg16b (ins: Instruction) bld zf cond =
  append bld {
    let struct (dstB, dstA) =
      match ins.Operands with
      | OneOperand opr -> transOpr128 ins bld false opr
      | _ -> raise InvalidOperandException
    let orgDstAMem = saveOprMem bld dstA
    let orgDstBMem = saveOprMem bld dstB
    let rax = regVar bld R.RAX
    let rcx = regVar bld R.RCX
    let rdx = regVar bld R.RDX
    let rbx = regVar bld R.RBX
    let struct (t1, t2) = tmpVars2 bld 64<rt>
    direct t1 := dstA
    direct t2 := dstB
    direct cond := (t2 == rdx) .& (t1 == rax)
    direct zf := cond
    direct rax := AST.ite cond rax t1
    direct rdx := AST.ite cond rdx t2
    direct orgDstAMem := AST.ite cond rbx t1
    direct orgDstBMem := AST.ite cond rcx t2
  }

let compareExchangeBytes ins bld =
  lift bld ins {
    let oprSize = getOperationSize ins
    let zf = regVar bld R.ZF
    let cond = tmpVar bld 1<rt>
#if EMULATION
    (* ZF is the only flag this writes; the rest outlive it. While the flags
       are lazy they are a promise about the operation before this one, and
       that promise names ZF too -- so the ZF written below has to end the
       promise, or the next reader recomputes ZF from that earlier operation
       and reads back whatever it would have said.
       A compare-and-swap is followed by a test of exactly that bit, which is
       how leaving it unsettled turns a lock that was taken on the first try
       into a spin that cannot see its own success. *)
    if bld.ConditionCodeOp <> ConditionCodeOp.EFlags then
      genDynamicFlagsUpdate bld
    else
      ()
#endif
    match oprSize with
    | 64<rt> -> cmpXchg8b ins bld oprSize zf cond
    | 128<rt> -> cmpXchg16b ins bld zf cond
    | _ -> raise InvalidOperandSizeException
  }

let convWDQ ins bld =
  lift bld ins {
    let oprSize = getOperationSize ins
    match oprSize, bld.RegType with
    | 16<rt>, _ ->
      let t = tmpVar bld 32<rt>
      let ax = regVar bld R.AX
      let dx = regVar bld R.DX
      direct t := AST.sext 32<rt> ax
      direct dx := AST.xthi 16<rt> t
      direct ax := AST.xtlo 16<rt> t
    | 32<rt>, _ ->
      let t = tmpVar bld 64<rt>
      let eax = regVar bld R.EAX
      let edx = regVar bld R.EDX
      direct t := AST.sext 64<rt> eax
      sized oprSize edx := AST.xthi 32<rt> t
      direct eax := AST.xtlo 32<rt> t
    | 64<rt>, 64<rt> ->
      let rdx = regVar bld R.RDX
      let rax = regVar bld R.RAX
      let cond = AST.extract rax 1<rt> 63
      direct rdx := AST.ite cond (numI32 -1 64<rt>) (AST.num0 64<rt>)
    | _, _ ->
      raise InvalidOperandSizeException
  }

let private bitReflect bld src =
  let oprSize = Expr.typeOf src
  let struct (res, tmp) = tmpVars2 bld oprSize
  append bld {
    direct res := AST.num0 oprSize
    direct tmp := src
  }
  let oSz = int oprSize
  for i in 0 .. oSz - 1 do
    append bld {
      direct (AST.extract res 1<rt> (oSz - 1 - i)) := AST.extract tmp 1<rt> i
    }
  done
  res |> AST.zext 64<rt>

let private mod2 bld dividend divisor divdnSz =
  let divsSz = 33
  let struct (remainder, mask) = tmpVars2 bld 64<rt>
  let divdnSzMask = numI64 ((1L <<< (int divdnSz)) - 1L) 64<rt>
  append bld {
    direct mask := if divdnSz = 64 then getMask 64<rt> else divdnSzMask
  }
  for i in (divdnSz - 1) .. -1 .. divsSz - 1 do
    let shfAmt = numI32 (i + 1 - divsSz) 64<rt>
    let pDivdn = dividend >> shfAmt
    let cond = AST.extract dividend 1<rt> i
    append bld {
      direct remainder := AST.ite cond (pDivdn <+> divisor) pDivdn
    }
    let m = mask >> (numI32 divdnSz 64<rt> .- shfAmt)
    append bld {
      direct dividend := (dividend .& m) .| (remainder << shfAmt)
    }
  done
  dividend |> AST.xtlo 32<rt>

let crc32 (ins: Instruction) bld =
  lift bld ins {
    let struct (dst, src) = transTwoOprs ins bld true
    let divisor = tmpVar bld 64<rt>
    direct divisor := numI64 0x11EDC6F41L 64<rt>
    let srcSz = Expr.typeOf src
    match srcSz with
    | 32<rt> | 16<rt> | 8<rt> ->
      let struct (t1, t2, t3) = tmpVars3 bld 64<rt>
      let struct (t4, t5) = tmpVars2 bld 64<rt>
      let t6 = tmpVar bld 32<rt>
      direct t1 := bitReflect bld src
      direct t2 := bitReflect bld (AST.xtlo 32<rt> dst)
      direct t3 := t1 << numI32 32 64<rt>
      direct t4 := t2 << numI32 (int srcSz) 64<rt>
      direct t5 := t3 <+> t4
      direct t6 := mod2 bld t5 divisor (int srcSz + 32)
      sized 32<rt> dst := bitReflect bld t6
    | 64<rt> ->
      let struct (t1, t2) = tmpVars2 bld 64<rt>
      let struct (t3a, t3b) = tmpVars2 bld 64<rt>
      let struct (t4a, t4b) = tmpVars2 bld 64<rt>
      let struct (t5a, t5b) = tmpVars2 bld 64<rt>
      let t6 = tmpVar bld 32<rt>
      direct t1 := bitReflect bld src
      direct t2 := bitReflect bld (AST.xtlo 32<rt> dst)
      direct t3a := (AST.xtlo 32<rt> t1 |> AST.zext 64<rt>) << numI32 32 64<rt>
      direct t3b := AST.xthi 32<rt> t1 |> AST.zext 64<rt>
      direct t4a := AST.num0 64<rt>
      direct t4b := AST.xtlo 32<rt> t2 |> AST.zext 64<rt>
      direct t5a := t3a <+> t4a
      direct t5b := t3b <+> t4b
      direct t5b := AST.concat (AST.xtlo 32<rt> t5b) (AST.xthi 32<rt> t5a)
      direct t6 := mod2 bld t5b divisor 64
      direct t5a := AST.concat (AST.xtlo 32<rt> t6) (AST.xtlo 32<rt> t5a)
      direct t6 := mod2 bld t5a divisor 64
      sized 32<rt> dst := bitReflect bld t6
    | _ ->
      raise InvalidOperandSizeException
  }

let daa (ins: Instruction) bld =
  lift bld ins {
#if DEBUG
    assert32 bld
#endif
    let al = regVar bld R.AL
    let cf = regVar bld R.CF
    let af = regVar bld R.AF
    let oldAl = tmpVar bld 8<rt>
    let oldCf = tmpVar bld 1<rt>
    let alAnd0f = al .& numI32 0x0f 8<rt>
    let subCond1 = AST.gt alAnd0f (numI32 9 8<rt>)
    let cond1 = tmpVar bld 1<rt>
    let subCond3 = AST.gt oldAl (numI32 0x99 8<rt>)
    let subCond4 = oldCf == AST.b1
    let cond2 = tmpVar bld 1<rt>
    let sf = AST.xthi 1<rt> al
    direct oldAl := al
#if EMULATION
    direct oldCf := getCFLazy bld
#else
    direct oldCf := cf
#endif
    direct cf := AST.b0
#if EMULATION
    direct cond1 := subCond1 .| ((getAFLazy bld) == AST.b1)
#else
    direct cond1 := subCond1 .| (af == AST.b1)
#endif
    direct al := AST.ite cond1 (al .+ numI32 6 8<rt>) al
    direct cf := AST.ite cond1 oldCf cf
    direct af := cond1
    direct cond2 := subCond3 .| subCond4
    direct al := AST.ite cond2 (al .+ numI32 0x60 8<rt>) al
    direct cf := cond2
    enumSZPFlags bld al 8<rt> sf
#if !EMULATION
    direct (regVar bld R.OF) := undefOF
#else
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
  }

let das (ins: Instruction) bld =
  lift bld ins {
#if DEBUG
    assert32 bld
#endif
    let al = regVar bld R.AL
    let cf = regVar bld R.CF
    let af = regVar bld R.AF
    let oldAl = tmpVar bld 8<rt>
    let oldCf = tmpVar bld 1<rt>
    let alAnd0f = al .& numI32 0x0f 8<rt>
    let subCond1 = AST.gt alAnd0f (numI32 9 8<rt>)
    let subCond2 = af == AST.b1
    let cond1 = tmpVar bld 1<rt>
    let subCond3 = AST.gt oldAl (numI32 0x99 8<rt>)
    let subCond4 = oldCf == AST.b1
    let cond2 = tmpVar bld 1<rt>
    let sf = AST.xthi 1<rt> al
    direct oldAl := al
#if EMULATION
    direct oldCf := getCFLazy bld
#else
    direct oldCf := cf
#endif
    direct cf := AST.b0
#if EMULATION
    direct cond1 := subCond1 .| ((getAFLazy bld) == AST.b1)
#else
    direct cond1 := subCond1 .| (af == AST.b1)
#endif
    direct al := AST.ite cond1 (al .- numI32 6 8<rt>) al
    direct cf := AST.ite cond1 oldCf cf
    direct af := cond1
    direct cond2 := subCond3 .| subCond4
    direct al := AST.ite cond2 (al .- numI32 0x60 8<rt>) al
    direct cf := cond2
    enumSZPFlags bld al 8<rt> sf
#if !EMULATION
    direct (regVar bld R.OF) := undefOF
#else
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
  }

let dec (ins: Instruction) bld =
  lift bld ins {
    let dst = transDst ins bld
    let oprSize = getOperationSize ins
    let struct (t1, t2) = tmpVars2 bld oprSize
    atomicBeginIfLocked ins bld
    direct t1 := dst
    direct t2 := (t1 .- AST.num1 oprSize)
    sized oprSize dst := t2
    if hasNF ins then
      ()
    else
#if !EMULATION
      let sf = AST.xthi 1<rt> t2
      direct (regVar bld R.OF) := ofOnSub t1 (AST.num1 oprSize) t2
      enumASZPFlags bld t1 (AST.num1 oprSize) t2 oprSize sf
#else
      (* As for INC: CF stays, the rest is owed. *)
      direct (regVar bld R.CF) := getCFLazy bld
      setCCOperands2 bld (AST.num1 oprSize) t2
      match oprSize with
      | 8<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.DECB
      | 16<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.DECW
      | 32<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.DECD
      | 64<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.DECQ
      | _ -> raise InvalidRegTypeException
#endif
    writeNDD ins bld dst
    atomicEndIfLocked ins bld
  }

let private getDividend bld = function
  | 8<rt> -> regVar bld R.AX
  | 16<rt> -> AST.concat (regVar bld R.DX) (regVar bld R.AX)
  | 32<rt> -> AST.concat (regVar bld R.EDX) (regVar bld R.EAX)
  | 64<rt> -> AST.concat (regVar bld R.RDX) (regVar bld R.RAX)
  | _ -> raise InvalidOperandSizeException

let private checkQuotientDIV oprSize lblAssign lblErr q =
  AST.cjmp (AST.xthi oprSize q == AST.num0 oprSize)
           (AST.jmpDest lblAssign)
           (AST.jmpDest lblErr)

let private checkQuotientIDIV oprSize sz lblAssign lblErr q =
  let amount = numI32 (RegType.toBitWidth oprSize - 1) oprSize
  let mask = AST.num1 oprSize << amount
  let msb = AST.xthi 1<rt> q
  let negRes = q .< (AST.zext sz mask)
  let posRes = q .> (AST.zext sz (mask .- (AST.num1 oprSize)))
  let cond = AST.ite (msb == AST.b1) negRes posRes
  AST.cjmp cond (AST.jmpDest lblErr) (AST.jmpDest lblAssign)

let divideWithConcat opcode oprSize divisor lblAssign lblErr bld =
  let dividend = getDividend bld oprSize
  let sz = Expr.typeOf dividend
  let quotient = tmpVar bld sz
  let remainder = tmpVar bld sz
  match opcode with
  | Opcode.DIV ->
    let divisor = AST.zext sz divisor
    append bld {
      direct quotient := dividend ./ divisor
      direct remainder := dividend .% divisor
      checkQuotientDIV oprSize lblAssign lblErr quotient
    }
  | Opcode.IDIV ->
    let divisor = AST.sext sz divisor
    append bld {
      direct quotient := dividend ?/ divisor
      direct remainder := dividend ?% divisor
      checkQuotientIDIV oprSize sz lblAssign lblErr quotient
    }
  | _ ->
    raise InvalidOpcodeException
  append bld {
    AST.lmark lblAssign
  }
  match oprSize with
  | 8<rt> ->
    append bld {
      direct (regVar bld R.AL) := AST.xtlo oprSize quotient
      direct (regVar bld R.AH) := AST.xtlo oprSize remainder
    }
  | 16<rt> | 32<rt> | 64<rt> ->
    let q = getRegOfSize bld oprSize grpEAX
    let r = getRegOfSize bld oprSize grpEDX
    append bld {
      sized oprSize q := AST.xtlo oprSize quotient
      sized oprSize r := AST.xtlo oprSize remainder
    }
  | _ ->
    raise InvalidOperandSizeException

let div (ins: Instruction) bld =
  lift bld ins {
    let lblAssign = label bld "Assign"
    let lblChk = label bld "Check"
    let lblErr = label bld "DivErr"
    let divisor = transOneOpr ins bld
    let oprSize = getOperationSize ins
    AST.cjmp (divisor == AST.num0 oprSize)
             (AST.jmpDest lblErr)
             (AST.jmpDest lblChk)
    AST.lmark lblErr
    AST.sideEffect (Exception DivideError)
    AST.lmark lblChk
    divideWithConcat ins.Opcode oprSize divisor lblAssign lblErr bld
    if hasNF ins then
      ()
    else
#if !EMULATION
      direct (regVar bld R.CF) := undefCF
      direct (regVar bld R.OF) := undefOF
      direct (regVar bld R.AF) := undefAF
      direct (regVar bld R.SF) := undefSF
      direct (regVar bld R.ZF) := undefZF
      direct (regVar bld R.PF) := undefPF
#else
      bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
  }

let enter ins bld =
  lift bld ins {
    let oSz = getOperationSize ins
    let struct (imm16, imm8) = transTwoOprs ins bld false
    let struct (allocSize, nestingLevel, cnt) = tmpVars3 bld oSz
    let struct (frameTemp, addrSize) = tmpVars2 bld bld.RegType
    let bp = getBasePtr bld
    let sp = getStackPtr bld
    let lblLoop = label bld "Loop"
    let lblCont = label bld "Continue"
    let lblLevelCheck = label bld "NestingLevelCheck"
    let lblLv1 = label bld "NestingLevel1"
    let getAddrSize bitSize =
      if bitSize = 64<rt> then numI32 8 bitSize else numI32 4 bitSize
    direct allocSize := imm16
    direct nestingLevel := imm8 .% (numI32 32 oSz)
    auxPush bld.RegType bld bp
    direct frameTemp := sp
    direct addrSize := getAddrSize bld.RegType
    if imm8 .% (numI32 32 oSz) = (numI32 0 oSz) then
      () (* IR Optimization: Do not add unnecessary IRs *)
    else
      AST.cjmp (nestingLevel == AST.num0 oSz)
               (AST.jmpDest lblCont)
               (AST.jmpDest lblLevelCheck)
      AST.lmark lblLevelCheck
      direct cnt := nestingLevel .- AST.num1 oSz
      AST.cjmp (AST.gt nestingLevel (AST.num1 oSz))
               (AST.jmpDest lblLoop)
               (AST.jmpDest lblLv1)
      AST.lmark lblLoop
      direct bp := bp .- addrSize
      auxPush bld.RegType bld (AST.loadLE bld.RegType bp)
      direct cnt := cnt .- AST.num1 oSz
      AST.cjmp (cnt == AST.num0 oSz)
               (AST.jmpDest lblCont)
               (AST.jmpDest lblLoop)
      AST.lmark lblLv1
      auxPush bld.RegType bld frameTemp
      AST.lmark lblCont
    direct bp := frameTemp
    direct sp := sp .- AST.zext bld.RegType allocSize
  }

let private oneOperandImul ins bld oprSize src =
  match oprSize with
  | 8<rt> ->
    let mulSize = oprSize * 2
    let t = tmpVar bld mulSize
    let cond = AST.sext mulSize (AST.xtlo oprSize t) == t
    append bld {
      direct t := AST.sext mulSize (regVar bld R.AL) .* AST.sext mulSize src
      sized oprSize (regVar bld R.AX) := t
      if hasNF ins then
        ()
      else
        direct (regVar bld R.CF) := cond == AST.b0
        direct (regVar bld R.OF) := cond == AST.b0
    }
  | 16<rt> | 32<rt> | 64<rt> ->
    (* The double-width product now includes 64x64->128 (mulSize = 128<rt>),
       which the evaluator holds directly, so a single sign-extended multiply
       replaces the former hand-rolled 32-bit decomposition. *)
    let mulSize = oprSize * 2
    let t = tmpVar bld mulSize
    let cond = AST.sext mulSize (AST.xtlo oprSize t) == t
    let r1 = getRegOfSize bld oprSize grpEDX
    let r2 = getRegOfSize bld oprSize grpEAX
    append bld {
      direct t := AST.sext mulSize r2 .* AST.sext mulSize src
      sized oprSize r1 := AST.xthi oprSize t
      sized oprSize r2 := AST.xtlo oprSize t
      if hasNF ins then
        ()
      else
        direct (regVar bld R.CF) := cond == AST.b0
        direct (regVar bld R.OF) := cond == AST.b0
    }
  | _ ->
    raise InvalidOperandSizeException

/// IMUL with an explicit destination. Intel APX gives one form a new data
/// destination and another a zeroed upper part (IMULZU); either way the
/// product is written to the whole register.
let private operandsImul ins bld oprSize dst src1 src2 =
  match oprSize with
  | 8<rt> | 16<rt> | 32<rt> | 64<rt> ->
    (* doubleWidth reaches 128<rt> for the 64-bit form, which the evaluator now
       holds, so the one sign-extended multiply covers every operand size. *)
    let doubleWidth = oprSize * 2
    let t = tmpVar bld doubleWidth
    let cond = (AST.sext doubleWidth dst) != t
    append bld {
      direct t := AST.sext doubleWidth src1 .* AST.sext doubleWidth src2
      if hasND ins then
        assignZeroUpper dst (AST.xtlo oprSize t)
      else
        sized oprSize dst := AST.xtlo oprSize t
      if hasNF ins then
        ()
      else
        direct (regVar bld R.CF) := cond
        direct (regVar bld R.OF) := cond
    }
  | _ ->
    raise InvalidOperandSizeException

let private buildMulBody ins bld =
  let oprSize = getOperationSize ins
  match ins.Operands with
  | OneOperand op ->
    let src = transOpr ins bld false op
    oneOperandImul ins bld oprSize src
  | TwoOperands(o1, o2) ->
    let dst = transOpr ins bld false o1
    let src = transOpr ins bld false o2
    operandsImul ins bld oprSize dst dst src
  | ThreeOperands(o1, o2, o3) ->
    let dst = transOpr ins bld false o1
    let src1 = transOpr ins bld false o2
    let src2 = transOpr ins bld false o3
    operandsImul ins bld oprSize dst src1 src2
  | _ ->
    raise InvalidOperandException

let imul (ins: Instruction) bld =
  lift bld ins {
    buildMulBody ins bld
    if hasNF ins then
      ()
    else
#if !EMULATION
      direct (regVar bld R.SF) := undefSF
      direct (regVar bld R.ZF) := undefZF
      direct (regVar bld R.AF) := undefAF
      direct (regVar bld R.PF) := undefPF
#else
      bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
  }

let inc (ins: Instruction) bld =
  lift bld ins {
    let dst = transDst ins bld
    let oprSize = getOperationSize ins
    let struct (t1, t2, t3) = tmpVars3 bld oprSize
    atomicBeginIfLocked ins bld
    direct t1 := dst
    direct t2 := AST.num1 oprSize
    direct t3 := (t1 .+ t2)
    sized oprSize dst := t3
    if hasNF ins then
      ()
    else
#if !EMULATION
      let struct (ofl, sf) = osfOnAdd t1 t2 t3 bld
      direct (regVar bld R.OF) := ofl
      enumASZPFlags bld t1 t2 t3 oprSize sf
#else
      (* CF outlives an increment as the operation before it left it, in its
         register; the other flags the increment owes, worked out where they
         are read. *)
      direct (regVar bld R.CF) := getCFLazy bld
      setCCOperands2 bld t1 t3
      match oprSize with
      | 8<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.INCB
      | 16<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.INCW
      | 32<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.INCD
      | 64<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.INCQ
      | _ -> raise InvalidRegTypeException
#endif
    writeNDD ins bld dst
    atomicEndIfLocked ins bld
  }

let interrupt ins bld =
  match transOneOpr ins bld with
  | Num(Value = n) ->
    Interrupt(n.ToInt32())
    |> sideEffects ins bld
  | _ ->
    raise InvalidOperandException

/// Lifts INTO, which takes no operand: it raises the overflow exception (#OF,
/// vector 4) when OF is set and falls through otherwise.
let into (ins: Instruction) bld =
  lift bld ins {
    let lblTrap = label bld "Trap"
    let lblEnd = label bld "End"
#if EMULATION
    let cond = condLazy bld Cond.O
    setCCOp bld
    bld.ConditionCodeOp <- ConditionCodeOp.TraceStart
#else
    let cond = regVar bld R.OF
#endif
    AST.cjmp cond (AST.jmpDest lblTrap) (AST.jmpDest lblEnd)
    AST.lmark lblTrap
    AST.sideEffect (Interrupt 4)
    AST.lmark lblEnd
  }

let private getCondOfJcc (ins: Instruction) (bld: ILowUIRBuilder) =
#if DEBUG
  if bld.RegType = 64<rt> && (getOperationSize ins) = 16<rt> then
    Terminator.impossible ()
  else
    ()
#endif
  match ins.Opcode with
  | Opcode.JO ->
    regVar bld R.OF
  | Opcode.JNO ->
    regVar bld R.OF == AST.b0
  | Opcode.JB ->
    regVar bld R.CF
  | Opcode.JNB ->
    regVar bld R.CF == AST.b0
  | Opcode.JZ ->
    regVar bld R.ZF
  | Opcode.JNZ | Opcode.JNE ->
    regVar bld R.ZF == AST.b0
  | Opcode.JBE ->
    (regVar bld R.CF) .| (regVar bld R.ZF)
  | Opcode.JA ->
    ((regVar bld R.CF) .| (regVar bld R.ZF)) == AST.b0
  | Opcode.JS ->
    regVar bld R.SF
  | Opcode.JNS ->
    regVar bld R.SF == AST.b0
  | Opcode.JP | Opcode.JPE ->
    regVar bld R.PF
  | Opcode.JNP ->
    regVar bld R.PF == AST.b0
  | Opcode.JL ->
    regVar bld R.SF != regVar bld R.OF
  | Opcode.JNL ->
    regVar bld R.SF == regVar bld R.OF
  | Opcode.JLE | Opcode.JNG ->
    (regVar bld R.ZF) .|
                  (regVar bld R.SF != regVar bld R.OF)
  | Opcode.JG | Opcode.JNLE ->
    (regVar bld R.ZF == AST.b0) .&
                 (regVar bld R.SF == regVar bld R.OF)
  | Opcode.JCXZ ->
    (regVar bld R.CX) == (AST.num0 bld.RegType)
  | Opcode.JECXZ ->
    let sz = bld.RegType
    (AST.cast CastKind.ZeroExt sz (regVar bld R.ECX)) == (AST.num0 sz)
  | Opcode.JRCXZ ->
    (regVar bld R.RCX) == (AST.num0 bld.RegType)
  | _ ->
    raise InvalidOpcodeException

#if EMULATION
let private getCondOfJccLazy (ins: Instruction) (bld: ILowUIRBuilder) =
#if DEBUG
  if bld.RegType = 64<rt> && (getOperationSize ins) = 16<rt> then
    Terminator.impossible ()
  else
    ()
#endif
  let zero = AST.num0 bld.RegType
  match ins.Opcode with
  | Opcode.JO -> condLazy bld Cond.O
  | Opcode.JNO -> condLazy bld Cond.NO
  | Opcode.JB -> condLazy bld Cond.B
  | Opcode.JNB -> condLazy bld Cond.AE
  | Opcode.JZ -> condLazy bld Cond.E
  | Opcode.JNZ | Opcode.JNE -> condLazy bld Cond.NE
  | Opcode.JBE -> condLazy bld Cond.BE
  | Opcode.JA -> condLazy bld Cond.A
  | Opcode.JS -> condLazy bld Cond.S
  | Opcode.JNS -> condLazy bld Cond.NS
  | Opcode.JP | Opcode.JPE -> condLazy bld Cond.P
  | Opcode.JNP -> condLazy bld Cond.NP
  | Opcode.JL -> condLazy bld Cond.L
  | Opcode.JNL -> condLazy bld Cond.GE
  | Opcode.JLE | Opcode.JNG -> condLazy bld Cond.LE
  | Opcode.JG | Opcode.JNLE -> condLazy bld Cond.G
  | Opcode.JCXZ -> regVar bld R.CX == zero
  | Opcode.JECXZ -> AST.zext bld.RegType (regVar bld R.ECX) == zero
  | Opcode.JRCXZ -> regVar bld R.RCX == zero
  | _ -> raise InvalidOpcodeException
#endif

let jcc (ins: Instruction) bld =
  lift bld ins {
    let pc = numU64 ins.Address bld.RegType
    let jmpTarget = pc .+ transOneOpr ins bld
#if EMULATION
    let cond = getCondOfJccLazy ins bld
    setCCOp bld
    bld.ConditionCodeOp <- ConditionCodeOp.TraceStart
#else
    let cond = getCondOfJcc ins bld
#endif
    let fallThrough = pc .+ numInsLen ins bld
    AST.intercjmp cond jmpTarget fallThrough
    return NoEndMark
  }

let jmp (ins: Instruction) bld =
  lift bld ins {
#if EMULATION
    setCCOp bld
    bld.ConditionCodeOp <- ConditionCodeOp.TraceStart
#endif
    let pc = numU64 (ins: Instruction).Address bld.RegType
    let struct (target, _) = transJumpTargetOpr ins bld false pc
    AST.interjmp target InterJmpKind.Base
    return NoEndMark
  }

let lahf (ins: Instruction) bld =
  lift bld ins {
    let t = tmpVar bld 8<rt>
    let ah = regVar bld R.AH
#if EMULATION
    (* LAHF reads five flags, so whatever is still owed is settled first. *)
    if bld.ConditionCodeOp <> ConditionCodeOp.EFlags then
      genDynamicFlagsUpdate bld
    else
      ()
#endif
    let cf = AST.zext 8<rt> (regVar bld R.CF)
    let pf = AST.zext 8<rt> (regVar bld R.PF)
    let af = AST.zext 8<rt> (regVar bld R.AF)
    let zf = AST.zext 8<rt> (regVar bld R.ZF)
    let sf = AST.zext 8<rt> (regVar bld R.SF)
    direct t := numI32 2 8<rt>
    direct t := t .| cf
    direct t := t .| (pf << numI32 2 8<rt>)
    direct t := t .| (af << numI32 4 8<rt>)
    direct t := t .| (zf << numI32 6 8<rt>)
    direct t := t .| (sf << numI32 7 8<rt>)
    direct ah := t
  }

let private unwrapLeaSrc = function
  | Load(Addr = BinOp(Op = BinOpType.ADD; Left = e; Right = Num(Value = n)))
    when n.IsZero -> e
  | Load(Addr = expr) -> expr
  | _ -> Terminator.impossible ()

let lea (ins: Instruction) bld =
  lift bld ins {
    let struct (dst, src) = transTwoOprs ins bld false
    let oprSize = getOperationSize ins
    let src = unwrapLeaSrc src
    let addrSize = getEffAddrSz ins
    match oprSize, addrSize with
    | 16<rt>, 16<rt> | 32<rt>, 32<rt> | 64<rt>, 64<rt> ->
      sized oprSize dst := src
    | 16<rt>, 32<rt> | 16<rt>, 64<rt> ->
      sized oprSize dst := AST.xtlo 16<rt> src
    | 32<rt>, 16<rt> ->
      sized oprSize dst := AST.zext 32<rt> src
    | 32<rt>, 64<rt> ->
      sized oprSize dst := AST.xtlo 32<rt> src
    | 64<rt>, 32<rt> ->
      sized oprSize dst := AST.zext 64<rt> src
    | _ ->
      raise InvalidOperandSizeException
  }

let leave (ins: Instruction) bld =
  lift bld ins {
    let sp = getStackPtr bld
    let bp = getBasePtr bld
    direct sp := bp
    auxPop bld.RegType bld bp
  }

let private lodsBody ins bld =
  append bld {
    let oprSize = getOperationSize ins
    let df = regVar bld R.DF
    let si = regVar bld (if is64bit bld then R.RSI else R.ESI)
    let dst = getRegOfSize bld oprSize grpEAX
    let amount = numI32 (RegType.toByteWidth oprSize) bld.RegType
    direct dst := AST.loadLE oprSize si
    direct si := AST.ite df (si .- amount) (si .+ amount)
  }

let lods (ins: Instruction) bld =
  lift bld ins {
    if Prefix.hasREP ins.Prefixes then
      strRepeat ins bld lodsBody None
      return NoEndMark
    else
      lodsBody ins bld
  }

let loop (ins: Instruction) bld =
  lift bld ins {
    let dst = transOneOpr ins bld
    let addrSize = getEffAddrSz ins
    let pc = getInstrPtr bld
    let count, cntSize =
      if addrSize = 32<rt> then regVar bld R.ECX, 32<rt>
      elif addrSize = 64<rt> then regVar bld R.RCX, 64<rt>
      else regVar bld R.CX, 16<rt>
#if EMULATION
    let zf = getZFLazy bld
#else
    let zf = regVar bld R.ZF
#endif
    direct count := count .- AST.num1 cntSize
    let branchCond =
      match ins.Opcode with
      | Opcode.LOOP -> count != AST.num0 cntSize
      | Opcode.LOOPE -> (zf == AST.b1) .& (count != AST.num0 cntSize)
      | Opcode.LOOPNE -> (zf == AST.b0) .& (count != AST.num0 cntSize)
      | _ -> raise InvalidOpcodeException
    let fallThrough = pc .+ numInsLen ins bld
    let jumpTarget =
      if addrSize = 16<rt> then pc .& numI32 0xFFFF 32<rt>
      else pc .+ AST.sext bld.RegType dst
    AST.intercjmp branchCond jumpTarget fallThrough
    return NoEndMark
  }

let lzcnt ins bld =
  lift bld ins {
    let oprSize = getOperationSize ins
    let struct (dst, src) = transTwoOprs ins bld true
    let x = tmpVar bld oprSize
    let n = AST.num0 oprSize
    let struct (mask1, mask2, mask3) = popCountMasks oprSize
    let bits = RegType.toBitWidth oprSize
    direct x := src
    smearHighBit bld oprSize x
    direct x := x .- ((x >> numI32 1 oprSize) .& mask1)
    direct x := ((x >> numI32 2 oprSize) .& mask2) .+ (x .& mask2)
    direct x := ((x >> numI32 4 oprSize) .+ x) .& mask3
    sumByteCounts bld oprSize x
    let ones = x .& numI32 (bits * 2 - 1) oprSize
    sized oprSize dst := numI32 bits oprSize .- ones
    if hasNF ins then
      ()
    else
      let width = numI32 bits oprSize
      direct (regVar bld R.CF) := dst == width
      direct (regVar bld R.ZF) := dst == n
#if !EMULATION
      direct (regVar bld R.OF) := undefOF
      direct (regVar bld R.SF) := undefSF
      direct (regVar bld R.PF) := undefPF
      direct (regVar bld R.AF) := undefAF
#else
      bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
  }

let mov (ins: Instruction) bld =
  lift bld ins {
    let struct (dst, src) = transTwoOprs ins bld false
    let oprSize = getOperationSize ins
    (* MOV Sreg, r/m64 names a whole register and keeps only the selector-wide
       half of it, so here alone the source is wider than the operation. *)
    let src =
      if Expr.typeOf src > oprSize then AST.xtlo oprSize src
      else AST.zext oprSize src
    sized oprSize dst := src
  }

let movbe (ins: Instruction) bld =
  lift bld ins {
    let struct (dst, src) = transTwoOprs ins bld false
    let oprSize = getOperationSize ins
    let cnt = RegType.toByteWidth oprSize |> int
    let t = tmpVar bld oprSize
    let tmps = Array.init cnt (fun _ -> tmpVar bld 8<rt>)
    direct t := src
    for i in 0 .. cnt - 1 do
      direct (tmps[i]) := AST.extract t 8<rt> (i * 8)
    done
    sized oprSize dst := AST.revConcat (Array.rev tmps)
  }

let private movsBody ins bld =
  append bld {
    let oprSize = getOperationSize ins
    let df = regVar bld R.DF
    let si = regVar bld (if is64bit bld then R.RSI else R.ESI)
    let di = regVar bld (if is64bit bld then R.RDI else R.EDI)
    let amount = numI32 (RegType.toByteWidth oprSize) bld.RegType
    direct (AST.loadLE oprSize di) := AST.loadLE oprSize si
    direct si := AST.ite df (si .- amount) (si .+ amount)
    direct di := AST.ite df (di .- amount) (di .+ amount)
  }

let movs (ins: Instruction) bld =
  lift bld ins {
    if Prefix.hasREP ins.Prefixes then
      strRepeatMove ins bld movsBody "RepMovs"
      return NoEndMark
    else
      movsBody ins bld
  }

let movsx (ins: Instruction) bld =
  lift bld ins {
    let struct (dst, src) = transTwoOprs ins bld false
    let oprSize = getOperationSize ins
    sized oprSize dst := AST.sext oprSize src
  }

let movzx (ins: Instruction) bld =
  lift bld ins {
    let struct (dst, src) = transTwoOprs ins bld false
    let oprSize = getOperationSize ins
    sized oprSize dst := AST.zext oprSize src
  }

/// Sets the flags a MUL leaves behind: CF and OF both say whether the upper
/// half of the product carries anything, and the rest are undefined.
let private setMulFlags bld oprSize t cond =
  append bld {
    direct cond := AST.xthi oprSize t != (AST.num0 oprSize)
    direct (regVar bld R.CF) := cond
    direct (regVar bld R.OF) := cond
#if !EMULATION
    direct (regVar bld R.SF) := undefSF
    direct (regVar bld R.ZF) := undefZF
    direct (regVar bld R.AF) := undefAF
    direct (regVar bld R.PF) := undefPF
#else
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
  }

let mul ins bld =
  lift bld ins {
    let oprSize = getOperationSize ins
    match oprSize with
    | 8<rt> ->
      let dblWidth = oprSize * 2
      let src1 = AST.zext dblWidth (getRegOfSize bld oprSize grpEAX)
      let src2 = AST.zext dblWidth (transOneOpr ins bld)
      let t = tmpVar bld dblWidth
      direct t := src1 .* src2
      let cond = tmpVar bld 1<rt>
      direct (regVar bld R.AX) := t
      if hasNF ins then () else setMulFlags bld oprSize t cond
    | 16<rt> | 32<rt> | 64<rt> ->
      (* dblWidth reaches 128<rt> for the 64-bit form, which the evaluator holds
         directly, so one zero-extended multiply replaces the former hand-rolled
         32-bit decomposition. *)
      let dblWidth = oprSize * 2
      let edx = getRegOfSize bld oprSize grpEDX
      let eax = getRegOfSize bld oprSize grpEAX
      let src1 = AST.zext dblWidth eax
      let src2 = AST.zext dblWidth (transOneOpr ins bld)
      let t = tmpVar bld dblWidth
      direct t := src1 .* src2
      let cond = tmpVar bld 1<rt>
      sized oprSize edx := AST.xthi oprSize t
      sized oprSize eax := AST.xtlo oprSize t
      if hasNF ins then () else setMulFlags bld oprSize t cond
    | _ ->
      raise InvalidOperandSizeException
  }

let mulx ins bld =
  lift bld ins {
    let oprSize = getOperationSize ins
    match oprSize with
    | 32<rt> ->
      let struct (dst1, dst2, src) = transThreeOprs ins bld false
      let dblWidth = oprSize * 2
      let src1 = AST.zext dblWidth (getRegOfSize bld oprSize grpEDX)
      let src2 = AST.zext dblWidth src
      let t = tmpVar bld dblWidth
      direct t := src1 .* src2
      sized oprSize dst2 := AST.xtlo 32<rt> t
      sized oprSize dst1 := AST.xthi 32<rt> t
    | 64<rt> ->
      let struct (dst1, dst2, src) = transThreeOprs ins bld false
      let src1 = getRegOfSize bld oprSize grpEDX
      let struct (hiSrc1, loSrc1, hiSrc, loSrc) = tmpVars4 bld 64<rt>
      let struct (tHigh, tLow) = tmpVars2 bld 64<rt>
      let n32 = numI32 32 64<rt>
      let mask = numI64 0xFFFFFFFFL 64<rt>
      direct hiSrc1 := (src1 >> n32) .& mask (* SRC1[63:32] *)
      direct loSrc1 := src1 .& mask (* SRC1[31:0] *)
      direct hiSrc := (src >> n32) .& mask (* SRC[63:32] *)
      direct loSrc := src .& mask (* SRC[31:0] *)
      let pHigh = hiSrc1 .* hiSrc
      let pMid = (hiSrc1 .* loSrc) .+ (loSrc1 .* hiSrc)
      let pLow = (loSrc1 .* loSrc)
      let high = pHigh .+ ((pMid .+ (pLow >> n32)) >> n32)
      let low = pLow .+ ((pMid .& mask) << n32)
      let isOverflow =
        hiSrc1 .* loSrc .> numI64 0xffffffff_ffffffffL 64<rt> .- loSrc1 .* hiSrc
      let carry = AST.ite isOverflow (numI64 0x100000000L 64<rt>)
                                     (AST.num0 64<rt>)
      direct tHigh := high .+ carry
      direct tLow := low
      sized oprSize dst2 := tLow
      sized oprSize dst1 := tHigh
    | _ ->
      raise InvalidOperandSizeException
  }

let neg (ins: Instruction) bld =
  lift bld ins {
    let dst = transDst ins bld
    let oprSize = getOperationSize ins
    let t = tmpVar bld oprSize
    let zero = AST.num0 oprSize
    direct t := dst
    sized oprSize dst := AST.neg t
    if hasNF ins then
      ()
    else
#if EMULATION
      setCCOperands2 bld t dst
      match oprSize with
      | 8<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.SUBB
      | 16<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.SUBW
      | 32<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.SUBD
      | 64<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.SUBQ
      | _ -> raise InvalidRegTypeException
#else
      let sf = AST.xthi 1<rt> dst
      let cf = cfOnSub zero t
      let ofl = ofOnSub zero t dst
      enumEFLAGS bld zero t dst oprSize cf ofl sf
#endif
    writeNDD ins bld dst
  }

let nop (ins: Instruction) bld =
  lift bld ins { () }

let not (ins: Instruction) bld =
  lift bld ins {
    let dst = transDst ins bld
    let oprSize = getOperationSize ins
    sized oprSize dst := AST.unop UnOpType.NOT dst
    writeNDD ins bld dst
  }

let logOr (ins: Instruction) bld =
  lift bld ins {
    let struct (dst, src) = transDstSrc ins bld
    let oprSize = getOperationSize ins
    atomicBeginIfLocked ins bld
    sized oprSize dst := dst .| src
    if hasNF ins then
      ()
    else
#if EMULATION
      setCCDst bld dst
      match oprSize with
      | 8<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.LOGICB
      | 16<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.LOGICW
      | 32<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.LOGICD
      | 64<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.LOGICQ
      | _ -> raise InvalidRegTypeException
#else
      let sf = AST.xthi 1<rt> dst
      direct (regVar bld R.CF) := AST.b0
      direct (regVar bld R.OF) := AST.b0
      enumSZPFlags bld dst oprSize sf
      direct (regVar bld R.AF) := undefAF
#endif
    writeNDD ins bld dst
    atomicEndIfLocked ins bld
  }

let pdep (ins: Instruction) bld =
  lift bld ins {
    let struct (dst, src1, src2) = transThreeOprs ins bld false
    let oprSize = getOperationSize ins
    let struct (temp, mask, dest) = tmpVars3 bld oprSize
    let cond = tmpVar bld 1<rt>
    let k = tmpVar bld oprSize
    direct temp := src1
    direct mask := src2
    direct dest := AST.num0 oprSize
    direct k := AST.num0 oprSize
    for i in 0 .. (int oprSize) - 1 do
      direct cond := AST.extract mask 1<rt> i
      let tempk = (temp >> k) |> AST.xtlo 1<rt>
      direct (AST.extract dest 1<rt> i) := AST.ite cond tempk AST.b0
      direct k := AST.ite cond (k .+ AST.num1 oprSize) k
    done
    sized oprSize dst := dest
  }

let pext (ins: Instruction) bld =
  lift bld ins {
    let struct (dst, src, mask) = transThreeOprs ins bld false
    let oSz = getOperationSize ins
    let struct (t, k) = tmpVars2 bld oSz
    let cond = tmpVar bld 1<rt>
    direct t := AST.num0 oSz
    direct k := AST.num0 oSz
    for i in 0 .. (int oSz) - 1 do
      direct cond := AST.extract mask 1<rt> i
      let extSrc = AST.zext oSz (AST.extract src 1<rt> i)
      direct t := t .| (AST.ite cond (extSrc << k) t)
      direct k := k .+ (AST.zext oSz cond)
    done
    sized oSz dst := t
  }

let pop (ins: Instruction) bld =
  lift bld ins {
    let dst = transOneOpr ins bld
    let oprSize = getOperationSize ins
    auxPop oprSize bld dst
  }

/// POP2 of Intel APX pops two registers at once, the first operand first.
/// Intel APX spec 355828, 3.1.3.1.1.
let pop2 (ins: Instruction) bld =
  lift bld ins {
    let struct (dst1, dst2) = transTwoOprs ins bld false
    auxPop 64<rt> bld dst1
    auxPop 64<rt> bld dst2
  }

let popa (ins: Instruction) bld oprSize =
  lift bld ins {
    let sp = regVar bld R.ESP
    let di = if oprSize = 32<rt> then R.EDI else R.DI
    let si = if oprSize = 32<rt> then R.ESI else R.SI
    let bp = if oprSize = 32<rt> then R.EBP else R.BP
    let bx = if oprSize = 32<rt> then R.EBX else R.BX
    let dx = if oprSize = 32<rt> then R.EDX else R.DX
    let cx = if oprSize = 32<rt> then R.ECX else R.CX
    let ax = if oprSize = 32<rt> then R.EAX else R.AX
    auxPop oprSize bld (regVar bld di)
    auxPop oprSize bld (regVar bld si)
    auxPop oprSize bld (regVar bld bp)
    direct sp := sp .+ (numI32 (int oprSize / 8) 32<rt>)
    auxPop oprSize bld (regVar bld bx)
    auxPop oprSize bld (regVar bld dx)
    auxPop oprSize bld (regVar bld cx)
    auxPop oprSize bld (regVar bld ax)
  }

let popcnt (ins: Instruction) bld =
  lift bld ins {
    let lblLoop = label bld "Loop"
    let lblExit = label bld "Exit"
    let lblLoopCond = label bld "LoopCond"
    let struct (dst, src) = transTwoOprs ins bld false
    let oprSize = getOperationSize ins
    let max = numI32 (RegType.toBitWidth oprSize) oprSize
    let struct (i, count, orgSrc) = tmpVars3 bld oprSize
    direct i := AST.num0 oprSize
    direct count := AST.num0 oprSize
    direct orgSrc := src
    AST.lmark lblLoopCond
    AST.cjmp (i .< max) (AST.jmpDest lblLoop) (AST.jmpDest lblExit)
    AST.lmark lblLoop
    let cond = (AST.xtlo 1<rt> (src >> i)) == AST.b1
    direct count := AST.ite cond (count .+ AST.num1 oprSize) count
    direct i := i .+ AST.num1 oprSize
    AST.jmp (AST.jmpDest lblLoopCond)
    AST.lmark lblExit
    sized oprSize dst := count
    if hasNF ins then
      ()
    else
      direct (regVar bld R.OF) := AST.b0
      direct (regVar bld R.SF) := AST.b0
      direct (regVar bld R.ZF) := orgSrc == AST.num0 oprSize
      direct (regVar bld R.AF) := AST.b0
      direct (regVar bld R.CF) := AST.b0
      direct (regVar bld R.PF) := AST.b0
#if EMULATION
      bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
  }

let popf ins bld =
  lift bld ins {
    let oprSize = getOperationSize ins
    let t = tmpVar bld oprSize
    auxPop oprSize bld t
    direct (regVar bld R.OF) := AST.extract t 1<rt> 11
    direct (regVar bld R.DF) := AST.extract t 1<rt> 10
    direct (regVar bld R.IF) := AST.extract t 1<rt> 9
    direct (regVar bld R.TF) := AST.extract t 1<rt> 8
    direct (regVar bld R.SF) := AST.extract t 1<rt> 7
    direct (regVar bld R.ZF) := AST.extract t 1<rt> 6
    direct (regVar bld R.AF) := AST.extract t 1<rt> 4
    direct (regVar bld R.PF) := AST.extract t 1<rt> 2
    direct (regVar bld R.CF) := AST.xtlo 1<rt> t
#if EMULATION
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
  }

let inline private padPushExpr oprSize opr =
  match opr with
  | Var(RegisterID = s) ->
    if isSegReg <| Register.ofRegID s then AST.zext oprSize opr else opr
  | Num(_) ->
    AST.sext oprSize opr
  | _ ->
    opr

let push (ins: Instruction) bld =
  lift bld ins {
    let src = transOneOpr ins bld
    let oprSize = getOperationSize ins
    if hasStackPtr ins then
      let t = tmpVar bld oprSize
      direct t := padPushExpr oprSize src
      auxPush oprSize bld (padPushExpr oprSize t)
    else
      auxPush oprSize bld (padPushExpr oprSize src)
  }

/// PUSH2 of Intel APX pushes two registers at once, the first operand first,
/// which POP2 undoes. Intel APX spec 355828, 3.1.3.1.1.
let push2 (ins: Instruction) bld =
  lift bld ins {
    let struct (src1, src2) = transTwoOprs ins bld false
    auxPush 64<rt> bld src1
    auxPush 64<rt> bld src2
  }

let pusha (ins: Instruction) bld oprSize =
  lift bld ins {
    let t = tmpVar bld oprSize
    let sp = if oprSize = 32<rt> then R.ESP else R.SP
    let ax = if oprSize = 32<rt> then R.EAX else R.AX
    let cx = if oprSize = 32<rt> then R.ECX else R.CX
    let dx = if oprSize = 32<rt> then R.EDX else R.DX
    let bx = if oprSize = 32<rt> then R.EBX else R.BX
    let bp = if oprSize = 32<rt> then R.EBP else R.BP
    let si = if oprSize = 32<rt> then R.ESI else R.SI
    let di = if oprSize = 32<rt> then R.EDI else R.DI
    sized oprSize t := regVar bld sp
    auxPush oprSize bld (regVar bld ax)
    auxPush oprSize bld (regVar bld cx)
    auxPush oprSize bld (regVar bld dx)
    auxPush oprSize bld (regVar bld bx)
    auxPush oprSize bld t
    auxPush oprSize bld (regVar bld bp)
    auxPush oprSize bld (regVar bld si)
    auxPush oprSize bld (regVar bld di)
  }

let pushf ins bld =
  lift bld ins {
    let oprSize = getOperationSize ins
#if EMULATION
    (* Every flag goes out, so whatever is still owed is settled first. *)
    if bld.ConditionCodeOp <> ConditionCodeOp.EFlags then
      genDynamicFlagsUpdate bld
    else
      ()
#endif
    let e = AST.zext oprSize <| regVar bld R.CF
    (* We only consider 9 flags (we ignore system flags). *)
    let e = e .| ((AST.zext oprSize (regVar bld R.PF)) << numI32 2 oprSize)
    let e = e .| ((AST.zext oprSize (regVar bld R.AF)) << numI32 4 oprSize)
    let e = e .| ((AST.zext oprSize (regVar bld R.ZF)) << numI32 6 oprSize)
    let e = e .| ((AST.zext oprSize (regVar bld R.SF)) << numI32 7 oprSize)
    let e = e .| ((AST.zext oprSize (regVar bld R.TF)) << numI32 8 oprSize)
    let e = e .| ((AST.zext oprSize (regVar bld R.IF)) << numI32 9 oprSize)
    let e = e .| ((AST.zext oprSize (regVar bld R.DF)) << numI32 10 oprSize)
    let e = e .| ((AST.zext oprSize (regVar bld R.OF)) << numI32 11 oprSize)
    let e = match oprSize with
            | 16<rt> -> e
            | 32<rt> -> e .& (numI32 0xfcffff 32<rt>)
            | 64<rt> -> e .& (numI32 0xfcffff 64<rt>)
            | _ -> raise InvalidOperandSizeException
    auxPush oprSize bld e
  }

/// How many places a rotate-through-carry actually turns. The count is masked
/// to five bits (six on 64-bit operands) and, for the narrow sizes, taken
/// modulo the width of the operand plus the carry bit it rotates through.
let private rotateThroughCarryCount oprSize count =
  match oprSize with
  | 8<rt> -> (count .& numI32 0x1f oprSize) .% numI32 9 oprSize
  | 16<rt> -> (count .& numI32 0x1f oprSize) .% numI32 17 oprSize
  | 32<rt> -> count .& numI32 0x1f oprSize
  | 64<rt> -> count .& numI32 0x3f oprSize
  | _ -> raise InvalidOperandSizeException

let rcl (ins: Instruction) bld =
  lift bld ins {
    let struct (dst, count) = transDstSrc ins bld
    let oprSize = getOperationSize ins
    let cF = regVar bld R.CF
    let oF = regVar bld R.OF
    let tmpCF = tmpVar bld 1<rt>
    let count = AST.zext oprSize count
    let tmpCnt = tmpVar bld oprSize
    let cnt = rotateThroughCarryCount oprSize count
    direct tmpCnt := cnt
    let cond1 = tmpCnt != AST.num0 oprSize
    let cntMask = numI32 (if oprSize = 64<rt> then 0x3F else 0x1F) oprSize
    let cond2 = (count .& cntMask) == AST.num1 oprSize
#if EMULATION
    (* SF, ZF, AF and PF outlive a rotate through carry, and while the flags
       are owed they are a promise about the operation before it, a promise
       that names CF and OF too: it is settled before those change (see
       adcx). *)
    settleFlags bld
#endif
    _repeat bld "Rotate" cond1
      (block {
        direct tmpCF := AST.xthi 1<rt> dst
        let r = (dst << AST.num1 oprSize) .+ (AST.zext oprSize cF)
        sized oprSize dst := r
        direct cF := tmpCF
        direct tmpCnt := tmpCnt .- AST.num1 oprSize })
      (block {
        sized oprSize dst := dst })
    writeNDD ins bld dst
#if !EMULATION
    direct oF := AST.ite cond2 (AST.xthi 1<rt> dst <+> cF) undefOF
#else
    direct oF := AST.ite cond2 (AST.xthi 1<rt> dst <+> cF) oF
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
  }

let rcr (ins: Instruction) bld =
  lift bld ins {
    let struct (dst, count) = transDstSrc ins bld
    let oprSize = getOperationSize ins
    let cF = regVar bld R.CF
    let oF = regVar bld R.OF
    let struct (tmpCF, tmpOF) = tmpVars2 bld 1<rt>
    let count = AST.zext oprSize count
    let tmpCnt = tmpVar bld oprSize
    let cnt = rotateThroughCarryCount oprSize count
    direct tmpCnt := cnt
    let cond1 = tmpCnt != AST.num0 oprSize
    let cntMask = numI32 (if oprSize = 64<rt> then 0x3F else 0x1F) oprSize
    let cond2 = (count .& cntMask) == AST.num1 oprSize
#if EMULATION
    (* SF, ZF, AF and PF outlive a rotate through carry, and while the flags
       are owed they are a promise about the operation before it, a promise
       that names CF and OF too: it is settled before those change (see
       adcx). *)
    settleFlags bld
#endif
    direct tmpOF := AST.xthi 1<rt> dst <+> cF
    _repeat bld "Rotate" cond1
      (block {
        direct tmpCF := AST.xtlo 1<rt> dst
        let extCF = (AST.zext oprSize cF) << (numI32 (int oprSize - 1) oprSize)
        sized oprSize dst := (dst >> AST.num1 oprSize) .+ extCF
        direct cF := tmpCF
        direct tmpCnt := tmpCnt .- AST.num1 oprSize })
      (block {
        sized oprSize dst := dst })
    writeNDD ins bld dst
#if !EMULATION
    direct oF := AST.ite cond2 tmpOF undefOF
#else
    direct oF := AST.ite cond2 tmpOF oF
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
  }

let rdpkru ins bld =
  lift bld ins {
    let oprSize = getOperationSize ins
    let ecx = regVar bld R.ECX
    let eax = getRegOfSize bld bld.RegType grpEAX
    let edx = getRegOfSize bld bld.RegType grpEDX
    _unless bld "Err" (ecx == AST.num0 oprSize)
      (block {
        AST.sideEffect (Exception ProtectionFault) })
    direct eax := AST.zext bld.RegType (regVar bld R.PKRU)
    direct edx := AST.num0 bld.RegType
  }

let ret (ins: Instruction) bld =
  let oprSize = getOperationSize ins
  let t = tmpVar bld oprSize
  lift bld ins {
    match ins.Operands with
    | NoOperand ->
#if EMULATION
      setCCOp bld
      bld.ConditionCodeOp <- ConditionCodeOp.TraceStart
#endif
      auxPop oprSize bld t
    | _ (* OneOperand *) ->
      let sp = getStackPtr bld
      let src = transOneOpr ins bld
#if EMULATION
      setCCOp bld
      bld.ConditionCodeOp <- ConditionCodeOp.TraceStart
#endif
      auxPop oprSize bld t
      direct sp := sp .+ (AST.zext bld.RegType src)
    (* An operand-size prefix pops a 16-bit return address, which the jump
       takes for an address of the word size. *)
    if oprSize = bld.RegType then AST.interjmp t InterJmpKind.IsRet
    else AST.interjmp (AST.zext bld.RegType t) InterJmpKind.IsRet
    return NoEndMark
  }

let rotate (ins: Instruction) bld lfn hfn cfFn ofFn =
  lift bld ins {
    let struct (dst, count) = transDstSrc ins bld
    let oprSize = getOperationSize ins
    let cF = regVar bld R.CF
    let oF = regVar bld R.OF
    let struct (orgCount, maskedCnt) = tmpVars2 bld oprSize
    let size = numI32 (RegType.toBitWidth oprSize) oprSize
    direct orgCount := AST.zext oprSize count .% (numI32 (int oprSize) oprSize)
    let countmask = if oprSize = 64<rt> then 0x3F else 0x1F
    direct maskedCnt := AST.zext oprSize count .& numI32 countmask oprSize
    let cond1 = maskedCnt == AST.num0 oprSize
    let cond2 = maskedCnt == AST.num1 oprSize
    let value = (lfn dst orgCount) .| (hfn dst (size .- orgCount))
    sized oprSize dst := value
    if hasNF ins then
      ()
    else
#if !EMULATION
      direct cF := AST.ite cond1 cF (cfFn 1<rt> dst)
      direct oF := AST.ite cond2 (ofFn dst cF) undefOF
#else
      settleFlags bld
      direct cF := AST.ite cond1 cF (cfFn 1<rt> dst)
      direct oF := AST.ite cond2 (ofFn dst cF) oF
      bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
    writeNDD ins bld dst
  }

let rol ins bld =
  let ofFn dst cF = cF <+> AST.xthi 1<rt> dst
  rotate ins bld (<<) (>>) AST.xtlo ofFn

let ror ins bld =
  let oprSize = getOperationSize ins
  let ofFn dst _cF =
    AST.xthi 1<rt> dst <+> AST.extract dst 1<rt> ((int oprSize - 1) - 1)
  rotate ins bld (>>) (<<) AST.xthi ofFn

let rorx (ins: Instruction) bld =
  lift bld ins {
    let struct (dst, src, imm) = transThreeOprs ins bld false
    let oprSize = getOperationSize ins
    let y = tmpVar bld oprSize
    if oprSize = 32<rt> then
      direct y := imm .& (numI32 0x1F oprSize)
      sized oprSize dst := (src >> y) .| (src << (numI32 32 oprSize .- y))
    else (* OperandSize = 64 *)
      direct y := imm .& (numI32 0x3F oprSize)
      sized oprSize dst := (src >> y) .| (src << (numI32 64 oprSize .- y))
  }

let sahf (ins: Instruction) bld =
  lift bld ins {
    let ah = regVar bld R.AH
#if EMULATION
    (* OF outlives this instruction, and while the flags are lazy it is still
       owed by the operation that came before -- a promise that names the five
       flags below too. Settle it here, or the next reader of OF recomputes
       those five along with it and what AH stored is gone. *)
    genDynamicFlagsUpdate bld
#endif
    direct (regVar bld R.CF) := AST.xtlo 1<rt> ah
    direct (regVar bld R.PF) := AST.extract ah 1<rt> 2
    direct (regVar bld R.AF) := AST.extract ah 1<rt> 4
    direct (regVar bld R.ZF) := AST.extract ah 1<rt> 6
    direct (regVar bld R.SF) := AST.extract ah 1<rt> 7
#if EMULATION
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
  }

#if !EMULATION
/// The pieces every shift needs before it can work out its flags: whether the
/// count is a constant, the count less one, the two conditions that gate the
/// flags -- a count of exactly one, and a count of zero -- and the two flags
/// that the shift's direction decides.
let private shiftFlagParts bld oprSize src cnt =
  let isCntConst = isConst src
  let n1 = AST.num1 oprSize
  let tCnt = if isCntConst then cnt .- n1 else tmpVar bld oprSize
  let cond1 = cnt == n1
  let cond2 = cnt == AST.num0 oprSize
  let oF = regVar bld R.OF
  struct (isCntConst, tCnt, n1, cond1, cond2, oF, regVar bld R.CF)
#endif

#if !EMULATION
/// Shifts left and sets the flags that direction decides: CF is the last bit
/// pushed off the top, and OF flips only where a single place was shifted.
let private shlAndSetFlags bld oprSize dst tDst cnt parts =
  let struct (isCntConst, tCnt, n1, cond1, cond2, oF, cF) = parts
  append bld {
    sized oprSize dst := tDst << cnt
    if isCntConst then () else direct tCnt := cnt .- n1
    direct cF := AST.ite cond2 cF (AST.xthi 1<rt> (tDst << tCnt))
    direct oF :=
      AST.ite cond1 (AST.xthi 1<rt> dst <+> cF) (AST.ite cond2 oF undefOF)
  }
#endif

#if !EMULATION
/// Shifts right and sets the flags that direction decides: CF is the last bit
/// pushed off the bottom, and OF is the old sign where a single place was
/// shifted.
let private shrAndSetFlags bld oprSize dst tDst cnt parts =
  let struct (isCntConst, tCnt, n1, cond1, cond2, oF, cF) = parts
  append bld {
    sized oprSize dst := tDst >> cnt
    if isCntConst then () else direct tCnt := cnt .- n1
    direct cF := AST.ite cond2 cF (AST.xtlo 1<rt> (tDst >> tCnt))
    direct oF := AST.ite cond1 (AST.xthi 1<rt> tDst) (AST.ite cond2 oF undefOF)
  }
#endif

#if !EMULATION
/// Shifts right arithmetically and sets the flags that direction decides: the
/// sign is kept, so OF is clear wherever the count answers for it at all.
let private sarAndSetFlags bld oprSize dst tDst cnt parts =
  let struct (isCntConst, tCnt, n1, cond1, cond2, oF, cF) = parts
  append bld {
    sized oprSize dst := tDst ?>> cnt
    if isCntConst then () else direct tCnt := cnt .- n1
    direct cF := AST.ite cond2 cF (AST.xtlo 1<rt> (tDst ?>> tCnt))
    direct oF := AST.ite cond1 AST.b0 (AST.ite cond2 oF undefOF)
  }
#endif

#if !EMULATION
/// Sets the flags a shift leaves behind that do not turn on its direction: a
/// count of zero leaves every one of them alone.
let private setShiftFlags bld oprSize dst cond2 sF zF =
  append bld {
    let aF = regVar bld R.AF
    direct aF := AST.ite cond2 aF undefAF
    direct sF := AST.ite cond2 sF (AST.xthi 1<rt> dst)
    buildPF bld dst oprSize (Some cond2)
    direct zF := AST.ite cond2 zF (dst == AST.num0 oprSize)
  }
#endif

#if EMULATION
/// Settles the flags an earlier operation still owes, where a shift's count
/// is zero. Such a shift leaves the flags as they were, and after it they are
/// read from their registers: a shift's own record of a zero count says so
/// (see getSFLazy), and SHLD and SHRD keep the registers as they are. Any
/// other count overwrites the flags, so only the way where the count turns
/// out zero pays for the settling.
let private settleForZeroCount (bld: ILowUIRBuilder) cnt =
  match cnt with
  | _ when bld.ConditionCodeOp = ConditionCodeOp.EFlags ->
    ()
  | Num(Value = n) when n.IsZero ->
    genDynamicFlagsUpdate bld
  | Num _ ->
    ()
  | _ ->
    setCCOp bld
    _when bld "ZeroCount" (cnt == AST.num0 (Expr.typeOf cnt))
      (block {
        AST.sideEffect FlagsUpdate })

/// Records a shift as what the flags are owed by, `byteOp` naming its byte
/// form. A constant count of zero records nothing, as it changes no flag.
let private recordShift bld oprSize byteOp src cnt result =
  match cnt with
  | Num(Value = n) when n.IsZero ->
    ()
  | _ ->
    settleForZeroCount bld cnt
    setCCOperands3 bld src cnt result
    bld.ConditionCodeOp <- sizedOp byteOp oprSize

/// Shifts for the emulator and records the shift, so that the flags are
/// worked out only if something goes on to read them.
let private shiftLazily bld oprSize opFn byteOp dst cnt tDst =
  append bld {
    direct tDst := opFn dst cnt
  }
  recordShift bld oprSize byteOp dst cnt tDst
  append bld {
    sized oprSize dst := tDst
  }
#endif

/// Shifts the destination and sets the flags the shift leaves behind.
let private shiftAndSetFlags ins bld oprSize dst (src: Expr) cnt =
  append bld {
    let tDst = tmpVar bld oprSize
#if !EMULATION
    let parts = shiftFlagParts bld oprSize src cnt
    let struct (_, _, _, _, cond2, _, _) = parts
    let sF = regVar bld R.SF
    let zF = regVar bld R.ZF
    direct tDst := dst
#endif
    match (ins: Instruction).Opcode with
    | Opcode.SHL ->
#if EMULATION
      shiftLazily bld oprSize (<<) ConditionCodeOp.SHLB dst cnt tDst
#else
      shlAndSetFlags bld oprSize dst tDst cnt parts
#endif
    | Opcode.SHR ->
#if EMULATION
      shiftLazily bld oprSize (>>) ConditionCodeOp.SHRB dst cnt tDst
#else
      shrAndSetFlags bld oprSize dst tDst cnt parts
#endif
    | Opcode.SAR ->
#if EMULATION
      shiftLazily bld oprSize (?>>) ConditionCodeOp.SARB dst cnt tDst
#else
      sarAndSetFlags bld oprSize dst tDst cnt parts
#endif
    | _ ->
      raise InvalidOpcodeException
#if !EMULATION
    setShiftFlags bld oprSize dst cond2 sF zF
#endif
  }

/// Shifts the destination and leaves the flags alone, as an Intel APX shift
/// with EVEX.NF does.
let private shiftWithoutFlagUpdate (ins: Instruction) bld oprSize dst cnt =
  let shifted =
    match ins.Opcode with
    | Opcode.SHL -> dst << cnt
    | Opcode.SHR -> dst >> cnt
    | Opcode.SAR -> dst ?>> cnt
    | _ -> raise InvalidOpcodeException
  append bld { sized oprSize dst := shifted }

let shift (ins: Instruction) bld =
  lift bld ins {
    let struct (dst, src) = transDstSrc ins bld
    let oprSize = getOperationSize ins
    let countMask =
      if oprSize = 64<rt> then numU32 0x3Fu oprSize else numU32 0x1Fu oprSize
    let cnt = (AST.zext oprSize src) .& countMask
    if hasNF ins then
      shiftWithoutFlagUpdate ins bld oprSize dst cnt
    else
      shiftAndSetFlags ins bld oprSize dst src cnt
    writeNDD ins bld dst
  }

let sbb (ins: Instruction) bld =
  lift bld ins {
    let struct (dst, src) = transDstSrc ins bld
    let oprSize = getOperationSize ins
    let struct (t1, t2, t3, t4) = tmpVars4 bld oprSize
    direct t1 := dst
    direct t2 := AST.sext oprSize src
#if EMULATION
    direct t3 := t2 .+ AST.zext oprSize (getCFLazy bld)
    direct t4 := t1 .- t3
    sized oprSize dst := t4
    (* As for ADC: the flags are owed (see cfOnSbb). *)
    setCCOperands3 bld t1 t2 t4
    bld.ConditionCodeOp <- sizedOp ConditionCodeOp.SBBB oprSize
#else
    let cf = regVar bld R.CF
    let sf = AST.xthi 1<rt> t4
    direct t3 := t2 .+ AST.zext oprSize cf
    direct t4 := t1 .- t3
    sized oprSize dst := t4
    direct cf := (t1 .< t3) .| (t3 .< t2)
    direct (regVar bld R.OF) := ofOnSub t1 t2 t4
    enumASZPFlags bld t1 t2 t4 oprSize sf
#endif
    writeNDD ins bld dst
  }

let private scasBody ins bld =
  append bld {
    let oprSize = getOperationSize ins
    let t = tmpVar bld oprSize
    let df = regVar bld R.DF
    let x = getRegOfSize bld oprSize grpEAX
    let di = regVar bld (if is64bit bld then R.RDI else R.EDI)
    let tSrc = tmpVar bld oprSize
    let amount = numI32 (RegType.toByteWidth oprSize) bld.RegType
    let sf = AST.xthi 1<rt> t
    direct tSrc := AST.loadLE oprSize di
    direct t := x .- tSrc
    enumEFLAGS bld x tSrc t oprSize (cfOnSub x tSrc) (ofOnSub x tSrc t) sf
    direct di := AST.ite df (di .- amount) (di .+ amount)
#if EMULATION
    (* The flags are in their registers now, which a repetition records as
       it loops (see strRepeat), as CMPS does. *)
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
  }

let scas (ins: Instruction) bld =
  let pref = ins.Prefixes
  let zfCond n = Some(regVar bld R.ZF == n)
  lift bld ins {
    if Prefix.hasREPZ pref then
      strRepeat ins bld scasBody (zfCond AST.b0)
      return NoEndMark
    elif Prefix.hasREPNZ pref then
      strRepeat ins bld scasBody (zfCond AST.b1)
      return NoEndMark
    else
      scasBody ins bld
  }

let private getCondOfSet (ins: Instruction) bld =
  match ins.Opcode with
  | Opcode.SETO ->
    regVar bld R.OF
  | Opcode.SETNO ->
    regVar bld R.OF == AST.b0
  | Opcode.SETB | Opcode.SETNAE ->
    regVar bld R.CF
  | Opcode.SETNB | Opcode.SETAE ->
    regVar bld R.CF == AST.b0
  | Opcode.SETZ ->
    regVar bld R.ZF
  | Opcode.SETNZ ->
    regVar bld R.ZF == AST.b0
  | Opcode.SETBE ->
    (regVar bld R.CF) .| (regVar bld R.ZF)
  | Opcode.SETA ->
    ((regVar bld R.CF) .| (regVar bld R.ZF)) == AST.b0
  | Opcode.SETS ->
    regVar bld R.SF
  | Opcode.SETNS ->
    regVar bld R.SF == AST.b0
  | Opcode.SETP ->
    regVar bld R.PF
  | Opcode.SETNP ->
    regVar bld R.PF == AST.b0
  | Opcode.SETL ->
    regVar bld R.SF != regVar bld R.OF
  | Opcode.SETNL ->
    regVar bld R.SF == regVar bld R.OF
  | Opcode.SETLE ->
    (regVar bld R.ZF) .| (regVar bld R.SF != regVar bld R.OF)
  | Opcode.SETG | Opcode.SETNLE ->
    (regVar bld R.ZF == AST.b0) .& (regVar bld R.SF == regVar bld R.OF)
  | _ ->
    raise InvalidOpcodeException

#if EMULATION
let private getCondOfSetLazy (ins: Instruction) bld =
  match ins.Opcode with
  | Opcode.SETO -> condLazy bld Cond.O
  | Opcode.SETNO -> condLazy bld Cond.NO
  | Opcode.SETB | Opcode.SETNAE -> condLazy bld Cond.B
  | Opcode.SETNB | Opcode.SETAE -> condLazy bld Cond.AE
  | Opcode.SETZ -> condLazy bld Cond.E
  | Opcode.SETNZ -> condLazy bld Cond.NE
  | Opcode.SETBE -> condLazy bld Cond.BE
  | Opcode.SETA -> condLazy bld Cond.A
  | Opcode.SETS -> condLazy bld Cond.S
  | Opcode.SETNS -> condLazy bld Cond.NS
  | Opcode.SETP -> condLazy bld Cond.P
  | Opcode.SETNP -> condLazy bld Cond.NP
  | Opcode.SETL -> condLazy bld Cond.L
  | Opcode.SETNL -> condLazy bld Cond.GE
  | Opcode.SETLE -> condLazy bld Cond.LE
  | Opcode.SETG | Opcode.SETNLE -> condLazy bld Cond.G
  | _ -> raise InvalidOpcodeException
#endif

let setcc (ins: Instruction) bld =
  lift bld ins {
    let dst = transOneOpr ins bld
    let oprSize = getOperationSize ins
#if EMULATION
    let cond = getCondOfSetLazy ins bld |> AST.zext oprSize
#else
    let cond = getCondOfSet ins bld |> AST.zext oprSize
#endif
    sized oprSize dst := cond
  }

/// SETcc.zu, which sets a register whole -- one or zero in all 64 bits --
/// where SETcc writes only the low byte. A byte in memory is written the same
/// way by both. Intel APX spec 355828, 3.1.3.2.3.
let setzucc (ins: Instruction) bld =
  lift bld ins {
    let dst = transOneOpr ins bld
    let cond = getCondOf (cmovOfCondCode (condCodeOf ins.Opcode)) bld
    if isMemOpr ins.Operands[0] then
      direct dst := AST.zext 8<rt> cond
    else
      assignZeroUpper dst cond
  }

/// The carry a double-precision shift leaves behind: the last bit shifted out
/// of the original destination, or the old carry where no place was shifted.
let private setShiftDblPrecCF bld org amount cond1 cond2 =
  let cF = regVar bld R.CF
  append bld {
#if !EMULATION
    let fallThrough = AST.ite cond2 undefCF (AST.xtlo 1<rt> (org >> amount))
    direct cF := AST.ite cond1 cF fallThrough
#else
    direct cF := AST.ite (cond1 .| cond2) cF (AST.xtlo 1<rt> (org >> amount))
#endif
  }

/// The overflow a double-precision shift leaves behind, which answers only
/// for the case where exactly one place was shifted.
let private setShiftDblPrecOF bld dst org conds =
  let cond1, cond2, cond3 = conds
  let oF = regVar bld R.OF
  let overflow = AST.xthi 1<rt> (org <+> dst)
  append bld {
#if !EMULATION
    let aF = regVar bld R.AF
    let fallThrough = AST.ite cond2 undefOF (AST.ite cond3 overflow undefOF)
    direct oF := AST.ite cond1 oF fallThrough
    direct aF := AST.ite cond1 aF undefAF
#else
    direct oF := AST.ite (cond1 .| cond2) oF (AST.ite cond3 overflow oF)
    bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
  }

/// The sign and zero a double-precision shift leaves behind, which read off
/// the result unless no place was shifted at all.
let private setShiftDblPrecSZ bld oprSz dst cond1 cond2 =
  let sf = regVar bld R.SF
  let zf = regVar bld R.ZF
  append bld {
#if !EMULATION
    direct sf := AST.ite cond1 sf (AST.ite cond2 undefSF (AST.xthi 1<rt> dst))
    direct zf :=
      AST.ite cond1 zf (AST.ite cond2 undefZF (dst == AST.num0 oprSz))
#else
    direct sf := AST.ite (cond1 .| cond2) sf (AST.xthi 1<rt> dst)
    direct zf := AST.ite (cond1 .| cond2) zf (dst == AST.num0 oprSz)
#endif
  }

/// The flags a double-precision shift leaves behind. CF is the last bit
/// shifted out of the original destination, OF flips only where a single
/// place was shifted, and SF, ZF and PF read off the result. `conds` carries
/// the three cases the count falls into: no places at all, which leaves
/// every flag alone; more places than the operand is wide, which leaves them
/// undefined; and exactly one place, which is the only one OF answers for.
let private setShiftDblPrecFlags bld oprSz dst org count size conds isShl =
  let cond1, cond2, _ = conds
  let amount = if isShl then size .- count else count .- AST.num1 oprSz
  setShiftDblPrecCF bld org amount cond1 cond2
  setShiftDblPrecOF bld dst org conds
  setShiftDblPrecSZ bld oprSz dst cond1 cond2
  buildPF bld dst oprSz (Some(cond1 .| cond2))

/// The destination, source and count of a double-precision shift. With a new
/// data destination the shift computes into a temporary, as transDstSrc has
/// it.
let private transShiftDblPrecOprs (ins: Instruction) bld =
  match ins.Operands with
  | ThreeOperands _ ->
    transThreeOprs ins bld false
  | FourOperands(_, o2, o3, o4) ->
    let dst = seedNDD ins bld o2
    struct (dst, transOpr ins bld false o3, transOpr ins bld false o4)
  | _ ->
    raise InvalidOperandException

let shiftDblPrec (ins: Instruction) bld fnDst fnSrc isShl =
  lift bld ins {
    let oprSz = getOperationSize ins
    let exprOprSz = numI32 (int oprSz) oprSz
    let struct (dst, src, cnt) = transShiftDblPrecOprs ins bld
    let struct (count, size, tDst, tSrc) = tmpVars4 bld oprSz
    let struct (cond1, cond2, cond3) = tmpVars3 bld 1<rt>
    let conds = cond1, cond2, cond3
    let org = tmpVar bld oprSz
    let wordBits = if oprSz = 64<rt> then 64 else 32
    let wordSize = numI32 wordBits oprSz
    direct count := (AST.zext oprSz cnt .% wordSize)
    direct size := exprOprSz
    direct cond1 := count == AST.num0 oprSz
    direct cond2 := count .> size
    direct cond3 := count == AST.num1 oprSz
    direct org := dst
    direct tDst := dst
    direct tSrc := src
    direct tDst := fnDst tDst count
    direct tSrc := fnSrc tSrc (size .- count)
#if !EMULATION
    let undefDEST = AST.undef oprSz "DEST is undefined."
    let fallThrough = AST.ite cond2 undefDEST (tDst .| tSrc)
    sized oprSz dst := AST.ite cond1 org fallThrough
#else
    sized oprSz dst := AST.ite (cond1 .| cond2) org (tDst .| tSrc)
#endif
    if hasNF ins then
      ()
    else
#if EMULATION
      settleForZeroCount bld (AST.zext oprSz cnt .% wordSize)
#endif
      setShiftDblPrecFlags bld oprSz dst org count size conds isShl
    writeNDD ins bld dst
  }

let shld ins bld = shiftDblPrec ins bld (<<) (>>) true

let shrd ins bld = shiftDblPrec ins bld (>>) (<<) false

let private shiftWithoutFlags (ins: Instruction) bld opFn =
  lift bld ins {
    let struct (dst, src1, src2) = transThreeOprs ins bld false
    let oprSize = getOperationSize ins
    let countMask = if is64REXW bld ins then 0x3F else 0x1F // FIXME: CS.L = 1
    let count = src2 .& (numI32 countMask oprSize)
    sized oprSize dst := opFn src1 count
  }

let sarx ins bld = shiftWithoutFlags ins bld (?>>)

let shlx ins bld = shiftWithoutFlags ins bld (<<)

let shrx ins bld = shiftWithoutFlags ins bld (>>)

let setFlag (ins: Instruction) bld flag = writeFlag ins bld flag AST.b1

let stc ins bld = setFlag ins bld R.CF

let std ins bld = setFlag ins bld R.DF

let sti ins bld = setFlag ins bld R.IF

let private stosBody ins bld =
  append bld {
    let oprSize = getOperationSize ins
    let df = regVar bld R.DF
    let di = regVar bld (if is64bit bld then R.RDI else R.EDI)
    let src = getRegOfSize bld oprSize grpEAX
    let amount = numI32 (RegType.toByteWidth oprSize) bld.RegType
    direct (AST.loadLE oprSize di) := src
    direct di := AST.ite df (di .- amount) (di .+ amount)
  }

let stos (ins: Instruction) bld =
  lift bld ins {
    if Prefix.hasREP ins.Prefixes then
      strRepeatMove ins bld stosBody "RepStos"
      return NoEndMark
    else
      stosBody ins bld
  }

let sub (ins: Instruction) bld =
  lift bld ins {
    let struct (dst, src) = transDstSrc ins bld
    let oprSize = getOperationSize ins
    atomicBeginIfLocked ins bld
#if !EMULATION
    let isSrcConst = isConst src
    let t1 = tmpVar bld oprSize
    let t2 = if isSrcConst then src else tmpVar bld oprSize
    let t3 = tmpVar bld oprSize
    direct t1 := dst
    if isSrcConst then () else direct t2 := src
    direct t3 := t1 .- t2
    sized oprSize dst := t3
    if hasNF ins then
      ()
    else
      let sf = AST.xthi 1<rt> t3
      enumEFLAGS bld t1 t2 t3 oprSize (cfOnSub t1 t2) (ofOnSub t1 t2 t3) sf
#else
    let src =
      if isConst src then
        src
      else
        let t = tmpVar bld oprSize
        append bld { direct t := src }
        t
    sized oprSize dst := dst .- src
    if hasNF ins then
      ()
    else
      setCCOperands2 bld src dst
      match oprSize with
      | 8<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.SUBB
      | 16<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.SUBW
      | 32<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.SUBD
      | 64<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.SUBQ
      | _ -> raise InvalidRegTypeException
#endif
    writeNDD ins bld dst
    atomicEndIfLocked ins bld
  }

let test (ins: Instruction) bld =
  lift bld ins {
    let struct (src1, src2) = transTwoOprs ins bld false
    let oprSize = getOperationSize ins
    let r = if src1 = src2 then src1 else src1 .& src2
#if EMULATION
    setCCDst bld r
    match oprSize with
    | 8<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.LOGICB
    | 16<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.LOGICW
    | 32<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.LOGICD
    | 64<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.LOGICQ
    | _ -> raise InvalidRegTypeException
#else
    let t = tmpVar bld oprSize
    direct t := r
    direct (regVar bld R.SF) := AST.xthi 1<rt> t
    direct (regVar bld R.ZF) := t == (AST.num0 oprSize)
    buildPF bld t oprSize None
    direct (regVar bld R.CF) := AST.b0
    direct (regVar bld R.OF) := AST.b0
    direct (regVar bld R.AF) := undefAF
#endif
  }

/// Narrows the source to the half it still has bits in, counting the halves
/// that went. Each step shifts away the top half of what is left: if anything
/// survives, that is where the set bits are, and the width shifted past is
/// added to the count. The widths run from half the operand down to four,
/// which is as far as halving goes before the nibble table below takes over.
let private narrowByHalves bld oprSize (t1, t2, res) z =
  append bld {
    let widths =
      match oprSize with
      | 16<rt> -> [ 8; 4 ]
      | 32<rt> -> [ 16; 8; 4 ]
      | 64<rt> -> [ 32; 16; 8; 4 ]
      | _ -> raise InvalidOperandSizeException
    for w in widths do
      direct t2 := t1 >> numI32 w oprSize
      direct t1 := AST.ite (t2 != z) t2 t1
      direct res := AST.ite (t2 != z) (res .+ numI32 w oprSize) res
  }

let tzcnt ins bld =
  lift bld ins {
    let oprSize = getOperationSize ins
    let struct (dst, src) = transTwoOprs ins bld true
    let lblCnt = label bld "Count"
    let lblZero = label bld "Zero"
    let lblEnd = label bld "End"
    let z = AST.num0 oprSize
    let max = numI32 (RegType.toBitWidth oprSize) oprSize
    let struct (t1, t2, res) = tmpVars3 bld oprSize
    direct t1 := src
    AST.cjmp (t1 == z) (AST.jmpDest lblZero) (AST.jmpDest lblCnt)
    AST.lmark lblZero
    sized oprSize dst := max
    AST.jmp (AST.jmpDest lblEnd)
    AST.lmark lblCnt
    direct res := z
    direct t1 := t1 .& (t1 .* numI32 0xFFFFFFFF oprSize)
    narrowByHalves bld oprSize (t1, t2, res) z
    let v = (res .+ ((t1 >> numI32 1 oprSize) .- (t1 >> numI32 3 oprSize)))
    sized oprSize dst := v
    AST.lmark lblEnd
    if hasNF ins then
      ()
    else
      direct (regVar bld R.CF) := dst == max
      direct (regVar bld R.ZF) := dst == z
#if !EMULATION
      direct (regVar bld R.OF) := undefOF
      direct (regVar bld R.SF) := undefSF
      direct (regVar bld R.PF) := undefPF
      direct (regVar bld R.AF) := undefAF
#else
      bld.ConditionCodeOp <- ConditionCodeOp.EFlags
#endif
  }

/// RDFSBASE and RDGSBASE read the segment base a 64-bit program keeps its
/// thread-local storage at -- the same base WRFSBASE writes, and the one the
/// kernel would otherwise have to be asked for.
let private rdbase (ins: Instruction) bld reg =
  lift bld ins {
    let dst = transOneOpr ins bld
    let oprSize = getOperationSize ins
    sized oprSize dst := AST.xtlo oprSize (regVar bld reg)
  }

/// <summary>
/// Stores a descriptor-table register to the pseudo-descriptor a caller named:
/// the limit first, then the base, which is the order the two sit in memory
/// and the order LGDT and LIDT read them back in.
///
/// The operand is ten bytes where the base is a full address and six where it
/// is not, so the base is cut to what the operand has room for.
/// </summary>
let private storeDescriptorTable ins bld baseReg limitReg =
  lift bld ins {
    let addr = unwrapLeaSrc (transOneOpr ins bld)
    let baseSz = if getOperationSize ins = 80<rt> then 64<rt> else 32<rt>
    let bas = regVar bld baseReg
    let past = numI32 2 (Expr.typeOf addr)
    direct (AST.loadLE 16<rt> addr) := regVar bld limitReg
    direct (AST.loadLE baseSz (addr .+ past)) := AST.xtlo baseSz bas
  }

/// SIDT: stores the interrupt descriptor table register. It is not privileged
/// so ordinary programs can reach it.
let sidt ins bld =
  storeDescriptorTable ins bld R.IDTRBase R.IDTRLimit

/// SGDT: stores the global descriptor table register, on the same terms as
/// SIDT.
let sgdt ins bld =
  storeDescriptorTable ins bld R.GDTRBase R.GDTRLimit

let rdfsbase ins bld = rdbase ins bld R.FSBase

let rdgsbase ins bld = rdbase ins bld R.GSBase

let wrfsbase (ins: Instruction) bld =
  lift bld ins {
    let src = transOneOpr ins bld
    direct (regVar bld R.FSBase) := AST.zext bld.RegType src
  }

let wrgsbase (ins: Instruction) bld =
  lift bld ins {
    let src = transOneOpr ins bld
    direct (regVar bld R.GSBase) := AST.zext bld.RegType src
  }

/// XGETBV: read the extended control register ECX names into EDX:EAX. XCR0 is
/// the only one this models: a processor also answers ECX=1 with XINUSE when
/// it reports that leaf, and this one does not, so every other index is the
/// general-protection fault the architecture gives an unsupported one.
let xgetbv ins bld =
  lift bld ins {
    let xcr0 = regVar bld R.XCR0
    _unless bld "Err" (regVar bld R.ECX == AST.num0 32<rt>)
      (block {
        AST.sideEffect (Exception ProtectionFault) })
    sized 32<rt> (regVar bld R.EAX) := AST.xtlo 32<rt> xcr0
    sized 32<rt> (regVar bld R.EDX) := AST.xthi 32<rt> xcr0
  }

let wrpkru ins bld =
  lift bld ins {
    let oprSize = getOperationSize ins
    let ecxIsZero = regVar bld R.ECX == AST.num0 oprSize
    let edxIsZero = regVar bld R.EDX == AST.num0 oprSize
    _unless bld "Err" (ecxIsZero .& edxIsZero)
      (block {
        AST.sideEffect (Exception ProtectionFault) })
    direct (regVar bld R.PKRU) := regVar bld R.EAX
  }

let xadd (ins: Instruction) bld =
  lift bld ins {
    let struct (dst, src) = transTwoOprs ins bld false
    let orgDst = saveOprMem bld dst
    let oprSize = getOperationSize ins
    let struct (t1, t2, t3) = tmpVars3 bld oprSize
    atomicBeginIfLocked ins bld
    direct t1 := dst
    direct t2 := src
    direct t3 := t1 .+ t2
    sized oprSize src := dst
    sized oprSize orgDst := t3
#if EMULATION
    setCCOperands2 bld t2 t3
    match oprSize with
    | 8<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.ADDB
    | 16<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.ADDW
    | 32<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.ADDD
    | 64<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.ADDQ
    | _ -> raise InvalidRegTypeException
#else
    let struct (ofl, sf) = osfOnAdd t1 t2 t3 bld
    enumEFLAGS bld t1 t2 t3 oprSize (cfOnAdd t1 t3) ofl sf
#endif
    atomicEndIfLocked ins bld
  }

let xchg (ins: Instruction) bld =
  lift bld ins {
    let struct (dst, src) = transTwoOprs ins bld false
    let oprSize = getOperationSize ins
    if dst <> src then
      let t = tmpVar bld oprSize
      direct t := dst
      sized oprSize dst := src
      sized oprSize src := t
    else
      sized oprSize dst := src
  }

let xlatb ins bld =
  lift bld ins {
    let addressSize = getEffAddrSz ins
    let al = AST.zext addressSize (regVar bld R.AL)
    let bx = getRegOfSize bld addressSize grpEBX
    direct (regVar bld R.AL) := AST.loadLE 8<rt> (al .+ bx)
  }

/// Sets the flags of an XOR that zeroes its destination, which come out the
/// same whatever was in it.
let private setXorZeroFlags bld oprSize =
  append bld {
#if EMULATION
    setCCDst bld (AST.num0 oprSize)
    bld.ConditionCodeOp <- ConditionCodeOp.XORXX
#else
    direct (regVar bld R.OF) := AST.b0
    direct (regVar bld R.CF) := AST.b0
    direct (regVar bld R.SF) := AST.b0
    direct (regVar bld R.ZF) := AST.b1
    direct (regVar bld R.PF) := AST.b1
    direct (regVar bld R.AF) := undefAF
#endif
  }

/// Sets the flags of an XOR: OF and CF clear, SF, ZF and PF off the result,
/// and AF undefined.
let private setXorFlags bld oprSize dst =
  append bld {
#if EMULATION
    setCCDst bld dst
    match oprSize with
    | 8<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.LOGICB
    | 16<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.LOGICW
    | 32<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.LOGICD
    | 64<rt> -> bld.ConditionCodeOp <- ConditionCodeOp.LOGICQ
    | _ -> raise InvalidRegTypeException
#else
    direct (regVar bld R.OF) := AST.b0
    direct (regVar bld R.CF) := AST.b0
    direct (regVar bld R.SF) := AST.xthi 1<rt> dst
    direct (regVar bld R.ZF) := dst == (AST.num0 oprSize)
    buildPF bld dst oprSize None
    direct (regVar bld R.AF) := undefAF
#endif
  }

let xor (ins: Instruction) bld =
  lift bld ins {
    let oprSize = getOperationSize ins
    match ins.Operands with
    | TwoOperands(o1, o2) when o1 = o2 ->
      let dst = transOpr ins bld false o1
      sized oprSize dst := AST.num0 oprSize
      if hasNF ins then () else setXorZeroFlags bld oprSize
    | ThreeOperands(o1, o2, o3) when o2 = o3 ->
      assignZeroUpper (transOpr ins bld false o1) (AST.num0 oprSize)
      if hasNF ins then () else setXorZeroFlags bld oprSize
    | _ ->
      let struct (dst, src) = transDstSrc ins bld
      sized oprSize dst := dst <+> src
      if hasNF ins then () else setXorFlags bld oprSize dst
      writeNDD ins bld dst
  }
