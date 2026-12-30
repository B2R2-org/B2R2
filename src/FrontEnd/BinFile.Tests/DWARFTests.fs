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

namespace B2R2.FrontEnd.BinFile.Tests

open System
open B2R2
open B2R2.BinIR
open B2R2.BinIR.LowUIR
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.BinFile.DWARF
open B2R2.FrontEnd.BinFile.ELF
open Microsoft.VisualStudio.TestTools.UnitTesting

/// Represents the exception raised by the DWARF expression parser when the
/// given bytes are not a valid instruction sequence.
type private InvalidDWExpr = DWExpression.InvalidDWInstructionExpException

/// Represents the RISCV registers under a shorter name.
type private RISCVReg = B2R2.FrontEnd.RISCV.Register

/// Represents the PowerPC registers under a shorter name.
type private PPCReg = B2R2.FrontEnd.PPC.Register

/// Represents the m68k registers under a shorter name.
type private M68KReg = B2R2.FrontEnd.M68K.Register

/// Represents the S390 registers under a shorter name.
type private S390Reg = B2R2.FrontEnd.S390.Register

/// Represents the Alpha registers under a shorter name.
type private AlphaReg = B2R2.FrontEnd.Alpha.Register

/// Represents the PA-RISC registers under a shorter name.
type private PARISCReg = B2R2.FrontEnd.PARISC.Register

/// Tests for reading DWARF data in place from section bytes: DW_FORM_exprloc
/// values, and the call frame instructions of an FDE.
[<TestClass>]
type DWARFTests() =
  static let isa = ISA(Architecture.Intel, Endian.Little, WordSize.Bit64)

  static let regFactory =
    B2R2.FrontEnd.Intel.RegisterFactory isa :> IRegisterFactory

  /// Reads an expression the way a DW_FORM_exprloc attribute value is read,
  /// i.e., out of the bytes of a debug section.
  static let readExpr (bytes: byte[]) len offset =
    DebugInformation.readExpr (ReadOnlySpan bytes) regFactory len offset

  (* DW_OP_breg6 pushes DWARF register 6 (RBP on x64) plus a ULEB128 offset,
     so it is the shortest expression that carries an operand. *)
  let [<Literal>] DWOpBreg6 = 0x76uy

  let [<Literal>] DWOpBreg7 = 0x77uy

  /// Asserts that the given expression is the DWARF register `reg` plus `n`.
  static let assertRegPlusNum reg n (expr: Expr) =
    match expr with
    | BinOp(Op = BinOpType.ADD
            Left = Var(RegisterID = rid)
            Right = Num(Value = bv)) ->
      Assert.AreEqual(DWRegister.toRegID isa reg, rid)
      Assert.AreEqual<uint64>(n, bv.ToUInt64())
    | _ ->
      Assert.Fail $"Unexpected expression: {PrettyPrinter.ToString expr}"

  static let rsp = DWRegister.toRegID isa 7uy

  /// Represents the CIE an x64 FDE starts from: the CFA is rsp+8 with the
  /// return address (DWARF register 16) at CFA-8, and offsets are factored by
  /// -8.
  static let x64CIE =
    { Version = 1uy
      AugmentationString = "zR"
      CodeAlignmentFactor = 1UL
      DataAlignmentFactor = -8L
      ReturnAddressRegister = 16uy
      InitialUnwinding =
        lazy
          { Rule = Map.ofList [ ReturnAddress, Offset -8L ]
            CFARegister = 7uy
            CFA = RegPlusOffset(rsp, 8) }
      MovesInitialCFA = false
      Augmentations = [] }

  /// Interprets the given call frame instructions as those of an FDE of the
  /// given CIE in a binary of the given ISA, and returns the last row they
  /// produce.
  static let unwindWith isa cie (bytes: byte[]) =
    let instrs = ReadOnlyMemory bytes
    (FDE.parseCallFrameInstrs cie isa regFactory instrs 0UL).Value
    |> List.last

  /// Interprets the given call frame instructions as those of an x64 FDE, and
  /// returns the last row they produce.
  static let unwind bytes = unwindWith isa x64CIE bytes

  /// Asserts that the CFA of the given row is rsp plus n.
  static let assertCFA n (row: UnwindingEntry) =
    let expected = RegPlusOffset(rsp, n)
    Assert.AreEqual<CanonicalFrameAddress>(expected, row.CanonicalFrameAddress)

  /// Tells whether the given call frame instructions of an FDE start in the
  /// middle of a frame.
  static let startsMidFrame (bytes: byte[]) =
    FDE.startsMidFrame (ReadOnlySpan bytes)

  let [<Literal>] DWCFANop = 0x00uy

  let [<Literal>] DWCFAAdvanceLoc1 = 0x02uy

  let [<Literal>] DWCFAAdvanceLoc2 = 0x03uy

  let [<Literal>] DWCFAAdvanceLoc4 = 0x04uy

  let [<Literal>] DWCFAOffsetExtended = 0x05uy

  let [<Literal>] DWCFAUndefined = 0x07uy

  let [<Literal>] DWCFADefCFA = 0x0cuy

  let [<Literal>] DWCFADefCFAOffset = 0x0euy

  let [<Literal>] DWCFAExpression = 0x10uy

  let [<Literal>] DWCFAValExpression = 0x16uy

  (* DW_CFA_GNU_window_save, which AArch64 reuses as negate_ra_state; B2R2
     does not decode it. *)
  let [<Literal>] DWCFAGNUWindowSave = 0x2duy

  (* The two below carry their operand, a delta or a register, in the low six
     bits. *)
  let [<Literal>] DWCFAAdvanceLoc = 0x40uy

  let [<Literal>] DWCFAOffset = 0x80uy

  [<TestMethod>]
  member _.``[DWARF] string value ends past its terminator``() =
    (* "ab\0cd\0", i.e., an inline string followed by another attribute. *)
    let bytes = [| 0x61uy; 0x62uy; 0x00uy; 0x63uy; 0x64uy; 0x00uy |]
    let first, next = DebugInformation.readCStringValue (ReadOnlySpan bytes) 0
    let span = ReadOnlySpan bytes
    let second, last = DebugInformation.readCStringValue span next
    Assert.AreEqual(DWString "ab", first)
    Assert.AreEqual<int>(3, next)
    Assert.AreEqual(DWString "cd", second)
    Assert.AreEqual<int>(6, last)

  [<TestMethod>]
  member _.``[DWARF] expression is read at a non-zero offset``() =
    let bytes = [| 0xaauy; DWOpBreg6; 0x10uy; 0xbbuy |]
    let value, next = readExpr bytes 2 1
    Assert.AreEqual<int>(3, next)
    match value with
    | DWExprLoc expr -> assertRegPlusNum 6uy 0x10UL expr
    | _ -> Assert.Fail $"Unexpected value: {value}"

  [<TestMethod>]
  member _.``[DWARF] consecutive expressions are read independently``() =
    let bytes = [| DWOpBreg6; 0x10uy; DWOpBreg7; 0x08uy |]
    let first, next = readExpr bytes 2 0
    let second, last = readExpr bytes 2 next
    Assert.AreEqual<int>(2, next)
    Assert.AreEqual<int>(4, last)
    match first, second with
    | DWExprLoc e1, DWExprLoc e2 ->
      assertRegPlusNum 6uy 0x10UL e1
      assertRegPlusNum 7uy 0x08UL e2
    | _ ->
      Assert.Fail $"Unexpected values: {first}, {second}"

  [<TestMethod>]
  member _.``[DWARF] expression may end at the end of the input``() =
    let bytes = [| DWOpBreg6; 0x10uy |]
    let value, next = readExpr bytes 2 0
    Assert.AreEqual<int>(2, next)
    match value with
    | DWExprLoc expr -> assertRegPlusNum 6uy 0x10UL expr
    | _ -> Assert.Fail $"Unexpected value: {value}"

  [<TestMethod>]
  member _.``[DWARF] operand does not run past the expression``() =
    (* The ULEB128 operand is cut in the middle, and the byte that follows,
       which belongs to whatever comes next, must not complete it. *)
    let bytes = [| DWOpBreg6; 0x80uy; 0x7fuy |]
    Assert.ThrowsExactly<LEB128.DecodeException>(fun () ->
      readExpr bytes 2 0 |> ignore) |> ignore

  [<TestMethod>]
  member _.``[DWARF] empty expression fails``() =
    let bytes = [| DWOpBreg6; 0x10uy |]
    Assert.ThrowsExactly<InvalidDWExpr>(fun () ->
      readExpr bytes 0 0 |> ignore) |> ignore

  [<TestMethod>]
  member _.``[DWARF] length past the end of the input fails``() =
    let bytes = [| DWOpBreg6; 0x10uy |]
    Assert.ThrowsExactly<ArgumentOutOfRangeException>(fun () ->
      readExpr bytes 3 0 |> ignore) |> ignore

  [<TestMethod>]
  member _.``[DWARF] undefined register leaves the CFA register``() =
    (* rip, the return address, becomes undefined; the CFA then moves to 16
       bytes past its register, which must still be rsp. *)
    [| DWCFAUndefined; 0x10uy; DWCFADefCFAOffset; 0x10uy |]
    |> unwind
    |> assertCFA 16

  [<TestMethod>]
  member _.``[DWARF] register expression leaves the CFA register``() =
    (* rbx is saved at the address rsp+8 evaluates to. *)
    let saveRbx = [| DWCFAExpression; 0x03uy; 0x02uy; DWOpBreg7; 0x08uy |]
    Array.append saveRbx [| DWCFADefCFAOffset; 0x10uy |]
    |> unwind
    |> assertCFA 16

  [<TestMethod>]
  member _.``[DWARF] value expression leaves the CFA register``() =
    (* rbx is the value rsp+8 evaluates to. *)
    let setRbx = [| DWCFAValExpression; 0x03uy; 0x02uy; DWOpBreg7; 0x08uy |]
    Array.append setRbx [| DWCFADefCFAOffset; 0x10uy |]
    |> unwind
    |> assertCFA 16

  [<TestMethod>]
  member _.``[DWARF] extended offset is factored by the data alignment``() =
    (* rbx is saved two slots below the CFA, a slot being -8 bytes. *)
    let row = unwind [| DWCFAOffsetExtended; 0x03uy; 0x02uy |]
    let rbx = NormalReg(DWRegister.toRegID isa 3uy)
    let saved = Map.tryFind rbx row.Rule
    Assert.AreEqual<UnwindingAction option>(Some(Offset -16L), saved)

  [<TestMethod>]
  member _.``[DWARF] advance of any size counts code units``() =
    (* Where instructions are four bytes long, as on AArch64 and PowerPC, a
       delta of three moves a row three instructions on, whichever operand
       carries it. *)
    let cie = { x64CIE with CodeAlignmentFactor = 4UL }
    for bytes in
      [ [| DWCFAAdvanceLoc ||| 3uy |]
        [| DWCFAAdvanceLoc1; 3uy |]
        [| DWCFAAdvanceLoc2; 3uy; 0uy |]
        [| DWCFAAdvanceLoc4; 3uy; 0uy; 0uy; 0uy |] ] do
      let row = unwindWith isa cie bytes
      Assert.AreEqual<Addr>(12UL, row.Location, $"{bytes[0]}")

  [<TestMethod>]
  member _.``[DWARF] advance reads an unsigned delta in the file order``() =
    (* A big-endian PowerPC binary puts the most significant byte of a delta
       first, and a delta with its top bit set moves a row on all the same. *)
    let ppc = ISA(Architecture.PPC, Endian.Big, WordSize.Bit64)
    let cie = { x64CIE with CodeAlignmentFactor = 4UL }
    for bytes, delta in
      [ [| DWCFAAdvanceLoc2; 0x80uy; 0x01uy |], 0x8001UL
        [| DWCFAAdvanceLoc4; 0x80uy; 0uy; 0uy; 0x01uy |], 0x80000001UL ] do
      let row = unwindWith ppc cie bytes
      Assert.AreEqual<Addr>(delta * 4UL, row.Location, $"{bytes[0]}")

  [<TestMethod>]
  member _.``[DWARF] FDE that first advances starts at an entry``() =
    (* push rbp: the CFA moves only once the push has executed. *)
    let bytes = [| DWCFAAdvanceLoc ||| 1uy; DWCFADefCFAOffset; 0x10uy |]
    Assert.AreEqual<bool>(false, startsMidFrame bytes)

  [<TestMethod>]
  member _.``[DWARF] FDE that restates the frame starts mid-frame``() =
    (* A cold part entered with 40 bytes pushed and rbx saved at CFA-56. *)
    let bytes = [| DWCFADefCFAOffset; 0x30uy; DWCFAOffset ||| 3uy; 0x07uy |]
    Assert.AreEqual<bool>(true, startsMidFrame bytes)

  [<TestMethod>]
  member _.``[DWARF] FDE that rebases the CFA starts mid-frame``() =
    (* A cold part of a function that keeps its frame in rbp: CFA = rbp+16. *)
    let bytes = [| DWCFADefCFA; 0x06uy; 0x10uy |]
    Assert.AreEqual<bool>(true, startsMidFrame bytes)

  [<TestMethod>]
  member _.``[DWARF] FDE that only gives up rip starts at an entry``() =
    (* _start marks the return address undefined, which saves nothing. *)
    let bytes = [| DWCFAUndefined; 0x10uy; DWCFAAdvanceLoc ||| 4uy |]
    Assert.AreEqual<bool>(false, startsMidFrame bytes)

  [<TestMethod>]
  member _.``[DWARF] FDE without instructions starts at an entry``() =
    let nops = [| DWCFANop; DWCFANop; DWCFANop |]
    Assert.AreEqual<bool>(false, startsMidFrame [||])
    Assert.AreEqual<bool>(false, startsMidFrame nops)

  [<TestMethod>]
  member _.``[DWARF] FDE stops at an instruction it cannot decode``() =
    (* The operands of an unknown instruction cannot be skipped, so what
       follows it is never read, and the FDE is taken to start at an entry. *)
    let bytes = [| DWCFAGNUWindowSave; DWCFADefCFAOffset; 0x10uy |]
    Assert.AreEqual<bool>(false, startsMidFrame bytes)

  [<TestMethod>]
  member _.``[DWARF] RISCV registers are numbered alike at both widths``() =
    (* DWARF numbers x0 to x31 and then f0 to f31, which the call frame
       information of an rv32 binary names as much as that of an rv64 one. *)
    let rid reg = B2R2.FrontEnd.RISCV.Register.toRegID reg
    let sp, f1 = rid RISCVReg.X2, rid RISCVReg.F1
    for wordSize in [ WordSize.Bit32; WordSize.Bit64 ] do
      let isa = ISA(Architecture.RISCV, Endian.Little, wordSize)
      Assert.AreEqual<RegisterID>(sp, DWRegister.toRegID isa 2uy)
      Assert.AreEqual<RegisterID>(f1, DWRegister.toRegID isa 33uy)

  [<TestMethod>]
  member _.``[DWARF] PPC registers are numbered alike at both widths``() =
    (* GCC and LLVM number LR 65 and the fields of CR from 68 in .eh_frame,
       and the vector registers from 77, where clang saves v31 as 108. *)
    let rid reg = B2R2.FrontEnd.PPC.Register.toRegID reg
    let numbers =
      [ 1uy, PPCReg.R1
        63uy, PPCReg.F31
        65uy, PPCReg.LR
        70uy, PPCReg.CR2
        108uy, PPCReg.V31A ]
    for wordSize in [ WordSize.Bit32; WordSize.Bit64 ] do
      let isa = ISA(Architecture.PPC, Endian.Big, wordSize)
      for n, reg in numbers do
        Assert.AreEqual<RegisterID>(rid reg, DWRegister.toRegID isa n, $"{n}")

  [<TestMethod>]
  member _.``[DWARF] m68k registers are numbered as GCC numbers them``() =
    (* The CIE of GCC for m68k defines the CFA as r15 (sp) plus 4 and keeps
       the return address in column 24, which the PC takes. *)
    let rid reg = B2R2.FrontEnd.M68K.Register.toRegID reg
    let numbers =
      [ 0uy, M68KReg.D0
        7uy, M68KReg.D7
        8uy, M68KReg.A0
        15uy, M68KReg.A7
        16uy, M68KReg.FP0
        23uy, M68KReg.FP7
        24uy, M68KReg.PC ]
    let isa = ISA Architecture.M68K
    for n, reg in numbers do
      Assert.AreEqual<RegisterID>(rid reg, DWRegister.toRegID isa n, $"{n}")

  [<TestMethod>]
  member _.``[DWARF] S390 registers are numbered as the ABI numbers them``() =
    (* The CIE of GCC for S390 defines the CFA as r15 plus 160 (96 on 31-bit)
       and keeps the return address in column 14. A function that saves f8
       and f10 notes them as 24 and 25, and the 31-bit one that saves f4 and
       f6 as 18 and 19, as the floating-point registers pair up. *)
    let rid reg = B2R2.FrontEnd.S390.Register.toRegID reg
    let numbers =
      [ 14uy, S390Reg.R14
        15uy, S390Reg.R15
        16uy, S390Reg.FPR0
        18uy, S390Reg.FPR4
        19uy, S390Reg.FPR6
        20uy, S390Reg.FPR1
        24uy, S390Reg.FPR8
        25uy, S390Reg.FPR10
        31uy, S390Reg.FPR15
        32uy, S390Reg.CR0
        63uy, S390Reg.AR15
        65uy, S390Reg.PC
        83uy, S390Reg.VR31 ]
    for wordSize in [ WordSize.Bit32; WordSize.Bit64 ] do
      let isa = ISA(Architecture.S390, Endian.Big, wordSize)
      for n, reg in numbers do
        Assert.AreEqual<RegisterID>(rid reg, DWRegister.toRegID isa n, $"{n}")

  [<TestMethod>]
  member _.``[DWARF] Alpha registers are numbered as GCC numbers them``() =
    (* The CIE of GCC for Alpha defines the CFA as r30 (sp) and keeps the
       return address in column 26 (ra), or in 15 (fp) for _start. A
       function that saves f2 notes it as 34. *)
    let rid reg = B2R2.FrontEnd.Alpha.Register.toRegID reg
    let numbers =
      [ 0uy, AlphaReg.R0
        15uy, AlphaReg.R15
        26uy, AlphaReg.R26
        30uy, AlphaReg.R30
        31uy, AlphaReg.R31
        32uy, AlphaReg.F0
        34uy, AlphaReg.F2
        63uy, AlphaReg.F31
        64uy, AlphaReg.PC ]
    let isa = ISA Architecture.Alpha
    for n, reg in numbers do
      Assert.AreEqual<RegisterID>(rid reg, DWRegister.toRegID isa n, $"{n}")

  [<TestMethod>]
  member _.``[DWARF] PA-RISC registers are numbered as GCC numbers them``() =
    (* The CIEs of GCC for PA-RISC define the CFA as r30 (sp) and keep the
       return address in column 2 (rp), or in 31 for millicode. A function
       that saves fr12 notes it as 88. *)
    let rid reg = B2R2.FrontEnd.PARISC.Register.toRegID reg
    let numbers =
      [ 0uy, PARISCReg.GR0
        2uy, PARISCReg.GR2
        30uy, PARISCReg.GR30
        31uy, PARISCReg.GR31
        32uy, PARISCReg.CR11
        72uy, PARISCReg.FPR4L
        73uy, PARISCReg.FPR4R
        88uy, PARISCReg.FPR12L
        127uy, PARISCReg.FPR31R ]
    let isa = ISA(Architecture.PARISC, Endian.Big, WordSize.Bit32)
    for n, reg in numbers do
      Assert.AreEqual<RegisterID>(rid reg, DWRegister.toRegID isa n, $"{n}")
