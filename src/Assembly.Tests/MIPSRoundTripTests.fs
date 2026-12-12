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

namespace B2R2.Assembly.Tests

open System
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.MIPS
open B2R2.Assembly.BinLowerer
open B2R2.Assembly.MIPS

/// Represents what happened when a reference encoding was round-tripped.
type internal MIPSOutcome =
  /// The re-encoded word disassembles back to the text we started from.
  | MIPSPreserved
  /// The re-encoded word means something other than the text we started from.
  | MIPSAltered of actual: string
  /// The assembler cannot encode this instruction yet.
  | MIPSUnsupported

/// <summary>
/// Checks the MIPS assembler against B2R2's own MIPS decoder, which is far
/// better tested (see B2R2.FrontEnd.MIPS.Tests). For each reference encoding
/// we disassemble it into canonical MIPS syntax, hand that text back to the
/// assembler, and disassemble the result again. Comparing the resulting *text*
/// rather than the bytes means that picking a valid-but-different encoding is
/// not a failure, while emitting a word that means something else is.
///
/// Nothing here is a hand-written expectation, and nothing is a hand-written
/// input either: MIPSSweep walks the encoding space and the decoder says what
/// each word means, so the set of instructions under test is whatever the
/// decoder currently understands. Forms that canonical disassembly cannot
/// express - labels above all - are pinned by the hand-written tests below.
/// </summary>
[<TestClass>]
type MIPSRoundTripTests() =

  static let isa32 = ISA(Architecture.MIPS, Endian.Little, WordSize.Bit32)

  static let isa64 = ISA(Architecture.MIPS, Endian.Little, WordSize.Bit64)

  /// One parser for each word size, reused across the whole sweep. The sweep
  /// asks for millions of decodings, so building one each time would dominate
  /// the run.
  static let parser32 =
    Parser(isa32, BinReader.Init Endian.Little) :> IInstructionParsable

  static let parser64 =
    Parser(isa64, BinReader.Init Endian.Little) :> IInstructionParsable

  static let assembler32 = Assembler(isa32, 0UL) :> ILowerable

  /// The Release 6 pair. A sweep at one release has to be encoded and
  /// decoded at that release: the same text means different words on either
  /// side of the boundary.
  static let isaR6 =
    ISA(
      Architecture.MIPS,
      Endian.Little,
      WordSize.Bit64,
      int MIPSRelease.R6
    )

  static let assemblerR6 = Assembler(isaR6, 0UL) :> ILowerable

  static let parserR6 =
    Parser(isaR6, BinReader.Init Endian.Little) :> IInstructionParsable

  static let assembler64 = Assembler(isa64, 0UL) :> ILowerable

  /// The second encoding of the same instruction set. It is the same text
  /// over a different word, so everything above the encoder is shared and
  /// what a sweep of it adds is the word underneath.
  static let isaMicro =
    ISA(
      Architecture.MIPS,
      Endian.Little,
      WordSize.Bit64,
      int MIPSISAMode.MicroMIPS
    )

  static let assemblerMicro = Assembler(isaMicro, 0UL) :> ILowerable

  static let parserMicro =
    Parser(isaMicro, BinReader.Init Endian.Little)
    :> IInstructionParsable

  static let isaMicroR6 =
    ISA(
      Architecture.MIPS,
      Endian.Little,
      WordSize.Bit64,
      int MIPSISAMode.MicroMIPS ||| int MIPSRelease.R6
    )

  static let assemblerMicroR6 = Assembler(isaMicroR6, 0UL) :> ILowerable

  static let parserMicroR6 =
    Parser(isaMicroR6, BinReader.Init Endian.Little)
    :> IInstructionParsable

  /// MIPS16e, which has no Release 6 form: the release removed the ASE.
  static let isa16 =
    ISA(
      Architecture.MIPS,
      Endian.Little,
      WordSize.Bit32,
      int MIPSISAMode.MIPS16
    )

  static let assembler16 = Assembler(isa16, 0UL) :> ILowerable

  static let parser16 =
    Parser(isa16, BinReader.Init Endian.Little) :> IInstructionParsable

  static let isa1664 =
    ISA(
      Architecture.MIPS,
      Endian.Little,
      WordSize.Bit64,
      int MIPSISAMode.MIPS16
    )

  static let assembler1664 = Assembler(isa1664, 0UL) :> ILowerable

  static let parser1664 =
    Parser(isa1664, BinReader.Init Endian.Little) :> IInstructionParsable

  static let disasm (parser: IInstructionParsable) (bytes: byte[]) =
    (parser.Parse(bytes, 0UL)).Disasm()

  static let encodeFirst (assembler: ILowerable) text =
    match assembler.Lower text with
    | Ok((_, bytes) :: _) -> Some bytes
    | Ok [] | Error _ -> None

  /// Encodes the given source and disassembles the result, so that a source
  /// text stands in for the word a probe was decoded from.
  static let roundTrip assembler parser (source: string) =
    match (try encodeFirst assembler source with _ -> None) with
    | None ->
      MIPSUnsupported
    | Some encoded ->
      let actual = try disasm parser encoded with _ -> "<undecodable>"
      if actual = source then MIPSPreserved else MIPSAltered actual

  /// Describes a source that does not encode to a word meaning the same.
  static let brokenSource assembler parser source =
    match roundTrip assembler parser source with
    | MIPSPreserved -> None
    | MIPSAltered actual -> Some $"'{source}' encoded as '{actual}'"
    | MIPSUnsupported -> Some $"'{source}' is not encodable"

  /// Every probe the sweep produces. The sweep is the expensive part of this
  /// file, so it runs once for the class rather than once for each test that
  /// reads it.
  static let sweepProbes = lazy (MIPSSweep.probes ())

  /// The same sweep over the Release 6 encoding space.
  static let sweepProbesR6 = lazy (MIPSSweep.probesR6 ())

  /// The same again over the microMIPS encoding space, at both releases.
  static let sweepProbesMicro = lazy (MicroMIPSSweep.probes ())

  static let sweepProbesMicroR6 = lazy (MicroMIPSSweep.probesR6 ())

  /// The same again over MIPS16e, which is the third encoding and the one
  /// whose space is small enough to walk whole.
  static let sweepProbes16 = lazy (MIPS16Sweep.probes ())

  static let sweepProbes1664 = lazy (MIPS16Sweep.probes64 ())

  /// What the decoder of the other word size makes of a probe, which differs
  /// from what the sweep recorded only in how the registers are named.
  static let textAt (parser: IInstructionParsable) (word: uint32) =
    try Some((parser.Parse(BitConverter.GetBytes word, 0UL)).Disasm())
    with _ -> None

  /// The instruction a place is written into, over and over, so that a label
  /// can be put out of reach of the instruction naming it.
  let padding = String.replicate 200 "  nop\n"

  /// <summary>
  /// The sources a branch to a label is tried in, each paired with the index
  /// of the instruction under test and the address its label sits at.
  ///
  /// A label is reached from below as well as from above, and from far enough
  /// away that an offset holding too few bits would not reach it.
  /// </summary>
  let branchCases source =
    [ $"L:\n  nop\n  {source}\n  nop", 1, 0x0UL
      $"  {source}\n{padding}L:\n  nop", 0, 0x324UL
      $"L:\n{padding}  {source}\n  nop", 200, 0x0UL ]

  /// Every instruction that names a place, paired with how the disassembler
  /// writes it once it has resolved one.
  let branchSources =
    [ "b L", "b"
      "bal L", "bal"
      "beq v0, v1, L", "beq v0, v1,"
      "bne v0, v1, L", "bne v0, v1,"
      "beql v0, v1, L", "beql v0, v1,"
      "bnel v0, v1, L", "bnel v0, v1,"
      "bgez v0, L", "bgez v0,"
      "bgezal v0, L", "bgezal v0,"
      "bgtz v0, L", "bgtz v0,"
      "blez v0, L", "blez v0,"
      "bltz v0, L", "bltz v0,"
      "bltzal v0, L", "bltzal v0,"
      "bc1f L", "bc1f"
      "bc1t L", "bc1t"
      "bc1f 0x2, L", "bc1f 0x2,"
      "bc1t 0x2, L", "bc1t 0x2,"
      "j L", "j"
      "jal L", "jal" ]

  /// Sources that name no instruction at all, either because a number does not
  /// fit where it is written or because a register cannot be named there.
  let unencodableSources =
    [ "addiu v0, v1, 0x8000"
      "daddiu v0, v1, 0xffffffffffff7fff"
      "andi v0, v1, 0x10000"
      "lui v0, 0x10000"
      "sll v0, v1, 0x20"
      "sync 0x20"
      "lw v0, 0x8000(a0)"
      "sw v0, -32769(a0)"
      "rdhwr v0, v1, 0x8"
      "align v0, v1, v2, 0x4"
      "dalign v0, v1, v2, 0x8"
      "ext v0, v1, 0x0, 0x21"
      "ins v0, v1, 0x1f, 0x8"
      "add f0, f1, f2"
      "add.s v0, v1, v2"
      "add.w f0, f1, f2"
      "cvt.s.s f0, f1"
      "cvt.d.d f0, f1"
      "mfc1 v0, v1"
      "ldc1 v0, 0(a0)"
      "prefx 0x2, a1(a0)"
      "jr"
      "jr v0, v1"
      "frobnicate v0, v1" ]

  /// Sources written the way a person writes one rather than the way the
  /// disassembler does, each paired with the instruction it names.
  let writtenSources =
    [ "  addiu $v0, $v1, 1  # what a person writes", "addiu v0, v1, 0x1"
      "addiu r2, r3, 0x1 ; and the other way of saying so", "addiu v0, v1, 0x1"
      "ADDIU V0, V1, 0x1", "addiu v0, v1, 0x1"
      "addiu v0, v1, -1", "addiu v0, v1, 0xffffffffffffffff"
      "lw v0, (a0)", "lw v0, 0(a0)"
      "lw $2, -8($4)", "lw v0, -8(a0)"
      "c.eq.s $f4, $f2", "c.eq.s f4, f2"
      "sync", "sync 0x0" ]

  /// <summary>
  /// The same rule over Release 6, which is a separate encoding space and
  /// so a separate obligation: an instruction the Release 6 decoder reads
  /// is one the assembler has to be able to write.
  /// </summary>
  [<TestMethod>]
  [<TestCategory("Sweep")>]
  member _.``Every Release 6 instruction the decoder decodes encodes``() =
    let probes = sweepProbesR6.Force()
    (* One line per MNEMONIC rather than per probe. The sweep produces
       thousands of probes and a message naming each one is long enough
       for the runner to truncate it, which hides everything after the
       first entry -- a list of dozens read as a single failure. *)
    let broken =
      probes
      |> List.choose (fun probe ->
        brokenSource assemblerR6 parserR6 probe.Text
        |> Option.map (fun _ -> probe.Text.Split(' ')[0]))
      |> List.distinct
      |> List.sort
    (* The assertion message is truncated by the runner once it grows past
       a few hundred characters, which is how a list of dozens came to read
       as a single failure. Console output is not truncated. *)
    let names = String.concat " " broken
    let swept, bad = List.length probes, List.length broken
    printsn $"R6-SWEPT({swept}) UNENCODABLE({bad}): {names}"
    Assert.AreEqual<string>(
      "",
      String.concat "\n" broken,
      $"These Release 6 instructions decode but do not encode "
      + $"(of {List.length probes} probes swept)."
    )

  [<TestMethod>]
  [<TestCategory("Sweep")>]
  member _.``Every instruction the decoder decodes, the assembler encodes``() =
    let broken =
      sweepProbes.Force()
      |> List.choose (fun probe ->
        textAt parser32 probe.Word
        |> Option.bind (brokenSource assembler32 parser32))
      |> List.distinct
      |> List.sort
    Assert.AreEqual<string>(
      "",
      String.concat "\n" broken,
      "These instructions decode but no longer encode, or encode to a word \
       that means something else."
    )

  /// <summary>
  /// Checks the same instructions where the source is sixty-four bits wide.
  ///
  /// Eight of the general registers are written by one name there and by
  /// another in a thirty-two bit source, and which of the two an instruction
  /// is written in follows from how wide what it works on is rather than from
  /// how wide the source is, so the two vocabularies meet within one source.
  /// </summary>
  [<TestMethod>]
  [<TestCategory("Sweep")>]
  member _.``Every instruction encodes where the source is 64-bit``() =
    let broken =
      sweepProbes.Force()
      |> List.choose (fun probe ->
        textAt parser64 probe.Word
        |> Option.bind (brokenSource assembler64 parser64))
      |> List.distinct
      |> List.sort
    Assert.AreEqual<string>(
      "",
      String.concat "\n" broken,
      "These instructions no longer encode where the source is 64-bit."
    )

  [<TestMethod>]
  member _.``Branches and jumps to a label reach it in both directions``() =
    let wrong =
      [ for written, expected in branchSources do
          for source, index, target in branchCases written ->
            expected, source, index, target ]
      |> List.choose (fun (expected, source, index, target) ->
        match (try assembler32.Lower source with _ -> Error "raised") with
        | Error _ | Ok [] ->
          Some $"'{expected} L' does not assemble"
        | Ok encoded ->
          let addr = uint64 (4 * index)
          let text =
            try (parser32.Parse(snd (List.item index encoded), addr)).Disasm()
            with _ -> "<undecodable>"
          if text = $"{expected} 0x{target:x}" then None
          else Some $"'{expected} L' at 0x{addr:x} became '{text}'")
      |> List.distinct
      |> List.sort
    Assert.AreEqual<string>(
      "",
      String.concat "\n" wrong,
      "These branches no longer reach the instruction their label marks."
    )

  /// <summary>
  /// Checks that a source asking for what no encoding can say is refused
  /// rather than encoded.
  ///
  /// A field that silently drops what does not fit encodes an instruction the
  /// source did not ask for, which is worse than encoding nothing at all.
  /// </summary>
  [<TestMethod>]
  member _.``A source no encoding can say does not encode``() =
    let encoded =
      unencodableSources
      |> List.choose (fun source ->
        match (try encodeFirst assembler32 source with _ -> None) with
        | None ->
          None
        | Some bytes ->
          let text = try disasm parser32 bytes with _ -> "<undecodable>"
          Some $"'{source}' encoded as '{text}'")
      |> List.sort
    Assert.AreEqual<string>(
      "",
      String.concat "\n" encoded,
      "These ask for something no MIPS encoding can say."
    )

  /// <summary>
  /// Checks that the registers of an instruction are read in the vocabulary
  /// the disassembler writes them in, which is the one the processor's width
  /// belongs to -- o32's names on a 32-bit processor and n64's on a 64-bit
  /// one -- whatever width the instruction itself works on.
  /// </summary>
  [<TestMethod>]
  member _.``The registers are read in the vocabulary of the width``() =
    let wrong =
      [ isa32, "daddu t0, t1, t2", 0x012a402du
        isa64, "daddu a4, a5, a6", 0x012a402du
        isa32, "sd t0, 0(t1)", 0xfd280000u
        isa64, "sd a4, 0(a5)", 0xfd280000u
        isa32, "sw t0, 0(t1)", 0xad280000u
        isa64, "sw a4, 0(a5)", 0xad280000u ]
      |> List.choose (fun (isa, source, expected) ->
        let assembler = Assembler(isa, 0UL) :> ILowerable
        match (try encodeFirst assembler source with _ -> None) with
        | None ->
          Some $"'{source}' does not assemble"
        | Some bytes ->
          let word = BitConverter.ToUInt32(bytes, 0)
          if word = expected then None
          else Some $"'{source}' encoded as 0x{word:x8}")
      |> List.sort
    Assert.AreEqual<string>(
      "",
      String.concat "\n" wrong,
      "These name registers the disassembler writes other names for."
    )

  /// Checks that a word comes out in the order the ISA stores its bytes in,
  /// which is the one thing about an encoding that the word itself cannot say.
  [<TestMethod>]
  member _.``The bytes come out in the order the ISA stores them``() =
    let isa = ISA(Architecture.MIPS, Endian.Big, WordSize.Bit32)
    let assembler = Assembler(isa, 0UL) :> ILowerable
    let source = "addiu v0, v1, 0x1"
    let hex (bytes: byte[]) = Convert.ToHexString bytes
    match encodeFirst assembler source, encodeFirst assembler32 source with
    | Some big, Some little ->
      Assert.AreEqual<string>(hex (Array.rev little), hex big)
    | _ ->
      Assert.Fail $"'{source}' does not assemble"

  /// <summary>
  /// Checks that a source written the way a person writes one names the same
  /// instruction as the canonical text for it.
  ///
  /// What the disassembler writes is only part of what an assembler has to
  /// read: a source of its own writes a register with a dollar sign or by its
  /// number, writes a number below zero with a sign rather than as the bits it
  /// lands in, and says in a comment what it is doing.
  /// </summary>
  [<TestMethod>]
  member _.``A source may be written the way a person writes one``() =
    let wrong =
      writtenSources
      |> List.choose (fun (source, expected) ->
        match (try encodeFirst assembler32 source with _ -> None) with
        | None ->
          Some $"'{source}' does not assemble"
        | Some bytes ->
          let text = try disasm parser32 bytes with _ -> "<undecodable>"
          if text = expected then None
          else Some $"'{source}' encoded as '{text}'")
      |> List.sort
    Assert.AreEqual<string>(
      "",
      String.concat "\n" wrong,
      "These are no longer read as the instruction they name."
    )

  /// SYNCI and AUIPC, which the decoder read and the disassembler could not
  /// name: SYNCI at both releases and in microMIPS, AUIPC in Release 6.
  [<TestMethod>]
  member _.``SYNCI and AUIPC encode and print``() =
    let cases =
      [ assembler32, parser32, "synci 8(a0)"
        assemblerR6, parserR6, "synci -16(sp)"
        assemblerMicro, parserMicro, "synci 8(a0)"
        assemblerR6, parserR6, "auipc v0, 0x1234"
        assemblerMicroR6, parserMicroR6, "auipc v0, 0x1234" ]
    for assembler, parser, source in cases do
      Assert.AreEqual<string option>(None, brokenSource assembler parser source)

  /// <summary>
  /// Release 6 writes the instructions it moved in the encodings it moved
  /// them to: the count-leading instructions and SDBBP into SPECIAL, and the
  /// load-linked and store-conditional instructions and PREF into SPECIAL3.
  /// The earlier encodings are Reserved Instructions there, so a word written
  /// the old way would not read back at all.
  /// </summary>
  [<TestMethod>]
  member _.``Release 6 writes what it moved where it moved it``() =
    let sources =
      [ "clz v0, v1"
        "clo v0, v1"
        "dclz v0, v1"
        "dclo v0, v1"
        "sdbbp 0x5"
        "ll v0, 8(a0)"
        "sc v0, -8(a0)"
        "lld v0, 8(a0)"
        "scd v0, 8(a0)"
        "pref 0x1, 8(a0)" ]
    for source in sources do
      let broken = brokenSource assemblerR6 parserR6 source
      Assert.AreEqual<string option>(None, broken)

  /// Coprocessor 2's moves, its operation and its loads and stores, at both
  /// releases: the numbers that name its registers are written as numbers,
  /// and Release 6 writes the loads and stores into COP2.
  [<TestMethod>]
  member _.``Coprocessor 2 encodes and prints``() =
    let cases =
      [ assembler32, parser32, "mfc2 v0, 0x1805"
        assembler32, parser32, "mthc2 v0, 0x7"
        assembler32, parser32, "cop2 0x123456"
        assembler32, parser32, "lwc2 0x2, 16(a0)"
        assembler64, parser64, "dmfc2 v0, 0x0"
        assembler64, parser64, "sdc2 0x2, -16(a0)"
        assemblerR6, parserR6, "lwc2 0x2, -16(a0)"
        assemblerR6, parserR6, "cfc2 v0, 0x800" ]
    for assembler, parser, source in cases do
      Assert.AreEqual<string option>(None, brokenSource assembler parser source)

  /// Checks that a source the assembler refuses leaves it able to read the
  /// next one, which a parser keeping state across a failure would not.
  [<TestMethod>]
  member _.``A refused source leaves the assembler usable``() =
    for bad in unencodableSources do
      (try encodeFirst assembler32 bad |> ignore with _ -> ())
      match assembler32.Lower "  nop\n  addiu v0, v1, 0x1" with
      | Ok [ _; _ ] -> ()
      | Ok _ | Error _ -> Assert.Fail $"'{bad}' left the assembler unusable"

  /// <summary>
  /// The same rule over the second encoding: anything the microMIPS decoder
  /// decodes, the assembler encodes to a word meaning the same.
  /// </summary>
  [<TestMethod>]
  [<TestCategory("Sweep")>]
  member _.``Every microMIPS instruction the decoder decodes encodes``() =
    let probes = sweepProbesMicro.Force()
    let broken =
      probes
      |> List.choose (fun probe ->
        brokenSource assemblerMicro parserMicro probe.Text)
      |> List.distinct
      |> List.sort
    let swept, bad = List.length probes, List.length broken
    let report = String.concat "\n" broken
    printsn $"MICROMIPS-SWEPT({swept}) UNENCODABLE({bad}):\n{report}"
    Assert.AreEqual<string>(
      "",
      String.concat "\n" broken,
      "These microMIPS instructions do not encode, or mean something else."
    )

  /// The same over the Release 6 microMIPS encoding space, which is a
  /// different space rather than an extension of this one.
  [<TestMethod>]
  [<TestCategory("Sweep")>]
  member _.``Every Release 6 microMIPS instruction encodes``() =
    let probes = sweepProbesMicroR6.Force()
    let broken =
      probes
      |> List.choose (fun probe ->
        brokenSource assemblerMicroR6 parserMicroR6 probe.Text)
      |> List.distinct
      |> List.sort
    let swept, bad = List.length probes, List.length broken
    let report = String.concat "\n" broken
    printsn $"MICROMIPS-R6-SWEPT({swept}) UNENCODABLE({bad}):\n{report}"
    Assert.AreEqual<string>(
      "",
      String.concat "\n" broken,
      "These Release 6 microMIPS instructions do not encode, or differ."
    )

  /// <summary>
  /// The Release 6 microMIPS words the decoder took from the manuals -- the
  /// multiplies and divides that write one register, the 32-bit compact
  /// jumps, DAHI, DATI, SYNCI's new place and CACHE's nine-bit offset -- are
  /// what the assembler writes (MD00582 revision 6.04, pp.144, 182, 202, 204,
  /// 256 and 338; MD00594 revision 6.01, pp.134, 210 and 312). The sweep
  /// holds the assembler to the decoder, which a decoder and an assembler
  /// wrong the same way pass; this holds both to the page, the one witness
  /// Release 6 microMIPS has.
  /// </summary>
  [<TestMethod>]
  member _.``Release 6 microMIPS writes the words the manuals draw``() =
    let cases =
      [ "mul v0, v1, a0", 0x00831018u
        "muh v0, v1, a0", 0x00831058u
        "mulu v0, v1, a0", 0x00831098u
        "muhu v0, v1, a0", 0x008310d8u
        "div v0, v1, a0", 0x00831118u
        "mod v0, v1, a0", 0x00831158u
        "divu v0, v1, a0", 0x00831198u
        "modu v0, v1, a0", 0x008311d8u
        "jalrc ra, a1", 0x03e50f3cu
        "jalrc.hb ra, a1", 0x03e51f3cu
        "dahi v1, 0xf234", 0x4223f234u
        "dati v1, 0xf234", 0x4203f234u
        "ddiv v0, v1, a0", 0x58831118u
        "dmod v0, v1, a0", 0x58831158u
        "ddivu v0, v1, a0", 0x58831198u
        "dmodu v0, v1, a0", 0x588311d8u
        "dmul v0, v1, a0", 0x58831018u
        "dmuh v0, v1, a0", 0x58831058u
        "dmulu v0, v1, a0", 0x58831098u
        "dmuhu v0, v1, a0", 0x588310d8u
        "synci 8(a0)", 0x41840008u
        "cache 0x15, -16(a1)", 0x22a561f0u ]
    for source, word in cases do
      let expected = ByteArray.toHexString (MicroMIPSSweep.bytesOf word)
      let actual =
        encodeFirst assemblerMicroR6 source
        |> Option.map ByteArray.toHexString
        |> Option.defaultValue "-"
      Assert.AreEqual<string>(expected, actual, source)

  /// <summary>
  /// The extended I64 forms, which the sweep cannot build (it follows every
  /// halfword with a NOP): each decodes to the sixteen-bit immediate the
  /// prefix widens, and the assembler writes the same two halfwords back.
  /// </summary>
  [<TestMethod>]
  member _.``The extended 64-bit MIPS16e I64 forms round-trip``() =
    let words =
      [ "fff758f8"
        "22f294f9"
        "fff710fa"
        "d9f707fb"
        "00f160fc"
        "eff71ffd"
        "9ff7bcfe"
        "fff77fff" ]
    for hex in words do
      let bytes = ByteArray.ofHexString hex
      let text = disasm parser1664 bytes
      let encoded = encodeFirst assembler1664 text
      Assert.AreEqual<string>(hex, encoded |> Option.map (fun b ->
        ByteArray.toHexString b) |> Option.defaultValue "-", text)

  /// <summary>
  /// The same rule over the third encoding: anything the MIPS16e decoder
  /// decodes, the assembler encodes to a halfword pair meaning the same.
  /// </summary>
  [<TestMethod>]
  [<TestCategory("Sweep")>]
  member _.``Every MIPS16e instruction the decoder decodes encodes``() =
    let probes = sweepProbes16.Force()
    let broken =
      probes
      |> List.choose (fun probe ->
        brokenSource assembler16 parser16 probe.Text)
      |> List.distinct
      |> List.sort
    let swept, bad = List.length probes, List.length broken
    let report = String.concat "\n" broken
    printsn $"MIPS16E-SWEPT({swept}) UNENCODABLE({bad}):\n{report}"
    Assert.AreEqual<string>(
      "",
      String.concat "\n" broken,
      "These MIPS16e instructions do not encode, or mean something else."
    )

  /// The same with the doubleword instructions, which only MIPS64 has and
  /// which no reference executes -- so this is the whole of what is claimed
  /// for them.
  [<TestMethod>]
  [<TestCategory("Sweep")>]
  member _.``Every 64-bit MIPS16e instruction encodes``() =
    let probes = sweepProbes1664.Force()
    let broken =
      probes
      |> List.choose (fun probe ->
        brokenSource assembler1664 parser1664 probe.Text)
      |> List.distinct
      |> List.sort
    let swept, bad = List.length probes, List.length broken
    let report = String.concat "\n" broken
    printsn $"MIPS16E-64-SWEPT({swept}) UNENCODABLE({bad}):\n{report}"
    Assert.AreEqual<string>(
      "",
      String.concat "\n" broken,
      "These 64-bit MIPS16e instructions do not encode, or differ."
    )

// vim: set tw=80 sts=2 sw=2:
