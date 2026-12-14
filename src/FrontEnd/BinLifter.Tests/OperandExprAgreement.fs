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

namespace B2R2.FrontEnd.Tests

open System
open System.Globalization
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2.FrontEnd.BinLifter

/// <summary>
/// Checks that the operand trees of an instruction agree with its disassembly:
/// that their leaves, read left to right, are the registers and values its
/// words show, in the order it shows them. A register matches a Variable word
/// by name and an integer or a floating-point leaf a Value word by value, and
/// every Variable and Value word up to a comment has to be matched. A name
/// (Sym) matches a Variable or Value word of the same text, or a String word
/// holding it, since a disassembler may write a condition or an option as
/// plain text. The tests of every architecture share it, by linking this file.
/// </summary>
module internal OperandExprAgreement =
  let private parseMagnitude (body: string) =
    let invariant = CultureInfo.InvariantCulture
    let hex = body.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
    let digits = if hex then body.Substring 2 else body
    let style =
      if hex then NumberStyles.AllowHexSpecifier else NumberStyles.None
    match UInt64.TryParse(digits, style, invariant) with
    | true, v -> ValueSome v
    | false, _ -> ValueNone

  /// The integer a Value word shows, in hex or in decimal, with an optional #
  /// and an optional sign ahead of it, as the 64 bits of its two's complement.
  let intOf (text: string) =
    let text = text.TrimStart '#'
    let negative = text.StartsWith "-"
    match parseMagnitude (text.TrimStart('+', '-')) with
    | ValueSome m when negative -> ValueSome(0UL - m)
    | ValueSome m -> ValueSome m
    | ValueNone -> ValueNone

  /// The floating-point number a Value word shows, with an optional #.
  let floatOf (text: string) =
    let style = NumberStyles.Float ||| NumberStyles.AllowThousands
    let text = text.TrimStart '#'
    match Double.TryParse(text, style, CultureInfo.InvariantCulture) with
    | true, v -> ValueSome v
    | false, _ -> ValueNone

  /// Whether two floating-point numbers agree up to the digits a disassembly
  /// rounds a fraction to.
  let private closeTo (actual: float) (shown: float) =
    shown = actual
    || (Double.IsNaN shown && Double.IsNaN actual)
    || abs (shown - actual) <= 1e-6 * max 1.0 (abs actual)

  /// Tells whether a Value word shows the value of an integer or a
  /// floating-point leaf, read by intOf and floatOf. An architecture whose
  /// disassembly writes values some other way passes its own function in its
  /// place, falling back to this one.
  let defaultValueMatches leaf text =
    match leaf with
    | OperandExpr.Imm v -> intOf text = ValueSome v
    | OperandExpr.FImm f -> floatOf text |> ValueOption.exists (closeTo f)
    | _ -> false

  let private isText (word: AsmWord) = word.AsmWordKind = AsmWordKind.String

  let private isShown (word: AsmWord) =
    isText word
    || word.AsmWordKind = AsmWordKind.Variable
    || word.AsmWordKind = AsmWordKind.Value

  let private matches valueMatches leaf (word: AsmWord) =
    match leaf, word.AsmWordKind with
    | OperandExpr.Reg name, AsmWordKind.Variable ->
      name = word.AsmWordValue
    | OperandExpr.Imm _, AsmWordKind.Value
    | OperandExpr.FImm _, AsmWordKind.Value ->
      valueMatches leaf word.AsmWordValue
    | OperandExpr.Sym name, AsmWordKind.Variable
    | OperandExpr.Sym name, AsmWordKind.Value ->
      name = word.AsmWordValue
    | OperandExpr.Sym name, AsmWordKind.String ->
      word.AsmWordValue.Contains name
    | _ ->
      false

  /// The words after the one the leaf matches, passing over String words only.
  let rec private consume valueMatches leaf words =
    match words with
    | word :: rest when matches valueMatches leaf word -> Some rest
    | word :: rest when isText word -> consume valueMatches leaf rest
    | _ -> None

  let rec private agree valueMatches words leaves =
    match leaves with
    | [] ->
      List.forall isText words
    | leaf :: rest ->
      match consume valueMatches leaf words with
      | Some remaining -> agree valueMatches remaining rest
      | None -> false

  /// Whether the leaves agree with the words of a disassembly.
  let agreesWith valueMatches (words: AsmWord[]) (leaves: OperandExpr[]) =
    let words =
      words
      |> Array.takeWhile (fun w ->
        w.AsmWordKind <> AsmWordKind.CommentDelimiter)
      |> Array.filter isShown
      |> List.ofArray
    agree valueMatches words (List.ofArray leaves)

  /// Shows a leaf in a failure message.
  let private leafToString leaf =
    match leaf with
    | OperandExpr.Reg name -> $"Reg {name}"
    | OperandExpr.Imm value -> $"Imm 0x{value:x}"
    | OperandExpr.FImm value -> $"FImm {value}"
    | OperandExpr.Sym name -> $"Sym {name}"
    | _ -> "?"

  /// Shows the leaves in a failure message.
  let private leavesToString leaves =
    leaves |> Array.map leafToString |> String.concat "; "

  /// A description of how the operand trees of the instruction disagree with
  /// its disassembly, or None when they agree.
  let disagreement valueMatches wordSize (ins: IInstruction) =
    let words = ins.Decompose(AsmWordDisasmBuilder(false, null, wordSize))
    let leaves =
      (ins :?> IOperandExpressible).OperandExprs()
      |> Array.collect OperandExpr.leaves
    if agreesWith valueMatches words leaves then None
    else Some $"{ins.Disasm()}: [{leavesToString leaves}]"

  let private tryParse (parser: IInstructionParsable) (bytes: byte[]) =
    try Some(parser.Parse(bytes, 0UL))
    with :? ParsingFailureException -> None

  let private hasOperands (ins: IInstruction) =
    (ins :?> IOperandExpressible).OperandExprs().Length > 0

  /// Parses every pattern and checks each instruction with operands. Returns
  /// how many were compared, so that a run that compared nothing cannot pass,
  /// and the first distinct disagreements.
  let check valueMatches wordSize parser (patterns: seq<byte[]>) =
    let compared =
      patterns
      |> Seq.choose (tryParse parser)
      |> Seq.filter hasOperands
      |> Seq.toList
    let failures =
      compared
      |> List.choose (disagreement valueMatches wordSize)
      |> List.distinct
    List.length compared, List.truncate 30 failures

  /// Asserts that the results of check compared at least the given number of
  /// instructions, and found no disagreement among them.
  let assertAgree (minCompared: int) results =
    let compared = List.sumBy fst results
    let failures = List.collect snd results
    if compared < minCompared then Assert.Fail $"Only {compared} compared."
    else ()
    Assert.AreEqual<string>(
      "",
      String.concat "\n" failures,
      "The operand trees of these instructions disagree with their text."
    )
