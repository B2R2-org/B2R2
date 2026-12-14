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

/// Builds the operand of a Python instruction as a tree that follows the way
/// dis writes it: the raw argument, and, when dis writes one in parentheses
/// after it, what the argument names or means.
module internal B2R2.FrontEnd.Python.OperandExprs

open System
open System.Globalization
open B2R2.FrontEnd.BinFile.Python
open B2R2.FrontEnd.BinLifter

let rec private unref obj =
  match obj with
  | PyREF(_, o) -> unref o
  | o -> o

/// The integer a decimal reads as, when it fits the sixty-four bits an
/// integer leaf holds.
let private intOf (text: string) =
  let style = NumberStyles.AllowLeadingSign
  let inv = CultureInfo.InvariantCulture
  match Int64.TryParse(text, style, inv) with
  | true, v ->
    ValueSome(uint64 v)
  | _ ->
    match UInt64.TryParse(text, style, inv) with
    | true, v -> ValueSome v
    | _ -> ValueNone

/// The double a Python float reads as, including the spellings Python gives
/// an infinity and a NaN.
let private floatOf (text: string) =
  match text with
  | "inf" ->
    ValueSome Double.PositiveInfinity
  | "-inf" ->
    ValueSome Double.NegativeInfinity
  | "nan" ->
    ValueSome Double.NaN
  | _ ->
    let inv = CultureInfo.InvariantCulture
    match Double.TryParse(text, NumberStyles.Float, inv) with
    | true, v -> ValueSome v
    | _ -> ValueNone

/// What the argument names, as dis writes it: an integer or a floating-point
/// constant by its value, and anything else, such as a name, a string, a
/// tuple, or what an argument means to the opcode, by its text. An integer
/// too wide for an integer leaf keeps its text too.
let private ofEntry (text: string) resolved =
  let number =
    match resolved |> Option.map unref with
    | Some(PyInt _) | Some(PyLong _) ->
      intOf text |> ValueOption.map OperandExpr.Imm
    | Some(PyBinaryFloat _) | Some(PyFloat _) ->
      floatOf text |> ValueOption.map OperandExpr.FImm
    | _ ->
      ValueNone
  ValueOption.defaultValue (OperandExpr.Sym text) number

let private ofOperand (ins: Instruction) arg resolved =
  let arg = OperandExpr.Imm(uint64 (arg: int))
  match Disasm.buildOperand ins ins.Opcode with
  | Some text ->
    let entry = ofEntry text resolved
    OperandExpr.Op(OperatorKind.Custom "resolve", [| arg; entry |])
  | None ->
    arg

/// The operands of the instruction as trees.
let ofInstruction (ins: Instruction) =
  match ins.Operands with
  | NoOperand -> [||]
  | OneOperand(arg, resolved) -> [| ofOperand ins arg resolved |]
