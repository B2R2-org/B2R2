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

/// Provides the instructions of an export, along with the mnemonics, the
/// operands, and the expressions that they refer to.
[<RequireQualifiedAccess>]
module internal B2R2.RearEnd.BinExport.Instructions

open System.Collections.Generic
open B2R2
open B2R2.FrontEnd
open B2R2.FrontEnd.BinLifter
open B2R2.RearEnd.BinExport.BinExport2

/// Represents the instructions of an export, along with what they refer to.
type Table =
  { /// The instructions, sorted by address.
    Instructions: Instruction[]
    /// The mnemonics, most frequent first.
    Mnemonics: string[]
    /// The expressions of the operands.
    Expressions: Expression[]
    /// The operands of the instructions.
    Operands: Operand[]
    /// The index of the instruction at each address.
    Indices: Dictionary<Addr, int> }

let private mnemonicOf builder (ins: IInstruction) =
  ins.Decompose builder
  |> Array.tryFind (fun word -> word.AsmWordKind = AsmWordKind.Mnemonic)
  |> Option.map (fun word -> word.AsmWordValue)
  |> Option.defaultValue ""

/// Returns the given mnemonics ranked by how often they occur, the most
/// frequent first, so that the most frequent one takes the default index,
/// along with the rank of each.
let private rankMnemonics mnemonics =
  let ranked =
    mnemonics
    |> Array.countBy id
    |> Array.sortBy (fun (mnemonic, count) -> -count, mnemonic)
    |> Array.map fst
  let ranks = Dictionary()
  ranked |> Array.iteri (fun rank mnemonic -> ranks[mnemonic] <- rank)
  ranked, ranks

let private endsAt addr (ins: IInstruction) =
  ins.Address + uint64 ins.Length = addr

/// Tells whether the address of the instruction at the given index goes in,
/// which it does where the instruction before does not end at it, since
/// BinDiff works out a missing address from the instruction before, and where
/// a function starts, since BinDiff finds the flow graph of a function by the
/// address of its first instruction as it is written.
let private hasAddress (entries: HashSet<Addr>) (inss: IInstruction[]) idx =
  let addr = inss[idx].Address
  idx = 0 || not (endsAt addr inss[idx - 1]) || entries.Contains addr

let private toInstruction (hdl: BinHandle) (operands: OperandTable) ins =
  let ins: IInstruction = ins
  { Address = None
    CallTargets = [||]
    MnemonicIndex = 0
    OperandIndices = operands.AddOperands ins
    RawBytes = hdl.ReadBytes(ins.Address, int ins.Length) }

let private targetsAt (callTargets: Dictionary<Addr, Addr[]>) addr =
  match callTargets.TryGetValue addr with
  | true, targets -> targets
  | false, _ -> [||]

/// Builds the table of the given instructions, which may repeat, of a binary
/// whose functions start at the given addresses, and whose instructions at
/// the given addresses call the given functions.
let build (hdl: BinHandle) inss entries callTargets =
  let inss =
    inss
    |> Array.distinctBy (fun (ins: IInstruction) -> ins.Address)
    |> Array.sortBy (fun ins -> ins.Address)
  let builder = AsmWordDisasmBuilder(false, null, hdl.File.ISA.WordSize)
  let names = inss |> Array.map (mnemonicOf builder)
  let mnemonics, ranks = rankMnemonics names
  let operands = OperandTable()
  let instructions =
    inss
    |> Array.mapi (fun idx ins ->
      let hasAddr = hasAddress entries inss idx
      { toInstruction hdl operands ins with
          Address = if hasAddr then Some ins.Address else None
          CallTargets = targetsAt callTargets ins.Address
          MnemonicIndex = ranks[names[idx]] })
  let indices = Dictionary()
  inss |> Array.iteri (fun idx ins -> indices[ins.Address] <- idx)
  { Instructions = instructions
    Mnemonics = mnemonics
    Expressions = operands.Expressions
    Operands = operands.Operands
    Indices = indices }
