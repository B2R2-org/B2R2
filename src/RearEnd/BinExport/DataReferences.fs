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

/// Provides the data references of an export: the addresses in the binary that
/// instructions read or write.
[<RequireQualifiedAccess>]
module internal B2R2.RearEnd.BinExport.DataReferences

open System.Collections.Generic
open B2R2
open B2R2.FrontEnd.BinFile
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.RearEnd.BinExport.BinExport2

/// Returns the references of the given function, or none if the constant
/// propagation that finds them fails, so that the failure costs the export
/// only what the function refers to.
let private referencesOf (fn: Function) =
  try fn.References with _ -> [||]

let private toDataReference (indices: Dictionary<Addr, int>) reference =
  { InstructionIndex = indices[reference.Instruction]
    Address = reference.Target }

/// Builds the data references of the given functions, sorted by instruction,
/// along the given indices of the instructions by address. A reference goes in
/// only if the given file maps its address, and once even if the instruction
/// both reads and writes there. The functions find their references in
/// parallel, as that is where most of the time of an export goes.
let build (file: IBinFile) indices (fns: Function[]) =
  fns
  |> Array.Parallel.collect referencesOf
  |> Array.filter (fun reference -> file.IsValidAddr reference.Target)
  |> Array.map (toDataReference indices)
  |> Array.distinct
  |> Array.sort
