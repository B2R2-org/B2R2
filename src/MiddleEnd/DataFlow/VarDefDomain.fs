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

namespace B2R2.MiddleEnd.DataFlow

open B2R2

/// Defines the variable definition domain and its operations for variable
/// definition analysis.
[<RequireQualifiedAccess>]
module VarDefDomain =

  /// Represents a lattice element in the variable definition domain.
  type Lattice = Map<VarKind, Set<VarPoint>>

  /// Represents the empty map, which defines no variable at all.
  let empty = Map.empty

  /// Returns the definitions that reach the given variable kind, or the empty
  /// set when the map has none for it.
  let get varKind rd =
    match Map.tryFind varKind rd with
    | None -> Set.empty
    | Some pps -> pps

  /// Gets the kind of the variable that names the memory cell at the given
  /// address, which is a byte, or all the memory if the address is not known.
  let private memoryAt addr =
    match addr with
    | Some addr -> Global(8<rt>, addr)
    | None -> Memory

  /// Returns the definitions that reach the memory cell at the given address.
  let load addr rd = get (memoryAt addr) rd

  /// Adds the given definition to the memory cell at the given address.
  let store addr pp rd =
    let pps = load addr rd
    let pps = Set.add pp pps
    Map.add (memoryAt addr) pps rd

  /// Joins the two maps by unioning the definitions of every variable kind.
  let join rd1 rd2 =
    Map.keys rd2
    |> Seq.fold (fun acc k ->
      let pps1 = get k rd1
      let pps2 = get k rd2
      let pps = Set.union pps1 pps2
      Map.add k pps acc) rd1
