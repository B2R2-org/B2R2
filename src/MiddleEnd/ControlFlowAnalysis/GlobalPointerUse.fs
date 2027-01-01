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

namespace B2R2.MiddleEnd.ControlFlowAnalysis

open B2R2
open B2R2.MiddleEnd.DataFlow

/// Represents what an instruction does to a global variable as wide as an
/// address, which may hold a pointer to code. What a function stores in such a
/// variable tells of the functions that call through it, which hold no address
/// of what they call, unless others may write the variable through a pointer.
[<Struct>]
type internal GlobalPointerUse =
  { /// The address of the variable.
    Slot: Addr
    /// Whether the code leaves the address of the variable open, which is then
    /// what it would be if the code counted from the GOT.
    IsAssumed: bool
    /// The address of the instruction.
    Instruction: Addr
    /// What the instruction does to the variable.
    Kind: GlobalPointerUseKind }
  override this.ToString() =
    $"0x{this.Instruction:x} {this.Kind} 0x{this.Slot:x}"

/// Represents how an instruction uses a pointer that a global variable holds.
and [<RequireQualifiedAccess>] internal GlobalPointerUseKind =
  /// Calls the function that the variable points to.
  | Call
  /// Stores the given address of code in the variable.
  | StoreCode of Addr
  /// Stores the argument that the function gets in the given variable, e.g., a
  /// register, in the global one.
  | StoreArgument of VarKind
  /// Stores a value in the variable that the function alone does not tell.
  | StoreUnknown
  /// Returns the words for how this kind of use treats the variable.
  override this.ToString() =
    match this with
    | Call -> "calls through"
    | StoreCode addr -> $"stores 0x{addr:x} in"
    | StoreArgument _ -> "stores an argument in"
    | StoreUnknown -> "stores a value in"
