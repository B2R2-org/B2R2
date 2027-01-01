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
open B2R2.BinIR

/// <summary>
/// Represents a variable at a specific program point. This is a value, since
/// the data flow keeps one for every definition and use in a function.
/// </summary>
[<Struct>]
type VarPoint =
  { /// Program point of the variable.
    ProgramPoint: ProgramPoint
    /// Kind of the variable.
    VarKind: VarKind }

  override this.ToString() = $"{this.VarKind} @ {this.ProgramPoint}"

/// Represents the kind of a variable.
and VarKind =
  /// Regular variable that represents a register.
  | Regular of RegisterID
  /// Temporary variable that represents a temporary variable used in our IR.
  | Temporary of int
  /// Memory instance, which stands for all the memory that the code reaches
  /// through an address that is not known.
  | Memory
  /// Stack local variable at a specific offset from where the stack pointer
  /// points on entry.
  | StackLocal of int
  /// Global variable of the given type at the given address, which the code
  /// reaches through a constant address. Accesses of two widths at one address
  /// name two variables that overlap, as do those at addresses too close.
  | Global of RegType * Addr

/// Provides utility functions for VarKind.
module VarKind =
  /// Holds the kind of every register numbered below its length. The data flow
  /// keeps a kind for every variable that a statement reads or defines, so the
  /// reads and definitions of one register share this one kind.
  let private regulars: VarKind[] = Array.zeroCreate 1024

  /// Holds the kind of every temporary numbered below its length.
  let private temporaries: VarKind[] = Array.zeroCreate 1024

  /// Gets the kind of the given register, the same one on every call. Threads
  /// that find its slot empty at once each store an equal kind, and any of
  /// them may stay.
  let private ofRegister (rid: RegisterID) =
    let i = int rid
    if i < 0 || i >= regulars.Length then
      Regular rid
    elif isNull (box regulars[i]) then
      let kind = Regular rid
      regulars[i] <- kind
      kind
    else
      regulars[i]

  /// Gets the kind of the given temporary, the same one on every call.
  let private ofTemporary n =
    if n < 0 || n >= temporaries.Length then
      Temporary n
    elif isNull (box temporaries[n]) then
      let kind = Temporary n
      temporaries[n] <- kind
      kind
    else
      temporaries[n]

  /// Converts a LowUIR expression to a VarKind.
  let ofIRExpr (e: LowUIR.Expr) =
    match e with
    | LowUIR.Var(RegisterID = rid) -> ofRegister rid
    | LowUIR.TempVar(Index = n) -> ofTemporary n
    | _ -> Terminator.impossible ()

  /// Converts an SSA variable kind to a VarKind.
  let ofSSAVarKind (kind: SSA.VariableKind) =
    match kind with
    | SSA.RegVar(_, rid, _) -> ofRegister rid
    | SSA.TempVar(_, n) -> ofTemporary n
    | SSA.StackVar(_, offset) -> StackLocal offset
    | SSA.GlobalVar(rt, addr) -> Global(rt, addr)
    | _ -> Terminator.impossible ()

  /// Returns true if the given VarKind is a temporary variable.
  let isTemporary (kind: VarKind) =
    match kind with
    | Temporary _ -> true
    | _ -> false

  /// Checks if the given variables are global ones that share any byte.
  let overlaps kind1 kind2 =
    match kind1, kind2 with
    | Global(rt1, addr1), Global(rt2, addr2) ->
      addr1 - addr2 < uint64 (RegType.toByteWidth rt2)
      || addr2 - addr1 < uint64 (RegType.toByteWidth rt1)
    | _ ->
      false

  /// Walks the given expression and hands the kind of every variable it reads
  /// to `onVarRead`. A load reads a variable in memory too whenever
  /// `tryMemoryVarKind` can name what it reads, of its type, at its address.
  let rec iterUses onVarRead tryMemoryVarKind (e: LowUIR.Expr) =
    match e with
    | LowUIR.Var(RegisterID = rid) ->
      onVarRead (ofRegister rid)
    | LowUIR.TempVar(Index = n) ->
      onVarRead (ofTemporary n)
    | LowUIR.ExprList(Elements = exprs) ->
      for e in exprs do iterUses onVarRead tryMemoryVarKind e
    | LowUIR.Load(Type = rt; Addr = addr) ->
      iterUses onVarRead tryMemoryVarKind addr
      match tryMemoryVarKind rt addr with
      | Some vk -> onVarRead vk
      | None -> ()
    | LowUIR.UnOp(Operand = e)
    | LowUIR.Cast(Operand = e)
    | LowUIR.Extract(Operand = e) ->
      iterUses onVarRead tryMemoryVarKind e
    | LowUIR.BinOp(Left = e1; Right = e2)
    | LowUIR.RelOp(Left = e1; Right = e2) ->
      iterUses onVarRead tryMemoryVarKind e1
      iterUses onVarRead tryMemoryVarKind e2
    | LowUIR.Ite(Cond = e1; TrueExpr = e2; FalseExpr = e3) ->
      iterUses onVarRead tryMemoryVarKind e1
      iterUses onVarRead tryMemoryVarKind e2
      iterUses onVarRead tryMemoryVarKind e3
    | LowUIR.RoundCtrl(Mode = mode; Body = body) ->
      iterUses onVarRead tryMemoryVarKind mode
      iterUses onVarRead tryMemoryVarKind body
    | _ ->
      ()
