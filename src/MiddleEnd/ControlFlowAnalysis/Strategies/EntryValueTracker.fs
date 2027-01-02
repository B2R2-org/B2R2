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

namespace B2R2.MiddleEnd.ControlFlowAnalysis.Strategies

open System.Collections.Generic
open B2R2
open B2R2.BinIR
open B2R2.BinIR.LowUIR
open B2R2.FrontEnd

/// Tracks which registers, temporaries, and slots of the stack hold what a
/// register held as the code was entered, moved by a constant, along the
/// statements of one way through the code. It reads nothing but the way, so it
/// tells right away what the data flow of the whole code tells only once the
/// code is built, such as whether the stack pointer is back where it pointed
/// on entry. A store to an address that it does not know changes no slot, as
/// code saves registers in slots that no pointer leads to.
type internal EntryValueTracker(hdl: BinHandle) =
  let stackPointer = hdl.RegisterFactory.StackPointer

  let registers = Dictionary<RegisterID, EntryRelativeValue voption>()

  let temporaries = Dictionary<int, EntryRelativeValue voption>()

  /// What the slots of the stack hold, by how far each lies past where the
  /// stack pointer pointed on entry.
  let slots = Dictionary<int64, EntryRelativeValue voption>()

  let tryFind (values: Dictionary<_, _>) key =
    match values.TryGetValue key with
    | true, value -> value
    | false, _ -> ValueNone

  /// Reads the given number as a signed one of its width, as code subtracts
  /// a constant by adding a negative one.
  let toSigned (n: BitVector) =
    let unused = 64 - RegType.toBitWidth n.Length
    (n.ToInt64() <<< unused) >>> unused

  let move value (delta: int64) =
    value
    |> ValueOption.map (fun value ->
      { value with Offset = value.Offset + delta })

  let tryGetSlot addr =
    match addr with
    | ValueSome { Register = rid; Offset = offset }
      when stackPointer = Some rid -> ValueSome offset
    | _ -> ValueNone

  let rec evaluate e =
    match e with
    | Var(RegisterID = rid) ->
      match registers.TryGetValue rid with
      | true, value -> value
      | false, _ -> ValueSome { Register = rid; Offset = 0L }
    | TempVar(Index = n) ->
      tryFind temporaries n
    | BinOp(Op = BinOpType.ADD; Left = e; Right = Num(Value = n))
    | BinOp(Op = BinOpType.ADD; Left = Num(Value = n); Right = e)
      when n.Length <= 64<rt> ->
      move (evaluate e) (toSigned n)
    | BinOp(Op = BinOpType.SUB; Left = e; Right = Num(Value = n))
      when n.Length <= 64<rt> ->
      move (evaluate e) -(toSigned n)
    | Extract(Operand = e; StartPos = 0) ->
      evaluate e
    | Load(Addr = addr) ->
      tryGetSlot (evaluate addr) |> ValueOption.bind (tryFind slots)
    | _ ->
      ValueNone

  /// Returns how far the stack pointer points past where it pointed as the
  /// code was entered, if the way so far tells.
  member _.StackPointerOffset with get() =
    match stackPointer with
    | Some rid ->
      match registers.TryGetValue rid with
      | true, value -> tryGetSlot value
      | false, _ -> ValueSome 0L
    | None ->
      ValueNone

  /// Checks if the stack pointer points where it pointed as the code was
  /// entered.
  member this.KeepsStackPointer with get() =
    this.StackPointerOffset = ValueSome 0L

  /// Evaluates the given expression in terms of what a register held as the
  /// code was entered, if the way so far tells. A value whose low part alone
  /// the expression takes counts as the value, as code that saves a register
  /// may store only as much of it as holds anything.
  member _.Evaluate e = evaluate e

  /// Checks if the given address lies on the stack, as far as the way so far
  /// tells.
  member _.IsOnStack addr = (tryGetSlot (evaluate addr)).IsSome

  /// Checks if the given address lies on the stack below where the stack
  /// pointer pointed on entry, as far as the way so far tells, where code
  /// makes a frame of its own.
  member _.IsInOwnFrame addr =
    tryGetSlot (evaluate addr) |> ValueOption.exists (fun offset -> offset < 0L)

  /// Goes on past the given statement.
  member _.Follow stmt =
    match stmt with
    | Put(Dst = Var(RegisterID = rid); Src = src) ->
      registers[rid] <- evaluate src
    | Put(Dst = TempVar(Index = n); Src = src) ->
      temporaries[n] <- evaluate src
    | Store(Addr = addr; Value = value) ->
      match tryGetSlot (evaluate addr) with
      | ValueSome offset -> slots[offset] <- evaluate value
      | ValueNone -> ()
    | _ ->
      ()

/// Represents a value that code computes by adding a constant to what a
/// register held as the code was entered.
and [<Struct>] internal EntryRelativeValue =
  { /// The register that held what the constant is added to.
    Register: RegisterID
    /// The constant that is added.
    Offset: int64 }

  override this.ToString() = $"{this.Register} + {this.Offset}"
