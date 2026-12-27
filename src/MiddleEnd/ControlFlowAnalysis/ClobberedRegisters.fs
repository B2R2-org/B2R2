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

open System.Collections.Concurrent
open System.Collections.Generic
open System.Runtime.CompilerServices
open B2R2
open B2R2.ABI
open B2R2.FrontEnd

/// Provides the registers that a callee is assumed to modify. Equal sets of
/// them are one object for the functions of a binary, as a big one has as many
/// functions as only few such sets tell apart.
[<RequireQualifiedAccess>]
module internal ClobberedRegisters =
  let private findCallerSaved (hdl: BinHandle) =
    match hdl.ISA.Arch with
    | Architecture.EVM ->
      Set.empty
    | _ ->
      let cc = hdl.Conventions.Calling
      let returns =
        ArgLocation.toRegisters cc.IntReturnLocation
        @ ArgLocation.toRegisters cc.FloatReturnLocation
      cc.CallerSavedRegisters - Set.ofList returns

  (* Comparing two sets the way F# does makes a list of each, which costs more
     than anything else here, as every function that is done asks for its set.
     A set of as many registers that lies within the other equals it. *)
  let private comparer =
    { new IEqualityComparer<Set<RegisterID>> with
        member _.Equals(lhs, rhs) =
          obj.ReferenceEquals(lhs, rhs)
          || (lhs.Count = rhs.Count && Set.isSubset lhs rhs)

        member _.GetHashCode regs =
          regs |> Set.fold (fun hash rid -> hash * 31 + int rid) 17 }

  /// The registers of the calling convention of each binary, along with the
  /// other sets that its functions share.
  let private sharedByBinary =
    ConditionalWeakTable<BinHandle,
                         Set<RegisterID> * ConcurrentDictionary<_, _>>()

  let private sharedOf hdl =
    sharedByBinary.GetValue(hdl, fun hdl ->
      findCallerSaved hdl, ConcurrentDictionary comparer)

  /// Returns the caller-saved registers that the calling convention lets a
  /// callee modify. The return value registers are excluded because a call
  /// summary defines them as return values. EVM has no such registers, as it
  /// summarizes a function by itself.
  let ofCallingConvention hdl = fst (sharedOf hdl)

  /// Returns the set that equals the given one and that the functions of the
  /// given binary share.
  let share hdl (regs: Set<RegisterID>) =
    let all, others = sharedOf hdl
    if comparer.Equals(regs, all) then all
    else others.GetOrAdd(regs, regs)
