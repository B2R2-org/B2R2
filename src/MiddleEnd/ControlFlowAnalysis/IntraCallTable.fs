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

open System.Collections.Generic
open B2R2

/// Represents a per-function table that maintains function call information
/// within a function, such as callsites in the function, callees, and their
/// relationships.
type IntraCallTable() =
  let callees = SortedList<CallSite, CalleeKind>()

  /// Mapping from a callee address to its callsite address (i.e., the address
  /// of the call instruction).
  let callsites = PackableMap<Addr, CallSite, HashSet<CallSite>>()

  /// The frame distances of callees in this function, or null if none is
  /// known. This is a mapping from a callsite address to the distance from the
  /// stack base address of this function to the stack base address of the
  /// callee.
  let mutable frameDistances: Dictionary<CallSite, int> | null = null

  /// Returns the callees of this function. This is a mapping from a callsite
  /// (call instruction) address to its callee kind.
  member _.Callees with get() = callees

  /// Adds information about a regular function call.
  member _.AddRegularCall(callsite, calleeAddr) =
    callees[callsite] <- RegularCallee calleeAddr
    let table = callsites.Table
    match table.TryGetValue calleeAddr with
    | true, callsites -> callsites.Add callsite |> ignore
    | false, _ -> table[calleeAddr] <- HashSet [ callsite ]

  /// Returns the call site of the table that equals the given one, so that
  /// whoever keeps it holds no other object for the same call, or the given one
  /// if the table has none.
  member internal _.ShareCallSite callsite =
    match callees.IndexOfKey callsite with
    | -1 -> callsite
    | idx -> callees.Keys[idx]

  /// Adds information about a syscall.
  member _.AddSystemCall(callsiteAddr, isExit) =
    callees[callsiteAddr] <- SyscallCallee isExit

  /// Gets the callee information for the given call instruction address.
  member _.GetCallee(callsite: CallSite) = callees[callsite]

  /// Tries to get the callee information for the given call instruction
  /// address.
  member _.TryGetCallee(callsite: CallSite) = callees.TryGetValue callsite

  /// Gets a set of callsite addresses of a callee.
  member _.GetCallsites(calleeAddr: Addr) = callsites.Table[calleeAddr]

  /// Tries to get a set of callsite addresses of a callee.
  member _.TryGetCallsites(calleeAddr: Addr) =
    callsites.Table.TryGetValue calleeAddr

  /// Updates call frame distance information for the given callsite address.
  member _.UpdateFrameDistance(callsite: CallSite, distance) =
    match frameDistances with
    | null ->
      let distances = Dictionary()
      distances[callsite] <- distance
      frameDistances <- distances
    | distances ->
      distances[callsite] <- distance

  /// Tries to get a frame distance for the given callsite address.
  member _.TryGetFrameDistance(callsite: CallSite) =
    match frameDistances with
    | null -> false, 0
    | distances -> distances.TryGetValue callsite

  /// Packs the table as the function is done, which any use of it undoes.
  member internal _.Pack() =
    callees.TrimExcess()
    callsites.Pack()

  /// Clears the table, forgetting every callee, callsite, and frame distance.
  member _.Reset() =
    callees.Clear()
    callsites.Clear()
    frameDistances <- null

/// Represents the kind of a callee.
and CalleeKind =
  /// Callee is a regular function.
  | RegularCallee of Addr
  /// Callee is a syscall of the given number.
  | SyscallCallee of isExit: bool
  /// Callee is a set of indirect call targets. This means potential callees
  /// have been analyzed already.
  | IndirectCallees of Set<Addr>
  /// Callee (call target) is unresolved yet. This eventually will become
  /// IndirectCallees after indirect call analyses.
  | UnresolvedIndirectCallees
  /// There can be "call 0" to call an external function. This pattern is
  /// typically observed by object files, but sometimes we do see this pattern
  /// in regular binaries, e.g., GNU libc.
  | NullCallee
