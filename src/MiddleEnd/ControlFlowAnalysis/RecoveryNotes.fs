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

/// Represents what the recovery notes of a function while it builds it, of
/// which most functions have nothing: how gap analysis, jump tables, and the
/// functions that come to light around the function have affected it. A context
/// holds one of these only once there is something to note, as the recovery of
/// a big binary holds the contexts of every function at once.
type internal RecoveryNotes() =
  /// Represents the notes of a function that has none, which nothing adds to:
  /// a context shows its notes through read-only interfaces.
  static member val Nothing = RecoveryNotes()

  /// Gets the program points of the vertices created during gap analysis.
  member val GapAnalysisVertices = HashSet<ProgramPoint>()

  /// Gets the gap addresses which have been identified as data.
  member val GapBlacklist = HashSet<Addr>()

  /// Gets the addresses of the gaps that hold no code of the function, as far
  /// as it has been built: a gap that starts at the same address may hold some
  /// once the function starts over, as when a jump table of it got shorter.
  member val GapsWithoutCode = HashSet<Addr>()

  /// Gets the addresses of the indirect calls right before a literal that the
  /// function loads, which never return.
  member val CallsBeforeLiterals = HashSet<Addr>()

  /// Gets the addresses of the indirect calls through global variables that
  /// only ever point to functions that never return.
  member val NeverReturningCalls = HashSet<Addr>()

  /// Gets the addresses of the indirect jumps that return to the caller.
  member val LinkReturns = HashSet<Addr>()

  /// Maps each indirect jump that calls a function to the address that the
  /// call returns to.
  member val JumpReturns = Dictionary<Addr, Addr>()

  /// Gets the ranges of the blocks that the function reaches but leaves out.
  member val BlocksPastBoundary = List<AddrRange>()

  /// Gets the addresses of the indirect branches that the function reached past
  /// where the next function starts.
  member val BranchesPastBoundary = HashSet<Addr>()

  /// Gets the entries of jump tables that sent the jump past where the next
  /// function starts.
  member val EntriesPastBoundary = HashSet<Addr * int>()

  /// Gets the entries of the functions that a block of the function ran on
  /// into.
  member val EntriesCutAt = HashSet<Addr>()

  /// Gets the jump tables of the function by their addresses.
  member val JumpTables = Dictionary<Addr, JmpTableInfo>()

  /// Gets the indirect calls of the function, if the recovery tracks global
  /// pointers, which finish with the function that they go to through one.
  member val IndirectCalls = HashSet<CallSite>()

  /// Gets or sets what the function does to the global variables that may hold
  /// pointers to code.
  member val GlobalPointerUses: GlobalPointerUse[] = [||] with get, set

  /// Tells whether the function has ever had a jump table, even before it
  /// started over.
  member val HasHadJumpTable = false with get, set

  /// Forgets what a function finds again as it starts over, but keeps what
  /// makes it build otherwise than before.
  member this.Reset() =
    this.GapAnalysisVertices.Clear()
    this.GapsWithoutCode.Clear()
    this.LinkReturns.Clear()
    this.JumpReturns.Clear()
    this.BlocksPastBoundary.Clear()
    this.JumpTables.Clear()
    this.IndirectCalls.Clear()
    this.GlobalPointerUses <- [||]
