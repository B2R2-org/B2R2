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

namespace B2R2

/// Represents a specific location in a lifted program. We represent this as a
/// three-tuple: (address of the instruction, index of the IR stmt for the
/// instruction, call site information). The third element (call site) is
/// optional and only meaningful for abstract vertices.
type ProgramPoint private(addr, pos, callsite: CallSite | null) =

  /// Constructs a program point at the given address and IR statement index,
  /// with no call site.
  new(addr, pos: int) = ProgramPoint(addr, pos, (null: CallSite | null))

  /// Constructs an abstract program point at the given address and IR statement
  /// index, associated with the given call site information.
  new(callsite: CallSite, addr, pos: int) = ProgramPoint(addr, pos, callsite)

  /// Returns a fake program point to represent a fake vertex, which does not
  /// exist in a CFG. Fake vertices are useful for representing external
  /// function calls and their nodes in the SCFG. Every call returns the same
  /// point, as the data flow asks for it wherever no definition reaches a use.
  static member val Fake = ProgramPoint(0UL, -1)

  /// Gets the address of the instruction.
  member _.Address with get(): Addr = addr

  /// Gets the index of the IR statement within the instruction.
  member _.Position with get(): int = pos

  (* The call site is held as it is, not in an option of its own, since a CFG
     holds a program point for every call, and few ask for the site. *)
  /// Gets the call site if this program point refers to an abstract vertex.
  member _.CallSite with get(): CallSite option = Option.ofObj callsite

  /// Checks if this program point refers to an abstract vertex, which has a
  /// call site.
  member _.HasCallSite with get() = not (isNull callsite)

  /// Checks if this is a fake program point.
  member this.IsFake with get() = this.Address = 0UL && this.Position = -1

  /// Compares the given call site, or none if it is null, against that of
  /// this program point.
  member private _.CompareCallSiteTo(lhs: CallSite | null) =
    match lhs, callsite with
    | null, null -> 0
    | null, _ -> -1
    | _, null -> 1
    | lhs, rhs -> if obj.ReferenceEquals(lhs, rhs) then 0 else compare lhs rhs

  /// Returns the next program point by incrementing the position by one. If
  /// this is a fake program point, it is returned as-is.
  member this.Next() =
    if this.IsFake then this else ProgramPoint(this.Address, this.Position + 1)

  /// Compares against another program point.
  member this.CompareTo(rhs: ProgramPoint) =
    let result = compare this.Address rhs.Address
    if result <> 0 then result
    elif this.Position = rhs.Position then rhs.CompareCallSiteTo callsite
    else compare this.Position rhs.Position

  override this.Equals o =
    match o with
    | :? ProgramPoint as o ->
      o.Address = this.Address
      && o.Position = this.Position
      && o.CompareCallSiteTo callsite = 0
    | _ ->
      false

  override this.GetHashCode() =
    let addrHash = int this.Address
    let posHash = this.Position <<< 16
    match callsite with
    | null -> addrHash ^^^ posHash
    | callsite -> (addrHash ^^^ posHash) + callsite.GetHashCode()

  override _.ToString() =
    match callsite with
    | null -> $"{addr:x}:{pos}"
    | callsite -> $"{callsite.CallSiteAddress:x}-{addr:x}"

  interface System.IComparable with
    member this.CompareTo(rhs) =
      match rhs with
      | :? ProgramPoint as rhs -> this.CompareTo rhs
      | _ -> invalidArg (nameof rhs) "Invalid comparison"

  interface System.IComparable<ProgramPoint> with
    member this.CompareTo(rhs) = this.CompareTo rhs

/// Represents call site information of an abstract vertex in a control flow
/// graph. Typically, there is a single concrete caller vertex that calls an
/// abstract vertex. But in some cases, such as Continuation-Passing Style (CPS)
/// patterns found in EVM binaries, an abstract vertex can have a chain of
/// callers.
and CallSite =
  /// Call site address of a concrete vertex. This serves as an end point of a
  /// call site chain.
  | LeafCallSite of callsite: Addr
  /// Chained call history from a callee to its original caller. The history
  /// always ends with a LeafCallSite, and the caller address is the address of
  /// the caller vertex, not the call site address. This is particularly useful
  /// to represent CPS patterns present in EVM binaries.
  | ChainedCallSite of history: CallSite * caller: Addr

with
  /// Returns the address of the leaf call site.
  member this.CallSiteAddress with get(): Addr =
    match this with
    | LeafCallSite addr -> addr
    | ChainedCallSite(cs, _) -> cs.CallSiteAddress