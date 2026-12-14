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

/// Defines the untouched value domain and its operations for untouched value
/// analysis.
[<RequireQualifiedAccess>]
module UntouchedValueDomain =

  /// Represents a lattice element in the untouched value domain.
  type Lattice =
    /// Represents a value that is redefined within the function, i.e., the
    /// top of the lattice.
    | Touched
    /// Represents a value that is never redefined within the function, tagged
    /// with the origin it came from.
    | Untouched of UntouchedTag
    /// Represents a value that is not known yet, i.e., the bottom of the
    /// lattice.
    | Undef

  /// Identifies the origin of an untouched value as a register or a memory
  /// location.
  and UntouchedTag =
    /// Represents a value that came from the given register.
    | RegisterTag of VarKind
    /// Represents a value that came from the given memory location.
    | MemoryTag of Addr

  /// Checks if the first lattice element subsumes the second, i.e., whether
  /// joining the second into the first would leave the first unchanged.
  let subsume a b =
    match a, b with
    | a, b when a = b -> true
    | Untouched _, Undef
    | Touched, Undef
    | Touched, Untouched _ -> true
    | _ -> false

  /// Joins the two lattice elements. Two untouched values of different
  /// origins join into a touched one.
  let join c1 c2 =
    match c1, c2 with
    | Undef, c | c, Undef -> c
    | Untouched t1, Untouched t2 when t1 = t2 -> c1
    | Untouched _, Untouched _ -> Touched
    | _ -> Touched

  /// Meets two values in the flat lattice.
  let meet a b =
    match a, b with
    | Touched, c | c, Touched -> c
    | _ when a = b -> a
    | _ -> Undef

  /// Creates the lattice of this domain.
  let createLattice () =
    { new ILattice<Lattice> with
        member _.Bottom = Undef
        member _.Join(a, b) = join a b
        member _.Meet(a, b) = meet a b
        member _.Subsume(a, b) = subsume a b }
