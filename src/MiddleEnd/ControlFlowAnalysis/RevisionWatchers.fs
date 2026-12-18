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

/// Represents the functions whose revision reads the builder at each address,
/// by the address, as the revising strategy names it: a function that reads
/// where a function starts anew may have to be built again. What every
/// function read when this was made lies in two arrays, sorted by the
/// address, as a function reads about as many addresses as it has jumps, and
/// what the functions built since read in a dictionary. A function built
/// again stays among those of what it read before, which costs no more than
/// a revision that finds nothing.
type internal RevisionWatchers private(inputs: Addr[], watchers: Addr[]) =
  /// The entries of the functions built since this was made that read each
  /// address, by the address.
  let later = Dictionary<Addr, List<Addr>>()

  /// Returns the index of the first input at the given address or past it,
  /// between the given bounds.
  let rec lowerBound addr lo hi =
    if lo >= hi then
      lo
    else
      let mid = lo + (hi - lo) / 2
      if inputs[mid] < addr then lowerBound addr (mid + 1) hi
      else lowerBound addr lo mid

  /// Creates the watchers of the given pairs, each an address and the entry of
  /// a function whose revision reads the builder there.
  static member Create(pairs: struct (Addr * Addr)[]) =
    let inputs = pairs |> Array.map (fun struct (input, _) -> input)
    let watchers = pairs |> Array.map (fun struct (_, watcher) -> watcher)
    System.Array.Sort(inputs, watchers)
    RevisionWatchers(inputs, watchers)

  /// Notes that the revision of the function at the given entry reads the
  /// builder at the given address.
  member _.Add(input, watcher: Addr) =
    match later.TryGetValue input with
    | true, entries -> entries.Add watcher
    | false, _ -> later[input] <- List [ watcher ]

  /// Returns the entries of the functions whose revision reads the builder at
  /// the given address.
  member _.Find(input: Addr) =
    let found = List<Addr>()
    let mutable i = lowerBound input 0 inputs.Length
    while i < inputs.Length && inputs[i] = input do
      found.Add watchers[i]
      i <- i + 1
    match later.TryGetValue input with
    | true, entries -> found.AddRange entries
    | false, _ -> ()
    found.ToArray()

