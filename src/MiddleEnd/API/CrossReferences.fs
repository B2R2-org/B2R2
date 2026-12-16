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

namespace B2R2.MiddleEnd

open System.Collections.Generic
open System.Threading.Tasks
open B2R2
open B2R2.FrontEnd.BinFile
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis

/// Represents the cross references of a binary: the references that its
/// instructions make to addresses, which it looks up by the address that each
/// refers to as well as by the instruction that makes it.
type CrossReferences(refs: CrossReference[]) =
  static let compareBy keyOf (a: CrossReference) (b: CrossReference) =
    match compare (keyOf a) (keyOf b) with
    | 0 -> compare a b
    | c -> c

  static let rec search (sorted: CrossReference[]) isBefore lo hi =
    if lo >= hi then
      lo
    else
      let mid = lo + (hi - lo) / 2
      if isBefore sorted[mid] then search sorted isBefore (mid + 1) hi
      else search sorted isBefore lo mid

  static let find (sorted: CrossReference[]) keyOf (addr: Addr) =
    let lo = search sorted (fun r -> keyOf r < addr) 0 sorted.Length
    let hi = search sorted (fun r -> keyOf r <= addr) lo sorted.Length
    Array.sub sorted lo (hi - lo)

  let targetOf (r: CrossReference) = r.Target

  let sourceOf (r: CrossReference) = r.Source

  let byTarget = Array.sortWith (compareBy targetOf) refs

  let bySource = Array.sortWith (compareBy sourceOf) refs

  /// Returns the cross references of a binary that has none.
  static member Empty = CrossReferences([||])

  /// Returns the number of the cross references.
  member _.Count with get() = byTarget.Length

  /// Returns the cross references to the given address, sorted by the
  /// instruction that makes each.
  member _.To(addr: Addr) = find byTarget targetOf addr

  /// Returns the cross references that the instruction at the given address
  /// makes, sorted by the address that each refers to.
  member _.From(addr: Addr) = find bySource sourceOf addr

/// Represents a reference that an instruction makes to an address. A binary
/// has many of them, which a struct keeps in place in the arrays that hold
/// them.
and [<Struct>] CrossReference =
  { /// The address of the instruction that makes the reference.
    Source: Addr
    /// The entry point of the function that the instruction belongs to.
    FunctionEntry: Addr
    /// The address that the instruction refers to.
    Target: Addr
    /// How the instruction refers to the address.
    Kind: CrossReferenceKind }
  override this.ToString() =
    $"0x{this.Source:x} {this.Kind} 0x{this.Target:x}"

/// Represents how an instruction refers to an address.
and [<RequireQualifiedAccess>] CrossReferenceKind =
  /// Calls the function at the address.
  | Call
  /// Jumps to the function at the address, as a tail call does.
  | Jump
  /// Reads the memory at the address.
  | Read
  /// Writes the memory at the address.
  | Write
  /// Returns the word for how this kind of reference refers.
  override this.ToString() =
    match this with
    | CrossReferenceKind.Call -> "call"
    | CrossReferenceKind.Jump -> "jump"
    | CrossReferenceKind.Read -> "read"
    | CrossReferenceKind.Write -> "write"

/// Provides a lens that converts a BinaryBrew to its cross references.
[<RequireQualifiedAccess>]
module CrossReferences =
  let private targetsOf = function
    | RegularCallee target -> [| target |]
    | IndirectCallees targets -> Set.toArray targets
    | SyscallCallee _ | UnresolvedIndirectCallees | NullCallee -> [||]

  let private isTailCall (cfg: LowUIRCFG) v =
    cfg.GetPredEdges v |> Array.exists (fun e -> e.Label = TailCallEdge)

  /// Returns the addresses of the call sites of the given function that call
  /// as its tail does, which its CFG tells by the edge into each callee.
  let private tailCallSitesOf (fn: Function) =
    let cfg = fn.CFG
    cfg.Vertices
    |> Array.choose (fun v ->
      let bbl = v.VData.Internals
      if bbl.IsAbstract && isTailCall cfg v then
        bbl.PPoint.CallSite |> Option.map (fun site -> site.CallSiteAddress)
      else
        None)
    |> HashSet

  let private toCalls (fn: Function) (tails: HashSet<Addr>) site callee =
    let source = (site: CallSite).CallSiteAddress
    let kind =
      if tails.Contains source then CrossReferenceKind.Jump
      else CrossReferenceKind.Call
    targetsOf callee
    |> Array.map (fun target ->
      { Source = source
        FunctionEntry = fn.EntryPoint
        Target = target
        Kind = kind })

  /// Returns the cross references that the calls of the given function make,
  /// in the order of its call sites, each tail call as a jump.
  [<CompiledName "CallsOf">]
  let callsOf (fn: Function) =
    if isNull fn.Callees then
      [||]
    else
      let tails = tailCallSitesOf fn
      fn.Callees
      |> Seq.collect (fun (KeyValue(site, callee)) ->
        toCalls fn tails site callee)
      |> Seq.distinct
      |> Seq.toArray

  /// Returns the references of the given function, or none if the constant
  /// propagation that finds them fails, so that the failure costs only what
  /// the function refers to.
  let private referencesOf (fn: Function) =
    try fn.References with _ -> [||]

  let private kindOf = function
    | ReferenceKind.Read -> CrossReferenceKind.Read
    | ReferenceKind.Write -> CrossReferenceKind.Write

  /// Returns the cross references that the instructions of the given function
  /// make to the memory they read or write, as far as the given file maps it,
  /// sorted by instruction.
  [<CompiledName "DataOf">]
  let dataOf (file: IBinFile) (fn: Function) =
    referencesOf fn
    |> Array.filter (fun r -> file.IsValidAddr r.Target)
    |> Array.map (fun r ->
      { Source = r.Instruction
        FunctionEntry = fn.EntryPoint
        Target = r.Target
        Kind = kindOf r.Kind })

  /// Returns the cross references that the instructions of the given function
  /// make, its calls first and then its data references.
  [<CompiledName "OfFunction">]
  let ofFunction file fn = Array.append (callsOf fn) (dataOf file fn)

  /// Collects the cross references that the calls of the given brew make,
  /// which its functions keep at hand.
  [<CompiledName "OfCalls">]
  let ofCalls (brew: BinaryBrew<_, _>) =
    brew.Functions.Sequence
    |> Seq.collect callsOf
    |> Seq.toArray
    |> CrossReferences

  /// Collects all the cross references of the given brew, its functions in
  /// parallel along the given options, calling the given function as each is
  /// done. Most of the time goes to the constant propagation of each function
  /// that finds its data references.
  [<CompiledName "Create">]
  let create (brew: BinaryBrew<_, _>) (options: ParallelOptions) onDone =
    let file = brew.BinHandle.File
    let fns = Seq.toArray brew.Functions.Sequence
    let refs = Array.zeroCreate fns.Length
    Parallel.For(0, fns.Length, options, fun (i: int) ->
      refs[i] <- ofFunction file fns[i]
      onDone ())
    |> ignore
    CrossReferences(Array.concat refs)
