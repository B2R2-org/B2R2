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


namespace B2R2.RearEnd.BinExplore

open System
open System.Collections.Generic
open System.IO
open B2R2
open B2R2.FrontEnd.BinFile

/// Names a binary to open: a file, and the slice of it when the file is a
/// universal (FAT) Mach-O binary, which holds one image per architecture.
type BinaryTarget =
  { /// The full path of the file.
    Path: string
    /// The slice of a universal binary, or None for any other file.
    Slice: FatSlice option }

/// Tells what opening a file comes to: the binary to open, the slices of a
/// universal binary to choose among, or why there is nothing to open.
and TargetResolution =
  | Resolved of BinaryTarget
  | Ambiguous of FatSlice[]
  | Unresolvable of reason: string

/// Provides functions to tell which binary opening a file means.
[<RequireQualifiedAccess>]
module BinaryTarget =
  let private namesOf (slices: FatSlice[]) =
    slices |> Array.map (fun s -> s.ArchName) |> String.concat ", "

  let private isOf (isa: ISA) (slice: FatSlice) =
    match slice.ISA with
    | Some s -> s.Arch = isa.Arch && s.WordSize = isa.WordSize
    | None -> false

  let private pickByISA path isa slices =
    match Array.tryFind (isOf isa) slices with
    | Some slice -> Resolved { Path = path; Slice = Some slice }
    | None -> Unresolvable $"It holds no {isa} slice, only {namesOf slices}."

  let private pickSupported path slices =
    match slices |> Array.filter (fun s -> Option.isSome s.ISA) with
    | [| slice |] -> Resolved { Path = path; Slice = Some slice }
    | [||] -> Unresolvable $"It holds no slice B2R2 supports: {namesOf slices}."
    | _ -> Ambiguous slices

  let private resolveFile isaOpt path =
    match FatSlice.parseAll (File.ReadAllBytes path), isaOpt with
    | [||], _ -> Resolved { Path = path; Slice = None }
    | slices, Some isa -> pickByISA path isa slices
    | slices, None -> pickSupported path slices

  /// Tells what opening the file at the given path comes to. A universal
  /// binary is opened at the first slice of the given ISA when one is given,
  /// and at its only slice B2R2 supports when it has one; any other is left to
  /// the user to choose a slice of, since what is seen at an address depends
  /// on which one was opened.
  let resolve isaOpt path =
    try resolveFile isaOpt (Path.GetFullPath path)
    with e -> Unresolvable e.Message

  let private isNamed (spec: string) (slice: FatSlice) =
    slice.ArchName = spec || string slice.Index = spec

  let private pickNamed path spec slices =
    match Array.tryFind (isNamed spec) slices with
    | Some { ISA = None; ArchName = name } ->
      Unresolvable $"B2R2 does not support {name}."
    | Some slice ->
      Resolved { Path = path; Slice = Some slice }
    | None ->
      Unresolvable $"It holds no slice {spec}, only {namesOf slices}."

  let private chooseInFile path spec =
    match FatSlice.parseAll (File.ReadAllBytes path) with
    | [||] -> Unresolvable "It is no universal binary to choose a slice of."
    | slices -> pickNamed path spec slices

  /// Picks the slice of the universal binary at the given path that the given
  /// spec names, by its architecture name (e.g., arm64e) or by its index.
  let choose path spec =
    try chooseInFile (Path.GetFullPath path) spec
    with e -> Unresolvable e.Message

  /// Turns a resolution into the binary to open, or into the reason there is
  /// none for a caller that cannot ask which slice to open.
  let toResult = function
    | Resolved target -> Ok target
    | Ambiguous slices -> Error $"It holds {namesOf slices}; name one to open."
    | Unresolvable reason -> Error reason

  /// Returns the path of the given target, followed by the name of its slice
  /// when it has one.
  let toString target =
    match target.Slice with
    | Some slice -> $"{target.Path} [{slice.ArchName}]"
    | None -> target.Path

  let private sliceIndexOf target =
    target.Slice |> Option.map (fun s -> s.Index)

  let private paths =
    if OperatingSystem.IsWindows() then StringComparer.OrdinalIgnoreCase
    else StringComparer.Ordinal

  /// Compares targets the way the file system compares paths, which ignores
  /// case on Windows, and tells the slices of one file apart.
  let comparer =
    { new IEqualityComparer<BinaryTarget> with
        member _.Equals(a, b) =
          paths.Equals(a.Path, b.Path) && sliceIndexOf a = sliceIndexOf b
        member _.GetHashCode target =
          HashCode.Combine(paths.GetHashCode target.Path, sliceIndexOf target) }
