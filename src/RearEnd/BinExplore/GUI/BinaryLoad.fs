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

namespace B2R2.RearEnd.BinExplore.GUI

open System
open System.IO
open B2R2.FrontEnd.BinFile

/// Represents one requested file, including a retryable loading failure.
type BinaryLoad =
  { RequestID: Guid
    Path: string
    /// The slice of a universal binary chosen to open, or None until one is
    /// and for any other file.
    Slice: FatSlice option
    /// The name of the slice to open without asking, as one opened lately is
    /// remembered by; the user is asked after all when the file no longer
    /// holds a slice of that name.
    WantedSlice: string option
    State: BinaryLoadState }

and BinaryLoadState =
  | Queued
  /// Telling whether the file is a universal binary of a slice to choose.
  | ResolvingTarget
  /// Waiting for the user to choose among the slices of a universal binary.
  | ChoosingSlice of FatSlice[]
  | LoadingBinary
  | LoadCanceled
  | LoadFailed of string

module BinaryLoad =
  let create path =
    let path =
      try Path.GetFullPath path
      with _ -> path
    { RequestID = Guid.NewGuid()
      Path = path
      Slice = None
      WantedSlice = None
      State = Queued }

  let samePath left right =
    let comparer =
      if OperatingSystem.IsWindows() then StringComparer.OrdinalIgnoreCase
      else StringComparer.Ordinal
    comparer.Equals(left, right)
