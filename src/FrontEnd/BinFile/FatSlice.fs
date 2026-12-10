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

namespace B2R2.FrontEnd.BinFile

open B2R2
open B2R2.FrontEnd.BinFile.Mach

/// Represents one of the images a universal (FAT) Mach-O binary holds, each
/// built for an architecture of its own.
type FatSlice =
  { /// Where the image sits in the table of architectures of the file. Two
    /// images may share an ISA, as x86_64 and x86_64h do, and the index is
    /// what tells them apart.
    Index: int
    /// The name Apple's tools give the architecture, such as x86_64 or arm64e.
    ArchName: string
    /// The ISA of the image, or None when B2R2 has none for it.
    ISA: ISA option }

/// Provides functions to list the slices of a universal binary.
[<RequireQualifiedAccess>]
module FatSlice =
  let private ofFatArch index (arch: FatArch) =
    { Index = index
      ArchName = CPUType.toArchName arch.CPUType arch.CPUSubType
      ISA = CPUType.tryToISA arch.CPUType arch.CPUSubType Endian.Little }

  /// Lists the slices the universal binary of the given bytes holds, in the
  /// order of its table of architectures, or none when the bytes are not of a
  /// universal binary.
  let parseAll bytes =
    if Header.IsFat bytes then Fat.parseArchs bytes |> Array.mapi ofFatArch
    else [||]

  /// Returns the slice at the given index of the table of architectures of the
  /// universal binary of the given bytes.
  let parseAt bytes index =
    Fat.parseArchAt bytes index |> ofFatArch index
