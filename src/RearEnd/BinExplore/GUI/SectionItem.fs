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
open B2R2
open B2R2.FrontEnd.BinFile

/// Represents a section entry in the UI, backed by a format-agnostic section.
type SectionItem =
  { /// The index of the section in the section table of the binary, which tells
    /// it from any other. Sections that are not loaded all share the address 0,
    /// and those of an object file may share a name.
    Index: int
    Address: Addr
    Name: string
    Section: BinSection }

[<RequireQualifiedAccess>]
module SectionItem =
  /// Creates a SectionItem from a format-agnostic section, which the section
  /// table has at the given index.
  let make index (sec: BinSection) =
    { Index = index
      Address = sec.Address
      Name = if String.IsNullOrEmpty sec.Name then "(null)" else sec.Name
      Section = sec }

  /// Checks whether the given section is the entry that an ELF file reserves at
  /// the head of its section table, which stands for no section.
  let private isReserved (sec: BinSection) =
    String.IsNullOrEmpty sec.Name && sec.Address = 0UL && sec.Offset = Some 0UL

  /// Creates the items of the given section table, leaving out what stands for
  /// no section.
  let ofSections (sections: BinSection seq) =
    sections
    |> Seq.mapi make
    |> Seq.filter (fun item -> not (isReserved item.Section))
    |> List.ofSeq
