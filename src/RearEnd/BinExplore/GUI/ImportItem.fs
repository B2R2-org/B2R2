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
open B2R2
open B2R2.FrontEnd.BinFile
open B2R2.MiddleEnd

/// Represents an import in the UI: a symbol that a binary takes from a
/// library, along with all that stands for it in the binary.
type ImportItem =
  { /// The name of the symbol.
    Name: string
    /// The library as the binary names it, or an empty string if the binary
    /// does not tell which one provides the symbol.
    Library: string
    /// The addresses of the stubs that jump to the symbol.
    Stubs: Addr[]
    /// The addresses of the slots that hold the address of the symbol.
    Slots: Addr[]
    /// The references to any of the addresses above that have come so far,
    /// each along with where its instruction is.
    References: (string * CrossReference)[] }

[<RequireQualifiedAccess>]
module ImportItem =
  /// Returns the slot of the given import, unless it names none, as that of a
  /// MIPS stub does, or its stub is the slot, as a PLT entry of SPARC is.
  let private trySlot (entry: BinImport) =
    match entry.TableAddress with
    | 0UL -> None
    | slot when entry.TrampolineAddress = Some slot -> None
    | slot -> Some slot

  let private ofEntries ((library, name), entries: BinImport[]) =
    { Name = name
      Library = library
      Stubs = entries |> Array.choose _.TrampolineAddress |> Array.distinct
      Slots = entries |> Array.choose trySlot |> Array.distinct
      References = [||] }

  /// Returns what the UI calls the given library: its file name, without the
  /// path that a Mach-O binary gives it.
  let libraryTitle library =
    if library = "" then "Unknown library" else Path.GetFileName(path = library)

  /// Orders imports by library and then by name, whatever their cases, those
  /// that name no library last.
  let private orderOf item =
    let title = (libraryTitle item.Library).ToLowerInvariant()
    let name = item.Name.ToLowerInvariant()
    item.Library = "", title, item.Library, name, item.Name

  /// Makes the items of the given imports in the order that the UI lists them,
  /// one for each symbol of a library, however many entries it has.
  let ofImports (imports: BinImport seq) =
    imports
    |> Seq.toArray
    |> Array.groupBy (fun entry -> entry.LibraryName, entry.Name)
    |> Array.map ofEntries
    |> Array.sortBy orderOf

  /// Makes the items of the imports of the given file. An entry of its PLT
  /// that leads to a function of the file itself is not among them, though the
  /// loader binds it as it does an import.
  let ofFile (file: IBinFile) =
    let isOwn (entry: BinImport) =
      BinFileOps.tryGetInternalFunctionAddr file entry.TableAddress
      |> Result.isOk
    BinFileOps.getImports file
    |> Seq.filter (fun entry -> entry.Name <> "" && not (isOwn entry))
    |> ofImports

  /// Returns all the addresses that code refers to for the given import.
  let addresses item = Array.append item.Stubs item.Slots
