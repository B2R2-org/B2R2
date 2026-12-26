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
open B2R2.MiddleEnd

/// Represents the list of the imports of a binary, which groups them by
/// library, and shows under each the references to it when it is open.
type ImportListState =
  { /// All the imports, in the order of the list.
    Imports: ImportItem[]
    /// What the list says of an open import that has no references.
    NoReferenceNote: string
    /// Whether all the references have come, so that an import without any is
    /// known to have none.
    IsComplete: bool
    /// The text that the name or the library of each import shown contains.
    Filter: string
    /// The libraries whose imports the list hides.
    ClosedLibraries: Set<string>
    /// The imports whose references the list shows, each as its library and
    /// its name.
    OpenImports: Set<string * string>
    /// The rows that the list shows, which follow from all the above.
    Rows: ImportRow[]
    /// The selected one of the rows, if any.
    Selected: ImportRow option }

/// Represents a row of the list of imports. Two rows are never the same, even
/// if they show the same, so that a list tells them apart.
and [<RequireQualifiedAccess; ReferenceEquality>] ImportRow =
  /// A library, along with how many of its imports the filter lets through.
  | Library of library: string * count: int * isOpen: bool
  /// An import, along with the text for how many references it has.
  | Import of item: ImportItem * count: string * isOpen: bool
  /// A reference to the import above it, and where its instruction is.
  | Reference of location: string * reference: CrossReference
  /// What there is to say of the import above it in place of references.
  | Note of text: string

[<RequireQualifiedAccess>]
module ImportListState =
  let private contains (text: string) (s: string) =
    s.Contains(text, StringComparison.OrdinalIgnoreCase)

  let private passes (filter: string) item =
    let text = filter.Trim()
    contains text item.Name
    || contains text (ImportItem.libraryTitle item.Library)

  /// Returns the text for how many references the given import has: a dash for
  /// none, once all the references have come, and nothing before that.
  let private countText list item =
    match item.References.Length with
    | 0 when list.IsComplete -> "\u2013"
    | 0 -> ""
    | n -> $"{n}"

  let private importRows list item =
    let isOpen = list.OpenImports.Contains((item.Library, item.Name))
    [| ImportRow.Import(item, countText list item, isOpen)
       if isOpen && Array.isEmpty item.References then
         ImportRow.Note list.NoReferenceNote
       elif isOpen then
         yield! item.References |> Array.map ImportRow.Reference
       else
         () |]

  let private libraryRows list (library, imports: ImportItem[]) =
    let isOpen = not (list.ClosedLibraries.Contains library)
    [| ImportRow.Library(library, imports.Length, isOpen)
       if isOpen then yield! imports |> Array.collect (importRows list)
       else () |]

  /// Checks whether the two rows, of which one is made anew, stand for the
  /// same library, import, or reference.
  let private isSameRow a b =
    match a, b with
    | ImportRow.Library(a, _, _), ImportRow.Library(b, _, _) ->
      a = b
    | ImportRow.Import(a, _, _), ImportRow.Import(b, _, _) ->
      a.Library = b.Library && a.Name = b.Name
    | ImportRow.Reference(_, a), ImportRow.Reference(_, b) ->
      a = b
    | _ ->
      false

  /// Makes the rows of the list anew, keeping the selection where it is as
  /// long as the list still shows it.
  let private withRows list =
    let rows =
      list.Imports
      |> Array.filter (passes list.Filter)
      |> Array.groupBy _.Library
      |> Array.collect (libraryRows list)
    let selected =
      list.Selected
      |> Option.bind (fun row -> Array.tryFind (isSameRow row) rows)
    { list with Rows = rows; Selected = selected }

  let private collectingNote = "Collecting cross references..."

  /// Makes the list of the given imports, with every library open, before any
  /// reference to them has come.
  let create imports =
    withRows
      { Imports = imports
        NoReferenceNote = collectingNote
        IsComplete = false
        Filter = ""
        ClosedLibraries = Set.empty
        OpenImports = Set.empty
        Rows = [||]
        Selected = None }

  /// Returns the list of a binary that imports nothing.
  let empty = create [||]

  let private noteOf = function
    | CrossReferenceState.Ready _ -> "No references in the functions found."
    | CrossReferenceState.Failed _ -> "Failed to collect cross references."
    | _ -> collectingNote

  /// Gives each import the references that the given function returns for it,
  /// the cross references of the binary having come as far as the given state.
  let withReferences referencesOf state list =
    let isComplete =
      match state with
      | CrossReferenceState.Ready _ -> true
      | _ -> false
    let imports =
      list.Imports
      |> Array.map (fun item -> { item with References = referencesOf item })
    withRows
      { list with
          Imports = imports
          NoReferenceNote = noteOf state
          IsComplete = isComplete }

  /// Shows only the imports whose names or libraries contain the given text,
  /// opening every library so as to hide none of them.
  let filter text list =
    if text = list.Filter then
      list
    else
      withRows
        { list with
            Filter = text
            ClosedLibraries = Set.empty
            Selected = None }

  /// Selects the given row.
  let select row list = { list with Selected = Some row }

  let private toggleMember x set =
    if Set.contains x set then Set.remove x set else Set.add x set

  /// Opens the library or the import of the given row, or closes it if it is
  /// open.
  let toggle row list =
    match row with
    | ImportRow.Library(library, _, _) ->
      let closed = toggleMember library list.ClosedLibraries
      withRows { list with ClosedLibraries = closed }
    | ImportRow.Import(item, _, _) ->
      let opened = toggleMember (item.Library, item.Name) list.OpenImports
      withRows { list with OpenImports = opened }
    | ImportRow.Reference _ | ImportRow.Note _ ->
      list
