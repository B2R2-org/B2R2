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

open B2R2
open B2R2.RearEnd.BinExplore

/// Holds the analysis data and navigation state of one opened binary.
type BinaryModel =
  { Info: BinaryInfo
    Functions: FunctionItem list
    FunctionsByAddress: Map<Addr, FunctionItem>
    FunctionNames: Map<Addr, string>
    FunctionFilter: string
    Sections: SectionItem list
    /// The indices of the sections whose details are shown.
    ExpandedSections: Set<int>
    ImportList: ImportListState
    WorkspacePanel: WorkspacePanel
    LinearDocument: LinearDocument option
    LinearViewState: LinearViewState option
    LinearRequest: AnalysisRequest option
    LinearError: string option
    LinearFocusOffset: int64 option
    LastActiveTabID: string option
    SyncEnabled: bool
    Hexdump: HexdumpState option
    OffsetSnapshot: OffsetSnapshot
    StatusBarState: StatusBarState
    CrossReferences: CrossReferenceState
    History: NavigationHistory }

[<RequireQualifiedAccess>]
module BinaryModel =
  /// Sets the functions of the given binary, along with the way to look them
  /// up by address, and the names of all its functions by address, the given
  /// names of its external ones included.
  let withFunctions functions externalNames binary =
    let byAddress =
      functions
      |> List.map (fun (fn: FunctionItem) -> fn.Address, fn)
      |> Map.ofList
    let names =
      functions
      |> Seq.map (fun fn -> fn.Address, fn.Name)
      |> Seq.append externalNames
      |> Map.ofSeq
    { binary with
        Functions = functions
        FunctionsByAddress = byAddress
        FunctionNames = names }

  let init info =
    { Info = info
      Functions = []
      FunctionsByAddress = Map.empty
      FunctionNames = Map.empty
      FunctionFilter = ""
      Sections = []
      ExpandedSections = Set.empty
      ImportList = ImportListState.empty
      WorkspacePanel = FunctionPanel
      LinearDocument = None
      LinearViewState = None
      LinearRequest = None
      LinearError = None
      LinearFocusOffset = None
      LastActiveTabID = None
      SyncEnabled = true
      Hexdump = None
      OffsetSnapshot = OffsetSnapshot.empty
      StatusBarState = EmptyStatus
      CrossReferences = CrossReferenceState.NotStarted
      History = NavigationHistory.empty }
