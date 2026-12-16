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

/// Tells the tab, theme and data that a search in the toolbar runs in. The
/// search starts over whenever they change, as the text typed no longer
/// searches what is shown. A CFG shown in another kind is other data, and its
/// results would point elsewhere.
[<RequireQualifiedAccess>]
module B2R2.RearEnd.BinExplore.GUI.SearchContext

let private getTabID model =
  match Model.tryGetFocusedActiveTab model with
  | Some { ID = id; Content = CFGContent(_, Loaded _) } -> $"{id}-loaded"
  | Some { ID = id } -> $"{id}"
  | None -> "none"

let private getThemeKey (model: Model) =
  match model.ThemeMode with
  | Builtin Dark -> "dark"
  | Builtin Light -> "light"
  | _ -> "custom"

let private getSourceKey (model: Model) =
  match Model.tryGetFocusedActiveTab model with
  | Some { Content = LinearContent } ->
    if Option.isSome model.LinearDocument then "linear-ready"
    else "linear-none"
  | Some { Content = HexContent } ->
    if Option.isSome model.Hexdump then "hex-ready" else "hex-none"
  | Some { Content = CFGContent(_, Loaded loaded) } ->
    $"cfg-{loaded.ViewState.CFGKind}"
  | Some { Content = CFGContent _ } ->
    "cfg-loading"
  | Some { Content = SectionContent } ->
    "section"
  | None ->
    "none"

/// Returns the key of the context that the given model searches in.
let ofModel model =
  $"{getTabID model}-{getThemeKey model}-{getSourceKey model}"

/// Returns the state of the search box in the current context: the one that
/// the model keeps if its text was typed here, or else an empty one.
let getSearch (model: Model) =
  if model.SearchBox.Context = ofModel model then model.SearchBox
  else SearchState.empty

/// Returns what the view of the given tab marks of the search, if the tab is
/// the one in focus, which the search box and its steps work on.
let tryGetHighlight (model: Model) (tab: Tab) =
  match Model.tryGetFocusedActiveTab model with
  | Some focused when focused.ID = tab.ID ->
    getSearch model |> SearchHighlight.tryOfSearch
  | _ ->
    None
