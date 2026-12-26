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

/// Provides the context menu of a token, which the CFG view and the linear view
/// share: what the token is, and where it leads.
[<RequireQualifiedAccess>]
module B2R2.RearEnd.BinExplore.GUI.TokenMenu

open System
open System.Globalization
open Avalonia
open Avalonia.Controls
open Avalonia.Controls.Primitives
open Avalonia.Layout
open B2R2
open B2R2.FrontEnd.BinLifter
open B2R2.MiddleEnd
open B2R2.RearEnd.BinExplore.GUI.MVU
open B2R2.RearEnd.BinExplore.GUI.MVU.DSL

/// Represents the ways that a view goes where the items of a token menu lead.
type Navigation =
  { /// Goes to the instruction that makes the given reference.
    ToSource: CrossReference -> unit
    /// Goes to what the given reference refers to.
    ToTarget: CrossReference -> unit
    /// Goes to the given address, which a branch, a comment, or a preview
    /// names.
    ToAddress: Addr -> unit }

/// Represents what a token menu is of: the token, its line, and where it
/// leads.
type Subject =
  { /// The word of the token.
    Word: AsmWord
    /// The words of the disassembly of the line of the token, if any.
    Words: AsmWord[]
    /// The address of the line of the token.
    Address: Addr
    /// The entry of the function that the line belongs to, if known.
    FunctionEntry: Addr option
    /// Where the token leads, as a token in a comment does, if anywhere.
    Link: Addr option }

let private tokenTextViewUnselectable model txt =
  TextBlock.create [
    TextBlock.text txt
    TextBlock.foreground model.Theme.Text.Secondary
    TextBlock.fontSize model.Theme.Font.Scale.Small
  ]

let private makeDisasmLine words =
  words
  |> Array.filter (fun word ->
    word.AsmWordKind <> AsmWordKind.Address &&
    word.AsmWordKind <> AsmWordKind.InstructionDelimiter)
  |> Array.map (fun word -> word.AsmWordValue)
  |> String.concat ""

let private compactMenuItemPadding =
  AttrBuilder<MenuItem>.CreateProperty<Thickness>(
    TemplatedControl.PaddingProperty,
    Thickness(12.0, 1.0, 12.0, 1.0),
    ValueNone
  )

let private compactMenuItemMinHeight =
  AttrBuilder<MenuItem>.CreateProperty<float>(
    Layoutable.MinHeightProperty,
    0.0,
    ValueNone
  )

let private compactTitleMenuItem model dispatch txt txtToCopy =
  MenuItem.create [
    compactMenuItemPadding
    compactMenuItemMinHeight
    MenuItem.header (tokenTextViewUnselectable model txt)
    MenuItem.onClick (fun e ->
      Clipboard.setText
        (fun msg -> dispatch (UpdateStatusMsg msg)) e.Source txtToCopy
    )
  ]

let private monoTextBlock model (txt: string) =
  TextBlock.create [
    TextBlock.text txt
    TextBlock.fontSize model.Theme.Font.Monospace.FontSize
    TextBlock.padding 0.0
    TextBlock.fontFamily model.Theme.Font.Monospace.FontFamily
  ]

let private compactMonoMenuItem dispatch (header: IView) txtToCopy =
  MenuItem.create [
    compactMenuItemPadding
    compactMenuItemMinHeight
    MenuItem.header header
    MenuItem.onClick (fun e ->
      Clipboard.setText
        (fun msg -> dispatch (UpdateStatusMsg msg)) e.Source txtToCopy
    )
  ]

let private compactMonoMenuItemWithString model dispatch txt txtToCopy =
  match txtToCopy with
  | Some copy -> compactMonoMenuItem dispatch (monoTextBlock model txt) copy
  | None -> compactMonoMenuItem dispatch (monoTextBlock model txt) txt

let private compactMonoActionMenuItem model onClick txt =
  MenuItem.create [
    compactMenuItemPadding
    compactMenuItemMinHeight
    MenuItem.header (monoTextBlock model txt)
    MenuItem.onClick (fun _ -> onClick ())
  ]

let private callerMenuItems fnAddr provider model dispatch nav =
  let model: Model = model
  let callers = (provider: ITokenContextProvider).GetCallers fnAddr
  if callers.Length > 0 then
    [ Separator.create [] :> IView
      compactTitleMenuItem model dispatch "Caller(s) of this function" ""
      for caller in callers do
        let go () = nav.ToAddress caller
        compactMonoActionMenuItem model go $"Call from 0x{caller:X}" ]
  else
    []

let [<Literal>] private MaxMenuReferences = 20

/// Lists the items that preview what is at the given address of the given
/// document, the preview calling the given function when clicked.
let private previewItemsOf model dispatch go (doc: LinearDocument) target =
  let preview =
    AddressPreview.lines doc target |> String.concat Environment.NewLine
  [ compactTitleMenuItem model dispatch (AddressPreview.title doc target) ""
    :> IView
    match AddressPreview.tryOffsetOf doc target with
    | Some _ -> compactMonoActionMenuItem model go preview
    | None -> compactMonoMenuItemWithString model dispatch preview None ]

/// Makes the item of the given reference, which tells of its instruction by
/// the disassembly that the linear view of the binary has, and previews the
/// code there in its submenu. It is the given text that goes there when
/// clicked until the linear view comes.
let private referenceMenuItem model dispatch nav text (xref: CrossReference) =
  let model: Model = model
  let go () = nav.ToSource xref
  match model.LinearDocument with
  | Some doc ->
    let text =
      AddressPreview.tryInstructionLine doc xref.Source
      |> Option.defaultValue text
    MenuItem.create [
      compactMenuItemPadding
      compactMenuItemMinHeight
      MenuItem.header (monoTextBlock model text)
      MenuItem.viewItems (previewItemsOf model dispatch go doc xref.Source)
    ]
  | None ->
    compactMonoActionMenuItem model go text

/// Lists the instructions that refer to the given address under the given
/// title, and says what the list leaves out. A list that would show none of
/// them is left out unless it is to show anyway.
let private referenceListItems showsEmpty model dispatch nav title addr =
  let model: Model = model
  let functions = model.FunctionsByAddress
  let state = model.CrossReferences
  let entries, hidden =
    CrossReferenceItem.listTo functions state MaxMenuReferences addr
  let note = CrossReferenceItem.progressNote state
  if List.isEmpty entries && (not showsEmpty || note.IsNone) then
    []
  else
    [ compactTitleMenuItem model dispatch title "" :> IView
      for text, xref in entries do
        referenceMenuItem model dispatch nav text xref
      if hidden > 0 then
        let openList () = dispatch (OpenReferenceList(title, addr))
        let text = $"Show all {entries.Length + hidden} references..."
        compactMonoActionMenuItem model openList text
      else
        ()
      match note with
      | Some note -> compactTitleMenuItem model dispatch note ""
      | None -> () ]

/// Lists the references to the given address as referenceListItems does, set
/// off from the items before them.
let private referenceMenuItems showsEmpty model dispatch nav title addr =
  match referenceListItems showsEmpty model dispatch nav title addr with
  | [] -> []
  | items -> (Separator.create [] :> IView) :: items

/// Returns the name of the function at the given address, or else the address
/// itself.
let functionName (model: Model) fnAddr =
  match Map.tryFind fnAddr model.FunctionNames with
  | Some name -> name
  | None -> $"0x{fnAddr:X}"

/// Lists the references to the line of the given subject: those to its
/// function if it is the entry of the function, or else those to the line
/// alone, if any.
let private addressReferenceMenuItems model dispatch nav subject =
  let addr = subject.Address
  match subject.FunctionEntry with
  | Some fnAddr when fnAddr = addr ->
    let title = $"References to {functionName model fnAddr}"
    referenceMenuItems true model dispatch nav title fnAddr
  | _ ->
    let title = $"References to 0x{addr:X}"
    referenceMenuItems false model dispatch nav title addr

let private addressMenuItems provider model dispatch nav subject =
  let model: Model = model
  let value = subject.Word.AsmWordValue
  [ compactTitleMenuItem model dispatch "Address" value :> IView
    compactMonoMenuItemWithString model dispatch value None
    match CrossReferenceState.tryGetCrossReferences model.CrossReferences,
          subject.FunctionEntry with
    | Some _, _ ->
      yield! addressReferenceMenuItems model dispatch nav subject
    | None, Some fnAddr when fnAddr = subject.Address ->
      yield! callerMenuItems fnAddr provider model dispatch nav
    | None, _ ->
      () ]

let private appendMenuSection title items model dispatch =
  if Array.isEmpty items then
    []
  else
    [ Separator.create [] :> IView
      compactTitleMenuItem model dispatch title ""
      for item in items do
        compactMonoMenuItemWithString model dispatch item None ]

let private pcTargetMenuItem model nav target =
  let go () = nav.ToAddress target
  compactMonoActionMenuItem model go $"Jump to 0x{target:X}"

let private targetText provider (model: Model) (xref: CrossReference) =
  let nameOf addr = Map.tryFind addr model.FunctionNames
  let label = CrossReferenceItem.targetLabelWith nameOf xref
  match (provider: ITokenContextProvider).TryGetSectionName xref.Target with
  | Some name -> $"Go to {label} ({name})"
  | None -> $"Go to {label}"

/// Lists the targets of the given references under the given title, each of
/// which goes there.
let private targetMenuItems provider model dispatch nav title xrefs =
  let model: Model = model
  if Array.isEmpty xrefs then
    []
  else
    [ Separator.create [] :> IView
      compactTitleMenuItem model dispatch title ""
      for xref in xrefs do
        let text = targetText provider model xref
        compactMonoActionMenuItem model (fun () -> nav.ToTarget xref) text ]

/// Lists what the given references of an instruction call or jump to, and
/// the addresses that they read and write.
let private accessMenuItems provider model dispatch nav xrefs =
  let ofKind kind = xrefs |> Array.filter (fun xref -> xref.Kind = kind)
  let controls =
    Array.append
      (ofKind CrossReferenceKind.Call) (ofKind CrossReferenceKind.Jump)
  let reads = ofKind CrossReferenceKind.Read
  let writes = ofKind CrossReferenceKind.Write
  let targets = targetMenuItems provider model dispatch nav
  [ yield! targets "Callee(s)" controls
    yield! targets "Address(es) to Read" reads
    yield! targets "Address(es) to Write" writes ]

/// Lists the addresses that an instruction reads and writes as far as the
/// instruction alone tells, for when the cross references have yet to come.
let private staticAccessMenuItems model dispatch reads writes =
  let readAddrs = reads |> Array.map (fun addr -> $"0x{addr}")
  let writeAddrs = writes |> Array.map (fun addr -> $"0x{addr}")
  [ yield! appendMenuSection "Address(es) to Read" readAddrs model dispatch
    yield! appendMenuSection "Address(es) to Write" writeAddrs model dispatch ]

/// Returns the given targets of the instruction at the given address but
/// those that its cross references already list.
let private pcTargetsBeyondReferences (model: Model) targets addr =
  match model.CrossReferences with
  | CrossReferenceState.Ready xrefs ->
    let listed = xrefs.From(addr) |> Array.map (fun xref -> xref.Target)
    targets |> Array.filter (fun target -> not (Array.contains target listed))
  | _ ->
    targets

let private mnemonicMenuItems provider model dispatch nav subject =
  let addr = subject.Address
  let disasmLine = makeDisasmLine subject.Words
  let info = (provider: ITokenContextProvider).GetInstructionInfo addr
  let irBlock = info.Stmts |> String.concat Environment.NewLine
  [ compactTitleMenuItem model dispatch "Instruction" disasmLine :> IView
    compactMonoMenuItemWithString model dispatch disasmLine None
    Separator.create []
    compactTitleMenuItem model dispatch "Semantics" irBlock
    compactMonoMenuItemWithString model dispatch irBlock None
    match (model: Model).CrossReferences with
    | CrossReferenceState.Ready xrefs ->
      yield! accessMenuItems provider model dispatch nav (xrefs.From(addr))
    | _ ->
      yield!
        staticAccessMenuItems model dispatch info.ReadAddrs info.WriteAddrs
    if info.ConstDefs.Length > 0 then
      Separator.create []
      compactTitleMenuItem model dispatch "Register Constant Definitions" ""
      for r, v in info.ConstDefs do
        compactMonoMenuItemWithString model dispatch $"{r} = {v}" (Some v)
    else
      ()
    let pcTargets = pcTargetsBeyondReferences model info.PCTargets addr
    if pcTargets.Length > 0 then
      Separator.create []
      compactTitleMenuItem model dispatch "PC Target(s)" ""
      for target in pcTargets do
        pcTargetMenuItem model nav target
    else
      () ]

let private valueMenuItems provider model dispatch nav subject =
  let value = subject.Word.AsmWordValue
  let normalized = if value.StartsWith "0x" then value.Substring 2 else value
  [ compactTitleMenuItem model dispatch "Value" value :> IView
    match UInt64.TryParse(normalized, NumberStyles.HexNumber, null) with
    | true, num ->
      let sectionSuffix =
        (provider: ITokenContextProvider).TryGetSectionName num
        |> Option.map (fun name -> $" ({name})")
        |> Option.defaultValue ""
      let menuText = $"{value}{sectionSuffix}"
      compactMonoMenuItemWithString model dispatch menuText (Some value)
      let title = $"References to {value}"
      yield! referenceMenuItems false model dispatch nav title num
    | false, _ ->
      compactMonoMenuItemWithString model dispatch value None ]

/// Lists the items that preview what is at the given address, the preview
/// going there when clicked.
let private previewMenuItems model dispatch nav target =
  let model: Model = model
  match model.LinearDocument with
  | Some doc ->
    previewItemsOf model dispatch (fun () -> nav.ToAddress target) doc target
  | None ->
    [ pcTargetMenuItem model nav target :> IView ]

/// Lists the items of the menu of the given subject: the preview of where it
/// leads, if it leads somewhere, or else what its token is.
let private menuItems provider model dispatch nav subject =
  match subject.Link, subject.Word.AsmWordKind with
  | Some target, _ ->
    previewMenuItems model dispatch nav target
  | None, AsmWordKind.Address ->
    addressMenuItems provider model dispatch nav subject
  | None, AsmWordKind.Mnemonic ->
    mnemonicMenuItems provider model dispatch nav subject
  | None, AsmWordKind.Value ->
    valueMenuItems provider model dispatch nav subject
  | None, _ ->
    let value = subject.Word.AsmWordValue
    [ compactTitleMenuItem model dispatch "Copy" value :> IView ]

/// Makes the context menu of the given subject, whose items go where they
/// lead along the given navigation. Building the menu lifts the instruction,
/// so a view builds it once per request.
let create provider model dispatch nav subject =
  ContextMenu.create [
    ContextMenu.viewItems (menuItems provider model dispatch nav subject)
  ]

/// Makes the context menu that lists the references to the given address, or
/// to the function there, alone, as a token that stands for them opens it.
let createReferences model dispatch nav addr =
  let title = $"References to {functionName model addr}"
  let items = referenceListItems true model dispatch nav title addr
  ContextMenu.create [
    ContextMenu.viewItems items
  ]
