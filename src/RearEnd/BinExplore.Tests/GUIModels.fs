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

namespace B2R2.RearEnd.BinExplore.Tests

open System
open B2R2
open B2R2.FrontEnd
open B2R2.FrontEnd.BinFile
open B2R2.MiddleEnd
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies
open B2R2.RearEnd.BinExplore
open B2R2.RearEnd.BinExplore.GUI

/// Makes the models that the GUI tests start from.
module GUIModels =
  /// Returns a model whose one pane has the given tabs open, the first of them
  /// active, along with the ID of the pane.
  let withTabs tabs =
    let model = Model.create Dark []
    let paneID = model.RootPane.ID
    let openTabs pane =
      { pane with OpenTabs = tabs; ActiveTab = List.tryHead tabs }
    Model.mapPaneByID paneID openTabs model, paneID

  /// Returns the state of a pane that shows the given tab.
  let paneWith tab =
    match Pane.createLeaf () with
    | Pane.Leaf(_, state) ->
      { state with ActiveTab = Some tab; OpenTabs = [ tab ] }
    | Pane.Split _ ->
      failwith "A new pane is a leaf."

  /// Returns a model that has one binary open and selected, which the given
  /// function sets up.
  let withBinary setup =
    let info =
      { BinaryID = BinaryID.Create()
        Target = { Path = "/bin/ls"; Slice = None } }
    let model = Model.create Dark []
    let binary = setup (BinaryModel.init info)
    { model with
        Binaries = Map.ofList [ info.BinaryID, binary ]
        SelectedBinaryID = Some info.BinaryID }

  (* pop esi; pop ebp; ret *)
  let private code = [| 0x5euy; 0x5duy; 0xc3uy |]

  let private functionItemsOf source =
    match API.getFunctions source true, API.getFile source with
    | Ok fns, Ok file ->
      fns |> Array.map (FunctionItem.ofFunction file) |> List.ofArray
    | _ ->
      failwith "The image has no functions."

  /// Returns the function items of a raw x86 image.
  let functionItems () =
    let brew = BinaryBrew(BinHandle.LoadRawImage(code, ISA "x86"))
    let source =
      { new IBinarySource<DummyContext, DummyContext> with
          member _.GetBinaryBrew() = Ok brew }
    functionItemsOf source

  (* f: test eax, eax; je 9; call g; pop esi; ret
     g: pop esi; pop ebp; ret *)
  let private twoFunctions =
    Convert.FromHexString "85C07405E8070000005EC3CCCCCCCCCC5E5DC3"

  /// Makes an arbiter that has opened a raw x86 image, along with the identity
  /// of the image. The image has the functions f at 0x0 and g at 0x10, and
  /// zeros after them up to 0x1000, which let its views scroll. It must not be
  /// made on the UI thread, which opening a binary would block for good.
  let private openImage () =
    let bytes = Array.zeroCreate 0x1000
    Array.blit twoFunctions 0 bytes 0 twoFunctions.Length
    let brew = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x86"))
    let loader =
      { new IBrewLoadable<DummyContext, DummyContext> with
          member _.Resolve path = Resolved { Path = path; Slice = None }
          member _.LoadBrew(_, _) = brew }
    let arbiter = Arbiter(loader, None)
    match arbiter.OpenBinary { Path = "image"; Slice = None } with
    | Ok info -> arbiter, info, brew
    | Error reason -> failwith reason

  let [<Literal>] private RowHeight = 10.0

  let private linearStateOf doc =
    { LinearViewState.ofDocument doc 12.0 with
        CharWidth = 7.0
        RowHeight = RowHeight }
    |> LinearViewState.rebuildUniformLayout RowHeight doc

  let private hexdumpOf (file: IBinFile) =
    let hexdump = HexdumpState.ofBytes file.BaseAddress file.RawBytes 8 12.0
    let view = { hexdump.View with CharWidth = 7.0; RowHeight = RowHeight }
    { hexdump with View = view }

  /// Returns an arbiter and a model that have a raw x86 image open, with its
  /// functions f at 0x0 and g at 0x10, and the linear view in the one tab of
  /// the model.
  let withImage () =
    let arbiter, info, brew = openImage ()
    let file = brew.BinHandle.File
    let functions = functionItemsOf (arbiter.ForBinary info.BinaryID)
    let doc = LinearDocument.load brew []
    let binary =
      { BinaryModel.init info with
          LinearDocument = Some doc
          LinearViewState = Some(linearStateOf doc)
          Hexdump = Some(hexdumpOf file) }
      |> BinaryModel.withFunctions functions []
    let model, paneID = withTabs [ Tab.ofLinearView info.BinaryID ]
    let sizePane pane = { pane with ContentViewportSize = 800.0, 100.0 }
    let model = Model.mapPaneByID paneID sizePane model
    let model =
      { model with
          Binaries = Map.ofList [ info.BinaryID, binary ]
          BinaryOrder = [ info.BinaryID ]
          SelectedBinaryID = Some info.BinaryID }
    arbiter, model

  /// Returns a code section at 0x1000.
  let textSection =
    SectionItem.make 1
      { Name = ".text"
        Address = 0x1000UL
        Size = 0x10UL
        Offset = Some 0x1000UL
        FileSize = 0x10UL
        Permission = Permission.Readable ||| Permission.Executable
        Kind = CodeSection }
