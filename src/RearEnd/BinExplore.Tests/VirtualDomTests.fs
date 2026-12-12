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

open Avalonia
open Avalonia.Controls
open Avalonia.Interactivity
open Avalonia.Media
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2.RearEnd.BinExplore.GUI.MVU

/// Builds the few views that the tests below need, the way the DSL will.
module private Views =
  let border attrs = View.createGeneric Border attrs

  let textBlock attrs = View.createGeneric TextBlock attrs

  let button attrs = View.createGeneric Button attrs

  let stackPanel attrs = View.createGeneric StackPanel attrs

  let background (brush: IBrush) =
    AttrBuilder<Border>.CreateProperty(
      Border.BackgroundProperty, brush, ValueNone
    )

  let text (value: string) =
    AttrBuilder<TextBlock>.CreateProperty(
      TextBlock.TextProperty, value, ValueNone
    )

  let child (view: IView) =
    AttrBuilder<Border>.CreateContentSingle(Border.ChildProperty, Some view)

  let children (views: IView list) =
    AttrBuilder<StackPanel>.CreateContentMultiple(
      "Children", (fun panel -> panel.Children), views
    )

  let onClick func =
    AttrBuilder<Button>.CreateSubscription(Button.ClickEvent, func)

  let onTextChanged func =
    AttrBuilder<TextBlock>.CreateSubscription(TextBlock.TextProperty, func)

[<TestClass>]
type VirtualDomTests() =
  /// Makes the object of the first view, patches it into the second one, and
  /// returns the object that the second view ends up with.
  static let update (first: IView) (second: IView) =
    let target = VirtualDom.create first
    VirtualDom.reconcile target (Some first) second

  static let childrenOf (target: AvaloniaObject) =
    (target :?> StackPanel).Children |> List.ofSeq

  [<TestMethod>]
  member _.``A new object gets every attribute of its view``() =
    Headless.Run(fun () ->
      let view =
        Views.border [
          Views.background Brushes.Red
          Views.child (Views.textBlock [ Views.text "hello" ])
        ]
      let border = VirtualDom.create view :?> Border
      Assert.AreSame<IBrush>(Brushes.Red, border.Background)
      Assert.AreEqual("hello", (border.Child :?> TextBlock).Text))

  [<TestMethod>]
  member _.``A property that the next view drops goes back to its default``() =
    Headless.Run(fun () ->
      let first = Views.border [ Views.background Brushes.Red ]
      let border = update first (Views.border []) :?> Border
      Assert.IsNull border.Background)

  [<TestMethod>]
  member _.``A child keeps its object only while its type stays``() =
    Headless.Run(fun () ->
      let first =
        Views.stackPanel [
          Views.children [
            Views.textBlock [ Views.text "a" ]
            Views.textBlock [ Views.text "b" ]
          ]
        ]
      let second =
        Views.stackPanel [
          Views.children [
            Views.textBlock [ Views.text "c" ]
            Views.border []
          ]
        ]
      let panel = VirtualDom.create first
      let before = childrenOf panel
      let after = childrenOf (VirtualDom.reconcile panel (Some first) second)
      Assert.AreSame(before[0], after[0])
      Assert.AreEqual("c", (after[0] :?> TextBlock).Text)
      Assert.IsInstanceOfType<Border> after[1] |> ignore)

  [<TestMethod>]
  member _.``Children follow the length of the next view``() =
    let panel count =
      Views.stackPanel [
        Views.children (List.replicate count (Views.textBlock []))
      ]
    let countAfter first second =
      Headless.Run(fun () -> update (panel first) (panel second) |> childrenOf)
      |> List.length
    Assert.AreEqual(1, countAfter 3 1)
    Assert.AreEqual(3, countAfter 1 3)

  [<TestMethod>]
  member _.``A view whose key changes gets a new object``() =
    Headless.Run(fun () ->
      let keyed key = Views.textBlock [] |> View.withKey key
      let first = keyed "a"
      let target = VirtualDom.create first
      let same = VirtualDom.reconcile target (Some first) (keyed "a")
      let other = VirtualDom.reconcile target (Some first) (keyed "b")
      Assert.AreSame(target, same)
      Assert.AreNotSame(target, other))

  (* A handler usually closes over the model, so the one of the latest view has
     to run, and the subscription made for the first view must not stay. *)
  [<TestMethod>]
  member _.``Only the handler of the latest view runs``() =
    let clicks = ResizeArray()
    Headless.Run(fun () ->
      let record name = Views.onClick (fun _ -> clicks.Add name)
      let first = Views.button [ record "first" ]
      let second = Views.button [ record "second" ]
      let button = update first second :?> Button
      button.RaiseEvent(RoutedEventArgs(Button.ClickEvent)))
    Assert.AreEqual<string list>([ "second" ], List.ofSeq clicks)

  [<TestMethod>]
  member _.``A handler that the next view drops no longer runs``() =
    let clicks = ResizeArray()
    Headless.Run(fun () ->
      let record = Views.onClick (fun _ -> clicks.Add "click")
      let first = Views.button [ record ]
      let button = update first (Views.button []) :?> Button
      button.RaiseEvent(RoutedEventArgs(Button.ClickEvent)))
    Assert.AreEqual(0, clicks.Count)

  [<TestMethod>]
  member _.``A property subscription skips the value it starts with``() =
    let texts = ResizeArray()
    Headless.Run(fun () ->
      let view =
        Views.textBlock [ Views.text "a"; Views.onTextChanged texts.Add ]
      let block = VirtualDom.create view :?> TextBlock
      block.Text <- "b")
    Assert.AreEqual<string list>([ "b" ], List.ofSeq texts)

  [<TestMethod>]
  member _.``The outlet sees the object once, when it is made``() =
    let seen = ref 0
    Headless.Run(fun () ->
      let view () =
        Views.textBlock []
        |> View.withOutlet (fun _ -> seen.Value <- seen.Value + 1)
      update (view ()) (view ()) |> ignore)
    Assert.AreEqual(1, seen.Value)
