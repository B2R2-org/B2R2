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

/// Provides the parts that the windows over the views share.
[<RequireQualifiedAccess>]
module B2R2.RearEnd.BinExplore.GUI.Overlay

open Avalonia.Controls
open Avalonia.Threading
open B2R2.RearEnd.BinExplore.GUI.MVU.DSL

/// Darkens the views under a window, which the given function closes when the
/// views are pressed.
let backdrop close =
  Border.create [
    Border.background "#99000000"
    Tunnel.OnPointerPressed(fun e ->
      close ()
      e.Handled <- true)
  ]

/// Focuses the given box of a window as soon as the window opens.
let focusOnceMade (box: TextBox) =
  Dispatcher.UIThread.Post(fun () -> box.Focus() |> ignore)

/// Returns text in the monospace font, in the given color.
let monoText model (color: string) (text: string) =
  TextBlock.create [
    TextBlock.text text
    TextBlock.foreground color
    TextBlock.fontFamily (model: Model).Theme.Font.Monospace.FontFamily
    TextBlock.fontSize model.Theme.Font.Scale.Small
  ]
