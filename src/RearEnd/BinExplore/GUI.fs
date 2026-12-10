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

[<CompilationRepresentation(CompilationRepresentationFlags.ModuleSuffix)>]
module B2R2.RearEnd.BinExplore.GUI

open System
open Avalonia

/// Starts the GUI over the given arbiter, opening the given files once it is
/// shown, which is how a universal binary named on the command line gets the
/// slice of it to open asked about.
let start arbiter useDarkTheme pending =
  let builder =
    AppBuilder
      .Configure<GUI.App<_, _>>(fun () ->
        GUI.App(arbiter, useDarkTheme, pending))
      .UsePlatformDetect()
      .UseSkia()
  let builder =
    if OperatingSystem.IsMacOS() then
      builder.With(AvaloniaNativePlatformOptions(OverlayPopups = true))
    else
      builder
  builder.StartWithClassicDesktopLifetime([||])
