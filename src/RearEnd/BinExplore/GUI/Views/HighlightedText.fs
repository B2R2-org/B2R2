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
/// Provides the text of a list item that marks what the user looks for.
[<RequireQualifiedAccess>]
module B2R2.RearEnd.BinExplore.GUI.HighlightedText

open Avalonia.Controls
open Avalonia.Controls.Documents
open Avalonia.Media
open B2R2.RearEnd.BinExplore.GUI.MVU

/// Sets the given text in the given color, except for each part of it that
/// matches the query, which stands out.
let inlines model (color: string) query text =
  let inlines = InlineCollection()
  for isMatch, segment in StringUtils.splitByMatch query text do
    let color = if isMatch then (model: Model).Theme.Text.Highlight else color
    let weight = if isMatch then FontWeight.Bold else FontWeight.Regular
    let brush = Brush.Parse color
    inlines.Add(Run(segment, Foreground = brush, FontWeight = weight))
  AttrBuilder<TextBlock>.CreateProperty<InlineCollection>(
    TextBlock.InlinesProperty,
    inlines,
    ValueNone
  )
