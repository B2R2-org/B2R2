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

namespace B2R2.RearEnd.BinExplore.GUI.MVU.DSL

open Avalonia
open Avalonia.Controls
open Avalonia.Media
open Avalonia.Media.Immutable
open B2R2.RearEnd.BinExplore.GUI.MVU

/// Represents a value that an attribute takes either as an object or as a
/// view, such as the header of a menu item.
[<RequireQualifiedAccess>]
type ContentValue =
  /// An object, such as a string.
  | Object of obj
  /// A view, whose object the runtime makes.
  | View of IView

/// Provides the conversions from the forms in which the DSL takes some values.
/// Its overloads pick the conversion at compile time, through the functions of
/// the module below, so that an attribute takes the value in any of the forms.
[<AbstractClass; Sealed>]
type Conversion =
  /// Converts the width of all four sides to a thickness.
  static member Thickness(value: float) = Thickness value

  /// Converts a horizontal and a vertical width to a thickness.
  static member Thickness(value: float * float) =
    let horizontal, vertical = value
    Thickness(horizontal, vertical)

  /// Converts the widths of the left, top, right and bottom sides to a
  /// thickness.
  static member Thickness(value: float * float * float * float) =
    let left, top, right, bottom = value
    Thickness(left, top, right, bottom)

  /// Returns the thickness as it is.
  static member Thickness(value: Thickness) = value

  /// Converts the name or the code of a color to a brush.
  static member Brush(value: string) =
    ImmutableSolidColorBrush(Color.Parse value) :> IBrush

  /// Returns the brush as it is.
  static member Brush(value: IBrush) = value

  /// Converts the radius of all four corners to a corner radius.
  static member CornerRadius(value: float) = CornerRadius value

  /// Returns the corner radius as it is.
  static member CornerRadius(value: CornerRadius) = value

  /// Converts a definition such as "Auto,*" to column definitions.
  static member ColumnDefinitions(value: string) =
    ColumnDefinitions.Parse value

  /// Returns the column definitions as they are.
  static member ColumnDefinitions(value: ColumnDefinitions) = value

  /// Converts a definition such as "Auto,*" to row definitions.
  static member RowDefinitions(value: string) = RowDefinitions.Parse value

  /// Returns the row definitions as they are.
  static member RowDefinitions(value: RowDefinitions) = value

  /// Converts the name of a font family to the family.
  static member FontFamily(value: string) = FontFamily value

  /// Returns the font family as it is.
  static member FontFamily(value: FontFamily) = value

  /// Takes a string as content. There is no overload for any object, as the
  /// one for views would then lose to it.
  static member Content(value: string) = ContentValue.Object value

  /// Takes a view as content.
  static member Content(value: IView) = ContentValue.View value

/// Provides the functions that apply the conversions.
module Conversion =
  /// Converts the value with the thickness conversions of the witness.
  let inline thicknessWith (_: ^W) (value: ^T) =
    ((^W or ^T): (static member Thickness: ^T -> Thickness) value)

  /// Converts the value to a thickness.
  let inline thickness value =
    thicknessWith Unchecked.defaultof<Conversion> value

  /// Converts the value with the brush conversions of the witness.
  let inline brushWith (_: ^W) (value: ^T) =
    ((^W or ^T): (static member Brush: ^T -> IBrush) value)

  /// Converts the value to a brush.
  let inline brush value = brushWith Unchecked.defaultof<Conversion> value

  /// Converts the value with the font family conversions of the witness.
  let inline fontFamilyWith (_: ^W) (value: ^T) =
    ((^W or ^T): (static member FontFamily: ^T -> FontFamily) value)

  /// Converts the value to a font family.
  let inline fontFamily value =
    fontFamilyWith Unchecked.defaultof<Conversion> value

  /// Converts the value with the content conversions of the witness.
  let inline contentWith (_: ^W) (value: ^T) =
    ((^W or ^T): (static member Content: ^T -> ContentValue) value)

  /// Converts the value to content.
  let inline content value = contentWith Unchecked.defaultof<Conversion> value

  /// Converts the value with the corner radius conversions of the witness.
  let inline cornerRadiusWith (_: ^W) (value: ^T) =
    ((^W or ^T): (static member CornerRadius: ^T -> CornerRadius) value)

  /// Converts the value to a corner radius.
  let inline cornerRadius value =
    cornerRadiusWith Unchecked.defaultof<Conversion> value

  /// Converts the value with the column conversions of the witness.
  let inline columnDefinitionsWith (_: ^W) (value: ^T) =
    ((^W or ^T): (static member ColumnDefinitions: ^T -> ColumnDefinitions)
      value)

  /// Converts the value to column definitions.
  let inline columnDefinitions value =
    columnDefinitionsWith Unchecked.defaultof<Conversion> value

  /// Converts the value with the row conversions of the witness.
  let inline rowDefinitionsWith (_: ^W) (value: ^T) =
    ((^W or ^T): (static member RowDefinitions: ^T -> RowDefinitions) value)

  /// Converts the value to row definitions.
  let inline rowDefinitions value =
    rowDefinitionsWith Unchecked.defaultof<Conversion> value
