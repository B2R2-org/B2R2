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

namespace B2R2.RearEnd.BinExplore

open B2R2
open B2R2.FrontEnd.BinLifter

/// Represents a builder of disassembly that writes the address of a symbol
/// along with its name, as in "0x19ef3 <afname>", where that of the front end
/// writes the name alone. The views follow and preview the address that a
/// comment names, so a comment that names a symbol still leads there.
type AddressedDisasmBuilder(showAddr, resolver, wordSize) =
  let words = AsmWordDisasmBuilder(showAddr, null, wordSize) :> IDisasmBuilder

  let resolver: INameResolvable option = resolver

  let mutable showSymbol = Option.isSome resolver

  let tryResolve addr =
    match resolver with
    | Some resolver when showSymbol ->
      match resolver.TryResolveName addr with
      | Ok name when name.Length > 0 -> Some name
      | _ -> None
    | _ ->
      None

  let accumulateWord (word: AsmWord) =
    words.Accumulate(word.AsmWordKind, word.AsmWordValue)

  interface IDisasmBuilder with
    member _.WordSize with get() = words.WordSize

    member _.ShowAddress
      with get() = words.ShowAddress
      and set v = words.ShowAddress <- v

    member _.ShowSymbol with get() = showSymbol and set v = showSymbol <- v

    member _.Accumulate(kind, value) = words.Accumulate(kind, value)

    (* The words of the address come first, as with no symbol, and the name
       follows as one word, so that it reads as one piece of a comment. *)
    member _.AccumulateSymbol(addr, kind, prefix, suffix, noSymbolMapper) =
      noSymbolMapper addr |> Array.iter accumulateWord
      match tryResolve addr with
      | Some name ->
        words.Accumulate(kind, " ")
        words.Accumulate(kind, prefix.AsmWordValue + name + suffix.AsmWordValue)
      | None ->
        ()

    member _.AccumulateAddrMarker addr = words.AccumulateAddrMarker addr

    member _.ToString() = words.ToString()

    member _.ToAsmWords() = words.ToAsmWords()
