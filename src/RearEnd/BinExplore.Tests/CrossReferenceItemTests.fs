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

open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2.MiddleEnd
open B2R2.RearEnd.BinExplore.GUI

(* The slot at 0x100 is one that an import is bound to. A call through it
   reads it, so the instruction both calls and reads the address. *)
[<TestClass>]
type CrossReferenceItemTests() =
  static let xref source kind =
    { Source = source; FunctionEntry = 0x0UL; Target = 0x100UL; Kind = kind }

  static let callThroughSlot source =
    [| xref source CrossReferenceKind.Call
       xref source CrossReferenceKind.Read |]

  static let listAll xrefs =
    let state = CrossReferenceState.Ready(CrossReferences xrefs)
    CrossReferenceItem.listAllTo Map.empty state 0x100UL |> Array.map fst

  static let phrasesOf pieces =
    pieces |> Option.map (List.map (fun (piece: CommentPiece) -> piece.Phrase))

  [<TestMethod>]
  member _.``A call through a slot is listed once``() =
    let xrefs = Array.collect callThroughSlot [| 0x10UL; 0x20UL |]
    CollectionAssert.AreEqual([| "0x10"; "0x20" |], listAll xrefs)

  [<TestMethod>]
  member _.``A jump through a slot is listed once``() =
    let xrefs =
      [| xref 0x10UL CrossReferenceKind.Jump
         xref 0x10UL CrossReferenceKind.Read |]
    CollectionAssert.AreEqual([| "0x10" |], listAll xrefs)

  [<TestMethod>]
  member _.``A read apart from the call of a slot is listed``() =
    let read = xref 0x20UL CrossReferenceKind.Read
    let xrefs = Array.append (callThroughSlot 0x10UL) [| read |]
    CollectionAssert.AreEqual([| "0x10"; "0x20 (r)" |], listAll xrefs)

  [<TestMethod>]
  member _.``A comment counts a call through a slot once``() =
    let xrefs = CrossReferences(callThroughSlot 0x10UL)
    let actual = CrossReferenceItem.tellTo xrefs 0x100UL |> phrasesOf
    Assert.AreEqual(Some [ "1 XREF" ], actual)

  [<TestMethod>]
  member _.``A comment names the slot of a call once``() =
    let xrefs = CrossReferences(callThroughSlot 0x10UL)
    let nameOf _ = Some "HeapFree"
    let unshownIn _ = None
    let actual =
      CrossReferenceItem.tellFrom nameOf unshownIn xrefs 0x10UL |> phrasesOf
    Assert.AreEqual(Some [ "0x100 <HeapFree>" ], actual)

  [<TestMethod>]
  member _.``A slot leads to the only call through it``() =
    let xrefs = CrossReferences(callThroughSlot 0x10UL)
    let actual = CrossReferenceItem.tryDefaultDestination xrefs 0x100UL
    Assert.AreEqual(Some 0x10UL, actual)
