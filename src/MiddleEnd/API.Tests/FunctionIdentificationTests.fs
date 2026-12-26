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

namespace B2R2.MiddleEnd.Tests

open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd
open B2R2.MiddleEnd
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies.FunctionIdentificationCommon

/// Tests what the identifications of functions share.
[<TestClass>]
type FunctionIdentificationTests() =
  /// Recovers four functions of x64 code, at 0x0, 0x10, 0x20 and 0x30, and
  /// takes the second for a presumed function, and the third for a fragment.
  let recoverWithUnproven () =
    let code =
      [ "e80b000000" (* 0x00: call 0x10 *)
        "e816000000" (* call 0x20 *)
        "e821000000" (* call 0x30 *)
        "c3" (* ret *)
        "c3" (* 0x10: ret *)
        String.replicate 15 "cc" (* int3 *)
        "c3" (* 0x20: ret *)
        String.replicate 15 "cc" (* int3 *)
        "c3" (* 0x30: ret *) ]
    let bytes = code |> String.concat "" |> ByteArray.ofHexString
    let fns = BinaryBrew(BinHandle.LoadRawImage(bytes, ISA "x64")).Functions
    fns[0x10UL].IsPresumed <- true
    fns[0x20UL].IsFragment <- true
    Seq.toArray fns.Sequence

  let toEntries pairs =
    pairs
    |> Array.map (fun (struct (fn: Function, next)) -> fn.EntryPoint, next)

  /// Checks that a presumed function bounds the one before it as any other
  /// function does, while a fragment bounds none.
  [<TestMethod>]
  member _.``A presumed function is the next entry``() =
    let expected =
      [| 0x0UL, 0x10UL
         0x10UL, 0x30UL
         0x20UL, 0x30UL
         0x30UL, System.UInt64.MaxValue |]
    let actual = recoverWithUnproven () |> withNextEntries |> toEntries
    CollectionAssert.AreEqual(expected, actual)

  /// Checks that a presumed function is not the next proven entry, so that an
  /// identification reads past the function before it, and proves it there.
  [<TestMethod>]
  member _.``A presumed function is no next proven entry``() =
    let expected =
      [| 0x0UL, 0x30UL
         0x10UL, 0x30UL
         0x20UL, 0x30UL
         0x30UL, System.UInt64.MaxValue |]
    let actual = recoverWithUnproven () |> withNextProvenEntries |> toEntries
    CollectionAssert.AreEqual(expected, actual)
