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

namespace B2R2.FrontEnd.BinFile.Tests

open B2R2.FrontEnd.BinFile
open Microsoft.VisualStudio.TestTools.UnitTesting

[<AutoOpen>]
module Helper =
  let assertFuncSymbolExistence (file: IBinFile) address (symbolName: string) =
    match BinFileOps.tryResolveName file address with
    | Ok n -> Assert.AreEqual<string>(n, symbolName)
    | Error _ -> Assert.Fail()

  let getTextSectionAddr (file: IBinFile) =
    let ptr = BinFileOps.getCodeSectionPointer file
    ptr.Addr

  let getLinkageTableEntries (file: IBinFile) = BinFileOps.getImports file

  /// Returns the imports that code calls through a stub, such as a PLT entry.
  let getStubEntries (file: IBinFile) =
    BinFileOps.getImports file
    |> Seq.filter (fun entry -> entry.TrampolineAddress.IsSome)

  let assertExistenceOfPair pair pairSequence =
    Assert.AreEqual(true, Seq.exists ((=) pair) pairSequence)
