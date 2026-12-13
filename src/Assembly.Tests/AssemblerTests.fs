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

namespace B2R2.Assembly.Tests

open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.Assembly

/// Checks the assembler that hands a source to the assembler of its ISA. Each
/// of those is tested on its own elsewhere; what is tested here is that the
/// hand-off reaches it.
[<TestClass>]
type AssemblerTests() =

  static let lowerRISCV wordSize source =
    let isa = ISA(Architecture.RISCV, Endian.Little, wordSize)
    match Assembler(isa, 0UL).Lower source with
    | Ok [ _, bytes ] -> bytes
    | Ok _ | Error _ -> failwith "Bad value"

  /// RV32 was left out when the RISC-V assemblers became one, so asking for it
  /// raised InvalidISAException although the RISC-V assembler encodes it.
  [<TestMethod>]
  member _.``Both RISC-V word sizes reach the RISC-V assembler``() =
    for wordSize in [ WordSize.Bit32; WordSize.Bit64 ] do
      let bytes = lowerRISCV wordSize "addi a0, a0, 1"
      CollectionAssert.AreEqual([| 0x13uy; 0x05uy; 0x15uy; 0x00uy |], bytes)

  /// Under --reflectionfree, F# builds no message from the data an exception
  /// carries, so the message named only the type of the exception.
  [<TestMethod>]
  member _.``An encoding failure says why``() =
    let e = BinLowerer.EncodingFailureException "Undefined label 'L1'"
    Assert.AreEqual<string>("Undefined label 'L1'", e.Message)
