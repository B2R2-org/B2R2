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

open System
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd
open B2R2.FrontEnd.BinFile
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowAnalysis.NonReturningImports

[<TestClass>]
type NonReturningImportsTests() =
  /// Makes a frame of the given range, whose handler starts at the given
  /// address.
  let frameOf (first, last) handler =
    { FunctionStart = first
      FunctionEnd = last
      IsFragment = false
      PersonalityRoutine = None
      Handlers =
        [| { BlockStart = first; BlockEnd = last; Handler = handler } |] }

  /// Checks if the import whose stub is at 0x40 never returns, as the given
  /// code at 0x0 and the given data at 0x80 tell. A frame of its own ends right
  /// past the first call, at 0x5, and another holds the rest of the code.
  let isNonReturning isa handler pointers (code: string list) data =
    let code = String.concat "" code |> ByteArray.ofHexString
    let bytes = Array.zeroCreate<byte> 0x100
    code.CopyTo(bytes, 0)
    (ByteArray.ofHexString data).CopyTo(bytes, 0x80)
    let regionOf (start: int) length =
      { Start = uint64 start; Bytes = ReadOnlyMemory(bytes, start, length) }
    let caller =
      { Handle = BinHandle.LoadRawImage(bytes, ISA(isa: string))
        Code = [| regionOf 0 code.Length |]
        Data = [| regionOf 0x80 0x80 |]
        Frames =
          [| frameOf (0x0UL, 0x4UL) None
             frameOf (0x10UL, uint64 code.Length - 1UL) handler |]
        GOTBase = Some 0xf0UL
        Pointers = pointers }
    (find caller (readOnlyDict [ 0x40UL, "f" ])).Contains "f"

  let firstCall =
    [ "e83b000000" (* call f *)
      String.replicate 11 "cc" ]

  let check expected isa handler pointers code data =
    let actual = isNonReturning isa handler pointers (firstCall @ code) data
    Assert.AreEqual<bool>(expected, actual)

  /// Checks that an import that ends a frame never returns if a jump leads to
  /// what lies past another call of it, even past padding.
  [<TestMethod>]
  member _.``Jumps lead to the code past a call that never returns``() =
    let code =
      [ "85ff" (* 0x10: test edi, edi *)
        "7407" (* je 0x1b *)
        "e827000000" (* call f *)
        "6690" (* nop *)
        "c3" ] (* 0x1b: ret *)
    check true "x64" None [] code ""
    check true "x64" None [] [ "85ff"; "7407"; code[2]; "6690"; "90c3" ] ""

  /// Checks that an import returns if only a return of it leads to the code
  /// past one of its calls, though another call ends a frame, where a compiler
  /// takes the code past the call for unreachable.
  [<TestMethod>]
  member _.``Code that only a return leads to tells of a return``() =
    let code =
      [ "e82b000000" (* 0x10: call f *)
        "c3" ] (* ret *)
    check false "x64" None [] code ""

  /// Checks that code past a call is a handler, or jumps to one, as clang
  /// leaves such a jump past a call that never returns.
  [<TestMethod>]
  member _.``Handlers may follow a call that never returns``() =
    let call = "e82b000000" (* 0x10: call f *)
    check true "x64" (Some 0x15UL) [] [ call; "c3" ] ""
    let code =
      [ call
        "eb01" (* jmp 0x18 *)
        "cc" (* int3 *)
        "c3" ] (* 0x18: ret *)
    check true "x64" (Some 0x18UL) [] code ""
    check false "x64" (Some 0x17UL) [] code ""

  /// Checks that a jump table leads to the code past a call, as the code names
  /// the table, whose entries are offsets from it.
  [<TestMethod>]
  member _.``Cases may follow a call that never returns``() =
    let code =
      [ "488d1569000000" (* 0x10: lea rdx, [rip + 0x69] *)
        "e824000000" (* call f *)
        "c3" ] (* 0x1c: ret *)
    check true "x64" None [] code "9bffffff9cffffff00000000"
    check false "x64" None [] code "9bffffff00000080"
    check false "x64" None [] (String.replicate 7 "90" :: code.Tail) "9cffffff"

  /// Checks that a table of offsets from the GOT leads to the code past a call
  /// in x86 code, and that a pointer does in any.
  [<TestMethod>]
  member _.``Pointers may lead to the code past a call``() =
    let code =
      [ "e82b000000" (* 0x10: call f *)
        "c3" ] (* 0x15: ret *)
    check true "x86" None [] code "25ffffff"
    check false "x86" None [] code "24ffffff"
    check true "x86" None [ 0x15UL ] code ""
    check true "x64" None [ 0x15UL ] code ""
