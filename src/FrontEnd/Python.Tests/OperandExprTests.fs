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

namespace B2R2.FrontEnd.Python.Tests

open System
open System.IO
open System.IO.Compression
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd.BinFile
open B2R2.FrontEnd.BinFile.Python
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.Python
open B2R2.FrontEnd.Tests

/// Files to try instructions in. An argument indexes a table the code object
/// carries, so the constants of each are a cycle of every kind dis writes
/// differently: integers of both signs and of every width, floating-point
/// numbers in both encodings, and objects that are neither.
module private PythonFiles =
  let binaryFloat (v: float) =
    Array.append [| 0x67uy |] (BitConverter.GetBytes v)

  let binaryComplex (re: float) (im: float) =
    Array.concat
      [ [| 0x79uy |]; BitConverter.GetBytes re; BitConverter.GetBytes im ]

  let constants =
    [| ByteArray.ofHexString "692a000000"
       ByteArray.ofHexString "69f9ffffff"
       binaryFloat 1.5
       binaryFloat Double.PositiveInfinity
       binaryFloat Double.NaN
       (* 2 ** 64, in 15-bit digits, too wide for an integer leaf. *)
       ByteArray.ofHexString "6c0500000000000000000000001000"
       (* -(2 ** 40), which fits one. *)
       ByteArray.ofHexString "6cfdffffff000000000004"
       ByteArray.ofHexString "7a026869"
       ByteArray.ofHexString "54"
       ByteArray.ofHexString "4e"
       ByteArray.ofHexString "290269010000007a0161"
       binaryComplex 1.0 2.0
       binaryFloat 0.1
       ByteArray.ofHexString "6603322e35"
       ByteArray.ofHexString "6603696e66" |]

  let codeObject code =
    let consts =
      Array.init Builder.tableWidth (fun i -> constants[i % constants.Length])
    { Builder.codeOf code with Consts = consts }

  /// A file holding the given code, its bytes, and where the code starts.
  let build version code =
    let magic = Builder.magicOf version
    let pyc = Builder.build version magic (codeObject code)
    let file = PythonBinFile("", pyc)
    match file.CodeObj with
    | PyCode co -> file, pyc, fst co.Code
    | _ -> file, pyc, 0UL

  /// The instruction at the given address of a file, if there is one.
  let tryParse (file: PythonBinFile) (pyc: byte[]) (addr: Addr) =
    let parser = Parser(file, BinReader.Init Endian.Little)
    let span = ReadOnlySpan(pyc, int addr, pyc.Length - int addr)
    try Some((parser :> IInstructionParsable).Parse(span, addr))
    with :? ParsingFailureException -> None

/// Every opcode byte of every version, under arguments that reach the
/// constants above, flag bits, comparisons and the notes dis writes for an
/// argument that indexes no table.
module private OperandProbes =
  let versions = [ for v in 300 .. 315 -> enum<PythonVersion> v ]

  let args = [ 0; 1; 2; 3; 4; 5; 6; 7; 8; 0x10; 0x11; 0x13; 0x28; 0x55; 0xff ]

  /// Room after each probe for the inline caches an instruction spans.
  let filler = Array.zeroCreate<byte> 32

  let probe version b arg =
    let head =
      if Tables.isWordcode version then [| byte b; byte arg |]
      else [| byte b; byte arg; 0uy |]
    Array.append head filler

  /// The instructions of one version, each parsed where its probe starts.
  let instructionsOf version =
    let probes = [ for b in 0 .. 255 do for arg in args do probe version b arg ]
    let file, pyc, start = PythonFiles.build version (Array.concat probes)
    let offsets = probes |> List.scan (fun off p -> off + p.Length) 0
    offsets
    |> List.take probes.Length
    |> List.choose (fun off ->
      PythonFiles.tryParse file pyc (start + uint64 off))

  let private zipPath =
    Path.Combine(AppContext.BaseDirectory, "Python", "python_basic.zip")

  let sampleBytes () =
    use archive = ZipFile.Open(zipPath, ZipArchiveMode.Read)
    use stream = archive.GetEntry("python_basic.pyc").Open()
    use ms = new MemoryStream()
    stream.CopyTo ms
    ms.ToArray()

  let rec sweep file pyc (last: Addr) (addr: Addr) acc =
    if addr > last then
      List.rev acc
    else
      match PythonFiles.tryParse file pyc addr with
      | Some ins -> sweep file pyc last (addr + uint64 ins.Length) (ins :: acc)
      | None -> sweep file pyc last (addr + 1UL) acc

  /// The instructions of every code object of a file a compiler wrote.
  let sample () =
    let pyc = sampleBytes ()
    let file = PythonBinFile("", pyc)
    [ for (range, _) in file.Consts do
        yield! sweep file pyc range.Max range.Min [] ]

[<TestClass>]
type OperandExprTests() =
  /// The byte that spells the opcode in the version.
  let byteOf version opcode =
    [ 0 .. 255 ] |> List.find (fun b -> Tables.decode version b = opcode)

  let exprsOf version opcode arg =
    let head = [| byte (byteOf version opcode); byte arg |]
    let file, pyc, start =
      PythonFiles.build version (Array.append head OperandProbes.filler)
    let ins = PythonFiles.tryParse file pyc start |> Option.get
    (ins :?> IOperandExpressible).OperandExprs()

  let test version opcode arg (expected: OperandExpr[]) =
    CollectionAssert.AreEqual(expected, exprsOf version opcode arg)

  let test312 opcode arg expected =
    test PythonVersion.Python312 opcode arg expected

  let imm v = OperandExpr.Imm v

  let resolve arg entry =
    OperandExpr.Op(OperatorKind.Custom "resolve", [| imm arg; entry |])

  /// Reads the inf and nan Python spells an infinity and a NaN as, and
  /// anything else the default way.
  let valueMatches leaf (text: string) =
    match text with
    | "inf" -> leaf = OperandExpr.FImm Double.PositiveInfinity
    | "-inf" -> leaf = OperandExpr.FImm Double.NegativeInfinity
    | "nan" -> OperandExprAgreement.defaultValueMatches leaf "NaN"
    | _ -> OperandExprAgreement.defaultValueMatches leaf text

  let hasOperands (ins: IInstruction) =
    (ins :?> IOperandExpressible).OperandExprs().Length > 0

  let check instructions =
    let wordSize = WordSize.Bit32
    let compared = List.filter hasOperands instructions
    let failures =
      compared
      |> List.choose (OperandExprAgreement.disagreement valueMatches wordSize)
      |> List.distinct
    List.length compared, List.truncate 30 failures

  [<TestMethod>]
  member _.``Integer constants``() =
    test312 Opcode.LOAD_CONST 0 [| resolve 0UL (imm 42UL) |]
    test312 Opcode.LOAD_CONST 1 [| resolve 1UL (imm (0UL - 7UL)) |]
    let big = imm (0UL - (1UL <<< 40))
    test312 Opcode.LOAD_CONST 6 [| resolve 6UL big |]

  [<TestMethod>]
  member _.``Floating-point constants``() =
    let inf = OperandExpr.FImm Double.PositiveInfinity
    test312 Opcode.LOAD_CONST 2 [| resolve 2UL (OperandExpr.FImm 1.5) |]
    test312 Opcode.LOAD_CONST 3 [| resolve 3UL inf |]
    test312 Opcode.LOAD_CONST 12 [| resolve 12UL (OperandExpr.FImm 0.1) |]

  [<TestMethod>]
  member _.``An integer too wide for a leaf keeps its digits``() =
    let entry = OperandExpr.Sym "18446744073709551616"
    test312 Opcode.LOAD_CONST 5 [| resolve 5UL entry |]

  [<TestMethod>]
  member _.``Other constants by their text``() =
    let tuple = OperandExpr.Sym "(1, 'a')"
    test312 Opcode.LOAD_CONST 7 [| resolve 7UL (OperandExpr.Sym "'hi'") |]
    test312 Opcode.LOAD_CONST 9 [| resolve 9UL (OperandExpr.Sym "None") |]
    test312 Opcode.LOAD_CONST 10 [| resolve 10UL tuple |]

  [<TestMethod>]
  member _.``A name``() =
    test312 Opcode.LOAD_NAME 3 [| resolve 3UL (OperandExpr.Sym "n3") |]
    test312 Opcode.LOAD_FAST 2 [| resolve 2UL (OperandExpr.Sym "v2") |]

  [<TestMethod>]
  member _.``A name with its flag``() =
    let before = OperandExpr.Sym "NULL + n0"
    let after = OperandExpr.Sym "n0 + NULL"
    test312 Opcode.LOAD_GLOBAL 1 [| resolve 1UL before |]
    test PythonVersion.Python313 Opcode.LOAD_GLOBAL 1 [| resolve 1UL after |]

  [<TestMethod>]
  member _.``A pair of locals``() =
    let pair = resolve 0x12UL (OperandExpr.Sym "v1, v2")
    test PythonVersion.Python313 Opcode.LOAD_FAST_LOAD_FAST 0x12 [| pair |]

  [<TestMethod>]
  member _.``What an argument means``() =
    test312 Opcode.COMPARE_OP 0x28 [| resolve 0x28UL (OperandExpr.Sym "==") |]
    test312 Opcode.BINARY_OP 0 [| resolve 0UL (OperandExpr.Sym "+") |]

  [<TestMethod>]
  member _.``An argument that speaks for itself``() =
    test312 Opcode.COPY 2 [| imm 2UL |]

  [<TestMethod>]
  member _.``No argument``() =
    test312 Opcode.POP_TOP 0 [||]

  [<TestMethod>]
  member _.``Operand trees agree with their text``() =
    [ for version in OperandProbes.versions do
        check (OperandProbes.instructionsOf version) ]
    |> OperandExprAgreement.assertAgree 14_000

  [<TestMethod>]
  member _.``Operand trees of compiled code agree with their text``() =
    [ check (OperandProbes.sample ()) ]
    |> OperandExprAgreement.assertAgree 8
