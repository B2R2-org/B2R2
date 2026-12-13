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
open B2R2
open B2R2.FrontEnd
open B2R2.MiddleEnd
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies
open B2R2.RearEnd.BinExplore

[<TestClass>]
type CLITests() =
  (* pop esi; pop ebp; ret *)
  static let code = [| 0x5euy; 0x5duy; 0xc3uy |]

  /// Returns an arbiter that has the x86 code above open.
  static let openArbiter () =
    let loader =
      { new IBrewLoadable<DummyContext, DummyContext> with
          member _.Resolve path = Resolved { Path = path; Slice = None }
          member _.LoadBrew(_, _) =
            BinaryBrew(BinHandle.LoadRawImage(code, ISA "x86")) }
    let arbiter = Arbiter(loader, None)
    match arbiter.AddBinary { Path = "code"; Slice = None } with
    | Ok() -> arbiter
    | Error e -> failwith e

  /// A command that always raises.
  static let failing =
    { new ICmd with
        member _.CmdName = "fail"
        member _.CmdAlias = []
        member _.CmdDescr = "Fails."
        member _.CmdHelp = ColoredString()
        member _.SubCommands = []
        member _.CallBack(_, _) = failwith "Broken." }

  /// Returns what the given command line prints.
  static let run cmds line =
    let arbiter = openArbiter ()
    try
      CLI.runCommandLine (CmdStore cmds) arbiter line
      |> Array.map string
      |> String.concat ""
    finally
      arbiter.Terminate()

  /// A command that raised ended the prompt loop, and the prompt answered
  /// nothing after it.
  [<TestMethod>]
  member _.``A failed command says why``() =
    StringAssert.Contains(run [ failing ] "fail", "Broken.")

  /// Numbers of a ROP chain were read in decimal, unlike addresses elsewhere,
  /// so a call to 8049000 went to 0x7ad168.
  [<TestMethod>]
  member _.``ROP numbers are read in hex``() =
    let output = run CLI.spec "rop func 8049000 1 2"
    StringAssert.Contains(output, "[ 08049000 ]")
    StringAssert.Contains(run CLI.spec "rop func 8049000 x", "Invalid number")
