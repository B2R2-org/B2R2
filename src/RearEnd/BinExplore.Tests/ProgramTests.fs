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
open B2R2.RearEnd.BinExplore.GUI.MVU

[<TestClass>]
type ProgramTests() =
  (* Adds each message to the model, except that a negative one fails. *)
  static let add msg model =
    if msg < 0 then failwith "A negative message." else model + msg, Cmd.none

  (* Runs a program that starts from zero with the given command, and returns
     the models it showed along with the number of errors it reported. *)
  static let run update (cmd: Cmd<int>) =
    let shown = ResizeArray()
    let errors = ref 0
    Program.mkProgram (fun () -> 0, cmd) update (fun _ _ -> ())
    |> Program.withSetState (fun model _ -> shown.Add model)
    |> Program.withErrorHandler (fun _ -> errors.Value <- errors.Value + 1)
    |> Program.run
    List.ofSeq shown, errors.Value

  [<TestMethod>]
  member _.``Every model is shown, starting with the first one``() =
    let shown, _ = run add (Cmd.batch [ Cmd.ofMsg 1; Cmd.ofMsg 2 ])
    Assert.AreEqual<int list>([ 0; 1; 3 ], shown)

  (* The update of 1 asks for 10, which must wait for the 2 already queued. *)
  [<TestMethod>]
  member _.``A message dispatched by a command waits for those before it``() =
    let update msg model =
      let model, _ = add msg model
      model, (if msg = 1 then Cmd.ofMsg 10 else Cmd.none)
    let shown, _ = run update (Cmd.batch [ Cmd.ofMsg 1; Cmd.ofMsg 2 ])
    Assert.AreEqual<int list>([ 0; 1; 3; 13 ], shown)

  [<TestMethod>]
  member _.``A failing update is reported and leaves the model as it was``() =
    let cmd = Cmd.batch [ Cmd.ofMsg 1; Cmd.ofMsg -1; Cmd.ofMsg 2 ]
    let shown, errors = run add cmd
    Assert.AreEqual<int list>([ 0; 1; 3 ], shown)
    Assert.AreEqual(1, errors)

  [<TestMethod>]
  member _.``A failing command is reported and the others still run``() =
    let fail: Cmd<int> = List.singleton (fun _ -> failwith "A failing command.")
    let shown, errors = run add (Cmd.batch [ fail; Cmd.ofMsg 1 ])
    Assert.AreEqual<int list>([ 0; 1 ], shown)
    Assert.AreEqual(1, errors)
