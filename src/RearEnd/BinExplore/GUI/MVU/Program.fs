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

namespace B2R2.RearEnd.BinExplore.GUI.MVU

open System
open System.Collections.Generic

/// Handles the messages of a program one at a time. A message dispatched while
/// another is being handled, by a command of its update, say, waits in a queue
/// until those before it are done.
type private MessageLoop<'Model, 'Msg>(init, update, setState, onError) =
  let pending = Queue<'Msg>()
  let mutable model = Unchecked.defaultof<'Model>
  let mutable isHandling = false

  member this.Start() =
    isHandling <- true
    let initial, cmd = init ()
    model <- initial
    setState model this.Dispatch
    this.Execute cmd
    this.HandlePending()

  member this.Dispatch(msg: 'Msg) =
    pending.Enqueue msg
    if isHandling then () else this.HandlePending()

  member this.HandlePending() =
    isHandling <- true
    while pending.Count > 0 do
      this.Handle(pending.Dequeue())
    isHandling <- false

  member this.Handle(msg) =
    try
      let updated, cmd = update msg model
      setState updated this.Dispatch
      model <- updated
      this.Execute cmd
    with e ->
      onError e

  member this.Execute(cmd: Cmd<'Msg>) =
    for effect in cmd do
      try
        effect this.Dispatch
      with e ->
        onError e

/// Represents a model-view-update program. Messages update its model one at a
/// time, and each model an update produces is shown through its view.
[<RequireQualifiedAccess>]
type Program<'Model, 'Msg, 'View> =
  { /// Creates the first model, along with the commands to start with.
    Init: unit -> 'Model * Cmd<'Msg>
    /// Updates a model with a message.
    Update: 'Msg -> 'Model -> 'Model * Cmd<'Msg>
    /// Builds the view of a model.
    View: 'Model -> ('Msg -> unit) -> 'View
    /// Shows a model.
    SetState: 'Model -> ('Msg -> unit) -> unit
    /// Reports an exception that an update, a view or a command threw.
    OnError: exn -> unit }

/// Provides the functions that build and run a program.
[<RequireQualifiedAccess>]
module Program =
  /// Makes a program out of its init, update and view functions. It shows
  /// nothing until it is given a way to, and it writes errors to the standard
  /// error.
  let mkProgram init update view =
    { Program.Init = init
      Program.Update = update
      Program.View = view
      Program.SetState = fun _ _ -> ()
      Program.OnError = fun e -> Console.Error.WriteLine(e.ToString()) }

  /// Shows each model with the given function.
  let withSetState setState program =
    { program with Program.SetState = setState }

  /// Reports errors with the given function.
  let withErrorHandler onError program =
    { program with Program.OnError = onError }

  /// Runs, along with the commands that the program starts with, those that
  /// the given function makes of the first model, such as one that dispatches
  /// messages for events from outside the view of the program.
  let withSubscription subscribe (program: Program<_, _, _>) =
    let init () =
      let model, cmd = program.Init()
      model, Cmd.batch [ cmd; subscribe model ]
    { program with Program.Init = init }

  /// Shows each model in the given host, by building its view.
  let withHost (host: HostControl) (program: Program<_, _, #IView>) =
    let setState model dispatch =
      host.Update(Some(program.View model dispatch :> IView))
    withSetState setState program

  /// Runs the program: it shows the first model and then handles each message
  /// dispatched to it. Messages must be dispatched on the UI thread.
  let run (program: Program<_, _, _>) =
    let setState, onError = program.SetState, program.OnError
    MessageLoop(program.Init, program.Update, setState, onError).Start()
