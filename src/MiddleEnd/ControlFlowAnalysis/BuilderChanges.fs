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


namespace B2R2.MiddleEnd.ControlFlowAnalysis

open System.Collections.Generic
open B2R2

/// Represents what has changed among the function builders since a round of
/// the recovery, which runs once every builder is done, last went through
/// them, so that the next round may go through only what has changed: the
/// builders that have left their states since, each with whether it was
/// finished, and whether anything has changed that no builder state tells,
/// such as a guess that has been given up. Before the first round, and once
/// more builders have changed than a round gains from going through alone,
/// it notes nothing, and the next round goes through every builder.
type internal BuilderChanges() =
  /// Whether each builder that has left its state since the last round was
  /// finished then, by its entry point.
  let changes = Dictionary<Addr, bool>()

  /// Whether the changes hold all that has changed since the last round.
  let mutable isComplete = false

  /// The most builders that the changes hold, past which a round goes through
  /// every builder.
  static let maxChanges = 4096

  /// Notes that the builder at the given address changes, with whether it was
  /// finished, unless it has changed since the last round.
  let note addr wasFinished =
    if not isComplete then
      ()
    elif changes.Count < maxChanges then
      changes.TryAdd(addr, wasFinished) |> ignore
    else
      isComplete <- false
      changes.Clear()

  /// Tells whether nothing has changed since the last round, as far as the
  /// changes hold all that has.
  member _.IsEmpty with get() = isComplete && changes.Count = 0

  /// Notes that the given builder leaves its state, unless it has done so
  /// since the last round, which keeps whether it was finished then.
  member _.Note(builder: IFunctionBuilder) =
    note builder.EntryPoint (builder.BuilderState = Finished)

  /// Notes that a builder that is finished from the start, as that of an
  /// external function is, has been made at the given address.
  member _.NoteNew(addr: Addr) = note addr false

  /// Notes that something has changed that no builder state tells, so that the
  /// next round goes through every builder.
  member _.Spoil() =
    isComplete <- false
    changes.Clear()

  /// Returns the builders that have left their states since the last round,
  /// each with whether it was finished then, if they are all that has changed
  /// since, and starts over for the next round.
  member _.TryTake() =
    let taken =
      if isComplete then
        changes
        |> Seq.map (fun (KeyValue(addr, wasFinished)) ->
          struct (addr, wasFinished))
        |> Seq.toArray
        |> Some
      else
        None
    changes.Clear()
    isComplete <- true
    taken
