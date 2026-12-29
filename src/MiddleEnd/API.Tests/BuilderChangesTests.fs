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

open System.Collections.Generic
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.MiddleEnd.ControlFlowAnalysis

[<TestClass>]
type BuilderChangesTests() =
  /// Makes a builder of the function at the given entry point whose state is
  /// what the given cell holds.
  let builderOf entry (state: CFGBuilderState ref) =
    { new IFunctionBuilder with
        member _.IsExternal = false
        member _.BuilderState = state.Value
        member _.EntryPoint = entry
        member _.NextFunctionAddress
          with get() = None
           and set(_: Addr option) = ()
        member _.Callers = HashSet()
        member _.CalleeInfo = Unchecked.defaultof<CalleeInfo>
        member _.ToFunction() = Unchecked.defaultof<Function> }

  [<TestMethod>]
  member _.``BuilderChanges keeps whether a builder was finished first``() =
    (* Nothing is noted before the first round, which goes through every
       builder, and a builder that changes twice since a round keeps what
       it was when it first changed. *)
    let changes = BuilderChanges()
    let state = ref Finished
    let builder = builderOf 0x10UL state
    changes.Note builder
    let first = changes.TryTake()
    changes.Note builder
    state.Value <- InProgress
    changes.Note builder
    let second = changes.TryTake()
    let toList = Option.map Array.toList
    let expected = None, Some [ struct (0x10UL, true) ]
    let actual = toList first, toList second
    Assert.AreEqual<(struct (Addr * bool)) list option * _>(expected, actual)

  [<TestMethod>]
  member _.``BuilderChanges gives up past its limit``() =
    (* A round that most builders have changed since goes through them all,
       and the next round goes through what changed since that one. *)
    let changes = BuilderChanges()
    changes.TryTake() |> ignore
    for i in 0..4096 do changes.Note(builderOf (uint64 i) (ref Finished)) done
    let overflown = changes.TryTake()
    let next = changes.TryTake()
    let lengthOf = Option.map Array.length
    let actual = lengthOf overflown, lengthOf next
    Assert.AreEqual<int option * int option>((None, Some 0), actual)
