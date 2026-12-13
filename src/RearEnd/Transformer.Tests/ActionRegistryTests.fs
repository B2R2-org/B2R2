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

namespace B2R2.RearEnd.Transformer.Tests

open System
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2.RearEnd.Transformer

[<TestClass>]
type ActionRegistryTests() =
  (* The actions were once found by reflecting on the assembly, which Native
     AOT cannot do, so the list that replaced it must not miss any of them. *)
  [<TestMethod>]
  member _.``Every public action of the assembly comes built in``() =
    let isAction (typ: Type) =
      typ.IsPublic && not typ.IsAbstract && typeof<IAction>.IsAssignableFrom typ
    let expected =
      typeof<IAction>.Assembly.GetExportedTypes()
      |> Array.filter isAction
      |> Array.map (fun typ -> typ.FullName)
      |> Array.sort
    let registered =
      ActionRegistry.create (BuiltinActions.all ()) None
      |> ActionRegistry.getAll
      |> List.map (fun registered -> registered.Action.GetType().FullName)
      |> Array.ofList
      |> Array.sort
    CollectionAssert.AreEqual(expected, registered)

  [<TestMethod>]
  member _.``Loading a plugin where plugins are off says why``() =
    AppContext.SetSwitch(PluginSupport.SwitchName, false)
    try
      let load () =
        ActionRegistry.create (BuiltinActions.all ()) (Some "plugin.dll")
        |> ignore
      let error = Assert.ThrowsExactly<InvalidOperationException>(load)
      Assert.AreEqual(PluginSupport.UnsupportedMessage, error.Message)
    finally
      AppContext.SetSwitch(PluginSupport.SwitchName, true)
