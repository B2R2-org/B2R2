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

open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies

[<TestClass>]
type CFGBuilderTableTests() =
  /// Makes the builder table of a raw x86-64 image of nops.
  let tableOf () =
    let isa = ISA(Architecture.Intel, WordSize.Bit64)
    let hdl = BinHandle.LoadRawImage(Array.create 0x40 0x90uy, isa)
    let strategy =
      CFGRecovery<DummyContext, DummyContext>(CFGRecoveryOptions.Default)
    CFGBuilderTable(hdl, ExceptionInfo hdl, null, strategy)

  [<TestMethod>]
  member _.``A fragment that a call proved to be a function is one``() =
    (* A call proves that a function starts at its target before the builder
       there is made, so a function that enters code there right after builds
       no fragment there, whichever comes first. *)
    let table = tableOf ()
    table.TryGetOrCreateBuilder(null, 0x0UL) |> ignore
    table.Promote 0x20UL |> ignore
    table.TryGetOrCreateFragmentBuilder(null, 0x20UL, 0x0UL) |> ignore
    Assert.AreEqual<bool>(false, table.IsFragment 0x20UL)

  [<TestMethod>]
  member _.``A proven function that fails stays a function``() =
    (* A call proves that a function starts at 0x20, so a jump there once the
       function has failed gets the failed builder rather than a fragment: the
       code there is broken, and neither function nor fragment. *)
    let table = tableOf ()
    table.TryGetOrCreateBuilder(null, 0x0UL) |> ignore
    table.Promote 0x20UL |> ignore
    let builder = table.TryGetOrCreateBuilder(null, 0x20UL) |> Option.get
    builder.Invalidate()
    let entered = table.TryGetOrCreateFragmentBuilder(null, 0x20UL, 0x0UL)
    Assert.AreEqual<bool>(false, table.IsFragment 0x20UL)
    Assert.AreSame(builder, Option.get entered)

  [<TestMethod>]
  member _.``A fragment ranges up to the next function``() =
    (* Fragments bound no function nor fragment: the fragment at 0x10 ranges up
       to the function at 0x30, past the fragment at 0x20, where it stops, as
       it goes on into that fragment there. A fragment that retires is no stop
       any longer. *)
    let table = tableOf ()
    table.TryGetOrCreateBuilder(null, 0x0UL) |> ignore
    table.TryGetOrCreateBuilder(null, 0x30UL) |> ignore
    table.TryGetOrCreateFragmentBuilder(null, 0x10UL, 0x0UL) |> ignore
    table.TryGetOrCreateFragmentBuilder(null, 0x20UL, 0x0UL) |> ignore
    let next = table[0x10UL].NextFunctionAddress
    let stops () = table.FindFragmentEntriesWithin(0x10UL, next)
    Assert.AreEqual<Addr option>(Some 0x30UL, next)
    CollectionAssert.AreEqual([| 0x20UL |], stops ())
    table.Retire 0x20UL
    CollectionAssert.AreEqual(Array.empty<Addr>, stops ())

  [<TestMethod>]
  member _.``An operand that stands for an import bounds no function``() =
    (* The operand at 0x11 lies amid the code of the function at 0x0, which
       goes on past it, up to the function at 0x30. *)
    let table = tableOf ()
    table.TryGetOrCreateBuilder(null, 0x0UL) |> ignore
    table.GetOrCreateExternalBuilder(RelocatedOperand 0x11UL, "f") |> ignore
    table.TryGetOrCreateBuilder(null, 0x30UL) |> ignore
    Assert.AreEqual(Some 0x30UL, table[0x0UL].NextFunctionAddress)

  [<TestMethod>]
  member _.``A retired fragment that a call proves a function is back``() =
    (* The fragment at 0x20 retires, as nothing goes there any longer, and a
       call that comes to light later proves that a function starts there,
       which bounds the one before it like any other. *)
    let table = tableOf ()
    table.TryGetOrCreateBuilder(null, 0x0UL) |> ignore
    table.TryGetOrCreateFragmentBuilder(null, 0x20UL, 0x0UL) |> ignore
    table.Retire 0x20UL
    Assert.AreEqual<bool>(true, table.Promote 0x20UL)
    Assert.AreEqual<bool>(false, table.IsRetired 0x20UL)
    Assert.AreEqual<Addr option>(Some 0x20UL, table[0x0UL].NextFunctionAddress)

  [<TestMethod>]
  member _.``A presumed function bounds those before it until doubted``() =
    (* The fragment at 0x20 bounds nothing until a jump shows a function
       there, and again once the function turns out none. *)
    let table = tableOf ()
    table.TryGetOrCreateBuilder(null, 0x0UL) |> ignore
    table.TryGetOrCreateFragmentBuilder(null, 0x20UL, 0x0UL) |> ignore
    table.Presume 0x20UL
    let isFragmentUnit () = table[0x20UL].Context.IsFragmentUnit
    Assert.AreEqual<bool>(true, table.IsPresumed 0x20UL)
    Assert.AreEqual<bool>(false, table.IsFragment 0x20UL)
    Assert.AreEqual<bool>(false, isFragmentUnit ())
    Assert.AreEqual(Some 0x20UL, table[0x0UL].NextFunctionAddress)
    table.Demote 0x20UL
    Assert.AreEqual<bool>(true, table.IsFragment 0x20UL)
    Assert.AreEqual<bool>(true, isFragmentUnit ())
    Assert.AreEqual<Addr option>(None, table[0x0UL].NextFunctionAddress)

  [<TestMethod>]
  member _.``Proving a presumed function promotes no fragment``() =
    (* The function builds as one already, so that its proof, unlike that of a
       fragment, leaves nothing to build again. *)
    let table = tableOf ()
    table.TryGetOrCreateBuilder(null, 0x0UL) |> ignore
    table.TryGetOrCreateFragmentBuilder(null, 0x20UL, 0x0UL) |> ignore
    table.Presume 0x20UL
    Assert.AreEqual<bool>(false, table.Promote 0x20UL)
    Assert.AreEqual<bool>(false, table.IsPresumed 0x20UL)
    Assert.AreEqual<bool>(true, table.IsProven 0x20UL)
    Assert.AreEqual<bool>(false, table[0x20UL].Context.IsPresumed)

  [<TestMethod>]
  member _.``A call builds a guess that failed anew in its own set``() =
    (* A guess at 0x20 in Thumb fails, as a pointer that names ARM code with
       its lowest bit set leads to, and a call that keeps ARM says that the
       function starts in ARM, against which the failed guess tells nothing,
       so the table makes the builder anew in ARM. A function that a call
       proved stays as it is, failed or not. *)
    let table = tableOf ()
    table.NoteEntryMode(0x20UL, ARM32Mode.Thumb)
    let guess = table.TryGetOrCreateBuilder(null, 0x20UL) |> Option.get
    guess.Invalidate()
    let replaced = table.ReplaceFailedGuess(null, 0x20UL, ARM32Mode.ARM)
    Assert.AreEqual<bool>(true, replaced)
    Assert.AreEqual<ARM32Mode>(ARM32Mode.ARM, table[0x20UL].Context.EntryMode)
    table.Promote 0x20UL |> ignore
    table[0x20UL].Invalidate()
    let again = table.ReplaceFailedGuess(null, 0x20UL, ARM32Mode.Thumb)
    Assert.AreEqual<bool>(false, again)

  [<TestMethod>]
  member _.``Functions of the C++ library that throw never return``() =
    (* std::terminate, std::__throw_out_of_range_fmt and, of libc++,
       std::__1::__throw_system_error never return, while
       std::uncaught_exception does. *)
    let hdl = BinHandle.LoadRawImage([| 0xc3uy |], ISA "x64")
    let cc = hdl.Conventions.Calling
    let actual =
      [ "_ZSt9terminatev"
        "_ZSt24__throw_out_of_range_fmtPKcz"
        "_ZNSt3__120__throw_system_errorEiPKc"
        "_ZSt18uncaught_exceptionv" ]
      |> List.map (ExternalFunctionLoader.ELF.getNoReturnStatusFromKnownFunc cc)
    let expected = [ NoRet; NoRet; NoRet; NotNoRet ]
    Assert.AreEqual<NonReturningStatus list>(expected, actual)
