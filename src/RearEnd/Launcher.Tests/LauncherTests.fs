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

namespace B2R2.RearEnd.Launcher.Tests

open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2.RearEnd

[<TestClass>]
type LauncherTests() =

  /// An app name the launcher does not know is most likely a typo, yet it used
  /// to end in NotImplementedException and a stack trace.
  [<TestMethod>]
  member _.``An unknown app name fails without raising``() =
    Assert.AreEqual<int>(1, Launcher.handleCommands "assemble" [||])

  /// Transformer tells users to run it as `b2r2 transformer`, so the launcher
  /// has to know that name.
  [<TestMethod>]
  member _.``The transformer app is reachable by name``() =
    let exitCode = Launcher.handleCommands "transformer" [| "--help" |]
    Assert.AreEqual<int>(0, exitCode)
