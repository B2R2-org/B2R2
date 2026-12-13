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

open System
open System.Threading
open Avalonia
open Avalonia.Headless
open Avalonia.Themes.Fluent
open Microsoft.VisualStudio.TestTools.UnitTesting

/// Represents the application that GUI tests run controls in. It draws
/// nothing, and its input comes from the tests.
type HeadlessApp() =
  inherit Application()

  /// Builds the application, which the headless session looks up by this name.
  static member BuildAvaloniaApp() =
    AppBuilder.Configure<HeadlessApp>()
      .UseHeadless(AvaloniaHeadlessPlatformOptions())

  override this.Initialize() = this.Styles.Add(FluentTheme())

/// Holds the one headless session of a test run, as Avalonia sets its platform
/// up once per process.
and [<TestClass>] Headless() =
  static let session =
    lazy HeadlessUnitTestSession.StartNew(typeof<HeadlessApp>)

  /// Runs the given function on the UI thread of the session.
  static member Run(f: unit -> 'T) =
    let dispatched = session.Value.Dispatch(Func<'T> f, CancellationToken.None)
    dispatched.GetAwaiter().GetResult()

  [<AssemblyCleanup>]
  static member Cleanup() =
    if session.IsValueCreated then session.Value.Dispose() else ()
