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

namespace B2R2.RearEnd.Transformer

open System
open System.Diagnostics.CodeAnalysis

module internal PluginSwitch =
  [<Literal>]
  let Name = "B2R2.RearEnd.Transformer.Plugins.IsSupported"

/// Tells whether Transformer can load plugins. A Native AOT build cannot, as
/// it has no JIT to run the code of an assembly loaded at run time, so an AOT
/// publish turns the switch off, which lets the compiler leave out the code
/// that loads plugins.
[<AbstractClass; Sealed>]
type PluginSupport =
  /// Gets whether plugins can be loaded.
  [<FeatureSwitchDefinition(PluginSwitch.Name)>]
  [<FeatureGuard(typeof<RequiresUnreferencedCodeAttribute>)>]
  [<FeatureGuard(typeof<RequiresDynamicCodeAttribute>)>]
  static member IsSupported =
    match AppContext.TryGetSwitch PluginSwitch.Name with
    | true, enabled -> enabled
    | _ -> true

  /// Gets the name of the switch.
  static member SwitchName = PluginSwitch.Name

  /// Gets the message for an attempt to load a plugin where none can load.
  static member UnsupportedMessage =
    "Plugins load only when Transformer runs on the .NET runtime, "
    + "not in a Native AOT build."
