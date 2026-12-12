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

/// Provides the actions that come with Transformer. They are listed here
/// rather than found by reflecting on the assembly, which a Native AOT build
/// cannot do.
[<RequireQualifiedAccess>]
module BuiltinActions =
  /// Returns a new instance of each built-in action.
  let all (): IAction list =
    [ AsmAction()
      BytesAction()
      CFGAction()
      ConcExecAction()
      RunAction()
      ReadMemoryAction()
      WriteMemoryAction()
      StepAction()
      TraceAction()
      RegsAction()
      SymbExecAction()
      SymbSearchAction()
      CountAction()
      DbscanAction()
      DetectAction()
      DiffAction()
      DisasmAction()
      DOTAction()
      EditAction()
      FilterAction()
      GrepAction()
      HexdumpAction()
      JaccardAction()
      LiftAction()
      ListAction()
      LLVMAction()
      LoadAction()
      OneAction()
      PickAction()
      PrintAction()
      RandomAction()
      SliceAction()
      SaveAction()
      StringsAction()
      WinnowingAction()
      WriteAction() ]
