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

namespace B2R2.MiddleEnd.DataFlow.Tests

open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.BinIR.LowUIR
open B2R2.FrontEnd.Intel
open B2R2.MiddleEnd.DataFlow

[<TestClass>]
type VarPointTests() =

  let eax = AST.var 32<rt> (Register.toRegID Register.EAX) "EAX"

  let readKinds e =
    let kinds = ResizeArray()
    VarKind.iterUses kinds.Add (fun _ _ -> None) e
    kinds

  (* The data flow keeps the kind of every variable that a statement reads or
     defines, so naming one register or temporary has to hand back the one
     kind rather than a new one each time. *)
  [<TestMethod>]
  member _.``Register kinds are shared``() =
    Assert.AreSame(VarKind.ofIRExpr eax, VarKind.ofIRExpr eax)

  [<TestMethod>]
  member _.``Temporary kinds are shared``() =
    let t = AST.tmpvar 32<rt> 3
    Assert.AreSame(VarKind.ofIRExpr t, VarKind.ofIRExpr t)

  [<TestMethod>]
  member _.``Reads share the kinds of definitions``() =
    let t = AST.tmpvar 32<rt> 3
    let kinds = readKinds (AST.add eax t)
    Assert.AreSame(VarKind.ofIRExpr eax, kinds[0])
    Assert.AreSame(VarKind.ofIRExpr t, kinds[1])

  (* The data flow keeps a point for every definition and use in a function,
     so a point lives inside the tables that hold it rather than as an object
     of its own. *)
  [<TestMethod>]
  member _.``Points are values``() =
    Assert.AreEqual<bool>(true, typeof<VarPoint>.IsValueType)
