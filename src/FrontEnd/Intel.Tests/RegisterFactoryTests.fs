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

namespace B2R2.FrontEnd.Intel.Tests

open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.BinIR
open B2R2.BinIR.LowUIR
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.Intel

[<TestClass>]
type RegisterFactoryTests() =
  let regFactory =
    RegisterFactory(ISA(Architecture.Intel, WordSize.Bit64))
    :> IRegisterFactory

  let regVar (reg: Register): Expr =
    Register.toRegID reg |> regFactory.GetRegVar

  let regType (reg: Register) = Register.toRegID reg |> regFactory.GetRegType

  let tryRegVar (factory: IRegisterFactory) reg =
    try Some(Register.toRegID reg |> factory.GetRegVar) with _ -> None

  let regs (first: Register) count =
    [| for n in 0 .. count - 1 ->
         LanguagePrimitives.EnumOfValue(int first + n) |]

  let compositeRegs =
    [| yield! regs Register.ST0 8
       yield! regs Register.XMM0 16
       yield! regs Register.YMM0 16
       yield! regs Register.ZMM0 16
       yield! regs Register.XMM16 16
       yield! regs Register.YMM16 16
       yield! regs Register.ZMM16 16
       yield! regs Register.BND0 4 |]

  [<TestMethod>]
  member _.``Composite registers have their full width``() =
    for reg in compositeRegs do
      Assert.AreEqual<RegType>(regType reg, Expr.typeOf (regVar reg))

  [<TestMethod>]
  member _.``Every register variable has a matching register type``() =
    for wordSize in [| WordSize.Bit32; WordSize.Bit64 |] do
      let isa = ISA(Architecture.Intel, wordSize)
      let factory = RegisterFactory isa :> IRegisterFactory
      for reg in System.Enum.GetValues<Register>() do
        match tryRegVar factory reg with
        | Some v ->
          let rt = Register.toRegID reg |> factory.GetRegType
          Assert.AreEqual<RegType>(Expr.typeOf v, rt)
        | None ->
          ()

  [<TestMethod>]
  member _.``Composite registers concatenate their chunks in order``() =
    Assert.AreEqual<string>("(ZMM0B ++ ZMM0A)",
                            regVar Register.XMM0 |> PrettyPrinter.ToString)
    Assert.AreEqual<string>("((ZMM1D ++ ZMM1C) ++ (ZMM1B ++ ZMM1A))",
                            regVar Register.YMM1 |> PrettyPrinter.ToString)
    Assert.AreEqual<string>("(BND2B ++ BND2A)",
                            regVar Register.BND2 |> PrettyPrinter.ToString)

  [<TestMethod>]
  member _.``Composite registers are reachable by their name``() =
    for reg in compositeRegs do
      let byName: Expr = Register.toString reg |> regFactory.GetRegVar
      Assert.AreEqual<string>(regVar reg |> PrettyPrinter.ToString,
                              byName |> PrettyPrinter.ToString)

  (* The REPL and the concrete evaluator set up a state from the list of all
     register variables, so a register missing from it starts out undefined
     there, and a change to it never shows up. *)
  [<TestMethod>]
  member _.``All register variables cover every 64-bit register``() =
    let all =
      regFactory.GetAllRegVars()
      |> Array.map regFactory.GetRegisterID
      |> Set.ofArray
    let byName reg =
      try Some(Register.toString reg |> regFactory.GetRegVar) with _ -> None
    let ownsVar reg =
      match Option.orElse (byName reg) (tryRegVar regFactory reg) with
      | Some(Var(RegisterID = id)) -> id = Register.toRegID reg
      | _ -> false
    let missing =
      System.Enum.GetValues<Register>()
      |> Array.filter (fun reg ->
        ownsVar reg && not (all.Contains(Register.toRegID reg)))
      |> Array.map Register.toString
    Assert.AreEqual<string>("", String.concat " " missing)

  (* XGETBV reads XCR0 in every mode. *)
  [<TestMethod>]
  member _.``All 32-bit register variables include XCR0``() =
    let isa = ISA(Architecture.Intel, WordSize.Bit32)
    let factory = RegisterFactory isa :> IRegisterFactory
    let xcr0: Expr = factory.GetRegVar "XCR0"
    CollectionAssert.Contains(factory.GetAllRegVars(), xcr0)
