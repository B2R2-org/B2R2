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

/// Provides the context information of the tokens of a binary that an arbiter
/// holds, from its instructions and its functions.
[<RequireQualifiedAccess>]
module B2R2.RearEnd.BinExplore.GUI.TokenContextProvider

open B2R2.BinIR
open B2R2.FrontEnd.BinFile
open B2R2.RearEnd.BinExplore

/// Makes the provider of the binary of the given identity.
let create (arbiter: Arbiter<_, _>) (binaryID: BinaryID) =
  { new ITokenContextProvider with
      member _.GetInstructionInfo addr =
        match arbiter.GetBinaryBrew(binaryID) with
        | Ok brew ->
          let liftingUnit = brew.BinHandle.NewLiftingUnit()
          let ins = liftingUnit.ParseInstruction addr
          let stmts = liftingUnit.LiftInstruction ins
          let facts = LowUIR.StaticValueFacts.ofStmts ins.Address stmts
          let reads = facts.MemReadAddrs |> Array.map (fun a -> $"{a:X}")
          let writes = facts.MemWriteAddrs |> Array.map (fun a -> $"{a:X}")
          let defs =
            facts.RegConstDefs
            |> Array.map (fun (r, v) ->
              let getRegName =
                brew.BinHandle.RegisterFactory.GetRegisterName r
              getRegName, $"{v.ToValueString():X}")
          {| Stmts = stmts |> Array.map PrettyPrinter.ToString
             ReadAddrs = reads
             WriteAddrs = writes
             ConstDefs = defs
             PCTargets = facts.PCDefs |}
        | Error _ ->
          {| Stmts = [||]
             ReadAddrs = [||]
             WriteAddrs = [||]
             ConstDefs = [||]
             PCTargets = [||] |}

      member _.GetCallers funcAddr =
        match arbiter.GetBinaryBrew(binaryID) with
        | Ok brew -> brew.Functions[funcAddr].Callers |> Seq.toArray
        | Error _ -> [||]

      member _.IsAddressInFunction(fnAddr, queryAddr) =
        match arbiter.GetBinaryBrew(binaryID) with
        | Ok brew ->
          brew.Functions[fnAddr].CFG.Vertices
          |> Array.exists (fun v ->
            not v.VData.Internals.IsAbstract &&
            v.VData.Internals.Range.IsIncluding queryAddr)
        | Error _ ->
          false

      member _.TryGetSectionName addr =
        match arbiter.GetBinaryBrew(binaryID) with
        | Ok brew ->
          BinFileOps.tryFindSectionNameByAddr brew.BinHandle.File addr
          |> Result.toOption
        | Error _ ->
          None }
