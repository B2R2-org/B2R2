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

namespace B2R2.RearEnd.BinExplore.Commands

open System
open B2R2
open B2R2.RearEnd.ROP
open B2R2.RearEnd.BinExplore

type GadgetSearch() =
  let [<Literal>] CmdName = "gadgetlist"

  let [<Literal>] Desc = "Search for the list of ROP gadgets."

  interface ICmd with

    member _.CmdName = CmdName

    member _.CmdAlias = [ "gl" ]

    member _.CmdDescr = Desc

    member _.CmdHelp =
      ColoredString()
        .Append(NoColor, "Usage: ")
        .Append(DarkCyan, $"{CmdName}\n\n")
        .Append(NoColor, $"{Desc}")

    member _.SubCommands = []

    member _.CallBack(arbiter, _args) =
      match arbiter.GetBinaryBrew() with
      | Ok brew ->
        let hdl = brew.BinHandle
        let liftingUnit = hdl.NewLiftingUnit()
        [| Galileo.findGadgets hdl |> GadgetMap.toString liftingUnit |]
        |> Array.map OutputNormal
      | Error e ->
        [| OutputNormal $"[*] {e}" |]

type ROP() =
  let [<Literal>] CmdName = "rop"

  let [<Literal>] Desc = "Compile a ROP chain."

  (* Numbers are read in hex, as other commands read addresses. *)
  let tryParseNum (s: string) =
    try Convert.ToUInt32(s, 16) |> ROPExpr.ofUInt32 |> Some
    with _ -> None

  member private _.ShowResult hdl = function
    | Some payload -> [| ROPPayload.toString hdl 0u payload |]
    | None -> [| "Cannot find gadgets." |]

  member private this.HandleNumCmd(rop, cmd, nums) =
    match cmd, nums with
    | "func", target :: args ->
      ROPHandle.funCall rop target (Array.ofList args)
      |> this.ShowResult rop.LiftingUnit
    | "write", target :: vals ->
      ROPHandle.write32s rop target (Array.ofList vals)
      |> this.ShowResult rop.LiftingUnit
    | "pivot", [ esp ] ->
      ROPHandle.stackPivot rop esp
      |> this.ShowResult rop.LiftingUnit
    | _ ->
      [| "[*] Unknown ROP cmd." |]

  member private this.HandleSubCmd(rop, args) =
    match args with
    | "exec" :: _ ->
      ROPHandle.execShell rop
      |> this.ShowResult rop.LiftingUnit
    | cmd :: args ->
      let nums = List.map tryParseNum args
      match List.tryFindIndex Option.isNone nums with
      | Some i -> [| $"[*] Invalid number: {args[i]}" |]
      | None -> this.HandleNumCmd(rop, cmd, List.choose id nums)
    | [] ->
      [| "[*] Unknown ROP cmd." |]

  interface ICmd with

    member _.CmdName = CmdName

    member _.CmdAlias = []

    member _.CmdDescr = Desc

    member _.CmdHelp =
      let extra =
        "- exec: a ROP payload for invoking a shell (execve)\n\
         - func: a ROP payload for calling a function at a specific target.\n\
         - write: a ROP payload for writing a value to a target memory.\n\
         - pivot: a ROP payload for stack pivoting.\n\n\
         Addresses and values are in hex."
      ColoredString()
        .Append(NoColor, "Usage: ")
        .Append(DarkCyan, $"{CmdName}")
        .Append(NoColor, " <cmd> [options]\n\n")
        .Append(NoColor, $"{Desc}\n\n{extra}")

    member _.SubCommands = []

    member this.CallBack(arbiter, args) =
      match arbiter.GetBinaryBrew() with
      | Ok brew ->
        let hdl = brew.BinHandle
        match hdl.ISA with
        | X86 ->
          let rop = ROPHandle.init hdl 0UL
          this.HandleSubCmd(rop, args)
          |> Array.map OutputNormal
        | isa ->
          [| $"[*] We currently do not support {isa}" |]
          |> Array.map OutputNormal
      | Error e ->
        [| OutputNormal $"[*] {e}" |]
