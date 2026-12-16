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
open System.Collections.Generic
open System.Globalization
open B2R2
open B2R2.MiddleEnd
open B2R2.RearEnd.BinExplore

type XRef() =
  let [<Literal>] CmdName = "xref"

  let [<Literal>] Desc = "Show cross references to or from an address."

  let tryParseAddress (value: string) =
    let digits =
      if value.StartsWith("0x", StringComparison.OrdinalIgnoreCase) then
        value[2..]
      else
        value
    let style = NumberStyles.HexNumber
    match UInt64.TryParse(digits, style, CultureInfo.InvariantCulture) with
    | true, addr -> Some addr
    | _ -> None

  let nameOf (brew: BinaryBrew<_, _>) addr =
    try Some brew.Functions[addr].Name
    with :? KeyNotFoundException -> None

  let labelOf brew xref =
    match nameOf brew xref.FunctionEntry with
    | Some name when xref.Source = xref.FunctionEntry -> name
    | Some name -> $"{name}+0x{xref.Source - xref.FunctionEntry:X}"
    | None -> "(unknown)"

  let describe (brew: BinaryBrew<_, _>) xref =
    let wordSize = brew.BinHandle.ISA.WordSize
    let source = Addr.toString wordSize xref.Source
    let target = Addr.toString wordSize xref.Target
    let kind = xref.Kind.ToString()
    $"{source} {labelOf brew xref}: {kind} {target}"

  /// Lists the cross references in the given direction of the given address,
  /// once all of them have been collected.
  let show (arbiter: Arbiter<_, _>) direction addrArg =
    match tryParseAddress addrArg with
    | None ->
      [| $"Invalid address: {addrArg}" |]
    | Some addr ->
      match arbiter.GetBinaryBrew(), arbiter.GetCrossReferences() with
      | Ok brew, Ok job ->
        let xrefs = job.All.Result
        let found =
          if direction = "from" then xrefs.From(addr) else xrefs.To(addr)
        if Array.isEmpty found then [| "No cross references found." |]
        else found |> Array.map (describe brew)
      | Error e, _
      | _, Error e ->
        [| e |]

  interface ICmd with

    member _.CmdName = CmdName

    member _.CmdAlias = []

    member _.CmdDescr = Desc

    member _.CmdHelp =
      let extra =
        "Available subcommands:\n\
         - to <address in hex>: what refers to the address\n\
         - from <address in hex>: what the instruction there refers to"
      ColoredString()
        .Append(NoColor, "Usage: ")
        .Append(DarkCyan, $"{CmdName}")
        .Append(NoColor, " <subcommand> <address>\n\n")
        .Append(NoColor, $"{Desc}\n\n{extra}")

    member _.SubCommands = [ "to"; "from" ]

    member this.CallBack(arbiter, args) =
      match args with
      | "to" :: addr :: _ ->
        show arbiter "to" addr |> Array.map OutputNormal
      | "from" :: addr :: _ ->
        show arbiter "from" addr |> Array.map OutputNormal
      | _ ->
        [| (this :> ICmd).CmdHelp |]
        |> Array.map OutputColored
