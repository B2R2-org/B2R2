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

open B2R2
open B2R2.RearEnd.BinExplore

type Load() =
  let [<Literal>] CmdName = "load"

  let [<Literal>] Desc = "Load the given binary to the current workspace"

  (* A slice named after the path picks one of a universal binary, by its
     architecture name or by its index. A name may hold spaces, as in
     "arm64 (subtype 12)" does, so the rest of the line is taken whole. *)
  let resolve (arbiter: Arbiter<_, _>) file spec =
    match spec with
    | [] -> arbiter.ResolveTarget file
    | words -> BinaryTarget.choose file (String.concat " " words)

  interface ICmd with

    member _.CmdName = CmdName

    member _.CmdAlias = [ "open" ]

    member _.CmdDescr = Desc

    member _.CmdHelp =
      ColoredString()
        .Append(NoColor, "Usage: ")
        .Append(DarkCyan, $"{CmdName}")
        .Append(NoColor, " <path> [slice]\n\n")
        .Append(NoColor, $"{Desc}.\n\n")
        .Append(NoColor, "A universal (FAT) binary of several slices needs ")
        .Append(NoColor, "one named, by its architecture (e.g., arm64e) or ")
        .Append(NoColor, "by its index.")

    member _.SubCommands = []

    member _.CallBack(arbiter, args) =
      match args with
      | file :: spec ->
        let target = resolve arbiter file spec |> BinaryTarget.toResult
        match Result.bind arbiter.AddBinary target with
        | Ok() -> [||] |> Array.map OutputNormal
        | Error e -> ICmd.buildErrorOutput e
      | [] ->
        ICmd.buildErrorOutput "File must be given."
