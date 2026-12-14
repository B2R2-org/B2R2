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

module B2R2.RearEnd.Launcher

open System
open System.Reflection
open B2R2

/// What `b2r2 scan` does, as the usage text puts it.
let private scanHelp = """
  This is a file format scanner that is similar to readelf or otool.
  You can read various file format information using this app. To
  learn more about the tool, type the following command:

  $ b2r2 scan --help
"""

/// What `b2r2 disasm` does, as the usage text puts it.
let private disasmHelp = """
  This is a linear-sweep disassembler similar to objdump, although
  this app is more powerful and versatile. To learn more about the
  tool, type the following command:

  $ b2r2 disasm --help
"""

/// What `b2r2 explore` does, as the usage text puts it.
let private exploreHelp = """
  This is a recursive-descent disassembler that comes with a native
  GUI. Run it with --no-gui to use its own CLI terminal instead. To
  learn more about the tool, type the following command:

  $ b2r2 explore --help
"""

/// What `b2r2 binexport` does, as the usage text puts it.
let private binexportHelp = """
  This exports the functions that B2R2 recovers from a binary, along
  with their control flow graphs and the call graph, to a BinExport
  file, which BinDiff reads. To learn more about the tool, type the
  following command:

  $ b2r2 binexport --help
"""

/// What `b2r2 repl` does, as the usage text puts it.
let private replHelp = """
  This is a REPL (Read Evaluate Print Loop) for our binary IR as well
  as binary assembly languages. To learn more about the tool type the
  following command:

  $ b2r2 repl --help
"""

/// What `b2r2 asm` does, as the usage text puts it.
let private asmHelp = """
  This is a simple cross-platform assembler. To learn more about the
  tool, type the following command:

  $ b2r2 asm --help
"""

/// What `b2r2 transformer` does, as the usage text puts it.
let private transformerHelp = """
  This is an interactive environment for binary analysis, where actions
  compose into pipelines whose results can be named and reused. To
  learn more about the tool, type the following command:

  $ b2r2 transformer --help
"""

/// Every app the launcher can invoke: the name it is asked for, the longer
/// name it also answers to, and what it does.
let private apps =
  [ "scan", Some "binscan", scanHelp
    "disasm", Some "bindisasm", disasmHelp
    "explore", Some "binexplore", exploreHelp
    "binexport", None, binexportHelp
    "repl", None, replHelp
    "asm", Some "assembler", asmHelp
    "transformer", None, transformerHelp ]

/// One entry in the list of apps, named and then described.
let private printApp (name, alias, description) =
  printcn
  <| match alias with
     | Some alias ->
       ColoredString().Append(NoColor, "- ")
                      .Append(DarkYellow, name)
                      .Append(NoColor, $" (a.k.a. {alias})")
     | None ->
       ColoredString().Append(NoColor, "- ")
                      .Append(DarkYellow, name)
  printsn description

let showUsage () =
  printsn
  <| $"""
          _..-..._
      .;'          ';.
     ;' *      *     ';           888888b.           8888888b.
 .. ,,                ,, ..       888  "88b          888   "88b
;MMcl                  l:'':      888  .88P  .oPYo.  888    888 .oPYo.
MMMc.dooooooooooooooood.:  |      8888888K.      `8  888   d88P     `8
:MMcdMMMMMMMMMMMMMMMMMMd:  ;      888  "Y88b    oP'  8888888P"     oP'
 .\c.WMMMMMWWMMMMMMWMMW. :/       888    888 .oP'    888 T88b   .oP'
     'XMMMMX XMMMMX XM/           888   d88P 8'      888  T88b  8'
       cKMMMMMMMMMMKc             8888888P"  8ooooo  888   T88b 8ooooo
         `~co@@ocd'

B2R2 is the next-generation binary analysis framework that runs purely
on .NET. This is the B2R2 launcher, which is a .NET CLI tool that can
invoke various tools provided by our framework. To know more about
B2R2, please visit our official website: https://b2r2.org/."""
  printcn
  <| ColoredString().Append(NoColor, Environment.NewLine + "Usage: ")
                    .Append(DarkCyan, "b2r2")
                    .Append(DarkYellow, " [app name]")
  printsn """
[Available Apps]
"""
  apps |> List.iter printApp

let printMyVersion () = printsn <| "v" + (Meta.getVersion ())

/// Reports that no app goes by the given name, and lists the ones that do.
let private reportUnknownApp name =
  let names = apps |> List.map (fun (app, _, _) -> app) |> String.concat ", "
  eprintsn $"Unknown app '{name}'; try one of {names}."
  1

let handleCommands (cmd: string) (rest: string[]) =
  match cmd.ToLowerInvariant() with
  | "help" | "--help" | "-h" -> showUsage (); 0
  | "version" | "--version" | "-v" -> printMyVersion (); 0
  | "binscan" | "scan" -> BinScan.Program.main rest
  | "bindisasm" | "disasm" -> BinDisasm.Program.main rest
  | "binexplore" | "explore" -> BinExplore.Program.main rest
  | "binexport" -> BinExport.Program.main rest
  | "repl" -> Repl.Program.main rest
  | "assembler" | "asm" -> Assembler.Program.main rest
  | "transformer" -> Transformer.Program.main rest
  | _ -> reportUnknownApp cmd

[<EntryPoint>]
let main argv =
  if argv.Length = 0 then showUsage (); 1 else handleCommands argv[0] argv[1..]
