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

/// Provides utility functions for parsing command line options.
module B2R2.RearEnd.Utils.CmdOpts

open System
open B2R2
open B2R2.FsOptParse

/// Creates a colored intro string for B2R2.
let makeIntroString () =
  ColoredString()
    .Append(DarkCyan, "B")
    .Append(DarkYellow, "2")
    .Append(DarkCyan, "R")
    .Append(DarkYellow, "2")
    .Append(NoColor, ", the Next-Generation Reversing Platform")
    .Append(NoColor, Environment.NewLine)
    .Append(NoColor, Meta.Copyright + Environment.NewLine)

/// Writes introduction message to console.
let writeIntro () = iprintcn <| makeIntroString ()

let private createUsageForm tool usageTail =
  let tail = if String.IsNullOrEmpty usageTail then "" else " " + usageTail
  String.Format("b2r2 {0} %o{1}", tool, tail)

let private printUsageHeader () =
  ColoredString()
    .Append(NoColor, "[")
    .Append(DarkCyan, "Usage")
    .Append(NoColor, "]")
  |> printcn
  printsn ""

let private showUsage tool usageTail spec =
  let prog = Environment.GetCommandLineArgs()[0]
  printUsageHeader ()
  OptParse.PrintUsage(spec, prog, createUsageForm tool usageTail)

/// Prints out the usage message for the given tool, and exits the program.
let printUsage tool usageTail spec =
  showUsage tool usageTail spec
  exit 1

let private parseCmdOpts spec defaultOpts argv tool usageTail =
  try
    OptParse.Parse(spec, argv, defaultOpts)
  with
  | HelpRequested ->
    showUsage tool usageTail spec
    exit 0
  | SpecError msg ->
    eprintsn $"Invalid spec: {msg}"
    exit 1
  | RuntimeError msg ->
    eprintsn $"Invalid command line args given: {msg}"
    printUsage tool usageTail spec
  | e ->
    eprintsn $"Fatal error: {e.Message}"
    printUsage tool usageTail spec

/// Parses command line arguments and runs the mainFn
let parseAndRun mainFn tool usageTail spec (opts: #IVerboseOption) args =
  let rest, opts = parseCmdOpts spec opts args tool usageTail
  if opts.IsVerbose then Logging.Log.SetLogLevel Logging.LogLevel.L3 else ()
  writeIntro ()
  try
    mainFn rest opts
    0
  with e ->
    eprintsn $"{e.Message}{Environment.NewLine}"
    if opts.IsVerbose then eprintsn e.StackTrace else ()
    1

/// Checks if the rest args contain an option string. If so, exit the program.
/// Otherwise, do nothing.
let rec sanitizeRestArgs args =
  match args with
  | arg :: rest ->
    if (arg: string).StartsWith('-') then
      eprintsn $"Invalid argument ({arg}) is used"
      exit 1
    else
      sanitizeRestArgs rest
  | [] ->
    ()
