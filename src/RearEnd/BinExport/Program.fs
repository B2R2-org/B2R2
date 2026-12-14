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

module B2R2.RearEnd.BinExport.Program

open System.Diagnostics
open System.IO
open B2R2
open B2R2.FrontEnd
open B2R2.MiddleEnd
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.RearEnd.Utils

let [<Literal>] private ToolName = "binexport"

let [<Literal>] private UsageTail = "<binary file(s)>"

/// Pairs each given binary with the path of its export, which is the given
/// output for a single binary, or the path of the binary with ".BinExport"
/// appended by default.
let private pairWithOutputs (opts: BinExportOpts) files =
  match opts.Output, files with
  | _, [] -> failwith "Binary file(s) must be given."
  | Some output, [ file ] -> [ file, output ]
  | Some _, _ -> failwith "An output file (-o) takes a single binary."
  | None, files -> files |> List.map (fun file -> file, file + ".BinExport")

let private checkExistence files =
  match List.filter (File.Exists >> not) files with
  | [] -> ()
  | missing -> failwith $"""File(s) not found: {String.concat ", " missing}"""

let private reportFailure verbose (failure: CFGRecoveryFailure) =
  let e = failure.Exception
  let detail = if verbose then string e else e.Message
  eprintsn $"[!] Failed to recover {failure.EntryPoint:x}: {detail}"

let private write (output: string) export =
  let w = ProtobufWriter()
  BinExport2.write w export
  use stream = File.Create output
  w.WriteTo stream

let private exportBinary (opts: BinExportOpts) (file: string, output) =
  let sw = Stopwatch.StartNew()
  let brew = BinaryBrew(BinHandle.LoadFile(file, opts.ISA))
  brew.RecoveryFailures |> Array.iter (reportFailure opts.Verbose)
  BinExporter.build brew |> write output
  printsn $"[*] Exported {file} to {output} in {sw.Elapsed.TotalSeconds:F2}s."

let private binexport files opts =
  let pairs = pairWithOutputs opts files
  checkExistence files
  pairs |> List.iter (exportBinary opts)

[<EntryPoint>]
let main args =
  let opts = BinExportOpts.Default
  CmdOpts.parseAndRun binexport ToolName UsageTail BinExportOpts.Spec opts args
