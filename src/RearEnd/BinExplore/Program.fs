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

module B2R2.RearEnd.BinExplore.Program

open System
open System.Diagnostics
open B2R2
open B2R2.FrontEnd
open B2R2.MiddleEnd
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.RearEnd.Utils

let [<Literal>] private ToolName = "explore"

let [<Literal>] private UsageTail = "<binary file>"

let private reportFailure (failure: CFGRecoveryFailure) =
  let addr, e = failure.EntryPoint, failure.Exception
  Console.Error.WriteLine $"[!] Failed to recover {addr:x}:\n{e}"

/// Brews a binary with the given function, reporting the progress and the
/// functions that failed to recover, which the brew itself keeps quiet about.
let private brewWithProgress (brew: unit -> BinaryBrew<_, _>) =
  let sw = Stopwatch.StartNew()
  Console.WriteLine "[*] CFG recovery started."
  let brew = brew ()
  Console.WriteLine $"[*] Total {sw.Elapsed.TotalSeconds}s elapsed."
  brew.RecoveryFailures |> Array.iter reportFailure
  brew

let private openResolved (arbiter: Arbiter<_, _>) file resolution =
  match BinaryTarget.toResult resolution |> Result.bind arbiter.AddBinary with
  | Ok() ->
    ()
  | Error reason ->
    Console.Error.WriteLine $"[!] Failed to open {file}: {reason}"

(* The GUI asks which slice to open of a universal binary of several, so such
   a file is handed over to it rather than given up on. *)
let private openOrDefer (arbiter: Arbiter<_, _>) useGUI file =
  match arbiter.ResolveTarget file with
  | Ambiguous _ when useGUI ->
    Some file
  | resolution ->
    openResolved arbiter file resolution
    None

let private startServerAndUI files (opts: BinExploreOpts) loader =
  let arbiter = Arbiter(loader, opts.LogFile)
  let deferred =
    files |> Seq.choose (openOrDefer arbiter opts.UseGUI) |> List.ofSeq
  if opts.UseGUI then
    GUI.Launcher.start arbiter opts.UseDarkTheme deferred
    |> ignore
  else
    let cmdStore = CLI.spec |> CmdStore
    HTTPServer.start arbiter opts.IP opts.Port opts.Verbose
    String.replicate System.Console.WindowHeight System.Environment.NewLine
    |> System.Console.Write
    CLI.start arbiter cmdStore

/// Loads the given binary. A file whose format names no ISA, as a raw one does
/// not, is taken to be of the given one.
let private loadHandle isa target =
  match target.Slice with
  | Some slice -> BinHandle.LoadFatSlice(target.Path, slice.Index)
  | None -> BinHandle.LoadFile(target.Path, isa, None)

let private runWithBrewLoader files (opts: BinExploreOpts) =
  let isa = opts.ISA |> Option.defaultWith (fun () -> ISA Architecture.Intel)
  match opts.ISA with
  | Some EVM ->
    { new IBrewLoadable<_, _> with
        member _.Resolve path = BinaryTarget.resolve opts.ISA path
        member _.LoadBrew(target, token) =
          token.ThrowIfCancellationRequested()
          let hdl = loadHandle isa target
          let cfgRecovery = Strategies.EVMCFGRecovery()
          let cfgRecovery = CancellableStrategy(cfgRecovery, token)
          brewWithProgress (fun () -> EVMBinaryBrew(hdl, cfgRecovery)) }
    |> startServerAndUI files opts
  | _ ->
    { new IBrewLoadable<_, _> with
        member _.Resolve path = BinaryTarget.resolve opts.ISA path
        member _.LoadBrew(target, token) =
          token.ThrowIfCancellationRequested()
          let hdl = loadHandle isa target
          let exnInfo = ExceptionInfo hdl
          let options = Strategies.CFGRecoveryOptions.Default
          let cfgRecovery = Strategies.CFGRecovery(hdl.ISA, options)
          let strategy = CancellableStrategy(cfgRecovery, token)
          brewWithProgress (fun () -> BinaryBrew(hdl, exnInfo, strategy)) }
    |> startServerAndUI files opts

let private explore files opts =
  CmdOpts.sanitizeRestArgs files
  runWithBrewLoader files opts

[<EntryPoint; System.STAThread>]
let main args =
  let opts = BinExploreOpts.Default
  CmdOpts.parseAndRun explore ToolName UsageTail BinExploreOpts.Spec opts args
