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

namespace B2R2.MiddleEnd.Tests

open System
open System.Collections.Generic
open System.IO
open System.IO.Compression
open System.Threading
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis

[<AutoOpen>]
module Helper =
  let scanBBLs (bblFactory: BBLFactory) addrs =
    bblFactory.ScanBBLs addrs |> ignore

  let extractInsBBLPairs (bblFactory: BBLFactory) ppoint =
    let bbl = bblFactory.Find ppoint
    bbl.Internals.LiftedInstructions
    |> Array.map (fun li -> li.Original.Address, li.BBLAddr)

  let extractBBLRange (bblFactory: BBLFactory) ppoint =
    let bbl = bblFactory.Find ppoint
    bbl.Internals.Range.Min, bbl.Internals.Range.Max

  let makeMap keys values =
    List.fold2 (fun map k v -> Map.add k v map) Map.empty keys values

  let extractCallEdgeArray (callees: SortedList<CallSite, CalleeKind>) =
    callees
    |> Seq.map (fun (KeyValue(k, v)) -> k, v)
    |> Seq.toList

  let foldVertexNoFake m (v: IVertex<LowUIRBasicBlock>) =
    if v.VData.Internals.IsAbstract then m
    else Map.add v.VData.Internals.PPoint v m

  let foldEdge m (e: Edge<LowUIRBasicBlock, _>) =
    let v1, v2 = e.First, e.Second
    Map.add (v1.VData.Internals.PPoint, v2.VData.Internals.PPoint) e m

  let foldEdgeNoFake m (e: Edge<LowUIRBasicBlock, _>) =
    let v1, v2 = e.First, e.Second
    if v1.VData.Internals.IsAbstract || v2.VData.Internals.IsAbstract then m
    else Map.add (v1.VData.Internals.PPoint, v2.VData.Internals.PPoint) e m

  let collectInsBBLAddrPairs (fn: Function) =
    fn.CFG |> DiGraph.foldVertex (fun acc v ->
      if v.VData.Internals.IsAbstract then
        acc
      else
        v.VData.Internals.LiftedInstructions
        |> Array.map (fun li -> li.Original.Address, li.BBLAddr)
        |> fun arr -> arr :: acc
    ) []
    |> Array.concat

  let getDisasmVertexRanges disasmBuilder (cfg: LowUIRCFG) =
    let dcfg = DisasmCFG.create disasmBuilder cfg
    dcfg.Vertices
    |> Array.map (fun v ->
      v.VData.Internals.Range.Min, v.VData.Internals.Range.Max)
    |> Array.sortBy fst

  let private elfDir =
    System.AppDomain.CurrentDomain.BaseDirectory
    + "../../../../../FrontEnd/BinFile.Tests/ELF/"

  /// Reads the named binary out of its zip among the ELF fixtures, which live
  /// next to the BinFile tests and are reused here.
  let readZippedBinary name =
    use archive = ZipFile.Open(elfDir + name + ".zip", ZipArchiveMode.Read)
    use stream = archive.GetEntry(name).Open()
    use ms = new MemoryStream()
    stream.CopyTo ms
    ms.ToArray()

  let private peDir =
    System.AppDomain.CurrentDomain.BaseDirectory
    + "../../../../../FrontEnd/BinFile.Tests/PE/"

  /// Reads the named executable out of its zip among the PE fixtures, which
  /// live next to the BinFile tests and are reused here.
  let readZippedPE name =
    use archive = ZipFile.Open(peDir + name + ".zip", ZipArchiveMode.Read)
    use stream = archive.GetEntry(name + ".exe").Open()
    use ms = new MemoryStream()
    stream.CopyTo ms
    ms.ToArray()

  let private machDir =
    System.AppDomain.CurrentDomain.BaseDirectory
    + "../../../../../FrontEnd/BinFile.Tests/Mach/"

  /// Reads the named binary out of its zip among the Mach-O fixtures, which
  /// live next to the BinFile tests and are reused here.
  let readZippedMach name =
    use archive = ZipFile.Open(machDir + name + ".zip", ZipArchiveMode.Read)
    use stream = archive.GetEntry(name).Open()
    use ms = new MemoryStream()
    stream.CopyTo ms
    ms.ToArray()

  /// Runs the given function on a thread of its own while the thread pool can
  /// run nothing else, telling whether the function finished in time. Anything
  /// that waits on the pool times out.
  let runWithoutThreadPool (timeout: TimeSpan) f =
    let mutable minWorkers, minIOs = 0, 0
    let mutable maxWorkers, maxIOs = 0, 0
    ThreadPool.GetMinThreads(&minWorkers, &minIOs)
    ThreadPool.GetMaxThreads(&maxWorkers, &maxIOs)
    let limit = max minWorkers Environment.ProcessorCount
    (* Never disposed, since a blocker that is still queued when this returns
       waits on it afterwards. *)
    let release = new ManualResetEventSlim()
    ThreadPool.SetMaxThreads(limit, maxIOs) |> ignore
    try
      (* With as many blockers as the pool may have threads, whatever is queued
         after them runs only once they are released. *)
      for _ in 1 .. limit do
        ThreadPool.QueueUserWorkItem(fun _ -> release.Wait()) |> ignore
      let thread = Thread(ThreadStart f, IsBackground = true)
      thread.Start()
      thread.Join timeout
    finally
      release.Set()
      ThreadPool.SetMaxThreads(maxWorkers, maxIOs) |> ignore
