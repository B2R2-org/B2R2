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

namespace B2R2.MiddleEnd

open System
open B2R2
open B2R2.FrontEnd
open B2R2.FrontEnd.BinLifter
open B2R2.MiddleEnd.ControlFlowAnalysis
open B2R2.MiddleEnd.ControlFlowAnalysis.Strategies

/// <namespacedoc>
///   <summary>
///   Contains the APIs for the B2R2 middle-end, which is responsible for
///   recovering functions and their control flow graphs (CFGs) from the target
///   binary.
///   </summary>
/// </namespacedoc>
/// <summary>
/// BinaryBrew is a potent brew of analyzed (and recovered) information about
/// the target binary, such as instructions, IRs, functions, CFGs, and exception
/// information, etc.
/// </summary>
type BinaryBrew<'FnCtx, 'GlCtx>
  public(hdl: BinHandle,
         exnInfo: ExceptionInfo,
         funcID: IFunctionIdentifiable,
         cfgBuilder: ICFGBuildingStrategy<_, _>,
         irBlkOptimizer: IIRBlockOptimizable) =

  let numThreads = max 1 (Environment.ProcessorCount / 2)

  /// Whether the identification finds every function up front, so that the
  /// recovery takes no other code for the start of one.
  let knowsAllEntries =
    match funcID with
    | :? IExhaustiveFunctionIdentifiable -> true
    | _ -> false

  let builders =
    CFGBuilderTable(hdl, exnInfo, irBlkOptimizer, cfgBuilder, knowsAllEntries)

  let buildersToFunctions (builders: CFGBuilderTable<_, _>) =
    builders.Values
    |> Array.filter (fun builder -> builder.BuilderState = Finished)
    |> FunctionCollection

  /// The identification as one that also finds functions in what the recovery
  /// builds, if it is one.
  let incrementalIdentification =
    match funcID with
    | :? IIncrementalFunctionIdentifiable as incremental -> Some incremental
    | _ -> None

  let recoverFunctions () =
    let candidates = funcID.Identify()
    let manager =
      TaskManager<'FnCtx, 'GlCtx>(builders,
                                  cfgBuilder,
                                  numThreads,
                                  incrementalIdentification)
    manager.StartAndWait candidates
    buildersToFunctions builders, manager.Failures, manager.GlobalContext

  let funcs, failures, glCtx = recoverFunctions ()

  new(hdl: BinHandle, funcId, cfgRecovery) =
    let exnInfo = ExceptionInfo hdl
    BinaryBrew(hdl, exnInfo, funcId, cfgRecovery, null)

  new(hdl: BinHandle, funcId, cfgBuilder, irBlkOptimizer) =
    let exnInfo = ExceptionInfo hdl
    BinaryBrew(hdl, exnInfo, funcId, cfgBuilder, irBlkOptimizer)

  new(hdl: BinHandle, exnInfo, funcId, cfgBuilder) =
    BinaryBrew(hdl, exnInfo, funcId, cfgBuilder, null)

  /// Low-level access to binary code and data.
  member _.BinHandle with get(): BinHandle = hdl

  /// Recovered functions.
  member _.Functions with get() = funcs

  /// Functions whose recovery raised an unexpected exception. They are left
  /// out of the recovered functions.
  member _.RecoveryFailures with get(): CFGRecoveryFailure[] = failures

  /// The global context that the CFG recovery has built up, which holds what
  /// the recovery of each function found out about the others.
  member _.GlobalContext with get(): 'GlCtx = glCtx

  /// Exception information.
  member _.ExceptionInfo with get() = exnInfo

  /// Gets the instructions in the instruction set that functions start in
  /// unless something says otherwise. The recovery parses what it reaches
  /// without them, and their collection starts sweeping the binary once first
  /// asked for.
  member _.Instructions with get() = builders.Instructions

  member _.Builders with get() = builders

/// Default BinaryBrew type that internally uses SSA IR to recover CFGs.
type BinaryBrew =
  inherit BinaryBrew<DummyContext, DummyContext>

  new(hdl: BinHandle, exnInfo: ExceptionInfo, cfgBuilder) =
    let funcId = BinaryBrew.IdentificationOf(hdl, exnInfo)
    { inherit BinaryBrew<DummyContext, DummyContext>(hdl, exnInfo, funcId,
                                                     cfgBuilder) }

  new(hdl: BinHandle, funcId, cfgBuilder) =
    { inherit BinaryBrew<DummyContext, DummyContext>(hdl, funcId, cfgBuilder) }

  new(hdl: BinHandle, options: CFGRecoveryOptions) =
    let exnInfo = ExceptionInfo hdl
    let funcId = BinaryBrew.IdentificationOf(hdl, exnInfo)
    let cfgBuilder =
      CFGRecovery(hdl.ISA, options)
      :> ICFGBuildingStrategy<_, _>
    { inherit BinaryBrew<DummyContext, DummyContext>(hdl,
                                                     exnInfo,
                                                     funcId,
                                                     cfgBuilder) }

  new(hdl: BinHandle) = BinaryBrew(hdl, CFGRecoveryOptions.Default)

  /// Returns the function identification that suits the ISA of the binary,
  /// which finds functions on what a stripped binary keeps.
  static member private DiscoveryOf(hdl: BinHandle, exnInfo) =
    match hdl.ISA with
    | ARM32 ->
      ARM32FunctionIdentification(hdl, exnInfo) :> IFunctionIdentifiable
    | MIPS ->
      MIPSFunctionIdentification(hdl, exnInfo) :> IFunctionIdentifiable
    | PPC ->
      PPCFunctionIdentification(hdl, exnInfo) :> IFunctionIdentifiable
    | M68K ->
      M68KFunctionIdentification(hdl, exnInfo) :> IFunctionIdentifiable
    | S390 ->
      S390FunctionIdentification(hdl, exnInfo) :> IFunctionIdentifiable
    | SPARC ->
      SPARCFunctionIdentification(hdl, exnInfo) :> IFunctionIdentifiable
    | SH4 ->
      SH4FunctionIdentification(hdl, exnInfo) :> IFunctionIdentifiable
    | Intel when IntelFunctionIdentification.IsNeededFor hdl ->
      IntelFunctionIdentification(hdl, exnInfo) :> IFunctionIdentifiable
    | _ ->
      FunctionIdentification(hdl, exnInfo) :> IFunctionIdentifiable

  /// Returns the function identification that suits the binary: its symbols,
  /// if they name every function, or else the one that suits its ISA.
  static member private IdentificationOf(hdl: BinHandle, exnInfo) =
    if SymbolFunctionIdentification.NamesEveryFunction hdl then
      SymbolFunctionIdentification hdl :> IFunctionIdentifiable
    else
      BinaryBrew.DiscoveryOf(hdl, exnInfo)

/// Default BinaryBrew type that uses EVM-specific user context.
type EVMBinaryBrew =
  inherit BinaryBrew<EVMFuncUserContext, EVMGlobalContext>

  new(hdl: BinHandle, cfgBuilder) =
    let optimizer =
      { new IIRBlockOptimizable with
          (* Dead Code Analysis can disturb the data-flow analysis in
             an inter-procedural level, so we disable it. *)
          member _.Optimize stmts =
            LocalOptimizer.Optimize(stmts, ConstantFolding.optimize) }
    let funcId =
      { new IFunctionIdentifiable with
          member _.Identify() = [| 0x0UL |] }
    { inherit BinaryBrew<EVMFuncUserContext, EVMGlobalContext>(hdl,
                                                               funcId,
                                                               cfgBuilder,
                                                               optimizer) }
