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

namespace B2R2.MiddleEnd.ControlFlowAnalysis.Strategies

open System.Collections.Generic
open System.Runtime.CompilerServices
open B2R2
open B2R2.BinIR.LowUIR
open B2R2.FrontEnd
open B2R2.FrontEnd.BinFile
open B2R2.FrontEnd.BinFile.PE
open B2R2.FrontEnd.BinLifter
open B2R2.FrontEnd.Intel
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis

/// Finds the code that the SEH of 32-bit Windows code (EH4) reaches as a call
/// raises an exception, or an instruction faults: the filter and the __except
/// block, or the __finally block, of each __try block that the code runs
/// within. A function names its blocks in the scope table that it pushes as
/// it sets up its frame, and tells which block it runs within by its try
/// level, which it writes to [EBP-4] as it enters and leaves each.
[<RequireQualifiedAccess>]
module internal IntelSEH =
  /// The opcode of a push of a 32-bit immediate.
  let [<Literal>] private PushImm32 = 0x68UL

  /// The offset from EBP of the slot that holds the try level.
  let [<Literal>] private LevelSlot = -4L

  /// The try level outside every __try block.
  let [<Literal>] private NoLevel = -2

  /// The pushes of scope tables in the code of each image, kept, as finding
  /// them takes going through every relocation of the image.
  let private pushesByFile = ConditionalWeakTable<PEBinFile, _>()

  /// Reads the scope table that a push pushes, if the relocation at the given
  /// address writes the immediate of a push of one.
  let private readPushedTable (hdl: BinHandle) (pe: PEBinFile) site =
    match hdl.TryReadUInt(site - 1UL, 1), hdl.TryReadUInt(site, 4) with
    | Ok PushImm32, Ok addr -> pe.ReadScopeTable addr
    | _ -> [||]

  /// Finds the pushes of scope tables in the code of the given image, each
  /// with the records of its table.
  let private findPushes hdl (pe: PEBinFile) =
    let file = pe :> IBinFile
    match file.Relocations with
    | Some relocs ->
      [| for r in relocs.Relocations do
           let site = r.Address
           if file.IsExecutableAddr site then
             match readPushedTable hdl pe site with
             | [||] -> ()
             | records -> site - 1UL, records
           else
             () |]
    | None ->
      [||]

  /// Returns the pushes of scope tables in the code of the given image.
  let private getPushes hdl pe =
    pushesByFile.GetValue(pe, fun pe -> findPushes hdl pe)

  /// Returns the code that the scope tables that the code of the given image
  /// pushes name: the filters, the __except blocks and the __finally blocks,
  /// which run as code of the function that pushes the table, within its
  /// frame, rather than as functions of their own.
  let findNamedCode hdl pe =
    getPushes hdl pe
    |> Array.collect (fun (_, records) ->
      records
      |> Array.collect (fun r ->
        Array.append (Option.toArray r.Filter) [| r.Handler |]))

  /// Checks if a block of the function of the given context holds the
  /// instruction at the given address.
  let private holds (ctx: CFGBuildingContext<_, _>) addr =
    match ctx.BBLFactory.TryFindHolder addr with
    | Ok bbl -> ctx.Vertices.ContainsKey bbl.Internals.PPoint
    | Error _ -> false

  /// Returns the records of the scope table that the function of the given
  /// context pushes, or none where it pushes no table, or more than one, as
  /// code of two functions that the recovery takes for one may.
  let private findOwnTable ctx pushes =
    match pushes |> Array.filter (fst >> holds ctx) with
    | [| _, records |] -> records
    | _ -> [||]

  /// Returns the records of the scope table that the function of the given
  /// context pushes, as findOwnTable tells.
  let private getOwnTable (ctx: CFGBuildingContext<_, _>) pe =
    getPushes ctx.BinHandle pe |> findOwnTable ctx

  /// Checks if the code at the given address runs on into the code at the
  /// other, with no branch between them.
  let rec private runsInto (lu: LiftingUnit) src dst =
    if src = dst then
      true
    elif src > dst then
      false
    else
      match lu.TryParseInstruction(src: Addr) with
      | Ok ins when not ins.IsBranch ->
        runsInto lu (src + uint64 ins.Length) dst
      | _ ->
        false

  /// Checks if the code at the given address belongs to a __finally block of
  /// the function of the given context, which the function calls itself as
  /// it leaves the __try block, besides the runtime as it unwinds the frame.
  /// The function may call the block past the code that only the runtime
  /// needs, as MSVC makes it skip a reload of a register that it holds.
  let isInTerminationHandler (ctx: CFGBuildingContext<_, _>) pe addr =
    let lu = ctx.ScanningUnit
    getOwnTable ctx pe
    |> Array.exists (fun r ->
      Option.isNone r.Filter && runsInto lu r.Handler addr)

  /// Checks if the given operand is the slot that holds the try level.
  let private isLevelSlot opr =
    match opr with
    | OprMem(ValueSome Register.EBP, ValueNone, ValueSome LevelSlot, 32<rt>) ->
      true
    | _ ->
      false

  /// What an instruction writes to the slot that holds the try level: a level
  /// that the code of its block tells, or one that the code does not tell.
  type private LevelWrite =
    | KnownLevel of int
    | UnknownLevel

  /// Checks if the given instruction writes a register of the given ones.
  let private writesAny (rids: HashSet<RegisterID>) (ins: LiftedInstruction) =
    ins.Stmts
    |> Array.exists (fun stmt ->
      match stmt with
      | Put(Dst = Var(RegisterID = rid)) -> rids.Contains rid
      | _ -> false)

  /// Returns the immediate that the given instruction pushes, if it pushes
  /// one.
  let private tryGetPushedImm (ins: IInstruction) =
    let ins = ins :?> Instruction
    match ins.Opcode, ins.Operands with
    | Opcode.PUSH, OneOperand(OprImm(v, _)) -> Some(int v)
    | _ -> None

  /// Returns the value that the instruction at the given index sets the given
  /// register to, if the instruction tells: it moves an immediate there,
  /// clears the register by XOR or SUB, or pops what a push of an immediate
  /// right before it pushes, as MSVC does for short.
  let private tryGetSetValue (inss: LiftedInstruction[]) i reg =
    let ins = inss[i].Original :?> Instruction
    match ins.Opcode, ins.Operands with
    | Opcode.MOV, TwoOperands(OprReg r, OprImm(v, _)) when r = reg ->
      Some(int v)
    | (Opcode.XOR | Opcode.SUB), TwoOperands(OprReg r1, OprReg r2)
      when r1 = reg && r2 = reg ->
      Some 0
    | Opcode.POP, OneOperand(OprReg r) when r = reg && i > 0 ->
      tryGetPushedImm inss[i - 1].Original
    | _ ->
      None

  /// Returns the value that the given register holds right past the
  /// instruction at the given index, if the last of the instructions up to
  /// there that writes the register, or a part of it, which the given
  /// registers stand for, sets a value of its own.
  let rec private tryFindRegValue (inss: LiftedInstruction[]) rids reg i =
    if i < 0 then
      None
    elif writesAny rids inss[i] then
      tryGetSetValue inss i reg
    else
      tryFindRegValue inss rids reg (i - 1)

  /// Reads the try level that the instruction at the given index writes from
  /// the given register.
  let private readLevelFrom (hdl: BinHandle) inss reg i =
    let rid = Register.toRegID reg
    let rids = HashSet(hdl.RegisterFactory.GetRegisterIDAliases rid)
    rids.Add rid |> ignore
    match tryFindRegValue inss rids reg (i - 1) with
    | Some level -> KnownLevel level
    | None -> UnknownLevel

  /// Returns what the instruction at the given index writes to the slot that
  /// holds the try level, if it writes the slot: it moves a level there, as
  /// an immediate or from a register, or clears the slot by AND, as MSVC does
  /// for short to enter a first block.
  let private tryGetLevelWrite hdl (inss: LiftedInstruction[]) i =
    let ins = inss[i].Original :?> Instruction
    match ins.Opcode, ins.Operands with
    | Opcode.MOV, TwoOperands(slot, OprImm(v, _)) when isLevelSlot slot ->
      Some(KnownLevel(int v))
    | Opcode.MOV, TwoOperands(slot, OprReg reg) when isLevelSlot slot ->
      Some(readLevelFrom hdl inss reg i)
    | Opcode.AND, TwoOperands(slot, OprImm(0L, _)) when isLevelSlot slot ->
      Some(KnownLevel 0)
    | _ ->
      None

  /// Returns what the given block writes last to the slot that holds the try
  /// level, if it writes the slot.
  let private tryFindLastLevel hdl (bbl: ILowUIRBasicBlock) =
    let inss = bbl.LiftedInstructions
    let rec find i =
      if i < 0 then
        None
      else
        match tryGetLevelWrite hdl inss i with
        | Some write -> Some write
        | None -> find (i - 1)
    find (inss.Length - 1)

  /// Returns the try levels that the given write may leave: the one that the
  /// code tells, or any of the given records where it does not.
  let private toLevels (records: ScopeRecord[]) write =
    match write with
    | KnownLevel level -> [ level ]
    | UnknownLevel -> [ 0 .. records.Length - 1 ]

  /// Returns the try level that the runtime leaves as it jumps to the
  /// __except block at the given address: the one enclosing its __try block.
  let private levelEntering (records: ScopeRecord[]) addr =
    records
    |> Array.tryFind (fun r -> r.Handler = addr)
    |> Option.bind _.EnclosingLevel
    |> Option.defaultValue NoLevel

  /// Notes the try level that the code of the given vertex starts at, as the
  /// given edge to it tells, or goes on to the vertex the edge comes from. The
  /// runtime enters an __except block at the level enclosing its own, and
  /// calls a filter or a __finally block, which no __try block of the
  /// function guards.
  let private visitPred records (levels: HashSet<_>) (work: Stack<_>) v e =
    match (e: Edge<LowUIRBasicBlock, CFGEdgeKind>).Label with
    | ExceptionFallThroughEdge ->
      let addr = (v: IVertex<LowUIRBasicBlock>).VData.Internals.PPoint.Address
      levels.Add(levelEntering records addr) |> ignore
    | kind when CFGEdgeKind.isRuntimeCallback kind ->
      ()
    | _ ->
      work.Push e.First

  /// Finds the try levels that the call ending the given vertex may run at,
  /// going back from it over the CFG up to the writes of the level that reach
  /// it. Code that no write reaches runs outside every __try block.
  let private findLevels (ctx: CFGBuildingContext<_, _>) records callV =
    let levels = HashSet<int>()
    let visited = HashSet<IVertex<LowUIRBasicBlock>>()
    let work = Stack<IVertex<LowUIRBasicBlock>>([ callV ])
    while work.Count > 0 do
      let v = work.Pop()
      if visited.Add v then
        match tryFindLastLevel ctx.BinHandle v.VData.Internals with
        | Some write ->
          for level in toLevels records write do
            levels.Add level |> ignore
        | None ->
          for e in ctx.CFG.GetPredEdges v do
            visitPred records levels work v e
      else
        ()
    levels

  /// Collects where the runtime may go from the __try block of the given
  /// level on out: the filter of each __except block around it, which it
  /// calls, and the block, which it jumps to once the filter takes the
  /// exception, and each __finally block around it, which it calls as it
  /// unwinds the frame.
  let rec private collectHandlers (records: ScopeRecord[]) acc level =
    if level < 0 || level >= records.Length then
      acc
    else
      let r = records[level]
      let acc =
        match r.Filter with
        | Some filter ->
          (filter, ExceptionFilterEdge)
          :: (r.Handler, ExceptionFallThroughEdge)
          :: acc
        | None ->
          (r.Handler, TerminationHandlerEdge) :: acc
      collectHandlers records acc (defaultArg r.EnclosingLevel NoLevel)

  /// Lists where the runtime may go from the __try blocks of the given levels
  /// on out, each place once.
  let private toHandlers records levels =
    levels
    |> Seq.sort
    |> Seq.fold (collectHandlers records) []
    |> List.distinct
    |> Array.ofList

  /// Finds the code that the runtime reaches as the call that ends the given
  /// vertex raises an exception, each with the kind of edge to it.
  let findHandlers (ctx: CFGBuildingContext<_, _>) pe callV =
    match getOwnTable ctx pe with
    | [||] -> [||]
    | records -> findLevels ctx records callV |> toHandlers records

  /// Returns what the given block writes to the slot that holds the try
  /// level, write by write.
  let private findLevelWrites hdl (bbl: ILowUIRBasicBlock) =
    let inss = bbl.LiftedInstructions
    [| 0 .. inss.Length - 1 |] |> Array.choose (tryGetLevelWrite hdl inss)

  /// Finds the code that the runtime reaches as the code of the given vertex
  /// faults within a __try block that the vertex enters, each with the kind of
  /// edge to it. The edges from the vertex stand for those from the rest of
  /// the __try block as well, which may fault on into the same code.
  let findFaultHandlers (ctx: CFGBuildingContext<_, _>) pe v =
    let bbl = (v: IVertex<LowUIRBasicBlock>).VData.Internals
    match findLevelWrites ctx.BinHandle bbl with
    | [||] ->
      [||]
    | writes ->
      let records = getOwnTable ctx pe
      writes
      |> Seq.collect (toLevels records)
      |> Seq.filter (fun level -> level >= 0)
      |> toHandlers records
