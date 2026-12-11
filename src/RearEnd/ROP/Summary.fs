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

namespace B2R2.RearEnd.ROP

open B2R2
open B2R2.BinIR
open B2R2.BinIR.LowUIR
open B2R2.FrontEnd

type Summary =
  { InRegs: Set<Reg>
    InMems: Set<Value>
    OutRegs: Map<Reg, Value>
    OutMems: Map<Value, Value>
    SysCall: Summary list
    SideEff: bool }

/// Represents how a gadget stores a register to memory: the address is a
/// register plus an offset, and so is the value stored.
and MemWrite =
  { AddrReg: Reg
    AddrOff: uint32
    ValueReg: Reg
    ValueOff: uint32 }

module Summary =
  let inline mergeInput (r1, m1) (r2, m2) = (r1 + r2, m1 + m2)

  let private emptyInput = (Set.empty, Set.empty)

  let private esp =
    let regID = Intel.Register.toRegID Intel.Register.ESP
    AST.var 32<rt> regID "ESP"

  let private regs =
    [| "EIP"; "ESP"; "EBP"; "EAX"; "EBX"; "ECX"; "EDX"; "ESI"; "EDI" |]

  let private syscallResult = AST.undef 32<rt> "EAX0" |> Value

  let getInput (state: State) e =
    let rec getInput e =
      match e with
      | Var(Name = n) ->
        (Set.empty.Add(n), Set.empty)
      | TempVar(Index = n) ->
        getInput <| (Map.find n state.TempRegs).GetExpr()
      | UnOp(Operand = expr) ->
        getInput expr
      | BinOp(Left = lExpr; Right = rExpr)
      | RelOp(Left = lExpr; Right = rExpr) ->
        mergeInput (getInput lExpr) (getInput rExpr)
      | Load(Addr = expr) ->
        mergeInput (getInput expr) (Set.empty, Set.empty.Add(Value expr))
      | Ite(Cond = cExpr; TrueExpr = tExpr; FalseExpr = fExpr) ->
        mergeInput (getInput cExpr) (getInput tExpr)
        |> mergeInput (getInput fExpr)
      | Cast(Operand = expr) | Extract(Operand = expr) ->
        getInput expr
      | _ ->
        emptyInput (* Num, Name, PCVar *)
    getInput e

  let private getInputAll state =
    Set.empty
    |> Map.foldBack (fun _ v acc -> Set.add v acc) state.Regs
    |> Map.foldBack (fun k v acc -> Set.add k acc |> Set.add v) state.Mems
    |> Set.fold (fun acc v -> v.GetExpr() |> getInput state |> mergeInput acc)
                emptyInput

  let rec private getSummary (state: State) =
    let inRegs, inMems = getInputAll state
    { InRegs = inRegs
      InMems = inMems
      OutRegs = state.Regs
      OutMems = state.Mems
      SysCall = state.SysCall |> List.map getSummary
      SideEff = state.SideEff }

  let private calcOffset n = if n % 4 = 0 && n >= 0 then Some(n / 4) else None

  let private getEspOff e =
    match e with
    | _ when e = esp ->
      Some 0
    | BinOp(Op = BinOpType.ADD
            Type = 32<rt>
            Left = var
            Right = Num(Value = n))
    | BinOp(Op = BinOpType.ADD
            Type = 32<rt>
            Left = Num(Value = n)
            Right = var) when var = esp ->
      calcOffset (n.ToInt32())
    | BinOp(Op = BinOpType.SUB
            Type = 32<rt>
            Left = var
            Right = Num(Value = n)) when var = esp ->
      calcOffset (-n.ToInt32())
    | _ ->
      None

  let private getStackOff (v: Value) =
    match v.GetExpr() with
    | Load(Type = 32<rt>; Addr = expr) -> getEspOff expr
    | _ -> None

  let private getRegStackOff reg regs =
    match Map.tryFind reg regs with
    | Some v -> getStackOff v
    | None -> None

  let private getRegsStackOff (sum: Summary) =
    let folder acc reg =
      match getRegStackOff reg sum.OutRegs with
      | Some v -> Map.add reg v acc
      | None -> acc
    Array.fold folder Map.empty regs

  let private isStackMem (addr: Value) =
    match getEspOff (addr.GetExpr()) with
    | Some _ -> true
    | None -> false

  let private isStackMems = Set.forall isStackMem

  let private isLinearExpr e =
    match e with
    | Var(Type = 32<rt>; Name = reg) ->
      Some(reg, 0u)
    | BinOp(Op = BinOpType.ADD
            Left = Var(Type = 32<rt>; Name = reg)
            Right = Num(Value = n))
    | BinOp(Op = BinOpType.ADD
            Left = Num(Value = n)
            Right = Var(Type = 32<rt>; Name = reg)) ->
      Some(reg, n.ToUInt32())
    | BinOp(Op = BinOpType.SUB
            Left = Var(Type = 32<rt>; Name = reg)
            Right = Num(Value = n))
    | BinOp(Op = BinOpType.SUB
            Left = Num(Value = n)
            Right = Var(Type = 32<rt>; Name = reg)) ->
      Some(reg, (BitVector.Neg n).ToUInt32())
    | _ ->
      None

  let private isLinear (value: Value) = value.GetExpr() |> isLinearExpr

  let private getMemWriter regs (sum: Summary) =
    let outMems = sum.OutMems
    if outMems.Count = 1 then
      let addr, value = Map.toList outMems |> List.head
      match isLinear addr, isLinear value with
      | Some(reg1, off1), Some(reg2, off2) ->
        if reg1 <> reg2 && Set.contains reg1 regs && Set.contains reg2 regs then
          { AddrReg = reg1
            AddrOff = off1
            ValueReg = reg2
            ValueOff = off2 }
          |> Some
        else
          None
      | _, _ ->
        None
    else
      None

  let private isUntouched (sum: Summary) =
    sum.OutRegs.IsEmpty && sum.OutMems.IsEmpty && not sum.SideEff

  let private getEspSlot (sum: Summary) =
    match Map.tryFind "ESP" sum.OutRegs with
    | Some v -> getEspOff (v.GetExpr())
    | None -> None

  let private returnsAtOnce (sum: Summary) =
    sum.OutRegs.Count = 3
    && getRegStackOff "EIP" sum.OutRegs = Some 0
    && getEspSlot sum = Some 1

  /// Tells whether the gadget makes a system call with the registers it is
  /// given, which is when the call comes first. After it, the gadget either
  /// ends or returns at once, so a chain can go on past the call.
  let isSysCall = function
    | Error _ ->
      false
    | Ok sum ->
      match sum.SysCall with
      | [ before ] ->
        isUntouched before
        && sum.OutMems.IsEmpty
        && Map.tryFind "EAX" sum.OutRegs = Some syscallResult
        && (sum.OutRegs.Count = 1 || returnsAtOnce sum)
      | _ ->
        false

  let isEspAdder min = function
    | Error _ ->
      (false, None)
    | Ok sum ->
    if not sum.SideEff && sum.OutMems = Map.empty && isStackMems sum.InMems then
      match Map.tryFind "EIP" (getRegsStackOff sum) with
      | Some eip ->
        if eip < min then (true, None)
        elif min <= eip then (false, Some eip)
        else (false, None)
      | None ->
        (false, None)
    else
      (false, None)

  let inline containKeys keys map =
    Set.forall (fun k -> Map.containsKey k map) keys

  let private isReg reg = Array.exists (fun x -> x = reg) regs

  let private getRegs regMap =
    let folder acc reg _ = if isReg reg then Set.add reg acc else acc
    Map.fold folder Set.empty regMap

  let private getLinear reg (sum: Summary) =
    match Map.tryFind reg sum.OutRegs with
    | Some value -> isLinear value
    | None -> None

  let private getLinearLoad reg (sum: Summary) =
    match Map.tryFind reg sum.OutRegs with
    | Some value ->
      match value.GetExpr() with
      | Load(Addr = addr) -> isLinearExpr addr
      | _ -> None
    | _ ->
      None

  let isSetter = function
    | Error _ ->
      (false, None)
    | Ok sum ->
    if not sum.SideEff && sum.OutMems = Map.empty && isStackMems sum.InMems then
      let regMap = getRegsStackOff sum
      let regSet = getRegs sum.OutRegs |> Set.remove "ESP"
      if regSet.Count > 1 then
        match containKeys regSet regMap, Map.tryFind "EIP" regMap with
        | true, Some eip ->
          if Map.forall (fun reg off -> reg = "EIP" || off < eip) regMap then
            (true, Some(eip, regMap))
          else
            (false, None)
        | _, _ ->
          (false, None)
      else
        (true, None)
    else
      (false, None)

  let isMemWriter regs = function
    | Error _ ->
      (false, None)
    | Ok sum ->
    if not sum.SideEff && isStackMems sum.InMems then
      match Map.tryFind "EIP" (getRegsStackOff sum), getMemWriter regs sum with
      | Some eip, Some writer -> (true, Some(eip, writer))
      | Some eip, None -> (true, None)
      | None, _ -> (false, None)
    else
      (false, None)

  let isStackPivotor regs = function
    | Error _ ->
      (false, None)
    | Ok sum ->
    if not sum.SideEff then
      match getLinear "ESP" sum, getLinearLoad "EIP" sum with
      | Some(r, o), Some eip when r <> "ESP" && eip = (r, o - 4u) ->
        (false, Some eip)
      | _, _ ->
        (true, None)
    else
      (false, None)

  let private checkRegs (sum: Summary) regs =
    let checker (reg, v: uint32) =
      match Map.tryFind reg sum.OutRegs with
      | Some x when x = (BitVector(v, 32<rt>) |> AST.num |> Value) -> true
      | _ -> false
    Array.forall checker regs

  let private addNum32 (ptr: Value) (num: int) =
    BitVector(num, 32<rt>)
    |> AST.num
    |> Simplify.simplifyBinOp BinOpType.ADD 32<rt> (ptr.GetExpr())
    |> Value

  let private toBytes (value: Value) =
    match value.GetExpr() with
    | Num(Value = n) -> n.ToBigInt().ToByteArray() |> Some
    | _ -> None

  let private readMemStr (sum: Summary) ptr =
    let mems = sum.OutMems
    let read ptr =
      match Map.tryFind ptr mems with
      | Some value -> toBytes value
      | None -> None
    let rec readStr ptr acc =
      match read ptr with
      | Some bytes when Array.contains 0uy bytes ->
        let str = Array.findIndex (fun x -> x = 0uy) bytes
                  |> Array.sub bytes 0 |> String.fromAsciiBytes
        acc + str
      | Some bytes ->
        let str = String.fromAsciiBytes bytes
        readStr (addNum32 ptr (String.length str)) (acc + str)
      | _ ->
        ""
    readStr ptr ""

  let private checkShellCode (sum: Summary) =
    match Map.tryFind "EBX" sum.OutRegs with
    | Some ebx ->
      checkRegs sum [| ("EAX", 0xbu); ("ECX", 0u); ("EDX", 0u) |]
      && readMemStr sum ebx |> System.IO.Path.GetFullPath = "/bin/sh"
    | None ->
      false

  let isShellCode = function
    | Error _ ->
      false
    | Ok sum ->
    match sum.SysCall with
    | [ sum ] when checkShellCode sum -> true
    | _ -> false

  let pp s =
    printsn "-------------[InRegs]-------------"
    Set.iter (fun v -> printsn $"  {v}") s.InRegs
    printsn "-------------[InMems]-------------"
    Set.iter (fun v -> printsn $"  [{v}]") s.InMems
    printsn "-------------[OutRegs]-------------"
    Map.iter (fun k v -> printsn $"  {k} = {v}") s.OutRegs
    printsn "-------------[OutMems]-------------"
    Map.iter (fun k v -> printsn $"  [{k}] = {v}") s.OutMems
    printsn "-----------------------------------"

  let summary (liftingUnit: LiftingUnit) gadget =
    gadget.Instrs
    |> List.map liftingUnit.LiftInstruction
    |> Array.concat
    |> Array.fold (State.evalStmt) State.initState
    |> getSummary
