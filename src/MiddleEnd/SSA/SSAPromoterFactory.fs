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

namespace B2R2.MiddleEnd.SSA

open B2R2
open B2R2.BinIR.SSA
open B2R2.FrontEnd
open B2R2.FrontEnd.BinFile
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.DataFlow

module private SSAPromoterFactory =
  /// Gets the variable that names the memory at the given address, if it is a
  /// known one: a stack variable, whose offset grows downward from where the
  /// stack pointer points on entry, or a global variable.
  let tryGetMemoryVar rt addr =
    match addr with
    | AddressDomain.OnStack offset ->
      let offset = -(LowUIRAddress.toFrameOffset offset)
      Some { Kind = StackVar(rt, offset); Identifier = 0 }
    | AddressDomain.Const addr ->
      Some { Kind = GlobalVar(rt, addr.ToUInt64()); Identifier = 0 }
    | _ ->
      None

  /// Gets the global variable of the given type that lies at the given
  /// address, which the constant propagation knows, in a section of the binary.
  let tryGetGlobalVar (hdl: BinHandle) rt = function
    | ConstantDomain.Const addr ->
      let addr = addr.ToUInt64()
      let isInBinary =
        if Option.isSome hdl.File.Structure then
          BinFileOps.tryFindSectionByAddr hdl.File addr |> Result.isOk
        else
          hdl.File.IsValidAddr addr
      if isInBinary then Some { Kind = GlobalVar(rt, addr); Identifier = 0 }
      else None
    | _ ->
      None

  let rec replaceLoad tryGetVar e =
    match e with
    | Load(memVar, rt, addr) ->
      match tryGetVar rt addr with
      | Some v ->
        Some(Var v)
      | None ->
        match replaceLoad tryGetVar addr with
        | Some addr -> Some(Load(memVar, rt, addr))
        | None -> None
    | ExprList exprs ->
      let exprs' = List.map (replaceLoad tryGetVar) exprs
      if List.forall Option.isNone exprs' then
        None
      else
        exprs'
        |> List.map2 Option.defaultValue exprs
        |> ExprList
        |> Some
    | Store(memVar, rt, addr, src) ->
      let addr' = replaceLoad tryGetVar addr |> Option.defaultValue addr
      let src' = replaceLoad tryGetVar src |> Option.defaultValue src
      if addr' = addr && src' = src then None
      else Some(Store(memVar, rt, addr', src'))
    | UnOp(op, rt, e) ->
      replaceLoad tryGetVar e
      |> Option.map (fun e -> UnOp(op, rt, e))
    | BinOp(op, rt, le, re) ->
      let le' = replaceLoad tryGetVar le |> Option.defaultValue le
      let re' = replaceLoad tryGetVar re |> Option.defaultValue re
      if le' = le && re' = re then None else Some(BinOp(op, rt, le', re'))
    | RelOp(op, rt, le, re) ->
      let le' = replaceLoad tryGetVar le |> Option.defaultValue le
      let re' = replaceLoad tryGetVar re |> Option.defaultValue re
      if le' = le && re' = re then None else Some(RelOp(op, rt, le', re'))
    | Ite(cond, rt, le, re) ->
      let cond' = replaceLoad tryGetVar cond |> Option.defaultValue cond
      let le' = replaceLoad tryGetVar le |> Option.defaultValue le
      let re' = replaceLoad tryGetVar re |> Option.defaultValue re
      if cond' = cond && le' = le && re' = re then None
      else Some(Ite(cond', rt, le', re'))
    | Cast(ck, rt, e) ->
      replaceLoad tryGetVar e
      |> Option.map (fun e -> Cast(ck, rt, e))
    | RoundCtrl(mode, rt, body) ->
      replaceLoad tryGetVar body
      |> Option.map (fun body -> RoundCtrl(mode, rt, body))
    | Extract(e, rt, sPos) ->
      replaceLoad tryGetVar e
      |> Option.map (fun e -> Extract(e, rt, sPos))
    | _ ->
      None

  let stmtChooser tryGetVar ((pp, stmt) as stmtInfo) =
    match stmt with
    | Phi _ ->
      None
    | Def({ Kind = MemVar } as dstMemVar, Store(memVar, rt, addrExpr, src)) ->
      let src = replaceLoad tryGetVar src |> Option.defaultValue src
      match tryGetVar rt addrExpr with
      | Some v ->
        Some(pp, Def(v, src))
      | None ->
        let addrExpr =
          replaceLoad tryGetVar addrExpr |> Option.defaultValue addrExpr
        Some(pp, Def(dstMemVar, Store(memVar, rt, addrExpr, src)))
    | Def(dstVar, e) ->
      match replaceLoad tryGetVar e with
      | Some e -> Some(pp, Def(dstVar, e))
      | None -> Some stmtInfo
    | _ ->
      Some stmtInfo

  /// Replaces the loads in the target and the condition of the given jump.
  let replaceLoadsInJump tryGetVar jmp =
    let replace e = replaceLoad tryGetVar e |> Option.defaultValue e
    match jmp with
    | IntraJmp _ -> jmp
    | IntraCJmp(cond, t, f) -> IntraCJmp(replace cond, t, f)
    | InterJmp e -> InterJmp(replace e)
    | InterCJmp(cond, t, f) -> InterCJmp(replace cond, replace t, replace f)

  /// Propagates the stack pointer through the given SSACFG.
  let propagateStackPointer hdl ssaCFG =
    let spp = SSAStackPointerPropagation hdl
    let dfa = spp :> IDataFlowComputable<_, _, _>
    dfa.Compute ssaCFG |> ignore
    spp.State

  /// Rewrites every load and store whose address the given function gives a
  /// variable for into one of that variable.
  let promote tryGetVar ssaCFG =
    for v in (ssaCFG: SSACFG).Vertices do
      v.VData.Internals.Statements
      |> Array.choose (stmtChooser tryGetVar)
      |> v.VData.Internals.UpdateStatements

  /// Defines every variable in memory where the code may write it without
  /// naming it. Any function may write a global variable, whereas a stack slot
  /// takes a pointer to it, which the function has to take first.
  let defineWrites (hdl: BinHandle) (taken: TakenSlots) ssaCFG =
    let neverChanges = function
      | GlobalVar(_, addr) -> not (LoaderOnlyMemory.mayChange hdl.File addr)
      | _ -> false
    let isReachable = function
      | StackVar(rt, offset) ->
        taken.MayReach(-offset, RegType.toByteWidth rt)
      | _ ->
        true
    MemoryWrites.define hdl.ISA.Endian neverChanges isReachable ssaCFG

  /// Propagates constants through the given SSACFG, whose stack slots are
  /// variables, from what the registers hold on entry to its function.
  let propagateConstants hdl (ssaCFG: SSACFG) =
    let provider =
      match Array.tryHead ssaCFG.Roots with
      | Some root ->
        let entry = root.VData.Internals.PPoint.Address
        RegisterInitialValueProvider.createForFunction hdl entry
      | None ->
        RegisterInitialValueProvider.create hdl
    let cp = SSAConstantPropagation(hdl, provider, false)
    (cp :> IDataFlowComputable<_, _, _>).Compute ssaCFG |> ignore
    cp.State

  /// Promotes what the code reaches through an address that a register holds
  /// too, as most architectures have no instruction that holds a whole one. A
  /// register that walks memory in a loop holds no constant once the loop is
  /// complete.
  let promoteHeld hdl taken ssaCFG dom =
    let state = propagateConstants hdl ssaCFG
    let tryGetVar rt addr = state.EvalExpr addr |> tryGetGlobalVar hdl rt
    for v in (ssaCFG: SSACFG).Vertices do
      v.VData.Internals.Statements
      |> Array.choose (function
        | pp, Jmp jmp -> Some(pp, Jmp(replaceLoadsInJump tryGetVar jmp))
        | stmtInfo -> stmtChooser tryGetVar stmtInfo)
      |> v.VData.Internals.UpdateStatements
    defineWrites hdl taken ssaCFG
    SSAForm.build ssaCFG dom

  let create hdl isComplete (observer: ISSAStackPointerObserver) =
    { new ISSAPromotable with
        member _.Promote lifted =
          let ssaCFG, dom = lifted.Graph, lifted.Dominance
          let state = propagateStackPointer hdl ssaCFG
          (* The propagation is observed on the graph it read, and before the
             form is built below over variables whose identifiers it is keyed
             under. Later than here it is unreadable. *)
          observer.Observe(ssaCFG, dom, state)
          let taken = TakenSlots(hdl, state, ssaCFG)
          let tryGetVar rt addr = state.EvalExpr addr |> tryGetMemoryVar rt
          promote tryGetVar ssaCFG
          defineWrites hdl taken ssaCFG
          (* Promotion turns stack slots into variables the phi placement that
             lifted the graph knew nothing about, and it drops every phi that
             placement left, so the form is built once more over what
             promotion leaves behind. *)
          SSAForm.build ssaCFG dom
          if isComplete then promoteHeld hdl taken ssaCFG dom else ()
          lifted }

/// Provides ways to create an SSA promoter.
type SSAPromoterFactory =
  /// Creates an SSA promoter for the given binary, which promotes the complete
  /// CFG of a function: each stack slot and each global variable whose address
  /// the code determines becomes a variable.
  static member Create(hdl: BinHandle) =
    SSAPromoterFactory.create hdl true
      { new ISSAStackPointerObserver with
          member _.Observe(_, _, _) = () }

  /// Creates an SSA promoter for the given binary, handing the stack pointer
  /// propagation it reads to the given observer. The CFG may still lack blocks,
  /// as it does while the recovery builds it, so a global variable becomes a
  /// variable only where an instruction holds its address: a CFG that lacks
  /// the way back of a loop shows a register that walks memory as a constant.
  static member Create(hdl, observer) =
    SSAPromoterFactory.create hdl false observer
