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

open B2R2
open B2R2.FrontEnd.BinLifter
open B2R2.MiddleEnd.BinGraph
open B2R2.MiddleEnd.ControlFlowGraph
open B2R2.MiddleEnd.ControlFlowAnalysis

/// Represents what a jump to a fixed address does with the code there: it
/// goes on within its function, it calls a function there as its tail, or it
/// is no jump that the recovery follows.
type internal TailCallJudgment =
  /// The jump goes on within its function: within its range, or within the
  /// parts that a compiler split off it.
  | NotTailCall
  /// The jump calls the function there as its tail.
  | TailCall
  /// The jump leaves its function for code where no function is known to
  /// start, which the recovery builds on its own as a fragment, whatever other
  /// function holds the code too. The function goes there as it would to a
  /// tail, knowing only whether the code returns, until the end of the
  /// recovery joins the fragment to the function or finds that a function
  /// starts there.
  | EntersFragment
  /// The jump leaves its function for code within its range, where no
  /// function is known to start, as the rules of the architecture tell that
  /// a function starts there, which the recovery builds on its own as a
  /// fragment, as EntersFragment does. The promotion of fragments takes the
  /// jump for one that leaves the range of its function, which ends where
  /// the fragment starts.
  | LeavesWithinRange
  /// The conditional jump leaves its function for code where no function is
  /// known to start, as the rules of the architecture tell that it may call a
  /// function there as its tail on the condition, which the recovery builds
  /// on its own as a fragment, as EntersFragment does. The promotion of
  /// fragments takes the jump for one that goes there on no condition.
  | CallsOnCondition
  /// The jump is data that decodes as one, or never comes, so the recovery
  /// follows it nowhere.
  | Unfollowed

/// Represents what a call to a fixed address does with the code there: it
/// enters a function there, it reads the PC and goes on there within its
/// function, or it reaches code that starts no function.
type internal CallJudgment =
  /// The call enters a function there, which the recovery builds.
  | EntersFunction
  /// The call reads the PC rather than calls a function: the code there goes
  /// on within the function of the call.
  | StaysWithin
  /// The call reaches code where no function starts, as in the middle of one,
  /// which the recovery builds nothing for, taking the callee for an unknown
  /// one.
  | CallsUnknown

/// Represents the rules that the CFG recovery follows where architectures
/// differ: where a call enters its callee, whether a jump calls a function as
/// its tail, whether a call calls a function at all, whether an indirect call
/// returns, which code the runtime reaches as a call raises an exception,
/// whether an indirect jump returns to the caller, which entries of a jump
/// table are holes, where a jump table ends,
/// whether callers forget the stack slots that their callees write, and
/// whether a function needs building again. Workers share the rules, so
/// the rules keep no state; what a function has to remember lives in its
/// context.
type internal ICFGRecoveryRules<'FnCtx, 'GlCtx> =
  /// Returns the address of the function that a call or a jump to the given
  /// target enters.
  abstract ToCalleeAddr:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * target: Addr
    -> Addr

  /// Judges whether the jump at jmpAddr calls a function at target as its
  /// tail.
  abstract JudgeTailCall:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * jmpAddr: Addr
    * target: Addr
    -> TailCallJudgment

  /// Checks if what the function of the given context reads as a call to the
  /// given callee refutes itself: no function starts at the callee, so no
  /// instruction that calls it starts where the call reads.
  abstract RefutesCallee:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * callee: Addr
    -> bool

  /// Judges whether the conditional jump at jmpAddr calls a function at target
  /// as its tail.
  abstract JudgeCondTailCall:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * jmpAddr: Addr
    * target: Addr
    -> TailCallJudgment

  /// Judges what the call that ends the given block does with the code at
  /// callee: it enters a function there, or reads the PC rather than calls a
  /// function, as the code at callee pops the address that the call pushes,
  /// or reaches code where no function starts.
  abstract JudgeCallee:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * ILowUIRBasicBlock
    * callee: Addr
    -> CallJudgment

  /// Finds the code that the runtime reaches as the call at callsite raises
  /// an exception, which the exception table of the binary names none of,
  /// each with the kind of edge to it: an exception fall-through edge for
  /// code that the runtime jumps to, as it does to a landing pad, and a
  /// filter edge or a termination handler edge for code that it calls.
  abstract FindExceptionHandlers:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * callsite: Addr
    -> (Addr * CFGEdgeKind)[]

  /// Finds the code that the runtime reaches as the code of the given vertex
  /// raises an exception itself, as an instruction that faults does, rather
  /// than through a call, each with the kind of edge to it, as
  /// FindExceptionHandlers tells. The rules may name the code only at the
  /// vertex where the code that may fault starts.
  abstract FindFaultHandlers:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * IVertex<LowUIRBasicBlock>
    -> (Addr * CFGEdgeKind)[]

  /// Finds the callee of the indirect call that ends the given vertex from
  /// what the code and the binary fix, such as a slot whose content the binary
  /// gives and that the code reads the target from. Returns None when the
  /// rules do not tell.
  abstract TryResolveIndirectCallee:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * IVertex<LowUIRBasicBlock>
    -> Addr option

  /// Finds the slot that the indirect call ending the given vertex loads its
  /// callee from, where the loader writes the address of a function that the
  /// binary names but does not hold, as into a slot of the GOT. Returns None
  /// when the rules do not tell.
  abstract TryFindCalleeSlot:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * IVertex<LowUIRBasicBlock>
    -> Addr option

  /// Finds where the indirect jump that ends the given vertex goes, from what
  /// the code and the binary fix, as a jump that goes farther than a branch
  /// can by an offset that the code loads from a literal pool. Returns None
  /// when the rules do not tell, and the jump is then one through a table.
  abstract TryResolveIndirectJump:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * IVertex<LowUIRBasicBlock>
    -> Addr option

  /// Judges whether the indirect call that ends the given vertex returns, along
  /// with how many bytes its callee pops when it does. Returns None when the
  /// rules do not tell.
  abstract TryJudgeIndirectReturn:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * IVertex<LowUIRBasicBlock>
    -> (NonReturningStatus * int) option

  /// Checks if the indirect jump that ends the given vertex returns to the
  /// caller of the function, as it goes back to the address that the caller
  /// left in its link register, which the instruction alone does not tell.
  abstract ReturnsThroughLink:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * IVertex<LowUIRBasicBlock>
    -> bool

  /// Finds the address that the indirect jump that ends the given vertex
  /// returns to, if the jump calls a function, as code does that leaves the
  /// address to return to in the link register itself before it jumps.
  /// Returns None when the jump calls no function.
  abstract TryFindReturnOfJump:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * IVertex<LowUIRBasicBlock>
    -> Addr option

  /// Checks if the code past the direct call that ends the given vertex
  /// refutes that the call returns there, whatever its callee does, as no code
  /// that a call returns to reads as that code does.
  abstract RefutesReturn:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * IVertex<LowUIRBasicBlock>
    -> bool

  /// Checks if the function of the given context never returns, whatever the
  /// recovery finds of its code, as one that its compiler takes to return
  /// never, although its code may return all the same.
  abstract NeverReturns: CFGBuildingContext<'FnCtx, 'GlCtx> -> bool

  /// Checks if the entries of a jump table that point to the given target are
  /// holes, which lead to no code. A compiler points the entries of the cases
  /// that never come to the end of their function, and what lies there besides
  /// padding differs by architecture.
  abstract IsJumpTableHole:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * target: Addr
    -> bool

  /// Checks if the gap at the given address, past the code that the function
  /// of the given context reaches, holds data rather than code, which gap
  /// analysis then leaves alone, as a literal pool that the function reads.
  abstract RefutesGap:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * gapAddr: Addr
    -> bool

  /// Checks if the given instruction pads code apart rather than runs, as a
  /// nop does, which lies between the pieces of the code of a function and
  /// between functions.
  abstract IsPadding: IInstruction -> bool

  /// Finds the data amid code that the function of the given context reads,
  /// such as the literals that it loads, which lies between the pieces of its
  /// code, or past them, as fill rather than a hole.
  abstract FindReadData: CFGBuildingContext<'FnCtx, 'GlCtx> -> AddrRange[]

  /// Checks if the given jump table ends before its entry at the given index,
  /// which the code of an architecture may tell where neither the entries
  /// nor the data past them do.
  abstract EndsJumpTableBefore:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * JmpTableInfo
    * idx: int
    -> bool

  /// Checks if an entry of the given jump table that holds the given target is
  /// empty, which leads nowhere and adds no edge, while the entries past it
  /// still belong to the table, as a compiler may leave the entries of the
  /// cases that a switch never takes empty.
  abstract IsEmptyJumpTableEntry:
       CFGBuildingContext<'FnCtx, 'GlCtx>
    * JmpTableInfo
    * target: Addr
    -> bool

  /// Checks if a call in the function of the given context forgets the stack
  /// slots that its callee may write through the pointers that it gets, lest
  /// the function read what a slot held before the call. Without a summary of
  /// what the callee writes, the callee may write any slot from where a pointer
  /// points up to the first slot above that saves a register.
  abstract ForgetsWrittenSlots: CFGBuildingContext<'FnCtx, 'GlCtx> -> bool

  /// Checks if the recovery follows what functions write through the pointers
  /// that they get, as it builds the function of the given context, so that
  /// callers forget only the stack slots that their callees write there.
  /// Following them costs a summary of every function, which the recovery
  /// computes one function at a time as callers need them, so only the rules
  /// of an architecture whose code needs it follow them.
  abstract TracksPointerWrites: CFGBuildingContext<'FnCtx, 'GlCtx> -> bool

  /// Checks if the code of the function that the given context builds folds a
  /// negative offset of the index of a jump table into the displacement of the
  /// load that reads an entry, as a compiler folds the smallest value of a
  /// switch, so that the table starts at the base that the load adds the
  /// displacement to. Elsewhere, a negative displacement may lead from a base
  /// that is no table, as x86 PIC code reads a table at one from the GOT.
  abstract FoldsIndexOffsetIntoLoad:
    CFGBuildingContext<'FnCtx, 'GlCtx> -> bool

  /// Checks if the recovery notes what the function of the given context does
  /// to the global variables that may hold pointers to code, which finds the
  /// functions that only such a pointer leads to, where no call frame
  /// information tells every function up front.
  abstract TracksGlobalPointers:
    CFGBuildingContext<'FnCtx, 'GlCtx> -> bool

  /// Checks if the function that the given context has built needs building
  /// again, as its code refutes what the building took for granted. Before it
  /// tells so, it notes in the context what the next building is to take
  /// instead.
  abstract RequiresRebuild: CFGBuildingContext<'FnCtx, 'GlCtx> -> bool

  /// Finds the functions to build again among the given builders, once all of
  /// them are done building, as they jump to where a function has come to
  /// light since, which they are to call as their tail.
  abstract FindFunctionsMissingTailCalls: IFunctionBuilder[] -> Addr[]

  /// Returns the addresses of the builders that finding whether to build the
  /// function of the given context again, as the two above do, reads besides
  /// its own and where the next function starts, or None if it reads more,
  /// which only going through every function at once tells.
  abstract TryFindRevisionInputs:
    CFGBuildingContext<'FnCtx, 'GlCtx> -> Addr[] option
