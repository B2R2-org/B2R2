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

namespace B2R2.MiddleEnd.ControlFlowGraph

open B2R2
open B2R2.ABI
open B2R2.BinIR
open B2R2.BinIR.LowUIR

/// Represents what an intra-procedural CFG knows about a function it calls,
/// summarizing the callee in place of its body. This exists per function call,
/// not per function definition. Therefore, one function can have multiple
/// `FunctionSummary` instances.
type FunctionSummary<'Stmt>(entryPoint,
                            unwindingBytes,
                            rundown,
                            isExternal,
                            returningStatus,
                            pointerWrites) =
  /// Creates a summary of a function that may write anything around where the
  /// pointers it gets point, as nothing tells otherwise.
  new(entryPoint, unwindingBytes, rundown, isExternal, returningStatus) =
    FunctionSummary(entryPoint,
                    unwindingBytes,
                    rundown,
                    isExternal,
                    returningStatus,
                    UnknownPointerWrites)

  /// Gets the entry point of this function.
  member _.EntryPoint with get(): Addr = entryPoint

  /// Gets how many bytes of the stack this function unwinds on return.
  member _.UnwindingBytes with get(): int = unwindingBytes

  /// Gets a rundown of the function in SSA form.
  member this.Rundown with get(): Rundown<'Stmt> = this.MakeRundown()

  /// Gets the statements that the summary holds: its whole rundown, or what is
  /// left of it without the jump that ends it, for a summary that makes the
  /// jump only when asked for its rundown.
  member internal _.HeldStatements with get(): 'Stmt[] = rundown

  /// Checks if this is an external function.
  member _.IsExternal with get(): bool = isExternal

  /// Gets what the non-returning function analysis found for this function.
  member _.ReturningStatus with get(): NonReturningStatus = returningStatus

  /// Gets what this function writes through the pointers it gets, such as one
  /// to an object on the stack of its caller, which the caller then no longer
  /// knows once this function returns.
  member _.PointerWrites with get(): PointerWrites = pointerWrites

  /// Makes the rundown out of the statements that the summary holds.
  abstract MakeRundown: unit -> Rundown<'Stmt>

  default _.MakeRundown() = rundown

/// Represents a rundown of a function, which is really just an array of
/// statements summarizing the function.
and Rundown<'Stmt> = 'Stmt array

/// Represents the result of the non-returning function analysis.
and NonReturningStatus =
  /// This function will never return. For example, the "exit" function should
  /// have this property.
  | NoRet
  /// Regular case: *not* no-return (i.e., this is a returning function).
  | NotNoRet
  /// Any one of these argument tests suffices to prevent a return.
  /// Store distinct tests in sorted order. An empty disjunction is NotNoRet.
  | ConditionalNoRet of (ArgLocation * NoRetCondition) list
  /// We don't know yet: we need further analyses.
  | UnknownNoRet

/// Represents which value of an argument keeps a function from returning.
and NoRetCondition =
  /// A non-zero argument does, as error exits on a non-zero status.
  | OnNonZero
  /// An argument of zero does, as a function aborts on a null pointer.
  | OnZero

/// Represents what a function writes through the pointers that it gets in its
/// argument registers.
and PointerWrites =
  /// Nothing tells what the function writes, so it may write anything around
  /// where a pointer it gets points.
  | UnknownPointerWrites
  /// The function writes through the pointer in each of the given argument
  /// registers what the extent tells, and nothing through any other.
  | PointerWritesOf of Map<RegisterID, WriteExtent>

/// Represents the bytes around where a pointer points that a function writes
/// through the pointer.
and WriteExtent =
  /// The bytes from the low offset up to, but not including, the high one,
  /// both counted from where the pointer points.
  | WrittenBytes of lo: int * hi: int
  /// Any bytes around where the pointer points, as an index or another offset
  /// leaves them unknown.
  | AnyBytes

/// Represents the summary of a function that a call goes on past, whose rundown
/// ends by jumping to where the call returns. It holds only the statements
/// before the jump, which the summaries of the calls to every function that
/// leaves its caller the same share, and where the call returns, as a big
/// binary makes millions of calls.
type internal ReturningCallSummary(entry,
                                   unwind,
                                   effects: LowUIR.Stmt[],
                                   returnAddress: Addr,
                                   addrType: RegType,
                                   isExt,
                                   status,
                                   writes) =
  inherit FunctionSummary<Stmt>(entry, unwind, effects, isExt, status, writes)

  /// Width of the return address, which takes no more room than the summary
  /// leaves unused as it is.
  let addrBits = byte addrType

  override this.MakeRundown() =
    let addrType = RegType.fromBitWidth (int addrBits)
    let target = AST.num (BitVector(returnAddress, addrType))
    let jump = AST.interjmp target InterJmpKind.Base
    Array.append this.HeldStatements [| jump |]
