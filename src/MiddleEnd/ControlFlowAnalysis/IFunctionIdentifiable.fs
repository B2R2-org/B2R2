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

namespace B2R2.MiddleEnd.ControlFlowAnalysis

open B2R2

/// Represents a function identification strategy. This is used to find
/// candidate functions to analyze.
type IFunctionIdentifiable =
  /// Finds a list of candidate functions to analyze. It returns a list of
  /// addresses of the candidate functions.
  abstract Identify: unit -> Addr[]

/// Represents a function identification strategy that finds every function up
/// front, as a symbol table that names every function tells them, so that no
/// other code starts a function. Having nothing more to find, it is never an
/// incremental one.
and IExhaustiveFunctionIdentifiable =
  inherit IFunctionIdentifiable

/// Represents a function identification strategy that also finds functions in
/// what the recovery has built, such as those that only a pointer leads to.
/// The recovery holds back its gap analysis until this finds no more, since a
/// gap may hold a function yet to be found.
and IIncrementalFunctionIdentifiable =
  inherit IFunctionIdentifiable

  /// Finds more candidate functions in the given functions, which the recovery
  /// has built from every candidate found so far, along with the external
  /// functions it knows of. It returns their addresses, in the form that
  /// Identify does, and an empty array once it finds no more. The functions
  /// are valid only during the call.
  abstract IdentifyMore: recovered: Function[] -> Addr[]

/// Represents an incremental function identification strategy that keeps what
/// it has gone through, so that a round goes through only the functions that
/// the recovery has built since the last one, as long as building them is all
/// that the recovery has done since: it has built no function again and given
/// none up. What the identification finds in the rest stays what it found
/// before, but where the new functions change it, as they cover code or start
/// right past a function, which the identification keeps track of itself.
and ICumulativeFunctionIdentifiable =
  inherit IIncrementalFunctionIdentifiable

  /// Finds more candidate functions, as IdentifyMore would in every function
  /// that the recovery has built: the functions given in the last call of
  /// IdentifyMore and in the calls of this one since, which the recovery has
  /// kept as they were, so that they stay valid, and the given ones, which it
  /// has built since, in the order of their entries, leaving out external
  /// functions. It may leave out what the earlier calls found, where the
  /// recovery has started a builder since.
  abstract IdentifyMoreSince: added: Function[] -> Addr[]

/// Represents an incremental function identification strategy that also
/// guesses where functions start in what the recovery has built, on what the
/// recovery may yet find otherwise, such as code right past a call that never
/// returns as far as the recovery knows. The recovery builds a function at
/// each guess and gives it up once a function runs on into its code.
and IGuessingFunctionIdentifiable =
  inherit IIncrementalFunctionIdentifiable

  /// Guesses where more functions start in the given functions, which
  /// IdentifyMore takes in the same round, returning their addresses, and an
  /// empty array once it guesses no more. The functions are valid only during
  /// the call.
  abstract GuessMore: recovered: Function[] -> Addr[]

/// Represents a guessing function identification strategy that also tells which
/// of its guesses are wrong in what the recovery has built since, such as one
/// at what turns out to be data that a function reads. The recovery gives such
/// a guess up as it does one whose code a function runs on into.
and IRefutingFunctionIdentifiable =
  inherit IGuessingFunctionIdentifiable

  /// Finds those of the given guesses where no function starts, as the given
  /// functions tell, which the recovery has built and none of which is a guess
  /// itself, as a wrong guess may read data as code that tells anything. The
  /// functions are valid only during the call.
  abstract RefuteGuesses: proven: Function[] * guesses: Addr[] -> Addr[]

/// Represents an incremental function identification strategy that reads what
/// it needs of a function as soon as the recovery has built it, while the
/// blocks of the function still hold their instructions and statements. The
/// recovery lets those go once the function is done, so a round of
/// IdentifyMore that reads the function only then would have its blocks parse
/// and lift them again, and hold the statements again once lifted.
and IEagerFunctionIdentifiable =
  inherit IIncrementalFunctionIdentifiable

  /// Reads what the identification needs of the given function, which the
  /// recovery has just built, keeping it for the rounds of IdentifyMore to
  /// come as long as the function stays as it is. The recovery calls this on
  /// the thread that built the function while other threads build others, so
  /// calls may run at once. The function is valid only during the call.
  abstract ReadBuilt: built: Function -> unit