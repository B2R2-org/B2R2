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

namespace B2R2.MiddleEnd.BinGraph

/// Represents an algorithm that computes the dominance of a graph.
[<Struct>]
type DominanceAlgorithm =
  /// An algorithm that computes the dominance of a graph in one shot.
  | Static of algo: StaticDominanceAlgorithm
  /// The depth-based search algorithm, which builds its dominator tree one
  /// edge at a time: DepthBasedSearchDominance. It delegates the dominance of
  /// a subgraph to the given static algorithm.
  | DepthBasedSearch of staticAlgo: StaticDominanceAlgorithm

  override this.ToString() =
    match this with
    | Static algo -> $"Static {algo}"
    | DepthBasedSearch algo -> $"DepthBasedSearch {algo}"

/// Represents an algorithm that computes the dominance of a graph in one shot.
/// Every case here names a module of the B2R2.MiddleEnd.BinGraph.Dominance
/// namespace, whose `create` function documents what the algorithm costs and
/// what it suits.
and [<Struct>] StaticDominanceAlgorithm =
  /// The simplistic iterative algorithm: IterativeDominance.
  | Iterative
  /// The unbalanced Lengauer-Tarjan algorithm: SimpleLengauerTarjanDominance.
  | SimpleLengauerTarjan
  /// The balanced Lengauer-Tarjan algorithm: LengauerTarjanDominance.
  | LengauerTarjan
  /// The Semi-NCA algorithm: SemiNCADominance.
  | SemiNCA
  /// Cooper et al.'s algorithm: CooperDominance.
  | Cooper

  override this.ToString() =
    match this with
    | Iterative -> "Iterative"
    | SimpleLengauerTarjan -> "SimpleLengauerTarjan"
    | LengauerTarjan -> "LengauerTarjan"
    | SemiNCA -> "SemiNCA"
    | Cooper -> "Cooper"

/// Represents an algorithm that computes the dominance frontiers of a graph.
[<Struct>]
type DominanceFrontierAlgorithm =
  /// Cytron et al.'s algorithm: CytronDominanceFrontier.
  | CytronFrontier
  /// Cooper et al.'s algorithm: CooperDominanceFrontier.
  | CooperFrontier

  override this.ToString() =
    match this with
    | CytronFrontier -> "CytronFrontier"
    | CooperFrontier -> "CooperFrontier"
