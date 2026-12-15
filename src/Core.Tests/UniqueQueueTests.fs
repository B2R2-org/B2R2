(*
  B2R2 - the Next-Generation Reversing Platform

  Copyright (c) SoftSec Lab. @ KAIST, since 2016

  Permission is hereby granted, free of charge, to any person obtaining a copy
  of this software and associated documentation files (the "Software"), to deal
  in the Software without restriction, including without limitation the rights
  to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
  copies of the Software, and to permit persons to whom the Software is
  furnished to do so, subject to the following conditions:

  The above copyright notice and this permission notice shall be included in
  all copies or substantial portions of the Software.

  THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
  IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
  FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
  AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
  LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
  OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
  THE SOFTWARE.
*)

namespace B2R2.Core.Tests

open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2.Collections

[<TestClass>]
type UniqueQueueTests() =
  [<TestMethod>]
  member _.``Peek keeps the head unique until it is dequeued``() =
    let queue = UniqueQueue<int>()
    queue.Enqueue 1
    queue.Enqueue 2
    Assert.AreEqual(1, queue.Peek())
    queue.Enqueue 1
    Assert.AreEqual(2, queue.Count)
    Assert.AreEqual(1, queue.Dequeue())
    queue.Enqueue 1
    Assert.AreEqual(2, queue.Peek())
    Assert.AreEqual(2, queue.Dequeue())
    Assert.AreEqual(1, queue.Dequeue())
