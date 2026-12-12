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


/// Provides the JSON text that BinExplore writes, which it writes by hand: the
/// reflection-based serializer is not there under Native AOT.
[<RequireQualifiedAccess>]
module internal B2R2.RearEnd.BinExplore.JsonText

open System.Buffers
open System.Runtime.CompilerServices
open System.Text
open System.Text.Json

[<assembly: InternalsVisibleTo("B2R2.RearEnd.BinExplore.Tests")>]
do ()

/// Returns the text of what the given function writes.
let ofWriter (write: Utf8JsonWriter -> unit) =
  let buffer = ArrayBufferWriter<byte>()
  use writer = new Utf8JsonWriter(buffer)
  write writer
  writer.Flush()
  Encoding.UTF8.GetString buffer.WrittenSpan
