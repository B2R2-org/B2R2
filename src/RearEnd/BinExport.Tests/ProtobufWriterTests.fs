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

namespace B2R2.RearEnd.BinExport.Tests

open System
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2.RearEnd.BinExport

[<TestClass>]
type ProtobufWriterTests() =
  /// Returns the bytes that the given function writes.
  let bytesOf (write: ProtobufWriter -> unit) =
    let writer = ProtobufWriter()
    write writer
    writer.ToArray()

  [<TestMethod>]
  member _.``ProtobufWriter writes a varint seven bits at a time``() =
    let actual = bytesOf (fun w -> w.WriteUInt64(1, 150UL))
    CollectionAssert.AreEqual(Convert.FromHexString "089601", actual)

  [<TestMethod>]
  member _.``ProtobufWriter writes a negative int32 in ten bytes``() =
    let actual = bytesOf (fun w -> w.WriteInt32(1, -1))
    let expected = Convert.FromHexString "08ffffffffffffffffff01"
    CollectionAssert.AreEqual(expected, actual)

  [<TestMethod>]
  member _.``ProtobufWriter writes a bool as a varint``() =
    let actual = bytesOf (fun w -> w.WriteBool(4, true); w.WriteBool(5, false))
    CollectionAssert.AreEqual(Convert.FromHexString "20012800", actual)

  [<TestMethod>]
  member _.``ProtobufWriter writes a double in eight little-endian bytes``() =
    (* The field number of md_index takes five bytes of tag. *)
    let actual = bytesOf (fun w -> w.WriteDouble(93992622, 1.5))
    let expected = Convert.FromHexString "f1eac6e602000000000000f83f"
    CollectionAssert.AreEqual(expected, actual)

  [<TestMethod>]
  member _.``ProtobufWriter writes a string as its UTF-8 bytes``() =
    let actual = bytesOf (fun w -> w.WriteString(2, "testing"))
    let expected = Convert.FromHexString "120774657374696e67"
    CollectionAssert.AreEqual(expected, actual)

  [<TestMethod>]
  member _.``ProtobufWriter counts the UTF-8 bytes of a string``() =
    let actual = bytesOf (fun w -> w.WriteString(1, "\u00e9t\u00e9"))
    CollectionAssert.AreEqual(Convert.FromHexString "0a05c3a974c3a9", actual)

  [<TestMethod>]
  member _.``ProtobufWriter writes bytes after their length``() =
    let raw = Convert.FromHexString "90c3"
    let actual = bytesOf (fun w -> w.WriteBytes(5, ReadOnlySpan raw))
    CollectionAssert.AreEqual(Convert.FromHexString "2a0290c3", actual)

  [<TestMethod>]
  member _.``ProtobufWriter writes a message after its length``() =
    let actual =
      bytesOf (fun w -> w.WriteMessage(3, fun m -> m.WriteUInt64(1, 150UL)))
    CollectionAssert.AreEqual(Convert.FromHexString "1a03089601", actual)

  [<TestMethod>]
  member _.``ProtobufWriter writes sibling messages apart``() =
    let actual =
      bytesOf (fun w ->
        w.WriteMessage(3, fun m -> m.WriteUInt64(1, 150UL))
        w.WriteMessage(3, fun m -> m.WriteUInt64(1, 1UL)))
    let expected = Convert.FromHexString "1a030896011a020801"
    CollectionAssert.AreEqual(expected, actual)

  [<TestMethod>]
  member _.``ProtobufWriter writes a message inside a message``() =
    let actual =
      bytesOf (fun w ->
        w.WriteMessage(1, fun m ->
          m.WriteMessage(2, fun n -> n.WriteUInt64(1, 1UL))
          m.WriteBool(3, true)))
    CollectionAssert.AreEqual(Convert.FromHexString "0a06120208011801", actual)

  [<TestMethod>]
  member _.``ProtobufWriter writes an empty message as its tag and zero``() =
    let actual = bytesOf (fun w -> w.WriteMessage(1, ignore))
    CollectionAssert.AreEqual(Convert.FromHexString "0a00", actual)

  [<TestMethod>]
  member _.``ProtobufWriter grows past what it first holds``() =
    let raw = Array.init 1000 byte
    let actual = bytesOf (fun w -> w.WriteBytes(1, ReadOnlySpan raw))
    let expected = Array.append (Convert.FromHexString "0ae807") raw
    CollectionAssert.AreEqual(expected, actual)
