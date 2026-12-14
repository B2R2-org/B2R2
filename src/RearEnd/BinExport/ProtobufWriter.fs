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

namespace B2R2.RearEnd.BinExport

open System
open System.Buffers.Binary
open System.IO
open System.Runtime.CompilerServices
open System.Text

[<assembly: InternalsVisibleTo("B2R2.RearEnd.BinExport.Tests")>]
do ()

/// Provides the wire types, which tell how a field lays out its value.
[<RequireQualifiedAccess>]
module private WireType =
  /// A varint, which holds seven bits in each byte, starting from the lowest
  /// ones, and sets the top bit of every byte but the last.
  [<Literal>]
  let Varint = 0UL

  /// Eight bytes, little-endian.
  [<Literal>]
  let Fixed64 = 1UL

  /// A length in a varint, then as many bytes.
  [<Literal>]
  let LengthDelimited = 2UL

/// Represents a writer of the Protocol Buffers wire format, which lays out each
/// field as a tag, made of the field number and the wire type, and a value. A
/// message inside another goes after its length, so the writer first writes it
/// with a nested writer. Every message inside this one reuses that writer and
/// its buffer in turn.
type internal ProtobufWriter() =
  let mutable buffer: byte[] = Array.zeroCreate 256

  let mutable length = 0

  let nested = lazy ProtobufWriter()

  let ensureRoom n =
    if length + n > buffer.Length then
      Array.Resize(&buffer, max (buffer.Length * 2) (length + n))
    else
      ()

  let writeVarint (value: uint64) =
    ensureRoom 10
    let mutable value = value
    while value >= 0x80UL do
      buffer[length] <- byte value ||| 0x80uy
      length <- length + 1
      value <- value >>> 7
    buffer[length] <- byte value
    length <- length + 1

  let writeTag (field: int) wireType =
    writeVarint ((uint64 field <<< 3) ||| wireType)

  let writeSpan (bytes: ReadOnlySpan<byte>) =
    ensureRoom bytes.Length
    bytes.CopyTo(Span(buffer, length, bytes.Length))
    length <- length + bytes.Length

  /// The number of bytes written so far.
  member _.Length with get() = length

  /// The bytes written so far, which the next write may move.
  member _.Written with get() = ReadOnlySpan(buffer, 0, length)

  /// Writes the given unsigned integer as the given field.
  member _.WriteUInt64(field, value: uint64) =
    writeTag field WireType.Varint
    writeVarint value

  /// Writes the given signed integer as the given field, in two's complement.
  member _.WriteInt64(field, value: int64) =
    writeTag field WireType.Varint
    writeVarint (uint64 value)

  /// Writes the given signed integer, or an enum value, as the given field. A
  /// negative one takes ten bytes, as the wire format extends its sign to 64
  /// bits, which lets a reader take the field as int64 as well.
  member _.WriteInt32(field, value: int32) =
    writeTag field WireType.Varint
    writeVarint (uint64 (int64 value))

  /// Writes the given Boolean as the given field.
  member _.WriteBool(field, value: bool) =
    writeTag field WireType.Varint
    writeVarint (if value then 1UL else 0UL)

  /// Writes the given double as the given field.
  member _.WriteDouble(field, value: float) =
    writeTag field WireType.Fixed64
    ensureRoom 8
    BinaryPrimitives.WriteDoubleLittleEndian(Span(buffer, length, 8), value)
    length <- length + 8

  /// Writes the given bytes as the given field.
  member _.WriteBytes(field, bytes: ReadOnlySpan<byte>) =
    writeTag field WireType.LengthDelimited
    writeVarint (uint64 bytes.Length)
    writeSpan bytes

  /// Writes the given string as the given field, in UTF-8.
  member _.WriteString(field, value: string) =
    let size = Encoding.UTF8.GetByteCount value
    writeTag field WireType.LengthDelimited
    writeVarint (uint64 size)
    ensureRoom size
    Encoding.UTF8.GetBytes(value, 0, value.Length, buffer, length) |> ignore
    length <- length + size

  /// Writes as the given field the message that the given function writes.
  member _.WriteMessage(field, writeBody: ProtobufWriter -> unit) =
    let writer = nested.Value
    writer.Clear()
    writeBody writer
    writeTag field WireType.LengthDelimited
    writeVarint (uint64 writer.Length)
    writeSpan writer.Written

  /// Forgets what has been written, keeping the buffer for what comes next.
  member _.Clear() = length <- 0

  /// Returns a copy of the bytes written so far.
  member _.ToArray() = Array.sub buffer 0 length

  /// Writes the bytes written so far to the given stream.
  member _.WriteTo(stream: Stream) = stream.Write(buffer, 0, length)
