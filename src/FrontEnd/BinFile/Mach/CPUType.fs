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

namespace B2R2.FrontEnd.BinFile.Mach

open B2R2

/// Represents the CPU type.
type internal CPUType =
  | Any = 0xFFFFFFFF
  | VAX = 0x00000001
  | ROMP = 0x00000002
  | NS32032 = 0x00000004
  | NS32332 = 0x00000005
  | MC680x0 = 0x00000006
  | I386 = 0x00000007
  | X64 = 0x01000007
  | MIPS = 0x00000008
  | NS32532 = 0x00000009
  | HPPA = 0x0000000B
  | ARM = 0x0000000C
  | MC88000 = 0x0000000D
  | SPARC = 0x0000000E
  | I860 = 0x0000000F
  | I860LITTLE = 0x00000010
  | RS6000 = 0x00000011
  | POWERPC = 0x00000012
  | ABI64 = 0x01000000
  | POWERPC64 = 0x01000012
  | VEO = 0x000000FF
  | ARM64 = 0x0100000C

module internal CPUType =
  /// Returns the architecture and the word size of the given CPU type and
  /// subtype, or None when B2R2 has no ISA for them.
  let tryToArchWordSizeTuple cputype subtype =
    match cputype with
    | CPUType.I386 ->
      Some(Architecture.Intel, WordSize.Bit32)
    | CPUType.X64 ->
      Some(Architecture.Intel, WordSize.Bit64)
    | CPUType.ARM ->
      Some(Architecture.ARMv7, WordSize.Bit32)
    | CPUType.ARM64 ->
      Some(Architecture.ARMv8, WordSize.Bit64)
    | CPUType.MIPS when CPUSubType.isKnownMIPS subtype ->
      Some(Architecture.MIPS, WordSize.Bit32)
    | _ ->
      None

  let toArchWordSizeTuple cputype subtype =
    match tryToArchWordSizeTuple cputype subtype with
    | Some tuple -> tuple
    | None -> raise InvalidISAException

  /// Returns the ISA of the given CPU type and subtype in the given byte order.
  let toISA cputype subtype endian =
    let arch, wordSize = toArchWordSizeTuple cputype subtype
    match cputype with
    | CPUType.ARM ->
      let floatABI = CPUSubType.toARMFloatABI subtype
      ISA(arch, endian, wordSize, int floatABI)
    | _ ->
      ISA(arch, endian, wordSize)
