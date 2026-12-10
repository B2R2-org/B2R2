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
  | ARM64_32 = 0x0200000C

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

  let private makeISA cputype subtype endian (arch, wordSize) =
    match cputype with
    | CPUType.ARM ->
      let floatABI = CPUSubType.toARMFloatABI subtype
      ISA(arch, endian, wordSize, int floatABI)
    | _ ->
      ISA(arch, endian, wordSize)

  /// Returns the ISA of the given CPU type and subtype in the given byte order,
  /// or None when B2R2 has no ISA for them.
  let tryToISA cputype subtype endian =
    tryToArchWordSizeTuple cputype subtype
    |> Option.map (makeISA cputype subtype endian)

  /// Returns the ISA of the given CPU type and subtype in the given byte order.
  let toISA cputype subtype endian =
    match tryToISA cputype subtype endian with
    | Some isa -> isa
    | None -> raise InvalidISAException

  let private baseArchName cputype =
    match cputype with
    | CPUType.I386 -> "i386"
    | CPUType.X64 -> "x86_64"
    | CPUType.ARM -> "arm"
    | CPUType.ARM64 -> "arm64"
    | CPUType.ARM64_32 -> "arm64_32"
    | CPUType.POWERPC -> "ppc"
    | CPUType.POWERPC64 -> "ppc64"
    | CPUType.MIPS -> "mips"
    | _ -> $"cputype 0x{int cputype:x}"

  /// Returns the name Apple's tools give the architecture of the given CPU type
  /// and subtype, such as x86_64h or arm64e. A subtype they have no name for
  /// is spelled out after the name of the CPU type, since two slices of one
  /// CPU type would read alike otherwise. The capability bits in the top byte
  /// of the subtype are no part of it.
  let toArchName cputype (subtype: CPUSubType) =
    match cputype, int subtype &&& 0x00FFFFFF with
    | CPUType.X64, 8 -> "x86_64h"
    | CPUType.ARM, 6 -> "armv6"
    | CPUType.ARM, 9 -> "armv7"
    | CPUType.ARM, 11 -> "armv7s"
    | CPUType.ARM, 12 -> "armv7k"
    | CPUType.ARM64, 2 -> "arm64e"
    | CPUType.ARM64_32, 1 -> baseArchName cputype
    | (CPUType.I386 | CPUType.X64), 3 -> baseArchName cputype
    | _, 0 -> baseArchName cputype
    | _, sub -> $"{baseArchName cputype} (subtype {sub})"
