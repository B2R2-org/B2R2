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

namespace B2R2.RearEnd.ROP.Tests

open System
open System.IO
open System.IO.Compression
open Microsoft.VisualStudio.TestTools.UnitTesting
open B2R2
open B2R2.FrontEnd
open B2R2.RearEnd.ROP

[<TestClass>]
type ChainTests() =
  /// Reads the named binary out of its zip among the ELF fixtures, which live
  /// next to the BinFile tests and are reused here.
  static let readELFFixture name =
    let path =
      AppDomain.CurrentDomain.BaseDirectory
      + "../../../../../FrontEnd/BinFile.Tests/ELF/" + name + ".zip"
    use archive = ZipFile.OpenRead path
    use stream = archive.GetEntry(name).Open()
    use ms = new MemoryStream()
    stream.CopyTo ms
    ms.ToArray()

  (* popad; cld; ret *)
  static let popad = [| 0x61uy; 0xfcuy; 0xc3uy |]

  (* mov [eax+4], ecx; pop ebp; mov eax, edx; ret *)
  static let memWriter =
    [| 0x89uy; 0x48uy; 0x04uy; 0x5duy; 0x89uy; 0xd0uy; 0xc3uy |]

  (* int 0x80; ret *)
  static let int80 = [| 0xcduy; 0x80uy; 0xc3uy |]

  /// Puts each given run of bytes at its file offset of the given binary.
  static let plant (bytes: byte[]) patches =
    for offset, run in patches do
      Array.blit run 0 bytes offset (Array.length run)

  /// Returns the file offset of the flags of the given program header of
  /// elf_x86, whose program headers of 32 bytes each start at offset 52.
  static let phdrFlagsOffset index = 52 + index * 32 + 24

  static let initX86 bytes =
    ROPHandle.init (BinHandle.LoadFileBytes(bytes, ISA "x86")) 0UL

  static let initRaw code =
    ROPHandle.init (BinHandle.LoadRawImage(code, ISA "x86")) 0UL

  /// Returns the numbers of the given chain, leaving out its gadgets.
  static let numbersOf chain =
    chain
    |> Array.choose (function
      | ROPValue.Expr(Num n) -> Some(n.ToUInt32())
      | _ -> None)

  /// A chain reuses "/bin/sh" when the binary holds it, which is looked for in
  /// every readable segment. The last one of elf_x86 ends in four bytes of
  /// .bss the file does not hold, and reading them raised, so a binary without
  /// the string got an error rather than an answer. This one has no gadgets
  /// for a shell either.
  [<TestMethod>]
  member _.``Shell chain looks for its string only in file bytes test``() =
    let hdl = BinHandle.LoadFileBytes(readELFFixture "elf_x86", ISA "x86")
    let rop = ROPHandle.init hdl 0UL
    Assert.AreEqual<ROPValue[] option>(None, ROPHandle.execShell rop)

  /// A shell chain writes "/bin/sh" when the binary lacks it, then calls
  /// execve with it. Writing the string starts no shell, yet that much came
  /// back as a chain when nothing could make the call. The two gadgets the
  /// write takes are planted in the padding after frame_dummy of elf_x86, which
  /// has neither int 0x80 nor an execve import.
  [<TestMethod>]
  member _.``Shell chain needs a call besides its string test``() =
    let bytes = readELFFixture "elf_x86"
    plant bytes [ 0x11a6, popad; 0x11a9, memWriter ]
    let rop = initX86 bytes
    Assert.AreEqual<ROPValue[] option>(None, ROPHandle.execShell rop)

  /// An int 0x80 makes the call when a ret follows it, yet the ret moved ESP
  /// and EIP, so the gadget was taken for no system call. Nor was the int 0x80
  /// alone, as the gadget map holds one gadget per offset. Here int 0x80; ret
  /// is planted after __do_global_dtors_aux of elf_x86, next to the gadgets
  /// that write "/bin/sh".
  [<TestMethod>]
  member _.``Shell chain calls execve through int 0x80 and ret test``() =
    let bytes = readELFFixture "elf_x86"
    plant bytes [ 0x11a6, popad; 0x11a9, memWriter; 0x1191, int80 ]
    let chain = ROPHandle.execShell (initX86 bytes) |> Option.get
    match Array.last chain with
    | ROPValue.Gadget g -> Assert.AreEqual<uint64>(0x8049191UL, g.Offset)
    | v -> Assert.Fail $"The chain ends with {v}."
    let numbers = numbersOf chain
    Assert.AreEqual<bool>(true, Array.contains 0x6e69622fu numbers) (* /bin *)
    Assert.AreEqual<bool>(true, Array.contains 0x0068732fu numbers) (* /sh *)

  /// "/bin/sh" was looked for without the NUL that ends it, so the start of
  /// "/bin/shell" passed for it. Here that string takes the place of the
  /// build ID of elf_x86, and the chain has to write "/bin/sh" instead.
  [<TestMethod>]
  member _.``Shell chain looks for its string with the NUL test``() =
    let bytes = readELFFixture "elf_x86"
    plant bytes [ 0x11a6, popad; 0x11a9, memWriter; 0x1191, int80 ]
    plant bytes [ 0x1b8, "/bin/shell\000"B ]
    let chain = ROPHandle.execShell (initX86 bytes) |> Option.get
    let numbers = numbersOf chain
    Assert.AreEqual<bool>(false, Array.contains 0x80481b8u numbers)
    Assert.AreEqual<bool>(true, Array.contains 0x6e69622fu numbers) (* /bin *)

  /// A string the binary lacks goes to its largest writable region, which was
  /// looked for as if there were always one, so a binary with none raised.
  /// Here the read-write segment of elf_x86, its sixth, is made read-only.
  [<TestMethod>]
  member _.``Shell chain gives up a string with nowhere to write it test``() =
    let bytes = readELFFixture "elf_x86"
    plant bytes [ phdrFlagsOffset 5, BitConverter.GetBytes 4u ] (* PF_R *)
    let rop = initX86 bytes
    Assert.AreEqual<ROPValue[] option>(None, ROPHandle.execShell rop)

  /// A call to an import returned into the GOT slot that holds the address of
  /// the import, whose bytes are no code, rather than into its PLT entry.
  /// elf_x86 imports write, whose entry is at 0x8049040.
  [<TestMethod>]
  member _.``Call to an import returns into its PLT entry test``() =
    let rop = initX86 (readELFFixture "elf_x86")
    let n = ROPExpr.ofUInt32
    let chain = ROPHandle.sysWrite rop (n 1u) (n 0x804a000u) (n 4u)
    let target = chain |> Option.get |> numbersOf |> Array.head
    Assert.AreEqual<uint32>(0x8049040u, target)

  /// A chain holds the addresses of the binary loaded at the base it is given,
  /// yet the base was added only to where a string was written, not to where
  /// one was found nor to a PLT entry. Here "/bin/sh" takes the place of the
  /// build ID of elf_x86, next to the gadgets planted for the int 0x80 call.
  [<TestMethod>]
  member _.``Chain addresses are moved by the base test``() =
    let bytes = readELFFixture "elf_x86"
    plant bytes [ 0x11a6, popad; 0x1191, int80; 0x1b8, "/bin/sh\000"B ]
    let hdl = BinHandle.LoadFileBytes(bytes, ISA "x86")
    let rop = ROPHandle.init hdl 0x1000UL
    let n = ROPExpr.ofUInt32
    let write = ROPHandle.sysWrite rop (n 1u) (n 0x804a000u) (n 4u)
    let target = write |> Option.get |> numbersOf |> Array.head
    Assert.AreEqual<uint32>(0x804a040u, target)
    let shell = ROPHandle.execShell rop |> Option.get |> numbersOf
    Assert.AreEqual<bool>(true, Array.contains 0x80491b8u shell)

  /// Gadgets are looked for in every readable segment when NX is off, and the
  /// read-write one of elf_x86 ends in .bss, which reading raised for. Here
  /// its stack, the tenth segment, is made executable, and add esp, 8; pop
  /// ebx; ret of its .init, at 0x804901b, has to be found.
  [<TestMethod>]
  member _.``Gadgets are found in a binary without NX test``() =
    let bytes = readELFFixture "elf_x86"
    plant bytes [ phdrFlagsOffset 9, BitConverter.GetBytes 7u ] (* PF_RWX *)
    let rop = initX86 bytes
    let found = rop.Gadgets |> Array.exists (fun g -> g.Offset = 0x804901bUL)
    Assert.AreEqual<bool>(true, found)

  /// A write through mov [eax+4], ecx needs EAX four below the address, yet
  /// an address given as a variable had the four added to it, not taken off.
  [<TestMethod>]
  member _.``Write to a variable address takes off the offset test``() =
    let bytes = readELFFixture "elf_x86"
    plant bytes [ 0x11a6, popad; 0x11a9, memWriter ]
    let rop = initX86 bytes
    let values = [| ROPExpr.ofUInt32 0u |]
    let chain = ROPHandle.write32s rop (Var "buf") values |> Option.get
    let eax = ROPValue.Expr(Sub(Var "buf", ROPExpr.ofUInt32 4u))
    Assert.AreEqual<bool>(true, Array.contains eax chain)

  /// Instructions that end where a gadget starts are looked for as far back as
  /// the longest instruction, a bound that wrapped around below address 0 and
  /// so ended the search. Here pop esi; pop ebp; ret makes a raw image of its
  /// own.
  [<TestMethod>]
  member _.``Gadgets are found at the start of an image test``() =
    let code = [| 0x5euy; 0x5duy; 0xc3uy |]
    let rop = initRaw code
    let found = rop.Gadgets |> Array.exists (fun g -> g.Offset = 0UL)
    Assert.AreEqual<bool>(true, found)

  /// A pivot through a register set beforehand gave up after the shortest
  /// gadget that moves ESP when no gadget set its register. Here that is
  /// xchg ecx, esp; ret, while only EAX can be set, for xchg eax, esp; nop;
  /// ret at offset 3.
  [<TestMethod>]
  member _.``Stack pivot tries every gadget that moves ESP test``() =
    let code =
      Array.concat
        [ [| 0x87uy; 0xe1uy; 0xc3uy |] (* xchg ecx, esp; ret *)
          [| 0x94uy; 0x90uy; 0xc3uy |] (* xchg eax, esp; nop; ret *)
          [| 0x58uy; 0xc3uy |] (* pop eax; ret *) ]
    let rop = initRaw code
    let esp = ROPExpr.ofUInt32 0x1000u
    let chain = ROPHandle.stackPivot rop esp |> Option.get
    match Array.last chain with
    | ROPValue.Gadget g -> Assert.AreEqual<uint64>(3UL, g.Offset)
    | v -> Assert.Fail $"The chain ends with {v}."

  /// A gadget that sets registers must leave alone the ones set before it, so
  /// which gadget fits depends on them, yet the fit was remembered by the
  /// registers to set alone: a gadget found unfit once was never tried where
  /// it fits. Here open takes EAX, EBX and ECX, which pop ebx; pop eax; ret,
  /// then pop ecx; pop eax; ret set, the only order that works.
  [<TestMethod>]
  member _.``Registers are set in any order that works test``() =
    let code =
      Array.concat
        [ [| 0x5buy; 0x58uy; 0xc3uy |] (* pop ebx; pop eax; ret *)
          [| 0x59uy; 0x58uy; 0xc3uy |] (* pop ecx; pop eax; ret *)
          int80 ]
    let rop = initRaw code
    let n = ROPExpr.ofUInt32
    let chain = ROPHandle.sysOpen rop (n 0x1000u) (n 0u) |> Option.get
    let gadgets =
      chain
      |> Array.choose (function
        | ROPValue.Gadget g -> Some g.Offset
        | _ -> None)
    Assert.AreEqual<uint64 list>([ 0UL; 3UL; 6UL ], List.ofArray gadgets)

  /// A jump within an instruction, as fcos makes, splits the rest of it into
  /// paths, which a summary of one straight run cannot follow. A release
  /// build, with no type check to stop it first, failed there with a plain
  /// exception, which ended the chain search rather than leaving the gadget
  /// out.
  [<TestMethod>]
  member _.``Gadget that jumps within an instruction is left out test``() =
    let code = [| 0xd9uy; 0xffuy; 0xc3uy |] (* fcos; ret *)
    let rop = initRaw code
    let fcos = rop.Gadgets |> Array.find (fun g -> g.Offset = 0UL)
    Assert.ThrowsExactly<UnsummarizableGadgetException>(fun () ->
      Summary.summary rop.LiftingUnit fcos |> ignore)
    |> ignore
    let chain = ROPHandle.stackPivot rop (ROPExpr.ofUInt32 0x1000u)
    Assert.AreEqual<ROPValue[] option>(None, chain)

  /// An x87 multiplication is soft-float arithmetic, whose result in ST0 is
  /// an expression of about a million nodes, and a second one that reads it
  /// ran out of memory. No chain can use either, so the gadget is left out
  /// as soon as an expression grows that large.
  [<TestMethod>]
  member _.``Gadget of x87 arithmetic is left out test``() =
    let code = [| 0xd8uy; 0x08uy; 0xc3uy |] (* fmul dword ptr [eax]; ret *)
    let rop = initRaw code
    let fmul = rop.Gadgets |> Array.find (fun g -> g.Offset = 0UL)
    Assert.ThrowsExactly<UnsummarizableGadgetException>(fun () ->
      Summary.summary rop.LiftingUnit fmul |> ignore)
    |> ignore

  /// An OR with all ones is all ones, which simplifying knew only for 8, 16,
  /// 32 and 64 bits, so an OR of a set flag raised. daa ORs the carry, which
  /// stc sets.
  [<TestMethod>]
  member _.``Gadget that ORs a set flag is summarized test``() =
    let code = [| 0xf9uy; 0x27uy; 0xc3uy |] (* stc; daa; ret *)
    let rop = initRaw code
    let gadget = rop.Gadgets |> Array.find (fun g -> g.Offset = 0UL)
    let summary = Summary.summary rop.LiftingUnit gadget
    let carry = Value B2R2.BinIR.LowUIR.AST.b1
    Assert.AreEqual<Value>(carry, summary.OutRegs["CF"])

  /// A part of a register, as mov cl, bl reads, was taken from the value the
  /// register had before the gadget rather than the one it holds there, so
  /// ECX here got the low byte of EBX rather than of EAX. Temporaries left in
  /// such parts were also unfolded anew at every use, which ran for over half
  /// an hour on a gadget of a coreutils binary.
  [<TestMethod>]
  member _.``Part of a register is read as the gadget left it test``() =
    let code =
      Array.concat
        [ [| 0x89uy; 0xc3uy |] (* mov ebx, eax *)
          [| 0x88uy; 0xd9uy; 0xc3uy |] (* mov cl, bl; ret *) ]
    let rop = initRaw code
    let gadget = rop.Gadgets |> Array.find (fun g -> g.Offset = 0UL)
    let summary = Summary.summary rop.LiftingUnit gadget
    Assert.AreEqual<bool>(false, summary.InRegs.Contains "EBX")
