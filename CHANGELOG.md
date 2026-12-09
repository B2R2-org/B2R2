# B2R2 Change Log

## 0.11.0 (2026-12-09)

### Added

- Support CFG recovery for ARM32 (ARM and Thumb), AArch64, MIPS, RISC-V,
  PowerPC, m68k, s390/s390x, SPARC, Alpha, PA-RISC, and SH4, in addition to
  x86 and x86-64 (#668, #674, #691, #694, #695, #696, #702, #703, #712, #713,
  #715).
- Support CFG recovery for Windows PE binaries built by MSVC, including x86 SEH
  and C++ exception edges, and for macOS Mach-O binaries (#722, #727).
- Find function entries in more places: MIPS .pdr, PA-RISC unwind tables,
  PPC64 function descriptors, Mach-O LC_FUNCTION_STARTS, and init/fini arrays.
- Identify functions in stripped ARM and SH4 binaries (#678, #715).
- Use the symbol table of unstripped binaries during CFG recovery (#718).
- Add a jump table benchmark check to CI for every supported architecture.
- Add front ends for Alpha, eBPF, and m68k (#556, #559).
- Add a Python bytecode front end, with a parser, disassembler, and lifter, for
  Python 3.0 through 3.15 (#394, #463).
- Add a PowerPC front end that covers 32- and 64-bit code, VLE, SPE, VSX, ISA
  3.1 prefixed instructions, and transactional memory (#437, #652).
- Support 32-bit RISC-V lifting and basic CIL lifting (#568, #564).
- Decode and lift the Intel APX, AMX, and XOP instructions, and model the x87
  FPU environment (#620, #623, #626, #642, #644).
- Add a lifter DSL, local copy propagation for lifted IR, and a low-level
  parsing API (#541, #578).
- Add assemblers for Alpha, AArch64, AVR, eBPF, CIL, EVM, m68k, PA-RISC,
  PowerPC, Python, RISC-V, s390/s390x, SH4, SPARC, and WASM, and support Thumb
  in the ARM32 assembler.
- Test every assembler against its decoder by round-tripping the whole
  encoding space (run with `dotnet test -p:FullTest=true`).
- Support editing and emitting ELF files, and add PE and Mach-O writers that
  keep the original layout (#585).
- Read more file metadata: ELF notes, extended section and symbol numbering,
  ifunc PLTs, and the PLTs of more architectures; PE x86 SEH scope tables, IAT
  bindings, and version info; Mach-O code signatures, fileset entries,
  initializer routines, linker options, and encryption info.
- Read the target OS and the ARM float ABI of a binary.
- Look up the DWARF CFA in effect at an address, and map the DWARF registers
  of more architectures.
- Carry the rounding direction in LowUIR expressions, and add transcendental
  operators, mixed-precision FMA, and round-to-odd (#569, #711, #720).
- Add B2R2.ABI with calling conventions (stack, floating-point and vector
  arguments, aggregates) and syscall tables for Windows, macOS, m68k, s390x,
  and SH4.
- Add concrete call hooks, undefined-value preservation, and ARM/MIPS decode
  modes to ConcEval, and cancellation to the executors.
- Add a weak intern table, IntervalSet.ofSeq, RingBuffer, LEB128 encoders, and
  a warning channel to Core.
- Add an interactive Transformer REPL with console and pane layouts,
  completion, mouse input, a command palette, and concrete and symbolic
  execution actions (#571, #591, #664).
- Add `b2r2 transformer` to the launcher.
- Remember user preferences in BinExplore, preload binaries given on the
  command line, and load several binaries at once with tabs and state kept per
  binary (#468, #725).

### Changed

- Upgrade to .NET 11 and pin FSharp.Core to 11.0.101 (#681).
- Move BinExplore to Avalonia 12 and FuncUI 2.0 (#684).
- Replace B2R2.FrontEnd.PPC32 with B2R2.FrontEnd.PPC, and
  B2R2.FrontEnd.RISCV64 with B2R2.FrontEnd.RISCV.
- Load a BinHandle through named factories: LoadFile, LoadFileBytes,
  LoadRawImage, and LoadEmpty (#444).
- Rename BinTranslator to Assembler, and reimplement the Intel assembler.
- Rename FunctionAbstraction to FunctionSummary, and make the CFG types plain
  graph interfaces.
- Split persistent and mutable digraphs in BinGraph, and make subgraphs and
  transposes views of their graph.
- Rename EvalState to ConcState, and share the executor machinery between
  ConcEval and SymbEval.
- Turn the ARM32 mode of ISA into flags, make BitVector and AddrRange structs,
  move Permission from BinFile to Core, and drop CILKind.
- Key relocations by slot, not by address (#586).
- Type CPU exception side effects and consolidate the SideEffect cases.
- Lift each delay slot of SPARC, SH4, and PA-RISC into its branch (#698, #700,
  #704).
- Rework jump table recovery and fix overestimated table bounds (#654, #661,
  #729).
- Redesign the Intel parser and cut its parsing time (#336, #547, #590).
- Speed up lifting and CFG recovery: reuse IR builders across block scans,
  optimize lifters, defer DWARF unwind parsing, and trim the ELF, PE, and
  Mach-O parsers (#574, #577, #579, #682).
- Fix lifter bugs found by QEMU-based validation on ARM, MIPS, and PowerPC,
  and every Intel instruction that decoded but failed to lift (#546, #641,
  #652).
- Lift previously unsupported PowerPC, s390, and SPARC instructions (#562).
- Fix Intel EVEX compressed displacement scaling, crashes on invalid EVEX
  encodings, VPERMQ lifting, MOVSXD memory parsing, and V/N.E. rows in 64-bit
  mode (#400, #424, #538, #647, #651).
- Fix the x86, x86-64, AAPCS, AAPCS64, and MIPS o32/n64 ABI register sets
  (#709).
- Fix ConcEval floating-point rounding (#690), SMOD serialization in SymbEval
  (#719), SP propagation through RoundCtrl (#724), reaching definitions in
  LowUIRSensitiveDataFlow (#528), post-dominance APIs (#458), SSA definitions
  (#501, #511), Brandes-Köpf node alignment (#535), and the load config
  directory in BinScan (#515).
- Replace the legacy Transformer action CLI with the REPL, and require plugins
  to implement ICancellableAction and IActionMetadataProvider.
- Report unknown app names in the launcher instead of raising.
- Publish NuGet packages through Trusted Publishing, and stop when the tag does
  not match the package version.
- Leave the native PDBs of SkiaSharp and HarfBuzz out of the launcher package.

## 0.10.1 (2026-06-17)

### Added

- Add a stable, format-agnostic BinFile API with format-agnostic section,
  segment, symbol, relocation, and exception types (#376).
- Add a format-agnostic DWARF module extracted from format-specific code (#376).
- Add IsPIE and IsBaseRelative properties to BinFile (#371).
- Add InterpreterPath and BinFileKind to the stable BinFile API (#376).
- Expose the ELF PHDR table address and size (#376).
- Add a code-mode and linkage section API to BinFile (#376).
- Parse x64 exception frames from PE .pdata/.xdata sections (#378).
- Parse classic (FH3) and compressed (FH4) C++ catch handlers in PE (#378).
- Parse Mach-O exception info from __eh_frame/__gcc_except_tab and compact
  unwind (#377).
- Parse Mach-O dyld fixups, resolve dyld bind library names, and support ARM64E
  fixups (#374).
- Implement basic functions and expand parser coverage for WASM (#372).
- Implement PE relocated address lookup (#375).
- Add support for recovering the CFG of a single target function (#345).
- Support function pointers in jump tables.
- Add a weak bucket table to Core and use weak buckets for LowUIR hash-consing
  (#367).
- Add getVersion to Core.
- Enable changing the font size in the GUI linear view.

### Changed

- Internalize format-specific types and build symbol, name resolver, and
  relocation lookups on the stable API (#376).
- Decouple the MiddleEnd CFG builder and BinExplore section views from
  format-specific types (#376).
- Split optional capabilities out of the IBinFile interface (#368).
- Rename the linkage table to the import table (#376).
- Suffix BinSectionKind cases with "Section" and rename several BinFile
  interfaces and predicates for clarity (#376).
- Harden BinFilePointer construction and fix the GetBoundedPointer contract
  (#373, #369).
- Refactor SSA types and refine LowUIR hash-consing APIs and AST construction
  (#367).
- Fix LowUIR parser support for SideEffect Unlock and CastKind (#366, #365).
- Refactor and clean up Core modules: BitVector, ProgramPoint, AddrRange,
  BytePattern, LEB128, SortedList helpers, UniqueQueue, and NoOverlapIntervalMap
  (#357, #358, #356, #359, #354, #360, #361, #362).
- Fix Core bugs in HexString/ByteArray.toHexString formatting, Addr zero-padding,
  AddrRange equality, and the ISA string constructor (#353, #347, #355, #346,
  #348).
- Use Mach-O initprot instead of maxprot for VM-mapped region permissions (#370).
- Remove RecoveryMission from the MiddleEnd.
- Fix Intel x64 DIV, CMPXCHG8B, and crc32 (including bitReflect temp value)
  (#340, #337, #338, #339).
- Fix FS3389 warnings (#343).
- Refactor GUI theme settings and font scaling for UI consistency.

## 0.10.0 (2026-05-19)

### Added

- Add a new Avalonia-based GUI for BinExplore.
- Add publishing scripts and platform assets for BinExplore.
- Add the MiddleEnd.Executor module with common executor and state accessor
  interfaces.
- Add a concrete executor with a revised ConcEval public API.
- Add the MiddleEnd.SymbEval module with symbolic expressions, symbolic memory,
  SMT-LIB serialization, solver integration, Z3 support, call hooks, and run
  timeout handling.
- Add static value fact extraction for LowUIR.
- Add PE section header access and section-name lookup helpers in BinFile.
- Add improved edge routing and post-processing support to the visualization
  module.

### Changed

- Replace the old BinExplore WebUI with the new native GUI.
- Refactor BinExplore sessions, tabs, toolbar, status bar, and rendering state.
- Improve BinExplore CFG, hexdump, minimap, and linear view rendering,
  navigation, caching, and synchronization.
- Refactor ConcEval around the new executor and state accessor abstractions.
- Improve FrontEnd disassembly delimiters and Intel disassembly grouping.
- Fix unmatchable register patterns caused by case mismatches.
- Make ELF symbol search stricter.
- Refactor and optimize visualization modules, including layer assignment,
  barycenter handling, edge crossing detection, and edge drawing.
- Fix visualization bugs in coordinate assignment, self-cycle edge margins, and
  edge post-processing.
- Improve visualization algorithms.
- Improve MiddleEnd error handling in basic blocks.
- Update documentation, package descriptions, and author information.

## 0.9.1 (2025-09-05)

### Added

- Support more insturctions in MIPS

### Changed

- Fix lifting errors in MIPS
- Fix Core ISA active patterns
- Publish nuget packages directly from CI
- Upgrade FsReadLine

## 0.9.0 (2025-08-28)

### Added

- Add PA-RISC 64-bit parser.
- Add s390/s390x parser.
- Add EVM CFG recovery support.
- Introduce `ExprList` expression to LowUIR and remove `Cons` and `Nil`.
- Introduce new APIs for front-end and middle-end modules.

### Changed

- Simplify LowUIR AST.
- Use and employ new coding conventions for F#.
- Use latest FsOptParse.
- Turn off local optimizer in BBLFactory.
- Update BitVector APIs.
- Fix several bugs in BinFile.
- Fix several lifting bugs.
- Rename many types in `BinFile`.

## 0.8.0 (2025-03-28)

### Added

- More instruction supports for Intel.
- Add new dominator algorithms.
- Add initial PA-RISC support.

### Changed

- Use .NET 9 (and F# 9): Our framework is not compatible with prior
  versions of .NET.
- Fix many lifting/parsing bugs.
- Refactor BinFile modules to make them more modular.
- Fix BinGraph module bugs and make it more intuitive.
- Redesign the middle-end module and now publicize it. It now uses more
  parallelism to recovery CFGs.

## 0.7.0 (2024-03-26)

### Added

- More instruction supports for Intel, AArch64, PPC, and RISCV.
- Support Intel's AT&T syntax.
- Support lazy loading of ELF metadata.
- Handle dwarf action `DW_CFA_same_value`
- Add a new rear-end module, Transformer, which allows users to transform
  binary code into another form.
- Add initial SPARC support.
- Add initial SH4 support.

### Changed

- Use .NET 8 (and F# 8): Our framework is not compatible with prior
  versions of .NET.
- Fix many lifting/parsing bugs for Intel, PPC, AArch64, and RISCV.
- Refactored many modules. Quite many modules/classes have been renamed.
- Improve XML documentation.
- Fix many bugs in the ELF parser.
- Add more unit tests.

## 0.6.0 (2022-06-29)

### Added
- More instruction supports for MIPS
- More instruction supports for Intel
- Added initial support for WASM (thanks to @kimdora)
- Added several more classes in the Core module

### Changed
- Now we use .NET 6 (and F# 6). Our framework is not compatible with .NET 5.
- Fixed MIPS exception frame parser
- Optimized ELF parser for loading callsite tables
- Fixed several bugs in Intel assembler
- Changed ConcEval's interface
- We now avoid using non-standard register sizes, such as `2<rt>` and `3<rt>`;
  we only use sizes multiple of 8 (e.g., 8, 16, 32, 64) or size 1. For those
  register variables whose size is non-standard, e.g., `FTOP` in Intel, we
  assign larger size for the variable.
- Fixed several bugs in Intel and MIPS lifters
- Fixed several bugs in BinFile module (ELF and PE)
- Fixed several bugs in the middle-end (such as tail-call detection logic, etc.)

## 0.5.0 (2021-10-22)

### Added
- Handle ELF exception frames
- Introduce new CFG recovery engine
- Introduce `BinaryPointer` type which allows accessing non-addressable region
  of binary
- Add few more instruction support for x86-64 and ARMv7
- Add a RearEnd.Launcher, which is a .NET CLI tool. You can now install B2R2 by
  typing `dotnet tool install -g B2R2.RearEnd.Launcher`
- Add support for AVR architecture

### Changed
- MiddleEnd has been largely rewritten
- Module and function names largely changed
- Hash-consing is now controlled with build macro `HASHCONS`
- MiddleEnd.ConcEval works with base address changes
- Local IR optimizer has been rewritten
- Optimized data-flow engine

## 0.4.0 (2020-05-02)

### Added
- Add support for Mach-O relocation.
- Add support for COFF object parsing.
- Add support for floating-point operations.
- Add several missing Intel instructions.
- Add a basic dataflow framework.
- Add a partial support for Intel assembler. We will fully implement Intel
  assembler in the next version.

### Changed
- Fix various liting/parsing bugs.
- Fix dominator algorithm bug.
- Fix various BinGraph bugs.
- Improve Web UI performance.
- Fix a zooming bug in the Web UI.
- Update OptParse version.
- Remove manually-encoded Intel constants, which will slightly slow down our
  front-end, but it will improve the maintanence cost.
- Clean up the REPL app, and make it more generic for future use.
- Split MiddleEnd from BinGraph.

## 0.3.1 (2020-01-11)

### Added
- Add boilerplate code for assembler.
- Add Nil to LowUIR to correctly handle cons cells.
- Handle delayed import directory table for PE files.
- Add basic EVM bytecode support.

### Changed
- Fix and refactor simple calculator language implementation.
- Fix Mach section parsing bug.
- Fix ARM translation errors.
- Remove assumption about callee names.
- Fix bitectors to generally handle arbitrary sizes.
- Fix several visualization issues.
- Rewrite completely the web user interface from scratch.

## 0.3.0 (2019-09-28)

### Added
- Add a demangler module for both Itanium and MS types.
- Add `GetNextAddrs` method to `Instruction` type.
- Add several CFG-related lenses to smoothly transform a certain graph into
  another form.
- Start supporting ARMv7 SIMD instructions.
- Add a simple REPL for LowUIR.
- Add a simple calculator language for BinExplorer.

### Changed
- Fix ARMv7 translation errors (close to stable now).
- Fix subtle errors in ELF parsing (GitHub issue #25)
- Fix visualization bugs.
- Redesign many parts in BinGraph modules and their APIs.
- Fix graph building logic to handle ARM/Thumb switching.
- Refactor WebUI modules.
- Update disassembly modules to be able to decompose assembly statements into
  pieces.

## 0.2.1 (2019-07-21)

### Added
- Add a draggable handle between WebUI panes.

### Changed
- Fix various ARMv7 parsing/lifting bugs (not yet stable, but getting there).
- Fix PE header parsing bugs (GitHub issue #23 and #24)
- Fix x86 parsing errors (GitHub issue #22)

## 0.2.0 (2019-07-11)

### Added
- Add a new style in the WebUI.
- Add a search feature in the WebUI.
- Add Mach-O fat file format support.
- Add FileViewer utility.
- Add a batch option to BinExplorer.
- Add a boilerplate assembler module.
- Add the conceval (concrete evaluation) module.

### Changed
- Rewrote BinFile modules.
- Fix bugs in the minimap handling of the WebUI.
- Clean up ROP gadget search.
- Fix a BitVector bug.
- Fix a IntervalSet bug.
- Fix various ARMv7 parsing and lifting bugs (not yet stable).
- Enable the use of external lifter.

## 0.1.1 (2019-03-22)

### Added
- Add IR/SSA-level CFG construction.
- Add boyer-moore search algorithm.
- Add support for several x86/64 instructions.

### Changed
- Fix various IR translation/parsing errors
- Clean up LowUIR side-effect types
- Update authors/contributors

## 0.1.0 (2019-02-22)

First public release.
