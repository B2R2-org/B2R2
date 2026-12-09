# Mach-O test fixtures

Each fixture is a minimal binary; the base executables are built with `clang`,
and the feature fixtures are hand-crafted to isolate one parser capability.

| Fixture | Purpose |
| --- | --- |
| `mach_x64` | Canonical x86-64 executable: metadata, sections, address space, symbols. |
| `mach_x64_stripped` | `mach_x64` with symbols stripped (defined functions gone). |
| `mach_arm64` | Minimal arm64 executable (ARM64 cpu type). |
| `mach_x64_reloc` | Classic relocations (MH_OBJECT): `TryComputeRelocationValue`. |
| `mach_x64_chained` | Chained fixups (LC_DYLD_CHAINED_FIXUPS): rebase/bind. |
| `mach_x64_dyldinfo` | Legacy dyld info (LC_DYLD_INFO) rebase/bind opcodes. |
| `mach_x64_weakbind` | Weak bind entries. |
| `mach_x64_twolevel` | Two-level namespace bind (resolves the library name). |
| `mach_arm64e_chained` | arm64e chained fixups (authenticated pointers). |
| `mach_x64_exc` | C++ try/catch: DWARF CFI in `__eh_frame` + LSDA in `__gcc_except_tab`. |
| `mach_arm64_exc` | arm64 C++: Apple compact unwind (`__unwind_info`) + LSDA. |
| `mach_x64_rpath` | Two `LC_RPATH` load commands: runtime search paths (`RunPath`). |
| `mach_x64_trie_prefix` | A dylib exporting `_foo`, `_foobar` and `_foobarbaz`, so its export trie has nodes that are terminal and a parent at once. |
| `mach_x64_weakdylib` | `LC_LOAD_WEAK_DYLIB` ahead of `LC_LOAD_DYLIB`: a dylib ordinal counts both. |
| `mach_fat_x64_arm64` | Universal binary (`FAT_MAGIC`) with an x86-64 slice and an arm64 one. |
| `mach_fat64_x64_arm64` | The same two slices behind a `FAT_MAGIC_64` header, whose table uses 64-bit offsets. |
| `mach_x64_notext` | A data-only relocatable object with no `__text` section. |
| `mach_x64_unixthread` | `LC_UNIXTHREAD` entry point (x86-64 thread state). |
| `mach_arm64_unixthread` | `LC_UNIXTHREAD` entry point (arm64 thread state). |
| `mach_i386_dyldinfo` | 32-bit `LC_DYLD_INFO_ONLY`: rebase and bind over four-byte pointers. |
| `mach_i386_reloc` | 32-bit relocations x86-64 never produces: scattered, PC-relative, plain external. |
| `mach_arm32_thumb` | ARMv7 mixing A32 and T32, with `LC_DATA_IN_CODE` and an absolute symbol. |
| `mach_arm32_datamix` | ARMv7 whose `LC_DATA_IN_CODE` ranges sit ahead of every symbol, exactly on one, between two and past the last. |
| `mach_x64_extreloc` | A non-PIE dylib relocated through the `LC_DYSYMTAB` external and local tables. |
| `mach_x64_multichain` | A fixup page holding two chains, reached through `DYLD_CHAINED_PTR_START_MULTI`. |
| `mach_x64_codesign` | A dylib carrying an ad-hoc code signature: a superblob with a code directory, an entitlements plist and a CMS blob. |
| `mach_x64_initfunc` | A non-PIE dylib naming its initializers with `__mod_init_func`, its terminators with `__mod_term_func` and one more routine with `LC_ROUTINES64`. |
| `mach_x64_initchain` | A PIE dylib whose `__mod_init_func` slots hold a chain of rebase entries rather than the addresses of the initializers themselves. |
| `mach_x64_linkeropt` | An `MH_OBJECT` naming what it needs linked with `LC_LINKER_OPTION`, the way clang's autolinking writes it, rather than with `LC_LOAD_DYLIB`. |
| `mach_x64_fileset` | An `MH_FILESET` container, as a kernel collection is: two images named by `LC_FILESET_ENTRY`, sharing one `__LINKEDIT`, plus a segment occupying no virtual memory. |
| `mach_arm64_versionmin` | An arm64 executable naming its platform with `LC_VERSION_MIN_IPHONEOS` rather than with `LC_BUILD_VERSION`. |
| `mach_x64_switch` | x86-64 switches whose tables clang lays inline in `__text`, as it does for Darwin: zero padding past a table, unreachable defaults that trap, two tables side by side, and a conditional tail call made before a frame. The CFG recovery tests read it. |

The exception fixtures exercise the two Mach-O unwinding schemes: `__eh_frame`
DWARF CFI (x64, needs a register factory) and Apple compact unwind (arm64).

## The fixtures that clang cannot build

Fifteen fixtures are written out by [`make_fixtures.py`](make_fixtures.py),
because no current toolchain produces them. An assembler always lays down
`__text` even when nothing goes in it and ld64 keeps the empty section, so a
data-only object cannot be compiled; ld64 stopped emitting `LC_UNIXTHREAD` long
ago; no SDK targets i386 or armv7 any more, which rules out 32-bit dyld info,
scattered relocations and Thumb marking; and a linker reaches for the
`LC_DYSYMTAB` relocation tables or a multi-chain fixup page only in
combinations it no longer emits. A fileset is built by `kmutil` out of a whole
kernel and its kexts, which no build of this repository has to hand, and the
real ones run to tens of megabytes. Autolinking writes `LC_LINKER_OPTION` only
for the frameworks and libraries a module map names, so pinning down every
form it can take takes a hand-written object rather than a compiled one. And
ld64 stopped emitting `LC_ROUTINES` long before it started linking everything
PIE, so no one binary it builds today both names a routine that way and leaves
its initializer pointers where the file can be read for them. A build today
names its platform with `LC_BUILD_VERSION` whichever platform that is, which
leaves the four `LC_VERSION_MIN_*` commands it replaced uncompilable as well.
A real signed binary, finally, drags a whole certificate chain in with it,
which is far too much to keep as a fixture and names a signer that expires.
Each function in the script says what its fixture is for.

```bash
python3 make_fixtures.py           # rewrite the 15 archives
python3 make_fixtures.py --check   # confirm the archives match the script
```

The rest are built with `clang` and `lipo`:

```bash
clang -arch x86_64 -o t.x64 t.c && clang -arch arm64 -o t.arm64 t.c
lipo -create t.x64 t.arm64 -output mach_fat_x64_arm64
lipo -create -fat64 t.x64 t.arm64 -output mach_fat64_x64_arm64
clang -dynamiclib -o mach_x64_trie_prefix p.c \
      -install_name /usr/lib/libprefix.dylib -arch x86_64
clang -o mach_x64_weakdylib w.c -weak-la -lb -L. -arch x86_64
```

In the last one the weak load has to come first on the command line, because
ld64 emits the dylib load commands in the order it is given them and the point
of the fixture is that the weak one takes ordinal 1.

`mach_x64_switch` is assembled from [`mach_x64_switch.s`](mach_x64_switch.s),
since what it tests hangs on exact bytes: where a table starts, what its first
entry decodes as, and which byte an entry read past a table lands on. It is
linked with ld64.lld against a stub of libSystem, so no SDK is needed:

```bash
cat > libSystem.tbd <<'TBD'
--- !tapi-tbd
tbd-version:     4
targets:         [ x86_64-macos ]
install-name:    '/usr/lib/libSystem.B.dylib'
exports:
  - targets:         [ x86_64-macos ]
    symbols:         [ dyld_stub_binder ]
...
TBD
clang -target x86_64-apple-macos13 -c mach_x64_switch.s -o mach_x64_switch.o
ld64.lld -arch x86_64 -platform_version macos 13.0 13.0 -L. -lSystem \
         -o mach_x64_switch mach_x64_switch.o
```

The linker gives each build a UUID of its own, which is the only part that
differs from one build to the next.
