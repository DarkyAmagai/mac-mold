# macOS 26.7.3 arm64 Ground-Truth Linker Specification (`mac-mold`)

Empirical ground-truth captured on this host to guide implementation of the native Rust Mach-O arm64 linker (`mac-mold`).

---

## 1. Host & Toolchain Environment

| Component | Exact Value |
|---|---|
| **OS** | macOS `26.7.3` (Build `25G342`) |
| **Kernel** | `Darwin 25.6.0` (`RELEASE_ARM64_T6030`, `arm64`) |
| **SDK Path** | `/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk` |
| **SDK Version** | `27.3` (also referenced by `clang` as `MacOSX27.3.sdk`) |
| **Apple `ld`** | `PROGRAM:ld PROJECT:ld-27200` (TAPI `21.0.0`, LLVM LTO `21.0.0`) |
| **Apple `clang`** | `Apple clang version 21.0.0 (clang-2100.5.3.3)`, target `arm64-apple-darwin25.6.0` |
| **`rustc`** | `rustc 1.100.1 (20ddd0171 2026-11-25)` (Homebrew), host `aarch64-apple-darwin`, LLVM `23.1.7` |

---

## 2. SDK `.tbd` Stub Format (`usr/lib/libSystem.tbd`)

- **Path**: `<SDK>/usr/lib/libSystem.tbd` (symlink -> `libSystem.B.tbd`, 348,967 bytes, 3,932 lines).
  - Also note `libiconv.tbd` -> `libiconv.2.tbd`, `libc.tbd` / `libm.tbd` (symlinks to `libSystem.tbd`).
- **Format**: **TBD v4** (`--- !tapi-tbd`, `tbd-version: 4`), **multi-document YAML** (40 YAML documents in `libSystem.B.tbd` separated by `--- !tapi-tbd` and terminated by `...`).
- **Structure**:
  1. **Root document** (`install-name: '/usr/lib/libSystem.B.dylib'`, `current-version: 1359.40.3`) declares `reexported-libraries` (39 `/usr/lib/system/lib*.dylib` libraries including `libsystem_c.dylib`, `libsystem_kernel.dylib`, `libsystem_malloc.dylib`, `libsystem_pthread.dylib`, `libdyld.dylib`, `libunwind.dylib`, `libdispatch.dylib`, `libcommonCrypto.dylib`, etc.).
  2. **39 embedded sub-documents** (each starting with `--- !tapi-tbd`, having `parent-umbrella` -> `System`) contain the actual `exports` (`symbols`, `objc-classes`, etc.) for each re-exported library **inline inside `libSystem.B.tbd`** — so a linker does *not* need to chase external `.tbd` files on disk for `libSystem`'s sub-libraries if it parses all YAML documents in the file.
- **CRITICAL `targets` Matching Rule on macOS 26 / SDK 27.3**:
  - Most documents in `libSystem.B.tbd` and `libiconv.2.tbd` list:
    ```yaml
    targets: [ x86_64-macos, x86_64-maccatalyst, arm64e-macos, arm64e-maccatalyst,
               arm64e.x1-macos, arm64e.x1-maccatalyst ]
    ```
  - **Only 22 occurrences of `arm64-macos` exist in `libSystem.B.tbd`** (e.g. `libcompiler_rt`, `libdyld`, `libmacho`); the rest ONLY list `arm64e-macos`!
  - **Actionable rule**: When linking for `arm64-macos`, a TBD parser **MUST accept both `arm64-macos` AND `arm64e-macos`** in `targets` (at both document level and `exports:` entry level).
- **Special symbol prefixes in `.tbd`**:
  - `$ld$hide$osX.Y$_sym`, `$ld$weak$osX.Y$_sym` (linker directives; ignore or handle appropriately).
  - Symbols are single-quoted when containing `$` (e.g. `'_fstat$INODE64'`) and unquoted otherwise (e.g. `_malloc`, `_write`).
- **Single-dylib binding**: Even though symbols come from re-exported sub-documents (e.g., `libsystem_c.dylib`), the executable's `LC_LOAD_DYLIB` only records `/usr/lib/libSystem.B.dylib` (ordinal `1`), and all 74+ imports bind to ordinal `1` (`libSystem`).

---

## 3. Exact Linker Invocations (`clang` and `rustc`)

### 3.1 C Program (`clang -v hello.c -o hello_c`)
`clang` invokes `ld` with:
```text
ld -demangle \
   -lto_library .../libLTO.dylib \
   -no_deduplicate \
   -dynamic \
   -arch arm64 \
   -platform_version macos 26.0.0 27.3 \
   -syslibroot /Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk \
   -mllvm -enable-linkonceodr-outlining \
   -o /tmp/mac_mold_probe/hello_c \
   -L/usr/local/lib \
   <temp>/hello.o \
   -lSystem \
   .../lib/darwin/libclang_rt.osx.a
```

### 3.2 Rust Executable (`rustc hello.rs -o hello_rs`)
**Exact `argv` passed by `rustc` to the linker driver (`cc` / `-C linker=...`)**:
```text
[0]  <tmpdir>/symbols.o
[1]  hello_rs.hello.<hash>-cgu.0.rcgu.o
[2]  hello_rs.<hash>.rcgu.o
[3..21] <sysroot>/lib/rustlib/aarch64-apple-darwin/lib/lib{std,panic_unwind,object,memchr,addr2line,gimli,cfg_if,rustc_demangle,std_detect,hashbrown,rustc_std_workspace_alloc,miniz_oxide,adler2,unwind,libc,rustc_std_workspace_core,alloc,core,compiler_builtins}-<hash>.rlib
[22] -lSystem
[23] -lc
[24] -lm
[25] -arch
[26] arm64
[27] -mmacosx-version-min=11.0.0
[28] -o
[29] /tmp/mac_mold_probe/hello_rs
[30] -Wl,-dead_strip
[31] -nodefaultlibs
```

**Exact `argv` passed by `cc` to `ld`**:
```text
ld -demangle -lto_library .../libLTO.dylib -dynamic -arch arm64 \
   -platform_version macos 11.0.0 27.3 \
   -syslibroot /Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX27.3.sdk \
   -mllvm -enable-linkonceodr-outlining \
   -o /tmp/mac_mold_probe/hello_rs \
   <objects and .rlibs> \
   -lSystem -lc -lm -dead_strip
```

### 3.3 Rust `cdylib` (`rustc --crate-type cdylib`)
Additional flags passed by `rustc` to `cc`:
- `-Wl,-exported_symbols_list` `-Wl,<tmpdir>/list` -> `ld`: `-exported_symbols_list <path>`
- `-dynamiclib` -> `ld`: `-dynamic -dylib`

### 3.4 Input File Formats from `rustc`
- `.o` files: 64-bit Mach-O relocatable objects (`MH_OBJECT`, `CPU_TYPE_ARM64`).
- `.rlib` files: standard BSD `ar` archives (`!<arch>\n`) containing `__.SYMDEF`, `lib.rmeta`, `lib.rmeta-link` (skip non-Mach-O members!), and `*.rcgu.o` Mach-O objects.
- **All 11 ARM64 Mach-O relocation types observed in `hello.rs` + `libstd.rlib`**:
  1. `ARM64_RELOC_UNSIGNED` (0)
  2. `ARM64_RELOC_SUBTRACTOR` (1)
  3. `ARM64_RELOC_BRANCH26` (2)
  4. `ARM64_RELOC_PAGE21` (3)
  5. `ARM64_RELOC_PAGEOFF12` (4)
  6. `ARM64_RELOC_GOT_LOAD_PAGE21` (5)
  7. `ARM64_RELOC_GOT_LOAD_PAGEOFF12` (6)
  8. `ARM64_RELOC_POINTER_TO_GOT` (7)
  9. `ARM64_RELOC_TLVP_LOAD_PAGE21` (8)
  10. `ARM64_RELOC_TLVP_LOAD_PAGEOFF12` (9)
  11. `ARM64_RELOC_ADDEND` (10)
- **Sections emitted by `rustc` in `.o` files**:
  - `__TEXT,__text`, `__TEXT,__gcc_except_tab`, `__TEXT,__cstring`, `__TEXT,__const`, `__TEXT,__literal4`, `__TEXT,__literal8`, `__TEXT,__literal16`, `__TEXT,__eh_frame`
  - `__DATA,__const` (moved to `__DATA_CONST,__const` by linker), `__DATA,__data`, `__DATA,__bss`, `__DATA,__common`, `__DATA,__thread_vars`, `__DATA,__thread_data`, `__DATA,__thread_bss`
  - `__LD,__compact_unwind` (input-only; converted by linker into `__TEXT,__unwind_info`)

---

## 4. Reference Mach-O arm64 Executable Anatomy

### 4.1 Critical `minos` / Chained Fixups Finding
- `rustc` defaults to `-mmacosx-version-min=11.0.0`, which causes Apple `ld` to fall back to legacy `LC_DYLD_INFO_ONLY` + `__TEXT,__stub_helper` + `__DATA,__la_symbol_ptr`.
- With `minos >= 12.0` (e.g. `MACOSX_DEPLOYMENT_TARGET=12.0`) **OR** `-Wl,-fixup_chains` (verified working on macOS 26.7.3 even with `minos 11.0`!), Apple `ld` emits the much simpler modern **`LC_DYLD_CHAINED_FIXUPS` + `LC_DYLD_EXPORTS_TRIE`** layout with **no `__stub_helper` and no `__la_symbol_ptr`**.
- **Recommendation for `mac-mold`**: Always emit `LC_DYLD_CHAINED_FIXUPS` + `LC_DYLD_EXPORTS_TRIE` (works for `minos 11.0` and `12.0+` on macOS 26.7.3 arm64).

### 4.2 Mach-O Header (`mach_header_64`)
- `magic`: `0xfeedfacf` (`MH_MAGIC_64`)
- `cputype`: `0x0100000c` (`CPU_TYPE_ARM64`)
- `cpusubtype`: `0x00000000` (`CPU_SUBTYPE_ARM64_ALL`)
- `filetype`: `2` (`MH_EXECUTE`)
- `flags`: `0x00200085` (`MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL | MH_PIE`), plus `0x00800000` (`MH_HAS_TLV_DESCRIPTORS`) whenever `__DATA,__thread_vars` is present (Rust `thread_local!` sets this -> `0x00a00085`).

### 4.3 Segment Layout (16 KB Page Alignment)
All segments (`vmaddr`, `vmsize`, `fileoff`, `filesize` except `__LINKEDIT.filesize`) are **16 KB (`0x4000`) aligned**:

| # | Segment | `vmaddr` | `prot` (init/max) | `flags` | Sections (modern chained-fixups Rust binary) |
|---|---|---|---|---|---|
| 0 | `__PAGEZERO` | `0x000000000` | `0/0` (`---`) | `0x0` | none (`vmsize = 0x100000000`, `filesize = 0`) |
| 1 | `__TEXT` | `0x100000000` | `5/5` (`r-x`) | `0x0` | `__text`, `__stubs`, `__gcc_except_tab`, `__cstring`, `__const`, `__unwind_info`, `__eh_frame` |
| 2 | `__DATA_CONST` | page-aligned | `3/3` (`rw-`) | `0x10` (`SG_READ_ONLY`) | `__const`, `__got` (all external calls + GOT pointers) |
| 3 | `__DATA` | page-aligned | `3/3` (`rw-`) | `0x0` | `__data`, `__thread_vars`, `__thread_data`, `__thread_bss` (`offset=0`), `__common` (`offset=0`), `__bss` (`offset=0`) |
| 4 | `__LINKEDIT` | page-aligned | `1/1` (`r--`) | `0x0` | none; contains fixups, exports trie, function starts, data-in-code, symtab, indirect symtab, strtab, code signature |

### 4.4 `__TEXT,__stubs` Sequence (12 bytes per stub, `reserved2 = 12`)
With `LC_DYLD_CHAINED_FIXUPS`, every external function call goes through a 3-instruction stub pointing directly into `__DATA_CONST,__got`:
```asm
adrp x16, <got_entry_page>     ; 0x90000010 | page delta
ldr  x16, [x16, #<pageoff>]    ; 0xf9400210 | (pageoff / 8) << 10
br   x16                       ; 0xd61f0200
```
Section flags: `0x80000408` (`S_SYMBOL_STUBS | S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS`), `align = 2^2 (4)`, `reserved1 = <indirect_symtab_index>`, `reserved2 = 12`.

### 4.5 Required Load Commands (Modern Chained-Fixups Executable)
1. `LC_SEGMENT_64` (`__PAGEZERO`, `__TEXT`, `__DATA_CONST`, `__DATA`, `__LINKEDIT`)
2. `LC_DYLD_CHAINED_FIXUPS` (`0x80000034`)
3. `LC_DYLD_EXPORTS_TRIE` (`0x80000033`)
4. `LC_SYMTAB` (`0x2`)
5. `LC_DYSYMTAB` (`0xb`) — symbols sorted: locals (`ilocalsym`), external defined (`iextdefsym`), undefined (`iundefsym`)
6. `LC_LOAD_DYLINKER` (`0xe`) — `"/usr/lib/dyld"`
7. `LC_UUID` (`0x1b`) — 16-byte UUID
8. `LC_BUILD_VERSION` (`0x32`) — `platform = 1` (`PLATFORM_MACOS`), `minos = 11.0.0` or `12.0.0` (`(major << 16) | (minor << 8) | patch`), `sdk = 27.3.0` (`0x001b0300`), `ntools = 1` (`tool = 3` = `TOOL_LD`)
9. `LC_SOURCE_VERSION` (`0x2a`) — `0.0`
10. `LC_MAIN` (`0x80000028`) — `entryoff` = file offset of `_main` relative to `__TEXT` (`0x100000000`), `stacksize = 0`
11. `LC_LOAD_DYLIB` (`0xc`) — `/usr/lib/libSystem.B.dylib` (`timestamp = 2`, `current_version = 1359.40.3`, `compat_version = 1.0.0`) + any additional dylibs/frameworks
12. `LC_FUNCTION_STARTS` (`0x26`) — ULEB128 delta-encoded function offsets from `__TEXT`
13. `LC_DATA_IN_CODE` (`0x29`) — can be `datasize = 0`
14. `LC_CODE_SIGNATURE` (`0x1d`) — **MUST be last** in `__LINKEDIT`, 16-byte aligned `dataoff`

### 4.6 `LC_DYLD_CHAINED_FIXUPS` Binary Details
Observed on both `hello_c` and `hello_rs_12`:
- `dyld_chained_fixups_header`:
  - `fixups_version = 0`
  - `imports_format = 1` (`DYLD_CHAINED_IMPORT`: 4-byte bitfield `lib_ordinal:8 | weak_import:1 | name_offset:23`)
  - `symbols_format = 0` (uncompressed null-terminated C strings, starting with `\0`)
- `dyld_chained_starts_in_image`:
  - `seg_count` = total number of `LC_SEGMENT_64` commands (5 for Rust binary: `__PAGEZERO`, `__TEXT`, `__DATA_CONST`, `__DATA`, `__LINKEDIT`)
  - `seg_info_offset[i]` = `0` for segments without fixups (`__PAGEZERO`, `__TEXT`, `__LINKEDIT`), non-zero offset for `__DATA_CONST` and `__DATA`
- `dyld_chained_starts_in_segment`:
  - `page_size = 16384` (`0x4000`)
  - `pointer_format = 6` (`DYLD_CHAINED_PTR_64_OFFSET`)
  - `segment_offset` = file offset of segment (`0x50000` for `__DATA_CONST`, `0x54000` for `__DATA`)
  - `max_valid_pointer = 0`
  - `page_start[p]` = byte offset within page `p` of first fixup, or `0xFFFF` (`DYLD_CHAINED_PTR_START_NONE`)
- **Pointer encoding (`DYLD_CHAINED_PTR_64_OFFSET = 6`, 64-bit little-endian)**:
  - **Rebase** (`bind = 0`, bit 63 = `0`):
    - `target` (bits 0..35): **offset from `__TEXT` vmaddr (`0x100000000`)**, NOT absolute vmaddr!
    - `high8` (bits 36..43): top 8 bits (usually 0)
    - `reserved` (bits 44..50): 0
    - `next` (bits 51..62): delta to next fixup in **4-byte strides** (`0` = end of chain)
  - **Bind** (`bind = 1`, bit 63 = `1`):
    - `ordinal` (bits 0..23): index into `dyld_chained_import` table
    - `addend` (bits 24..31): signed 8-bit addend
    - `reserved` (bits 32..50): 0
    - `next` (bits 51..62): delta to next fixup in **4-byte strides** (`0` = end of chain)

### 4.7 `LC_CODE_SIGNATURE` Ad-Hoc Linker-Signed Requirement (Mandatory on arm64!)
macOS arm64 **kills (`SIGKILL` / `Code Signature Invalid`) any unsigned binary** at `execve` time. `mac-mold` MUST emit a valid ad-hoc SHA-256 CodeDirectory in `LC_CODE_SIGNATURE`:
- **Endianness**: **Big-endian** throughout `CS_SuperBlob` and `CS_CodeDirectory`!
- **Alignment**: `dataoff` is 16-byte aligned; `LC_CODE_SIGNATURE` extends to exact EOF (`__LINKEDIT.filesize = (dataoff + datasize) - linkedit.fileoff`).
- **`CS_SuperBlob`**:
  - `magic = 0xfade0cc0` (`CSMAGIC_EMBEDDED_SIGNATURE`)
  - `count = 1`
  - `BlobIndex[0] = { type = 0 (CSSLOT_CODEDIRECTORY), offset = 20 }`
- **`CS_CodeDirectory` (v0x20400)**:
  - `magic = 0xfade0c02` (`CSMAGIC_CODEDIRECTORY`)
  - `version = 0x00020400`
  - `flags = 0x00020002` (`CS_ADHOC | CS_LINKER_SIGNED`)
  - `nSpecialSlots = 0`
  - `hashSize = 32`, `hashType = 2` (`CS_HASHTYPE_SHA256`)
  - `pageSize = 12` (**`2^12 = 4096` bytes** — code signature hashes 4 KB pages even though arm64 VM pages are 16 KB!)
  - `codeLimit = dataoff` (total bytes before `LC_CODE_SIGNATURE`)
  - `nCodeSlots = ceil(codeLimit / 4096)`
  - `identOffset` -> null-terminated basename of output binary (e.g. `"hello_rs\0"`)
  - `execSegBase = 0`, `execSegLimit = <__TEXT filesize or __text size>`, `execSegFlags = 0x1` (`CS_EXECSEG_MAIN_BINARY`, `0x0` for dylibs)
  - Followed by `nCodeSlots` raw 32-byte SHA-256 digests of each 4096-byte chunk of `[0 .. codeLimit)` (last chunk is truncated at `codeLimit`, not zero-padded).

---

## 5. Common Rust / macOS Linker Flags to Support

| Driver (`cc`) / `rustc` Flag | Direct `ld` Flag | Notes |
|---|---|---|
| `-arch arm64` | `-arch arm64` | Target architecture |
| `-o <path>` | `-o <path>` | Output path |
| `-L<dir>` / `-L <dir>` | `-L<dir>` | Library search path |
| `-l<name>` | `-l<name>` | Search `lib<name>.tbd`, `lib<name>.dylib`, `lib<name>.a` (e.g. `-lSystem`, `-lc`, `-lm`, `-liconv`, `-lz`) |
| `-F<dir>` | `-F<dir>` | Framework search path |
| `-framework <Name>` | `-framework <Name>` | Search `<Name>.framework/<Name>.tbd` or `<Name>` (e.g. `Security`, `CoreFoundation`) |
| `-mmacosx-version-min=X.Y.Z` | `-platform_version macos <min> <sdk>` | Sets `LC_BUILD_VERSION` |
| `-isysroot <sdk>` | `-syslibroot <sdk>` | Default via `xcrun --show-sdk-path` if omitted |
| `-Wl,<arg1>,<arg2>` | `<arg1> <arg2>` | Unwrap comma-separated linker args if invoked as `-C linker=mac-mold` |
| `-Wl,-dead_strip` | `-dead_strip` | GC unreachable atoms/sections |
| `-Wl,-exported_symbols_list,<f>` | `-exported_symbols_list <f>` | Used by `rustc` for `cdylib` / `proc-macro` |
| `-dynamiclib` | `-dylib` | Produce `MH_DYLIB` instead of `MH_EXECUTE` |
| `-filelist <f>` | `-filelist <f>` | Newline-separated object file list (used by Cargo/Xcode for large links) |
| `-nodefaultlibs`, `-demangle`, `-no_deduplicate`, `-lto_library <p>`, `-mllvm <x>`, `-dynamic` | (same / ignore) | Accept and ignore cleanly when passed by `rustc` or `clang` |
| `@<response_file>` | `@<response_file>` | Expand response files (used by `rustc` when command line is long) |
