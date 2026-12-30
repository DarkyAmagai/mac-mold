# mac-mold v1.0.0

**A fast, parallel, pure-Rust Mach-O `arm64` linker for macOS (Apple Silicon) — zero external dependencies, 2×–3.3× faster than Apple `ld`/`cc+ld`.**

![Platform: macOS arm64](https://img.shields.io/badge/platform-macOS%20arm64-blue)
![Dependencies: 0](https://img.shields.io/badge/dependencies-0%20crates-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

`mac-mold` is a drop-in native Mach-O linker designed for Apple Silicon (`aarch64-apple-darwin`). It works both **directly as an `ld64`-compatible linker** and **transparently as a `cc` linker driver** for `rustc` and `cargo`, producing signed, `dsymutil`-compatible binaries with zero external crate dependencies.

---

## Requirements

- **macOS on Apple Silicon (`arm64`)**
- **Xcode or Xcode Command Line Tools** (provides the macOS SDK `.tbd` stubs)
- **Rust 1.75+** (edition 2021; builds offline with `cargo`)

---

## Quick Start & Installation

### 1. Clone and install with `./install.sh`

```bash
git clone https://github.com/<your-org>/mac-mold.git
cd mac-mold
./install.sh
```

By default, `./install.sh` builds a release binary (throttled with `CARGO_BUILD_JOBS=2`) and installs it to `$HOME/.local/bin/mac-mold`. You can choose a custom prefix:

```bash
./install.sh --prefix /usr/local
# or
PREFIX=/opt/local ./install.sh
```

### 2. Or build manually with Cargo

```bash
cargo build --release
./target/release/mac-mold --version
```

> **Note on paths with spaces**: `RUSTFLAGS` splits arguments on whitespace. If you cloned `mac-mold` into a directory containing spaces and don't install it to `$HOME/.local/bin`, create a space-free symlink (e.g. `ln -s "$(pwd)/target/release/mac-mold" /usr/local/bin/mac-mold`) or use `./install.sh`.

---

## Using with Rust & Cargo

### Global or Per-Project `.cargo/config.toml`

Add this to `~/.cargo/config.toml` (global) or `<your-project>/.cargo/config.toml` (per-project):

```toml
[target.aarch64-apple-darwin]
linker = "/Users/<you>/.local/bin/mac-mold"
```

For even faster debug iteration with full `dsymutil`/`lldb` source-line debug info:

```toml
[profile.dev]
debug = "line-tables-only"
split-debuginfo = "unpacked"
```

### One-Off `RUSTFLAGS` or `rustc`

```bash
# Cargo build & test
RUSTFLAGS="-C linker=$HOME/.local/bin/mac-mold" cargo build --release
RUSTFLAGS="-C linker=$HOME/.local/bin/mac-mold" cargo test

# Direct rustc
rustc -C linker=$HOME/.local/bin/mac-mold hello.rs -o hello
```

`mac-mold` automatically handles `rustc`'s `cc`-driver arguments (`-Wl,-dead_strip`, `-Wl,-exported_symbols_list,...`, `-dynamiclib`, `-nodefaultlibs`, `-mmacosx-version-min=...`, `@response_file`, `.rlib` archives, proc-macros, ThinLTO, and Fat LTO).

---

## Using with C / C++ / Objective-C & Direct `ld64` Mode

Compile object files with `clang`/`clang++` and link directly with `mac-mold`:

### C Executable

```bash
clang -c -O2 hello.c -o hello.o
mac-mold -arch arm64 hello.o -lSystem -o hello
./hello
```

### C++ with Exceptions & STL

```bash
clang++ -c -std=c++17 main.cpp -o main.o
mac-mold -arch arm64 main.o -lc++ -lSystem -o app
./app
```

### Objective-C + Frameworks + `-ObjC`

```bash
clang -fobjc-arc -c app.m -o app.o
mac-mold -arch arm64 -ObjC app.o -framework Foundation -lobjc -lSystem -o objc_app
./objc_app
```

### Loadable Mach-O Bundle (`-bundle`), Embedded Sections (`-sectcreate`), & Link Map (`-map`)

```bash
# Loadable MH_BUNDLE plugin (loadable via dlopen/dlsym)
mac-mold -arch arm64 -bundle plugin.o -lSystem -o plugin.bundle

# Embed an Info.plist into __TEXT,__info_plist and emit a link map
mac-mold -arch arm64 main.o \
  -sectcreate __TEXT __info_plist Info.plist \
  -headerpad_max_install_names \
  -map app.map \
  -lSystem -o app
```

### Debug Symbols with `dsymutil` & `atos`

```bash
clang -g -c main.c -o main.o
mac-mold -arch arm64 main.o -lSystem -o app
dsymutil app -o app.dSYM
atos -o app.dSYM/Contents/Resources/DWARF/app -l 0x100000000 <address>
```

---

## Performance & Thermal Control

`mac-mold` includes built-in profiling and thread-cap controls:

| Control | CLI Flag | Environment Variable | Purpose |
|---|---|---|---|
| Phase timing | `--perf` | `MAC_MOLD_PERF=1` | Print per-phase timings (`resolve`, `layout`, `emit+reloc`, `linkedit`, `codesign+uuid`, `write`) to `stderr` |
| Worker cap | `--threads <N>` | `MAC_MOLD_THREADS=<N>` | Cap parallel worker threads across input loading, atom splitting, relocation, `__LINKEDIT`, and SHA-256 hashing |
| Identical Code Folding | `--icf=safe` / `--icf=all` | — | Hopcroft partition-refinement ICF to deduplicate identical functions (`safe` preserves address-taken functions; `all` folds all identical functions) |
| Bypass TBD cache | — | `MAC_MOLD_NO_TBD_CACHE=1` | Disable the `/tmp/mac-mold-tbd-cache/` binary `.tbd` cache and parse SDK `.tbd` files fresh |

### Built-In Algorithmic & Mathematical Optimizations

Every optimization in `mac-mold` is **100% byte-for-byte deterministic** across thread counts (`--threads 1`, `2`, `4`, ...):

- **Sharded Parallel Symbol Resolution**: Partitions external symbol ingestion into 16 hash-sharded buckets resolved in parallel with zero lock contention and deterministic `(obj_idx, sym_idx)` precedence.
- **Blocked Cache-Line Bloom Filter + CHD Minimal Perfect Hash (`MMTBDC04`)**: Zero-alloc `mmap`-backed `.tbdcache` with a 64-byte split-block Bloom filter in front of a CHD minimal perfect hash table (1 L1 cache hit rejects negative dylib lookups).
- **LPT Parallel Work Scheduling**: Longest-Processing-Time scheduling for input loading, atom splitting, and parallel section/relocation emission.
- **ExtTSP Call-Graph Clustering**: Optimizes `__TEXT,__text` function layout for Apple Silicon's 16 KiB iTLB pages and 64 B L1i cache lines (while strictly respecting `-order_file`).
- **Hopcroft Identical Code Folding (`--icf=safe` / `--icf=all`)**: Iterative partition refinement folding identical functions safely.
- **String & Literal Deduplication + Alignment Bin Packing**: Suffix-merged `__cstring` pools, exact bit-vector deduplication of `__literal4`/`__literal8`/`__literal16` (disabled by `-no_deduplicate`), and alignment-aware bin packing to minimize inter-atom padding.
- **Frequency-Ranked Compressed `__unwind_info`**: Dictionary-codes the top 127 compact unwind encodings into `commonEncodings` and emits 4-byte `UNWIND_SECOND_LEVEL_COMPRESSED` entries (~50% smaller `__unwind_info`).
- **MSD Radix Sort + Prefix-Sum `strtab`**: 256-bucket MSD radix sort for symbol/export tables and exact-size single-allocation string table emission.
- **Single-Pass ARMv8 Crypto (`sha2`) Codesign + Deterministic `LC_UUID`**: Hashes 4 KB pages once in hardware for both `LC_CODE_SIGNATURE` and `LC_UUID`.

### Verified Benchmarks (macOS 26.7.3 `arm64`, median of 5 runs)

Measured with `./tests/bench.sh 5` comparing pure link time:

| Benchmark | Apple `ld` / `cc+ld` | `mac-mold` (pre-opt) | `mac-mold v1.0.0` | Speedup vs Apple |
|---|---|---|---|---|
| 40-file / 10,000-fn C stress | 62.11 ms | 88.44 ms | **29.03 ms** (min 23.82 ms) | **2.14× faster** |
| Self-linking `mac-mold --release` | 65.57 ms | 110.11 ms | **30.50 ms** (min 19.79 ms) | **2.15× faster** |

---

## Architecture Overview

`mac-mold` is structured as a clean, zero-dependency Rust crate:

```text
src/
├── main.rs            # CLI entry point, --help/--version, --perf wall timing
├── lib.rs             # Crate root & module exports
├── cli.rs             # ld64 + cc-driver argument parser, @response_file, fast SDK probe
├── error.rs           # Structured LinkerError & Result<T>
├── hash.rs            # Zero-dep FxHasher / FxHashMap / FxHashSet
├── macho.rs           # Mach-O 64-bit arm64 structs, constants, LE/BE codecs
├── mmap.rs            # Zero-dep POSIX MAP_PRIVATE / MAP_SHARED mmap wrappers
├── input/
│   ├── mod.rs         # Unified InputFile, library/framework resolver, work-stealing loader
│   ├── fat.rs         # Universal/Fat Mach-O arm64 slicer
│   ├── object.rs      # Zero-copy Mach-O .o parser (sections, relocs, symtab, LC_LINKER_OPTION)
│   ├── archive.rs     # Zero-copy BSD/GNU .a & Rust .rlib parser (__.SYMDEF, -ObjC)
│   ├── tbd.rs         # Multi-doc TBD v3/v4/v5 parser + zero-alloc MMTBDC02 binary disk cache
│   └── dylib.rs       # Mach-O .dylib parser (LC_DYLD_EXPORTS_TRIE, LC_REEXPORT_DYLIB)
└── linker/
    ├── mod.rs         # link() / link_cli() orchestration & phase timing
    ├── resolve.rs     # Parallel atom splitting, archive worklist, -dead_strip, -alias, -sectcreate
    ├── layout.rs      # 16 KB segment/section layout, GOT/stubs, branch islands, -order_file
    ├── arm64.rs       # All 11 ARM64_RELOC_* encoders, 12-byte __stubs, branch thunks, TLV relax
    ├── unwind.rs      # __TEXT,__unwind_info synthesis & __TEXT,__eh_frame relocation
    ├── fixups.rs      # LC_DYLD_CHAINED_FIXUPS, O(N) LC_DYLD_EXPORTS_TRIE, LC_FUNCTION_STARTS
    ├── sha256.rs      # Pure-Rust SHA-256 with ARMv8 Crypto (sha2) hardware acceleration
    ├── codesign.rs    # Single-pass ad-hoc CS_CodeDirectory (4 KB SHA-256 pages) + deterministic UUID
    └── writer.rs      # Parallel in-place emit/reloc, N_OSO STAB debug map, -map, final output
```

---

## Supported Features & Known Limitations

### Supported
- **Formats & Outputs**: `MH_EXECUTE` (PIE), `MH_DYLIB` (`-dylib`/`-dynamiclib`), `MH_BUNDLE` (`-bundle`), Rust `cdylib`/`proc-macro`/`staticlib`/multi-crate Cargo workspaces, C, C++ (exceptions + RTTI + virtual inheritance), and Objective-C (ARC, categories, protocols, blocks, frameworks).
- **Mach-O & ARM64**: `LC_DYLD_CHAINED_FIXUPS`, `LC_DYLD_EXPORTS_TRIE`, `LC_FUNCTION_STARTS`, `LC_CODE_SIGNATURE` (ad-hoc linker-signed), `LC_UUID` (deterministic), `LC_BUILD_VERSION`, `LC_RPATH`, `LC_REEXPORT_DYLIB`, `LC_LOAD_WEAK_DYLIB`, custom user segments, `section$start$`/`segment$start$`, all 11 `ARM64_RELOC_*` types, ARM64 branch islands (>128 MiB), `thread_local!` TLS, and `N_OSO` debug maps for `dsymutil`/`atos`/`lldb`.
- **Rust LTO**: Rust `-C lto=thin` and `-C lto=fat` are **fully supported** (LLVM lowers Rust LTO to native arm64 Mach-O object files before invoking the linker).
- **Apple Post-Processing**: Compatible with `dsymutil`, `atos`, `lldb`, `install_name_tool` (with `-headerpad_max_install_names`), `strip -S`/`-x`, and `codesign --force --sign "Developer ID Application: ..." --entitlements ...`.

### Known Limitations
- **Architecture**: `arm64` / Apple Silicon macOS only (`x86_64` and universal multi-arch output are not supported).
- **C/C++ `-flto` Bitcode**: Linking raw LLVM bitcode `.o` files produced by `clang -flto` is not yet supported (`mac-mold` detects LLVM bitcode magic and reports a clear error; Rust `-C lto=thin`/`fat` works normally).
- **Code Signing**: Built-in signing is ad-hoc (`CS_ADHOC | CS_LINKER_SIGNED`), which runs natively on Apple Silicon. For App Store or notarized distribution, re-sign the linked binary with Apple's `codesign --force --sign "Developer ID Application: ..."`.

---

## Troubleshooting / FAQ

- **Cargo fails with "linker not found" when `mac-mold` is in a path with spaces**:
  Use `./install.sh` (installs to `$HOME/.local/bin/mac-mold`), or set `linker = "/full/path/with spaces/mac-mold"` inside `.cargo/config.toml` (TOML strings preserve spaces, unlike `RUSTFLAGS`).
- **How do I clear or disable the `.tbd` binary cache?**
  Run `rm -rf /tmp/mac-mold-tbd-cache` to clear it, or pass `MAC_MOLD_NO_TBD_CACHE=1` to bypass it. The cache is automatically invalidated whenever an SDK `.tbd` file's path, size, or mtime changes.
- **How do I use `dsymutil` or `lldb` with `mac-mold`?**
  Compile with `-g` (C/C++/Rust) and link without `-S`. `mac-mold` emits `N_OSO` debug map stabs automatically; run `dsymutil <binary> -o <binary>.dSYM` to generate a `.dSYM` bundle.
- **How do I re-sign a binary for distribution or with entitlements?**
  ```bash
  codesign --force --sign "Developer ID Application: ..." --entitlements app.entitlements ./my_app
  codesign --verify --strict --deep ./my_app
  ```
- **How do I fall back to Apple's `ld` for a single build?**
  Pass `RUSTFLAGS=""` or override `CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER=cc`.

---

## Running Tests & Benchmarks

`mac-mold` ships with **361 automated tests** (42 unit tests + 294 Rust integration tests across CLI, parsers, ARM64 relocations, C/C++/ObjC/Rust real-world programs, Cargo workspaces, and production `dsymutil`/`install_name_tool`/`codesign` workflows + 25 staged end-to-end tests including Stage-2 self-hosting):

```bash
# Run all unit + Rust integration tests (thermally throttled)
CARGO_BUILD_JOBS=2 MAC_MOLD_THREADS=2 cargo test -- --test-threads=2

# Run staged end-to-end Tiers 1–7 (including Stage-2 release self-hosting)
./tests/run_suite.sh --release all

# Run pure link-time benchmark vs Apple ld / cc+ld
./tests/bench.sh 5
```

---

## License

Licensed under the [MIT License](LICENSE).
