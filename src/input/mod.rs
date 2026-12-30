//! Unified Mach-O / macOS linker input parsers and parallel loader.

pub mod archive;
pub mod dylib;
pub mod fat;
pub mod object;
pub mod tbd;

pub use archive::{Archive, ArchiveMember};
pub use dylib::DylibFile;
pub use fat::{extract_arm64_slice, is_fat_binary};
pub use object::{InputSection, InputSymbol, ObjectFile, Reloc};
pub use tbd::TbdLibrary;

use std::ops::{Deref, Range};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use crate::error::{LinkerError, Result};
use crate::macho::{MachHeader64, MH_DYLIB, MH_MAGIC_64, MH_OBJECT};
use crate::mmap::MappedFile;

const MH_DYLIB_STUB: u32 = 0x9;

/// Returns `true` if `data` starts with raw LLVM bitcode (`BC\xc0\xde`) or a
/// Darwin LLVM bitcode wrapper (`0x0b17c0de` little-endian).
#[inline]
pub fn is_llvm_bitcode(data: &[u8]) -> bool {
    data.len() >= 4
        && (data[..4] == [b'B', b'C', 0xc0, 0xde] || data[..4] == [0xde, 0xc0, 0x17, 0x0b])
}

/// Zero-copy backing buffer for linker input files (either a read-only `mmap`
/// or an owned heap buffer).
#[derive(Clone)]
pub enum InputBytes {
    Mmap(Arc<MappedFile>),
    Owned(Arc<[u8]>),
}

impl std::fmt::Debug for InputBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Mmap(m) => write!(f, "InputBytes::Mmap({} bytes)", m.len()),
            Self::Owned(b) => write!(f, "InputBytes::Owned({} bytes)", b.len()),
        }
    }
}

impl Deref for InputBytes {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        match self {
            Self::Mmap(m) => m.as_slice(),
            Self::Owned(b) => b,
        }
    }
}

impl AsRef<[u8]> for InputBytes {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self
    }
}

impl From<Arc<MappedFile>> for InputBytes {
    #[inline]
    fn from(m: Arc<MappedFile>) -> Self {
        Self::Mmap(m)
    }
}

impl From<Arc<[u8]>> for InputBytes {
    #[inline]
    fn from(b: Arc<[u8]>) -> Self {
        Self::Owned(b)
    }
}

impl From<Vec<u8>> for InputBytes {
    #[inline]
    fn from(v: Vec<u8>) -> Self {
        Self::Owned(Arc::from(v))
    }
}

/// Zero-copy byte slice into an [`InputBytes`] backing buffer (e.g. a section
/// inside an `mmap`-backed `.o` or `.rlib` archive).
#[derive(Clone)]
pub struct InputSlice {
    backing: InputBytes,
    range: Range<usize>,
}

impl InputSlice {
    /// An empty slice with zero heap allocation.
    #[inline]
    pub fn empty() -> Self {
        Self {
            backing: InputBytes::Owned(Arc::from(&[][..])),
            range: 0..0,
        }
    }

    #[inline]
    pub fn new(backing: InputBytes, range: Range<usize>) -> Self {
        Self { backing, range }
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.backing[self.range.clone()]
    }
}

impl Deref for InputSlice {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl AsRef<[u8]> for InputSlice {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl std::fmt::Debug for InputSlice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "InputSlice({} bytes)", self.range.len())
    }
}

/// A parsed linker input file (`.o`, `.a`/`.rlib`, `.dylib`, or `.tbd`).
#[derive(Debug, Clone)]
pub enum InputFile {
    Object(ObjectFile),
    Archive(Archive),
    Dylib(DylibFile),
}

impl InputFile {
    pub fn path(&self) -> &Path {
        match self {
            Self::Object(o) => &o.path,
            Self::Archive(a) => &a.path,
            Self::Dylib(d) => &d.path,
        }
    }
}

/// Resolve `-l<name>` across library search paths and optional `syslibroot`.
///
/// Follows Apple `ld64` precedence:
/// - When `search_paths_first` is `true` (default): in each search directory,
///   checks `lib<name>.tbd`, `lib<name>.dylib`, then `lib<name>.a`.
/// - When `search_paths_first` is `false`: checks `.tbd`/`.dylib` across all
///   directories first, then `.a` across all directories.
pub fn resolve_library_path(
    name: &str,
    search_paths: &[PathBuf],
    syslibroot: Option<&Path>,
    search_paths_first: bool,
) -> Result<PathBuf> {
    let dirs = expand_search_dirs(search_paths, syslibroot);

    // Support `-l:<exact_filename>` or `-lfoo.o` style if ever passed.
    if let Some(exact) = name.strip_prefix(':') {
        for dir in &dirs {
            let candidate = dir.join(exact);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
        return Err(LinkerError::LibraryNotFound {
            name: name.to_string(),
            searched: dirs,
        });
    }

    let tbd_name = format!("lib{}.tbd", name);
    let dylib_name = format!("lib{}.dylib", name);
    let archive_name = format!("lib{}.a", name);

    if search_paths_first {
        for dir in &dirs {
            for fname in [&tbd_name, &dylib_name, &archive_name] {
                let candidate = dir.join(fname);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
    } else {
        for dir in &dirs {
            for fname in [&tbd_name, &dylib_name] {
                let candidate = dir.join(fname);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
        for dir in &dirs {
            let candidate = dir.join(&archive_name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }

    Err(LinkerError::LibraryNotFound {
        name: name.to_string(),
        searched: dirs,
    })
}

/// Resolve `-framework <name>` across framework search paths and optional `syslibroot`.
///
/// Searches `<dir>/<name>.framework/<name>.tbd`, `<dir>/<name>.framework/<name>`,
/// and `Versions/Current/` variants.
pub fn resolve_framework_path(
    name: &str,
    framework_search_paths: &[PathBuf],
    syslibroot: Option<&Path>,
) -> Result<PathBuf> {
    let dirs = expand_search_dirs(framework_search_paths, syslibroot);

    for dir in &dirs {
        let fw_dir = dir.join(format!("{}.framework", name));
        let candidates = [
            fw_dir.join(format!("{}.tbd", name)),
            fw_dir.join(name),
            fw_dir.join("Versions/Current").join(format!("{}.tbd", name)),
            fw_dir.join("Versions/Current").join(name),
        ];
        for candidate in candidates {
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }

    Err(LinkerError::FrameworkNotFound {
        name: name.to_string(),
        searched: dirs,
    })
}

/// Expand search directories with `syslibroot` prefixing (matching `ld64`:
/// for each absolute path not already under `syslibroot`, check `<syslibroot><dir>`
/// first, then `<dir>`).
fn expand_search_dirs(search_paths: &[PathBuf], syslibroot: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs = Vec::with_capacity(search_paths.len() * 2);
    for dir in search_paths {
        if let Some(root) = syslibroot {
            if dir.is_absolute() && !dir.starts_with(root) {
                if let Ok(rel) = dir.strip_prefix("/") {
                    let rooted = root.join(rel);
                    if !dirs.contains(&rooted) {
                        dirs.push(rooted);
                    }
                }
            }
        }
        if !dirs.contains(dir) {
            dirs.push(dir.clone());
        }
    }
    dirs
}

/// Load and parse a single input file, auto-detecting `.tbd`, `.a`/`.rlib`,
/// `.o`, or `.dylib` (including universal/fat binaries) by content magic.
///
/// Uses the binary disk cache for `.tbd` files and read-only `mmap` for binary
/// inputs to avoid full-file heap copies.
pub fn load_input_file(path: &Path) -> Result<InputFile> {
    // Fast path for `.tbd` files: check binary cache before opening/mmapping the text file.
    if path.extension().and_then(|e| e.to_str()) == Some("tbd") {
        let tbd = TbdLibrary::parse_file(path)?;
        return Ok(InputFile::Dylib(DylibFile::from_tbd(tbd)));
    }

    let mapped = MappedFile::open(path).map_err(|e| LinkerError::io(path, e))?;

    // 1. Text-based stub without `.tbd` extension.
    if is_tbd_bytes(&mapped, path) {
        let tbd = TbdLibrary::parse_file(path)?;
        return Ok(InputFile::Dylib(DylibFile::from_tbd(tbd)));
    }

    // 2. Static archive (.a / .rlib) — zero-copy mmap backing!
    if mapped.starts_with(archive::ARCHIVE_MAGIC) {
        let ar = Archive::parse_mapped(Arc::new(mapped), path)?;
        return Ok(InputFile::Archive(ar));
    }

    // 3. Unwrap fat/universal container if present.
    if is_llvm_bitcode(&mapped) {
        return Err(LinkerError::invalid_macho(
            path,
            "input file is LLVM bitcode (-flto); LTO bitcode objects require libLTO or compiling without -flto",
        ));
    }
    let mapped_arc = Arc::new(mapped);
    let mapped_slice: &[u8] = &mapped_arc;
    let slice = extract_arm64_slice(mapped_slice, path)?;
    if is_llvm_bitcode(slice) {
        return Err(LinkerError::invalid_macho(
            path,
            "input slice is LLVM bitcode (-flto); LTO bitcode objects require libLTO or compiling without -flto",
        ));
    }
    let slice_start = slice.as_ptr() as usize - mapped_slice.as_ptr() as usize;
    let slice_range = slice_start..(slice_start + slice.len());

    if slice.starts_with(archive::ARCHIVE_MAGIC) {
        let ar = Archive::parse(slice, path)?;
        return Ok(InputFile::Archive(ar));
    }

    // 4. Mach-O 64-bit object or dylib (zero-copy mmap backing for MH_OBJECT).
    if let Some(hdr) = MachHeader64::read_from(slice, 0) {
        if hdr.magic == MH_MAGIC_64 {
            return match hdr.filetype {
                MH_OBJECT => Ok(InputFile::Object(ObjectFile::parse_from_backing(
                    InputBytes::Mmap(mapped_arc),
                    slice_range,
                    path,
                    None,
                )?)),
                MH_DYLIB | MH_DYLIB_STUB => Ok(InputFile::Dylib(DylibFile::parse(slice, path)?)),
                other => Err(LinkerError::invalid_macho(
                    path,
                    format!("unsupported Mach-O input filetype {}", other),
                )),
            };
        }
    }

    Err(LinkerError::invalid_macho(
        path,
        "unrecognized input file format",
    ))
}

/// Parse an owned in-memory input buffer into an [`InputFile`] (zero-copy for archives).
pub fn parse_input_owned(data: Vec<u8>, path: &Path) -> Result<InputFile> {
    // 1. Check for text-based stub (.tbd v3/v4 YAML or v5 JSON).
    if is_tbd_bytes(&data, path) {
        let text = std::str::from_utf8(&data)
            .map_err(|_| LinkerError::invalid_tbd(path, "TBD file is not valid UTF-8"))?;
        let tbd = TbdLibrary::parse(text, path)?;
        return Ok(InputFile::Dylib(DylibFile::from_tbd(tbd)));
    }

    // 2. Static archive (.a / .rlib) — pass owned buffer directly to avoid copying.
    if data.starts_with(archive::ARCHIVE_MAGIC) {
        let ar = Archive::parse_owned(data, path)?;
        return Ok(InputFile::Archive(ar));
    }

    // 3. Unwrap fat/universal container if present.
    if is_llvm_bitcode(&data) {
        return Err(LinkerError::invalid_macho(
            path,
            "input file is LLVM bitcode (-flto); LTO bitcode objects require libLTO or compiling without -flto",
        ));
    }
    let slice = extract_arm64_slice(&data, path)?;
    if is_llvm_bitcode(slice) {
        return Err(LinkerError::invalid_macho(
            path,
            "input slice is LLVM bitcode (-flto); LTO bitcode objects require libLTO or compiling without -flto",
        ));
    }

    if slice.starts_with(archive::ARCHIVE_MAGIC) {
        let ar = Archive::parse(slice, path)?;
        return Ok(InputFile::Archive(ar));
    }

    // 4. Mach-O 64-bit object or dylib.
    if let Some(hdr) = MachHeader64::read_from(slice, 0) {
        if hdr.magic == MH_MAGIC_64 {
            return match hdr.filetype {
                MH_OBJECT => Ok(InputFile::Object(ObjectFile::parse(slice, path)?)),
                MH_DYLIB | MH_DYLIB_STUB => Ok(InputFile::Dylib(DylibFile::parse(slice, path)?)),
                other => Err(LinkerError::invalid_macho(
                    path,
                    format!("unsupported Mach-O input filetype {}", other),
                )),
            };
        }
    }

    Err(LinkerError::invalid_macho(
        path,
        "unrecognized input file format",
    ))
}

/// Parse a borrowed in-memory input buffer into an [`InputFile`].
pub fn parse_input_bytes(data: &[u8], path: &Path) -> Result<InputFile> {
    // 1. Check for text-based stub (.tbd v3/v4 YAML or v5 JSON).
    if is_tbd_bytes(data, path) {
        let text = std::str::from_utf8(data)
            .map_err(|_| LinkerError::invalid_tbd(path, "TBD file is not valid UTF-8"))?;
        let tbd = TbdLibrary::parse(text, path)?;
        return Ok(InputFile::Dylib(DylibFile::from_tbd(tbd)));
    }

    // 2. Unwrap fat/universal container if present.
    if is_llvm_bitcode(data) {
        return Err(LinkerError::invalid_macho(
            path,
            "input file is LLVM bitcode (-flto); LTO bitcode objects require libLTO or compiling without -flto",
        ));
    }
    let slice = extract_arm64_slice(data, path)?;
    if is_llvm_bitcode(slice) {
        return Err(LinkerError::invalid_macho(
            path,
            "input slice is LLVM bitcode (-flto); LTO bitcode objects require libLTO or compiling without -flto",
        ));
    }

    // 3. Static archive (.a / .rlib).
    if slice.starts_with(archive::ARCHIVE_MAGIC) {
        let ar = Archive::parse(slice, path)?;
        return Ok(InputFile::Archive(ar));
    }

    // 4. Mach-O 64-bit object or dylib.
    if let Some(hdr) = MachHeader64::read_from(slice, 0) {
        if hdr.magic == MH_MAGIC_64 {
            return match hdr.filetype {
                MH_OBJECT => Ok(InputFile::Object(ObjectFile::parse(slice, path)?)),
                MH_DYLIB | MH_DYLIB_STUB => Ok(InputFile::Dylib(DylibFile::parse(slice, path)?)),
                other => Err(LinkerError::invalid_macho(
                    path,
                    format!("unsupported Mach-O input filetype {}", other),
                )),
            };
        }
    }

    Err(LinkerError::invalid_macho(
        path,
        "unrecognized input file format",
    ))
}

fn is_tbd_bytes(data: &[u8], path: &Path) -> bool {
    if path.extension().and_then(|e| e.to_str()) == Some("tbd") {
        return true;
    }
    let trimmed = data
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|i| &data[i..])
        .unwrap_or(&[]);
    trimmed.starts_with(b"--- !tapi-tbd")
        || trimmed.starts_with(b"---")
        || trimmed.starts_with(b"{")
}

/// Determine the effective worker thread cap from `MAC_MOLD_THREADS` or host CPU count.
pub(crate) fn env_thread_cap() -> usize {
    if let Ok(val) = std::env::var("MAC_MOLD_THREADS") {
        if let Ok(n) = val.trim().parse::<usize>() {
            if n >= 1 {
                return n;
            }
        }
    }
    std::thread::available_parallelism()
        .map(|t| t.get())
        .unwrap_or(4)
}

/// Load and parse multiple input files in parallel using `std::thread::scope`
/// with `AtomicUsize` work-stealing, preserving the exact input order.
/// Respects `MAC_MOLD_THREADS` if set.
pub fn load_input_files_parallel(paths: &[PathBuf]) -> Result<Vec<InputFile>> {
    load_input_files_parallel_with_threads(paths, env_thread_cap())
}

/// Build an LPT (Longest Processing Time first, Graham's theorem) dispatch order
/// sorting indices `0..weights.len()` by descending estimated weight.
/// Ties are broken by original index for deterministic scheduling.
pub(crate) fn lpt_order(weights: &[u64]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..weights.len()).collect();
    order.sort_unstable_by(|&a, &b| weights[b].cmp(&weights[a]).then_with(|| a.cmp(&b)));
    order
}

/// Load and parse multiple input files in parallel with an explicit thread cap,
/// using Graham's LPT (Longest Processing Time first) work-stealing to eliminate
/// stragglers while preserving the exact input order.
pub fn load_input_files_parallel_with_threads(
    paths: &[PathBuf],
    max_threads: usize,
) -> Result<Vec<InputFile>> {
    let n = paths.len();
    let threads = max_threads.max(1).min(n);
    if n <= 1 || threads <= 1 {
        return paths.iter().map(|p| load_input_file(p)).collect();
    }

    // LPT scheduling: dispatch largest files first so no heavy .a/.o/.tbd becomes a tail straggler.
    let weights: Vec<u64> = paths
        .iter()
        .map(|p| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0))
        .collect();
    let order = lpt_order(&weights);
    let order_ref = &order;
    let next = AtomicUsize::new(0);

    let mut worker_results: Vec<Result<Vec<(usize, InputFile)>>> = Vec::with_capacity(threads);

    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            handles.push(scope.spawn(|| {
                let mut local = Vec::new();
                loop {
                    let slot = next.fetch_add(1, Ordering::Relaxed);
                    if slot >= n {
                        break;
                    }
                    let idx = order_ref[slot];
                    let file = load_input_file(&paths[idx])?;
                    local.push((idx, file));
                }
                Ok(local)
            }));
        }
        for handle in handles {
            match handle.join() {
                Ok(res) => worker_results.push(res),
                Err(_) => worker_results.push(Err(LinkerError::Internal(
                    "worker thread panicked while loading input files".to_string(),
                ))),
            }
        }
    });

    let mut slots: Vec<Option<InputFile>> = (0..n).map(|_| None).collect();
    for res in worker_results {
        for (idx, file) in res? {
            slots[idx] = Some(file);
        }
    }
    Ok(slots.into_iter().map(|f| f.unwrap()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::resolve_syslibroot;

    #[test]
    fn resolve_host_system_library_and_framework() {
        let Some(sdk) = resolve_syslibroot() else {
            panic!("macOS SDK not found on host");
        };

        let lib_paths = vec![PathBuf::from("/usr/lib")];
        let sys_path =
            resolve_library_path("System", &lib_paths, Some(sdk.as_path()), true).unwrap();
        assert!(sys_path.ends_with("usr/lib/libSystem.tbd"));

        let fw_paths = vec![PathBuf::from("/System/Library/Frameworks")];
        let cf_path =
            resolve_framework_path("CoreFoundation", &fw_paths, Some(sdk.as_path())).unwrap();
        assert!(cf_path.to_string_lossy().contains("CoreFoundation.framework"));

        let loaded = load_input_files_parallel(&[sys_path, cf_path]).unwrap();
        assert_eq!(loaded.len(), 2);
        match &loaded[0] {
            InputFile::Dylib(d) => {
                assert_eq!(d.install_name, "/usr/lib/libSystem.B.dylib");
                assert!(d.has_symbol("_printf"));
            }
            other => panic!("expected Dylib for libSystem, got {:?}", other),
        }
        match &loaded[1] {
            InputFile::Dylib(d) => {
                assert!(d.install_name.contains("CoreFoundation"));
                assert!(d.has_symbol("_CFArrayCreate"));
            }
            other => panic!("expected Dylib for CoreFoundation, got {:?}", other),
        }
    }

    #[test]
    fn llvm_bitcode_detection_and_fuzz_hardening() {
        let p = Path::new("fuzz.o");
        // Raw LLVM bitcode magic
        let err1 = parse_input_bytes(b"BC\xc0\xde\x00\x00\x00\x00", p).unwrap_err();
        assert!(
            err1.to_string().contains("LLVM bitcode") && err1.to_string().contains("-flto"),
            "unexpected error: {}",
            err1
        );
        // Darwin LLVM bitcode wrapper magic (0x0b17c0de LE)
        let err2 = parse_input_bytes(&[0xde, 0xc0, 0x17, 0x0b, 0, 0, 0, 0], p).unwrap_err();
        assert!(
            err2.to_string().contains("LLVM bitcode") && err2.to_string().contains("-flto"),
            "unexpected error: {}",
            err2
        );

        // Fuzz inputs: empty, truncated, corrupted headers, huge nsyms/cmdsize, deep JSON
        let fuzz_cases: Vec<Vec<u8>> = vec![
            vec![],
            vec![0xcf, 0xfa, 0xed, 0xfe],
            vec![0xca, 0xfe, 0xba, 0xbe, 0xff, 0xff, 0xff, 0xff],
            b"!<arch>\nBAD_HEADER_TRUNCATED".to_vec(),
            b"!<arch>\nshort           0           0     0     100644  999999999 `\n".to_vec(),
            {
                // Valid MH_OBJECT header with huge sizeofcmds & ncmds
                let mut v = vec![0u8; 64];
                v[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
                v[4..8].copy_from_slice(&crate::macho::CPU_TYPE_ARM64.to_le_bytes());
                v[12..16].copy_from_slice(&MH_OBJECT.to_le_bytes());
                v[16..20].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
                v[20..24].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
                v
            },
            // Deeply nested JSON (>64 levels) must fail cleanly without stack overflow
            format!("{}{}", "[".repeat(200), "]".repeat(200)).into_bytes(),
        ];

        for case in &fuzz_cases {
            let _ = parse_input_bytes(case, p);
            let _ = ObjectFile::parse(case, p);
            let _ = Archive::parse(case, p);
            let _ = DylibFile::parse(case, p);
            let _ = extract_arm64_slice(case, p);
            if let Ok(s) = std::str::from_utf8(case) {
                let _ = TbdLibrary::parse(s, Path::new("fuzz.tbd"));
            }
        }
    }
}
