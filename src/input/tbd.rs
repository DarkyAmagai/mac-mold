//! Apple Text-Based Stub (`.tbd` v3 / v4 / v5) parser.
//!
//! Handles multi-document YAML streams (such as macOS SDK `libSystem.tbd` with
//! ~40 inline re-exported sub-library documents), flow and block arrays, quoted
//! strings, CRLF line endings, and the macOS arm64/arm64e target matching rule.
//!
//! Optimized for single-pass O(N) streaming over flow arrays with zero-copy
//! document slicing and early skipping of non-arm64 target blocks.

use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use crate::error::{LinkerError, Result};
use crate::hash::{FxBuildHasher, FxHashSet, FxHasher};
use crate::input::InputBytes;
use crate::macho::{encode_version, read_u32_le, read_u64_le, write_u32_le, write_u64_le};

const TBD_CACHE_MAGIC: &[u8; 8] = b"MMTBDC04";
const TBD_CACHE_DIR: &str = "/tmp/mac-mold-tbd-cache";
const BLOOM_BLOCK_BYTES: usize = 64; // 512 bits = 1 L1 cache line

/// Fast deterministic 64-bit hash with SplitMix64 finalizer for CHD Minimal Perfect Hashing.
#[inline]
fn mph_hash64(bytes: &[u8], seed: u64) -> u64 {
    let mut h = seed
        ^ 0x9e37_79b9_7f4a_7c15u64
        ^ (bytes.len() as u64).wrapping_mul(0x517c_c1b7_2722_0a95);
    let mut i = 0;
    while i + 8 <= bytes.len() {
        let w = u64::from_le_bytes([
            bytes[i],
            bytes[i + 1],
            bytes[i + 2],
            bytes[i + 3],
            bytes[i + 4],
            bytes[i + 5],
            bytes[i + 6],
            bytes[i + 7],
        ]);
        h ^= w;
        h = h.wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(31);
        i += 8;
    }
    while i < bytes.len() {
        h ^= bytes[i] as u64;
        h = h.wrapping_mul(0x517c_c1b7_2722_0a95);
        i += 1;
    }
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

/// Map `(hash, displacement)` to `[0, count)` using Lemire's division-free fast range reduction.
#[inline]
fn mph_slot(h: u64, disp: u32, count: usize) -> usize {
    let mut x = h ^ (disp as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    (((x >> 32) * (count as u64)) >> 32) as usize
}

/// Derive 4 bit indices in `[0, 512)` (within a single 64-byte cache line) from a single 64-bit hash.
#[inline]
fn bloom_block_and_bits(h: u64, num_blocks: usize) -> (usize, [usize; 4]) {
    let block = (((h >> 32) * (num_blocks as u64)) >> 32) as usize;
    let h2 = h.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ (h >> 29);
    let bits = [
        (h & 511) as usize,
        ((h >> 9) & 511) as usize,
        ((h >> 18) & 511) as usize,
        (h2 & 511) as usize,
    ];
    (block, bits)
}

/// A 64-byte cache-line-aligned Split-Block Bloom Filter + CHD (Compress, Hash, and Displace)
/// Minimal Perfect Hash table of UTF-8 symbols stored contiguously inside an `mmap`-backed
/// `.tbdcache` v4 file (`MMTBDC04`).
///
/// Negative queries (~80-95% of lookups across non-matching dylibs) are rejected in 1 L1 cache line
/// without touching the MPH displacement table or UTF-8 symbol blob.
#[derive(Debug, Clone, Copy)]
struct MphSymbolTable {
    count: usize,
    seed: u64,
    num_buckets: usize,
    bloom_blocks: usize,
    bloom_off: usize,
    disp_off: usize,
    offsets_off: usize,
    blob_off: usize,
    blob_len: usize,
}

impl MphSymbolTable {
    fn validate(buf: &[u8], count: usize, table_off: usize) -> Option<Self> {
        let seed = read_u64_le(buf, table_off)?;
        let num_buckets = read_u32_le(buf, table_off.checked_add(8)?)? as usize;
        let bloom_blocks = read_u32_le(buf, table_off.checked_add(12)?)? as usize;
        let bloom_off = read_u32_le(buf, table_off.checked_add(16)?)? as usize;
        let disp_off = read_u32_le(buf, table_off.checked_add(20)?)? as usize;

        if count == 0 {
            if num_buckets != 0 || bloom_blocks != 0 {
                return None;
            }
        } else if num_buckets == 0 || !num_buckets.is_power_of_two() || bloom_blocks == 0 {
            return None;
        }

        let bloom_bytes = bloom_blocks.checked_mul(BLOOM_BLOCK_BYTES)?;
        if bloom_blocks > 0 && bloom_off % BLOOM_BLOCK_BYTES != 0 {
            return None;
        }
        let bloom_end = bloom_off.checked_add(bloom_bytes)?;
        if bloom_end > buf.len() {
            return None;
        }

        if disp_off < table_off.checked_add(24)? || (bloom_blocks > 0 && disp_off < bloom_end) {
            return None;
        }
        let disp_bytes = num_buckets.checked_mul(4)?;
        let offsets_off = disp_off.checked_add(disp_bytes)?;
        let offsets_bytes = count.checked_add(1)?.checked_mul(4)?;
        let blob_off = offsets_off.checked_add(offsets_bytes)?;
        if blob_off > buf.len() {
            return None;
        }
        let first_off = read_u32_le(buf, offsets_off)? as usize;
        if first_off != 0 {
            return None;
        }
        let blob_len = read_u32_le(buf, offsets_off + count * 4)? as usize;
        let blob_end = blob_off.checked_add(blob_len)?;
        if blob_end > buf.len() {
            return None;
        }
        Some(Self {
            count,
            seed,
            num_buckets,
            bloom_blocks,
            bloom_off,
            disp_off,
            offsets_off,
            blob_off,
            blob_len,
        })
    }

    #[inline]
    fn bloom_may_contain(&self, buf: &[u8], h: u64) -> bool {
        let (block, bits) = bloom_block_and_bits(h, self.bloom_blocks);
        let block_off = self.bloom_off + block * BLOOM_BLOCK_BYTES;
        for &b in &bits {
            let word = read_u64_le(buf, block_off + (b >> 6) * 8).unwrap_or(0);
            if (word & (1u64 << (b & 63))) == 0 {
                return false;
            }
        }
        true
    }

    #[inline]
    fn get_bytes<'a>(&self, buf: &'a [u8], idx: usize) -> &'a [u8] {
        let o0 = read_u32_le(buf, self.offsets_off + idx * 4).unwrap_or(0) as usize;
        let o1 = read_u32_le(buf, self.offsets_off + (idx + 1) * 4).unwrap_or(0) as usize;
        if o0 <= o1 && o1 <= self.blob_len {
            &buf[self.blob_off + o0..self.blob_off + o1]
        } else {
            &[]
        }
    }

    #[inline]
    fn contains(&self, buf: &[u8], target: &str) -> bool {
        if self.count == 0 {
            return false;
        }
        let target_bytes = target.as_bytes();
        let h = mph_hash64(target_bytes, self.seed);
        // Fast reject negative queries in 1 L1 cache line (64-byte split-block Bloom filter).
        if !self.bloom_may_contain(buf, h) {
            return false;
        }
        let bucket = (h as usize) & (self.num_buckets - 1);
        let d = read_u32_le(buf, self.disp_off + bucket * 4).unwrap_or(0) as i32;
        if d == 0 {
            return false;
        }
        let slot = if d < 0 {
            (-(d as i64) - 1) as usize
        } else {
            mph_slot(h, d as u32, self.count)
        };
        slot < self.count && self.get_bytes(buf, slot) == target_bytes
    }
}

/// Zero-copy, `mmap`-backed CHD Minimal Perfect Hash index of symbols from a `.tbdcache` v3 file.
/// Eliminates ~15,000+ `String` allocations and `FxHashSet` insertions per `.tbd` on cache hit
/// while answering membership queries in O(1) single-probe time!
#[derive(Debug, Clone)]
pub struct TbdCacheIndex {
    backing: InputBytes,
    symbols: MphSymbolTable,
    weak_symbols: MphSymbolTable,
    tlv_symbols: MphSymbolTable,
}

impl TbdCacheIndex {
    #[inline]
    pub fn has_symbol(&self, name: &str) -> bool {
        self.symbols.contains(&self.backing, name)
    }

    #[inline]
    pub fn is_weak_symbol(&self, name: &str) -> bool {
        self.weak_symbols.contains(&self.backing, name)
    }

    #[inline]
    pub fn is_tlv_symbol(&self, name: &str) -> bool {
        self.tlv_symbols.contains(&self.backing, name)
    }

    #[inline]
    pub fn symbol_count(&self) -> usize {
        self.symbols.count
    }

    #[inline]
    pub fn weak_symbol_count(&self) -> usize {
        self.weak_symbols.count
    }
}

/// A parsed `.tbd` stub library (merging root + all inline re-exported documents).
#[derive(Debug, Clone)]
pub struct TbdLibrary {
    pub path: PathBuf,
    pub install_name: String,
    pub current_version: u32,
    pub compatibility_version: u32,
    /// All exported symbols matching `arm64-macos` (including ObjC class/metaclass/ehtype/ivar symbols).
    pub symbols: FxHashSet<String>,
    /// Subset of `symbols` marked as weak definitions.
    pub weak_symbols: FxHashSet<String>,
    /// Subset of `symbols` marked as thread-local variables.
    pub tlv_symbols: FxHashSet<String>,
    /// Re-exported library install names declared by the root document.
    pub reexported_libraries: Vec<String>,
    /// Optional umbrella framework/library name.
    pub umbrella: Option<String>,
    /// Raw Objective-C class names exported.
    pub objc_classes: Vec<String>,
    /// Raw Objective-C EH type names exported.
    pub objc_eh_types: Vec<String>,
    /// Raw Objective-C ivar names exported.
    pub objc_ivars: Vec<String>,
    /// Number of YAML/JSON documents parsed from this file.
    pub documents_parsed: usize,
    /// Optional zero-copy `mmap`-backed sorted symbol index (populated on binary cache hit).
    pub cache_index: Option<TbdCacheIndex>,
}

impl TbdLibrary {
    /// Read and parse a `.tbd` file from disk, using the binary disk cache in
    /// `/tmp/mac-mold-tbd-cache/` unless `MAC_MOLD_NO_TBD_CACHE=1`.
    pub fn parse_file(path: &Path) -> Result<Self> {
        let cache_disabled = tbd_cache_disabled();
        let meta_key = if !cache_disabled {
            tbd_cache_key_for_path(path)
        } else {
            None
        };

        if let Some((ref cache_path, mtime_secs, mtime_nanos, file_size)) = meta_key {
            if let Some(cached) = try_read_tbd_cache(cache_path, path, mtime_secs, mtime_nanos, file_size) {
                return Ok(cached);
            }
        }

        let content = std::fs::read_to_string(path).map_err(|e| LinkerError::io(path, e))?;
        let lib = Self::parse(&content, path)?;

        if let Some((ref cache_path, mtime_secs, mtime_nanos, file_size)) = meta_key {
            let _ = try_write_tbd_cache(cache_path, &lib, mtime_secs, mtime_nanos, file_size);
        }

        Ok(lib)
    }

    /// Parse `.tbd` text (v3/v4 YAML multi-document or v5 JSON).
    pub fn parse(content: &str, path: &Path) -> Result<Self> {
        let trimmed = content.trim_start();
        if trimmed.starts_with('{') {
            return parse_tbd_v5_json(trimmed, path);
        }

        let docs = split_yaml_documents(content);
        if docs.is_empty() {
            return Err(LinkerError::invalid_tbd(path, "empty TBD file"));
        }

        let default_ver = encode_version(1, 0, 0);
        // Heuristic pre-reservation (~1 symbol per 28 bytes of TBD text) avoids repeated rehashes.
        let est_syms = (content.len() / 28).min(65536);
        let mut lib = TbdLibrary {
            path: path.to_path_buf(),
            install_name: String::new(),
            current_version: default_ver,
            compatibility_version: default_ver,
            symbols: FxHashSet::with_capacity_and_hasher(est_syms, FxBuildHasher::default()),
            weak_symbols: FxHashSet::default(),
            tlv_symbols: FxHashSet::default(),
            reexported_libraries: Vec::new(),
            umbrella: None,
            objc_classes: Vec::new(),
            objc_eh_types: Vec::new(),
            objc_ivars: Vec::new(),
            documents_parsed: 0,
            cache_index: None,
        };

        let mut have_root = false;
        let mut next_doc_idx = 0usize;
        while next_doc_idx < docs.len() && !have_root {
            if parse_yaml_document_into(docs[next_doc_idx], &mut lib, true) {
                have_root = true;
            }
            next_doc_idx += 1;
        }

        if !have_root {
            return Err(LinkerError::invalid_tbd(
                path,
                "no arm64/arm64e-macos document found in TBD",
            ));
        }

        let remaining = &docs[next_doc_idx..];
        if remaining.len() >= 4 {
            parse_subdocs_parallel(remaining, &mut lib);
        } else {
            for doc_text in remaining {
                parse_yaml_document_into(doc_text, &mut lib, false);
            }
        }

        Ok(lib)
    }

    #[inline]
    pub fn has_symbol(&self, name: &str) -> bool {
        self.symbols.contains(name)
            || self
                .cache_index
                .as_ref()
                .map_or(false, |c| c.has_symbol(name))
    }

    #[inline]
    pub fn is_weak_symbol(&self, name: &str) -> bool {
        self.weak_symbols.contains(name)
            || self
                .cache_index
                .as_ref()
                .map_or(false, |c| c.is_weak_symbol(name))
    }

    #[inline]
    pub fn is_tlv_symbol(&self, name: &str) -> bool {
        self.tlv_symbols.contains(name)
            || self
                .cache_index
                .as_ref()
                .map_or(false, |c| c.is_tlv_symbol(name))
    }

    #[inline]
    pub fn symbol_count(&self) -> usize {
        self.symbols
            .len()
            .max(self.cache_index.as_ref().map_or(0, |c| c.symbol_count()))
    }
}

#[inline]
fn is_ld_directive(sym: &str) -> bool {
    sym.starts_with("$ld$")
}

#[inline]
fn insert_symbol(set: &mut FxHashSet<String>, sym: String) {
    if !sym.is_empty() && !is_ld_directive(&sym) {
        set.insert(sym);
    }
}

/// Match `arm64-macos`, `arm64e-macos`, `arm64-macosx`, `arm64e-macosx`, or bare `arm64`/`arm64e` (TBD v3).
/// An empty target list matches unconditionally.
pub fn targets_match_arm64_macos(targets: &[String]) -> bool {
    if targets.is_empty() {
        return true;
    }
    targets.iter().any(|t| is_arm64_macos_target(t))
}

#[inline]
fn is_arm64_macos_target(t: &str) -> bool {
    t.eq_ignore_ascii_case("arm64-macos")
        || t.eq_ignore_ascii_case("arm64e-macos")
        || t.eq_ignore_ascii_case("arm64-macosx")
        || t.eq_ignore_ascii_case("arm64e-macosx")
        || t.eq_ignore_ascii_case("arm64-apple-macos")
        || t.eq_ignore_ascii_case("arm64e-apple-macos")
        || t.eq_ignore_ascii_case("arm64")
        || t.eq_ignore_ascii_case("arm64e")
}

/// Parse a TBD version string such as `"1359.40.3"`, `"150"`, or `"1.2"` into Mach-O packed `u32`.
pub fn parse_tbd_version(s: &str) -> Option<u32> {
    let s = unquote_scalar(s.trim());
    if s.is_empty() {
        return None;
    }
    let mut parts = s.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let patch: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    Some(encode_version(major, minor, patch))
}

/// Split a multi-document YAML string into zero-copy `&str` slices (handling both LF and CRLF).
fn split_yaml_documents(text: &str) -> Vec<&str> {
    let mut docs = Vec::new();
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;
    let mut doc_start: Option<usize> = None;

    while pos < len {
        let line_start = pos;
        let mut line_end = pos;
        while line_end < len && bytes[line_end] != b'\n' {
            line_end += 1;
        }
        let next_pos = if line_end < len { line_end + 1 } else { len };
        let line_slice_end = if line_end > line_start && bytes[line_end - 1] == b'\r' {
            line_end - 1
        } else {
            line_end
        };
        let trimmed = text[line_start..line_slice_end].trim();

        if trimmed.starts_with("---") {
            if let Some(start) = doc_start {
                let slice = &text[start..line_start];
                if !slice.trim().is_empty() {
                    docs.push(slice);
                }
            }
            doc_start = Some(next_pos);
        } else if trimmed == "..." {
            if let Some(start) = doc_start.take() {
                let slice = &text[start..line_start];
                if !slice.trim().is_empty() {
                    docs.push(slice);
                }
            }
        } else if doc_start.is_none() && !trimmed.is_empty() && !trimmed.starts_with('#') {
            doc_start = Some(line_start);
        }

        pos = next_pos;
    }

    if let Some(start) = doc_start {
        if start < len {
            let slice = &text[start..len];
            if !slice.trim().is_empty() {
                docs.push(slice);
            }
        }
    }

    docs
}

/// Parse a single YAML document directly into `lib`, avoiding intermediate maps.
/// Returns `true` if this document matched `arm64-macos` and was accepted.
fn parse_yaml_document_into(doc_text: &str, lib: &mut TbdLibrary, is_root: bool) -> bool {
    let lines: Vec<&str> = doc_text.lines().collect();
    let mut i = 0;
    let mut has_content = false;

    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            i += 1;
            continue;
        }
        let indent = leading_spaces(line);
        if indent != 0 {
            i += 1;
            continue;
        }

        let Some((key, rest)) = split_key_val(trimmed) else {
            i += 1;
            continue;
        };

        match key {
            "targets" | "archs" => {
                let targets = read_string_list(&lines, &mut i, rest, indent);
                if !targets_match_arm64_macos(&targets) {
                    // Entire document is for another architecture/platform — skip immediately!
                    return false;
                }
            }
            "install-name" => {
                has_content = true;
                if is_root {
                    lib.install_name = unquote_scalar(rest);
                }
                i += 1;
            }
            "current-version" => {
                if is_root {
                    if let Some(cv) = parse_tbd_version(rest) {
                        lib.current_version = cv;
                    }
                }
                i += 1;
            }
            "compatibility-version" => {
                if is_root {
                    if let Some(compat) = parse_tbd_version(rest) {
                        lib.compatibility_version = compat;
                    }
                }
                i += 1;
            }
            "umbrella" => {
                if is_root {
                    let u = unquote_scalar(rest);
                    if !u.is_empty() {
                        lib.umbrella = Some(u);
                    }
                }
                i += 1;
            }
            "parent-umbrella" => {
                if !rest.is_empty() {
                    if is_root {
                        let u = unquote_scalar(rest);
                        if !u.is_empty() {
                            lib.umbrella = Some(u);
                        }
                    }
                    i += 1;
                } else {
                    i += 1;
                    parse_parent_umbrella_list(&lines, &mut i, indent, lib, is_root);
                }
            }
            "reexported-libraries" => {
                if !rest.is_empty() {
                    if is_root {
                        lib.reexported_libraries
                            .extend(read_string_list(&lines, &mut i, rest, indent));
                    } else {
                        skip_value(&lines, &mut i, rest, indent);
                    }
                } else {
                    i += 1;
                    parse_reexported_libraries_list(&lines, &mut i, indent, lib, is_root);
                }
            }
            "exports" | "reexports" => {
                has_content = true;
                i += 1;
                parse_exports_list(&lines, &mut i, indent, lib);
            }
            _ => {
                skip_value(&lines, &mut i, rest, indent);
            }
        }
    }

    if has_content {
        lib.documents_parsed += 1;
        true
    } else {
        false
    }
}

fn parse_parent_umbrella_list(
    lines: &[&str],
    i: &mut usize,
    parent_indent: usize,
    lib: &mut TbdLibrary,
    is_root: bool,
) {
    let mut item_indent: Option<usize> = None;
    let mut entry_matches = is_root;

    while *i < lines.len() {
        let line = lines[*i];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            *i += 1;
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= parent_indent {
            break;
        }

        let (k, rest, key_indent) = if let Some(after_dash) = trimmed.strip_prefix("- ") {
            if item_indent.is_none() || Some(indent) == item_indent {
                item_indent = Some(indent);
                entry_matches = is_root;
                if let Some((k, rest)) = split_key_val(after_dash.trim_start()) {
                    (k, rest, indent + 2)
                } else {
                    *i += 1;
                    continue;
                }
            } else {
                *i += 1;
                continue;
            }
        } else if let Some((k, rest)) = split_key_val(trimmed) {
            (k, rest, indent)
        } else {
            *i += 1;
            continue;
        };

        if !entry_matches {
            skip_value(lines, i, rest, key_indent);
            continue;
        }

        match k {
            "targets" | "archs" => {
                let targets = read_string_list(lines, i, rest, key_indent);
                entry_matches = targets_match_arm64_macos(&targets);
            }
            "umbrella" => {
                let vals = read_string_list(lines, i, rest, key_indent);
                if let Some(u) = vals.into_iter().next() {
                    if !u.is_empty() {
                        lib.umbrella = Some(u);
                    }
                }
            }
            _ => skip_value(lines, i, rest, key_indent),
        }
    }
}

fn parse_reexported_libraries_list(
    lines: &[&str],
    i: &mut usize,
    parent_indent: usize,
    lib: &mut TbdLibrary,
    is_root: bool,
) {
    let mut item_indent: Option<usize> = None;
    let mut entry_matches = is_root;

    while *i < lines.len() {
        let line = lines[*i];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            *i += 1;
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= parent_indent {
            break;
        }

        let (k, rest, key_indent) = if let Some(after_dash) = trimmed.strip_prefix("- ") {
            if item_indent.is_none() || Some(indent) == item_indent {
                item_indent = Some(indent);
                entry_matches = is_root;
                if let Some((k, rest)) = split_key_val(after_dash.trim_start()) {
                    (k, rest, indent + 2)
                } else {
                    *i += 1;
                    continue;
                }
            } else {
                *i += 1;
                continue;
            }
        } else if let Some((k, rest)) = split_key_val(trimmed) {
            (k, rest, indent)
        } else {
            *i += 1;
            continue;
        };

        if !entry_matches {
            skip_value(lines, i, rest, key_indent);
            continue;
        }

        match k {
            "targets" | "archs" => {
                let targets = read_string_list(lines, i, rest, key_indent);
                entry_matches = targets_match_arm64_macos(&targets);
            }
            "libraries" => {
                read_string_list_for_each(lines, i, rest, key_indent, |item| {
                    lib.reexported_libraries.push(item);
                });
            }
            _ => skip_value(lines, i, rest, key_indent),
        }
    }
}

trait SymbolSink {
    fn push_symbol(&mut self, sym: String);
    fn push_weak_symbol(&mut self, sym: String);
    fn push_tlv_symbol(&mut self, sym: String);
    fn push_objc_class(&mut self, cls: String);
    fn push_objc_eh_type(&mut self, eh: String);
    fn push_objc_ivar(&mut self, ivar: String);
}

impl SymbolSink for TbdLibrary {
    #[inline]
    fn push_symbol(&mut self, sym: String) {
        insert_symbol(&mut self.symbols, sym);
    }
    #[inline]
    fn push_weak_symbol(&mut self, sym: String) {
        if !sym.is_empty() && !is_ld_directive(&sym) {
            self.weak_symbols.insert(sym.clone());
            self.symbols.insert(sym);
        }
    }
    #[inline]
    fn push_tlv_symbol(&mut self, sym: String) {
        if !sym.is_empty() && !is_ld_directive(&sym) {
            self.tlv_symbols.insert(sym.clone());
            self.symbols.insert(sym);
        }
    }
    #[inline]
    fn push_objc_class(&mut self, cls: String) {
        self.symbols.insert(format!("_OBJC_CLASS_$_{}", cls));
        self.symbols.insert(format!("_OBJC_METACLASS_$_{}", cls));
        self.objc_classes.push(cls);
    }
    #[inline]
    fn push_objc_eh_type(&mut self, eh: String) {
        self.symbols.insert(format!("_OBJC_EHTYPE_$_{}", eh));
        self.objc_eh_types.push(eh);
    }
    #[inline]
    fn push_objc_ivar(&mut self, ivar: String) {
        self.symbols.insert(format!("_OBJC_IVAR_$_{}", ivar));
        self.objc_ivars.push(ivar);
    }
}

/// Worker-local accumulator for parallel multi-document TBD parsing.
/// Uses `Vec<String>` to avoid double-hashing symbols before merging into `TbdLibrary`.
#[derive(Default)]
struct SubDocAcc {
    symbols: Vec<String>,
    weak_symbols: Vec<String>,
    tlv_symbols: Vec<String>,
    objc_classes: Vec<String>,
    objc_eh_types: Vec<String>,
    objc_ivars: Vec<String>,
    documents_parsed: usize,
}

impl SymbolSink for SubDocAcc {
    #[inline]
    fn push_symbol(&mut self, sym: String) {
        if !sym.is_empty() && !is_ld_directive(&sym) {
            self.symbols.push(sym);
        }
    }
    #[inline]
    fn push_weak_symbol(&mut self, sym: String) {
        if !sym.is_empty() && !is_ld_directive(&sym) {
            self.weak_symbols.push(sym);
        }
    }
    #[inline]
    fn push_tlv_symbol(&mut self, sym: String) {
        if !sym.is_empty() && !is_ld_directive(&sym) {
            self.tlv_symbols.push(sym);
        }
    }
    #[inline]
    fn push_objc_class(&mut self, cls: String) {
        self.objc_classes.push(cls);
    }
    #[inline]
    fn push_objc_eh_type(&mut self, eh: String) {
        self.objc_eh_types.push(eh);
    }
    #[inline]
    fn push_objc_ivar(&mut self, ivar: String) {
        self.objc_ivars.push(ivar);
    }
}

/// Parse inline re-exported sub-documents in parallel using `std::thread::scope`
/// with LPT (Longest Processing Time first) work-stealing, then merge into `lib`.
fn parse_subdocs_parallel(docs: &[&str], lib: &mut TbdLibrary) {
    let max_threads = crate::input::env_thread_cap()
        .min(docs.len())
        .min(8);
    if max_threads <= 1 {
        for doc_text in docs {
            parse_yaml_document_into(doc_text, lib, false);
        }
        return;
    }
    let weights: Vec<u64> = docs.iter().map(|d| d.len() as u64).collect();
    let order = crate::input::lpt_order(&weights);
    let order_ref = &order;
    let next = AtomicUsize::new(0);
    let mut partials: Vec<SubDocAcc> = Vec::with_capacity(max_threads);

    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(max_threads);
        for _ in 0..max_threads {
            handles.push(scope.spawn(|| {
                let mut acc = SubDocAcc::default();
                loop {
                    let slot = next.fetch_add(1, Ordering::Relaxed);
                    if slot >= docs.len() {
                        break;
                    }
                    parse_subdoc_into(docs[order_ref[slot]], &mut acc);
                }
                acc
            }));
        }
        for h in handles {
            if let Ok(acc) = h.join() {
                partials.push(acc);
            }
        }
    });

    let total_syms: usize = partials
        .iter()
        .map(|p| {
            p.symbols.len()
                + p.weak_symbols.len()
                + p.tlv_symbols.len()
                + p.objc_classes.len() * 2
                + p.objc_eh_types.len()
                + p.objc_ivars.len()
        })
        .sum();
    lib.symbols.reserve(total_syms);

    for p in partials {
        lib.documents_parsed += p.documents_parsed;
        lib.symbols.extend(p.symbols);
        for sym in p.weak_symbols {
            lib.weak_symbols.insert(sym.clone());
            lib.symbols.insert(sym);
        }
        for sym in p.tlv_symbols {
            lib.tlv_symbols.insert(sym.clone());
            lib.symbols.insert(sym);
        }
        for cls in p.objc_classes {
            lib.symbols.insert(format!("_OBJC_CLASS_$_{}", cls));
            lib.symbols.insert(format!("_OBJC_METACLASS_$_{}", cls));
            lib.objc_classes.push(cls);
        }
        for eh in p.objc_eh_types {
            lib.symbols.insert(format!("_OBJC_EHTYPE_$_{}", eh));
            lib.objc_eh_types.push(eh);
        }
        for ivar in p.objc_ivars {
            lib.symbols.insert(format!("_OBJC_IVAR_$_{}", ivar));
            lib.objc_ivars.push(ivar);
        }
    }
}

fn parse_subdoc_into(doc_text: &str, acc: &mut SubDocAcc) {
    let lines: Vec<&str> = doc_text.lines().collect();
    let mut i = 0;
    let mut has_content = false;

    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            i += 1;
            continue;
        }
        let indent = leading_spaces(line);
        if indent != 0 {
            i += 1;
            continue;
        }
        let Some((key, rest)) = split_key_val(trimmed) else {
            i += 1;
            continue;
        };
        match key {
            "targets" | "archs" => {
                let targets = read_string_list(&lines, &mut i, rest, indent);
                if !targets_match_arm64_macos(&targets) {
                    return;
                }
            }
            "install-name" => {
                has_content = true;
                i += 1;
            }
            "exports" | "reexports" => {
                has_content = true;
                i += 1;
                parse_exports_list(&lines, &mut i, indent, acc);
            }
            _ => {
                skip_value(&lines, &mut i, rest, indent);
            }
        }
    }

    if has_content {
        acc.documents_parsed += 1;
    }
}

/// Stream-parse `exports:` or `reexports:` entries directly into `sink`,
/// skipping non-arm64 target blocks with zero allocations.
fn parse_exports_list<S: SymbolSink>(
    lines: &[&str],
    i: &mut usize,
    parent_indent: usize,
    sink: &mut S,
) {
    let mut item_indent: Option<usize> = None;
    let mut entry_matches = true;

    while *i < lines.len() {
        let line = lines[*i];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            *i += 1;
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= parent_indent {
            break;
        }

        let (k, rest, key_indent) = if let Some(after_dash) = trimmed.strip_prefix("- ") {
            if item_indent.is_none() || Some(indent) == item_indent {
                item_indent = Some(indent);
                entry_matches = true;
                if let Some((k, rest)) = split_key_val(after_dash.trim_start()) {
                    (k, rest, indent + 2)
                } else {
                    *i += 1;
                    continue;
                }
            } else {
                *i += 1;
                continue;
            }
        } else if let Some((k, rest)) = split_key_val(trimmed) {
            (k, rest, indent)
        } else {
            *i += 1;
            continue;
        };

        if !entry_matches {
            skip_value(lines, i, rest, key_indent);
            continue;
        }

        match k {
            "targets" | "archs" => {
                let mut any_target = false;
                let mut matched = false;
                read_string_list_for_each(lines, i, rest, key_indent, |t| {
                    any_target = true;
                    if !matched && is_arm64_macos_target(&t) {
                        matched = true;
                    }
                });
                entry_matches = !any_target || matched;
            }
            "symbols" => {
                read_string_list_for_each(lines, i, rest, key_indent, |sym| {
                    sink.push_symbol(sym);
                });
            }
            "re-exports" => {
                read_string_list_for_each(lines, i, rest, key_indent, |item| {
                    if !item.starts_with('/') && !item.starts_with('@') {
                        sink.push_symbol(item);
                    }
                });
            }
            "weak-symbols" | "weak-def-symbols" => {
                read_string_list_for_each(lines, i, rest, key_indent, |sym| {
                    sink.push_weak_symbol(sym);
                });
            }
            "thread-local-symbols" => {
                read_string_list_for_each(lines, i, rest, key_indent, |sym| {
                    sink.push_tlv_symbol(sym);
                });
            }
            "objc-classes" => {
                read_string_list_for_each(lines, i, rest, key_indent, |cls| {
                    sink.push_objc_class(cls);
                });
            }
            "objc-eh-types" => {
                read_string_list_for_each(lines, i, rest, key_indent, |eh| {
                    sink.push_objc_eh_type(eh);
                });
            }
            "objc-ivars" => {
                read_string_list_for_each(lines, i, rest, key_indent, |ivar| {
                    sink.push_objc_ivar(ivar);
                });
            }
            _ => skip_value(lines, i, rest, key_indent),
        }
    }
}

/// Skip a YAML value (single-line scalar, multi-line flow array, or block sequence)
/// in O(N) with zero heap allocations.
fn skip_value(lines: &[&str], i: &mut usize, first_rest: &str, key_indent: usize) {
    let rest = first_rest.trim();
    if rest.starts_with('[') {
        let mut in_single = false;
        let mut in_double = false;
        let mut escape = false;
        let mut depth = 0i32;

        let mut cur_slice = rest;
        loop {
            for ch in cur_slice.chars() {
                if in_double {
                    if escape {
                        escape = false;
                    } else if ch == '\\' {
                        escape = true;
                    } else if ch == '"' {
                        in_double = false;
                    }
                    continue;
                }
                if in_single {
                    if ch == '\'' {
                        in_single = false;
                    }
                    continue;
                }
                match ch {
                    '\'' => in_single = true,
                    '"' => in_double = true,
                    '[' => depth += 1,
                    ']' => {
                        depth -= 1;
                    }
                    _ => {}
                }
            }
            *i += 1;
            if depth <= 0 || *i >= lines.len() {
                break;
            }
            cur_slice = lines[*i];
        }
        return;
    }

    if !rest.is_empty() {
        *i += 1;
        return;
    }

    // Empty rest -> skip any block sequence indented deeper than key_indent.
    *i += 1;
    while *i < lines.len() {
        let line = lines[*i];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            *i += 1;
            continue;
        }
        if leading_spaces(line) <= key_indent {
            break;
        }
        if trimmed.starts_with("- ") {
            *i += 1;
        } else {
            break;
        }
    }
}

/// Read a YAML string list (flow array, block sequence, or single scalar) into a `Vec<String>`.
fn read_string_list(
    lines: &[&str],
    i: &mut usize,
    first_rest: &str,
    key_indent: usize,
) -> Vec<String> {
    let mut out = Vec::new();
    read_string_list_for_each(lines, i, first_rest, key_indent, |item| out.push(item));
    out
}

/// Single-pass O(N) streaming parser for YAML flow arrays, block sequences, and scalars.
fn read_string_list_for_each<F: FnMut(String)>(
    lines: &[&str],
    i: &mut usize,
    first_rest: &str,
    key_indent: usize,
    mut emit: F,
) {
    let rest = first_rest.trim();

    if rest.starts_with('[') {
        let mut cur = String::new();
        let mut in_single = false;
        let mut in_double = false;
        let mut escape = false;
        let mut depth = 0i32;

        let mut cur_slice = rest;
        loop {
            let mut chars = cur_slice.chars().peekable();
            while let Some(ch) = chars.next() {
                if in_double {
                    if escape {
                        cur.push(ch);
                        escape = false;
                    } else if ch == '\\' {
                        escape = true;
                    } else if ch == '"' {
                        in_double = false;
                    } else {
                        cur.push(ch);
                    }
                    continue;
                }
                if in_single {
                    if ch == '\'' {
                        if chars.peek() == Some(&'\'') {
                            chars.next();
                            cur.push('\'');
                        } else {
                            in_single = false;
                        }
                    } else {
                        cur.push(ch);
                    }
                    continue;
                }
                match ch {
                    '\'' => in_single = true,
                    '"' => in_double = true,
                    '[' => {
                        depth += 1;
                    }
                    ']' => {
                        depth -= 1;
                        if depth <= 0 {
                            let item = cur.trim();
                            if !item.is_empty() {
                                emit(item.to_string());
                            }
                            cur.clear();
                            break;
                        }
                    }
                    ',' if depth == 1 => {
                        let item = cur.trim();
                        if !item.is_empty() {
                            emit(item.to_string());
                        }
                        cur.clear();
                    }
                    _ => {
                        if depth >= 1 {
                            cur.push(ch);
                        }
                    }
                }
            }
            *i += 1;
            if depth <= 0 || *i >= lines.len() {
                break;
            }
            cur_slice = lines[*i];
        }
        let leftover = cur.trim();
        if !leftover.is_empty() {
            emit(leftover.to_string());
        }
        return;
    }

    if !rest.is_empty() {
        *i += 1;
        emit(unquote_scalar(rest));
        return;
    }

    // Empty rest -> block sequence (`- item`) on subsequent indented lines.
    *i += 1;
    while *i < lines.len() {
        let line = lines[*i];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            *i += 1;
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= key_indent {
            break;
        }
        if let Some(item) = trimmed.strip_prefix("- ") {
            emit(unquote_scalar(item.trim()));
            *i += 1;
        } else {
            break;
        }
    }
}

#[inline]
fn leading_spaces(line: &str) -> usize {
    line.bytes().take_while(|&b| b == b' ').count()
}

fn split_key_val(s: &str) -> Option<(&str, &str)> {
    // Split at the first `:` that is followed by whitespace or end-of-line.
    let bytes = s.as_bytes();
    for idx in 0..bytes.len() {
        if bytes[idx] == b':' && (idx + 1 == bytes.len() || bytes[idx + 1].is_ascii_whitespace()) {
            let key = s[..idx].trim();
            let val = s[idx + 1..].trim();
            return Some((key, val));
        }
    }
    None
}

fn unquote_scalar(s: &str) -> String {
    let s = s.trim();
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        s[1..s.len() - 1].replace("''", "'")
    } else if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let mut out = String::with_capacity(s.len() - 2);
        let mut esc = false;
        for ch in s[1..s.len() - 1].chars() {
            if esc {
                out.push(ch);
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else {
                out.push(ch);
            }
        }
        out
    } else {
        s.to_string()
    }
}

// ============================================================================
// TBD v5 JSON Support (zero external dependencies)
// ============================================================================

#[derive(Debug, Clone)]
enum JsonVal {
    Null,
    Bool,
    Num,
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(Vec<(String, JsonVal)>),
}

impl JsonVal {
    fn get(&self, key: &str) -> Option<&JsonVal> {
        if let JsonVal::Obj(entries) = self {
            entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
        } else {
            None
        }
    }
    fn as_str(&self) -> Option<&str> {
        if let JsonVal::Str(s) = self {
            Some(s.as_str())
        } else {
            None
        }
    }
    fn as_arr(&self) -> Option<&[JsonVal]> {
        if let JsonVal::Arr(a) = self {
            Some(a.as_slice())
        } else {
            None
        }
    }
}

fn parse_tbd_v5_json(content: &str, path: &Path) -> Result<TbdLibrary> {
    let mut parser = JsonParser::new(content);
    let root = parser
        .parse_value()
        .ok_or_else(|| LinkerError::invalid_tbd(path, "malformed JSON in TBD v5"))?;

    let main_lib = root
        .get("main_library")
        .ok_or_else(|| LinkerError::invalid_tbd(path, "missing main_library in TBD v5"))?;

    let default_ver = encode_version(1, 0, 0);
    let mut lib = TbdLibrary {
        path: path.to_path_buf(),
        install_name: String::new(),
        current_version: default_ver,
        compatibility_version: default_ver,
        symbols: FxHashSet::default(),
        weak_symbols: FxHashSet::default(),
        tlv_symbols: FxHashSet::default(),
        reexported_libraries: Vec::new(),
        umbrella: None,
        objc_classes: Vec::new(),
        objc_eh_types: Vec::new(),
        objc_ivars: Vec::new(),
        documents_parsed: 0,
        cache_index: None,
    };

    ingest_tbd_v5_library(main_lib, &mut lib, true);
    if let Some(reexp_libs) = root.get("libraries").and_then(|v| v.as_arr()) {
        for sub in reexp_libs {
            ingest_tbd_v5_library(sub, &mut lib, false);
        }
    }

    if lib.install_name.is_empty() {
        return Err(LinkerError::invalid_tbd(
            path,
            "missing install_names in TBD v5",
        ));
    }

    Ok(lib)
}

fn ingest_tbd_v5_library(obj: &JsonVal, out: &mut TbdLibrary, is_root: bool) {
    out.documents_parsed += 1;
    if is_root {
        if let Some(names) = obj.get("install_names").and_then(|v| v.as_arr()) {
            for entry in names {
                if let Some(name) = entry.get("name").and_then(|v| v.as_str()) {
                    out.install_name = name.to_string();
                    break;
                }
            }
        }
        if let Some(vers) = obj.get("current_versions").and_then(|v| v.as_arr()) {
            if let Some(v) = vers
                .first()
                .and_then(|e| e.get("version"))
                .and_then(|v| v.as_str())
                .and_then(parse_tbd_version)
            {
                out.current_version = v;
            }
        }
        if let Some(vers) = obj.get("compatibility_versions").and_then(|v| v.as_arr()) {
            if let Some(v) = vers
                .first()
                .and_then(|e| e.get("version"))
                .and_then(|v| v.as_str())
                .and_then(parse_tbd_version)
            {
                out.compatibility_version = v;
            }
        }
    }

    for section_key in ["exported_symbols", "reexported_symbols"] {
        if let Some(groups) = obj.get(section_key).and_then(|v| v.as_arr()) {
            for group in groups {
                if let Some(data) = group.get("data") {
                    for subkey in ["global", "weak"] {
                        if let Some(arr) = data.get(subkey).and_then(|v| v.as_arr()) {
                            for s in arr.iter().filter_map(|v| v.as_str()) {
                                if !is_ld_directive(s) {
                                    if subkey == "weak" {
                                        out.weak_symbols.insert(s.to_string());
                                    }
                                    out.symbols.insert(s.to_string());
                                }
                            }
                        }
                    }
                    if let Some(arr) = data.get("objc_class").and_then(|v| v.as_arr()) {
                        for cls in arr.iter().filter_map(|v| v.as_str()) {
                            out.symbols.insert(format!("_OBJC_CLASS_$_{}", cls));
                            out.symbols.insert(format!("_OBJC_METACLASS_$_{}", cls));
                            out.objc_classes.push(cls.to_string());
                        }
                    }
                }
                if let Some(text) = group.get("text") {
                    for subkey in ["global", "weak"] {
                        if let Some(arr) = text.get(subkey).and_then(|v| v.as_arr()) {
                            for s in arr.iter().filter_map(|v| v.as_str()) {
                                if !is_ld_directive(s) {
                                    if subkey == "weak" {
                                        out.weak_symbols.insert(s.to_string());
                                    }
                                    out.symbols.insert(s.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self) -> Option<JsonVal> {
        if self.depth > 64 {
            return None;
        }
        self.skip_ws();
        let &b = self.bytes.get(self.pos)?;
        match b {
            b'"' => self.parse_string().map(JsonVal::Str),
            b'[' => {
                self.depth += 1;
                let v = self.parse_array();
                self.depth -= 1;
                v
            }
            b'{' => {
                self.depth += 1;
                let v = self.parse_object();
                self.depth -= 1;
                v
            }
            b't' if self.bytes[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Some(JsonVal::Bool)
            }
            b'f' if self.bytes[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Some(JsonVal::Bool)
            }
            b'n' if self.bytes[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Some(JsonVal::Null)
            }
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => None,
        }
    }

    fn parse_string(&mut self) -> Option<String> {
        if *self.bytes.get(self.pos)? != b'"' {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Some(out);
            }
            if b == b'\\' {
                let esc = *self.bytes.get(self.pos)?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    _ => out.push(esc as char),
                }
            } else {
                out.push(b as char);
            }
        }
        None
    }

    fn parse_number(&mut self) -> Option<JsonVal> {
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'.' | b'e' | b'E') {
                self.pos += 1;
            } else {
                break;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).ok()?;
        let _ = s.parse::<f64>().ok()?;
        Some(JsonVal::Num)
    }

    fn parse_array(&mut self) -> Option<JsonVal> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if *self.bytes.get(self.pos)? == b']' {
                self.pos += 1;
                return Some(JsonVal::Arr(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws();
            match *self.bytes.get(self.pos)? {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Some(JsonVal::Arr(items));
                }
                _ => return None,
            }
        }
    }

    fn parse_object(&mut self) -> Option<JsonVal> {
        self.pos += 1; // '{'
        let mut entries = Vec::new();
        loop {
            self.skip_ws();
            if *self.bytes.get(self.pos)? == b'}' {
                self.pos += 1;
                return Some(JsonVal::Obj(entries));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if *self.bytes.get(self.pos)? != b':' {
                return None;
            }
            self.pos += 1;
            let val = self.parse_value()?;
            entries.push((key, val));
            self.skip_ws();
            match *self.bytes.get(self.pos)? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Some(JsonVal::Obj(entries));
                }
                _ => return None,
            }
        }
    }
}

// ============================================================================
// Binary `.tbd` Disk Cache (`/tmp/mac-mold-tbd-cache/`)
// ============================================================================

fn tbd_cache_disabled() -> bool {
    match std::env::var("MAC_MOLD_NO_TBD_CACHE") {
        Ok(v) => {
            let v = v.trim();
            !v.is_empty() && v != "0" && !v.eq_ignore_ascii_case("false")
        }
        Err(_) => false,
    }
}

/// Compute the cache file path and metadata tuple `(cache_path, mtime_secs, mtime_nanos, file_size)`
/// for a `.tbd` file on disk.
pub fn tbd_cache_key_for_path(path: &Path) -> Option<(PathBuf, u64, u32, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    let file_size = meta.len();
    let mtime = meta.modified().ok()?;
    let dur = mtime.duration_since(UNIX_EPOCH).unwrap_or_default();
    let mtime_secs = dur.as_secs();
    let mtime_nanos = dur.subsec_nanos();

    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mut hasher = FxHasher::default();
    canonical.to_string_lossy().as_bytes().hash(&mut hasher);
    mtime_secs.hash(&mut hasher);
    mtime_nanos.hash(&mut hasher);
    file_size.hash(&mut hasher);
    let key_hash = hasher.finish();

    let cache_path = PathBuf::from(TBD_CACHE_DIR).join(format!("{:016x}.tbdcache", key_hash));
    Some((cache_path, mtime_secs, mtime_nanos, file_size))
}

fn try_read_tbd_cache(
    cache_path: &Path,
    orig_path: &Path,
    expected_mtime_secs: u64,
    expected_mtime_nanos: u32,
    expected_file_size: u64,
) -> Option<TbdLibrary> {
    let mapped = crate::mmap::MappedFile::open(cache_path).ok()?;
    deserialize_tbd_cache(
        InputBytes::Mmap(Arc::new(mapped)),
        orig_path,
        expected_mtime_secs,
        expected_mtime_nanos,
        expected_file_size,
    )
}

fn deserialize_tbd_cache(
    backing: InputBytes,
    orig_path: &Path,
    expected_mtime_secs: u64,
    expected_mtime_nanos: u32,
    expected_file_size: u64,
) -> Option<TbdLibrary> {
    let buf: &[u8] = &backing;
    if buf.len() < 64 || &buf[0..8] != TBD_CACHE_MAGIC {
        return None;
    }
    let mtime_secs = read_u64_le(buf, 8)?;
    let mtime_nanos = read_u32_le(buf, 16)?;
    let file_size = read_u64_le(buf, 20)?;
    if mtime_secs != expected_mtime_secs
        || mtime_nanos != expected_mtime_nanos
        || file_size != expected_file_size
    {
        return None;
    }
    let current_version = read_u32_le(buf, 28)?;
    let compatibility_version = read_u32_le(buf, 32)?;
    let documents_parsed = read_u32_le(buf, 36)? as usize;

    let sym_count = read_u32_le(buf, 40)? as usize;
    let weak_count = read_u32_le(buf, 44)? as usize;
    let tlv_count = read_u32_le(buf, 48)? as usize;
    let sym_offsets_off = read_u32_le(buf, 52)? as usize;
    let weak_offsets_off = read_u32_le(buf, 56)? as usize;
    let tlv_offsets_off = read_u32_le(buf, 60)? as usize;

    let mut pos = 64usize;
    let install_name = read_cache_str(buf, &mut pos)?;
    let has_umbrella = *buf.get(pos)?;
    pos += 1;
    let umbrella = match has_umbrella {
        0 => None,
        1 => Some(read_cache_str(buf, &mut pos)?),
        _ => return None,
    };
    let reexported_libraries = read_cache_vec(buf, &mut pos)?;

    let symbols = MphSymbolTable::validate(buf, sym_count, sym_offsets_off)?;
    let weak_symbols = MphSymbolTable::validate(buf, weak_count, weak_offsets_off)?;
    let tlv_symbols = MphSymbolTable::validate(buf, tlv_count, tlv_offsets_off)?;

    let cache_index = TbdCacheIndex {
        backing,
        symbols,
        weak_symbols,
        tlv_symbols,
    };

    Some(TbdLibrary {
        path: orig_path.to_path_buf(),
        install_name,
        current_version,
        compatibility_version,
        symbols: FxHashSet::default(),
        weak_symbols: FxHashSet::default(),
        tlv_symbols: FxHashSet::default(),
        reexported_libraries,
        umbrella,
        objc_classes: Vec::new(),
        objc_eh_types: Vec::new(),
        objc_ivars: Vec::new(),
        documents_parsed,
        cache_index: Some(cache_index),
    })
}

/// Construct and serialize a 64-byte cache-line-aligned Split-Block Bloom Filter
/// followed by a CHD Minimal Perfect Hash table for `set` (100% deterministic).
/// Returns `None` if no valid displacement assignment is found within the seed budget.
fn write_mph_table(out: &mut Vec<u8>, set: &FxHashSet<String>) -> Option<(u32, u32)> {
    let count = set.len();
    let table_off = out.len() as u32;
    if count == 0 {
        let disp_off = (out.len() + 24) as u32;
        write_u64_le(out, 0); // seed
        write_u32_le(out, 0); // num_buckets
        write_u32_le(out, 0); // bloom_blocks
        write_u32_le(out, 0); // bloom_off
        write_u32_le(out, disp_off); // disp_off
        write_u32_le(out, 0); // offsets[0]
        return Some((0, table_off));
    }
    if count > (i32::MAX as usize) - 1 {
        return None;
    }

    let num_buckets = (count / 2).next_power_of_two().max(1);
    let bucket_mask = num_buckets - 1;
    // Sort keys so CHD placement & Bloom filter bytes are 100% deterministic regardless of HashSet order.
    let mut keys: Vec<&str> = set.iter().map(|s| s.as_str()).collect();
    keys.sort_unstable();

    let mut chosen_seed = 0u64;
    let mut final_displacements: Vec<i32> = Vec::new();
    let mut final_slots: Vec<&str> = Vec::new();

    for seed in 0u64..128 {
        let mut buckets: Vec<Vec<(&str, u64)>> = vec![Vec::new(); num_buckets];
        for &k in &keys {
            let h = mph_hash64(k.as_bytes(), seed);
            buckets[(h as usize) & bucket_mask].push((k, h));
        }

        let mut non_empty: Vec<usize> = (0..num_buckets)
            .filter(|&b| !buckets[b].is_empty())
            .collect();
        non_empty.sort_unstable_by(|&a, &b| buckets[b].len().cmp(&buckets[a].len()));

        let mut occupied = vec![false; count];
        let mut slots: Vec<&str> = vec![""; count];
        let mut displacements = vec![0i32; num_buckets];
        let mut scratch: Vec<usize> = Vec::with_capacity(16);
        let mut ok = true;
        let mut next_free = 0usize;

        for &b in &non_empty {
            let items = &buckets[b];
            if items.len() == 1 {
                while next_free < count && occupied[next_free] {
                    next_free += 1;
                }
                if next_free >= count {
                    ok = false;
                    break;
                }
                occupied[next_free] = true;
                slots[next_free] = items[0].0;
                displacements[b] = -((next_free as i32) + 1);
                next_free += 1;
            } else {
                let mut placed = false;
                for disp in 1u32..=200_000 {
                    scratch.clear();
                    let mut collision = false;
                    for &(_, h) in items {
                        let s = mph_slot(h, disp, count);
                        if occupied[s] || scratch.contains(&s) {
                            collision = true;
                            break;
                        }
                        scratch.push(s);
                    }
                    if !collision {
                        for (idx, &(k, _)) in items.iter().enumerate() {
                            let s = scratch[idx];
                            occupied[s] = true;
                            slots[s] = k;
                        }
                        displacements[b] = disp as i32;
                        placed = true;
                        break;
                    }
                }
                if !placed {
                    ok = false;
                    break;
                }
            }
        }

        if ok {
            chosen_seed = seed;
            final_displacements = displacements;
            final_slots = slots;
            break;
        }
    }

    if final_slots.len() != count {
        return None;
    }

    // Build ~10 bits/symbol Split-Block Bloom Filter (each block = 64 bytes = 512 bits = 1 cache line).
    let bloom_blocks = ((count * 10) + 511) / 512;
    let bloom_blocks = bloom_blocks.max(1);
    let mut bloom_words = vec![0u64; bloom_blocks * 8];
    for &k in &keys {
        let h = mph_hash64(k.as_bytes(), chosen_seed);
        let (block, bits) = bloom_block_and_bits(h, bloom_blocks);
        let word_base = block * 8;
        for &b in &bits {
            bloom_words[word_base + (b >> 6)] |= 1u64 << (b & 63);
        }
    }

    // Reserve 24-byte MphSymbolTable header, then pad to 64-byte alignment for Bloom blocks.
    let hdr_start = out.len();
    out.resize(hdr_start + 24, 0);
    while out.len() % BLOOM_BLOCK_BYTES != 0 {
        out.push(0);
    }
    let bloom_off = out.len() as u32;
    for w in &bloom_words {
        write_u64_le(out, *w);
    }
    let disp_off = out.len() as u32;

    // Patch 24-byte header: seed, num_buckets, bloom_blocks, bloom_off, disp_off.
    out[hdr_start..hdr_start + 8].copy_from_slice(&chosen_seed.to_le_bytes());
    out[hdr_start + 8..hdr_start + 12].copy_from_slice(&(num_buckets as u32).to_le_bytes());
    out[hdr_start + 12..hdr_start + 16].copy_from_slice(&(bloom_blocks as u32).to_le_bytes());
    out[hdr_start + 16..hdr_start + 20].copy_from_slice(&bloom_off.to_le_bytes());
    out[hdr_start + 20..hdr_start + 24].copy_from_slice(&disp_off.to_le_bytes());

    for d in &final_displacements {
        write_u32_le(out, *d as u32);
    }

    let mut cur_off = 0u32;
    write_u32_le(out, 0);
    for s in &final_slots {
        cur_off = cur_off.checked_add(s.len() as u32)?;
        write_u32_le(out, cur_off);
    }
    for s in &final_slots {
        out.extend_from_slice(s.as_bytes());
    }
    Some((count as u32, table_off))
}

fn serialize_tbd_cache(
    lib: &TbdLibrary,
    mtime_secs: u64,
    mtime_nanos: u32,
    file_size: u64,
) -> Option<Vec<u8>> {
    let est_bytes = 96 + lib.symbols.len() * 24 + lib.reexported_libraries.len() * 32;
    let mut out = Vec::with_capacity(est_bytes);

    // 64-byte header (table counts & offsets patched below).
    out.extend_from_slice(TBD_CACHE_MAGIC);
    write_u64_le(&mut out, mtime_secs);
    write_u32_le(&mut out, mtime_nanos);
    write_u64_le(&mut out, file_size);
    write_u32_le(&mut out, lib.current_version);
    write_u32_le(&mut out, lib.compatibility_version);
    write_u32_le(&mut out, lib.documents_parsed as u32);
    // Placeholders for sym_count, weak_count, tlv_count, sym_off, weak_off, tlv_off
    out.resize(64, 0);

    write_cache_str(&mut out, &lib.install_name);
    match &lib.umbrella {
        None => out.push(0),
        Some(u) => {
            out.push(1);
            write_cache_str(&mut out, u);
        }
    }
    write_cache_vec(&mut out, &lib.reexported_libraries);

    let (sym_count, sym_off) = write_mph_table(&mut out, &lib.symbols)?;
    let (weak_count, weak_off) = write_mph_table(&mut out, &lib.weak_symbols)?;
    let (tlv_count, tlv_off) = write_mph_table(&mut out, &lib.tlv_symbols)?;

    out[40..44].copy_from_slice(&sym_count.to_le_bytes());
    out[44..48].copy_from_slice(&weak_count.to_le_bytes());
    out[48..52].copy_from_slice(&tlv_count.to_le_bytes());
    out[52..56].copy_from_slice(&sym_off.to_le_bytes());
    out[56..60].copy_from_slice(&weak_off.to_le_bytes());
    out[60..64].copy_from_slice(&tlv_off.to_le_bytes());
    Some(out)
}

fn try_write_tbd_cache(
    cache_path: &Path,
    lib: &TbdLibrary,
    mtime_secs: u64,
    mtime_nanos: u32,
    file_size: u64,
) -> std::io::Result<()> {
    let Some(bytes) = serialize_tbd_cache(lib, mtime_secs, mtime_nanos, file_size) else {
        return Ok(());
    };
    if let Some(parent) = cache_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let pid = std::process::id();
    let tid_hash = {
        let mut h = FxHasher::default();
        std::thread::current().id().hash(&mut h);
        h.finish()
    };
    let tmp_path = cache_path.with_extension(format!("{}.{:x}.tmp", pid, tid_hash));
    std::fs::write(&tmp_path, &bytes)?;
    if let Err(e) = std::fs::rename(&tmp_path, cache_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

#[inline]
fn write_cache_str(out: &mut Vec<u8>, s: &str) {
    write_u32_le(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

#[inline]
fn read_cache_str(buf: &[u8], pos: &mut usize) -> Option<String> {
    let len = read_u32_le(buf, *pos)? as usize;
    *pos = pos.checked_add(4)?;
    let end = pos.checked_add(len)?;
    let slice = buf.get(*pos..end)?;
    *pos = end;
    std::str::from_utf8(slice).ok().map(|s| s.to_string())
}

fn write_cache_vec(out: &mut Vec<u8>, items: &[String]) {
    write_u32_le(out, items.len() as u32);
    for s in items {
        write_cache_str(out, s);
    }
}

fn read_cache_vec(buf: &[u8], pos: &mut usize) -> Option<Vec<String>> {
    let count = read_u32_le(buf, *pos)? as usize;
    *pos = pos.checked_add(4)?;
    // Sanity bound: each string needs at least 4 bytes for its length prefix.
    if count > (buf.len().saturating_sub(*pos)) / 4 {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(read_cache_str(buf, pos)?);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::resolve_syslibroot;
    use crate::macho::decode_version;

    #[test]
    fn parse_synthetic_multidoc_tbd_v4() {
        let sample = "\
--- !tapi-tbd\r
tbd-version:     4\r
targets:         [ x86_64-macos, arm64e-macos ]\r
install-name:    '/usr/lib/libExample.dylib'\r
current-version: 12.3.4\r
compatibility-version: 2\r
reexported-libraries:\r
  - targets:         [ x86_64-macos, arm64e-macos ]\r
    libraries:       [ '/usr/lib/libSub.dylib' ]\r
exports:\r
  - targets:         [ x86_64-macos ]\r
    symbols:         [ _x86_only_sym ]\r
  - targets:         [ arm64e-macos ]\r
    symbols:         [ _root_sym, '_quoted$SYM', '$ld$hide$os10.0$_hidden' ]\r
    weak-symbols:    [ _weak_sym ]\r
    objc-classes:    [ NSFoo ]\r
    objc-eh-types:   [ NSFoo ]\r
    objc-ivars:      [ NSFoo.bar ]\r
--- !tapi-tbd\r
tbd-version:     4\r
targets:         [ x86_64-macos, arm64-macos ]\r
install-name:    '/usr/lib/libSub.dylib'\r
parent-umbrella:\r
  - targets:         [ arm64-macos ]\r
    umbrella:        Example\r
exports:\r
  - targets:         [ arm64-macos ]\r
    symbols:\r
      - _sub_block_sym1\r
      - _sub_block_sym2\r
reexports:\r
  - targets:         [ arm64-macos ]\r
    symbols:         [ _reexported_memcpy ]\r
...\r
";
        let tbd = TbdLibrary::parse(sample, Path::new("libExample.tbd")).unwrap();
        assert_eq!(tbd.install_name, "/usr/lib/libExample.dylib");
        assert_eq!(decode_version(tbd.current_version), (12, 3, 4));
        assert_eq!(decode_version(tbd.compatibility_version), (2, 0, 0));
        assert_eq!(tbd.documents_parsed, 2);
        assert_eq!(
            tbd.reexported_libraries,
            vec!["/usr/lib/libSub.dylib".to_string()]
        );

        assert!(tbd.has_symbol("_root_sym"));
        assert!(tbd.has_symbol("_quoted$SYM"));
        assert!(!tbd.has_symbol("_x86_only_sym"));
        assert!(!tbd.has_symbol("$ld$hide$os10.0$_hidden"));
        assert!(tbd.has_symbol("_weak_sym"));
        assert!(tbd.is_weak_symbol("_weak_sym"));
        assert!(tbd.has_symbol("_OBJC_CLASS_$_NSFoo"));
        assert!(tbd.has_symbol("_OBJC_METACLASS_$_NSFoo"));
        assert!(tbd.has_symbol("_OBJC_EHTYPE_$_NSFoo"));
        assert!(tbd.has_symbol("_OBJC_IVAR_$_NSFoo.bar"));
        assert!(tbd.has_symbol("_sub_block_sym1"));
        assert!(tbd.has_symbol("_sub_block_sym2"));
        assert!(tbd.has_symbol("_reexported_memcpy"));
    }

    #[test]
    fn parse_real_host_libsystem_tbd() {
        let Some(sdk) = resolve_syslibroot() else {
            panic!("macOS SDK not found on host");
        };
        let tbd_path = sdk.join("usr/lib/libSystem.tbd");
        let tbd = TbdLibrary::parse_file(&tbd_path).unwrap();

        assert_eq!(tbd.install_name, "/usr/lib/libSystem.B.dylib");
        assert!(
            tbd.documents_parsed >= 30,
            "expected ~40 inline documents in libSystem.tbd, got {}",
            tbd.documents_parsed
        );
        assert!(
            tbd.symbol_count() > 5000,
            "expected thousands of symbols from libSystem.tbd, got {}",
            tbd.symbol_count()
        );

        for sym in [
            "_printf",
            "_malloc",
            "_free",
            "_write",
            "_exit",
            "_pthread_create",
            "__tlv_bootstrap",
            "__dyld_get_image_header",
            "__Unwind_Resume",
            "_memcpy",
            "_strlen",
        ] {
            assert!(
                tbd.has_symbol(sym),
                "libSystem.tbd missing expected symbol '{}'",
                sym
            );
        }
    }

    #[test]
    fn tbd_binary_cache_roundtrip_and_corrupt_fallback() {
        let Some(sdk) = resolve_syslibroot() else {
            return;
        };
        let tbd_path = sdk.join("usr/lib/libSystem.tbd");
        let fresh = TbdLibrary::parse(
            &std::fs::read_to_string(&tbd_path).unwrap(),
            &tbd_path,
        )
        .unwrap();

        let bytes = serialize_tbd_cache(&fresh, 12345, 67890, 9999)
            .expect("MPH cache serialization");
        let decoded = deserialize_tbd_cache(
            InputBytes::from(bytes.clone()),
            &tbd_path,
            12345,
            67890,
            9999,
        )
        .expect("valid cache");
        assert_eq!(decoded.install_name, fresh.install_name);
        assert_eq!(decoded.current_version, fresh.current_version);
        assert_eq!(decoded.compatibility_version, fresh.compatibility_version);
        assert_eq!(decoded.documents_parsed, fresh.documents_parsed);
        assert_eq!(decoded.symbol_count(), fresh.symbol_count());
        assert_eq!(
            decoded.cache_index.as_ref().unwrap().weak_symbol_count(),
            fresh.weak_symbols.len()
        );
        // Zero-alloc cache hit leaves HashSet empty while answering queries via TbdCacheIndex
        assert!(decoded.symbols.is_empty());
        assert!(decoded.has_symbol("_printf"));
        assert!(decoded.has_symbol("_malloc"));
        assert!(decoded.has_symbol("__Unwind_Resume"));
        assert!(!decoded.has_symbol("_definitely_not_a_real_symbol_xyz"));

        // Mismatched mtime/size must reject cache
        assert!(deserialize_tbd_cache(
            InputBytes::from(bytes.clone()),
            &tbd_path,
            12346,
            67890,
            9999
        )
        .is_none());
        assert!(deserialize_tbd_cache(
            InputBytes::from(bytes.clone()),
            &tbd_path,
            12345,
            67890,
            9998
        )
        .is_none());

        // Corrupt / truncated cache must return None gracefully
        assert!(deserialize_tbd_cache(
            InputBytes::from(b"BADMAGIC".to_vec()),
            &tbd_path,
            12345,
            67890,
            9999
        )
        .is_none());
        assert!(deserialize_tbd_cache(
            InputBytes::from(bytes[..bytes.len() / 2].to_vec()),
            &tbd_path,
            12345,
            67890,
            9999
        )
        .is_none());
    }

    #[test]
    fn tbd_bloom_mph_v4_accuracy_determinism_and_corruption() {
        let Some(sdk) = resolve_syslibroot() else {
            return;
        };
        let tbd_path = sdk.join("usr/lib/libSystem.tbd");
        let fresh = TbdLibrary::parse(
            &std::fs::read_to_string(&tbd_path).unwrap(),
            &tbd_path,
        )
        .unwrap();

        let bytes1 = serialize_tbd_cache(&fresh, 111, 222, 333).expect("serialize 1");
        let bytes2 = serialize_tbd_cache(&fresh, 111, 222, 333).expect("serialize 2");
        assert_eq!(&bytes1[0..8], b"MMTBDC04");
        // 100% byte-for-byte deterministic serialization
        assert_eq!(bytes1, bytes2);

        let decoded = deserialize_tbd_cache(
            InputBytes::from(bytes1.clone()),
            &tbd_path,
            111,
            222,
            333,
        )
        .expect("valid MMTBDC04");
        let idx = decoded.cache_index.as_ref().unwrap();

        // 1. Zero false negatives: every single symbol in `fresh` MUST be found!
        for sym in &fresh.symbols {
            assert!(
                idx.has_symbol(sym),
                "Bloom+MPH false negative on symbol '{}'",
                sym
            );
        }

        // 2. Negative queries: 1,000 non-existent symbols all return false, and Bloom
        //    rejects >95% of them in a single 64-byte L1 cache line!
        let mut bloom_rejected = 0usize;
        for i in 0..1000 {
            let fake = format!("_nonexistent_bloom_probe_sym_{}", i);
            assert!(!idx.has_symbol(&fake));
            let h = mph_hash64(fake.as_bytes(), idx.symbols.seed);
            if !idx.symbols.bloom_may_contain(&idx.backing, h) {
                bloom_rejected += 1;
            }
        }
        assert!(
            bloom_rejected >= 950,
            "expected >=95% Bloom rejection on 1000 negative queries, got {}/1000",
            bloom_rejected
        );

        // 3. Legacy MMTBDC03 / MMTBDC02 magic rejected cleanly
        let mut legacy_v3 = bytes1.clone();
        legacy_v3[0..8].copy_from_slice(b"MMTBDC03");
        assert!(deserialize_tbd_cache(
            InputBytes::from(legacy_v3),
            &tbd_path,
            111,
            222,
            333
        )
        .is_none());

        // 4. Corrupt Bloom header (unaligned bloom_off, huge bloom_blocks, zero bloom_blocks)
        let sym_off = read_u32_le(&bytes1, 52).unwrap() as usize;
        let mut bad_unaligned = bytes1.clone();
        bad_unaligned[sym_off + 16..sym_off + 20].copy_from_slice(&13u32.to_le_bytes());
        assert!(deserialize_tbd_cache(
            InputBytes::from(bad_unaligned),
            &tbd_path,
            111,
            222,
            333
        )
        .is_none());

        let mut bad_huge = bytes1.clone();
        bad_huge[sym_off + 12..sym_off + 16].copy_from_slice(&0x0fff_ffffu32.to_le_bytes());
        assert!(deserialize_tbd_cache(
            InputBytes::from(bad_huge),
            &tbd_path,
            111,
            222,
            333
        )
        .is_none());

        let mut bad_zero = bytes1.clone();
        bad_zero[sym_off + 12..sym_off + 16].copy_from_slice(&0u32.to_le_bytes());
        assert!(deserialize_tbd_cache(
            InputBytes::from(bad_zero),
            &tbd_path,
            111,
            222,
            333
        )
        .is_none());
    }
}
