//! Modern Mach-O `LC_DYLD_CHAINED_FIXUPS`, `LC_DYLD_EXPORTS_TRIE`, and
//! `LC_FUNCTION_STARTS` encoders.

use std::collections::BTreeMap;

use crate::hash::FxHashMap;

use crate::macho::{
    align_up_usize, write_u16_le, write_u32_le, write_u64_le, ARM64_PAGE_SIZE,
    DYLD_CHAINED_FIXUPS_VERSION, DYLD_CHAINED_IMPORT, DYLD_CHAINED_IMPORT_ADDEND64,
    DYLD_CHAINED_PTR_64_OFFSET, DYLD_CHAINED_PTR_START_NONE,
};

// ============================================================================
// ULEB128 Encoding
// ============================================================================

/// Encode an unsigned 64-bit integer as ULEB128 into `out`.
pub fn write_uleb128(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

/// Return the encoded ULEB128 byte length of `value`.
pub fn uleb128_size(mut value: u64) -> usize {
    let mut len = 1;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

// ============================================================================
// LC_DYLD_CHAINED_FIXUPS
// ============================================================================

/// A single pointer fixup location inside a writable segment (`__DATA_CONST` or `__DATA`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FixupKind {
    /// Rebase pointer: `target_offset` is the byte offset from `__TEXT.vmaddr`.
    Rebase { target_offset: u64 },
    /// Bind pointer to an imported dylib symbol.
    Bind {
        /// 1-based dylib ordinal (or `0xfe` dynamic_lookup, `0xff` executable, `0x00` self).
        lib_ordinal: u8,
        weak_import: bool,
        symbol_name: String,
        addend: i64,
    },
}

/// A fixup entry anchored at a specific segment and offset.
#[derive(Debug, Clone)]
pub struct FixupEntry {
    /// Segment index matching the `LC_SEGMENT_64` order in the Mach-O header.
    pub seg_index: usize,
    /// Byte offset within the segment (must be 4-byte aligned).
    pub seg_offset: u64,
    /// File offset in the output Mach-O buffer where the 64-bit chained pointer will be written.
    pub file_offset: usize,
    pub kind: FixupKind,
}

/// Metadata for a Mach-O segment participating in chained fixups.
#[derive(Debug, Clone)]
pub struct SegmentFixupInfo {
    /// Segment index in the `LC_SEGMENT_64` list.
    pub seg_index: usize,
    /// `segment.vmaddr - text_seg.vmaddr` (dyld's `segment_offset`).
    pub segment_offset: u64,
    /// Total `vmsize` of the segment.
    pub vmsize: u64,
}

/// Result of building chained fixups: the serialized `LC_DYLD_CHAINED_FIXUPS` payload
/// and the list of `(file_offset, u64_pointer_value)` patches to apply to the output buffer.
#[derive(Debug, Clone)]
pub struct ChainedFixupsOutput {
    pub payload: Vec<u8>,
    pub pointer_patches: Vec<(usize, u64)>,
}

/// Encode `DYLD_CHAINED_PTR_64_OFFSET` rebase pointer.
///
/// Layout:
/// - bits  0..=35: `target` (offset from `__TEXT` vmaddr)
/// - bits 36..=43: `high8`
/// - bits 44..=50: `reserved` (0)
/// - bits 51..=62: `next` (4-byte stride to next fixup on this page, 0 = end)
/// - bit       63: `bind` = 0
#[inline]
pub fn encode_ptr64_offset_rebase(target_offset: u64, next_stride4: u16) -> u64 {
    let target = target_offset & 0x0000_000f_ffff_ffff; // 36 bits
    let high8 = (target_offset >> 56) & 0xff;
    let next = (next_stride4 as u64) & 0xfff; // 12 bits
    target | (high8 << 36) | (next << 51)
}

/// Encode `DYLD_CHAINED_PTR_64_OFFSET` bind pointer.
///
/// Layout:
/// - bits  0..=23: `ordinal` (index into imports table)
/// - bits 24..=31: `addend` (0..255 when using `DYLD_CHAINED_IMPORT`, else 0)
/// - bits 32..=50: `reserved` (0)
/// - bits 51..=62: `next` (4-byte stride to next fixup on this page, 0 = end)
/// - bit       63: `bind` = 1
#[inline]
pub fn encode_ptr64_offset_bind(ordinal: u32, addend8: u8, next_stride4: u16) -> u64 {
    let ord = (ordinal as u64) & 0x00ff_ffff; // 24 bits
    let add = (addend8 as u64) & 0xff; // 8 bits
    let next = (next_stride4 as u64) & 0xfff; // 12 bits
    ord | (add << 24) | (next << 51) | (1u64 << 63)
}

/// Build the `LC_DYLD_CHAINED_FIXUPS` blob and all 64-bit pointer patches.
///
/// `total_segments` is the total number of `LC_SEGMENT_64` load commands in the output file.
pub fn build_chained_fixups<'a>(
    total_segments: usize,
    segments: &[SegmentFixupInfo],
    fixups: &'a [FixupEntry],
) -> ChainedFixupsOutput {
    // Determine whether we can use compact `DYLD_CHAINED_IMPORT` (addend in 0..=255,
    // signed 8-bit lib_ordinal, <8 MiB symbol pool) or need `DYLD_CHAINED_IMPORT_ADDEND64`.
    let mut needs_addend64 = fixups.iter().any(|f| match &f.kind {
        FixupKind::Bind {
            addend,
            lib_ordinal,
            ..
        } => {
            *addend < 0
                || *addend > 255
                || (*lib_ordinal > 127 && *lib_ordinal < 0xfd)
        }
        FixupKind::Rebase { .. } => false,
    });

    // Deduplicate imports and build symbol string pool (starting with NUL byte).
    let mut symbol_pool: Vec<u8> = vec![0];
    let mut symbol_offsets: FxHashMap<&str, u32> = FxHashMap::default();

    #[derive(Hash, PartialEq, Eq)]
    struct ImportKey<'a> {
        lib_ordinal: u8,
        weak_import: bool,
        symbol_name: &'a str,
        addend64: i64, // 0 when !needs_addend64
    }

    struct ImportRecord {
        lib_ordinal: u8,
        weak_import: bool,
        name_offset: u32,
        addend64: i64,
    }

    let mut import_map: FxHashMap<ImportKey<'_>, u32> = FxHashMap::default();
    let mut imports: Vec<ImportRecord> = Vec::new();

    // Pre-register all unique symbol names to check if the symbol pool exceeds 23-bit name_offset.
    for f in fixups {
        if let FixupKind::Bind { symbol_name, .. } = &f.kind {
            symbol_offsets
                .entry(symbol_name.as_str())
                .or_insert_with(|| {
                    let off = symbol_pool.len() as u32;
                    symbol_pool.extend_from_slice(symbol_name.as_bytes());
                    symbol_pool.push(0);
                    off
                });
        }
    }
    if symbol_pool.len() >= (1 << 23) {
        needs_addend64 = true;
    }

    let mut get_or_insert_import =
        |lib_ordinal: u8, weak_import: bool, symbol_name: &'a str, addend: i64| -> (u32, u8) {
            let (key_addend, ptr_addend) = if needs_addend64 {
                (addend, 0u8)
            } else {
                (0i64, addend as u8)
            };

            let key = ImportKey {
                lib_ordinal,
                weak_import,
                symbol_name,
                addend64: key_addend,
            };

            if let Some(&ord) = import_map.get(&key) {
                return (ord, ptr_addend);
            }

            let name_offset = symbol_offsets[symbol_name];
            let ord = imports.len() as u32;
            imports.push(ImportRecord {
                lib_ordinal,
                weak_import,
                name_offset,
                addend64: key_addend,
            });
            import_map.insert(key, ord);
            (ord, ptr_addend)
        };

    // Group fixups by segment index, then sort by seg_offset.
    let mut by_seg: BTreeMap<usize, Vec<&FixupEntry>> = BTreeMap::new();
    for f in fixups {
        by_seg.entry(f.seg_index).or_default().push(f);
    }

    let seg_info_map: FxHashMap<usize, &SegmentFixupInfo> =
        segments.iter().map(|s| (s.seg_index, s)).collect();

    let mut pointer_patches: Vec<(usize, u64)> = Vec::with_capacity(fixups.len());

    // Build per-segment `dyld_chained_starts_in_segment` blobs.
    let mut seg_blobs: BTreeMap<usize, Vec<u8>> = BTreeMap::new();

    for (seg_idx, entries) in &mut by_seg {
        entries.sort_by_key(|e| e.seg_offset);
        let seg_info = seg_info_map
            .get(seg_idx)
            .expect("fixup references unknown segment index");

        let page_size = ARM64_PAGE_SIZE;
        let last_page = entries
            .last()
            .map(|e| (e.seg_offset / page_size) as usize)
            .unwrap_or(0);
        let page_count = last_page + 1;
        let mut page_starts = vec![DYLD_CHAINED_PTR_START_NONE; page_count];

        // Group sorted entries by page and chain them.
        let mut i = 0;
        while i < entries.len() {
            let page = (entries[i].seg_offset / page_size) as usize;
            let page_base = (page as u64) * page_size;
            page_starts[page] = (entries[i].seg_offset - page_base) as u16;

            // Find end of entries on this page
            let mut j = i + 1;
            while j < entries.len() && (entries[j].seg_offset / page_size) as usize == page {
                j += 1;
            }

            for k in i..j {
                let cur = entries[k];
                let next_stride4 = if k + 1 < j {
                    let delta = entries[k + 1].seg_offset - cur.seg_offset;
                    debug_assert!(delta % 4 == 0, "chained fixup delta must be 4-byte aligned");
                    debug_assert!(delta / 4 <= 0xfff, "chained fixup delta exceeds 12-bit stride");
                    (delta / 4) as u16
                } else {
                    0u16
                };

                let encoded = match &cur.kind {
                    FixupKind::Rebase { target_offset } => {
                        encode_ptr64_offset_rebase(*target_offset, next_stride4)
                    }
                    FixupKind::Bind {
                        lib_ordinal,
                        weak_import,
                        symbol_name,
                        addend,
                    } => {
                        let (ord, ptr_addend) =
                            get_or_insert_import(*lib_ordinal, *weak_import, symbol_name, *addend);
                        encode_ptr64_offset_bind(ord, ptr_addend, next_stride4)
                    }
                };
                pointer_patches.push((cur.file_offset, encoded));
            }

            i = j;
        }

        // Serialize `dyld_chained_starts_in_segment`:
        // u32 size, u16 page_size, u16 pointer_format, u64 segment_offset,
        // u32 max_valid_pointer, u16 page_count, [u16; page_count] page_start
        let raw_size = 22 + page_count * 2;
        let aligned_size = align_up_usize(raw_size, 4);
        let mut blob = Vec::with_capacity(aligned_size);
        write_u32_le(&mut blob, aligned_size as u32);
        write_u16_le(&mut blob, page_size as u16);
        write_u16_le(&mut blob, DYLD_CHAINED_PTR_64_OFFSET);
        write_u64_le(&mut blob, seg_info.segment_offset);
        write_u32_le(&mut blob, 0); // max_valid_pointer
        write_u16_le(&mut blob, page_count as u16);
        for &ps in &page_starts {
            write_u16_le(&mut blob, ps);
        }
        while blob.len() < aligned_size {
            blob.push(0);
        }
        seg_blobs.insert(*seg_idx, blob);
    }

    // Assemble `dyld_chained_starts_in_image`:
    // u32 seg_count, [u32; seg_count] seg_info_offset, followed by segment blobs.
    let starts_header_size = 4 + total_segments * 4;
    let mut starts_in_image = Vec::new();
    write_u32_le(&mut starts_in_image, total_segments as u32);

    // Reserve seg_info_offset array
    let mut seg_info_offsets = vec![0u32; total_segments];
    let mut cur_off = align_up_usize(starts_header_size, 8);
    for (&seg_idx, blob) in &seg_blobs {
        seg_info_offsets[seg_idx] = cur_off as u32;
        cur_off = align_up_usize(cur_off + blob.len(), 8);
    }
    for &off in &seg_info_offsets {
        write_u32_le(&mut starts_in_image, off);
    }
    while starts_in_image.len() < align_up_usize(starts_header_size, 8) {
        starts_in_image.push(0);
    }
    for blob in seg_blobs.values() {
        starts_in_image.extend_from_slice(blob);
        let aligned = align_up_usize(starts_in_image.len(), 8);
        starts_in_image.resize(aligned, 0);
    }

    // Assemble full `LC_DYLD_CHAINED_FIXUPS` payload.
    let starts_offset = 32usize; // 28-byte header + 4 bytes padding for 8-byte alignment
    let imports_offset = align_up_usize(starts_offset + starts_in_image.len(), 4);
    let import_entry_size = if needs_addend64 { 16 } else { 4 };
    let symbols_offset = imports_offset + imports.len() * import_entry_size;

    let mut payload = Vec::with_capacity(align_up_usize(symbols_offset + symbol_pool.len(), 8));

    // Header (28 bytes)
    write_u32_le(&mut payload, DYLD_CHAINED_FIXUPS_VERSION);
    write_u32_le(&mut payload, starts_offset as u32);
    write_u32_le(&mut payload, imports_offset as u32);
    write_u32_le(&mut payload, symbols_offset as u32);
    write_u32_le(&mut payload, imports.len() as u32);
    write_u32_le(
        &mut payload,
        if needs_addend64 {
            DYLD_CHAINED_IMPORT_ADDEND64
        } else {
            DYLD_CHAINED_IMPORT
        },
    );
    write_u32_le(&mut payload, 0); // symbols_format = 0 (uncompressed)

    // Pad to starts_offset (32)
    payload.resize(starts_offset, 0);
    payload.extend_from_slice(&starts_in_image);
    payload.resize(imports_offset, 0);

    // Imports table
    for imp in &imports {
        if needs_addend64 {
            // dyld_chained_import_addend64:
            // u64: lib_ordinal:16 | weak_import:1 | reserved:15 | name_offset:32
            // i64: addend
            let lib_ord_16 = (imp.lib_ordinal as i8 as i16 as u16) as u64;
            let word = lib_ord_16
                | ((imp.weak_import as u64) << 16)
                | ((imp.name_offset as u64) << 32);
            write_u64_le(&mut payload, word);
            write_u64_le(&mut payload, imp.addend64 as u64);
        } else {
            // dyld_chained_import:
            // u32: lib_ordinal:8 | weak_import:1 | name_offset:23
            let word = (imp.lib_ordinal as u32)
                | ((imp.weak_import as u32) << 8)
                | ((imp.name_offset & 0x007f_ffff) << 9);
            write_u32_le(&mut payload, word);
        }
    }

    debug_assert_eq!(payload.len(), symbols_offset);
    payload.extend_from_slice(&symbol_pool);

    // 8-byte align final payload
    let aligned = align_up_usize(payload.len(), 8);
    payload.resize(aligned, 0);

    ChainedFixupsOutput {
        payload,
        pointer_patches,
    }
}

// ============================================================================
// LC_DYLD_EXPORTS_TRIE
// ============================================================================

pub const EXPORT_SYMBOL_FLAGS_KIND_REGULAR: u64 = 0x00;
pub const EXPORT_SYMBOL_FLAGS_KIND_THREAD_LOCAL: u64 = 0x01;
pub const EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE: u64 = 0x02;
pub const EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION: u64 = 0x04;

/// A symbol to export in `LC_DYLD_EXPORTS_TRIE`.
#[derive(Debug, Clone, Copy)]
pub struct ExportEntry<'a> {
    pub name: &'a str,
    /// Offset from `__TEXT.vmaddr` (or absolute value if `KIND_ABSOLUTE`).
    pub address: u64,
    pub flags: u64,
}

struct TrieNode {
    terminal: Option<(u64, u64)>, // (flags, address)
    term_payload_size: u8,
    term_total_size: u8,
    child_start: u32,
    child_len: u16,
    offset: usize,
}

impl TrieNode {
    #[inline]
    fn new() -> Self {
        Self {
            terminal: None,
            term_payload_size: 0,
            term_total_size: 1, // uleb128(0) = 1 byte
            child_start: 0,
            child_len: 0,
            offset: 0,
        }
    }

    #[inline]
    fn set_terminal(&mut self, flags: u64, addr: u64) {
        self.terminal = Some((flags, addr));
        let payload = uleb128_size(flags) + uleb128_size(addr);
        self.term_payload_size = payload as u8;
        self.term_total_size = (uleb128_size(payload as u64) + payload) as u8;
    }

    #[inline]
    fn serialized_size<'a>(&self, nodes: &[TrieNode], edges: &[(&'a [u8], usize)]) -> usize {
        let mut size = self.term_total_size as usize + 1; // +1 for child_count
        let start = self.child_start as usize;
        let end = start + self.child_len as usize;
        for &(edge, child_idx) in &edges[start..end] {
            size += edge.len() + 1; // NUL-terminated edge string
            size += uleb128_size(nodes[child_idx].offset as u64);
        }
        size
    }
}

/// Build an `LC_DYLD_EXPORTS_TRIE` ULEB128 prefix-trie blob from exported symbols.
///
/// Uses an O(N) top-down radix-trie builder over the lexicographically sorted slice
/// with a flat edge pool (zero per-node heap allocations, zero linear child scans).
pub fn build_exports_trie<'a>(exports: &[ExportEntry<'a>]) -> Vec<u8> {
    if exports.is_empty() {
        return Vec::new();
    }

    let is_sorted = exports
        .windows(2)
        .all(|w| w[0].name.as_bytes() <= w[1].name.as_bytes());
    let sorted_owned;
    let sorted: &[ExportEntry<'a>] = if is_sorted {
        exports
    } else {
        let mut tmp = exports.to_vec();
        tmp.sort_unstable_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
        sorted_owned = tmp;
        &sorted_owned
    };

    let mut nodes: Vec<TrieNode> = Vec::with_capacity(sorted.len() * 2);
    let mut edges: Vec<(&'a [u8], usize)> = Vec::with_capacity(sorted.len() * 2);
    let mut scratch: Vec<(&'a [u8], usize)> = Vec::with_capacity(256);
    build_radix_node(&mut nodes, &mut edges, &mut scratch, sorted, 0);

    // Iterate offset assignment until fixed point (ULEB128 child offsets converge quickly).
    let final_size = loop {
        let mut changed = false;
        let mut cur_offset = 0usize;
        for i in 0..nodes.len() {
            if nodes[i].offset != cur_offset {
                nodes[i].offset = cur_offset;
                changed = true;
            }
            cur_offset += nodes[i].serialized_size(&nodes, &edges);
        }
        if !changed {
            break cur_offset;
        }
    };

    // Serialize trie
    let mut out = Vec::with_capacity(align_up_usize(final_size, 8));
    for node in &nodes {
        write_uleb128(&mut out, node.term_payload_size as u64);
        if let Some((flags, addr)) = node.terminal {
            write_uleb128(&mut out, flags);
            write_uleb128(&mut out, addr);
        }
        debug_assert!(node.child_len <= 255);
        out.push(node.child_len as u8);
        let start = node.child_start as usize;
        let end = start + node.child_len as usize;
        for &(edge, child_idx) in &edges[start..end] {
            out.extend_from_slice(edge);
            out.push(0);
            write_uleb128(&mut out, nodes[child_idx].offset as u64);
        }
    }

    // 8-byte align
    let aligned = align_up_usize(out.len(), 8);
    out.resize(aligned, 0);
    out
}

/// Top-down O(N) radix-trie construction on a lexicographically sorted `slice` at byte offset `depth`.
fn build_radix_node<'a>(
    nodes: &mut Vec<TrieNode>,
    edges: &mut Vec<(&'a [u8], usize)>,
    scratch: &mut Vec<(&'a [u8], usize)>,
    slice: &[ExportEntry<'a>],
    depth: usize,
) -> usize {
    let node_idx = nodes.len();
    nodes.push(TrieNode::new());

    let mut i = 0usize;
    // Handle terminal entry (exact match at `depth`).
    while i < slice.len() && slice[i].name.len() == depth {
        nodes[node_idx].set_terminal(slice[i].flags, slice[i].address);
        i += 1;
    }

    // Partition remaining entries by their next byte at `depth`.
    // Because `slice` is sorted, all entries sharing `first_byte` are contiguous,
    // and their group LCP equals `lcp(first, last)`.
    let scratch_base = scratch.len();
    while i < slice.len() {
        let first_bytes = slice[i].name.as_bytes();
        let lead = first_bytes[depth];
        let mut j = i + 1;
        while j < slice.len() && slice[j].name.as_bytes()[depth] == lead {
            j += 1;
        }
        let last_bytes = slice[j - 1].name.as_bytes();
        let lcp = first_bytes[depth..]
            .iter()
            .zip(last_bytes[depth..].iter())
            .take_while(|(a, b)| a == b)
            .count();
        let edge = &first_bytes[depth..depth + lcp];
        let child_idx = build_radix_node(nodes, edges, scratch, &slice[i..j], depth + lcp);
        scratch.push((edge, child_idx));
        i = j;
    }

    let child_len = scratch.len() - scratch_base;
    if child_len > 0 {
        let child_start = edges.len() as u32;
        edges.extend_from_slice(&scratch[scratch_base..]);
        scratch.truncate(scratch_base);
        nodes[node_idx].child_start = child_start;
        nodes[node_idx].child_len = child_len as u16;
    }
    node_idx
}

// ============================================================================
// LC_FUNCTION_STARTS
// ============================================================================

/// Encode `LC_FUNCTION_STARTS` from sorted function offsets relative to `__TEXT.vmaddr`.
pub fn build_function_starts(mut func_offsets: Vec<u64>) -> Vec<u8> {
    if func_offsets.is_empty() {
        return Vec::new();
    }
    func_offsets.sort_unstable();
    func_offsets.dedup();

    let mut out = Vec::new();
    let mut prev = 0u64;
    for off in func_offsets {
        let delta = off.saturating_sub(prev);
        if delta > 0 || prev == 0 {
            write_uleb128(&mut out, delta);
            prev = off;
        }
    }
    out.push(0); // terminator
    let aligned = align_up_usize(out.len(), 8);
    out.resize(aligned, 0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::macho::{read_u16_le, read_u32_le};

    fn read_uleb128(buf: &[u8], off: &mut usize) -> u64 {
        let mut result = 0u64;
        let mut shift = 0u32;
        loop {
            let b = buf[*off];
            *off += 1;
            result |= ((b & 0x7f) as u64) << shift;
            if (b & 0x80) == 0 {
                break;
            }
            shift += 7;
        }
        result
    }

    #[test]
    fn uleb128_roundtrip() {
        for val in [0u64, 1, 127, 128, 16383, 16384, 0x100000, u64::MAX] {
            let mut buf = Vec::new();
            write_uleb128(&mut buf, val);
            assert_eq!(buf.len(), uleb128_size(val));
            let mut off = 0;
            assert_eq!(read_uleb128(&buf, &mut off), val);
            assert_eq!(off, buf.len());
        }
    }

    #[test]
    fn chained_fixups_rebase_and_bind() {
        let segments = vec![SegmentFixupInfo {
            seg_index: 2,
            segment_offset: 0x4000,
            vmsize: 0x4000,
        }];
        let fixups = vec![
            FixupEntry {
                seg_index: 2,
                seg_offset: 0x0,
                file_offset: 0x4000,
                kind: FixupKind::Bind {
                    lib_ordinal: 1,
                    weak_import: false,
                    symbol_name: "_printf".to_string(),
                    addend: 0,
                },
            },
            FixupEntry {
                seg_index: 2,
                seg_offset: 0x8,
                file_offset: 0x4008,
                kind: FixupKind::Rebase {
                    target_offset: 0x1234,
                },
            },
        ];

        let out = build_chained_fixups(5, &segments, &fixups);
        assert_eq!(out.pointer_patches.len(), 2);

        // First pointer: bind ordinal 0, next = 2 (8 bytes / 4)
        let (off0, val0) = out.pointer_patches[0];
        assert_eq!(off0, 0x4000);
        assert_eq!(val0 >> 63, 1); // bind = 1
        assert_eq!(val0 & 0x00ff_ffff, 0); // ordinal 0
        assert_eq!((val0 >> 51) & 0xfff, 2); // next = 2 * 4 = 8

        // Second pointer: rebase target 0x1234, next = 0
        let (off1, val1) = out.pointer_patches[1];
        assert_eq!(off1, 0x4008);
        assert_eq!(val1 >> 63, 0); // bind = 0
        assert_eq!(val1 & 0x000f_ffff_ffff, 0x1234);
        assert_eq!((val1 >> 51) & 0xfff, 0); // end of chain

        // Check header
        let p = &out.payload;
        assert_eq!(read_u32_le(p, 0), Some(DYLD_CHAINED_FIXUPS_VERSION));
        assert_eq!(read_u32_le(p, 4), Some(32)); // starts_offset
        assert_eq!(read_u32_le(p, 16), Some(1)); // imports_count
        assert_eq!(read_u32_le(p, 20), Some(DYLD_CHAINED_IMPORT));

        // Check starts_in_image
        assert_eq!(read_u32_le(p, 32), Some(5)); // seg_count
        assert_eq!(read_u32_le(p, 36), Some(0)); // seg 0
        assert_eq!(read_u32_le(p, 40), Some(0)); // seg 1
        let seg2_off = read_u32_le(p, 44).unwrap() as usize;
        assert!(seg2_off > 0);
        let seg2 = &p[32 + seg2_off..];
        assert_eq!(read_u16_le(seg2, 4), Some(0x4000)); // page_size
        assert_eq!(read_u16_le(seg2, 6), Some(DYLD_CHAINED_PTR_64_OFFSET));
        assert_eq!(read_u16_le(seg2, 20), Some(1)); // page_count
        assert_eq!(read_u16_le(seg2, 22), Some(0)); // page_start[0] = 0
    }

    #[test]
    fn exports_trie_lookup() {
        let exports = vec![
            ExportEntry {
                name: "_main",
                address: 0x3f00,
                flags: EXPORT_SYMBOL_FLAGS_KIND_REGULAR,
            },
            ExportEntry {
                name: "_malloc_hook",
                address: 0x3f40,
                flags: EXPORT_SYMBOL_FLAGS_KIND_REGULAR,
            },
            ExportEntry {
                name: "_foo",
                address: 0x3f80,
                flags: EXPORT_SYMBOL_FLAGS_KIND_REGULAR | EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION,
            },
        ];

        let trie = build_exports_trie(&exports);
        assert!(!trie.is_empty());
        assert_eq!(trie.len() % 8, 0);

        // Walk the trie to verify every symbol can be looked up accurately.
        fn lookup(trie: &[u8], sym: &str) -> Option<(u64, u64)> {
            let mut node_off = 0usize;
            let mut rem = sym.as_bytes();
            loop {
                let mut off = node_off;
                let term_size = read_uleb128(trie, &mut off) as usize;
                if rem.is_empty() {
                    if term_size == 0 {
                        return None;
                    }
                    let flags = read_uleb128(trie, &mut off);
                    let addr = read_uleb128(trie, &mut off);
                    return Some((flags, addr));
                }
                off += term_size;
                let child_count = trie[off];
                off += 1;
                let mut found = false;
                for _ in 0..child_count {
                    let edge_start = off;
                    while trie[off] != 0 {
                        off += 1;
                    }
                    let edge = &trie[edge_start..off];
                    off += 1; // NUL
                    let child_off = read_uleb128(trie, &mut off) as usize;
                    if let Some(rest) = rem.strip_prefix(edge) {
                        rem = rest;
                        node_off = child_off;
                        found = true;
                        break;
                    }
                }
                if !found {
                    return None;
                }
            }
        }

        assert_eq!(lookup(&trie, "_main"), Some((0, 0x3f00)));
        assert_eq!(lookup(&trie, "_malloc_hook"), Some((0, 0x3f40)));
        assert_eq!(lookup(&trie, "_foo"), Some((0x04, 0x3f80)));
        assert_eq!(lookup(&trie, "_missing"), None);
    }
}
