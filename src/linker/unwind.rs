//! Apple arm64 `__TEXT,__unwind_info` synthesis from `__LD,__compact_unwind`
//! and `__TEXT,__eh_frame` FDE PC-relative relocation.

use std::cmp::Reverse;

use crate::hash::{FxHashMap, FxHashSet};

use crate::input::{ObjectFile, Reloc};
use crate::linker::layout::{AtomPlacement, GotTarget, Layout};
use crate::linker::resolve::{AtomSource, GlobalSymbol, ResolvedLink};
use crate::macho::{
    read_u32_le, read_u64_le, write_u16_le, write_u32_le, ARM64_RELOC_ADDEND,
};

pub const UNWIND_SECTION_VERSION: u32 = 1;
pub const UNWIND_SECOND_LEVEL_REGULAR: u32 = 2;
pub const UNWIND_SECOND_LEVEL_COMPRESSED: u32 = 3;
pub const UNWIND_ARM64_MODE_MASK: u32 = 0x0f00_0000;
pub const UNWIND_ARM64_MODE_DWARF: u32 = 0x0300_0000;
pub const UNWIND_HAS_LSDA: u32 = 0x4000_0000;
pub const UNWIND_PERSONALITY_MASK: u32 = 0x3000_0000;
pub const UNWIND_PERSONALITY_SHIFT: u32 = 28;

/// Maximum global common encodings allowed by Apple Mach-O `__unwind_info` format (`0..=126`).
const MAX_COMMON_ENCODINGS: usize = 127;
/// Maximum page-local encodings in a compressed 2nd-level page.
const MAX_PAGE_LOCAL_ENCODINGS: usize = 128;
/// Maximum total encoding indices addressable by 8-bit `encodingIndex` (`common + local <= 255`).
const MAX_TOTAL_ENCODING_INDICES: usize = 255;
/// Maximum byte size of a 2nd-level page (4 KiB).
const MAX_SECOND_LEVEL_PAGE_BYTES: usize = 4096;
/// Maximum 24-bit function offset delta in a compressed 2nd-level page (`< 16 MiB`).
const MAX_COMPRESSED_FUNC_DELTA: u32 = 0x00ff_ffff;
/// Maximum entries in one 4096-byte `UNWIND_SECOND_LEVEL_REGULAR` page:
/// 8-byte header + 511 * 8-byte entries = 4096 bytes.
const MAX_REGULAR_ENTRIES_PER_PAGE: usize = 511;

/// A single parsed `__LD,__compact_unwind` entry belonging to a live function atom.
#[derive(Debug, Clone)]
pub struct CompactUnwindEntry {
    pub func_atom_idx: usize,
    pub func_atom_offset: u64,
    pub func_length: u32,
    pub encoding: u32,
    pub personality: Option<GotTarget>,
    pub lsda: Option<(usize, u64)>, // (atom_idx, atom_offset)
}

/// Collected compact unwind data computed during layout (exact size known before addresses).
#[derive(Debug, Clone, Default)]
pub struct UnwindPlan {
    pub entries: Vec<CompactUnwindEntry>,
    /// Unique personality GOT targets (1-based index in encoding = pos + 1; max 3).
    pub personalities: Vec<GotTarget>,
    pub personality_map: FxHashMap<GotTarget, u32>,
    /// Exact serialized byte size of `__TEXT,__unwind_info` (0 if no entries).
    pub section_size: u64,
}

impl UnwindPlan {
    /// Compute the exact compressed `__TEXT,__unwind_info` section size once all `__TEXT,__text`
    /// atom virtual addresses have been assigned.
    pub fn finalize_compressed_size(
        &mut self,
        text_vmaddr: u64,
        atom_placements: &[AtomPlacement],
    ) {
        if self.entries.is_empty() {
            self.section_size = 0;
            return;
        }
        let prepared = prepare_unwind_entries(self, text_vmaddr, atom_placements, None);
        if prepared.is_empty() {
            self.section_size = 0;
            return;
        }
        let (common_encodings, common_map) = build_common_encodings(&prepared);
        let pages = partition_unwind_pages(&prepared, common_encodings.len(), &common_map);
        let num_lsdas = prepared.iter().filter(|e| e.lsda_offset.is_some()).count();

        let header_size = 28usize;
        let common_bytes = common_encodings.len() * 4;
        let personality_bytes = self.personalities.len() * 4;
        let first_level_bytes = (pages.len() + 1) * 12;
        let lsda_bytes = num_lsdas * 8;
        let second_level_bytes: usize = pages.iter().map(|p| p.byte_size()).sum();

        self.section_size = (header_size
            + common_bytes
            + personality_bytes
            + first_level_bytes
            + lsda_bytes
            + second_level_bytes) as u64;
    }
}

/// Collect all live compact unwind entries from input `__LD,__compact_unwind` sections.
pub fn collect_compact_unwind(resolved: &ResolvedLink) -> UnwindPlan {
    let mut entries: Vec<CompactUnwindEntry> = Vec::new();
    let mut personalities: Vec<GotTarget> = Vec::new();
    let mut personality_map: FxHashMap<GotTarget, u32> = FxHashMap::default();

    for (obj_idx, obj) in resolved.objects.iter().enumerate() {
        for sect in &obj.sections {
            if sect.segname != "__LD" || sect.sectname != "__compact_unwind" {
                continue;
            }
            if sect.data.len() < 32 {
                continue;
            }

            // Index relocations by byte offset within `__compact_unwind`.
            let mut reloc_by_off: FxHashMap<u32, (Reloc, i64)> =
                FxHashMap::with_capacity_and_hasher(sect.relocs.len(), Default::default());
            let mut pending_addend = 0i64;
            for &r in &sect.relocs {
                if r.kind == ARM64_RELOC_ADDEND {
                    pending_addend = r.addend_24bit();
                    continue;
                }
                reloc_by_off.insert(r.offset, (r, pending_addend));
                pending_addend = 0;
            }

            let count = sect.data.len() / 32;
            for i in 0..count {
                let base = i * 32;
                let func_length = read_u32_le(&sect.data, base + 8).unwrap_or(0);
                let encoding = read_u32_le(&sect.data, base + 12).unwrap_or(0);

                // Resolve function_start at base + 0.
                let Some(&(func_reloc, func_addend)) = reloc_by_off.get(&(base as u32)) else {
                    continue;
                };
                let implicit_func = read_u64_le(&sect.data, base).unwrap_or(0);
                let Some((func_atom_idx, func_atom_offset)) = resolve_cu_atom_target(
                    resolved,
                    obj_idx,
                    obj,
                    &func_reloc,
                    implicit_func,
                    func_addend,
                    true,
                ) else {
                    continue;
                };
                if !resolved.atoms[func_atom_idx].live {
                    continue;
                }

                // Resolve optional personality at base + 16.
                let personality = reloc_by_off.get(&((base + 16) as u32)).and_then(
                    |&(p_reloc, _)| resolve_cu_got_target(resolved, obj_idx, obj, &p_reloc),
                );
                if let Some(ref p_target) = personality {
                    if !personality_map.contains_key(p_target) && personalities.len() < 3 {
                        let idx_1based = (personalities.len() + 1) as u32;
                        personalities.push(p_target.clone());
                        personality_map.insert(p_target.clone(), idx_1based);
                    }
                }

                // Resolve optional LSDA at base + 24.
                let lsda = reloc_by_off
                    .get(&((base + 24) as u32))
                    .and_then(|&(l_reloc, l_addend)| {
                        let implicit_lsda = read_u64_le(&sect.data, base + 24).unwrap_or(0);
                        resolve_cu_atom_target(
                            resolved,
                            obj_idx,
                            obj,
                            &l_reloc,
                            implicit_lsda,
                            l_addend,
                            false,
                        )
                    })
                    .filter(|&(lsda_atom_idx, _)| resolved.atoms[lsda_atom_idx].live);

                entries.push(CompactUnwindEntry {
                    func_atom_idx,
                    func_atom_offset,
                    func_length,
                    encoding,
                    personality,
                    lsda,
                });
            }
        }
    }

    if entries.is_empty() {
        return UnwindPlan::default();
    }

    // Compute exact serialized size (we will deduplicate by functionOffset in writer,
    // so allocate exact upper bound; trailing zero padding is valid in __unwind_info).
    let num_entries = entries.len();
    let num_lsdas = entries.iter().filter(|e| e.lsda.is_some()).count();
    let num_pages = num_entries.div_ceil(MAX_REGULAR_ENTRIES_PER_PAGE);
    let section_size = compute_unwind_info_size(personalities.len(), num_pages, num_lsdas, num_entries);

    UnwindPlan {
        entries,
        personalities,
        personality_map,
        section_size: section_size as u64,
    }
}

fn compute_unwind_info_size(
    num_personalities: usize,
    num_pages: usize,
    num_lsdas: usize,
    num_entries: usize,
) -> usize {
    let header_size = 28;
    let personality_bytes = num_personalities * 4;
    let first_level_bytes = (num_pages + 1) * 12;
    let lsda_bytes = num_lsdas * 8;
    let second_level_bytes = num_pages * 8 + num_entries * 8;
    header_size + personality_bytes + first_level_bytes + lsda_bytes + second_level_bytes
}

fn resolve_cu_atom_target(
    resolved: &ResolvedLink,
    obj_idx: usize,
    obj: &ObjectFile,
    reloc: &Reloc,
    implicit_val: u64,
    explicit_addend: i64,
    require_same_owner: bool,
) -> Option<(usize, u64)> {
    if reloc.is_extern {
        let sym = obj.symbols.get(reloc.symbol_or_section as usize)?;
        let addend = (implicit_val as i64).wrapping_add(explicit_addend);
        if sym.is_external() {
            match resolved.globals.get(&sym.name)? {
                GlobalSymbol::Defined {
                    obj_idx: win_obj,
                    atom_idx,
                    atom_offset,
                    ..
                } => {
                    // If this object's weak definition was superseded by another object, skip.
                    if require_same_owner && *win_obj != obj_idx {
                        return None;
                    }
                    let off = (*atom_offset as i64).wrapping_add(addend).max(0) as u64;
                    Some((*atom_idx, off))
                }
                _ => None,
            }
        } else {
            let sect_idx = sym.section_index()?;
            let total_off = (sym.section_offset as i64).wrapping_add(addend).max(0) as u64;
            resolved.find_atom_for_section_offset(obj_idx, sect_idx, total_off)
        }
    } else {
        if reloc.symbol_or_section == 0 {
            return None;
        }
        let target_sect_idx = (reloc.symbol_or_section - 1) as usize;
        let target_sect = obj.sections.get(target_sect_idx)?;
        let sect_off = implicit_val
            .wrapping_sub(target_sect.addr)
            .wrapping_add(explicit_addend as u64);
        resolved.find_atom_for_section_offset(obj_idx, target_sect_idx, sect_off)
    }
}

fn resolve_cu_got_target(
    resolved: &ResolvedLink,
    obj_idx: usize,
    obj: &ObjectFile,
    reloc: &Reloc,
) -> Option<GotTarget> {
    if !reloc.is_extern {
        return None;
    }
    let sym = obj.symbols.get(reloc.symbol_or_section as usize)?;
    if sym.is_external() {
        Some(GotTarget::GlobalSymbol(sym.name.clone()))
    } else {
        let sect_idx = sym.section_index()?;
        let (atom_idx, offset) =
            resolved.find_atom_for_section_offset(obj_idx, sect_idx, sym.section_offset)?;
        Some(GotTarget::LocalAtom { atom_idx, offset })
    }
}

#[derive(Clone, Copy)]
struct FinalUnwindEntry {
    func_offset: u32,
    func_length: u32,
    encoding: u32,
    lsda_offset: Option<u32>,
}

enum SecondLevelPage {
    Compressed {
        start: usize,
        local_encodings: Vec<u32>,
        /// `(func_delta_24bit, enc_idx_8bit)` per entry in this page.
        encoded_entries: Vec<u32>,
    },
    Regular {
        start: usize,
        end: usize,
    },
}

impl SecondLevelPage {
    fn start(&self) -> usize {
        match *self {
            Self::Compressed { start, .. } | Self::Regular { start, .. } => start,
        }
    }

    fn byte_size(&self) -> usize {
        match self {
            Self::Compressed {
                encoded_entries,
                local_encodings,
                ..
            } => 12 + encoded_entries.len() * 4 + local_encodings.len() * 4,
            Self::Regular { start, end } => 8 + (end - start) * 8,
        }
    }
}

fn prepare_unwind_entries(
    plan: &UnwindPlan,
    text_vmaddr: u64,
    atom_placements: &[AtomPlacement],
    eh_frame_fde_map: Option<&FxHashMap<u64, u32>>,
) -> Vec<FinalUnwindEntry> {
    let mut final_entries: Vec<FinalUnwindEntry> = Vec::with_capacity(plan.entries.len());
    for e in &plan.entries {
        let func_vmaddr = atom_placements[e.func_atom_idx].vmaddr + e.func_atom_offset;
        let func_offset = func_vmaddr.wrapping_sub(text_vmaddr) as u32;

        let mut encoding = e.encoding;
        encoding &= !UNWIND_PERSONALITY_MASK;
        if let Some(ref p_target) = e.personality {
            if let Some(&idx_1based) = plan.personality_map.get(p_target) {
                encoding |= (idx_1based & 0x3) << UNWIND_PERSONALITY_SHIFT;
            }
        }

        let lsda_offset = e.lsda.map(|(atom_idx, off)| {
            let lsda_vmaddr = atom_placements[atom_idx].vmaddr + off;
            lsda_vmaddr.wrapping_sub(text_vmaddr) as u32
        });
        if lsda_offset.is_some() {
            encoding |= UNWIND_HAS_LSDA;
        } else {
            encoding &= !UNWIND_HAS_LSDA;
        }

        if (encoding & UNWIND_ARM64_MODE_MASK) == UNWIND_ARM64_MODE_DWARF {
            if let Some(fde_map) = eh_frame_fde_map {
                if let Some(&fde_off) = fde_map.get(&func_vmaddr) {
                    encoding = (encoding & !0x00ff_ffff) | (fde_off & 0x00ff_ffff);
                }
            }
        }

        final_entries.push(FinalUnwindEntry {
            func_offset,
            func_length: e.func_length,
            encoding,
            lsda_offset,
        });
    }

    final_entries.sort_by_key(|e| e.func_offset);
    final_entries.dedup_by_key(|e| e.func_offset);

    // Insert `encoding = 0` (no compact unwind info) gap sentinels whenever a function
    // without compact unwind info (e.g. `-C panic=abort` Rust functions after ExtTSP
    // reordering) sits between `entry[i].end` and `entry[i+1].start`. Without this,
    // `libunwind` binary-searches the gap into `entry[i]` and applies the wrong
    // function's unwind/DWARF encoding. Matches Apple `ld64` behavior.
    let mut with_gaps: Vec<FinalUnwindEntry> = Vec::with_capacity(final_entries.len());
    for i in 0..final_entries.len() {
        let cur = final_entries[i];
        with_gaps.push(cur);
        if i + 1 < final_entries.len() && cur.encoding != 0 && cur.func_length > 0 {
            let cur_end = cur.func_offset.saturating_add(cur.func_length);
            let next_start = final_entries[i + 1].func_offset;
            if cur_end < next_start {
                with_gaps.push(FinalUnwindEntry {
                    func_offset: cur_end,
                    func_length: next_start - cur_end,
                    encoding: 0,
                    lsda_offset: None,
                });
            }
        }
    }
    with_gaps
}

/// Frequency-ranked dictionary coding for global `commonEncodings` (up to 127 non-DWARF encodings,
/// sorted by descending frequency with deterministic tie-breaking by encoding value).
fn build_common_encodings(entries: &[FinalUnwindEntry]) -> (Vec<u32>, FxHashMap<u32, u8>) {
    let mut freq: FxHashMap<u32, usize> = FxHashMap::default();
    for e in entries {
        if (e.encoding & UNWIND_ARM64_MODE_MASK) != UNWIND_ARM64_MODE_DWARF {
            *freq.entry(e.encoding).or_insert(0) += 1;
        }
    }
    let mut ranked: Vec<(u32, usize)> = freq.into_iter().collect();
    ranked.sort_unstable_by_key(|&(enc, count)| (Reverse(count), enc));
    ranked.truncate(MAX_COMMON_ENCODINGS);

    let mut common: Vec<u32> = Vec::with_capacity(ranked.len());
    let mut map: FxHashMap<u32, u8> =
        FxHashMap::with_capacity_and_hasher(ranked.len(), Default::default());
    for (idx, (enc, _)) in ranked.into_iter().enumerate() {
        map.insert(enc, idx as u8);
        common.push(enc);
    }
    (common, map)
}

/// Partition sorted `entries` into 4 KiB 2nd-level pages, emitting `UNWIND_SECOND_LEVEL_COMPRESSED`
/// (4-byte entries) whenever the page fits within 24-bit offset delta and `<= 128` local encodings,
/// falling back cleanly to `UNWIND_SECOND_LEVEL_REGULAR` (8-byte entries) otherwise.
fn partition_unwind_pages(
    entries: &[FinalUnwindEntry],
    common_count: usize,
    common_map: &FxHashMap<u32, u8>,
) -> Vec<SecondLevelPage> {
    let mut pages = Vec::new();
    let mut cursor = 0usize;
    let max_local = MAX_PAGE_LOCAL_ENCODINGS.min(MAX_TOTAL_ENCODING_INDICES - common_count);

    while cursor < entries.len() {
        let first_off = entries[cursor].func_offset;
        let mut local_encodings: Vec<u32> = Vec::new();
        let mut local_map: FxHashMap<u32, u8> = FxHashMap::default();
        let mut encoded_entries: Vec<u32> = Vec::new();

        let mut end = cursor;
        while end < entries.len() {
            let e = &entries[end];
            let delta = e.func_offset.wrapping_sub(first_off);
            if delta > MAX_COMPRESSED_FUNC_DELTA {
                break;
            }

            let is_dwarf = (e.encoding & UNWIND_ARM64_MODE_MASK) == UNWIND_ARM64_MODE_DWARF;
            let enc_idx_opt: Option<(u8, bool)> = if !is_dwarf {
                if let Some(&idx) = common_map.get(&e.encoding) {
                    Some((idx, false))
                } else if let Some(&idx) = local_map.get(&e.encoding) {
                    Some((idx, false))
                } else if local_encodings.len() < max_local {
                    Some(((common_count + local_encodings.len()) as u8, true))
                } else {
                    None
                }
            } else if local_encodings.len() < max_local {
                // DWARF encodings carry per-function FDE offsets: reserve a dedicated local slot
                // so `finalize_compressed_size` and `build_unwind_info_bytes` match byte-for-byte.
                Some(((common_count + local_encodings.len()) as u8, true))
            } else {
                None
            };

            let Some((enc_idx, needs_new_local)) = enc_idx_opt else {
                break;
            };
            let next_local_len = local_encodings.len() + usize::from(needs_new_local);
            let next_page_bytes = 12 + (encoded_entries.len() + 1) * 4 + next_local_len * 4;
            if next_page_bytes > MAX_SECOND_LEVEL_PAGE_BYTES {
                break;
            }

            if needs_new_local {
                if !is_dwarf {
                    local_map.insert(e.encoding, enc_idx);
                }
                local_encodings.push(e.encoding);
            }
            encoded_entries.push((delta & 0x00ff_ffff) | ((enc_idx as u32) << 24));
            end += 1;
        }

        if end > cursor {
            pages.push(SecondLevelPage::Compressed {
                start: cursor,
                local_encodings,
                encoded_entries,
            });
            cursor = end;
        } else {
            // Fallback to `UNWIND_SECOND_LEVEL_REGULAR` (8-byte entries).
            let reg_end = (cursor + MAX_REGULAR_ENTRIES_PER_PAGE).min(entries.len());
            pages.push(SecondLevelPage::Regular {
                start: cursor,
                end: reg_end,
            });
            cursor = reg_end;
        }
    }

    pages
}

/// Serialize `__TEXT,__unwind_info` once all final function/LSDA/GOT/eh_frame addresses are known.
///
/// Uses frequency-ranked `commonEncodings` + `UNWIND_SECOND_LEVEL_COMPRESSED` (4-byte entries)
/// with clean fallback to `UNWIND_SECOND_LEVEL_REGULAR`.
pub fn build_unwind_info_bytes(
    plan: &UnwindPlan,
    layout: &Layout,
    eh_frame_fde_map: &FxHashMap<u64, u32>,
) -> Vec<u8> {
    if plan.entries.is_empty() {
        return Vec::new();
    }

    let text_vmaddr = layout.text_vmaddr();
    let final_entries =
        prepare_unwind_entries(plan, text_vmaddr, &layout.atom_placements, Some(eh_frame_fde_map));
    if final_entries.is_empty() {
        return Vec::new();
    }

    let (common_encodings, common_map) = build_common_encodings(&final_entries);
    let pages = partition_unwind_pages(&final_entries, common_encodings.len(), &common_map);
    let num_pages = pages.len();

    // Build personality offsets (offset from __TEXT.vmaddr to each personality's GOT slot).
    let mut personality_offsets: Vec<u32> = Vec::with_capacity(plan.personalities.len());
    for p_target in &plan.personalities {
        let off = layout
            .get_got_index(p_target)
            .map(|idx| layout.got_entries[idx].vmaddr.wrapping_sub(text_vmaddr) as u32)
            .unwrap_or(0);
        personality_offsets.push(off);
    }

    // Build sorted LSDA table: (func_offset, lsda_offset).
    let mut lsda_entries: Vec<(u32, u32)> = Vec::new();
    for e in &final_entries {
        if let Some(lsda_off) = e.lsda_offset {
            lsda_entries.push((e.func_offset, lsda_off));
        }
    }

    let header_size = 28usize;
    let common_off = header_size;
    let personality_off = common_off + common_encodings.len() * 4;
    let index_off = personality_off + personality_offsets.len() * 4;
    let lsda_off = index_off + (num_pages + 1) * 12;
    let second_level_start = lsda_off + lsda_entries.len() * 8;

    let mut out = Vec::with_capacity(plan.section_size as usize);

    // 1. Header (28 bytes)
    write_u32_le(&mut out, UNWIND_SECTION_VERSION);
    write_u32_le(&mut out, common_off as u32);
    write_u32_le(&mut out, common_encodings.len() as u32);
    write_u32_le(&mut out, personality_off as u32);
    write_u32_le(&mut out, personality_offsets.len() as u32);
    write_u32_le(&mut out, index_off as u32);
    write_u32_le(&mut out, (num_pages + 1) as u32);

    // 2. Common encodings dictionary (frequency-ranked, deterministic)
    for &enc in &common_encodings {
        write_u32_le(&mut out, enc);
    }

    // 3. Personality array
    for &p_off in &personality_offsets {
        write_u32_le(&mut out, p_off);
    }

    // 4. First-level index array (one per page + 1 sentinel)
    let mut cur_page_off = second_level_start;
    let mut lsda_cursor = 0usize;
    for page in &pages {
        let first_func_off = final_entries[page.start()].func_offset;
        while lsda_cursor < lsda_entries.len() && lsda_entries[lsda_cursor].0 < first_func_off {
            lsda_cursor += 1;
        }
        write_u32_le(&mut out, first_func_off);
        write_u32_le(&mut out, cur_page_off as u32);
        write_u32_le(&mut out, (lsda_off + lsda_cursor * 8) as u32);
        cur_page_off += page.byte_size();
    }

    // Sentinel entry
    let last = final_entries.last().unwrap();
    let end_func_off = last.func_offset.saturating_add(last.func_length.max(1));
    write_u32_le(&mut out, end_func_off);
    write_u32_le(&mut out, 0);
    write_u32_le(&mut out, (lsda_off + lsda_entries.len() * 8) as u32);

    // 5. LSDA index array
    for &(f_off, l_off) in &lsda_entries {
        write_u32_le(&mut out, f_off);
        write_u32_le(&mut out, l_off);
    }

    // 6. Second-level pages (compressed or regular)
    debug_assert_eq!(out.len(), second_level_start);
    for page in &pages {
        match page {
            SecondLevelPage::Compressed {
                local_encodings,
                encoded_entries,
                ..
            } => {
                let entry_page_off = 12u16;
                let enc_page_off = (12 + encoded_entries.len() * 4) as u16;
                write_u32_le(&mut out, UNWIND_SECOND_LEVEL_COMPRESSED);
                write_u16_le(&mut out, entry_page_off);
                write_u16_le(&mut out, encoded_entries.len() as u16);
                write_u16_le(&mut out, enc_page_off);
                write_u16_le(&mut out, local_encodings.len() as u16);
                for &word in encoded_entries {
                    write_u32_le(&mut out, word);
                }
                for &enc in local_encodings {
                    write_u32_le(&mut out, enc);
                }
            }
            SecondLevelPage::Regular { start, end } => {
                write_u32_le(&mut out, UNWIND_SECOND_LEVEL_REGULAR);
                write_u16_le(&mut out, 8);
                write_u16_le(&mut out, (end - start) as u16);
                for entry in &final_entries[*start..*end] {
                    write_u32_le(&mut out, entry.func_offset);
                    write_u32_le(&mut out, entry.encoding);
                }
            }
        }
    }

    if out.len() < plan.section_size as usize {
        out.resize(plan.section_size as usize, 0);
    }

    out
}

/// Relocate PC-relative `pc_begin` and `lsda` pointers in all live `__TEXT,__eh_frame` atoms
/// inside `out`, and return a map from `func_vmaddr` -> byte offset of its FDE in `__TEXT,__eh_frame`.
pub fn relocate_eh_frame(
    resolved: &ResolvedLink,
    layout: &Layout,
    out: &mut [u8],
) -> FxHashMap<u64, u32> {
    let mut fde_map: FxHashMap<u64, u32> = FxHashMap::default();

    let Some(&(eh_frame_vmaddr, _)) = layout
        .section_ranges
        .get(&("__TEXT".to_string(), "__eh_frame".to_string()))
    else {
        return fde_map;
    };

    for atom in &resolved.atoms {
        if !atom.live || atom.is_zerofill || atom.segname != "__TEXT" || atom.sectname != "__eh_frame"
        {
            continue;
        }
        let AtomSource::ObjectSection {
            obj_idx,
            sect_idx,
            sect_offset,
        } = atom.source
        else {
            continue;
        };

        let obj = &resolved.objects[obj_idx];
        let eh_sect = &obj.sections[sect_idx];
        let placement = layout.atom_placements[atom.index];
        let atom_file_start = placement.file_offset as usize;
        let atom_len = atom.size as usize;
        if atom_file_start + atom_len > out.len() {
            continue;
        }

        // Track byte offsets inside this atom that were already relocated by Mach-O relocs
        // (e.g. ThinLTO emits explicit ARM64_RELOC_SUBTRACTOR + UNSIGNED pairs in __eh_frame).
        let atom_relocs = resolved.atom_relocs(atom);
        let relocated_offsets: Option<FxHashSet<u32>> = if atom_relocs.is_empty() {
            None
        } else {
            let mut s = FxHashSet::with_capacity_and_hasher(atom_relocs.len(), Default::default());
            for r in atom_relocs {
                s.insert(r.offset);
            }
            Some(s)
        };

        // Parse CIEs and FDEs sequentially within this atom.
        let mut cie_info: FxHashMap<usize, CieEncodings> = FxHashMap::default();
        let mut pos = 0usize;
        while pos + 4 <= atom_len {
            let rec_len = read_u32_le(out, atom_file_start + pos).unwrap_or(0) as usize;
            if rec_len == 0 {
                pos += 4;
                continue;
            }
            let rec_end = pos + 4 + rec_len;
            if rec_end > atom_len || pos + 8 > atom_len {
                break;
            }

            let cie_id = read_u32_le(out, atom_file_start + pos + 4).unwrap_or(0) as usize;
            if cie_id == 0 {
                // CIE record
                let enc = parse_cie_encodings(&out[atom_file_start + pos..atom_file_start + rec_end]);
                cie_info.insert(pos, enc);
            } else {
                // FDE record: CIE is at (pos + 4) - cie_id
                let cie_pos = (pos + 4).saturating_sub(cie_id);
                let enc = cie_info.get(&cie_pos).copied().unwrap_or_default();

                // Patch or read pc_begin at pos + 8
                let pc_begin_off = pos + 8;
                let ptr_size = enc.fde_ptr_size();
                if pc_begin_off + ptr_size <= rec_end {
                    let output_field_vmaddr = placement.vmaddr + pc_begin_off as u64;
                    let target_vmaddr = if relocated_offsets
                        .as_ref()
                        .is_some_and(|s| s.contains(&(pc_begin_off as u32)))
                    {
                        // Already relocated by Mach-O relocs; decode final target VM address directly.
                        decode_eh_ptr(out, atom_file_start + pc_begin_off, output_field_vmaddr, enc.fde_enc)
                    } else {
                        let input_field_addr = eh_sect.addr + sect_offset + pc_begin_off as u64;
                        relocate_eh_pcrel_ptr(
                            resolved,
                            layout,
                            obj_idx,
                            obj,
                            out,
                            atom_file_start + pc_begin_off,
                            input_field_addr,
                            output_field_vmaddr,
                            enc.fde_enc,
                        )
                    };
                    if let Some(target_vmaddr) = target_vmaddr {
                        let fde_off = (placement.vmaddr + pos as u64)
                            .wrapping_sub(eh_frame_vmaddr) as u32;
                        fde_map.entry(target_vmaddr).or_insert(fde_off);
                    }
                }

                // Patch LSDA pointer in FDE augmentation data if present and not already relocated.
                if enc.has_lsda && enc.lsda_enc != 0xff {
                    let aug_len_pos = pc_begin_off + ptr_size * 2;
                    if aug_len_pos < rec_end {
                        let mut p = atom_file_start + aug_len_pos;
                        if let Some(aug_len) = read_uleb128_slice(out, &mut p) {
                            let lsda_size = enc.lsda_ptr_size();
                            if aug_len as usize >= lsda_size
                                && p + lsda_size <= atom_file_start + rec_end
                            {
                                let lsda_rel_pos = p - atom_file_start;
                                if !relocated_offsets
                                    .as_ref()
                                    .is_some_and(|s| s.contains(&(lsda_rel_pos as u32)))
                                {
                                    let input_field_addr =
                                        eh_sect.addr + sect_offset + lsda_rel_pos as u64;
                                    let output_field_vmaddr = placement.vmaddr + lsda_rel_pos as u64;
                                    let _ = relocate_eh_pcrel_ptr(
                                        resolved,
                                        layout,
                                        obj_idx,
                                        obj,
                                        out,
                                        p,
                                        input_field_addr,
                                        output_field_vmaddr,
                                        enc.lsda_enc,
                                    );
                                }
                            }
                        }
                    }
                }
            }

            pos = rec_end;
        }
    }

    fde_map
}

#[derive(Debug, Clone, Copy)]
struct CieEncodings {
    fde_enc: u8,
    lsda_enc: u8,
    has_lsda: bool,
}

impl Default for CieEncodings {
    fn default() -> Self {
        // Default on arm64 Mach-O: DW_EH_PE_pcrel (0x10) | DW_EH_PE_sdata8 (0x0c) = 0x1c
        Self {
            fde_enc: 0x1c,
            lsda_enc: 0x1c,
            has_lsda: false,
        }
    }
}

impl CieEncodings {
    fn fde_ptr_size(&self) -> usize {
        eh_enc_size(self.fde_enc)
    }
    fn lsda_ptr_size(&self) -> usize {
        eh_enc_size(self.lsda_enc)
    }
}

fn eh_enc_size(enc: u8) -> usize {
    match enc & 0x0f {
        0x03 | 0x0b => 4, // udata4 / sdata4
        0x04 | 0x0c | 0x00 => 8, // udata8 / sdata8 / absptr (64-bit)
        _ => 8,
    }
}

fn parse_cie_encodings(cie: &[u8]) -> CieEncodings {
    let mut enc = CieEncodings::default();
    if cie.len() < 10 {
        return enc;
    }
    let version = cie[8];
    let mut p = 9usize;
    let aug_start = p;
    while p < cie.len() && cie[p] != 0 {
        p += 1;
    }
    let aug = &cie[aug_start..p];
    if p < cie.len() {
        p += 1; // skip NUL
    }
    if version >= 4 {
        p += 2; // address_size, segment_size
    }
    // Skip code alignment factor (ULEB128), data alignment factor (SLEB128), return addr reg
    let _ = read_uleb128_slice(cie, &mut p);
    let _ = read_sleb128_slice(cie, &mut p);
    if version == 1 {
        p += 1;
    } else {
        let _ = read_uleb128_slice(cie, &mut p);
    }

    if aug.first() == Some(&b'z') {
        let _ = read_uleb128_slice(cie, &mut p); // augmentation data length
        for &ch in &aug[1..] {
            if p >= cie.len() {
                break;
            }
            match ch {
                b'L' => {
                    enc.lsda_enc = cie[p];
                    enc.has_lsda = true;
                    p += 1;
                }
                b'P' => {
                    let p_enc = cie[p];
                    p += 1 + eh_enc_size(p_enc);
                }
                b'R' => {
                    enc.fde_enc = cie[p];
                    p += 1;
                }
                b'S' => {}
                _ => {}
            }
        }
    }
    enc
}

fn decode_eh_ptr(out: &[u8], file_off: usize, field_vmaddr: u64, enc: u8) -> Option<u64> {
    let is_pcrel = (enc & 0x70) == 0x10;
    let size = eh_enc_size(enc);
    let raw: i64 = if size == 4 {
        i32::from_le_bytes(out[file_off..file_off + 4].try_into().ok()?) as i64
    } else {
        i64::from_le_bytes(out[file_off..file_off + 8].try_into().ok()?)
    };
    if raw == 0 {
        return None;
    }
    if is_pcrel {
        Some((field_vmaddr as i64).wrapping_add(raw) as u64)
    } else {
        Some(raw as u64)
    }
}

#[allow(clippy::too_many_arguments)]
fn relocate_eh_pcrel_ptr(
    resolved: &ResolvedLink,
    layout: &Layout,
    obj_idx: usize,
    obj: &ObjectFile,
    out: &mut [u8],
    file_off: usize,
    input_field_addr: u64,
    output_field_vmaddr: u64,
    enc: u8,
) -> Option<u64> {
    let is_pcrel = (enc & 0x70) == 0x10;
    let size = eh_enc_size(enc);
    let raw_delta: i64 = if size == 4 {
        i32::from_le_bytes(out[file_off..file_off + 4].try_into().ok()?) as i64
    } else {
        i64::from_le_bytes(out[file_off..file_off + 8].try_into().ok()?)
    };

    if raw_delta == 0 {
        return None;
    }

    let target_input_addr = if is_pcrel {
        (input_field_addr as i64).wrapping_add(raw_delta) as u64
    } else {
        raw_delta as u64
    };

    // Find which input section in `obj` contains `target_input_addr`.
    let (target_sect_idx, target_sect_off) = obj.sections.iter().enumerate().find_map(|(i, s)| {
        if target_input_addr >= s.addr && target_input_addr < s.addr + s.size {
            Some((i, target_input_addr - s.addr))
        } else {
            None
        }
    })?;

    let (atom_idx, atom_off) =
        resolved.find_atom_for_section_offset(obj_idx, target_sect_idx, target_sect_off)?;
    if !resolved.atoms[atom_idx].live {
        return None;
    }
    let target_vmaddr = layout.atom_placements[atom_idx].vmaddr + atom_off;

    let new_val: i64 = if is_pcrel {
        (target_vmaddr as i64).wrapping_sub(output_field_vmaddr as i64)
    } else {
        target_vmaddr as i64
    };

    if size == 4 {
        out[file_off..file_off + 4].copy_from_slice(&(new_val as i32).to_le_bytes());
    } else {
        out[file_off..file_off + 8].copy_from_slice(&new_val.to_le_bytes());
    }

    Some(target_vmaddr)
}

fn read_uleb128_slice(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    loop {
        let b = *buf.get(*pos)?;
        *pos += 1;
        if shift < 64 {
            result |= ((b & 0x7f) as u64) << shift;
        }
        if (b & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}

fn read_sleb128_slice(buf: &[u8], pos: &mut usize) -> Option<i64> {
    let mut result = 0i64;
    let mut shift = 0u32;
    loop {
        let b = *buf.get(*pos)?;
        *pos += 1;
        result |= ((b & 0x7f) as i64) << shift;
        shift += 7;
        if (b & 0x80) == 0 {
            if shift < 64 && (b & 0x40) != 0 {
                result |= !0i64 << shift;
            }
            return Some(result);
        }
        if shift > 63 {
            return None;
        }
    }
}
