//! Apple arm64 `__TEXT,__unwind_info` synthesis from `__LD,__compact_unwind`
//! and `__TEXT,__eh_frame` FDE PC-relative relocation.

use crate::hash::{FxHashMap, FxHashSet};

use crate::input::{ObjectFile, Reloc};
use crate::linker::layout::{GotTarget, Layout};
use crate::linker::resolve::{AtomSource, GlobalSymbol, ResolvedLink};
use crate::macho::{
    read_u32_le, read_u64_le, write_u16_le, write_u32_le, ARM64_RELOC_ADDEND,
};

pub const UNWIND_SECTION_VERSION: u32 = 1;
pub const UNWIND_SECOND_LEVEL_REGULAR: u32 = 2;
pub const UNWIND_ARM64_MODE_MASK: u32 = 0x0f00_0000;
pub const UNWIND_ARM64_MODE_DWARF: u32 = 0x0300_0000;
pub const UNWIND_HAS_LSDA: u32 = 0x4000_0000;
pub const UNWIND_PERSONALITY_MASK: u32 = 0x3000_0000;
pub const UNWIND_PERSONALITY_SHIFT: u32 = 28;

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

/// Serialize `__TEXT,__unwind_info` once all final function/LSDA/GOT/eh_frame addresses are known.
///
/// `eh_frame_fde_map`: optional map from `func_vmaddr` -> byte offset of its FDE in `__TEXT,__eh_frame`
/// (used when an entry has `UNWIND_ARM64_MODE_DWARF`).
pub fn build_unwind_info_bytes(
    plan: &UnwindPlan,
    layout: &Layout,
    eh_frame_fde_map: &FxHashMap<u64, u32>,
) -> Vec<u8> {
    if plan.entries.is_empty() {
        return Vec::new();
    }

    let text_vmaddr = layout.text_vmaddr();

    struct FinalEntry {
        func_offset: u32,
        func_length: u32,
        encoding: u32,
        lsda_offset: Option<u32>,
    }

    let mut final_entries: Vec<FinalEntry> = Vec::with_capacity(plan.entries.len());
    for e in &plan.entries {
        let func_vmaddr = layout.atom_placements[e.func_atom_idx].vmaddr + e.func_atom_offset;
        let func_offset = func_vmaddr.wrapping_sub(text_vmaddr) as u32;

        let mut encoding = e.encoding;

        // Patch personality index (bits 28..29) if present.
        encoding &= !UNWIND_PERSONALITY_MASK;
        if let Some(ref p_target) = e.personality {
            if let Some(&idx_1based) = plan.personality_map.get(p_target) {
                encoding |= (idx_1based & 0x3) << UNWIND_PERSONALITY_SHIFT;
            }
        }

        // Patch LSDA flag if present.
        let lsda_offset = e.lsda.map(|(atom_idx, off)| {
            let lsda_vmaddr = layout.atom_placements[atom_idx].vmaddr + off;
            lsda_vmaddr.wrapping_sub(text_vmaddr) as u32
        });
        if lsda_offset.is_some() {
            encoding |= UNWIND_HAS_LSDA;
        } else {
            encoding &= !UNWIND_HAS_LSDA;
        }

        // If encoding is UNWIND_ARM64_MODE_DWARF, patch the 24-bit FDE offset in __eh_frame.
        if (encoding & UNWIND_ARM64_MODE_MASK) == UNWIND_ARM64_MODE_DWARF {
            if let Some(&fde_off) = eh_frame_fde_map.get(&func_vmaddr) {
                encoding = (encoding & !0x00ff_ffff) | (fde_off & 0x00ff_ffff);
            }
        }

        final_entries.push(FinalEntry {
            func_offset,
            func_length: e.func_length,
            encoding,
            lsda_offset,
        });
    }

    // Sort by functionOffset and deduplicate identical functionOffsets.
    final_entries.sort_by_key(|e| e.func_offset);
    final_entries.dedup_by_key(|e| e.func_offset);

    if final_entries.is_empty() {
        return Vec::new();
    }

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

    // Partition entries into 2nd-level regular pages (max 511 entries per page).
    let pages: Vec<&[FinalEntry]> = final_entries.chunks(MAX_REGULAR_ENTRIES_PER_PAGE).collect();
    let num_pages = pages.len();

    let header_size = 28usize;
    let common_off = header_size; // 0 entries
    let personality_off = common_off;
    let index_off = personality_off + personality_offsets.len() * 4;
    let lsda_off = index_off + (num_pages + 1) * 12;
    let second_level_start = lsda_off + lsda_entries.len() * 8;

    let mut out = Vec::with_capacity(plan.section_size as usize);

    // 1. Header (28 bytes)
    write_u32_le(&mut out, UNWIND_SECTION_VERSION);
    write_u32_le(&mut out, common_off as u32);
    write_u32_le(&mut out, 0); // commonEncodingsArrayCount
    write_u32_le(&mut out, personality_off as u32);
    write_u32_le(&mut out, personality_offsets.len() as u32);
    write_u32_le(&mut out, index_off as u32);
    write_u32_le(&mut out, (num_pages + 1) as u32);

    // 2. Personality array
    for &p_off in &personality_offsets {
        write_u32_le(&mut out, p_off);
    }

    // 3. First-level index array (one per page + 1 sentinel)
    let mut cur_page_off = second_level_start;
    let mut lsda_cursor = 0usize;
    for page in &pages {
        let first_func_off = page[0].func_offset;
        while lsda_cursor < lsda_entries.len() && lsda_entries[lsda_cursor].0 < first_func_off {
            lsda_cursor += 1;
        }
        write_u32_le(&mut out, first_func_off);
        write_u32_le(&mut out, cur_page_off as u32);
        write_u32_le(&mut out, (lsda_off + lsda_cursor * 8) as u32);
        cur_page_off += 8 + page.len() * 8;
    }

    // Sentinel entry
    let last = final_entries.last().unwrap();
    let end_func_off = last.func_offset.saturating_add(last.func_length.max(1));
    write_u32_le(&mut out, end_func_off);
    write_u32_le(&mut out, 0); // no 2nd-level page
    write_u32_le(&mut out, (lsda_off + lsda_entries.len() * 8) as u32);

    // 4. LSDA index array
    for &(f_off, l_off) in &lsda_entries {
        write_u32_le(&mut out, f_off);
        write_u32_le(&mut out, l_off);
    }

    // 5. Second-level regular pages
    debug_assert_eq!(out.len(), second_level_start);
    for page in &pages {
        write_u32_le(&mut out, UNWIND_SECOND_LEVEL_REGULAR);
        write_u16_le(&mut out, 8); // entryPageOffset
        write_u16_le(&mut out, page.len() as u16);
        for entry in *page {
            write_u32_le(&mut out, entry.func_offset);
            write_u32_le(&mut out, entry.encoding);
        }
    }

    // Pad to exact planned section size if deduplication shrank it slightly.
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
        let relocated_offsets: Option<FxHashSet<u32>> = if atom.relocs.is_empty() {
            None
        } else {
            let mut s = FxHashSet::with_capacity_and_hasher(atom.relocs.len(), Default::default());
            for r in &atom.relocs {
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
