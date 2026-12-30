//! Segment and section layout for 64-bit arm64 Mach-O executables and dylibs.
//!
//! Enforces 16 KiB (`0x4000`) segment page alignment, canonical segment ordering
//! (`__PAGEZERO`, `__TEXT`, `__DATA_CONST`, `__DATA`, `__LINKEDIT`), GOT/Stub allocation,
//! Objective-C `_objc_msgSend$<sel>` stub synthesis, and TLV (`thread_local!`) template tracking.

use std::collections::BTreeMap;

use crate::cli::{LinkerConfig, OutputKind};
use crate::hash::FxHashMap;
use crate::linker::arm64::{OBJC_STUB_SIZE, STUB_SIZE, THUNK_SIZE};
use crate::linker::opt::{
    cluster_call_graph, fold_identical_code, merge_cstring_suffixes, merge_literal_pool,
    pack_bucket_by_alignment,
};
use crate::linker::resolve::{AtomSource, GlobalSymbol, LinkerSymbolKind, ResolvedLink};
use crate::linker::unwind::{collect_compact_unwind, UnwindPlan};
use crate::macho::{
    align_up, ARM64_PAGE_SIZE, ARM64_RELOC_ADDEND, ARM64_RELOC_BRANCH26,
    ARM64_RELOC_GOT_LOAD_PAGE21, ARM64_RELOC_GOT_LOAD_PAGEOFF12, ARM64_RELOC_POINTER_TO_GOT,
    ARM64_RELOC_TLVP_LOAD_PAGE21, ARM64_RELOC_TLVP_LOAD_PAGEOFF12, PAGEZERO_SIZE, SG_READ_ONLY,
    S_16BYTE_LITERALS, S_4BYTE_LITERALS, S_8BYTE_LITERALS, S_ATTR_NO_DEAD_STRIP,
    S_ATTR_PURE_INSTRUCTIONS, S_ATTR_SOME_INSTRUCTIONS, S_CSTRING_LITERALS, S_LITERAL_POINTERS,
    S_NON_LAZY_SYMBOL_POINTERS, S_REGULAR, S_SYMBOL_STUBS, S_THREAD_LOCAL_REGULAR,
    S_THREAD_LOCAL_VARIABLES, S_THREAD_LOCAL_ZEROFILL, VM_PROT_EXECUTE, VM_PROT_NONE, VM_PROT_READ,
    VM_PROT_WRITE,
};

/// What a `__DATA_CONST,__got` slot points to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum GotTarget {
    /// External global symbol (resolved via `globals` — either `Dylib`, `DynamicLookup`, or `Defined`/`Common`).
    GlobalSymbol(String),
    /// Local symbol inside a specific object file's atom.
    LocalAtom { atom_idx: usize, offset: u64 },
}

/// A single allocated entry in `__DATA_CONST,__got`.
#[derive(Debug, Clone)]
pub struct GotEntry {
    pub index: usize,
    pub target: GotTarget,
    pub vmaddr: u64,
    pub file_offset: u64,
}

/// A single allocated 12-byte entry in `__TEXT,__stubs`.
#[derive(Debug, Clone)]
pub struct StubEntry {
    pub index: usize,
    pub symbol_name: String,
    pub got_index: usize,
    pub vmaddr: u64,
    pub file_offset: u64,
}

/// A single 12-byte ARM64 range-extension branch thunk in `__TEXT,__thunks`.
#[derive(Debug, Clone)]
pub struct BranchThunkEntry {
    pub target_vmaddr: u64,
    pub vmaddr: u64,
    pub file_offset: u64,
}

/// A single linker-synthesized Objective-C `_objc_msgSend$<selector>` stub entry.
#[derive(Debug, Clone)]
pub struct ObjcStubEntry {
    pub selector: String,
    pub stub_vmaddr: u64,
    pub stub_file_offset: u64,
    pub methname_vmaddr: u64,
    pub methname_file_offset: u64,
    pub selref_vmaddr: u64,
    pub selref_file_offset: u64,
}

/// An output section inside an output segment.
#[derive(Debug, Clone)]
pub struct OutputSection {
    /// 1-based global Mach-O section ordinal (used in `nlist_64.n_sect`).
    pub ordinal: u8,
    pub segname: String,
    pub sectname: String,
    pub vmaddr: u64,
    pub size: u64,
    pub file_offset: u64,
    pub align_pow2: u32,
    pub flags: u32,
    pub reserved1: u32,
    pub reserved2: u32,
    pub is_zerofill: bool,
    /// Indices of live atoms placed in this section (empty for synthesized `__stubs`/`__got`).
    pub atom_indices: Vec<usize>,
}

/// An output Mach-O segment (`LC_SEGMENT_64`).
#[derive(Debug, Clone)]
pub struct OutputSegment {
    /// 0-based index in the `LC_SEGMENT_64` list.
    pub index: usize,
    pub name: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
    pub maxprot: u32,
    pub initprot: u32,
    pub flags: u32,
    pub sections: Vec<OutputSection>,
}

/// Placement of a live atom in the output binary.
#[derive(Debug, Clone, Copy, Default)]
pub struct AtomPlacement {
    pub vmaddr: u64,
    pub file_offset: u64,
    pub output_seg_index: usize,
    pub output_sect_ordinal: u8,
}

/// Complete virtual and file layout of the linked Mach-O binary (prior to `__LINKEDIT` serialization).
pub struct Layout {
    pub segments: Vec<OutputSegment>,
    pub text_seg_index: usize,
    pub data_const_seg_index: Option<usize>,
    pub data_seg_index: Option<usize>,
    pub linkedit_seg_index: usize,
    /// Parallel array indexed by `atom_idx`.
    pub atom_placements: Vec<AtomPlacement>,
    pub got_entries: Vec<GotEntry>,
    pub got_global_map: FxHashMap<String, usize>,
    pub got_local_map: FxHashMap<(usize, u64), usize>,
    pub stub_entries: Vec<StubEntry>,
    pub stub_map: FxHashMap<String, usize>,
    pub branch_thunks: Vec<BranchThunkEntry>,
    /// Map `target_vmaddr -> thunk_vmaddr` for out-of-range `ARM64_RELOC_BRANCH26` relocations.
    pub branch_thunk_map: FxHashMap<u64, u64>,
    pub thunk_threshold: u64,
    pub objc_stubs: Vec<ObjcStubEntry>,
    pub objc_stub_map: FxHashMap<String, usize>,
    /// True if `__DATA,__thread_vars` is present (requires `MH_HAS_TLV_DESCRIPTORS`).
    pub has_tlv_descriptors: bool,
    /// Starting vmaddr of the TLV template (`__thread_data`, or `__thread_bss` if no `__thread_data`).
    pub tlv_template_vmaddr: u64,
    /// Map `(segname, sectname)` -> `(vmaddr, size)` for `section$start$` / `section$end$` symbols.
    pub section_ranges: FxHashMap<(String, String), (u64, u64)>,
    /// Synthesized `__TEXT,__unwind_info` plan from input `__LD,__compact_unwind`.
    pub unwind_plan: UnwindPlan,
    /// File offset of synthesized `__TEXT,__unwind_info` (if non-empty).
    pub unwind_info_file_offset: Option<u64>,
}

impl Layout {
    pub fn text_vmaddr(&self) -> u64 {
        self.segments[self.text_seg_index].vmaddr
    }

    pub fn text_vmsize(&self) -> u64 {
        self.segments[self.text_seg_index].vmsize
    }

    pub fn linkedit_fileoff(&self) -> u64 {
        self.segments[self.linkedit_seg_index].fileoff
    }

    pub fn linkedit_vmaddr(&self) -> u64 {
        self.segments[self.linkedit_seg_index].vmaddr
    }

    #[inline]
    pub fn get_got_index(&self, target: &GotTarget) -> Option<usize> {
        match target {
            GotTarget::GlobalSymbol(name) => self.got_global_map.get(name.as_str()).copied(),
            GotTarget::LocalAtom { atom_idx, offset } => {
                self.got_local_map.get(&(*atom_idx, *offset)).copied()
            }
        }
    }
}

/// Compute segment/section layout, GOT/stub tables, ObjC stubs, and atom addresses.
pub fn compute_layout(
    config: &LinkerConfig,
    resolved: &ResolvedLink,
    reserved_header_space: u64,
) -> Layout {
    // 1. Scan all live atom relocations to discover required GOT and Stub entries.
    let mut got_entries: Vec<GotEntry> = Vec::new();
    let mut got_global_map: FxHashMap<String, usize> = FxHashMap::default();
    let mut got_local_map: FxHashMap<(usize, u64), usize> = FxHashMap::default();
    let mut stub_entries: Vec<StubEntry> = Vec::new();
    let mut stub_map: FxHashMap<String, usize> = FxHashMap::default();

    #[inline]
    fn ensure_got_global(
        got_entries: &mut Vec<GotEntry>,
        got_global_map: &mut FxHashMap<String, usize>,
        name: &str,
    ) -> usize {
        if let Some(&idx) = got_global_map.get(name) {
            return idx;
        }
        let idx = got_entries.len();
        let owned = name.to_string();
        got_global_map.insert(owned.clone(), idx);
        got_entries.push(GotEntry {
            index: idx,
            target: GotTarget::GlobalSymbol(owned),
            vmaddr: 0,
            file_offset: 0,
        });
        idx
    }

    #[inline]
    fn ensure_got_local(
        got_entries: &mut Vec<GotEntry>,
        got_local_map: &mut FxHashMap<(usize, u64), usize>,
        atom_idx: usize,
        offset: u64,
    ) -> usize {
        if let Some(&idx) = got_local_map.get(&(atom_idx, offset)) {
            return idx;
        }
        let idx = got_entries.len();
        got_local_map.insert((atom_idx, offset), idx);
        got_entries.push(GotEntry {
            index: idx,
            target: GotTarget::LocalAtom { atom_idx, offset },
            vmaddr: 0,
            file_offset: 0,
        });
        idx
    }

    for atom in &resolved.atoms {
        if !atom.live || atom.reloc_len == 0 {
            continue;
        }
        let AtomSource::ObjectSection { obj_idx, .. } = atom.source else {
            continue;
        };
        let obj = &resolved.objects[obj_idx];
        for reloc in resolved.atom_relocs(atom) {
            if reloc.kind == ARM64_RELOC_ADDEND || !reloc.is_extern {
                continue;
            }
            let Some(sym) = obj.symbols.get(reloc.symbol_or_section as usize) else {
                continue;
            };
            match reloc.kind {
                ARM64_RELOC_BRANCH26 => {
                    if sym.is_external() {
                        if matches!(
                            resolved.globals.get(&sym.name),
                            Some(GlobalSymbol::Dylib { .. })
                                | Some(GlobalSymbol::DynamicLookup { .. })
                        ) && !stub_map.contains_key(&sym.name)
                        {
                            let got_idx =
                                ensure_got_global(&mut got_entries, &mut got_global_map, &sym.name);
                            let stub_idx = stub_entries.len();
                            stub_entries.push(StubEntry {
                                index: stub_idx,
                                symbol_name: sym.name.clone(),
                                got_index: got_idx,
                                vmaddr: 0,
                                file_offset: 0,
                            });
                            stub_map.insert(sym.name.clone(), stub_idx);
                        }
                    }
                }
                ARM64_RELOC_GOT_LOAD_PAGE21
                | ARM64_RELOC_GOT_LOAD_PAGEOFF12
                | ARM64_RELOC_POINTER_TO_GOT => {
                    if sym.is_external() {
                        ensure_got_global(&mut got_entries, &mut got_global_map, &sym.name);
                    } else if let Some(sect_idx) = sym.section_index() {
                        if let Some((target_atom, off)) = resolved.find_atom_for_section_offset(
                            obj_idx,
                            sect_idx,
                            sym.section_offset,
                        ) {
                            ensure_got_local(
                                &mut got_entries,
                                &mut got_local_map,
                                target_atom,
                                off,
                            );
                        }
                    }
                }
                ARM64_RELOC_TLVP_LOAD_PAGE21 | ARM64_RELOC_TLVP_LOAD_PAGEOFF12 => {
                    if sym.is_external()
                        && matches!(
                            resolved.globals.get(&sym.name),
                            Some(GlobalSymbol::Dylib { .. })
                                | Some(GlobalSymbol::DynamicLookup { .. })
                        )
                    {
                        ensure_got_global(&mut got_entries, &mut got_global_map, &sym.name);
                    }
                }
                _ => {}
            }
        }
    }

    // 1b. Collect live `__LD,__compact_unwind` entries and reserve GOT slots for personalities.
    let mut unwind_plan = collect_compact_unwind(resolved);
    for p_target in &unwind_plan.personalities {
        match p_target {
            GotTarget::GlobalSymbol(name) => {
                ensure_got_global(&mut got_entries, &mut got_global_map, name);
            }
            GotTarget::LocalAtom { atom_idx, offset } => {
                ensure_got_local(&mut got_entries, &mut got_local_map, *atom_idx, *offset);
            }
        }
    }

    // 1c. Collect synthesized Objective-C `_objc_msgSend$<selector>` stubs.
    let mut objc_selectors: Vec<String> = Vec::new();
    if resolved.has_objc_stubs {
        for gsym in resolved.globals.values() {
            if let GlobalSymbol::LinkerDefined {
                kind: LinkerSymbolKind::ObjcMsgSendStub(sel),
            } = gsym
            {
                objc_selectors.push(sel.clone());
            }
        }
        objc_selectors.sort();
        objc_selectors.dedup();
        if !objc_selectors.is_empty() {
            ensure_got_global(&mut got_entries, &mut got_global_map, "_objc_msgSend");
        }
    }
    let mut objc_stubs: Vec<ObjcStubEntry> = Vec::with_capacity(objc_selectors.len());
    let mut objc_stub_map: FxHashMap<String, usize> = FxHashMap::default();
    for sel in objc_selectors {
        let idx = objc_stubs.len();
        objc_stub_map.insert(sel.clone(), idx);
        objc_stubs.push(ObjcStubEntry {
            selector: sel,
            stub_vmaddr: 0,
            stub_file_offset: 0,
            methname_vmaddr: 0,
            methname_file_offset: 0,
            selref_vmaddr: 0,
            selref_file_offset: 0,
        });
    }

    // 2. Group live atoms by canonical output `(segname, sectname)` with zero per-atom String allocs!
    let order_ranks = load_order_file_ranks(config, resolved);
    let mut bucket_map: FxHashMap<(&str, &str), usize> = FxHashMap::default();
    let mut bucket_vec: Vec<SectionBucket> = Vec::with_capacity(24);
    let mut has_tlv_descriptors = false;
    let mut last_bucket: Option<(&str, &str, usize)> = None;

    for atom in &resolved.atoms {
        if !atom.live {
            continue;
        }
        let (out_seg, out_sect) = canonical_output_section(&atom.segname, &atom.sectname);
        if out_sect == "__thread_vars" || (atom.flags & 0xff) == S_THREAD_LOCAL_VARIABLES {
            has_tlv_descriptors = true;
        }

        let bucket_idx = match last_bucket {
            Some((lseg, lsect, lidx)) if lseg == out_seg && lsect == out_sect => lidx,
            _ => {
                let idx = if let Some(&idx) = bucket_map.get(&(out_seg, out_sect)) {
                    idx
                } else {
                    let idx = bucket_vec.len();
                    bucket_map.insert((out_seg, out_sect), idx);
                    bucket_vec.push(SectionBucket {
                        segname: out_seg.to_string(),
                        sectname: out_sect.to_string(),
                        flags: atom.flags,
                        is_zerofill: atom.is_zerofill,
                        max_align: atom.align.max(1),
                        atom_indices: Vec::new(),
                    });
                    idx
                };
                last_bucket = Some((out_seg, out_sect, idx));
                idx
            }
        };

        let bucket = &mut bucket_vec[bucket_idx];
        // Merge `__DATA,__objc_imageinfo`: keep only a single 8-byte struct across all ObjC objects.
        if bucket.sectname == "__objc_imageinfo" && !bucket.atom_indices.is_empty() {
            continue;
        }
        bucket.max_align = bucket.max_align.max(atom.align);
        bucket.atom_indices.push(atom.index);
    }

    // Apply `-order_file` symbol ordering within each section bucket (stable sort).
    if let Some(ref ranks) = order_ranks {
        for bucket in &mut bucket_vec {
            if bucket.atom_indices.len() > 1
                && bucket.atom_indices.iter().any(|&a| ranks[a] != usize::MAX)
            {
                bucket.atom_indices.sort_by_key(|&a| ranks[a]);
            }
        }
    }

    // Mathematical layout optimizations (respecting `-order_file` and `-no_deduplicate`):
    // - Model 5: Reverse-lexicographic suffix merging for `S_CSTRING_LITERALS` (`__cstring`).
    // - Model 3: Identical Code Folding (ICF) via Hopcroft-style partition refinement.
    // - Model 4: Call-Graph Clustering (C3 / HFSort) for `__TEXT,__text` iTLB locality.
    // - Model 6: Alignment-based bin packing for order-independent data/const/bss buckets.
    let mut cstring_merged: Vec<(usize, usize, u64)> = Vec::new();
    let mut icf_folded: Vec<(usize, usize)> = Vec::new();
    let order_ranks_slice = order_ranks.as_deref();

    for bucket in &mut bucket_vec {
        let stype = bucket.flags & 0xff;
        if stype == S_CSTRING_LITERALS && bucket.sectname == "__cstring" {
            let merged = merge_cstring_suffixes(
                &mut bucket.atom_indices,
                resolved,
                order_ranks_slice,
                config.no_deduplicate,
            );
            cstring_merged.extend(merged);
        } else if matches!(stype, S_4BYTE_LITERALS | S_8BYTE_LITERALS | S_16BYTE_LITERALS) {
            let width = match stype {
                S_4BYTE_LITERALS => 4,
                S_8BYTE_LITERALS => 8,
                _ => 16,
            };
            let merged = merge_literal_pool(
                &mut bucket.atom_indices,
                width,
                resolved,
                order_ranks_slice,
                config.no_deduplicate,
            );
            cstring_merged.extend(merged);
        } else if bucket.segname == "__TEXT" && bucket.sectname == "__text" {
            let folded = fold_identical_code(
                &mut bucket.atom_indices,
                resolved,
                config,
                &unwind_plan,
                order_ranks_slice,
            );
            cluster_call_graph(
                &mut bucket.atom_indices,
                resolved,
                config,
                order_ranks_slice,
                &folded,
            );
            icf_folded = folded;
        } else {
            pack_bucket_by_alignment(
                &mut bucket.atom_indices,
                &bucket.segname,
                &bucket.sectname,
                &resolved.atoms,
                order_ranks_slice,
            );
        }
    }

    // Sort the ~15 buckets into canonical Mach-O segment & section order.
    bucket_vec.sort_by(|a, b| {
        let ka = (
            segment_sort_key(&a.segname),
            section_sort_key(&a.segname, &a.sectname, a.is_zerofill),
            a.segname.as_str(),
            a.sectname.as_str(),
        );
        let kb = (
            segment_sort_key(&b.segname),
            section_sort_key(&b.segname, &b.sectname, b.is_zerofill),
            b.segname.as_str(),
            b.sectname.as_str(),
        );
        ka.cmp(&kb)
    });

    // Separate buckets into __TEXT, __DATA_CONST, __DATA, and any custom user segments (e.g. __MYSEG).
    let mut text_buckets: Vec<SectionBucket> = Vec::new();
    let mut data_const_buckets: Vec<SectionBucket> = Vec::new();
    let mut data_buckets: Vec<SectionBucket> = Vec::new();
    let mut custom_seg_buckets: BTreeMap<String, Vec<SectionBucket>> = BTreeMap::new();

    for bucket in bucket_vec {
        match bucket.segname.as_str() {
            "__TEXT" => text_buckets.push(bucket),
            "__DATA_CONST" => data_const_buckets.push(bucket),
            "__DATA" => data_buckets.push(bucket),
            _ => {
                custom_seg_buckets
                    .entry(bucket.segname.clone())
                    .or_default()
                    .push(bucket);
            }
        }
    }

    // 3. Build segments & assign virtual addresses and file offsets.
    let mut segments: Vec<OutputSegment> = Vec::new();
    let mut atom_placements = vec![AtomPlacement::default(); resolved.atoms.len()];
    let mut next_sect_ordinal: u8 = 1;
    let mut section_ranges: FxHashMap<(String, String), (u64, u64)> = FxHashMap::default();

    // 3a. __PAGEZERO (for MH_EXECUTE only)
    let mut cur_vmaddr: u64 = 0;
    let mut cur_fileoff: u64 = 0;
    if config.output_kind == OutputKind::Executable {
        segments.push(OutputSegment {
            index: segments.len(),
            name: "__PAGEZERO".to_string(),
            vmaddr: 0,
            vmsize: PAGEZERO_SIZE,
            fileoff: 0,
            filesize: 0,
            maxprot: VM_PROT_NONE,
            initprot: VM_PROT_NONE,
            flags: 0,
            sections: Vec::new(),
        });
        cur_vmaddr = PAGEZERO_SIZE;
    }

    // 3b. __TEXT
    let text_seg_index = segments.len();
    let text_vmaddr = cur_vmaddr;
    let text_fileoff = cur_fileoff;
    let mut text_cursor = align_up(reserved_header_space, 16);
    let mut text_sections: Vec<OutputSection> = Vec::new();

    let mut placed_stubs = false;
    let mut placed_objc_methnames = false;
    for bucket in text_buckets {
        let is_text = bucket.sectname == "__text";
        let is_objc_methname = bucket.sectname == "__objc_methname";
        let mut sect = place_bucket(
            bucket,
            text_seg_index,
            &mut next_sect_ordinal,
            text_vmaddr,
            text_fileoff,
            &mut text_cursor,
            &resolved.atoms,
            &mut atom_placements,
            &mut section_ranges,
        );

        // Append synthesized selector strings to existing `__TEXT,__objc_methname` if present.
        if is_objc_methname && !objc_stubs.is_empty() && !placed_objc_methnames {
            placed_objc_methnames = true;
            for entry in &mut objc_stubs {
                entry.methname_vmaddr = text_vmaddr + text_cursor;
                entry.methname_file_offset = text_fileoff + text_cursor;
                let len = (entry.selector.len() + 1) as u64;
                text_cursor += len;
                sect.size += len;
            }
            section_ranges.insert(
                ("__TEXT".to_string(), "__objc_methname".to_string()),
                (sect.vmaddr, sect.size),
            );
        }

        text_sections.push(sect);

        if is_text && !stub_entries.is_empty() && !placed_stubs {
            placed_stubs = true;
            text_cursor = align_up(text_cursor, 4);
            let stubs_vmaddr = text_vmaddr + text_cursor;
            let stubs_fileoff = text_fileoff + text_cursor;
            let stubs_size = (stub_entries.len() as u64) * STUB_SIZE;
            for (i, stub) in stub_entries.iter_mut().enumerate() {
                let off = (i as u64) * STUB_SIZE;
                stub.vmaddr = stubs_vmaddr + off;
                stub.file_offset = stubs_fileoff + off;
            }
            let ord = next_sect_ordinal;
            next_sect_ordinal += 1;
            text_sections.push(OutputSection {
                ordinal: ord,
                segname: "__TEXT".to_string(),
                sectname: "__stubs".to_string(),
                vmaddr: stubs_vmaddr,
                size: stubs_size,
                file_offset: stubs_fileoff,
                align_pow2: 2,
                flags: S_SYMBOL_STUBS | S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
                reserved1: 0,
                reserved2: STUB_SIZE as u32,
                is_zerofill: false,
                atom_indices: Vec::new(),
            });
            section_ranges.insert(
                ("__TEXT".to_string(), "__stubs".to_string()),
                (stubs_vmaddr, stubs_size),
            );
            text_cursor += stubs_size;
        }
    }

    if !stub_entries.is_empty() && !placed_stubs {
        text_cursor = align_up(text_cursor, 4);
        let stubs_vmaddr = text_vmaddr + text_cursor;
        let stubs_fileoff = text_fileoff + text_cursor;
        let stubs_size = (stub_entries.len() as u64) * STUB_SIZE;
        for (i, stub) in stub_entries.iter_mut().enumerate() {
            let off = (i as u64) * STUB_SIZE;
            stub.vmaddr = stubs_vmaddr + off;
            stub.file_offset = stubs_fileoff + off;
        }
        let ord = next_sect_ordinal;
        next_sect_ordinal += 1;
        text_sections.push(OutputSection {
            ordinal: ord,
            segname: "__TEXT".to_string(),
            sectname: "__stubs".to_string(),
            vmaddr: stubs_vmaddr,
            size: stubs_size,
            file_offset: stubs_fileoff,
            align_pow2: 2,
            flags: S_SYMBOL_STUBS | S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
            reserved1: 0,
            reserved2: STUB_SIZE as u32,
            is_zerofill: false,
            atom_indices: Vec::new(),
        });
        text_cursor += stubs_size;
    }

    // Synthesize `__TEXT,__objc_stubs` and (if needed) `__TEXT,__objc_methname`.
    if !objc_stubs.is_empty() {
        text_cursor = align_up(text_cursor, OBJC_STUB_SIZE);
        let ostubs_vmaddr = text_vmaddr + text_cursor;
        let ostubs_fileoff = text_fileoff + text_cursor;
        let ostubs_size = (objc_stubs.len() as u64) * OBJC_STUB_SIZE;
        for (i, entry) in objc_stubs.iter_mut().enumerate() {
            let off = (i as u64) * OBJC_STUB_SIZE;
            entry.stub_vmaddr = ostubs_vmaddr + off;
            entry.stub_file_offset = ostubs_fileoff + off;
        }
        let ord = next_sect_ordinal;
        next_sect_ordinal = next_sect_ordinal.saturating_add(1);
        text_sections.push(OutputSection {
            ordinal: ord,
            segname: "__TEXT".to_string(),
            sectname: "__objc_stubs".to_string(),
            vmaddr: ostubs_vmaddr,
            size: ostubs_size,
            file_offset: ostubs_fileoff,
            align_pow2: 5, // 32-byte aligned
            flags: S_REGULAR | S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
            reserved1: 0,
            reserved2: 0,
            is_zerofill: false,
            atom_indices: Vec::new(),
        });
        section_ranges.insert(
            ("__TEXT".to_string(), "__objc_stubs".to_string()),
            (ostubs_vmaddr, ostubs_size),
        );
        text_cursor += ostubs_size;

        if !placed_objc_methnames {
            let mn_vmaddr = text_vmaddr + text_cursor;
            let mn_fileoff = text_fileoff + text_cursor;
            let mut mn_size = 0u64;
            for entry in &mut objc_stubs {
                entry.methname_vmaddr = text_vmaddr + text_cursor;
                entry.methname_file_offset = text_fileoff + text_cursor;
                let len = (entry.selector.len() + 1) as u64;
                text_cursor += len;
                mn_size += len;
            }
            let ord = next_sect_ordinal;
            next_sect_ordinal = next_sect_ordinal.saturating_add(1);
            text_sections.push(OutputSection {
                ordinal: ord,
                segname: "__TEXT".to_string(),
                sectname: "__objc_methname".to_string(),
                vmaddr: mn_vmaddr,
                size: mn_size,
                file_offset: mn_fileoff,
                align_pow2: 0,
                flags: S_CSTRING_LITERALS,
                reserved1: 0,
                reserved2: 0,
                is_zerofill: false,
                atom_indices: Vec::new(),
            });
            section_ranges.insert(
                ("__TEXT".to_string(), "__objc_methname".to_string()),
                (mn_vmaddr, mn_size),
            );
        }
    }

    // Propagate placements for ICF-folded `__text` atoms and suffix-merged `__cstring` atoms
    // before branch-thunk synthesis so all references resolve to the canonical keeper address.
    for &(folded_idx, keeper_idx) in &icf_folded {
        atom_placements[folded_idx] = atom_placements[keeper_idx];
    }
    for &(folded_idx, keeper_idx, suffix_off) in &cstring_merged {
        let kp = atom_placements[keeper_idx];
        atom_placements[folded_idx] = AtomPlacement {
            vmaddr: kp.vmaddr + suffix_off,
            file_offset: kp.file_offset + suffix_off,
            output_seg_index: kp.output_seg_index,
            output_sect_ordinal: kp.output_sect_ordinal,
        };
    }

    // Synthesize ARM64 range-extension branch thunks (`__TEXT,__thunks`) for any internal
    // `ARM64_RELOC_BRANCH26` whose displacement exceeds `thunk_threshold` (default ~127 MiB,
    // overridable via `MAC_MOLD_THUNK_THRESHOLD` for testing).
    let thunk_threshold: u64 = std::env::var("MAC_MOLD_THUNK_THRESHOLD")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0x07f0_0000);
    let mut branch_thunks: Vec<BranchThunkEntry> = Vec::new();
    let mut branch_thunk_map: FxHashMap<u64, u64> = FxHashMap::default();
    let mut thunk_targets: Vec<u64> = Vec::new();
    for atom in &resolved.atoms {
        if !atom.live || atom.is_zerofill {
            continue;
        }
        let AtomSource::ObjectSection { obj_idx, .. } = atom.source else {
            continue;
        };
        let obj = &resolved.objects[obj_idx];
        let atom_va = atom_placements[atom.index].vmaddr;
        let mut pending_addend = 0i64;
        for reloc in resolved.atom_relocs(atom) {
            if reloc.kind == ARM64_RELOC_ADDEND {
                pending_addend = reloc.addend_24bit();
                continue;
            }
            let addend = pending_addend;
            pending_addend = 0;
            if reloc.kind != ARM64_RELOC_BRANCH26 || !reloc.is_extern {
                continue;
            }
            let Some(sym) = obj.symbols.get(reloc.symbol_or_section as usize) else {
                continue;
            };
            let target_va = if sym.is_external() {
                match resolved.globals.get(&sym.name) {
                    Some(GlobalSymbol::Defined {
                        atom_idx,
                        atom_offset,
                        ..
                    }) => atom_placements[*atom_idx].vmaddr + *atom_offset,
                    _ => continue,
                }
            } else if let Some(sect_idx) = sym.section_index() {
                match resolved.find_atom_for_section_offset(obj_idx, sect_idx, sym.section_offset) {
                    Some((atom_idx, off)) => atom_placements[atom_idx].vmaddr + off,
                    None => continue,
                }
            } else {
                continue;
            };
            let target_final = target_va.wrapping_add(addend as u64);
            let pc = atom_va + reloc.offset as u64;
            let dist = (target_final as i64).wrapping_sub(pc as i64).unsigned_abs();
            if dist >= thunk_threshold {
                thunk_targets.push(target_final);
            }
        }
    }
    if !thunk_targets.is_empty() {
        thunk_targets.sort_unstable();
        thunk_targets.dedup();
        text_cursor = align_up(text_cursor, 4);
        let thunks_vmaddr = text_vmaddr + text_cursor;
        let thunks_fileoff = text_fileoff + text_cursor;
        let thunks_size = (thunk_targets.len() as u64) * THUNK_SIZE;
        for (i, target_va) in thunk_targets.into_iter().enumerate() {
            let off = (i as u64) * THUNK_SIZE;
            let t_va = thunks_vmaddr + off;
            branch_thunk_map.insert(target_va, t_va);
            branch_thunks.push(BranchThunkEntry {
                target_vmaddr: target_va,
                vmaddr: t_va,
                file_offset: thunks_fileoff + off,
            });
        }
        let ord = next_sect_ordinal;
        next_sect_ordinal = next_sect_ordinal.saturating_add(1);
        text_sections.push(OutputSection {
            ordinal: ord,
            segname: "__TEXT".to_string(),
            sectname: "__thunks".to_string(),
            vmaddr: thunks_vmaddr,
            size: thunks_size,
            file_offset: thunks_fileoff,
            align_pow2: 2,
            flags: S_REGULAR | S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
            reserved1: 0,
            reserved2: 0,
            is_zerofill: false,
            atom_indices: Vec::new(),
        });
        section_ranges.insert(
            ("__TEXT".to_string(), "__thunks".to_string()),
            (thunks_vmaddr, thunks_size),
        );
        text_cursor += thunks_size;
    }

    // Synthesize `__TEXT,__unwind_info` if compact unwind entries exist.
    // Finalize exact compressed section size now that all `__TEXT,__text` atom addresses are known!
    unwind_plan.finalize_compressed_size(text_vmaddr, &atom_placements);
    let mut unwind_info_file_offset = None;
    if unwind_plan.section_size > 0 {
        text_cursor = align_up(text_cursor, 4);
        let ui_vmaddr = text_vmaddr + text_cursor;
        let ui_fileoff = text_fileoff + text_cursor;
        let ord = next_sect_ordinal;
        next_sect_ordinal = next_sect_ordinal.saturating_add(1);
        text_sections.push(OutputSection {
            ordinal: ord,
            segname: "__TEXT".to_string(),
            sectname: "__unwind_info".to_string(),
            vmaddr: ui_vmaddr,
            size: unwind_plan.section_size,
            file_offset: ui_fileoff,
            align_pow2: 2,
            flags: S_REGULAR,
            reserved1: 0,
            reserved2: 0,
            is_zerofill: false,
            atom_indices: Vec::new(),
        });
        section_ranges.insert(
            ("__TEXT".to_string(), "__unwind_info".to_string()),
            (ui_vmaddr, unwind_plan.section_size),
        );
        unwind_info_file_offset = Some(ui_fileoff);
        text_cursor += unwind_plan.section_size;
    }

    let text_size = align_up(text_cursor.max(ARM64_PAGE_SIZE), ARM64_PAGE_SIZE);
    segments.push(OutputSegment {
        index: text_seg_index,
        name: "__TEXT".to_string(),
        vmaddr: text_vmaddr,
        vmsize: text_size,
        fileoff: text_fileoff,
        filesize: text_size,
        maxprot: VM_PROT_READ | VM_PROT_EXECUTE,
        initprot: VM_PROT_READ | VM_PROT_EXECUTE,
        flags: 0,
        sections: text_sections,
    });
    cur_vmaddr = text_vmaddr + text_size;
    cur_fileoff = text_fileoff + text_size;

    // 3c. __DATA_CONST (if __got or any __DATA_CONST buckets exist)
    let mut data_const_seg_index = None;
    if !got_entries.is_empty() || !data_const_buckets.is_empty() {
        let seg_idx = segments.len();
        data_const_seg_index = Some(seg_idx);
        let seg_vmaddr = cur_vmaddr;
        let seg_fileoff = cur_fileoff;
        let mut cursor = 0u64;
        let mut dc_sections: Vec<OutputSection> = Vec::new();

        if !got_entries.is_empty() {
            cursor = align_up(cursor, 8);
            let got_vmaddr = seg_vmaddr + cursor;
            let got_fileoff = seg_fileoff + cursor;
            let got_size = (got_entries.len() as u64) * 8;
            for (i, entry) in got_entries.iter_mut().enumerate() {
                let off = (i as u64) * 8;
                entry.vmaddr = got_vmaddr + off;
                entry.file_offset = got_fileoff + off;
            }
            let ord = next_sect_ordinal;
            next_sect_ordinal += 1;
            dc_sections.push(OutputSection {
                ordinal: ord,
                segname: "__DATA_CONST".to_string(),
                sectname: "__got".to_string(),
                vmaddr: got_vmaddr,
                size: got_size,
                file_offset: got_fileoff,
                align_pow2: 3,
                flags: S_NON_LAZY_SYMBOL_POINTERS,
                reserved1: 0,
                reserved2: 0,
                is_zerofill: false,
                atom_indices: Vec::new(),
            });
            section_ranges.insert(
                ("__DATA_CONST".to_string(), "__got".to_string()),
                (got_vmaddr, got_size),
            );
            cursor += got_size;
        }

        for bucket in data_const_buckets {
            let sect = place_bucket(
                bucket,
                seg_idx,
                &mut next_sect_ordinal,
                seg_vmaddr,
                seg_fileoff,
                &mut cursor,
                &resolved.atoms,
                &mut atom_placements,
                &mut section_ranges,
            );
            dc_sections.push(sect);
        }

        let seg_size = align_up(cursor.max(1), ARM64_PAGE_SIZE);
        segments.push(OutputSegment {
            index: seg_idx,
            name: "__DATA_CONST".to_string(),
            vmaddr: seg_vmaddr,
            vmsize: seg_size,
            fileoff: seg_fileoff,
            filesize: seg_size,
            maxprot: VM_PROT_READ | VM_PROT_WRITE,
            initprot: VM_PROT_READ | VM_PROT_WRITE,
            flags: SG_READ_ONLY,
            sections: dc_sections,
        });
        cur_vmaddr = seg_vmaddr + seg_size;
        cur_fileoff = seg_fileoff + seg_size;
    }

    // 3d. __DATA (if any __DATA buckets or synthesized ObjC selrefs exist)
    let mut data_seg_index = None;
    let mut tlv_template_vmaddr: u64 = 0;
    if !data_buckets.is_empty() || !objc_stubs.is_empty() {
        let seg_idx = segments.len();
        data_seg_index = Some(seg_idx);
        let seg_vmaddr = cur_vmaddr;
        let seg_fileoff = cur_fileoff;
        let mut cursor = 0u64;
        let mut file_end_cursor = 0u64;
        let mut data_sections: Vec<OutputSection> = Vec::new();
        let mut placed_objc_selrefs = false;

        // Place non-zerofill buckets first, then synthesized `__objc_selrefs` (if not already
        // appended to an existing `__objc_selrefs` bucket), then zerofill buckets!
        let (non_zf_buckets, zf_buckets): (Vec<_>, Vec<_>) =
            data_buckets.into_iter().partition(|b| !b.is_zerofill);

        for bucket in non_zf_buckets {
            let is_selrefs = bucket.sectname == "__objc_selrefs";
            let stype = bucket.flags & 0xff;
            let mut sect = place_bucket(
                bucket,
                seg_idx,
                &mut next_sect_ordinal,
                seg_vmaddr,
                seg_fileoff,
                &mut cursor,
                &resolved.atoms,
                &mut atom_placements,
                &mut section_ranges,
            );
            if is_selrefs && !objc_stubs.is_empty() && !placed_objc_selrefs {
                placed_objc_selrefs = true;
                cursor = align_up(cursor, 8);
                let start_cursor = cursor;
                for entry in &mut objc_stubs {
                    entry.selref_vmaddr = seg_vmaddr + cursor;
                    entry.selref_file_offset = seg_fileoff + cursor;
                    cursor += 8;
                }
                sect.size = (seg_vmaddr + cursor) - sect.vmaddr;
                let _ = start_cursor;
                section_ranges.insert(
                    ("__DATA".to_string(), "__objc_selrefs".to_string()),
                    (sect.vmaddr, sect.size),
                );
            }
            if tlv_template_vmaddr == 0
                && (stype == S_THREAD_LOCAL_REGULAR || sect.sectname == "__thread_data")
            {
                tlv_template_vmaddr = sect.vmaddr;
            }
            file_end_cursor = cursor;
            data_sections.push(sect);
        }

        if !objc_stubs.is_empty() && !placed_objc_selrefs {
            cursor = align_up(cursor, 8);
            let sr_vmaddr = seg_vmaddr + cursor;
            let sr_fileoff = seg_fileoff + cursor;
            let sr_size = (objc_stubs.len() as u64) * 8;
            for entry in &mut objc_stubs {
                entry.selref_vmaddr = seg_vmaddr + cursor;
                entry.selref_file_offset = seg_fileoff + cursor;
                cursor += 8;
            }
            let ord = next_sect_ordinal;
            next_sect_ordinal = next_sect_ordinal.saturating_add(1);
            data_sections.push(OutputSection {
                ordinal: ord,
                segname: "__DATA".to_string(),
                sectname: "__objc_selrefs".to_string(),
                vmaddr: sr_vmaddr,
                size: sr_size,
                file_offset: sr_fileoff,
                align_pow2: 3,
                flags: S_LITERAL_POINTERS | S_ATTR_NO_DEAD_STRIP,
                reserved1: 0,
                reserved2: 0,
                is_zerofill: false,
                atom_indices: Vec::new(),
            });
            section_ranges.insert(
                ("__DATA".to_string(), "__objc_selrefs".to_string()),
                (sr_vmaddr, sr_size),
            );
            file_end_cursor = cursor;
        }

        for bucket in zf_buckets {
            let stype = bucket.flags & 0xff;
            let sect = place_bucket(
                bucket,
                seg_idx,
                &mut next_sect_ordinal,
                seg_vmaddr,
                seg_fileoff,
                &mut cursor,
                &resolved.atoms,
                &mut atom_placements,
                &mut section_ranges,
            );
            if tlv_template_vmaddr == 0
                && (stype == S_THREAD_LOCAL_ZEROFILL || sect.sectname == "__thread_bss")
            {
                tlv_template_vmaddr = sect.vmaddr;
            }
            data_sections.push(sect);
        }

        let seg_vmsize = align_up(cursor.max(1), ARM64_PAGE_SIZE);
        let seg_filesize = if file_end_cursor == 0 {
            0
        } else {
            align_up(file_end_cursor, ARM64_PAGE_SIZE)
        };
        segments.push(OutputSegment {
            index: seg_idx,
            name: "__DATA".to_string(),
            vmaddr: seg_vmaddr,
            vmsize: seg_vmsize,
            fileoff: seg_fileoff,
            filesize: seg_filesize,
            maxprot: VM_PROT_READ | VM_PROT_WRITE,
            initprot: VM_PROT_READ | VM_PROT_WRITE,
            flags: 0,
            sections: data_sections,
        });
        cur_vmaddr = seg_vmaddr + seg_vmsize;
        cur_fileoff = seg_fileoff + seg_filesize;
    }

    // 3d-extra. Custom user-defined segments (e.g. `__MYSEG,__mydata`), placed between `__DATA` and `__LINKEDIT`.
    for (custom_name, buckets) in custom_seg_buckets {
        let seg_idx = segments.len();
        let seg_vmaddr = cur_vmaddr;
        let seg_fileoff = cur_fileoff;
        let mut cursor = 0u64;
        let mut file_end_cursor = 0u64;
        let mut custom_sections: Vec<OutputSection> = Vec::new();

        let (non_zf, zf): (Vec<_>, Vec<_>) = buckets.into_iter().partition(|b| !b.is_zerofill);
        for bucket in non_zf {
            let sect = place_bucket(
                bucket,
                seg_idx,
                &mut next_sect_ordinal,
                seg_vmaddr,
                seg_fileoff,
                &mut cursor,
                &resolved.atoms,
                &mut atom_placements,
                &mut section_ranges,
            );
            file_end_cursor = cursor;
            custom_sections.push(sect);
        }
        for bucket in zf {
            let sect = place_bucket(
                bucket,
                seg_idx,
                &mut next_sect_ordinal,
                seg_vmaddr,
                seg_fileoff,
                &mut cursor,
                &resolved.atoms,
                &mut atom_placements,
                &mut section_ranges,
            );
            custom_sections.push(sect);
        }

        let seg_vmsize = align_up(cursor.max(1), ARM64_PAGE_SIZE);
        let seg_filesize = if file_end_cursor == 0 {
            0
        } else {
            align_up(file_end_cursor, ARM64_PAGE_SIZE)
        };
        segments.push(OutputSegment {
            index: seg_idx,
            name: custom_name,
            vmaddr: seg_vmaddr,
            vmsize: seg_vmsize,
            fileoff: seg_fileoff,
            filesize: seg_filesize,
            maxprot: VM_PROT_READ | VM_PROT_WRITE,
            initprot: VM_PROT_READ | VM_PROT_WRITE,
            flags: 0,
            sections: custom_sections,
        });
        cur_vmaddr = seg_vmaddr + seg_vmsize;
        cur_fileoff = seg_fileoff + seg_filesize;
    }

    // 3e. __LINKEDIT (sizes filled in by writer.rs once linkedit payloads are built)
    let linkedit_seg_index = segments.len();
    segments.push(OutputSegment {
        index: linkedit_seg_index,
        name: "__LINKEDIT".to_string(),
        vmaddr: cur_vmaddr,
        vmsize: 0,
        fileoff: cur_fileoff,
        filesize: 0,
        maxprot: VM_PROT_READ,
        initprot: VM_PROT_READ,
        flags: 0,
        sections: Vec::new(),
    });

    Layout {
        segments,
        text_seg_index,
        data_const_seg_index,
        data_seg_index,
        linkedit_seg_index,
        atom_placements,
        got_entries,
        got_global_map,
        got_local_map,
        stub_entries,
        stub_map,
        branch_thunks,
        branch_thunk_map,
        thunk_threshold,
        objc_stubs,
        objc_stub_map,
        has_tlv_descriptors,
        tlv_template_vmaddr,
        section_ranges,
        unwind_plan,
        unwind_info_file_offset,
    }
}

#[allow(clippy::too_many_arguments)]
fn place_bucket(
    bucket: SectionBucket,
    seg_idx: usize,
    next_sect_ordinal: &mut u8,
    seg_vmaddr: u64,
    seg_fileoff: u64,
    cursor: &mut u64,
    atoms: &[crate::linker::resolve::Atom],
    atom_placements: &mut [AtomPlacement],
    section_ranges: &mut FxHashMap<(String, String), (u64, u64)>,
) -> OutputSection {
    let sect_align = bucket.max_align.max(1);
    *cursor = align_up(*cursor, sect_align);
    let sect_vmaddr = seg_vmaddr + *cursor;
    let sect_fileoff = if bucket.is_zerofill {
        0
    } else {
        seg_fileoff + *cursor
    };

    let ord = *next_sect_ordinal;
    *next_sect_ordinal = next_sect_ordinal.saturating_add(1);

    for &atom_idx in &bucket.atom_indices {
        let atom = &atoms[atom_idx];
        let a_align = atom.align.max(1);
        *cursor = align_up(*cursor, a_align);
        let a_vmaddr = seg_vmaddr + *cursor;
        let a_fileoff = if bucket.is_zerofill {
            0
        } else {
            seg_fileoff + *cursor
        };
        atom_placements[atom_idx] = AtomPlacement {
            vmaddr: a_vmaddr,
            file_offset: a_fileoff,
            output_seg_index: seg_idx,
            output_sect_ordinal: ord,
        };
        *cursor += atom.size;
    }

    let sect_size = (seg_vmaddr + *cursor) - sect_vmaddr;
    let align_pow2 = sect_align.trailing_zeros();

    section_ranges.insert(
        (bucket.segname.clone(), bucket.sectname.clone()),
        (sect_vmaddr, sect_size),
    );

    OutputSection {
        ordinal: ord,
        segname: bucket.segname,
        sectname: bucket.sectname,
        vmaddr: sect_vmaddr,
        size: sect_size,
        file_offset: sect_fileoff,
        align_pow2,
        flags: bucket.flags,
        reserved1: 0,
        reserved2: 0,
        is_zerofill: bucket.is_zerofill,
        atom_indices: bucket.atom_indices,
    }
}

struct SectionBucket {
    segname: String,
    sectname: String,
    flags: u32,
    is_zerofill: bool,
    max_align: u64,
    atom_indices: Vec<usize>,
}

/// Canonicalize input `(segname, sectname)` to the output segment and section (zero allocations).
#[inline]
pub fn canonical_output_section<'a>(segname: &'a str, sectname: &'a str) -> (&'a str, &'a str) {
    match (segname, sectname) {
        ("__DATA", "__const") => ("__DATA_CONST", "__const"),
        ("__DATA", "__mod_init_func") => ("__DATA_CONST", "__mod_init_func"),
        ("__DATA", "__mod_term_func") => ("__DATA_CONST", "__mod_term_func"),
        _ => (segname, sectname),
    }
}

fn segment_sort_key(segname: &str) -> usize {
    match segname {
        "__TEXT" => 0,
        "__DATA_CONST" => 1,
        "__DATA" => 2,
        _ => 3,
    }
}

fn load_order_file_ranks(config: &LinkerConfig, resolved: &ResolvedLink) -> Option<Vec<usize>> {
    let path = config.order_file.as_ref()?;
    let content = std::fs::read_to_string(path).ok()?;
    let mut sym_rank: FxHashMap<String, usize> = FxHashMap::default();
    let mut rank = 0usize;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // Strip optional `arch:` or `obj.o:` prefix used by ld64 order files.
        let sym = trimmed.rsplit(':').next().unwrap_or(trimmed).trim();
        if !sym.is_empty() {
            sym_rank.entry(sym.to_string()).or_insert_with(|| {
                let r = rank;
                rank += 1;
                r
            });
        }
    }
    if sym_rank.is_empty() {
        return None;
    }

    let mut atom_ranks = vec![usize::MAX; resolved.atoms.len()];
    for (name, &r) in &sym_rank {
        if let Some(GlobalSymbol::Defined { atom_idx, .. } | GlobalSymbol::Common { atom_idx, .. }) =
            resolved.globals.get(name)
        {
            atom_ranks[*atom_idx] = atom_ranks[*atom_idx].min(r);
        }
    }
    // Also match local symbols if listed in the order file.
    for (obj_idx, obj) in resolved.objects.iter().enumerate() {
        for sym in &obj.symbols {
            if sym.is_stab() || sym.is_external() || !sym.is_defined() || sym.name.is_empty() {
                continue;
            }
            if let Some(&r) = sym_rank.get(&sym.name) {
                if let Some(sect_idx) = sym.section_index() {
                    if let Some((atom_idx, _)) =
                        resolved.find_atom_for_section_offset(obj_idx, sect_idx, sym.section_offset)
                    {
                        atom_ranks[atom_idx] = atom_ranks[atom_idx].min(r);
                    }
                }
            }
        }
    }
    Some(atom_ranks)
}

fn section_sort_key(segname: &str, sectname: &str, is_zerofill: bool) -> usize {
    let base = if is_zerofill { 100 } else { 0 };
    base + match (segname, sectname) {
        ("__TEXT", "__text") => 0,
        ("__TEXT", "__stubs") => 1,
        ("__TEXT", "__gcc_except_tab") => 2,
        ("__TEXT", "__cstring") => 3,
        ("__TEXT", "__const") => 4,
        ("__TEXT", "__literal4") => 5,
        ("__TEXT", "__literal8") => 6,
        ("__TEXT", "__literal16") => 7,
        ("__TEXT", "__objc_methname") => 20,
        ("__TEXT", "__eh_frame") => 90,
        ("__DATA_CONST", "__got") => 0,
        ("__DATA_CONST", "__const") => 1,
        ("__DATA_CONST", "__mod_init_func") => 2,
        ("__DATA_CONST", "__mod_term_func") => 3,
        ("__DATA", "__data") => 0,
        ("__DATA", "__objc_selrefs") => 5,
        ("__DATA", "__thread_vars") => 10,
        ("__DATA", "__thread_data") => 11,
        ("__DATA", "__thread_bss") => 0,
        ("__DATA", "__common") => 1,
        ("__DATA", "__bss") => 2,
        _ => 50,
    }
}
