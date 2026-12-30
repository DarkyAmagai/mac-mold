//! Mathematical layout optimization passes for `mac-mold`:
//!
//! 1. **Reverse-lexicographic Suffix Merging** (`S_CSTRING_LITERALS` / `__cstring`):
//!    Sorts C-string atoms in reverse byte order and performs a single O(N) backward scan
//!    to merge duplicates and proper suffixes into their maximal superstrings.
//! 2. **Identical Code Folding (ICF)** via Hopcroft-style partition refinement:
//!    Computes a structural hash over `__TEXT,__text` atoms, eliminates singletons in O(N),
//!    and iteratively refines equivalence classes over the relocation graph to a fixed point.
//!    In `IcfMode::Safe` (default), address-taken and exported atoms are pinned.
//! 3. **Call-Graph Clustering (C3 / HFSort heuristic)** for `__TEXT,__text`:
//!    Builds the static direct-call graph from `ARM64_RELOC_BRANCH26` relocations, greedily
//!    merges caller->callee chains within 16 KiB Apple Silicon iTLB pages, and orders
//!    clusters starting at the entry point by descending call density.
//! 4. **Alignment-based Bin Packing** for data/const/bss sections:
//!    O(N) counting sort by descending power-of-2 alignment to minimize inter-atom padding waste.

use std::cmp::{Ordering, Reverse};
use std::collections::BinaryHeap;
use std::hash::{Hash, Hasher};

use crate::cli::{IcfMode, LinkerConfig, OutputKind};
use crate::hash::{FxHashMap, FxHasher};
use crate::linker::resolve::{
    compute_non_extern_target_offset, Atom, AtomSource, GlobalSymbol, ResolvedLink,
};
use crate::linker::unwind::UnwindPlan;
use crate::macho::{ARM64_PAGE_SIZE, ARM64_RELOC_ADDEND, ARM64_RELOC_BRANCH26};

/// Return the immutable byte slice backing `atom`, if it is non-zerofill and backed by
/// an input object section or raw bytes.
#[inline]
fn atom_bytes<'a>(resolved: &'a ResolvedLink, atom: &'a Atom) -> Option<&'a [u8]> {
    if atom.is_zerofill {
        return None;
    }
    match &atom.source {
        AtomSource::ObjectSection {
            obj_idx,
            sect_idx,
            sect_offset,
        } => {
            let data = &resolved.objects[*obj_idx].sections[*sect_idx].data;
            let start = *sect_offset as usize;
            let end = start.checked_add(atom.size as usize)?;
            data.get(start..end)
        }
        AtomSource::RawBytes(bytes) => bytes.get(..atom.size as usize),
        AtomSource::Common { .. } => None,
    }
}

/// Resolve a relocation inside `atom` to a target `(atom_idx, offset_in_atom)` if it
/// points to a defined/common local atom in `resolved`.
#[inline]
fn resolve_reloc_to_atom(
    resolved: &ResolvedLink,
    atom: &Atom,
    reloc: &crate::input::Reloc,
    explicit_addend: i64,
) -> Option<(usize, u64)> {
    let AtomSource::ObjectSection {
        obj_idx,
        sect_idx,
        sect_offset,
    } = atom.source
    else {
        return None;
    };
    let obj = &resolved.objects[obj_idx];
    if reloc.is_extern {
        let sym = obj.symbols.get(reloc.symbol_or_section as usize)?;
        if sym.is_external() {
            match resolved.globals.get(&sym.name)? {
                GlobalSymbol::Defined {
                    atom_idx,
                    atom_offset,
                    ..
                } => Some((*atom_idx, *atom_offset)),
                GlobalSymbol::Common { atom_idx, .. } => Some((*atom_idx, 0)),
                _ => None,
            }
        } else if let Some(target_sect_idx) = sym.section_index() {
            resolved.find_atom_for_section_offset(obj_idx, target_sect_idx, sym.section_offset)
        } else {
            None
        }
    } else {
        let target_sect_idx = (reloc.symbol_or_section as usize).checked_sub(1)?;
        let src_sect = obj.sections.get(sect_idx)?;
        let target_sect = obj.sections.get(target_sect_idx)?;
        let src_off = sect_offset.checked_add(reloc.offset as u64)?;
        let target_off = compute_non_extern_target_offset(
            src_sect,
            src_off,
            reloc,
            target_sect.addr,
            explicit_addend,
        );
        resolved.find_atom_for_section_offset(obj_idx, target_sect_idx, target_off)
    }
}

// ============================================================================
// Model 5: Reverse-lexicographic Suffix Merging (`__cstring`)
// ============================================================================

/// Merge duplicate and suffix C-string atoms in a `S_CSTRING_LITERALS` bucket using
/// reverse-lexicographic sorting + a single O(N) backward scan.
///
/// Returns `(folded_atom_idx, keeper_atom_idx, suffix_offset_in_keeper)` for every
/// atom folded into a longer (or identical) keeper atom.
pub fn merge_cstring_suffixes(
    bucket_atoms: &mut Vec<usize>,
    resolved: &ResolvedLink,
    order_ranks: Option<&[usize]>,
    no_deduplicate: bool,
) -> Vec<(usize, usize, u64)> {
    if no_deduplicate || bucket_atoms.len() <= 1 {
        return Vec::new();
    }
    if let Some(ranks) = order_ranks {
        if bucket_atoms.iter().any(|&a| ranks[a] != usize::MAX) {
            return Vec::new();
        }
    }

    #[inline]
    fn rev_u64_key(b: &[u8]) -> u64 {
        let len = b.len();
        if len >= 8 {
            u64::from_be_bytes([
                b[len - 1],
                b[len - 2],
                b[len - 3],
                b[len - 4],
                b[len - 5],
                b[len - 6],
                b[len - 7],
                b[len - 8],
            ])
        } else {
            0
        }
    }

    let mut eligible: Vec<(u64, usize, &[u8])> = Vec::with_capacity(bucket_atoms.len());
    let mut passthrough: Vec<usize> = Vec::new();

    for &atom_idx in bucket_atoms.iter() {
        let atom = &resolved.atoms[atom_idx];
        if atom.size > 0 && atom.reloc_len == 0 {
            if let Some(bytes) = atom_bytes(resolved, atom) {
                if bytes.last() == Some(&0) {
                    eligible.push((rev_u64_key(bytes), atom_idx, bytes));
                    continue;
                }
            }
        }
        passthrough.push(atom_idx);
    }

    if eligible.len() <= 1 {
        return Vec::new();
    }

    // Reverse-lexicographic ascending sort: any string `s_i` that is a suffix of some
    // longer string in the set is guaranteed to be a suffix of its immediate successor `s_{i+1}`.
    // Break equal-byte ties by ascending alignment so the highest-aligned duplicate is placed
    // last and selected as the keeper in the backward scan.
    eligible.sort_unstable_by(|&(ka, idx_a, bytes_a), &(kb, idx_b, bytes_b)| {
        if bytes_a.len() >= 8 && bytes_b.len() >= 8 && ka != kb {
            return ka.cmp(&kb);
        }
        bytes_a
            .iter()
            .rev()
            .cmp(bytes_b.iter().rev())
            .then_with(|| {
                resolved.atoms[idx_a]
                    .align
                    .max(1)
                    .cmp(&resolved.atoms[idx_b].align.max(1))
            })
            .then_with(|| idx_a.cmp(&idx_b))
    });

    let mut kept: Vec<usize> = Vec::with_capacity(eligible.len());
    let mut merged: Vec<(usize, usize, u64)> = Vec::new();

    let (_, mut keeper_idx, mut keeper_bytes) = eligible[eligible.len() - 1];
    let mut keeper_align = resolved.atoms[keeper_idx].align.max(1);
    kept.push(keeper_idx);

    for &(_, cur_idx, cur_bytes) in eligible[..eligible.len() - 1].iter().rev() {
        let cur_align = resolved.atoms[cur_idx].align.max(1);
        if keeper_bytes.len() >= cur_bytes.len() && keeper_bytes.ends_with(cur_bytes) {
            let suffix_off = (keeper_bytes.len() - cur_bytes.len()) as u64;
            if cur_align <= 1 || (suffix_off % cur_align == 0 && keeper_align >= cur_align) {
                merged.push((cur_idx, keeper_idx, suffix_off));
                continue;
            }
        }
        keeper_idx = cur_idx;
        keeper_bytes = cur_bytes;
        keeper_align = cur_align;
        kept.push(cur_idx);
    }

    if merged.is_empty() {
        return Vec::new();
    }

    kept.reverse();
    kept.extend(passthrough);
    *bucket_atoms = kept;
    merged
}

// ============================================================================
// Model 5b: Exact Bit-Vector Literal Pool Deduplication (`__literal4/8/16`)
// ============================================================================

/// Deduplicate fixed-width literal pool atoms (`S_4BYTE_LITERALS`, `S_8BYTE_LITERALS`,
/// `S_16BYTE_LITERALS`) by exact bit-level byte content (`[u8; 4]`, `[u8; 8]`, `[u8; 16]`).
///
/// Guarantees bit-exact preservation (e.g. `-0.0` vs `+0.0` are never conflated),
/// deterministic highest-alignment keeper selection, and O(N) runtime via `FxHashMap`.
/// Returns `(folded_atom_idx, keeper_atom_idx, 0)` pairs.
pub fn merge_literal_pool(
    bucket_atoms: &mut Vec<usize>,
    literal_width: usize,
    resolved: &ResolvedLink,
    order_ranks: Option<&[usize]>,
    no_deduplicate: bool,
) -> Vec<(usize, usize, u64)> {
    if no_deduplicate || bucket_atoms.len() <= 1 {
        return Vec::new();
    }
    if let Some(ranks) = order_ranks {
        if bucket_atoms.iter().any(|&a| ranks[a] != usize::MAX) {
            return Vec::new();
        }
    }

    // Pass 1: select the canonical keeper for each distinct bit pattern
    // (highest alignment wins; ties broken by earliest appearance in `bucket_atoms`).
    let mut keepers: FxHashMap<&[u8], (usize, u64)> =
        FxHashMap::with_capacity_and_hasher(bucket_atoms.len(), Default::default());
    let mut has_dup = false;

    for &atom_idx in bucket_atoms.iter() {
        let atom = &resolved.atoms[atom_idx];
        if atom.size as usize != literal_width || atom.reloc_len != 0 {
            continue;
        }
        let Some(bytes) = atom_bytes(resolved, atom) else {
            continue;
        };
        if bytes.len() != literal_width {
            continue;
        }
        let align = atom.align.max(1);
        match keepers.get_mut(bytes) {
            None => {
                keepers.insert(bytes, (atom_idx, align));
            }
            Some((keeper_idx, keeper_align)) => {
                has_dup = true;
                if align > *keeper_align {
                    *keeper_idx = atom_idx;
                    *keeper_align = align;
                }
            }
        }
    }

    if !has_dup {
        return Vec::new();
    }

    // Pass 2: emit kept atoms in deterministic input order and record folded redirects.
    let mut kept: Vec<usize> = Vec::with_capacity(keepers.len());
    let mut merged: Vec<(usize, usize, u64)> = Vec::new();

    for &atom_idx in bucket_atoms.iter() {
        let atom = &resolved.atoms[atom_idx];
        if atom.size as usize == literal_width && atom.reloc_len == 0 {
            if let Some(bytes) = atom_bytes(resolved, atom) {
                if let Some(&(keeper_idx, _)) = keepers.get(bytes) {
                    if atom_idx == keeper_idx {
                        kept.push(atom_idx);
                    } else {
                        merged.push((atom_idx, keeper_idx, 0));
                    }
                    continue;
                }
            }
        }
        kept.push(atom_idx);
    }

    *bucket_atoms = kept;
    merged
}

// ============================================================================
// Model 3: Identical Code Folding (ICF) via Partition Refinement
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum IcfRelocTarget<'a> {
    /// Targets another ICF candidate atom (refined iteratively by equivalence class).
    Candidate(u32, u64),
    /// Targets a fixed/pinned local atom `(atom_idx, offset)`.
    FixedAtom(usize, u64),
    /// Targets an external/dylib/absolute/linker global symbol by name.
    Global(&'a str),
    /// Fallback for raw section-relative relocations.
    RawLocal(usize, u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IcfReloc<'a> {
    offset: u32,
    r_type: u8,
    length: u8,
    pcrel: bool,
    target: IcfRelocTarget<'a>,
}

/// Fold structurally identical `__TEXT,__text` atoms using Hopcroft-style equivalence-class
/// partition refinement.
///
/// Returns `(folded_atom_idx, keeper_atom_idx)` pairs.
pub fn fold_identical_code(
    text_atoms: &mut Vec<usize>,
    resolved: &ResolvedLink,
    config: &LinkerConfig,
    unwind_plan: &UnwindPlan,
    order_ranks: Option<&[usize]>,
) -> Vec<(usize, usize)> {
    if config.icf == IcfMode::None || text_atoms.len() <= 1 {
        return Vec::new();
    }

    let n = text_atoms.len();
    let total_atoms = resolved.atoms.len();
    let mut text_pos = vec![u32::MAX; total_atoms];
    for (pos, &atom_idx) in text_atoms.iter().enumerate() {
        text_pos[atom_idx] = pos as u32;
    }

    // Determine pinned atoms that cannot be folded.
    let mut pinned = vec![false; n];
    for (pos, &atom_idx) in text_atoms.iter().enumerate() {
        let atom = &resolved.atoms[atom_idx];
        if atom.size == 0 || atom.no_dead_strip || atom_bytes(resolved, atom).is_none() {
            pinned[pos] = true;
        }
        if let Some(ranks) = order_ranks {
            if ranks[atom_idx] != usize::MAX {
                pinned[pos] = true;
            }
        }
    }

    // Pin entry point atom.
    if let Some(GlobalSymbol::Defined { atom_idx, .. }) = resolved.globals.get(&config.entry_symbol)
    {
        let p = text_pos[*atom_idx];
        if p != u32::MAX {
            pinned[p as usize] = true;
        }
    }

    // Pin any function with LSDA or custom personality to preserve C++/Rust exception handling.
    for entry in &unwind_plan.entries {
        if entry.lsda.is_some() || entry.personality.is_some() {
            let p = text_pos[entry.func_atom_idx];
            if p != u32::MAX {
                pinned[p as usize] = true;
            }
        }
    }

    // Step 1: Fast O(N) structural hash partition using a single flat Vec (zero per-bucket Vecs!).
    // Include non-BRANCH26 relocation targets directly in the hash so functions referencing
    // distinct data/globals separate immediately in O(1) without touching `resolved.globals`.
    let mut hashed: Vec<(u64, u64, u32)> = Vec::with_capacity(n);
    for (pos, &atom_idx) in text_atoms.iter().enumerate() {
        if pinned[pos] {
            continue;
        }
        let atom = &resolved.atoms[atom_idx];
        let Some(bytes) = atom_bytes(resolved, atom) else {
            continue;
        };
        let obj_opt = match atom.source {
            AtomSource::ObjectSection { obj_idx, .. } => Some((obj_idx, &resolved.objects[obj_idx])),
            _ => None,
        };
        let mut h = FxHasher::default();
        bytes.hash(&mut h);
        for reloc in resolved.atom_relocs(atom) {
            reloc.offset.hash(&mut h);
            reloc.kind.hash(&mut h);
            reloc.length.hash(&mut h);
            reloc.pcrel.hash(&mut h);
            if reloc.kind == ARM64_RELOC_ADDEND {
                reloc.symbol_or_section.hash(&mut h);
            } else if config.icf == IcfMode::Safe && reloc.kind != ARM64_RELOC_BRANCH26 {
                // Non-call relocations (data/GOT/TLV/etc.) must target the same symbol/atom;
                // hashing their local/external identity separates distinct functions in O(1)!
                if let Some((obj_idx, obj)) = obj_opt {
                    if reloc.is_extern {
                        if let Some(sym) = obj.symbols.get(reloc.symbol_or_section as usize) {
                            if sym.is_external() {
                                1u8.hash(&mut h);
                                sym.name.hash(&mut h);
                            } else {
                                2u8.hash(&mut h);
                                obj_idx.hash(&mut h);
                                sym.n_sect.hash(&mut h);
                                sym.section_offset.hash(&mut h);
                            }
                        }
                    } else {
                        3u8.hash(&mut h);
                        obj_idx.hash(&mut h);
                        reloc.symbol_or_section.hash(&mut h);
                    }
                }
            }
        }
        let key0 = (atom.size << 16) ^ (atom.reloc_len as u64);
        hashed.push((key0, h.finish(), pos as u32));
    }

    if hashed.len() < 2 {
        return Vec::new();
    }
    hashed.sort_unstable();

    // Extract only runs of >= 2 atoms sharing (size, reloc_len, structural_hash).
    let mut raw_runs: Vec<(usize, usize)> = Vec::new();
    let mut i = 0;
    while i < hashed.len() {
        let mut j = i + 1;
        while j < hashed.len() && hashed[j].0 == hashed[i].0 && hashed[j].1 == hashed[i].1 {
            j += 1;
        }
        if j - i >= 2 {
            raw_runs.push((i, j));
        }
        i = j;
    }
    if raw_runs.is_empty() {
        return Vec::new();
    }

    // Mark tentative candidates so Safe-mode pinning only checks them.
    let mut is_candidate = vec![false; n];
    let mut candidate_positions: Vec<u32> = Vec::new();
    for &(s, e) in &raw_runs {
        for &(_, _, pos) in &hashed[s..e] {
            is_candidate[pos as usize] = true;
            candidate_positions.push(pos);
        }
    }

    // In Safe ICF mode, pin exported symbols and any candidate whose address is taken
    // (referenced by a non-BRANCH26 relocation). Only runs when duplicate hashes actually exist!
    if config.icf == IcfMode::Safe {
        let exports_public = matches!(config.output_kind, OutputKind::Dylib | OutputKind::Bundle)
            || config.export_dynamic
            || resolved.explicit_exports.is_some();
        if exports_public {
            for (name, sym) in &resolved.globals {
                if let GlobalSymbol::Defined {
                    atom_idx,
                    private_extern,
                    ..
                } = sym
                {
                    let p = text_pos[*atom_idx];
                    if p == u32::MAX || !is_candidate[p as usize] {
                        continue;
                    }
                    let is_exported = if let Some(ref explicit) = resolved.explicit_exports {
                        explicit.contains(name)
                    } else {
                        !*private_extern && !resolved.unexported_symbols.contains(name)
                    };
                    if is_exported {
                        pinned[p as usize] = true;
                    }
                }
            }
        }

        // Scan all live atoms' relocations: any non-BRANCH26 relocation to a candidate __text
        // atom takes its address, so pin it in Safe mode.
        for atom in &resolved.atoms {
            if !atom.live || atom.reloc_len == 0 {
                continue;
            }
            let mut pending_addend = 0i64;
            for reloc in resolved.atom_relocs(atom) {
                if reloc.kind == ARM64_RELOC_ADDEND {
                    pending_addend = reloc.addend_24bit();
                    continue;
                }
                let addend = pending_addend;
                pending_addend = 0;
                if reloc.kind == ARM64_RELOC_BRANCH26 {
                    if let Some((target_atom, target_off)) =
                        resolve_reloc_to_atom(resolved, atom, reloc, addend)
                    {
                        if target_off != 0 || addend != 0 {
                            let p = text_pos[target_atom];
                            if p != u32::MAX && is_candidate[p as usize] {
                                pinned[p as usize] = true;
                            }
                        }
                    }
                    continue;
                }
                if let Some((target_atom, _)) =
                    resolve_reloc_to_atom(resolved, atom, reloc, addend)
                {
                    let p = text_pos[target_atom];
                    if p != u32::MAX && is_candidate[p as usize] {
                        pinned[p as usize] = true;
                    }
                }
            }
        }
    }

    // Filter out any newly pinned candidates and rebuild active buckets of size >= 2.
    let mut active_buckets: Vec<Vec<u32>> = Vec::with_capacity(raw_runs.len());
    is_candidate.fill(false);
    candidate_positions.clear();
    for &(s, e) in &raw_runs {
        let mut grp: Vec<u32> = Vec::with_capacity(e - s);
        for &(_, _, pos) in &hashed[s..e] {
            if !pinned[pos as usize] {
                grp.push(pos);
            }
        }
        if grp.len() >= 2 {
            for &pos in &grp {
                is_candidate[pos as usize] = true;
                candidate_positions.push(pos);
            }
            active_buckets.push(grp);
        }
    }
    if active_buckets.is_empty() {
        return Vec::new();
    }

    // Step 2: Extract normalized relocations for candidates & build initial equivalence classes.
    let mut cand_relocs: FxHashMap<u32, Vec<IcfReloc<'_>>> = FxHashMap::default();
    cand_relocs.reserve(candidate_positions.len());

    for &pos in &candidate_positions {
        let atom = &resolved.atoms[text_atoms[pos as usize]];
        let rels = resolved.atom_relocs(atom);
        let mut norm = Vec::with_capacity(rels.len());
        let obj_idx_opt = match atom.source {
            AtomSource::ObjectSection { obj_idx, .. } => Some(obj_idx),
            _ => None,
        };
        let mut pending_addend = 0i64;
        for reloc in rels {
            let addend = if reloc.kind == ARM64_RELOC_ADDEND {
                pending_addend = reloc.addend_24bit();
                0
            } else {
                let a = pending_addend;
                pending_addend = 0;
                a
            };
            let target = if reloc.kind == ARM64_RELOC_ADDEND {
                IcfRelocTarget::RawLocal(0, reloc.symbol_or_section)
            } else if let Some((target_atom, target_off)) =
                resolve_reloc_to_atom(resolved, atom, reloc, addend)
            {
                let tp = text_pos[target_atom];
                if tp != u32::MAX && is_candidate[tp as usize] {
                    IcfRelocTarget::Candidate(tp, target_off)
                } else {
                    IcfRelocTarget::FixedAtom(target_atom, target_off)
                }
            } else if reloc.is_extern {
                if let Some(obj_idx) = obj_idx_opt {
                    if let Some(sym) = resolved.objects[obj_idx]
                        .symbols
                        .get(reloc.symbol_or_section as usize)
                    {
                        IcfRelocTarget::Global(sym.name.as_str())
                    } else {
                        IcfRelocTarget::RawLocal(obj_idx, reloc.symbol_or_section)
                    }
                } else {
                    IcfRelocTarget::RawLocal(0, reloc.symbol_or_section)
                }
            } else {
                IcfRelocTarget::RawLocal(obj_idx_opt.unwrap_or(0), reloc.symbol_or_section)
            };

            norm.push(IcfReloc {
                offset: reloc.offset,
                r_type: reloc.kind,
                length: reloc.length,
                pcrel: reloc.pcrel,
                target,
            });
        }
        cand_relocs.insert(pos, norm);
    }

    // Assign initial class IDs by exact equality of (bytes, non-candidate reloc metadata) in O(K).
    let mut class_id = vec![u32::MAX; n];
    let mut classes: Vec<Vec<u32>> = Vec::new();

    for bucket in active_buckets {
        if bucket.len() < 2 {
            continue;
        }
        // Hash-partition by exact (bytes, normalized non-candidate relocs) to guarantee O(K) worst-case.
        let mut exact_map: FxHashMap<(&[u8], Vec<(u32, u8, u8, bool, IcfInitKey<'_>)>), Vec<u32>> =
            FxHashMap::default();
        for pos in bucket {
            let bytes = atom_bytes(resolved, &resolved.atoms[text_atoms[pos as usize]]).unwrap();
            let rel_key: Vec<(u32, u8, u8, bool, IcfInitKey<'_>)> = cand_relocs[&pos]
                .iter()
                .map(|r| {
                    let tk = match r.target {
                        IcfRelocTarget::Candidate(_, off) => IcfInitKey::Candidate(off),
                        IcfRelocTarget::FixedAtom(a, off) => IcfInitKey::FixedAtom(a, off),
                        IcfRelocTarget::Global(s) => IcfInitKey::Global(s),
                        IcfRelocTarget::RawLocal(o, s) => IcfInitKey::RawLocal(o, s),
                    };
                    (r.offset, r.r_type, r.length, r.pcrel, tk)
                })
                .collect();
            exact_map.entry((bytes, rel_key)).or_default().push(pos);
        }
        let mut sub_groups: Vec<Vec<u32>> = exact_map.into_values().collect();
        sub_groups.sort_unstable_by_key(|g| g[0]);
        for grp in sub_groups {
            let cid = classes.len() as u32;
            for &pos in &grp {
                class_id[pos as usize] = cid;
            }
            classes.push(grp);
        }
    }

    // Step 3: Hopcroft-style partition refinement until exact fixed point.
    // Guaranteed to terminate in at most `candidate_positions.len()` rounds because
    // `classes.len()` strictly increases on every non-converged round.
    loop {
        let prev_count = classes.len();
        let mut next_classes: Vec<Vec<u32>> = Vec::with_capacity(classes.len());
        let mut next_class_id = class_id.clone();

        for grp in &classes {
            if grp.len() < 2 {
                let cid = next_classes.len() as u32;
                next_class_id[grp[0] as usize] = cid;
                next_classes.push(grp.clone());
                continue;
            }
            // Partition `grp` by the tuple of target equivalence classes on Candidate relocs.
            let mut split_map: FxHashMap<Vec<(u32, u64)>, Vec<u32>> = FxHashMap::default();
            for &pos in grp {
                let sig: Vec<(u32, u64)> = cand_relocs[&pos]
                    .iter()
                    .filter_map(|r| match r.target {
                        IcfRelocTarget::Candidate(tp, off) => Some((class_id[tp as usize], off)),
                        _ => None,
                    })
                    .collect();
                split_map.entry(sig).or_default().push(pos);
            }
            if split_map.len() == 1 {
                let cid = next_classes.len() as u32;
                for &pos in grp {
                    next_class_id[pos as usize] = cid;
                }
                next_classes.push(grp.clone());
            } else {
                // Sort sub-groups deterministically by their minimum element.
                let mut parts: Vec<Vec<u32>> = split_map.into_values().collect();
                parts.sort_unstable_by_key(|p| p[0]);
                for part in parts {
                    let cid = next_classes.len() as u32;
                    for &pos in &part {
                        next_class_id[pos as usize] = cid;
                    }
                    next_classes.push(part);
                }
            }
        }

        classes = next_classes;
        class_id = next_class_id;
        if classes.len() == prev_count {
            break;
        }
    }

    // Step 4: Fold each surviving equivalence class of size >= 2 into its canonical keeper.
    let mut folded_flags = vec![false; n];
    let mut folded_pairs: Vec<(usize, usize)> = Vec::new();

    for mut grp in classes {
        if grp.len() < 2 {
            continue;
        }
        // Choose canonical keeper with highest alignment (tie-break by lowest original pos).
        grp.sort_unstable_by(|&a, &b| {
            let align_a = resolved.atoms[text_atoms[a as usize]].align;
            let align_b = resolved.atoms[text_atoms[b as usize]].align;
            align_b.cmp(&align_a).then_with(|| a.cmp(&b))
        });
        let keeper_pos = grp[0];
        let keeper_atom = text_atoms[keeper_pos as usize];
        for &dup_pos in &grp[1..] {
            folded_flags[dup_pos as usize] = true;
            folded_pairs.push((text_atoms[dup_pos as usize], keeper_atom));
        }
    }

    if folded_pairs.is_empty() {
        return Vec::new();
    }

    let mut kept_atoms = Vec::with_capacity(n - folded_pairs.len());
    for (pos, &atom_idx) in text_atoms.iter().enumerate() {
        if !folded_flags[pos] {
            kept_atoms.push(atom_idx);
        }
    }
    *text_atoms = kept_atoms;
    folded_pairs
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum IcfInitKey<'a> {
    Candidate(u64),
    FixedAtom(usize, u64),
    Global(&'a str),
    RawLocal(usize, u32),
}

// ============================================================================
// Model 4: ExtTSP Call-Graph Clustering for `__TEXT,__text`
// ============================================================================

/// ExtTSP (*Extended Traveling Salesperson Problem*) edge-distance reward function
/// tuned for Apple Silicon 64 B L1i cache lines and 16 KiB iTLB pages:
/// - `d == 0`: `1.0` (exact fall-through / contiguous cache line)
/// - `0 < d <= 1024`: `0.5 * (1 - d / 1024)` (short-range L1i locality)
/// - `1024 < d <= 16384`: `0.1 * (1 - d / 16384)` (same 16 KiB iTLB page)
/// - `d > 16384`: `0.0`
#[inline]
fn exttsp_edge_score(dist: u64) -> f64 {
    if dist == 0 {
        1.0
    } else if dist <= 1024 {
        0.5 * (1.0 - (dist as f64) / 1024.0)
    } else if dist <= 16384 {
        0.1 * (1.0 - (dist as f64) / 16384.0)
    } else {
        0.0
    }
}

/// Reorder `__TEXT,__text` atoms using a greedy `O(|E| log |V|)` ExtTSP clustering
/// heuristic evaluating both `A+B` and `B+A` merge orientations with deterministic
/// tie-breaking by canonical `(min_atom_idx)`.
///
/// Respects `-order_file` (skipped if any `__text` atom has an explicit rank).
pub fn cluster_call_graph(
    text_atoms: &mut Vec<usize>,
    resolved: &ResolvedLink,
    config: &LinkerConfig,
    order_ranks: Option<&[usize]>,
    icf_folded: &[(usize, usize)],
) {
    let n = text_atoms.len();
    if n <= 2 {
        return;
    }
    if let Some(ranks) = order_ranks {
        if text_atoms.iter().any(|&a| ranks[a] != usize::MAX) {
            return;
        }
    }

    let total_atoms = resolved.atoms.len();
    let mut atom_to_node = vec![u32::MAX; total_atoms];
    for (node, &atom_idx) in text_atoms.iter().enumerate() {
        atom_to_node[atom_idx] = node as u32;
    }
    for &(folded_atom, keeper_atom) in icf_folded {
        let kn = atom_to_node[keeper_atom];
        if kn != u32::MAX {
            atom_to_node[folded_atom] = kn;
        }
    }

    // Extract weighted direct call edges `(caller -> callee)` from ARM64_RELOC_BRANCH26.
    let mut raw_edges: Vec<(u32, u32)> = Vec::with_capacity(n);
    let mut in_calls = vec![0u32; n];

    for (u, &atom_idx) in text_atoms.iter().enumerate() {
        let atom = &resolved.atoms[atom_idx];
        if atom.reloc_len == 0 {
            continue;
        }
        let mut pending_addend = 0i64;
        for reloc in resolved.atom_relocs(atom) {
            if reloc.kind == ARM64_RELOC_ADDEND {
                pending_addend = reloc.addend_24bit();
                continue;
            }
            let addend = pending_addend;
            pending_addend = 0;
            if reloc.kind != ARM64_RELOC_BRANCH26 {
                continue;
            }
            if let Some((target_atom, _)) = resolve_reloc_to_atom(resolved, atom, reloc, addend) {
                let v = atom_to_node[target_atom];
                if v != u32::MAX && v != u as u32 {
                    raw_edges.push((u as u32, v));
                    in_calls[v as usize] += 1;
                }
            }
        }
    }

    if raw_edges.is_empty() {
        return;
    }

    raw_edges.sort_unstable();
    let mut edges: Vec<(u32, u32, u32)> = Vec::with_capacity(raw_edges.len());
    let mut idx = 0;
    while idx < raw_edges.len() {
        let (u, v) = raw_edges[idx];
        let mut next_idx = idx + 1;
        while next_idx < raw_edges.len() && raw_edges[next_idx] == (u, v) {
            next_idx += 1;
        }
        edges.push((u, v, (next_idx - idx) as u32));
        idx = next_idx;
    }

    // Build per-node directed adjacency (storing `(neighbor, weight, is_outgoing)`),
    // capped to the top `MAX_ADJ_PER_NODE` heaviest edges per node to prevent O(deg^2)
    // hub blowups on high-degree runtime functions (e.g. `panic`, `alloc`, `fmt`).
    const MAX_ADJ_PER_NODE: usize = 32;
    let mut adj: Vec<Vec<(u32, u32, bool)>> = vec![Vec::new(); n];
    for &(u, v, w) in &edges {
        adj[u as usize].push((v, w, true));
        adj[v as usize].push((u, w, false));
    }
    for list in &mut adj {
        if list.len() > MAX_ADJ_PER_NODE {
            list.sort_unstable_by_key(|&(nb, w, is_out)| (Reverse(w), nb, is_out));
            list.truncate(MAX_ADJ_PER_NODE);
        }
    }

    let node_size: Vec<u64> = text_atoms
        .iter()
        .map(|&a| resolved.atoms[a].size.max(4))
        .collect();

    struct Cluster {
        nodes: Vec<u32>,
        size: u64,
        calls: u64,
        min_atom: usize,
        version: u32,
        alive: bool,
    }

    let mut clusters: Vec<Cluster> = (0..n)
        .map(|i| Cluster {
            nodes: vec![i as u32],
            size: node_size[i],
            calls: in_calls[i] as u64,
            min_atom: text_atoms[i],
            version: 0,
            alive: true,
        })
        .collect();
    let mut node_cluster: Vec<u32> = (0..n as u32).collect();
    let mut node_offset: Vec<u64> = vec![0u64; n];

    const MAX_CLUSTER_BYTES: u64 = ARM64_PAGE_SIZE; // 16 KiB Apple Silicon iTLB page
    const GAIN_SCALE: f64 = 1_000_000.0;
    const TOP_K_NEIGHBORS: usize = 4;

    // Seed max-heap in O(|E|) with all initial single-node candidate pairs.
    // Tuple: `(gain_scaled, Reverse(first_min_atom), Reverse(second_min_atom), first_c, second_c, ver_first, ver_second)`.
    let mut heap: BinaryHeap<(i64, Reverse<usize>, Reverse<usize>, u32, u32, u32, u32)> =
        BinaryHeap::with_capacity(edges.len());

    // Group directed edges by undirected pair `(min(u,v), max(u,v))` in O(|E| log |E|).
    let mut undirected: Vec<(u32, u32, u32, bool)> = Vec::with_capacity(edges.len());
    for &(u, v, w) in &edges {
        if u < v {
            undirected.push((u, v, w, true));
        } else {
            undirected.push((v, u, w, false));
        }
    }
    undirected.sort_unstable_by_key(|&(a, b, _, _)| (a, b));

    let mut ui = 0usize;
    while ui < undirected.len() {
        let (ca, cb, _, _) = undirected[ui];
        let mut w_ab = 0u64;
        let mut w_ba = 0u64;
        while ui < undirected.len() && undirected[ui].0 == ca && undirected[ui].1 == cb {
            if undirected[ui].3 {
                w_ab += undirected[ui].2 as u64;
            } else {
                w_ba += undirected[ui].2 as u64;
            }
            ui += 1;
        }
        let sz_a = clusters[ca as usize].size;
        let sz_b = clusters[cb as usize].size;
        if sz_a.saturating_add(sz_b) > MAX_CLUSTER_BYTES {
            continue;
        }
        // For single-node clusters:
        // - In `ca + cb`: `ca -> cb` has dist 0 (score 1.0); `cb -> ca` has dist `sz_a + sz_b`.
        // - In `cb + ca`: `cb -> ca` has dist 0 (score 1.0); `ca -> cb` has dist `sz_a + sz_b`.
        let rev_score = exttsp_edge_score(sz_a + sz_b);
        let s_ab = (((w_ab as f64) + (w_ba as f64) * rev_score) * GAIN_SCALE) as i64;
        let s_ba = (((w_ba as f64) + (w_ab as f64) * rev_score) * GAIN_SCALE) as i64;
        let (gain, cb_first) = if s_ba > s_ab {
            (s_ba, true)
        } else if s_ab > s_ba {
            (s_ab, false)
        } else {
            (s_ab, clusters[cb as usize].min_atom < clusters[ca as usize].min_atom)
        };
        if gain > 0 {
            let (first, second) = if cb_first { (cb, ca) } else { (ca, cb) };
            heap.push((
                gain,
                Reverse(clusters[first as usize].min_atom),
                Reverse(clusters[second as usize].min_atom),
                first,
                second,
                0,
                0,
            ));
        }
    }

    // Reusable single-pass neighbor-gain accumulator (O(deg(first)), zero hashing).
    let mut gain_ab_ba: Vec<(f64, f64)> = vec![(0.0, 0.0); n];
    let mut seen_epoch: Vec<u32> = vec![0u32; n];
    let mut epoch: u32 = 0;
    let mut dirty_neighbors: Vec<u32> = Vec::with_capacity(64);
    let mut top_candidates: Vec<(i64, Reverse<usize>, Reverse<usize>, u32, u32)> =
        Vec::with_capacity(TOP_K_NEIGHBORS + 1);

    while let Some((_gain, _, _, first, second, ver_f, ver_s)) = heap.pop() {
        if first == second
            || !clusters[first as usize].alive
            || !clusters[second as usize].alive
            || clusters[first as usize].version != ver_f
            || clusters[second as usize].version != ver_s
        {
            continue;
        }
        let combined_size = clusters[first as usize]
            .size
            .saturating_add(clusters[second as usize].size);
        if combined_size > MAX_CLUSTER_BYTES {
            continue;
        }

        // Merge `second` onto the end of `first` (`first + second`).
        let offset_delta = clusters[first as usize].size;
        let second_nodes = std::mem::take(&mut clusters[second as usize].nodes);
        let second_calls = clusters[second as usize].calls;
        let second_min_atom = clusters[second as usize].min_atom;
        clusters[second as usize].alive = false;

        for &nd in &second_nodes {
            node_cluster[nd as usize] = first;
            node_offset[nd as usize] += offset_delta;
        }
        clusters[first as usize].nodes.extend_from_slice(&second_nodes);
        clusters[first as usize].size = combined_size;
        clusters[first as usize].calls += second_calls;
        clusters[first as usize].min_atom = clusters[first as usize].min_atom.min(second_min_atom);
        clusters[first as usize].version += 1;
        let new_ver = clusters[first as usize].version;
        let a_min_atom = clusters[first as usize].min_atom;

        // Single-pass neighbor-gain accumulation over `clusters[first].nodes` edges.
        epoch = epoch.wrapping_add(1);
        if epoch == 0 {
            seen_epoch.fill(0);
            epoch = 1;
        }
        dirty_neighbors.clear();

        for &x in &clusters[first as usize].nodes {
            let x_off = node_offset[x as usize];
            let x_sz = node_size[x as usize];
            for &(y, w, is_out) in &adj[x as usize] {
                let other = node_cluster[y as usize];
                if other == first || !clusters[other as usize].alive {
                    continue;
                }
                let b_size = clusters[other as usize].size;
                if combined_size.saturating_add(b_size) > MAX_CLUSTER_BYTES {
                    continue;
                }
                let y_off = node_offset[y as usize];
                let y_sz = node_size[y as usize];
                let wf = w as f64;

                let (caller_in_a, c_off, c_sz, t_off) = if is_out {
                    (true, x_off, x_sz, y_off)
                } else {
                    (false, y_off, y_sz, x_off)
                };

                // In `first + other`: `first` is `[0..combined_size)`, `other` is `[combined_size..combined_size+b_size)`.
                let dist_ab = if caller_in_a {
                    (combined_size + t_off).abs_diff(c_off + c_sz)
                } else {
                    (combined_size + c_off + c_sz).abs_diff(t_off)
                };
                // In `other + first`: `other` is `[0..b_size)`, `first` is `[b_size..b_size+combined_size)`.
                let dist_ba = if caller_in_a {
                    (b_size + c_off + c_sz).abs_diff(t_off)
                } else {
                    (b_size + t_off).abs_diff(c_off + c_sz)
                };

                let oi = other as usize;
                if seen_epoch[oi] != epoch {
                    seen_epoch[oi] = epoch;
                    gain_ab_ba[oi] = (0.0, 0.0);
                    dirty_neighbors.push(other);
                }
                gain_ab_ba[oi].0 += wf * exttsp_edge_score(dist_ab);
                gain_ab_ba[oi].1 += wf * exttsp_edge_score(dist_ba);
            }
        }

        // Keep only the top-K highest-gain neighbors (deterministic `min_atom` tie-break)
        // to keep the priority queue compact.
        top_candidates.clear();
        for &other in &dirty_neighbors {
            let (g_ab, g_ba) = gain_ab_ba[other as usize];
            let s_ab = (g_ab * GAIN_SCALE) as i64;
            let s_ba = (g_ba * GAIN_SCALE) as i64;
            let b_min_atom = clusters[other as usize].min_atom;
            let (gain, other_first) = if s_ba > s_ab {
                (s_ba, true)
            } else if s_ab > s_ba {
                (s_ab, false)
            } else {
                (s_ab, b_min_atom < a_min_atom)
            };
            if gain <= 0 {
                continue;
            }
            let (f_c, s_c) = if other_first {
                (other, first)
            } else {
                (first, other)
            };
            let cand = (
                gain,
                Reverse(clusters[f_c as usize].min_atom),
                Reverse(clusters[s_c as usize].min_atom),
                f_c,
                s_c,
            );
            if top_candidates.len() < TOP_K_NEIGHBORS {
                top_candidates.push(cand);
                if top_candidates.len() == TOP_K_NEIGHBORS {
                    top_candidates.sort_unstable_by(|a, b| b.cmp(a));
                }
            } else if cand > *top_candidates.last().unwrap() {
                let last_idx = top_candidates.len() - 1;
                top_candidates[last_idx] = cand;
                top_candidates.sort_unstable_by(|a, b| b.cmp(a));
            }
        }

        for (gain, f_min, s_min, f_c, s_c) in top_candidates.drain(..) {
            heap.push((
                gain,
                f_min,
                s_min,
                f_c,
                s_c,
                if f_c == first {
                    new_ver
                } else {
                    clusters[f_c as usize].version
                },
                if s_c == first {
                    new_ver
                } else {
                    clusters[s_c as usize].version
                },
            ));
        }
    }

    // Identify the entry point cluster (placed first for startup iTLB locality).
    let entry_cluster = resolved
        .globals
        .get(&config.entry_symbol)
        .and_then(|sym| match sym {
            GlobalSymbol::Defined { atom_idx, .. } => {
                let node = atom_to_node[*atom_idx];
                if node != u32::MAX {
                    Some(node_cluster[node as usize])
                } else {
                    None
                }
            }
            _ => None,
        });

    let mut roots: Vec<u32> = (0..n as u32)
        .filter(|&i| clusters[i as usize].alive)
        .collect();

    // Order clusters: entry cluster first, then descending call density (calls / bytes),
    // tie-breaking deterministically by canonical `min_atom`.
    roots.sort_unstable_by(|&a, &b| {
        let a_entry = entry_cluster == Some(a);
        let b_entry = entry_cluster == Some(b);
        if a_entry != b_entry {
            return b_entry.cmp(&a_entry);
        }
        let ca = &clusters[a as usize];
        let cb = &clusters[b as usize];
        let lhs = (ca.calls as u128) * (cb.size as u128);
        let rhs = (cb.calls as u128) * (ca.size as u128);
        rhs.cmp(&lhs).then_with(|| ca.min_atom.cmp(&cb.min_atom))
    });

    let mut reordered = Vec::with_capacity(n);
    for root in roots {
        for &nd in &clusters[root as usize].nodes {
            reordered.push(text_atoms[nd as usize]);
        }
    }
    debug_assert_eq!(reordered.len(), n);
    *text_atoms = reordered;
}

// ============================================================================
// Model 6: Alignment-based Bin Packing
// ============================================================================

/// Pack atoms in order-independent data/const/bss sections by descending power-of-2
/// alignment in O(N) time (counting sort over 17 alignment buckets) to minimize
/// inter-atom alignment padding waste.
pub fn pack_bucket_by_alignment(
    bucket_atoms: &mut Vec<usize>,
    segname: &str,
    sectname: &str,
    atoms: &[Atom],
    order_ranks: Option<&[usize]>,
) {
    if bucket_atoms.len() <= 1 {
        return;
    }
    let eligible = matches!(
        (segname, sectname),
        ("__DATA", "__data")
            | ("__DATA", "__bss")
            | ("__DATA", "__common")
            | ("__DATA_CONST", "__const")
            | ("__TEXT", "__const")
    );
    if !eligible {
        return;
    }
    if let Some(ranks) = order_ranks {
        if bucket_atoms.iter().any(|&a| ranks[a] != usize::MAX) {
            return;
        }
    }

    // Fast O(N) check: skip immediately if all atoms share the same alignment.
    let first_align = atoms[bucket_atoms[0]].align.max(1);
    let mut uniform = true;
    for &a in &bucket_atoms[1..] {
        if atoms[a].align.max(1) != first_align {
            uniform = false;
            break;
        }
    }
    if uniform {
        return;
    }

    // Counting sort into 17 power-of-2 buckets (align = 2^0 .. 2^16), descending order.
    // Within each alignment class, preserve relative input order (stable).
    const MAX_POW: usize = 16;
    let mut counts = [0usize; MAX_POW + 1];
    for &a in bucket_atoms.iter() {
        let p = (atoms[a].align.max(1).trailing_zeros() as usize).min(MAX_POW);
        counts[p] += 1;
    }

    let mut offsets = [0usize; MAX_POW + 1];
    let mut cursor = 0usize;
    for p in (0..=MAX_POW).rev() {
        offsets[p] = cursor;
        cursor += counts[p];
    }

    let mut packed = vec![0usize; bucket_atoms.len()];
    for &a in bucket_atoms.iter() {
        let p = (atoms[a].align.max(1).trailing_zeros() as usize).min(MAX_POW);
        packed[offsets[p]] = a;
        offsets[p] += 1;
    }
    *bucket_atoms = packed;
}

/// Helper to check whether two byte slices share a reverse-lexicographic order.
#[allow(dead_code)]
#[inline]
pub(crate) fn reverse_lex_cmp(a: &[u8], b: &[u8]) -> Ordering {
    a.iter().rev().cmp(b.iter().rev())
}
