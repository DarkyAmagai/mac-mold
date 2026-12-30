//! Input loading, archive lazy extraction, global symbol resolution,
//! `MH_SUBSECTIONS_VIA_SYMBOLS` atom splitting, and `-dead_strip` reachability.

use std::borrow::Cow;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::cli::{InputItem, LinkerConfig, OutputKind, UndefinedTreatment};
use crate::error::{LinkerError, Result};
use crate::hash::{FxHashMap, FxHashSet};
use crate::input::{
    load_input_file, load_input_files_parallel_with_threads, resolve_framework_path,
    resolve_library_path, Archive, DylibFile, InputFile, InputSection, ObjectFile, Reloc,
};
use crate::macho::{
    ARM64_RELOC_ADDEND, ARM64_RELOC_SUBTRACTOR, ARM64_RELOC_UNSIGNED, S_INIT_FUNC_OFFSETS,
    S_MOD_INIT_FUNC_POINTERS, S_MOD_TERM_FUNC_POINTERS, S_THREAD_LOCAL_INIT_FUNCTION_POINTERS,
    S_THREAD_LOCAL_VARIABLES, S_ZEROFILL,
};

/// Linker-synthesized magic symbols (e.g. `___dso_handle`, `__mh_execute_header`, `_objc_msgSend$<sel>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkerSymbolKind {
    /// Address of the Mach-O header (`__TEXT.vmaddr`).
    MachHeader,
    /// Start address of a specific output section (`section$start$SEG$SECT`).
    SectionStart(String, String),
    /// End address of a specific output section (`section$end$SEG$SECT`).
    SectionEnd(String, String),
    /// Start address of a specific output segment (`segment$start$SEG`).
    SegmentStart(String),
    /// End address of a specific output segment (`segment$end$SEG`).
    SegmentEnd(String),
    /// Linker-synthesized Objective-C selector stub (`_objc_msgSend$<selector>`).
    ObjcMsgSendStub(String),
}

/// Resolution state of a global symbol in the linker symbol table.
#[derive(Debug, Clone)]
pub enum GlobalSymbol {
    Defined {
        obj_idx: usize,
        sym_idx: usize,
        atom_idx: usize,
        atom_offset: u64,
        weak: bool,
        private_extern: bool,
        is_tlv: bool,
    },
    Common {
        obj_idx: usize,
        sym_idx: usize,
        size: u64,
        align: u64,
        atom_idx: usize,
    },
    Absolute {
        value: u64,
        weak: bool,
        private_extern: bool,
    },
    Dylib {
        dylib_idx: usize,
        weak_def: bool,
        is_tlv: bool,
        /// Original symbol name to bind in the dylib when this entry was created via `-alias`.
        import_name: Option<String>,
    },
    LinkerDefined {
        kind: LinkerSymbolKind,
    },
    /// Unresolved symbol allowed via weak reference, `-U <sym>`, or `-undefined dynamic_lookup`.
    DynamicLookup {
        weak_ref: bool,
    },
    Undefined {
        weak_ref: bool,
        referenced_from: Vec<String>,
    },
}

/// Where an atom's raw bytes come from.
#[derive(Debug, Clone)]
pub enum AtomSource {
    /// Slice `[sect_offset .. sect_offset + size)` of `objects[obj_idx].sections[sect_idx]`.
    ObjectSection {
        obj_idx: usize,
        sect_idx: usize,
        sect_offset: u64,
    },
    /// Synthetic zerofill atom (for `N_UNDF` common symbols).
    Common {
        obj_idx: usize,
        sym_idx: usize,
    },
    /// Raw file contents injected via `-sectcreate <seg> <sect> <file>`.
    RawBytes(Vec<u8>),
}

/// An indivisible unit of code or data (either a whole section or a subsection
/// split by `MH_SUBSECTIONS_VIA_SYMBOLS`).
#[derive(Debug, Clone)]
pub struct Atom {
    pub index: usize,
    pub source: AtomSource,
    pub segname: Cow<'static, str>,
    pub sectname: Cow<'static, str>,
    pub size: u64,
    pub align: u64,
    pub flags: u32,
    pub is_zerofill: bool,
    /// Offset into [`ResolvedLink::atom_relocs`] for this atom's relocations.
    pub reloc_start: u32,
    /// Number of relocations belonging to this atom (with `offset` adjusted relative to atom start).
    pub reloc_len: u32,
    /// True if reachable (or `-dead_strip` is disabled).
    pub live: bool,
    /// True if this atom must never be dead-stripped.
    pub no_dead_strip: bool,
}

/// Complete output of the input-loading and symbol-resolution phase.
pub struct ResolvedLink {
    pub objects: Vec<ObjectFile>,
    pub dylibs: Vec<DylibFile>,
    /// Indices into `dylibs` that are actually referenced (or explicitly requested),
    /// mapped to 1-based Mach-O library ordinals.
    pub used_dylibs: Vec<usize>,
    pub dylib_to_ordinal: FxHashMap<usize, u8>,
    /// Indices into `dylibs` that must be emitted with `LC_REEXPORT_DYLIB`.
    pub reexport_dylib_indices: FxHashSet<usize>,
    pub atoms: Vec<Atom>,
    /// Flat pool of all atom relocations (indexed by `Atom::reloc_start..reloc_start + reloc_len`).
    pub atom_relocs: Vec<Reloc>,
    /// Dense table `section_atoms[obj_idx][sect_idx]` -> sorted list of `(sect_offset, atom_idx)`.
    pub section_atoms: Vec<Vec<Vec<(u64, usize)>>>,
    pub globals: FxHashMap<String, GlobalSymbol>,
    /// Exported symbol names (from `-exported_symbols_list` / `-exported_symbol`, if any).
    pub explicit_exports: Option<FxHashSet<String>>,
    /// Unexported symbol names (from `-unexported_symbols_list` / `-unexported_symbol`).
    pub unexported_symbols: FxHashSet<String>,
    /// True if any symbol resolved via `DynamicLookup` (omits `MH_NOUNDEFS`).
    pub has_dynamic_lookup: bool,
    /// True if any `_objc_msgSend$<sel>` stub was synthesized.
    pub has_objc_stubs: bool,
}

impl ResolvedLink {
    /// Relocations belonging to `atom` (with `offset` relative to the atom start).
    #[inline]
    pub fn atom_relocs(&self, atom: &Atom) -> &[Reloc] {
        let start = atom.reloc_start as usize;
        let end = start + atom.reloc_len as usize;
        &self.atom_relocs[start..end]
    }

    /// Find the `(atom_idx, offset_in_atom)` for a given `(obj_idx, sect_idx, offset_in_section)`.
    #[inline]
    pub fn find_atom_for_section_offset(
        &self,
        obj_idx: usize,
        sect_idx: usize,
        sect_offset: u64,
    ) -> Option<(usize, u64)> {
        let list = self.section_atoms.get(obj_idx)?.get(sect_idx)?;
        if list.is_empty() {
            return None;
        }
        let pos = match list.binary_search_by_key(&sect_offset, |&(off, _)| off) {
            Ok(i) => i,
            Err(0) => 0,
            Err(i) => i - 1,
        };
        let (atom_start, atom_idx) = list[pos];
        Some((atom_idx, sect_offset.saturating_sub(atom_start)))
    }
}

/// Run input loading, archive extraction, symbol resolution, atom splitting, and dead stripping.
pub fn resolve(config: &LinkerConfig) -> Result<ResolvedLink> {
    // 1. Resolve all input paths up front.
    struct PendingInput {
        path: PathBuf,
        force_load: bool,
        weak: bool,
        reexport: bool,
    }

    let weak_lib_set: FxHashSet<&Path> = config.weak_libraries.iter().map(|p| p.as_path()).collect();
    let reexport_lib_set: FxHashSet<&Path> = config
        .reexport_libraries
        .iter()
        .map(|p| p.as_path())
        .collect();
    let reexport_name_set: FxHashSet<&str> = config
        .reexport_lib_names
        .iter()
        .map(|s| s.as_str())
        .collect();
    let reexport_fw_set: FxHashSet<&str> = config
        .reexport_frameworks
        .iter()
        .map(|s| s.as_str())
        .collect();

    let mut pending: Vec<PendingInput> = Vec::with_capacity(config.inputs.len());
    for item in &config.inputs {
        match item {
            InputItem::File(p) => {
                pending.push(PendingInput {
                    path: p.clone(),
                    force_load: false,
                    weak: weak_lib_set.contains(p.as_path()),
                    reexport: reexport_lib_set.contains(p.as_path()),
                });
            }
            InputItem::ForceLoad(p) => {
                pending.push(PendingInput {
                    path: p.clone(),
                    force_load: true,
                    weak: false,
                    reexport: false,
                });
            }
            InputItem::Library { name, weak } => {
                match resolve_library_path(
                    name,
                    &config.library_search_paths,
                    config.syslibroot.as_deref(),
                    config.search_paths_first,
                ) {
                    Ok(p) => pending.push(PendingInput {
                        path: p,
                        force_load: false,
                        weak: *weak,
                        reexport: reexport_name_set.contains(name.as_str()),
                    }),
                    Err(e) => {
                        if !*weak {
                            return Err(e);
                        }
                    }
                }
            }
            InputItem::Framework { name, weak } => {
                match resolve_framework_path(
                    name,
                    &config.framework_search_paths,
                    config.syslibroot.as_deref(),
                ) {
                    Ok(p) => pending.push(PendingInput {
                        path: p,
                        force_load: false,
                        weak: *weak,
                        reexport: reexport_fw_set.contains(name.as_str()),
                    }),
                    Err(e) => {
                        if !*weak {
                            return Err(e);
                        }
                    }
                }
            }
        }
    }

    let t0 = Instant::now();
    // 2. Load all input files in parallel (respecting `config.effective_threads()`).
    let max_threads = config.effective_threads();
    let paths: Vec<PathBuf> = pending.iter().map(|p| p.path.clone()).collect();
    let loaded_files = load_input_files_parallel_with_threads(&paths, max_threads)?;
    let t_load = t0.elapsed().as_secs_f64() * 1000.0;
    let t_stage = Instant::now();

    let mut objects: Vec<ObjectFile> = Vec::new();
    let mut archives: Vec<Archive> = Vec::new();
    let mut extracted_members: Vec<FxHashSet<usize>> = Vec::new();
    let mut dylibs: Vec<DylibFile> = Vec::new();
    let mut dylib_install_names: FxHashSet<String> = FxHashSet::default();
    let mut reexport_dylib_indices: FxHashSet<usize> = FxHashSet::default();
    let mut reexport_cache: FxHashMap<PathBuf, DylibFile> = FxHashMap::default();

    for (file, meta) in loaded_files.into_iter().zip(pending.into_iter()) {
        match file {
            InputFile::Object(obj) => objects.push(obj),
            InputFile::Archive(ar) => {
                if config.all_load || meta.force_load {
                    let all_objs = ar.parse_all_objects_with_threads(max_threads)?;
                    objects.extend(all_objs);
                } else {
                    extracted_members.push(FxHashSet::default());
                    archives.push(ar);
                }
            }
            InputFile::Dylib(mut dylib) => {
                dylib.is_weak_library = meta.weak;
                if dylib_install_names.insert(dylib.install_name.clone()) {
                    expand_reexported_dylibs(&mut dylib, config, &mut reexport_cache);
                    let idx = dylibs.len();
                    if meta.reexport {
                        reexport_dylib_indices.insert(idx);
                    }
                    dylibs.push(dylib);
                } else if meta.reexport {
                    if let Some(pos) = dylibs
                        .iter()
                        .position(|d| d.install_name == dylib.install_name)
                    {
                        reexport_dylib_indices.insert(pos);
                    }
                }
            }
        }
    }

    // 2b. If `-ObjC` is enabled, eagerly extract archive members containing ObjC metadata/classes.
    if config.objc {
        for (ar_idx, ar) in archives.iter().enumerate() {
            for (member_idx, member) in ar.members.iter().enumerate() {
                if member.has_objc(&ar.path) && extracted_members[ar_idx].insert(member_idx) {
                    let obj = ar.parse_member(member_idx)?;
                    objects.push(obj);
                }
            }
        }
    }

    // 3. Parse explicit export/unexport symbol lists if specified.
    let explicit_exports =
        load_symbol_lists(&config.exported_symbols_lists, &config.exported_symbols)?;
    let unexported_symbols =
        load_symbol_lists(&config.unexported_symbols_lists, &config.unexported_symbols)?
            .unwrap_or_default();
    let allowed_undefs: FxHashSet<&str> = config
        .allowed_undefined_symbols
        .iter()
        .map(|s| s.as_str())
        .collect();

    // 4. Initialize atom list, flat relocation pool, dense section-atom map, global symbol table, and undefined worklist.
    let est_symbols: usize = objects.iter().map(|o| o.symbols.len()).sum();
    let est_relocs: usize = objects
        .iter()
        .flat_map(|o| o.sections.iter())
        .map(|s| s.relocs.len())
        .sum();
    let mut atoms: Vec<Atom> = Vec::with_capacity(est_symbols);
    let mut atom_relocs: Vec<Reloc> = Vec::with_capacity(est_relocs);
    let mut section_atoms: Vec<Vec<Vec<(u64, usize)>>> = Vec::with_capacity(objects.len() + 16);
    let mut globals: FxHashMap<String, GlobalSymbol> =
        FxHashMap::with_capacity_and_hasher(est_symbols, Default::default());
    let mut undef_worklist: VecDeque<String> = VecDeque::new();
    let mut seen_linker_opts: FxHashSet<Vec<String>> = FxHashSet::default();

    // Seed initial undefined symbols (entry point for executables, `-u` forced undefs).
    if config.output_kind == OutputKind::Executable {
        globals.insert(
            config.entry_symbol.clone(),
            GlobalSymbol::Undefined {
                weak_ref: false,
                referenced_from: vec!["<entry point>".to_string()],
            },
        );
        undef_worklist.push_back(config.entry_symbol.clone());
    }
    for sym in &config.undefined_symbols_force {
        if !globals.contains_key(sym) {
            globals.insert(
                sym.clone(),
                GlobalSymbol::Undefined {
                    weak_ref: false,
                    referenced_from: vec!["-u".to_string()],
                },
            );
            undef_worklist.push_back(sym.clone());
        }
    }

    // Parallel atom splitting across all initially loaded objects using LPT work-stealing!
    let default_live = !config.dead_strip;
    let initial_obj_count = objects.len();
    let max_threads = config.effective_threads();
    if initial_obj_count >= 4 && max_threads > 1 {
        let per_obj: Vec<(Vec<Atom>, Vec<Reloc>, Vec<Vec<(u64, usize)>>)> = {
            let num_threads = max_threads.min(initial_obj_count);
            // Graham's LPT scheduling: dispatch objects with largest (section bytes + relocs + syms) first.
            let weights: Vec<u64> = objects
                .iter()
                .map(|obj| {
                    let sect_w: u64 = obj
                        .sections
                        .iter()
                        .map(|s| s.size.saturating_add((s.relocs.len() as u64) * 32))
                        .sum();
                    sect_w.saturating_add((obj.symbols.len() as u64) * 16)
                })
                .collect();
            let order = crate::input::lpt_order(&weights);
            let order_ref = &order;
            let objects_ref = &objects;
            let next = std::sync::atomic::AtomicUsize::new(0);

            let split_worker = || {
                let mut local: Vec<(usize, Vec<Atom>, Vec<Reloc>, Vec<Vec<(u64, usize)>>)> =
                    Vec::new();
                loop {
                    let slot = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if slot >= initial_obj_count {
                        break;
                    }
                    let obj_idx = order_ref[slot];
                    let obj = &objects_ref[obj_idx];
                    let obj_est_relocs: usize = obj.sections.iter().map(|s| s.relocs.len()).sum();
                    let mut obj_atoms = Vec::with_capacity(obj.symbols.len());
                    let mut obj_relocs = Vec::with_capacity(obj_est_relocs);
                    let mut obj_sect_atoms = vec![Vec::new(); obj.sections.len()];
                    for (sect_idx, sect) in obj.sections.iter().enumerate() {
                        if should_skip_input_section(sect) {
                            continue;
                        }
                        let created = split_section_into_atoms(
                            obj_idx,
                            obj,
                            sect_idx,
                            sect,
                            &mut obj_atoms,
                            &mut obj_relocs,
                            default_live,
                        );
                        obj_sect_atoms[sect_idx] = created;
                    }
                    local.push((obj_idx, obj_atoms, obj_relocs, obj_sect_atoms));
                }
                local
            };

            let mut worker_results = Vec::with_capacity(num_threads);
            std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(num_threads - 1);
                for _ in 0..(num_threads - 1) {
                    handles.push(scope.spawn(split_worker));
                }
                let main_res = split_worker();
                for h in handles {
                    worker_results.push(h.join().expect("atom split worker panicked"));
                }
                worker_results.push(main_res);
            });

            let mut slots: Vec<Option<(Vec<Atom>, Vec<Reloc>, Vec<Vec<(u64, usize)>>)>> =
                (0..initial_obj_count).map(|_| None).collect();
            for batch in worker_results {
                for (obj_idx, obj_atoms, obj_relocs, obj_sect_atoms) in batch {
                    slots[obj_idx] = Some((obj_atoms, obj_relocs, obj_sect_atoms));
                }
            }
            slots.into_iter().map(|s| s.unwrap()).collect()
        };

        for (mut obj_atoms, obj_relocs, mut obj_sect_atoms) in per_obj {
            let atom_base = atoms.len();
            let reloc_base = atom_relocs.len() as u32;
            for (i, a) in obj_atoms.iter_mut().enumerate() {
                a.index = atom_base + i;
                if a.reloc_len > 0 {
                    a.reloc_start += reloc_base;
                }
            }
            atoms.extend(obj_atoms);
            atom_relocs.extend(obj_relocs);
            for list in &mut obj_sect_atoms {
                for (_, a_idx) in list.iter_mut() {
                    *a_idx += atom_base;
                }
            }
            section_atoms.push(obj_sect_atoms);
        }

        // Sharded parallel symbol resolution across NUM_SHARDS = 16 disjoint shards
        // (zero lock contention, 100% deterministic `(obj_idx, sym_idx)` precedence & error reporting).
        let t_split = t_stage.elapsed().as_secs_f64() * 1000.0;
        let t_reg_start = Instant::now();
        register_initial_objects_sharded(
            initial_obj_count,
            &objects,
            &mut atoms,
            &section_atoms,
            &mut globals,
            &mut undef_worklist,
            &mut seen_linker_opts,
            &mut archives,
            &mut extracted_members,
            &mut dylibs,
            &mut dylib_install_names,
            &mut reexport_cache,
            config,
            max_threads,
        )?;
        if config.perf_stats {
            eprintln!(
                "[mac-mold perf]   resolve-sub: load={:.2}ms split={:.2}ms reg={:.2}ms",
                t_load,
                t_split,
                t_reg_start.elapsed().as_secs_f64() * 1000.0,
            );
        }
    } else {
        for obj_idx in 0..initial_obj_count {
            ingest_object(
                obj_idx,
                &objects[obj_idx],
                &mut atoms,
                &mut atom_relocs,
                &mut section_atoms,
                &mut globals,
                &mut undef_worklist,
                &mut seen_linker_opts,
                &mut archives,
                &mut extracted_members,
                &mut dylibs,
                &mut dylib_install_names,
                &mut reexport_cache,
                config,
            )?;
        }
    }

    // 4b. If `-alias <old> <new>` targets a symbol inside a lazy archive, pull that archive
    //     member now so `<old>` is defined before alias resolution (and its transitive deps
    //     enter `undef_worklist` for step 5).
    if !config.aliases.is_empty() && !archives.is_empty() {
        for (old_name, _) in &config.aliases {
            if matches!(
                globals.get(old_name),
                None | Some(GlobalSymbol::Undefined { .. })
            ) {
                for (ar_idx, ar) in archives.iter().enumerate() {
                    if let Some((member_idx, _)) = ar.find_member_for_symbol(old_name) {
                        if extracted_members[ar_idx].insert(member_idx) {
                            let obj = ar.parse_member(member_idx)?;
                            let obj_idx = objects.len();
                            objects.push(obj);
                            ingest_object(
                                obj_idx,
                                &objects[obj_idx],
                                &mut atoms,
                                &mut atom_relocs,
                                &mut section_atoms,
                                &mut globals,
                                &mut undef_worklist,
                                &mut seen_linker_opts,
                                &mut archives,
                                &mut extracted_members,
                                &mut dylibs,
                                &mut dylib_install_names,
                                &mut reexport_cache,
                                config,
                            )?;
                        }
                        break;
                    }
                }
            }
        }
    }

    // 5. Worklist-driven lazy archive extraction loop (O(total undefs)).
    while let Some(name) = undef_worklist.pop_front() {
        if !matches!(
            globals.get(&name),
            Some(GlobalSymbol::Undefined { weak_ref: false, .. })
        ) {
            continue;
        }

        for (ar_idx, ar) in archives.iter().enumerate() {
            if let Some((member_idx, _)) = ar.find_member_for_symbol(&name) {
                if extracted_members[ar_idx].insert(member_idx) {
                    let obj = ar.parse_member(member_idx)?;
                    let obj_idx = objects.len();
                    objects.push(obj);
                    ingest_object(
                        obj_idx,
                        &objects[obj_idx],
                        &mut atoms,
                        &mut atom_relocs,
                        &mut section_atoms,
                        &mut globals,
                        &mut undef_worklist,
                        &mut seen_linker_opts,
                        &mut archives,
                        &mut extracted_members,
                        &mut dylibs,
                        &mut dylib_install_names,
                        &mut reexport_cache,
                        config,
                    )?;
                }
                break;
            }
        }
    }

    // 5a. Materialize synthetic zerofill atoms for winning Common symbols BEFORE `-alias`
    //     so aliasing a common symbol shares the exact same atom (same runtime address).
    let common_names: Vec<String> = globals
        .iter()
        .filter_map(|(name, sym)| match sym {
            GlobalSymbol::Common { .. } => Some(name.clone()),
            _ => None,
        })
        .collect();
    for name in common_names {
        if let Some(GlobalSymbol::Common {
            obj_idx,
            sym_idx,
            size,
            align,
            atom_idx,
        }) = globals.get_mut(&name)
        {
            let idx = atoms.len();
            *atom_idx = idx;
            atoms.push(Atom {
                index: idx,
                source: AtomSource::Common {
                    obj_idx: *obj_idx,
                    sym_idx: *sym_idx,
                },
                segname: Cow::Borrowed("__DATA"),
                sectname: Cow::Borrowed("__common"),
                size: *size,
                align: *align,
                flags: S_ZEROFILL,
                is_zerofill: true,
                reloc_start: 0,
                reloc_len: 0,
                live: !config.dead_strip,
                no_dead_strip: false,
            });
        }
    }

    // 5b. Apply `-alias <old> <new>` / `-alias_list` via fixed-point loop BEFORE checking
    //     undefined symbols so forward/reverse alias chains, common symbols, linker-defined
    //     symbols, and dylib imports all resolve cleanly.
    let mut has_objc_stubs = false;
    if !config.aliases.is_empty() {
        let mut applied = vec![false; config.aliases.len()];
        loop {
            let mut progress = false;
            for (idx, (old_name, new_name)) in config.aliases.iter().enumerate() {
                if applied[idx] {
                    continue;
                }
                let resolved_target = match globals.get(old_name).cloned() {
                    Some(existing) if !matches!(existing, GlobalSymbol::Undefined { .. }) => {
                        Some(existing)
                    }
                    _ => {
                        if let Some(kind) = match_linker_symbol(old_name, config.output_kind) {
                            if matches!(kind, LinkerSymbolKind::ObjcMsgSendStub(_)) {
                                has_objc_stubs = true;
                            }
                            Some(GlobalSymbol::LinkerDefined { kind })
                        } else if let Some((dylib_idx, weak_def, is_tlv)) =
                            find_symbol_in_dylibs(&dylibs, old_name)
                        {
                            Some(GlobalSymbol::Dylib {
                                dylib_idx,
                                weak_def,
                                is_tlv,
                                import_name: Some(old_name.clone()),
                            })
                        } else {
                            None
                        }
                    }
                };
                if let Some(existing) = resolved_target {
                    let aliased = match existing {
                        GlobalSymbol::Defined {
                            obj_idx,
                            sym_idx,
                            atom_idx,
                            atom_offset,
                            weak,
                            is_tlv,
                            ..
                        } => {
                            atoms[atom_idx].no_dead_strip = true;
                            GlobalSymbol::Defined {
                                obj_idx,
                                sym_idx,
                                atom_idx,
                                atom_offset,
                                weak,
                                private_extern: false,
                                is_tlv,
                            }
                        }
                        GlobalSymbol::Common {
                            obj_idx,
                            sym_idx,
                            atom_idx,
                            ..
                        } => {
                            atoms[atom_idx].no_dead_strip = true;
                            GlobalSymbol::Defined {
                                obj_idx,
                                sym_idx,
                                atom_idx,
                                atom_offset: 0,
                                weak: false,
                                private_extern: false,
                                is_tlv: false,
                            }
                        }
                        GlobalSymbol::Dylib {
                            dylib_idx,
                            weak_def,
                            is_tlv,
                            import_name,
                        } => GlobalSymbol::Dylib {
                            dylib_idx,
                            weak_def,
                            is_tlv,
                            import_name: import_name.or_else(|| Some(old_name.clone())),
                        },
                        other => other,
                    };
                    globals.insert(new_name.clone(), aliased);
                    applied[idx] = true;
                    progress = true;
                }
            }
            if !progress {
                break;
            }
        }
    }

    // 6. Resolve remaining undefined symbols against linker-defined symbols and dylibs.
    let mut unresolved_errors: Vec<(String, Vec<String>)> = Vec::new();
    let mut has_dynamic_lookup = false;
    let undef_names: Vec<String> = globals
        .iter()
        .filter_map(|(name, sym)| match sym {
            GlobalSymbol::Undefined { .. } => Some(name.clone()),
            _ => None,
        })
        .collect();

    for name in undef_names {
        let (weak_ref, referenced_from) = match globals.get(&name) {
            Some(GlobalSymbol::Undefined {
                weak_ref,
                referenced_from,
            }) => (*weak_ref, referenced_from.clone()),
            _ => continue,
        };

        // 6a. Check linker-synthesized symbols (including `_objc_msgSend$<selector>`).
        if let Some(kind) = match_linker_symbol(&name, config.output_kind) {
            if matches!(kind, LinkerSymbolKind::ObjcMsgSendStub(_)) {
                has_objc_stubs = true;
            }
            globals.insert(name, GlobalSymbol::LinkerDefined { kind });
            continue;
        }

        // 6b. Check dylibs in order.
        if let Some((dylib_idx, weak_def, is_tlv)) = find_symbol_in_dylibs(&dylibs, &name) {
            globals.insert(
                name,
                GlobalSymbol::Dylib {
                    dylib_idx,
                    weak_def: weak_def || weak_ref,
                    is_tlv,
                    import_name: None,
                },
            );
            continue;
        }

        // 6c. Still undefined: handle weak refs, `-U <sym>`, and `-undefined` treatment.
        if weak_ref || allowed_undefs.contains(name.as_str()) {
            has_dynamic_lookup = true;
            globals.insert(name, GlobalSymbol::DynamicLookup { weak_ref: true });
        } else {
            match config.undefined_treatment {
                UndefinedTreatment::DynamicLookup | UndefinedTreatment::Suppress => {
                    has_dynamic_lookup = true;
                    globals.insert(name, GlobalSymbol::DynamicLookup { weak_ref: false });
                }
                UndefinedTreatment::Warning => {
                    eprintln!("warning: undefined symbol: {}", name);
                    has_dynamic_lookup = true;
                    globals.insert(name, GlobalSymbol::DynamicLookup { weak_ref: true });
                }
                UndefinedTreatment::Error => {
                    unresolved_errors.push((name, referenced_from));
                }
            }
        }
    }

    // If any `_objc_msgSend$<sel>` stub was synthesized, ensure `_objc_msgSend` is resolved.
    if has_objc_stubs && !globals.contains_key("_objc_msgSend") {
        if let Some((dylib_idx, weak_def, is_tlv)) = find_symbol_in_dylibs(&dylibs, "_objc_msgSend")
        {
            globals.insert(
                "_objc_msgSend".to_string(),
                GlobalSymbol::Dylib {
                    dylib_idx,
                    weak_def,
                    is_tlv,
                    import_name: None,
                },
            );
        } else {
            unresolved_errors.push((
                "_objc_msgSend".to_string(),
                vec!["<objc_stubs>".to_string()],
            ));
        }
    }

    if !unresolved_errors.is_empty() {
        unresolved_errors.sort_by(|a, b| a.0.cmp(&b.0));
        return Err(LinkerError::UndefinedSymbols(unresolved_errors));
    }

    // 7. Create `-sectcreate` raw atoms.
    for (seg, sect, file_path) in &config.sectcreate {
        let bytes = std::fs::read(file_path).map_err(|e| LinkerError::io(file_path, e))?;
        let idx = atoms.len();
        let len = bytes.len() as u64;
        atoms.push(Atom {
            index: idx,
            source: AtomSource::RawBytes(bytes),
            segname: intern_macho_name(seg),
            sectname: intern_macho_name(sect),
            size: len,
            align: 1,
            flags: crate::macho::S_REGULAR,
            is_zerofill: false,
            reloc_start: 0,
            reloc_len: 0,
            live: true,
            no_dead_strip: true,
        });
    }

    // 8. Dead-stripping (`-dead_strip`) reachability pass.
    if config.dead_strip {
        run_dead_strip(
            config,
            &objects,
            &mut atoms,
            &atom_relocs,
            &section_atoms,
            &globals,
            explicit_exports.as_ref(),
        );
    } else {
        for atom in &mut atoms {
            atom.live = true;
        }
    }

    // 9. Determine which dylibs are actually referenced by live atoms, unwind personalities, or ObjC stubs.
    //    Seed unconditionally-kept dylibs FIRST so single-dylib links (e.g. `-lSystem`) skip scanning all atoms!
    let mut referenced_dylibs: FxHashSet<usize> = FxHashSet::default();
    for &idx in &reexport_dylib_indices {
        referenced_dylibs.insert(idx);
    }
    for (idx, d) in dylibs.iter().enumerate() {
        if d.install_name.contains("libSystem") {
            referenced_dylibs.insert(idx);
        }
    }
    if has_objc_stubs {
        if let Some(GlobalSymbol::Dylib { dylib_idx, .. }) = globals.get("_objc_msgSend") {
            referenced_dylibs.insert(*dylib_idx);
        }
    }

    if referenced_dylibs.len() < dylibs.len() {
        'atom_scan: for atom in &atoms {
            if !atom.live || atom.reloc_len == 0 {
                continue;
            }
            let AtomSource::ObjectSection { obj_idx, .. } = atom.source else {
                continue;
            };
            let obj = &objects[obj_idx];
            let r_start = atom.reloc_start as usize;
            let r_end = r_start + atom.reloc_len as usize;
            for reloc in &atom_relocs[r_start..r_end] {
                if reloc.kind == ARM64_RELOC_ADDEND || !reloc.is_extern {
                    continue;
                }
                if let Some(sym) = obj.symbols.get(reloc.symbol_or_section as usize) {
                    if sym.is_external() {
                        if let Some(GlobalSymbol::Dylib { dylib_idx, .. }) = globals.get(&sym.name)
                        {
                            referenced_dylibs.insert(*dylib_idx);
                            if referenced_dylibs.len() == dylibs.len() {
                                break 'atom_scan;
                            }
                        }
                    }
                }
            }
        }
    }

    // Also include dylibs referenced by `__LD,__compact_unwind` personality pointers.
    if referenced_dylibs.len() < dylibs.len() {
        'unwind_scan: for obj in &objects {
            for sect in &obj.sections {
                if sect.segname == "__LD" && sect.sectname == "__compact_unwind" {
                    for reloc in &sect.relocs {
                        if reloc.is_extern && (reloc.offset % 32) == 16 {
                            if let Some(sym) = obj.symbols.get(reloc.symbol_or_section as usize) {
                                if sym.is_external() {
                                    if let Some(GlobalSymbol::Dylib { dylib_idx, .. }) =
                                        globals.get(&sym.name)
                                    {
                                        referenced_dylibs.insert(*dylib_idx);
                                        if referenced_dylibs.len() == dylibs.len() {
                                            break 'unwind_scan;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let mut used_dylibs: Vec<usize> = (0..dylibs.len())
        .filter(|i| referenced_dylibs.contains(i))
        .collect();
    if used_dylibs.is_empty() && !dylibs.is_empty() {
        used_dylibs = (0..dylibs.len()).collect();
    }

    let mut dylib_to_ordinal: FxHashMap<usize, u8> = FxHashMap::default();
    for (pos, &d_idx) in used_dylibs.iter().enumerate() {
        dylib_to_ordinal.insert(d_idx, (pos + 1) as u8);
    }

    Ok(ResolvedLink {
        objects,
        dylibs,
        used_dylibs,
        dylib_to_ordinal,
        reexport_dylib_indices,
        atoms,
        atom_relocs,
        section_atoms,
        globals,
        explicit_exports,
        unexported_symbols,
        has_dynamic_lookup,
        has_objc_stubs,
    })
}

fn find_symbol_in_dylibs(dylibs: &[DylibFile], name: &str) -> Option<(usize, bool, bool)> {
    let mut found: Option<(usize, bool, bool)> = None;
    for (d_idx, dylib) in dylibs.iter().enumerate() {
        if dylib.has_symbol(name) {
            let is_weak = dylib.is_weak_symbol(name) || dylib.is_weak_library;
            let is_tlv = dylib.is_tlv_symbol(name);
            found = Some((d_idx, is_weak, is_tlv));
            if !is_weak {
                break;
            }
        }
    }
    found
}

/// Recursively load re-exported libraries (`LC_REEXPORT_DYLIB` / `reexported-libraries`)
/// and merge their symbols into `parent` so two-level namespace binding through `parent` works.
fn expand_reexported_dylibs(
    parent: &mut DylibFile,
    config: &LinkerConfig,
    cache: &mut FxHashMap<PathBuf, DylibFile>,
) {
    if parent.reexported_dylibs.is_empty() {
        return;
    }
    // `libSystem.B.tbd` already inlines all `/usr/lib/system/lib*.dylib` sub-documents.
    if parent.install_name.contains("libSystem") {
        return;
    }

    let mut visited: FxHashSet<String> = FxHashSet::default();
    visited.insert(parent.install_name.clone());
    let mut queue: VecDeque<(String, PathBuf)> = parent
        .reexported_dylibs
        .iter()
        .cloned()
        .map(|name| (name, parent.path.clone()))
        .collect();

    while let Some((reexp_name, from_path)) = queue.pop_front() {
        if !visited.insert(reexp_name.clone()) {
            continue;
        }
        if reexp_name.starts_with("/usr/lib/system/") {
            continue;
        }
        let Some(path) = resolve_reexported_dylib_path(&reexp_name, &from_path, config) else {
            continue;
        };

        let sub = if let Some(cached) = cache.get(&path) {
            cached.clone()
        } else {
            match load_input_file(&path) {
                Ok(InputFile::Dylib(d)) => {
                    cache.insert(path.clone(), d.clone());
                    d
                }
                _ => continue,
            }
        };

        parent.merge_from(&sub);
        for next in sub.reexported_dylibs {
            if !visited.contains(&next) {
                queue.push_back((next, path.clone()));
            }
        }
    }
}

fn resolve_reexported_dylib_path(
    install_name: &str,
    parent_path: &Path,
    config: &LinkerConfig,
) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();

    let push_variants = |base: PathBuf, out: &mut Vec<PathBuf>| {
        let mut with_tbd = base.as_os_str().to_os_string();
        with_tbd.push(".tbd");
        out.push(PathBuf::from(with_tbd));

        if base.extension().and_then(|e| e.to_str()) == Some("dylib") {
            out.push(base.with_extension("tbd"));
        }

        out.push(base);
    };

    // Handle `@rpath/...`, `@loader_path/...`, `@executable_path/...` relative to parent dylib dir & `-L` paths.
    if let Some(rel) = install_name
        .strip_prefix("@rpath/")
        .or_else(|| install_name.strip_prefix("@loader_path/"))
        .or_else(|| install_name.strip_prefix("@executable_path/"))
    {
        if let Some(parent_dir) = parent_path.parent() {
            push_variants(parent_dir.join(rel), &mut candidates);
        }
        for dir in &config.library_search_paths {
            push_variants(dir.join(rel), &mut candidates);
        }
        if let Some(fname) = Path::new(rel).file_name() {
            if let Some(parent_dir) = parent_path.parent() {
                push_variants(parent_dir.join(fname), &mut candidates);
            }
            for dir in &config.library_search_paths {
                push_variants(dir.join(fname), &mut candidates);
            }
        }
    } else {
        let rel = install_name.strip_prefix('/').unwrap_or(install_name);
        if let Some(ref sdk) = config.syslibroot {
            push_variants(sdk.join(rel), &mut candidates);
            if let Some(idx) = rel.find("/Versions/") {
                if let Some(file_name) = Path::new(rel).file_name() {
                    let fw_root = sdk.join(&rel[..idx]).join(file_name);
                    push_variants(fw_root, &mut candidates);
                }
            }
        }
        push_variants(PathBuf::from(install_name), &mut candidates);
        // Also probe parent dylib directory and `-L` search paths by basename.
        if let Some(fname) = Path::new(install_name).file_name() {
            if let Some(parent_dir) = parent_path.parent() {
                push_variants(parent_dir.join(fname), &mut candidates);
            }
            for dir in &config.library_search_paths {
                push_variants(dir.join(fname), &mut candidates);
            }
        }
    }

    candidates.into_iter().find(|p| p.is_file())
}

#[allow(clippy::too_many_arguments)]
fn ingest_object(
    obj_idx: usize,
    obj: &ObjectFile,
    atoms: &mut Vec<Atom>,
    atom_relocs: &mut Vec<Reloc>,
    section_atoms: &mut Vec<Vec<Vec<(u64, usize)>>>,
    globals: &mut FxHashMap<String, GlobalSymbol>,
    undef_worklist: &mut VecDeque<String>,
    seen_linker_opts: &mut FxHashSet<Vec<String>>,
    archives: &mut Vec<Archive>,
    extracted_members: &mut Vec<FxHashSet<usize>>,
    dylibs: &mut Vec<DylibFile>,
    dylib_install_names: &mut FxHashSet<String>,
    reexport_cache: &mut FxHashMap<PathBuf, DylibFile>,
    config: &LinkerConfig,
) -> Result<()> {
    // 1. Split each non-debug, non-compact_unwind section into atoms.
    let mut obj_sect_atoms = vec![Vec::new(); obj.sections.len()];
    for (sect_idx, sect) in obj.sections.iter().enumerate() {
        if should_skip_input_section(sect) {
            continue;
        }
        let created = split_section_into_atoms(
            obj_idx,
            obj,
            sect_idx,
            sect,
            atoms,
            atom_relocs,
            !config.dead_strip,
        );
        obj_sect_atoms[sect_idx] = created;
    }
    debug_assert_eq!(section_atoms.len(), obj_idx);
    section_atoms.push(obj_sect_atoms);

    register_object_symbols_and_options(
        obj_idx,
        obj,
        atoms,
        section_atoms,
        globals,
        undef_worklist,
        seen_linker_opts,
        archives,
        extracted_members,
        dylibs,
        dylib_install_names,
        reexport_cache,
        config,
    )
}

const SYMBOL_SHARD_COUNT: usize = 16;

#[inline]
fn symbol_shard(name: &str) -> usize {
    let mut h = crate::hash::FxHasher::default();
    std::hash::Hasher::write(&mut h, name.as_bytes());
    (std::hash::Hasher::finish(&h) as usize) & (SYMBOL_SHARD_COUNT - 1)
}

/// Sharded parallel symbol resolution for initially loaded objects (`objects[0..initial_obj_count]`).
///
/// Partitions external symbols across 16 disjoint shards by `fx_hash(name) & 15` in exact
/// `(obj_idx, sym_idx)` order, resolves each shard independently in parallel with zero lock
/// contention, and deterministically merges the resulting shard maps, `no_dead_strip` flags,
/// `undef_worklist` entries, and earliest duplicate-symbol error (matching `--threads 1` exactly).
#[allow(clippy::too_many_arguments)]
fn register_initial_objects_sharded(
    initial_obj_count: usize,
    objects: &[ObjectFile],
    atoms: &mut [Atom],
    section_atoms: &[Vec<Vec<(u64, usize)>>],
    globals: &mut FxHashMap<String, GlobalSymbol>,
    undef_worklist: &mut VecDeque<String>,
    seen_linker_opts: &mut FxHashSet<Vec<String>>,
    archives: &mut Vec<Archive>,
    extracted_members: &mut Vec<FxHashSet<usize>>,
    dylibs: &mut Vec<DylibFile>,
    dylib_install_names: &mut FxHashSet<String>,
    reexport_cache: &mut FxHashMap<PathBuf, DylibFile>,
    config: &LinkerConfig,
    max_threads: usize,
) -> Result<()> {
    let total_syms: usize = objects[..initial_obj_count]
        .iter()
        .map(|o| o.symbols.len())
        .sum();
    let per_shard_cap = (total_syms / SYMBOL_SHARD_COUNT).max(16);

    let mut shard_entries: Vec<Vec<(u32, u32)>> = (0..SYMBOL_SHARD_COUNT)
        .map(|_| Vec::with_capacity(per_shard_cap))
        .collect();

    // 1. Partition external symbols into 16 shards in exact `(obj_idx, sym_idx)` order,
    //    and mark local `N_NO_DEAD_STRIP` atoms (`#[used]` statics).
    for (obj_idx, obj) in objects[..initial_obj_count].iter().enumerate() {
        let obj_sect_atoms = &section_atoms[obj_idx];
        for (sym_pos, sym) in obj.symbols.iter().enumerate() {
            if sym.is_stab() {
                continue;
            }
            if !sym.is_external() {
                if sym.is_defined() && sym.is_no_dead_strip() {
                    if let Some(sect_idx) = sym.section_index() {
                        if let Some(atom_list) = obj_sect_atoms.get(sect_idx) {
                            if !atom_list.is_empty() {
                                let (atom_idx, _) =
                                    find_in_atom_list(atom_list, sym.section_offset);
                                atoms[atom_idx].no_dead_strip = true;
                            }
                        }
                    }
                }
                continue;
            }
            if sym.name.is_empty() {
                continue;
            }
            let shard = symbol_shard(&sym.name);
            shard_entries[shard].push((obj_idx as u32, sym_pos as u32));
        }
    }

    // 2. Move any pre-seeded globals (entry symbol, `-u` symbols) into their owning shards.
    let mut shard_globals: Vec<FxHashMap<String, GlobalSymbol>> = (0..SYMBOL_SHARD_COUNT)
        .map(|s| {
            FxHashMap::with_capacity_and_hasher(
                shard_entries[s].len().max(16),
                Default::default(),
            )
        })
        .collect();
    for (k, v) in globals.drain() {
        let s = symbol_shard(&k);
        shard_globals[s].insert(k, v);
    }

    // 3. Resolve all 16 shards in parallel across `num_workers` threads (work-stealing by shard).
    struct ShardOutput {
        no_dead_strip_atoms: Vec<usize>,
        new_undefs: Vec<(u32, u32, String)>,
        error: Option<(u32, u32, LinkerError)>,
    }

    let num_workers = max_threads.min(SYMBOL_SHARD_COUNT);
    let entries_ref = &shard_entries;
    let objects_ref = &objects[..initial_obj_count];

    // Assign shards round-robin across workers (`shard_id % num_workers`) for zero-lock, 100% safe parallelism.
    let mut worker_buckets: Vec<Vec<(usize, FxHashMap<String, GlobalSymbol>)>> =
        (0..num_workers).map(|_| Vec::new()).collect();
    for (s, map) in shard_globals.into_iter().enumerate() {
        worker_buckets[s % num_workers].push((s, map));
    }

    let mut worker_outputs: Vec<Vec<(usize, FxHashMap<String, GlobalSymbol>, ShardOutput)>> =
        Vec::with_capacity(num_workers);

    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_workers);
        for bucket in worker_buckets {
            handles.push(scope.spawn(move || {
                let mut done = Vec::with_capacity(bucket.len());
                let mut obj_name_cache: FxHashMap<u32, String> = FxHashMap::default();
                for (shard_id, mut map) in bucket {
                    let mut no_dead_strip_atoms = Vec::new();
                    let mut new_undefs = Vec::new();
                    let mut error: Option<(u32, u32, LinkerError)> = None;

                    for &(obj_u32, sym_pos_u32) in &entries_ref[shard_id] {
                        let obj_idx = obj_u32 as usize;
                        let obj = &objects_ref[obj_idx];
                        let sym = &obj.symbols[sym_pos_u32 as usize];
                        let obj_sect_atoms = &section_atoms[obj_idx];

                        if sym.is_defined() {
                            let Some(sect_idx) = sym.section_index() else {
                                continue;
                            };
                            let sect = &obj.sections[sect_idx];
                            if should_skip_input_section(sect) {
                                continue;
                            }
                            let Some(atom_list) = obj_sect_atoms.get(sect_idx) else {
                                continue;
                            };
                            if atom_list.is_empty() {
                                continue;
                            }
                            let (atom_idx, atom_offset) =
                                find_in_atom_list(atom_list, sym.section_offset);
                            if sym.is_no_dead_strip() {
                                no_dead_strip_atoms.push(atom_idx);
                            }
                            let is_tlv = sect.section_type() == S_THREAD_LOCAL_VARIABLES;
                            let new_sym = GlobalSymbol::Defined {
                                obj_idx,
                                sym_idx: sym.index,
                                atom_idx,
                                atom_offset,
                                weak: sym.is_weak_def(),
                                private_extern: sym.is_private_external(),
                                is_tlv,
                            };

                            if let Some(existing) = map.get_mut(&sym.name) {
                                match existing {
                                    GlobalSymbol::Undefined { .. }
                                    | GlobalSymbol::Common { .. }
                                    | GlobalSymbol::Dylib { .. }
                                    | GlobalSymbol::LinkerDefined { .. }
                                    | GlobalSymbol::DynamicLookup { .. } => {
                                        *existing = new_sym;
                                    }
                                    GlobalSymbol::Defined {
                                        weak: existing_weak,
                                        obj_idx: existing_obj,
                                        ..
                                    } => {
                                        if !*existing_weak && !sym.is_weak_def() {
                                            if *existing_obj != obj_idx {
                                                let second_name = obj_name_cache
                                                    .entry(obj_u32)
                                                    .or_insert_with(|| obj.display_name())
                                                    .clone();
                                                error = Some((
                                                    obj_u32,
                                                    sym_pos_u32,
                                                    LinkerError::DuplicateSymbol {
                                                        name: sym.name.clone(),
                                                        first: format!("object #{}", existing_obj),
                                                        second: second_name,
                                                    },
                                                ));
                                                break;
                                            }
                                        } else if *existing_weak && !sym.is_weak_def() {
                                            *existing = new_sym;
                                        }
                                    }
                                    GlobalSymbol::Absolute {
                                        weak: existing_weak,
                                        ..
                                    } => {
                                        if *existing_weak && !sym.is_weak_def() {
                                            *existing = new_sym;
                                        }
                                    }
                                }
                            } else {
                                map.insert(sym.name.clone(), new_sym);
                            }
                        } else if sym.is_common() {
                            let size = sym.n_value;
                            let align = sym.common_alignment();
                            match map.get_mut(&sym.name) {
                                None | Some(GlobalSymbol::Undefined { .. }) => {
                                    map.insert(
                                        sym.name.clone(),
                                        GlobalSymbol::Common {
                                            obj_idx,
                                            sym_idx: sym.index,
                                            size,
                                            align,
                                            atom_idx: usize::MAX,
                                        },
                                    );
                                }
                                Some(GlobalSymbol::Common {
                                    size: cur_size,
                                    align: cur_align,
                                    ..
                                }) => {
                                    *cur_size = (*cur_size).max(size);
                                    *cur_align = (*cur_align).max(align);
                                }
                                _ => {}
                            }
                        } else if sym.is_abs() {
                            let new_abs = GlobalSymbol::Absolute {
                                value: sym.n_value,
                                weak: sym.is_weak_def(),
                                private_extern: sym.is_private_external(),
                            };
                            match map.get(&sym.name) {
                                None | Some(GlobalSymbol::Undefined { .. }) => {
                                    map.insert(sym.name.clone(), new_abs);
                                }
                                _ => {}
                            }
                        } else if sym.is_undefined() {
                            let is_weak = sym.is_weak_ref();
                            match map.get_mut(&sym.name) {
                                None => {
                                    let ref_name = obj_name_cache
                                        .entry(obj_u32)
                                        .or_insert_with(|| obj.display_name())
                                        .clone();
                                    map.insert(
                                        sym.name.clone(),
                                        GlobalSymbol::Undefined {
                                            weak_ref: is_weak,
                                            referenced_from: vec![ref_name],
                                        },
                                    );
                                    if !is_weak {
                                        new_undefs.push((obj_u32, sym_pos_u32, sym.name.clone()));
                                    }
                                }
                                Some(GlobalSymbol::Undefined {
                                    weak_ref,
                                    referenced_from,
                                }) => {
                                    let was_weak = *weak_ref;
                                    *weak_ref = *weak_ref && is_weak;
                                    if was_weak && !*weak_ref {
                                        new_undefs.push((obj_u32, sym_pos_u32, sym.name.clone()));
                                    }
                                    if referenced_from.len() < 4 {
                                        let ref_name = obj_name_cache
                                            .entry(obj_u32)
                                            .or_insert_with(|| obj.display_name())
                                            .clone();
                                        if !referenced_from.contains(&ref_name) {
                                            referenced_from.push(ref_name);
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    }

                    done.push((
                        shard_id,
                        map,
                        ShardOutput {
                            no_dead_strip_atoms,
                            new_undefs,
                            error,
                        },
                    ));
                }
                done
            }));
        }
        for h in handles {
            worker_outputs.push(h.join().expect("symbol shard worker panicked"));
        }
    });

    // 4. Deterministically check for the earliest `(obj_idx, sym_pos)` duplicate-symbol error.
    let mut earliest_err: Option<(u32, u32, LinkerError)> = None;
    let mut total_globals = 0usize;
    let mut all_undefs: Vec<(u32, u32, String)> = Vec::new();

    for batch in &mut worker_outputs {
        for (_, map, out) in batch.iter_mut() {
            if let Some((o, s, err)) = out.error.take() {
                match &earliest_err {
                    Some((eo, es, _)) if (*eo, *es) <= (o, s) => {}
                    _ => earliest_err = Some((o, s, err)),
                }
            }
            total_globals += map.len();
        }
    }
    if let Some((_, _, err)) = earliest_err {
        return Err(err);
    }

    // 5. Merge disjoint shard maps, `no_dead_strip` flags, and deterministically ordered `undef_worklist`.
    globals.reserve(total_globals);
    for batch in worker_outputs {
        for (_, map, out) in batch {
            for atom_idx in out.no_dead_strip_atoms {
                atoms[atom_idx].no_dead_strip = true;
            }
            all_undefs.extend(out.new_undefs);
            globals.extend(map);
        }
    }
    all_undefs.sort_unstable_by_key(|&(o, s, _)| (o, s));
    for (_, _, name) in all_undefs {
        undef_worklist.push_back(name);
    }

    // 6. Process `LC_LINKER_OPTION` auto-linking in deterministic `0..initial_obj_count` order.
    for obj in &objects[..initial_obj_count] {
        for opts in &obj.linker_options {
            if !seen_linker_opts.insert(opts.clone()) {
                continue;
            }
            process_linker_option(
                opts,
                config,
                archives,
                extracted_members,
                dylibs,
                dylib_install_names,
                reexport_cache,
            );
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn register_object_symbols_and_options(
    obj_idx: usize,
    obj: &ObjectFile,
    atoms: &mut [Atom],
    section_atoms: &[Vec<Vec<(u64, usize)>>],
    globals: &mut FxHashMap<String, GlobalSymbol>,
    undef_worklist: &mut VecDeque<String>,
    seen_linker_opts: &mut FxHashSet<Vec<String>>,
    archives: &mut Vec<Archive>,
    extracted_members: &mut Vec<FxHashSet<usize>>,
    dylibs: &mut Vec<DylibFile>,
    dylib_install_names: &mut FxHashSet<String>,
    reexport_cache: &mut FxHashMap<PathBuf, DylibFile>,
    config: &LinkerConfig,
) -> Result<()> {
    // 2. Register symbols into global symbol table.
    let mut obj_name_cached: Option<String> = None;
    let mut get_obj_name = || -> String {
        obj_name_cached
            .get_or_insert_with(|| obj.display_name())
            .clone()
    };
    let obj_sect_atoms = &section_atoms[obj_idx];

    for sym in &obj.symbols {
        if sym.is_stab() {
            continue;
        }

        // Local (non-external) `#[used]` statics carry `N_NO_DEAD_STRIP` on their nlist_64!
        if !sym.is_external() {
            if sym.is_defined() && sym.is_no_dead_strip() {
                if let Some(sect_idx) = sym.section_index() {
                    if let Some(atom_list) = obj_sect_atoms.get(sect_idx) {
                        if !atom_list.is_empty() {
                            let (atom_idx, _) = find_in_atom_list(atom_list, sym.section_offset);
                            atoms[atom_idx].no_dead_strip = true;
                        }
                    }
                }
            }
            continue;
        }

        if sym.name.is_empty() {
            continue;
        }

        if sym.is_defined() {
            let Some(sect_idx) = sym.section_index() else {
                continue;
            };
            let sect = &obj.sections[sect_idx];
            if should_skip_input_section(sect) {
                continue;
            }
            let Some(atom_list) = obj_sect_atoms.get(sect_idx) else {
                continue;
            };
            if atom_list.is_empty() {
                continue;
            }
            let (atom_idx, atom_offset) = find_in_atom_list(atom_list, sym.section_offset);
            if sym.is_no_dead_strip() {
                atoms[atom_idx].no_dead_strip = true;
            }
            let is_tlv = sect.section_type() == S_THREAD_LOCAL_VARIABLES;
            let new_sym = GlobalSymbol::Defined {
                obj_idx,
                sym_idx: sym.index,
                atom_idx,
                atom_offset,
                weak: sym.is_weak_def(),
                private_extern: sym.is_private_external(),
                is_tlv,
            };

            if let Some(existing) = globals.get_mut(&sym.name) {
                match existing {
                    GlobalSymbol::Undefined { .. }
                    | GlobalSymbol::Common { .. }
                    | GlobalSymbol::Dylib { .. }
                    | GlobalSymbol::LinkerDefined { .. }
                    | GlobalSymbol::DynamicLookup { .. } => {
                        *existing = new_sym;
                    }
                    GlobalSymbol::Defined {
                        weak: existing_weak,
                        obj_idx: existing_obj,
                        ..
                    } => {
                        if !*existing_weak && !sym.is_weak_def() {
                            if *existing_obj != obj_idx {
                                return Err(LinkerError::DuplicateSymbol {
                                    name: sym.name.clone(),
                                    first: format!("object #{}", existing_obj),
                                    second: get_obj_name(),
                                });
                            }
                        } else if *existing_weak && !sym.is_weak_def() {
                            *existing = new_sym;
                        }
                    }
                    GlobalSymbol::Absolute {
                        weak: existing_weak,
                        ..
                    } => {
                        if *existing_weak && !sym.is_weak_def() {
                            *existing = new_sym;
                        }
                    }
                }
            } else {
                globals.insert(sym.name.clone(), new_sym);
            }
        } else if sym.is_common() {
            let size = sym.n_value;
            let align = sym.common_alignment();
            match globals.get_mut(&sym.name) {
                None | Some(GlobalSymbol::Undefined { .. }) => {
                    globals.insert(
                        sym.name.clone(),
                        GlobalSymbol::Common {
                            obj_idx,
                            sym_idx: sym.index,
                            size,
                            align,
                            atom_idx: usize::MAX,
                        },
                    );
                }
                Some(GlobalSymbol::Common {
                    size: cur_size,
                    align: cur_align,
                    ..
                }) => {
                    *cur_size = (*cur_size).max(size);
                    *cur_align = (*cur_align).max(align);
                }
                _ => {}
            }
        } else if sym.is_abs() {
            let new_abs = GlobalSymbol::Absolute {
                value: sym.n_value,
                weak: sym.is_weak_def(),
                private_extern: sym.is_private_external(),
            };
            match globals.get(&sym.name) {
                None | Some(GlobalSymbol::Undefined { .. }) => {
                    globals.insert(sym.name.clone(), new_abs);
                }
                _ => {}
            }
        } else if sym.is_undefined() {
            let is_weak = sym.is_weak_ref();
            match globals.get_mut(&sym.name) {
                None => {
                    globals.insert(
                        sym.name.clone(),
                        GlobalSymbol::Undefined {
                            weak_ref: is_weak,
                            referenced_from: vec![get_obj_name()],
                        },
                    );
                    if !is_weak {
                        undef_worklist.push_back(sym.name.clone());
                    }
                }
                Some(GlobalSymbol::Undefined {
                    weak_ref,
                    referenced_from,
                }) => {
                    let was_weak = *weak_ref;
                    *weak_ref = *weak_ref && is_weak;
                    if was_weak && !*weak_ref {
                        undef_worklist.push_back(sym.name.clone());
                    }
                    if referenced_from.len() < 4 {
                        let name_s = get_obj_name();
                        if !referenced_from.contains(&name_s) {
                            referenced_from.push(name_s);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // 3. Handle `LC_LINKER_OPTION` auto-linking (e.g. `["-lSystem"]`, `["-framework", "Foundation"]`).
    for opts in &obj.linker_options {
        if !seen_linker_opts.insert(opts.clone()) {
            continue;
        }
        process_linker_option(
            opts,
            config,
            archives,
            extracted_members,
            dylibs,
            dylib_install_names,
            reexport_cache,
        );
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn process_linker_option(
    opts: &[String],
    config: &LinkerConfig,
    archives: &mut Vec<Archive>,
    extracted_members: &mut Vec<FxHashSet<usize>>,
    dylibs: &mut Vec<DylibFile>,
    dylib_install_names: &mut FxHashSet<String>,
    reexport_cache: &mut FxHashMap<PathBuf, DylibFile>,
) {
    let mut i = 0;
    while i < opts.len() {
        let arg = &opts[i];
        let resolved_path = if let Some(lib) = arg.strip_prefix("-l") {
            resolve_library_path(
                lib,
                &config.library_search_paths,
                config.syslibroot.as_deref(),
                config.search_paths_first,
            )
            .ok()
        } else if arg == "-framework" {
            i += 1;
            opts.get(i).and_then(|fw| {
                resolve_framework_path(
                    fw,
                    &config.framework_search_paths,
                    config.syslibroot.as_deref(),
                )
                .ok()
            })
        } else {
            None
        };

        if let Some(path) = resolved_path {
            if let Ok(input) = load_input_file(&path) {
                match input {
                    InputFile::Dylib(mut d) => {
                        if dylib_install_names.insert(d.install_name.clone()) {
                            expand_reexported_dylibs(&mut d, config, reexport_cache);
                            dylibs.push(d);
                        }
                    }
                    InputFile::Archive(ar) => {
                        extracted_members.push(FxHashSet::default());
                        archives.push(ar);
                    }
                    InputFile::Object(_) => {}
                }
            }
        }
        i += 1;
    }
}

fn should_skip_input_section(sect: &InputSection) -> bool {
    if sect.is_debug() {
        return true;
    }
    if sect.segname == "__LD" && sect.sectname == "__compact_unwind" {
        return true;
    }
    if sect.segname == "__LLVM" {
        return true;
    }
    false
}

fn is_nonsplittable_section(sect: &InputSection) -> bool {
    matches!(
        (sect.segname.as_str(), sect.sectname.as_str()),
        ("__TEXT", "__eh_frame")
            | ("__TEXT", "__gcc_except_tab")
            | ("__DATA", "__mod_init_func")
            | ("__DATA", "__mod_term_func")
            | ("__DATA", "__init_offsets")
            | ("__DATA_CONST", "__mod_init_func")
            | ("__DATA_CONST", "__mod_term_func")
            | ("__DATA", "__objc_imageinfo")
            | ("__DATA_CONST", "__objc_imageinfo")
    )
}

fn is_no_dead_strip_section(sect: &InputSection) -> bool {
    if sect.is_no_dead_strip() {
        return true;
    }
    let stype = sect.section_type();
    if matches!(
        stype,
        S_MOD_INIT_FUNC_POINTERS
            | S_MOD_TERM_FUNC_POINTERS
            | S_INIT_FUNC_OFFSETS
            | S_THREAD_LOCAL_INIT_FUNCTION_POINTERS
    ) {
        return true;
    }
    if sect.segname == "__TEXT"
        && (sect.sectname == "__eh_frame" || sect.sectname == "__gcc_except_tab")
    {
        return true;
    }
    if sect.sectname.starts_with("__objc_") {
        return true;
    }
    false
}

fn split_section_into_atoms(
    obj_idx: usize,
    obj: &ObjectFile,
    sect_idx: usize,
    sect: &InputSection,
    atoms: &mut Vec<Atom>,
    atom_relocs: &mut Vec<Reloc>,
    default_live: bool,
) -> Vec<(u64, usize)> {
    let no_dead_strip = is_no_dead_strip_section(sect);
    let sect_align = sect.alignment();

    let mut split_offsets: Vec<u64> = Vec::new();
    if obj.subsections_via_symbols
        && !is_nonsplittable_section(sect)
        && !sect.symbol_offsets.is_empty()
    {
        split_offsets.reserve(sect.symbol_offsets.len() + 1);
        split_offsets.push(0);
        for &(off, _) in &sect.symbol_offsets {
            if off <= sect.size && split_offsets.last().copied() != Some(off) {
                split_offsets.push(off);
            }
        }
        // `sect.symbol_offsets` is already sorted by `object.rs`; only sort if out-of-order.
        if !split_offsets.windows(2).all(|w| w[0] <= w[1]) {
            split_offsets.sort_unstable();
            split_offsets.dedup();
        }
    } else {
        split_offsets.push(0);
    }

    let seg_cow = intern_macho_name(&sect.segname);
    let sect_cow = intern_macho_name(&sect.sectname);

    // Copy section relocs directly into the flat `atom_relocs` pool and sort in-place!
    let pool_start = atom_relocs.len();
    atom_relocs.extend_from_slice(&sect.relocs);
    let pool_end = atom_relocs.len();
    sort_relocs_fast(&mut atom_relocs[pool_start..pool_end]);

    // Fast path: single atom covering the entire section.
    if split_offsets.len() == 1 {
        let atom_idx = atoms.len();
        atoms.push(Atom {
            index: atom_idx,
            source: AtomSource::ObjectSection {
                obj_idx,
                sect_idx,
                sect_offset: 0,
            },
            segname: seg_cow,
            sectname: sect_cow,
            size: sect.size,
            align: sect_align,
            flags: sect.flags,
            is_zerofill: sect.is_zerofill(),
            reloc_start: pool_start as u32,
            reloc_len: (pool_end - pool_start) as u32,
            live: default_live,
            no_dead_strip,
        });
        return vec![(0, atom_idx)];
    }

    let mut created: Vec<(u64, usize)> = Vec::with_capacity(split_offsets.len());
    let mut rel_cursor = pool_start;

    for i in 0..split_offsets.len() {
        let start = split_offsets[i];
        let end = if i + 1 < split_offsets.len() {
            split_offsets[i + 1]
        } else {
            sect.size
        };
        let size = end.saturating_sub(start);

        let align = if start == 0 {
            sect_align
        } else {
            let off_align = 1u64 << start.trailing_zeros().min(63);
            off_align.min(sect_align).max(1)
        };

        while rel_cursor < pool_end && (atom_relocs[rel_cursor].offset as u64) < start {
            rel_cursor += 1;
        }
        let atom_rel_start = rel_cursor;
        let is_last = i + 1 == split_offsets.len();
        while rel_cursor < pool_end {
            let r_off = atom_relocs[rel_cursor].offset as u64;
            if r_off < end || (is_last && r_off == end) {
                atom_relocs[rel_cursor].offset = (r_off - start) as u32;
                rel_cursor += 1;
            } else {
                break;
            }
        }
        let atom_rel_len = (rel_cursor - atom_rel_start) as u32;

        let atom_idx = atoms.len();
        atoms.push(Atom {
            index: atom_idx,
            source: AtomSource::ObjectSection {
                obj_idx,
                sect_idx,
                sect_offset: start,
            },
            segname: seg_cow.clone(),
            sectname: sect_cow.clone(),
            size,
            align,
            flags: sect.flags,
            is_zerofill: sect.is_zerofill(),
            reloc_start: atom_rel_start as u32,
            reloc_len: atom_rel_len,
            live: default_live,
            no_dead_strip,
        });
        created.push((start, atom_idx));
    }

    created
}

/// Sort section relocations by ascending `offset` while strictly preserving relative order
/// of same-offset pairs (e.g. `ARM64_RELOC_ADDEND` + target, `SUBTRACTOR` + `UNSIGNED`).
///
/// Clang/LLVM emits Mach-O arm64 relocations in descending offset order, so this handles
/// both ascending and descending inputs in O(N) without O(N log N) sorting.
fn sort_relocs_fast(relocs: &mut [Reloc]) {
    if relocs.len() <= 1 {
        return;
    }
    if relocs.windows(2).all(|w| w[0].offset <= w[1].offset) {
        return;
    }
    if relocs.windows(2).all(|w| w[0].offset >= w[1].offset) {
        relocs.reverse();
        // Restore original order within any equal-offset run (e.g. ADDEND before target).
        let mut i = 0;
        while i + 1 < relocs.len() {
            if relocs[i].offset == relocs[i + 1].offset {
                let mut j = i + 2;
                while j < relocs.len() && relocs[j].offset == relocs[i].offset {
                    j += 1;
                }
                relocs[i..j].reverse();
                i = j;
            } else {
                i += 1;
            }
        }
        return;
    }
    relocs.sort_by_key(|r| r.offset);
}

#[inline]
fn intern_macho_name(name: &str) -> Cow<'static, str> {
    match name {
        "__TEXT" => Cow::Borrowed("__TEXT"),
        "__DATA" => Cow::Borrowed("__DATA"),
        "__DATA_CONST" => Cow::Borrowed("__DATA_CONST"),
        "__text" => Cow::Borrowed("__text"),
        "__const" => Cow::Borrowed("__const"),
        "__cstring" => Cow::Borrowed("__cstring"),
        "__data" => Cow::Borrowed("__data"),
        "__bss" => Cow::Borrowed("__bss"),
        "__common" => Cow::Borrowed("__common"),
        "__eh_frame" => Cow::Borrowed("__eh_frame"),
        "__gcc_except_tab" => Cow::Borrowed("__gcc_except_tab"),
        "__literal4" => Cow::Borrowed("__literal4"),
        "__literal8" => Cow::Borrowed("__literal8"),
        "__literal16" => Cow::Borrowed("__literal16"),
        "__thread_vars" => Cow::Borrowed("__thread_vars"),
        "__thread_data" => Cow::Borrowed("__thread_data"),
        "__thread_bss" => Cow::Borrowed("__thread_bss"),
        "__mod_init_func" => Cow::Borrowed("__mod_init_func"),
        "__mod_term_func" => Cow::Borrowed("__mod_term_func"),
        "__objc_methname" => Cow::Borrowed("__objc_methname"),
        "__objc_selrefs" => Cow::Borrowed("__objc_selrefs"),
        "__objc_imageinfo" => Cow::Borrowed("__objc_imageinfo"),
        other => Cow::Owned(other.to_string()),
    }
}

fn find_in_atom_list(list: &[(u64, usize)], sect_offset: u64) -> (usize, u64) {
    let pos = match list.binary_search_by_key(&sect_offset, |&(off, _)| off) {
        Ok(i) => i,
        Err(0) => 0,
        Err(i) => i - 1,
    };
    let (atom_start, atom_idx) = list[pos];
    (atom_idx, sect_offset.saturating_sub(atom_start))
}

fn match_linker_symbol(name: &str, output_kind: OutputKind) -> Option<LinkerSymbolKind> {
    if let Some(selector) = name.strip_prefix("_objc_msgSend$") {
        if !selector.is_empty() {
            return Some(LinkerSymbolKind::ObjcMsgSendStub(selector.to_string()));
        }
    }

    match name {
        "___dso_handle" => return Some(LinkerSymbolKind::MachHeader),
        "__mh_execute_header" if output_kind == OutputKind::Executable => {
            return Some(LinkerSymbolKind::MachHeader);
        }
        "__mh_dylib_header" if output_kind == OutputKind::Dylib => {
            return Some(LinkerSymbolKind::MachHeader);
        }
        "__mh_bundle_header" if output_kind == OutputKind::Bundle => {
            return Some(LinkerSymbolKind::MachHeader);
        }
        _ => {}
    }

    if let Some(rest) = name.strip_prefix("section$start$") {
        if let Some((seg, sect)) = rest.split_once('$') {
            return Some(LinkerSymbolKind::SectionStart(
                seg.to_string(),
                sect.to_string(),
            ));
        }
    }
    if let Some(rest) = name.strip_prefix("section$end$") {
        if let Some((seg, sect)) = rest.split_once('$') {
            return Some(LinkerSymbolKind::SectionEnd(
                seg.to_string(),
                sect.to_string(),
            ));
        }
    }
    if let Some(seg) = name.strip_prefix("segment$start$") {
        return Some(LinkerSymbolKind::SegmentStart(seg.to_string()));
    }
    if let Some(seg) = name.strip_prefix("segment$end$") {
        return Some(LinkerSymbolKind::SegmentEnd(seg.to_string()));
    }
    None
}

fn run_dead_strip(
    config: &LinkerConfig,
    objects: &[ObjectFile],
    atoms: &mut [Atom],
    atom_relocs: &[Reloc],
    section_atoms: &[Vec<Vec<(u64, usize)>>],
    globals: &FxHashMap<String, GlobalSymbol>,
    explicit_exports: Option<&FxHashSet<String>>,
) {
    let mut live = vec![false; atoms.len()];
    let mut worklist: VecDeque<usize> = VecDeque::new();

    let mark_live = |atom_idx: usize, live: &mut [bool], wl: &mut VecDeque<usize>| {
        if !live[atom_idx] {
            live[atom_idx] = true;
            wl.push_back(atom_idx);
        }
    };

    // 1. Entry point root (for executables).
    if config.output_kind == OutputKind::Executable {
        if let Some(GlobalSymbol::Defined { atom_idx, .. }) = globals.get(&config.entry_symbol) {
            mark_live(*atom_idx, &mut live, &mut worklist);
        }
    }

    // 2. Forced `-u` roots.
    for sym in &config.undefined_symbols_force {
        if let Some(GlobalSymbol::Defined { atom_idx, .. } | GlobalSymbol::Common { atom_idx, .. }) =
            globals.get(sym)
        {
            mark_live(*atom_idx, &mut live, &mut worklist);
        }
    }

    // 3. Exported symbols (for dylibs/bundles or explicit `-exported_symbols_list`).
    if matches!(config.output_kind, OutputKind::Dylib | OutputKind::Bundle)
        || explicit_exports.is_some()
    {
        for (name, sym) in globals {
            let is_exported = match explicit_exports {
                Some(set) => set.contains(name),
                None => match sym {
                    GlobalSymbol::Defined { private_extern, .. } => !*private_extern,
                    GlobalSymbol::Common { .. } => true,
                    _ => false,
                },
            };
            if is_exported {
                match sym {
                    GlobalSymbol::Defined { atom_idx, .. }
                    | GlobalSymbol::Common { atom_idx, .. } => {
                        mark_live(*atom_idx, &mut live, &mut worklist);
                    }
                    _ => {}
                }
            }
        }
    }

    // 4. `no_dead_strip` atoms (initializers, unwind tables, ObjC metadata, N_NO_DEAD_STRIP).
    for (i, atom) in atoms.iter().enumerate() {
        if atom.no_dead_strip {
            mark_live(i, &mut live, &mut worklist);
        }
    }

    // 4a. Keep all atoms in sections referenced by `section$start$` / `section$end$` alive.
    let mut kept_sections: FxHashSet<(&str, &str)> = FxHashSet::default();
    for gsym in globals.values() {
        if let GlobalSymbol::LinkerDefined {
            kind:
                LinkerSymbolKind::SectionStart(seg, sect) | LinkerSymbolKind::SectionEnd(seg, sect),
        } = gsym
        {
            kept_sections.insert((seg.as_str(), sect.as_str()));
        }
    }
    if !kept_sections.is_empty() {
        for (i, atom) in atoms.iter().enumerate() {
            if kept_sections.contains(&(atom.segname.as_ref(), atom.sectname.as_ref())) {
                mark_live(i, &mut live, &mut worklist);
            }
        }
    }

    // 4b. Keep personality routines referenced from `__LD,__compact_unwind` alive.
    for obj in objects {
        for sect in &obj.sections {
            if sect.segname == "__LD" && sect.sectname == "__compact_unwind" {
                for reloc in &sect.relocs {
                    if reloc.is_extern && (reloc.offset % 32) == 16 {
                        if let Some(sym) = obj.symbols.get(reloc.symbol_or_section as usize) {
                            if sym.is_external() {
                                if let Some(GlobalSymbol::Defined { atom_idx, .. }) =
                                    globals.get(&sym.name)
                                {
                                    mark_live(*atom_idx, &mut live, &mut worklist);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 5. BFS reachability across all relocations of live atoms (zero reloc cloning!).
    while let Some(atom_idx) = worklist.pop_front() {
        let (obj_idx, sect_idx, sect_offset) = match atoms[atom_idx].source {
            AtomSource::ObjectSection {
                obj_idx,
                sect_idx,
                sect_offset,
            } => (obj_idx, sect_idx, sect_offset),
            AtomSource::Common { .. } | AtomSource::RawBytes(_) => continue,
        };
        let obj = &objects[obj_idx];
        let sect = &obj.sections[sect_idx];

        let mut pending_addend: i64 = 0;
        let r_start = atoms[atom_idx].reloc_start as usize;
        let r_end = r_start + atoms[atom_idx].reloc_len as usize;
        for reloc in &atom_relocs[r_start..r_end] {
            if reloc.kind == ARM64_RELOC_ADDEND {
                pending_addend = reloc.addend_24bit();
                continue;
            }
            let addend = pending_addend;
            pending_addend = 0;

            if reloc.is_extern {
                if let Some(sym) = obj.symbols.get(reloc.symbol_or_section as usize) {
                    if sym.is_external() {
                        match globals.get(&sym.name) {
                            Some(GlobalSymbol::Defined { atom_idx: target, .. })
                            | Some(GlobalSymbol::Common { atom_idx: target, .. }) => {
                                mark_live(*target, &mut live, &mut worklist);
                            }
                            _ => {}
                        }
                    } else if let Some(target_sect) = sym.section_index() {
                        if let Some(list) = section_atoms
                            .get(obj_idx)
                            .and_then(|s| s.get(target_sect))
                        {
                            if !list.is_empty() {
                                let (target_atom, _) = find_in_atom_list(list, sym.section_offset);
                                mark_live(target_atom, &mut live, &mut worklist);
                            }
                        }
                    }
                }
            } else {
                if reloc.symbol_or_section == 0 {
                    continue;
                }
                let target_sect_idx = (reloc.symbol_or_section - 1) as usize;
                let Some(target_sect) = obj.sections.get(target_sect_idx) else {
                    continue;
                };
                let target_off = compute_non_extern_target_offset(
                    sect,
                    sect_offset + reloc.offset as u64,
                    reloc,
                    target_sect.addr,
                    addend,
                );
                if let Some(list) = section_atoms
                    .get(obj_idx)
                    .and_then(|s| s.get(target_sect_idx))
                {
                    if !list.is_empty() {
                        let (target_atom, _) = find_in_atom_list(list, target_off);
                        mark_live(target_atom, &mut live, &mut worklist);
                    }
                }
            }
        }
    }

    for (atom, is_live) in atoms.iter_mut().zip(live.into_iter()) {
        atom.live = is_live;
    }
}

/// Compute the target offset within `target_sect` for a non-extern (`r_extern == false`) relocation.
pub fn compute_non_extern_target_offset(
    src_sect: &InputSection,
    src_offset: u64,
    reloc: &Reloc,
    target_sect_addr: u64,
    explicit_addend: i64,
) -> u64 {
    let off = src_offset as usize;
    match reloc.kind {
        ARM64_RELOC_UNSIGNED | ARM64_RELOC_SUBTRACTOR => {
            let implicit = if reloc.length == 3 {
                src_sect
                    .data
                    .get(off..off + 8)
                    .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
                    .unwrap_or(0)
            } else if reloc.length == 2 {
                src_sect
                    .data
                    .get(off..off + 4)
                    .map(|b| i32::from_le_bytes(b.try_into().unwrap()) as i64 as u64)
                    .unwrap_or(0)
            } else {
                0
            };
            implicit.wrapping_sub(target_sect_addr)
        }
        _ => explicit_addend.max(0) as u64,
    }
}

fn load_symbol_lists(
    files: &[PathBuf],
    inline: &[String],
) -> Result<Option<FxHashSet<String>>> {
    if files.is_empty() && inline.is_empty() {
        return Ok(None);
    }
    let mut set = FxHashSet::default();
    for s in inline {
        if !s.is_empty() {
            set.insert(s.clone());
        }
    }
    for path in files {
        let content = std::fs::read_to_string(path).map_err(|e| LinkerError::io(path, e))?;
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            set.insert(trimmed.to_string());
        }
    }
    Ok(Some(set))
}
