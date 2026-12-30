//! Parallel in-place section emission, ARM64 relocation application, `__LINKEDIT` construction,
//! Mach-O header/load-command serialization, and hardware-accelerated ad-hoc code signing.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::time::Instant;

use crate::cli::{LinkerConfig, OutputKind};
use crate::error::{LinkerError, Result};
use crate::hash::FxHashMap;
use crate::input::Reloc;
use crate::linker::arm64;
use crate::linker::codesign;
use crate::linker::fixups::{
    self, ExportEntry, FixupEntry, FixupKind, SegmentFixupInfo,
    EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE, EXPORT_SYMBOL_FLAGS_KIND_REGULAR,
    EXPORT_SYMBOL_FLAGS_KIND_THREAD_LOCAL, EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION,
};
use crate::linker::layout::{compute_layout, GotTarget, Layout};
use crate::linker::resolve::{
    compute_non_extern_target_offset, Atom, AtomSource, GlobalSymbol, LinkerSymbolKind,
    ResolvedLink,
};
use crate::linker::sha256::{sha256, Sha256};
use crate::linker::unwind;
use crate::macho::{
    align_up, align_up_usize, encode_version, write_u32_le, BuildToolVersion, BuildVersionCommand,
    DylibCommand, DylinkerCommand, DysymtabCommand, EntryPointCommand, LinkeditDataCommand,
    MachHeader64, Nlist64, RpathCommand, Section64, SegmentCommand64, SourceVersionCommand,
    SymtabCommand, UuidCommand, ARM64_PAGE_SIZE, ARM64_RELOC_ADDEND, ARM64_RELOC_BRANCH26,
    ARM64_RELOC_GOT_LOAD_PAGE21, ARM64_RELOC_GOT_LOAD_PAGEOFF12, ARM64_RELOC_PAGE21,
    ARM64_RELOC_PAGEOFF12, ARM64_RELOC_POINTER_TO_GOT, ARM64_RELOC_SUBTRACTOR,
    ARM64_RELOC_TLVP_LOAD_PAGE21, ARM64_RELOC_TLVP_LOAD_PAGEOFF12, ARM64_RELOC_UNSIGNED,
    DYNAMIC_LOOKUP_ORDINAL, INDIRECT_SYMBOL_LOCAL, LC_CODE_SIGNATURE, LC_DATA_IN_CODE,
    LC_DYLD_CHAINED_FIXUPS, LC_DYLD_EXPORTS_TRIE, LC_FUNCTION_STARTS, LC_ID_DYLIB, LC_LOAD_DYLIB,
    LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, MH_BINDS_TO_WEAK, MH_BUNDLE, MH_DYLDLINK, MH_DYLIB,
    MH_EXECUTE, MH_HAS_TLV_DESCRIPTORS, MH_NOUNDEFS, MH_PIE, MH_TWOLEVEL, NO_SECT, N_ABS, N_BNSYM,
    N_ENSYM, N_EXT, N_FUN, N_GSYM, N_LCSYM, N_OSO, N_PEXT, N_SECT, N_SO, N_STSYM, N_UNDF,
    N_WEAK_DEF, N_WEAK_REF, S_THREAD_LOCAL_REGULAR, S_THREAD_LOCAL_VARIABLES,
    S_THREAD_LOCAL_ZEROFILL, TOOL_LD,
};

/// Emit the final linked Mach-O binary to `config.output_path`.
pub fn write_output(config: &LinkerConfig, resolved: &ResolvedLink) -> Result<()> {
    write_output_inner(config, resolved, false)
}

/// Emit the final linked Mach-O binary and skip dropping large buffers (for fast CLI exit).
pub fn write_output_fast_exit(config: &LinkerConfig, resolved: &ResolvedLink) -> Result<()> {
    write_output_inner(config, resolved, true)
}

fn write_output_inner(
    config: &LinkerConfig,
    resolved: &ResolvedLink,
    skip_drop: bool,
) -> Result<()> {
    let t_layout = Instant::now();
    let max_threads = config.effective_threads();
    let mut min_headerpad = config.headerpad.unwrap_or(0);
    if config.headerpad_max_install_names {
        min_headerpad = min_headerpad.max(1024);
    }

    // 1. Estimate header + load commands space and compute layout.
    let mut reserved_header_space = estimate_header_space(config, resolved);
    let mut layout = compute_layout(config, resolved, reserved_header_space);

    let actual_header_size = measure_header_and_cmds(config, resolved, &layout);
    let required_header_space = actual_header_size.saturating_add(min_headerpad);
    if required_header_space > reserved_header_space {
        reserved_header_space = align_up(required_header_space, 16);
        layout = compute_layout(config, resolved, reserved_header_space);
    }
    let layout_ms = t_layout.elapsed().as_secs_f64() * 1000.0;

    let t_emit = Instant::now();
    // 2. Allocate output buffer up to the start of `__LINKEDIT`.
    let linkedit_fileoff = layout.linkedit_fileoff() as usize;
    let mut out = vec![0u8; linkedit_fileoff];

    // 3. Emit `__TEXT,__stubs` and `__TEXT,__thunks` (ARM64 range-extension branch islands).
    for stub in &layout.stub_entries {
        let got_addr = layout.got_entries[stub.got_index].vmaddr;
        let bytes = arm64::encode_stub(stub.vmaddr, got_addr)?;
        let off = stub.file_offset as usize;
        out[off..off + 12].copy_from_slice(&bytes);
    }
    for thunk in &layout.branch_thunks {
        let bytes = arm64::encode_branch_thunk(thunk.vmaddr, thunk.target_vmaddr)?;
        let off = thunk.file_offset as usize;
        out[off..off + 12].copy_from_slice(&bytes);
    }

    // 4. Copy all live non-zerofill atoms and apply ARM64 relocations in-place in parallel.
    let mut fixups: Vec<FixupEntry> =
        emit_atoms_and_relocs(resolved, &layout, &mut out, max_threads)?;

    // 4a. Emit synthesized Objective-C `_objc_msgSend$<sel>` methnames, selrefs, and stubs.
    if !layout.objc_stubs.is_empty() {
        let text_vmaddr = layout.text_vmaddr();
        let objc_msg_send_got_idx = *layout
            .got_global_map
            .get("_objc_msgSend")
            .ok_or_else(|| {
                LinkerError::Internal("missing GOT entry for _objc_msgSend".to_string())
            })?;
        let objc_msg_send_got_addr = layout.got_entries[objc_msg_send_got_idx].vmaddr;
        let data_seg_idx = layout.data_seg_index.ok_or_else(|| {
            LinkerError::Internal("missing __DATA segment for __objc_selrefs".to_string())
        })?;
        let data_seg_vmaddr = layout.segments[data_seg_idx].vmaddr;

        for entry in &layout.objc_stubs {
            // Selector C-string in __TEXT,__objc_methname
            let mn_off = entry.methname_file_offset as usize;
            let sel_bytes = entry.selector.as_bytes();
            out[mn_off..mn_off + sel_bytes.len()].copy_from_slice(sel_bytes);
            out[mn_off + sel_bytes.len()] = 0;

            // Selector pointer in __DATA,__objc_selrefs (rebase fixup to methname)
            let sr_off = entry.selref_file_offset as usize;
            out[sr_off..sr_off + 8].copy_from_slice(&entry.methname_vmaddr.to_le_bytes());
            fixups.push(FixupEntry {
                seg_index: data_seg_idx,
                seg_offset: entry.selref_vmaddr - data_seg_vmaddr,
                file_offset: sr_off,
                kind: FixupKind::Rebase {
                    target_offset: entry.methname_vmaddr.wrapping_sub(text_vmaddr),
                },
            });

            // 32-byte stub in __TEXT,__objc_stubs
            let stub_bytes = arm64::encode_objc_stub(
                entry.stub_vmaddr,
                entry.selref_vmaddr,
                objc_msg_send_got_addr,
            )?;
            let st_off = entry.stub_file_offset as usize;
            out[st_off..st_off + 32].copy_from_slice(&stub_bytes);
        }
    }

    // 4b. Relocate `__TEXT,__eh_frame` FDEs and synthesize `__TEXT,__unwind_info`.
    let eh_frame_fde_map = unwind::relocate_eh_frame(resolved, &layout, &mut out);
    if let Some(ui_off) = layout.unwind_info_file_offset {
        let ui_bytes =
            unwind::build_unwind_info_bytes(&layout.unwind_plan, &layout, &eh_frame_fde_map);
        let start = ui_off as usize;
        out[start..start + ui_bytes.len()].copy_from_slice(&ui_bytes);
    }

    // 5. Emit GOT chained fixups (Bind for dylib/dynamic_lookup, Rebase for local/defined).
    if let Some(dc_idx) = layout.data_const_seg_index {
        let dc_seg = &layout.segments[dc_idx];
        let text_vmaddr = layout.text_vmaddr();
        for got in &layout.got_entries {
            let seg_offset = got.vmaddr - dc_seg.vmaddr;
            let file_offset = got.file_offset as usize;
            match &got.target {
                GotTarget::GlobalSymbol(name) => {
                    let Some(gsym) = resolved.globals.get(name) else {
                        return Err(LinkerError::Internal(format!(
                            "missing global symbol '{}' for GOT entry",
                            name
                        )));
                    };
                    match gsym {
                        GlobalSymbol::Dylib {
                            dylib_idx,
                            weak_def,
                            ..
                        } => {
                            let ordinal = resolved
                                .dylib_to_ordinal
                                .get(dylib_idx)
                                .copied()
                                .unwrap_or(1);
                            fixups.push(FixupEntry {
                                seg_index: dc_idx,
                                seg_offset,
                                file_offset,
                                kind: FixupKind::Bind {
                                    lib_ordinal: ordinal,
                                    weak_import: *weak_def,
                                    symbol_name: name.clone(),
                                    addend: 0,
                                },
                            });
                        }
                        GlobalSymbol::DynamicLookup { weak_ref } => {
                            fixups.push(FixupEntry {
                                seg_index: dc_idx,
                                seg_offset,
                                file_offset,
                                kind: FixupKind::Bind {
                                    lib_ordinal: DYNAMIC_LOOKUP_ORDINAL,
                                    weak_import: *weak_ref,
                                    symbol_name: name.clone(),
                                    addend: 0,
                                },
                            });
                        }
                        GlobalSymbol::Absolute { value, .. } => {
                            out[file_offset..file_offset + 8]
                                .copy_from_slice(&value.to_le_bytes());
                        }
                        _ => {
                            let target_vmaddr = resolve_global_vmaddr(gsym, &layout);
                            fixups.push(FixupEntry {
                                seg_index: dc_idx,
                                seg_offset,
                                file_offset,
                                kind: FixupKind::Rebase {
                                    target_offset: target_vmaddr.wrapping_sub(text_vmaddr),
                                },
                            });
                        }
                    }
                }
                GotTarget::LocalAtom { atom_idx, offset } => {
                    let target_vmaddr = layout.atom_placements[*atom_idx].vmaddr + *offset;
                    fixups.push(FixupEntry {
                        seg_index: dc_idx,
                        seg_offset,
                        file_offset,
                        kind: FixupKind::Rebase {
                            target_offset: target_vmaddr.wrapping_sub(text_vmaddr),
                        },
                    });
                }
            }
        }
    }
    let emit_ms = t_emit.elapsed().as_secs_f64() * 1000.0;

    let t_linkedit = Instant::now();
    // 6. Build all 4 `__LINKEDIT` payloads in parallel using `std::thread::scope`!
    let text_vmaddr = layout.text_vmaddr();
    let seg_fixup_infos: Vec<SegmentFixupInfo> = layout
        .segments
        .iter()
        .filter(|s| s.name != "__PAGEZERO" && s.name != "__TEXT" && s.name != "__LINKEDIT")
        .map(|s| SegmentFixupInfo {
            seg_index: s.index,
            segment_offset: s.vmaddr.wrapping_sub(text_vmaddr),
            vmsize: s.vmsize,
        })
        .collect();

    // Sort global symbol names once and share across exports trie and symtab builders.
    let mut global_names: Vec<&str> = resolved.globals.keys().map(|s| s.as_str()).collect();
    global_names.sort_unstable();

    let (chained, exports_trie, func_starts, (symtab_data, stubs_ind, got_ind)) =
        if max_threads <= 1 {
            let chained =
                fixups::build_chained_fixups(layout.segments.len(), &seg_fixup_infos, &fixups);
            let export_entries = collect_exports(config, resolved, &layout, &global_names);
            let exports_trie = fixups::build_exports_trie(&export_entries);
            let func_starts = build_function_starts_payload(resolved, &layout);
            let symtab_res = build_symtab(config, resolved, &layout, &global_names);
            (chained, exports_trie, func_starts, symtab_res)
        } else {
            let layout_ref = &layout;
            let fixups_ref = &fixups;
            let seg_fixup_ref = &seg_fixup_infos;
            let global_names_ref = &global_names;
            std::thread::scope(|scope| {
                let h_fixups = scope.spawn(move || {
                    fixups::build_chained_fixups(
                        layout_ref.segments.len(),
                        seg_fixup_ref,
                        fixups_ref,
                    )
                });
                let h_exports = scope.spawn(move || {
                    let export_entries =
                        collect_exports(config, resolved, layout_ref, global_names_ref);
                    fixups::build_exports_trie(&export_entries)
                });
                let h_funcs =
                    scope.spawn(move || build_function_starts_payload(resolved, layout_ref));
                let symtab_res = build_symtab(config, resolved, layout_ref, global_names_ref);
                (
                    h_fixups.join().expect("fixups thread panicked"),
                    h_exports.join().expect("exports thread panicked"),
                    h_funcs.join().expect("function starts thread panicked"),
                    symtab_res,
                )
            })
        };

    // Apply `reserved1` indirect symbol indices to `__stubs` and `__got`.
    for seg in &mut layout.segments {
        for sect in &mut seg.sections {
            if sect.segname == "__TEXT" && sect.sectname == "__stubs" {
                sect.reserved1 = stubs_ind;
            } else if sect.segname == "__DATA_CONST" && sect.sectname == "__got" {
                sect.reserved1 = got_ind;
            }
        }
    }

    // Apply chained pointer patches into `out` (the segments buffer `[0..linkedit_fileoff)`).
    for (file_off, ptr_val) in chained.pointer_patches {
        out[file_off..file_off + 8].copy_from_slice(&ptr_val.to_le_bytes());
    }

    // Compute exact `__LINKEDIT` offsets without mutating or reallocating `out`!
    let mut linkedit_cursor = out.len();
    let fixups_off = linkedit_cursor as u32;
    let fixups_size = chained.payload.len() as u32;
    linkedit_cursor += chained.payload.len();

    let exports_off = if exports_trie.is_empty() {
        0
    } else {
        linkedit_cursor as u32
    };
    let exports_size = exports_trie.len() as u32;
    linkedit_cursor += exports_trie.len();

    let func_starts_off = if func_starts.is_empty() {
        0
    } else {
        linkedit_cursor as u32
    };
    let func_starts_size = func_starts.len() as u32;
    linkedit_cursor += func_starts.len();

    let data_in_code_off = linkedit_cursor as u32;
    let data_in_code_size = 0u32;

    let symoff = linkedit_cursor as u32;
    let nsyms = symtab_data.nsyms;
    linkedit_cursor += symtab_data.symtab_bytes.len();

    let indirectsymoff = if symtab_data.nindirectsyms > 0 {
        linkedit_cursor as u32
    } else {
        0
    };
    linkedit_cursor += symtab_data.indirect_bytes.len();

    let stroff = linkedit_cursor as u32;
    let strsize = symtab_data.strtab_bytes.len() as u32;
    linkedit_cursor += symtab_data.strtab_bytes.len();

    // Reserve exact space for `LC_CODE_SIGNATURE` (16-byte aligned at end of `__LINKEDIT`).
    let ident = output_identifier(&config.output_path);
    let (codesig_off, codesig_size, total_file_len) = if config.adhoc_codesign {
        let code_limit = align_up_usize(linkedit_cursor, 16);
        let sig_size = codesign::estimate_signature_size(code_limit, &ident);
        (code_limit as u32, sig_size as u32, (code_limit + sig_size) as u64)
    } else {
        (0, 0, linkedit_cursor as u64)
    };

    // Finalize `__LINKEDIT` segment sizes.
    let linkedit_seg = &mut layout.segments[layout.linkedit_seg_index];
    linkedit_seg.filesize = total_file_len - linkedit_seg.fileoff;
    linkedit_seg.vmsize = align_up(linkedit_seg.filesize.max(1), ARM64_PAGE_SIZE);

    // Serialize `MachHeader64` + Load Commands with placeholder zeroed `LC_UUID` (if enabled).
    let mut dysym = symtab_data.dysym;
    dysym.indirectsymoff = indirectsymoff;
    let symtab_cmd = SymtabCommand::new(symoff, nsyms, stroff, strsize);
    let (header_bytes, uuid_field_offset) = serialize_header_and_cmds(
        config,
        resolved,
        &layout,
        &symtab_cmd,
        &dysym,
        if config.no_uuid { None } else { Some([0u8; 16]) },
        (fixups_off, fixups_size),
        (exports_off, exports_size),
        (func_starts_off, func_starts_size),
        (data_in_code_off, data_in_code_size),
        (codesig_off, codesig_size),
    )?;
    if header_bytes.len() > reserved_header_space as usize {
        return Err(LinkerError::Internal(format!(
            "Mach-O header+load commands ({} bytes) exceeded reserved space ({} bytes)",
            header_bytes.len(),
            reserved_header_space
        )));
    }
    let linkedit_ms = t_linkedit.elapsed().as_secs_f64() * 1000.0;

    // 7. Assemble final bytes in a single pre-sized buffer (no repeated reallocs) and run
    //    single-pass `LC_UUID` + `LC_CODE_SIGNATURE` hashing!
    //    Note: macOS arm64 XNU AMFI rejects `execve` on vnodes that were mapped `MAP_SHARED | PROT_WRITE`,
    //    so we assemble in memory and emit via a single `unlink` + `open(0o755)` + `write_all`.
    let t_codesign = Instant::now();
    out.resize(total_file_len as usize, 0);
    {
        let dst = out.as_mut_slice();
        dst[..header_bytes.len()].copy_from_slice(&header_bytes);

        let mut pos = linkedit_fileoff;
        let copy_chunk = |dst: &mut [u8], pos: &mut usize, src: &[u8]| {
            if !src.is_empty() {
                dst[*pos..*pos + src.len()].copy_from_slice(src);
                *pos += src.len();
            }
        };
        copy_chunk(dst, &mut pos, &chained.payload);
        copy_chunk(dst, &mut pos, &exports_trie);
        copy_chunk(dst, &mut pos, &func_starts);
        copy_chunk(dst, &mut pos, &symtab_data.symtab_bytes);
        copy_chunk(dst, &mut pos, &symtab_data.indirect_bytes);
        copy_chunk(dst, &mut pos, &symtab_data.strtab_bytes);

        if config.adhoc_codesign {
            let code_limit = codesig_off as usize;
            let (prefix, sig_dst) = dst.split_at_mut(code_limit);
            let hash_start = codesign::write_code_signature_header_into(
                sig_dst,
                code_limit,
                &ident,
                0,
                layout.text_vmsize(),
                config.output_kind == OutputKind::Executable,
            );
            let n_code_slots = code_limit.div_ceil(codesign::CS_PAGE_SIZE);
            let header_pages = header_bytes
                .len()
                .div_ceil(codesign::CS_PAGE_SIZE)
                .min(n_code_slots);
            let hash_slice = &mut sig_dst[hash_start..hash_start + n_code_slots * 32];

            // Phase A: hash pages [header_pages .. n_code_slots) in parallel once.
            if header_pages < n_code_slots {
                codesign::hash_page_range_into(
                    prefix,
                    header_pages,
                    n_code_slots,
                    max_threads,
                    &mut hash_slice[header_pages * 32..],
                );
            }

            // Phase B: derive deterministic `LC_UUID` from header pages + body page digests,
            // and patch it into `LC_UUID` before hashing the header pages!
            if let Some(uuid_off) = uuid_field_offset {
                debug_assert_eq!(&prefix[uuid_off..uuid_off + 16], &[0u8; 16]);
                let header_bytes_end = (header_pages * codesign::CS_PAGE_SIZE).min(prefix.len());
                let uuid = derive_uuid_from_header_and_digests(
                    &prefix[..header_bytes_end],
                    &hash_slice[header_pages * 32..],
                );
                prefix[uuid_off..uuid_off + 16].copy_from_slice(&uuid);
            }

            // Phase C: hash only the header pages [0 .. header_pages) (usually 1 page = 4 KiB).
            codesign::hash_page_range_into(
                prefix,
                0,
                header_pages,
                1,
                &mut hash_slice[..header_pages * 32],
            );
        } else if let Some(uuid_off) = uuid_field_offset {
            let uuid =
                compute_deterministic_uuid(&dst[reserved_header_space as usize..], max_threads);
            dst[uuid_off..uuid_off + 16].copy_from_slice(&uuid);
        }
    }
    let codesign_ms = t_codesign.elapsed().as_secs_f64() * 1000.0;

    // 8. Unlink existing file (fresh macOS vnode) + single `open(0o755)` + `write_all`.
    let t_write = Instant::now();
    let _ = std::fs::remove_file(&config.output_path);
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o755)
            .open(&config.output_path)
            .map_err(|e| LinkerError::io(&config.output_path, e))?
    };
    #[cfg(not(unix))]
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&config.output_path)
        .map_err(|e| LinkerError::io(&config.output_path, e))?;

    file.write_all(&out)
        .map_err(|e| LinkerError::io(&config.output_path, e))?;
    drop(file);
    let write_ms = t_write.elapsed().as_secs_f64() * 1000.0;

    // 9. Emit `-map <file>` link map if requested.
    if let Some(ref map_path) = config.map_file {
        write_map_file(map_path, config, resolved, &layout)?;
    }

    if config.perf_stats {
        eprintln!(
            "[mac-mold perf] layout={:.2}ms emit+reloc={:.2}ms linkedit={:.2}ms codesign+uuid={:.2}ms write={:.2}ms (out={} KiB)",
            layout_ms,
            emit_ms,
            linkedit_ms,
            codesign_ms,
            write_ms,
            total_file_len / 1024,
        );
    }

    if skip_drop {
        std::mem::forget(out);
        std::mem::forget(layout);
        std::mem::forget(fixups);
        std::mem::forget(symtab_data);
        std::mem::forget(exports_trie);
        std::mem::forget(func_starts);
        std::mem::forget(eh_frame_fde_map);
    }

    Ok(())
}

// ============================================================================
// In-Place Zero-Alloc Parallel Atom Copying & Relocation Application
// ============================================================================

fn emit_atoms_and_relocs(
    resolved: &ResolvedLink,
    layout: &Layout,
    out: &mut [u8],
    max_threads: usize,
) -> Result<Vec<FixupEntry>> {
    let mut live_atoms: Vec<usize> = resolved
        .atoms
        .iter()
        .filter(|a| a.live && !a.is_zerofill && a.size > 0)
        .map(|a| a.index)
        .collect();

    if live_atoms.is_empty() {
        return Ok(Vec::new());
    }

    let num_threads = max_threads.max(1).min(live_atoms.len() / 64);

    if num_threads <= 1 {
        let mut fixups = Vec::new();
        for &atom_idx in &live_atoms {
            let atom = &resolved.atoms[atom_idx];
            let placement = layout.atom_placements[atom_idx];
            let dst = &mut out
                [placement.file_offset as usize..(placement.file_offset + atom.size) as usize];
            copy_atom_bytes(resolved, atom, dst);
            apply_atom_relocs(
                resolved,
                layout,
                atom,
                placement.vmaddr,
                placement.file_offset,
                placement.output_seg_index,
                dst,
                &mut fixups,
            )?;
        }
        return Ok(fixups);
    }

    // Sort live atoms by file_offset so we can partition `out` into disjoint `&mut [u8]` slices
    // via `split_at_mut` and patch directly in-place with ZERO per-atom heap allocations!
    live_atoms.sort_unstable_by_key(|&idx| layout.atom_placements[idx].file_offset);

    let chunk_size = live_atoms.len().div_ceil(num_threads);
    let mut work_slices: Vec<(&[usize], usize, &mut [u8])> = Vec::with_capacity(num_threads);
    let mut rem_out = out;
    let mut rem_base = 0usize;

    let chunks: Vec<&[usize]> = live_atoms.chunks(chunk_size).collect();
    for (ci, chunk) in chunks.iter().enumerate() {
        if ci + 1 < chunks.len() {
            let next_start = layout.atom_placements[chunks[ci + 1][0]].file_offset as usize;
            let split_len = next_start.saturating_sub(rem_base);
            let (head, tail) = rem_out.split_at_mut(split_len);
            work_slices.push((chunk, rem_base, head));
            rem_out = tail;
            rem_base = next_start;
        } else {
            work_slices.push((chunk, rem_base, rem_out));
            break;
        }
    }

    let mut results: Vec<Result<Vec<FixupEntry>>> = Vec::with_capacity(work_slices.len());

    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(work_slices.len());
        for (chunk, base_off, slice) in work_slices {
            handles.push(scope.spawn(move || -> Result<Vec<FixupEntry>> {
                let mut local_fixups: Vec<FixupEntry> = Vec::new();
                for &atom_idx in chunk {
                    let atom = &resolved.atoms[atom_idx];
                    let placement = layout.atom_placements[atom_idx];
                    let rel_start = (placement.file_offset as usize) - base_off;
                    let dst = &mut slice[rel_start..rel_start + atom.size as usize];
                    copy_atom_bytes(resolved, atom, dst);
                    apply_atom_relocs(
                        resolved,
                        layout,
                        atom,
                        placement.vmaddr,
                        placement.file_offset,
                        placement.output_seg_index,
                        dst,
                        &mut local_fixups,
                    )?;
                }
                Ok(local_fixups)
            }));
        }
        for h in handles {
            match h.join() {
                Ok(res) => results.push(res),
                Err(_) => results.push(Err(LinkerError::Internal(
                    "worker thread panicked while applying relocations".to_string(),
                ))),
            }
        }
    });

    let mut all_fixups = Vec::new();
    for res in results {
        all_fixups.extend(res?);
    }
    Ok(all_fixups)
}

fn copy_atom_bytes(resolved: &ResolvedLink, atom: &Atom, dst: &mut [u8]) {
    match &atom.source {
        AtomSource::ObjectSection {
            obj_idx,
            sect_idx,
            sect_offset,
        } => {
            let sect = &resolved.objects[*obj_idx].sections[*sect_idx];
            let start = *sect_offset as usize;
            let end = (start + dst.len()).min(sect.data.len());
            if start < end {
                dst[..end - start].copy_from_slice(&sect.data[start..end]);
            }
        }
        AtomSource::RawBytes(bytes) => {
            let len = dst.len().min(bytes.len());
            dst[..len].copy_from_slice(&bytes[..len]);
        }
        AtomSource::Common { .. } => {}
    }
}

#[derive(Debug, Clone, Copy)]
enum RelocTarget<'a> {
    LocalAddress {
        vmaddr: u64,
        is_tlv_template: bool,
        is_absolute: bool,
        name: &'a str,
    },
    Dylib {
        dylib_idx: usize,
        weak_import: bool,
        name: &'a str,
    },
    DynamicLookup {
        weak_import: bool,
        name: &'a str,
    },
}

#[allow(clippy::too_many_arguments)]
fn apply_atom_relocs(
    resolved: &ResolvedLink,
    layout: &Layout,
    atom: &Atom,
    atom_vmaddr: u64,
    atom_fileoff: u64,
    out_seg_idx: usize,
    buf: &mut [u8],
    fixups: &mut Vec<FixupEntry>,
) -> Result<()> {
    if atom.relocs.is_empty() {
        return Ok(());
    }
    let AtomSource::ObjectSection {
        obj_idx,
        sect_idx,
        sect_offset,
    } = atom.source
    else {
        return Ok(());
    };

    let obj = &resolved.objects[obj_idx];
    let out_seg_name = layout.segments[out_seg_idx].name.as_str();
    let is_writable =
        out_seg_name != "__PAGEZERO" && out_seg_name != "__TEXT" && out_seg_name != "__LINKEDIT";
    let is_thread_vars = (atom.flags & 0xff) == S_THREAD_LOCAL_VARIABLES
        || atom.sectname == "__thread_vars";
    let seg_vmaddr = layout.segments[out_seg_idx].vmaddr;
    let text_vmaddr = layout.text_vmaddr();

    let mut ri = 0usize;
    let mut pending_addend: i64 = 0;

    while ri < atom.relocs.len() {
        let reloc = atom.relocs[ri];
        if reloc.kind == ARM64_RELOC_ADDEND {
            pending_addend = reloc.addend_24bit();
            ri += 1;
            continue;
        }
        let addend = pending_addend;
        pending_addend = 0;

        let off = reloc.offset as usize;
        let pc = atom_vmaddr + reloc.offset as u64;

        match reloc.kind {
            ARM64_RELOC_SUBTRACTOR => {
                let next_reloc = atom.relocs.get(ri + 1).ok_or_else(|| {
                    LinkerError::Internal(format!(
                        "dangling ARM64_RELOC_SUBTRACTOR in '{}'",
                        obj.display_name()
                    ))
                })?;
                let sub_target = resolve_reloc_target(
                    resolved,
                    layout,
                    obj_idx,
                    sect_idx,
                    sect_offset,
                    &reloc,
                    0,
                )?;
                let add_target = resolve_reloc_target(
                    resolved,
                    layout,
                    obj_idx,
                    sect_idx,
                    sect_offset,
                    next_reloc,
                    0,
                )?;

                let sub_addr = match sub_target {
                    RelocTarget::LocalAddress { vmaddr, .. } => vmaddr,
                    _ => {
                        return Err(LinkerError::UnsupportedRelocation {
                            kind: ARM64_RELOC_SUBTRACTOR,
                            section: atom.sectname.to_string(),
                            file: obj.display_name(),
                        });
                    }
                };
                let add_addr = match add_target {
                    RelocTarget::LocalAddress { vmaddr, .. } => vmaddr,
                    _ => {
                        return Err(LinkerError::UnsupportedRelocation {
                            kind: ARM64_RELOC_SUBTRACTOR,
                            section: atom.sectname.to_string(),
                            file: obj.display_name(),
                        });
                    }
                };

                let implicit: i64 = if reloc.is_extern && next_reloc.is_extern {
                    read_signed_field(buf, off, reloc.length)
                } else {
                    0
                };
                let val = (add_addr as i64)
                    .wrapping_sub(sub_addr as i64)
                    .wrapping_add(implicit)
                    .wrapping_add(addend);
                write_field(buf, off, reloc.length, val as u64);
                ri += 2;
                continue;
            }

            ARM64_RELOC_UNSIGNED => {
                let target = resolve_reloc_target(
                    resolved,
                    layout,
                    obj_idx,
                    sect_idx,
                    sect_offset,
                    &reloc,
                    addend,
                )?;
                let implicit = if reloc.is_extern {
                    read_signed_field(buf, off, reloc.length)
                } else {
                    0
                };
                let total_addend = implicit.wrapping_add(addend);

                match target {
                    RelocTarget::Dylib {
                        dylib_idx,
                        weak_import,
                        name,
                    } => {
                        let ordinal = resolved
                            .dylib_to_ordinal
                            .get(&dylib_idx)
                            .copied()
                            .unwrap_or(1);
                        if is_writable && reloc.length == 3 {
                            fixups.push(FixupEntry {
                                seg_index: out_seg_idx,
                                seg_offset: pc - seg_vmaddr,
                                file_offset: (atom_fileoff + reloc.offset as u64) as usize,
                                kind: FixupKind::Bind {
                                    lib_ordinal: ordinal,
                                    weak_import,
                                    symbol_name: name.to_string(),
                                    addend: total_addend,
                                },
                            });
                        }
                    }
                    RelocTarget::DynamicLookup { weak_import, name } => {
                        if is_writable && reloc.length == 3 {
                            fixups.push(FixupEntry {
                                seg_index: out_seg_idx,
                                seg_offset: pc - seg_vmaddr,
                                file_offset: (atom_fileoff + reloc.offset as u64) as usize,
                                kind: FixupKind::Bind {
                                    lib_ordinal: DYNAMIC_LOOKUP_ORDINAL,
                                    weak_import,
                                    symbol_name: name.to_string(),
                                    addend: total_addend,
                                },
                            });
                        }
                    }
                    RelocTarget::LocalAddress {
                        vmaddr,
                        is_tlv_template,
                        is_absolute,
                        ..
                    } => {
                        if is_thread_vars && is_tlv_template && reloc.length == 3 {
                            let rel_tlv_off = vmaddr
                                .wrapping_sub(layout.tlv_template_vmaddr)
                                .wrapping_add(total_addend as u64);
                            write_field(buf, off, 3, rel_tlv_off);
                        } else {
                            let final_val = vmaddr.wrapping_add(total_addend as u64);
                            write_field(buf, off, reloc.length, final_val);
                            if is_writable && reloc.length == 3 && !is_absolute {
                                fixups.push(FixupEntry {
                                    seg_index: out_seg_idx,
                                    seg_offset: pc - seg_vmaddr,
                                    file_offset: (atom_fileoff + reloc.offset as u64) as usize,
                                    kind: FixupKind::Rebase {
                                        target_offset: final_val.wrapping_sub(text_vmaddr),
                                    },
                                });
                            }
                        }
                    }
                }
            }

            ARM64_RELOC_BRANCH26 => {
                let target = resolve_reloc_target(
                    resolved,
                    layout,
                    obj_idx,
                    sect_idx,
                    sect_offset,
                    &reloc,
                    addend,
                )?;
                let (target_addr, sym_name) = match target {
                    RelocTarget::LocalAddress { vmaddr, name, .. } => {
                        let direct = vmaddr.wrapping_add(addend as u64);
                        let dist = (direct as i64).wrapping_sub(pc as i64).unsigned_abs();
                        if dist >= layout.thunk_threshold {
                            if let Some(&thunk_va) = layout.branch_thunk_map.get(&direct) {
                                (thunk_va, name)
                            } else {
                                (direct, name)
                            }
                        } else {
                            (direct, name)
                        }
                    }
                    RelocTarget::Dylib { name, .. } | RelocTarget::DynamicLookup { name, .. } => {
                        let &stub_idx = layout.stub_map.get(name).ok_or_else(|| {
                            LinkerError::Internal(format!("missing stub for '{}'", name))
                        })?;
                        (layout.stub_entries[stub_idx].vmaddr, name)
                    }
                };
                let insn = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
                let patched = arm64::patch_branch26(insn, pc, target_addr, sym_name, "")
                    .map_err(|e| attach_file_name(e, obj))?;
                buf[off..off + 4].copy_from_slice(&patched.to_le_bytes());
            }

            ARM64_RELOC_PAGE21 => {
                let target = resolve_reloc_target(
                    resolved,
                    layout,
                    obj_idx,
                    sect_idx,
                    sect_offset,
                    &reloc,
                    addend,
                )?;
                let (target_addr, sym_name) = match target {
                    RelocTarget::LocalAddress { vmaddr, name, .. } => {
                        let direct = vmaddr.wrapping_add(addend as u64);
                        let dist = (direct as i64).wrapping_sub(pc as i64).unsigned_abs();
                        if dist >= layout.thunk_threshold {
                            if let Some(&thunk_va) = layout.branch_thunk_map.get(&direct) {
                                (thunk_va, name)
                            } else {
                                (direct, name)
                            }
                        } else {
                            (direct, name)
                        }
                    }
                    RelocTarget::Dylib { name, .. } | RelocTarget::DynamicLookup { name, .. } => {
                        if let Some(&stub_idx) = layout.stub_map.get(name) {
                            (layout.stub_entries[stub_idx].vmaddr, name)
                        } else {
                            return Err(LinkerError::UnsupportedRelocation {
                                kind: ARM64_RELOC_PAGE21,
                                section: atom.sectname.to_string(),
                                file: obj.display_name(),
                            });
                        }
                    }
                };
                let insn = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
                let patched = arm64::patch_page21(insn, pc, target_addr, sym_name, "")
                    .map_err(|e| attach_file_name(e, obj))?;
                buf[off..off + 4].copy_from_slice(&patched.to_le_bytes());
            }

            ARM64_RELOC_PAGEOFF12 => {
                let target = resolve_reloc_target(
                    resolved,
                    layout,
                    obj_idx,
                    sect_idx,
                    sect_offset,
                    &reloc,
                    addend,
                )?;
                let (target_addr, sym_name) = match target {
                    RelocTarget::LocalAddress { vmaddr, name, .. } => {
                        let direct = vmaddr.wrapping_add(addend as u64);
                        let dist = (direct as i64).wrapping_sub(pc as i64).unsigned_abs();
                        if dist >= layout.thunk_threshold {
                            if let Some(&thunk_va) = layout.branch_thunk_map.get(&direct) {
                                (thunk_va, name)
                            } else {
                                (direct, name)
                            }
                        } else {
                            (direct, name)
                        }
                    }
                    RelocTarget::Dylib { name, .. } | RelocTarget::DynamicLookup { name, .. } => {
                        if let Some(&stub_idx) = layout.stub_map.get(name) {
                            (layout.stub_entries[stub_idx].vmaddr, name)
                        } else {
                            return Err(LinkerError::UnsupportedRelocation {
                                kind: ARM64_RELOC_PAGEOFF12,
                                section: atom.sectname.to_string(),
                                file: obj.display_name(),
                            });
                        }
                    }
                };
                let insn = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
                let patched = arm64::patch_pageoff12(insn, target_addr, sym_name, "")
                    .map_err(|e| attach_file_name(e, obj))?;
                buf[off..off + 4].copy_from_slice(&patched.to_le_bytes());
            }

            ARM64_RELOC_GOT_LOAD_PAGE21 => {
                let (got_addr, sym_name) = lookup_got_addr(resolved, layout, obj_idx, &reloc)?;
                let insn = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
                let patched = arm64::patch_page21(insn, pc, got_addr, sym_name, "")
                    .map_err(|e| attach_file_name(e, obj))?;
                buf[off..off + 4].copy_from_slice(&patched.to_le_bytes());
            }

            ARM64_RELOC_GOT_LOAD_PAGEOFF12 => {
                let (got_addr, sym_name) = lookup_got_addr(resolved, layout, obj_idx, &reloc)?;
                let insn = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
                let patched = arm64::patch_pageoff12(insn, got_addr, sym_name, "")
                    .map_err(|e| attach_file_name(e, obj))?;
                buf[off..off + 4].copy_from_slice(&patched.to_le_bytes());
            }

            ARM64_RELOC_POINTER_TO_GOT => {
                let (got_addr, sym_name) = lookup_got_addr(resolved, layout, obj_idx, &reloc)?;
                if reloc.pcrel && reloc.length == 2 {
                    let delta = arm64::patch_pointer_to_got_pcrel32(pc, got_addr, sym_name, "")
                        .map_err(|e| attach_file_name(e, obj))?;
                    buf[off..off + 4].copy_from_slice(&delta.to_le_bytes());
                } else if !reloc.pcrel && reloc.length == 3 {
                    buf[off..off + 8].copy_from_slice(&got_addr.to_le_bytes());
                    if is_writable {
                        fixups.push(FixupEntry {
                            seg_index: out_seg_idx,
                            seg_offset: pc - seg_vmaddr,
                            file_offset: (atom_fileoff + reloc.offset as u64) as usize,
                            kind: FixupKind::Rebase {
                                target_offset: got_addr.wrapping_sub(text_vmaddr),
                            },
                        });
                    }
                } else {
                    return Err(LinkerError::UnsupportedRelocation {
                        kind: reloc.kind,
                        section: atom.sectname.to_string(),
                        file: obj.display_name(),
                    });
                }
            }

            ARM64_RELOC_TLVP_LOAD_PAGE21 => {
                let target = resolve_reloc_target(
                    resolved,
                    layout,
                    obj_idx,
                    sect_idx,
                    sect_offset,
                    &reloc,
                    addend,
                )?;
                let (addr, sym_name) = match target {
                    RelocTarget::LocalAddress { vmaddr, name, .. } => (vmaddr, name),
                    RelocTarget::Dylib { name, .. } | RelocTarget::DynamicLookup { name, .. } => {
                        let &got_idx = layout
                            .got_global_map
                            .get(name)
                            .ok_or_else(|| {
                                LinkerError::Internal(format!(
                                    "missing GOT for external TLV '{}'",
                                    name
                                ))
                            })?;
                        (layout.got_entries[got_idx].vmaddr, name)
                    }
                };
                let insn = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
                let patched = arm64::patch_page21(insn, pc, addr, sym_name, "")
                    .map_err(|e| attach_file_name(e, obj))?;
                buf[off..off + 4].copy_from_slice(&patched.to_le_bytes());
            }

            ARM64_RELOC_TLVP_LOAD_PAGEOFF12 => {
                let target = resolve_reloc_target(
                    resolved,
                    layout,
                    obj_idx,
                    sect_idx,
                    sect_offset,
                    &reloc,
                    addend,
                )?;
                let (addr, relax_to_add, sym_name) = match target {
                    RelocTarget::LocalAddress { vmaddr, name, .. } => (vmaddr, true, name),
                    RelocTarget::Dylib { name, .. } | RelocTarget::DynamicLookup { name, .. } => {
                        let &got_idx = layout
                            .got_global_map
                            .get(name)
                            .ok_or_else(|| {
                                LinkerError::Internal(format!(
                                    "missing GOT for external TLV '{}'",
                                    name
                                ))
                            })?;
                        (layout.got_entries[got_idx].vmaddr, false, name)
                    }
                };
                let insn = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
                let patched =
                    arm64::patch_tlvp_pageoff12(insn, addr, relax_to_add, sym_name, "")
                        .map_err(|e| attach_file_name(e, obj))?;
                buf[off..off + 4].copy_from_slice(&patched.to_le_bytes());
            }

            other => {
                return Err(LinkerError::UnsupportedRelocation {
                    kind: other,
                    section: atom.sectname.to_string(),
                    file: obj.display_name(),
                });
            }
        }

        ri += 1;
    }

    Ok(())
}

fn attach_file_name(err: LinkerError, obj: &crate::input::ObjectFile) -> LinkerError {
    match err {
        LinkerError::RelocationOverflow {
            symbol,
            kind,
            value,
            ..
        } => LinkerError::RelocationOverflow {
            symbol,
            kind,
            value,
            file: obj.display_name(),
        },
        other => other,
    }
}

fn resolve_reloc_target<'a>(
    resolved: &'a ResolvedLink,
    layout: &Layout,
    obj_idx: usize,
    src_sect_idx: usize,
    atom_sect_offset: u64,
    reloc: &Reloc,
    explicit_addend: i64,
) -> Result<RelocTarget<'a>> {
    let obj = &resolved.objects[obj_idx];
    if reloc.is_extern {
        let sym = obj.symbols.get(reloc.symbol_or_section as usize).ok_or_else(|| {
            LinkerError::Internal(format!(
                "relocation symbol index {} out of bounds in '{}'",
                reloc.symbol_or_section,
                obj.display_name()
            ))
        })?;

        if sym.is_external() {
            let gsym = resolved.globals.get(&sym.name).ok_or_else(|| {
                LinkerError::Internal(format!("global symbol '{}' missing from table", sym.name))
            })?;
            return Ok(match gsym {
                GlobalSymbol::Defined {
                    atom_idx,
                    atom_offset,
                    ..
                } => {
                    let target_atom = &resolved.atoms[*atom_idx];
                    let is_tlv_template = is_tlv_template_atom(target_atom);
                    RelocTarget::LocalAddress {
                        vmaddr: layout.atom_placements[*atom_idx].vmaddr + *atom_offset,
                        is_tlv_template,
                        is_absolute: false,
                        name: &sym.name,
                    }
                }
                GlobalSymbol::Common { atom_idx, .. } => RelocTarget::LocalAddress {
                    vmaddr: layout.atom_placements[*atom_idx].vmaddr,
                    is_tlv_template: false,
                    is_absolute: false,
                    name: &sym.name,
                },
                GlobalSymbol::Absolute { value, .. } => RelocTarget::LocalAddress {
                    vmaddr: *value,
                    is_tlv_template: false,
                    is_absolute: true,
                    name: &sym.name,
                },
                GlobalSymbol::LinkerDefined { kind } => RelocTarget::LocalAddress {
                    vmaddr: resolve_linker_symbol(kind, layout),
                    is_tlv_template: false,
                    is_absolute: false,
                    name: &sym.name,
                },
                GlobalSymbol::Dylib {
                    dylib_idx,
                    weak_def,
                    ..
                } => RelocTarget::Dylib {
                    dylib_idx: *dylib_idx,
                    weak_import: *weak_def || sym.is_weak_ref(),
                    name: &sym.name,
                },
                GlobalSymbol::DynamicLookup { weak_ref } => RelocTarget::DynamicLookup {
                    weak_import: *weak_ref || sym.is_weak_ref(),
                    name: &sym.name,
                },
                GlobalSymbol::Undefined { .. } => {
                    return Err(LinkerError::UndefinedSymbol {
                        name: sym.name.clone(),
                        referenced_from: vec![obj.display_name()],
                    });
                }
            });
        } else if let Some(target_sect_idx) = sym.section_index() {
            let (atom_idx, off) = resolved
                .find_atom_for_section_offset(obj_idx, target_sect_idx, sym.section_offset)
                .ok_or_else(|| {
                    LinkerError::Internal(format!(
                        "local symbol '{}' section {} not found in '{}'",
                        sym.name,
                        target_sect_idx,
                        obj.display_name()
                    ))
                })?;
            let target_atom = &resolved.atoms[atom_idx];
            return Ok(RelocTarget::LocalAddress {
                vmaddr: layout.atom_placements[atom_idx].vmaddr + off,
                is_tlv_template: is_tlv_template_atom(target_atom),
                is_absolute: false,
                name: &sym.name,
            });
        } else {
            return Ok(RelocTarget::LocalAddress {
                vmaddr: sym.n_value,
                is_tlv_template: false,
                is_absolute: true,
                name: &sym.name,
            });
        }
    }

    // Non-extern (section-relative) relocation.
    let target_sect_idx = reloc.symbol_or_section.saturating_sub(1) as usize;
    let target_sect = obj.sections.get(target_sect_idx).ok_or_else(|| {
        LinkerError::Internal(format!(
            "section-relative relocation ordinal {} out of bounds in '{}'",
            reloc.symbol_or_section,
            obj.display_name()
        ))
    })?;
    let src_sect = &obj.sections[src_sect_idx];
    let target_off = compute_non_extern_target_offset(
        src_sect,
        atom_sect_offset + reloc.offset as u64,
        reloc,
        target_sect.addr,
        explicit_addend,
    );
    let (atom_idx, off) = resolved
        .find_atom_for_section_offset(obj_idx, target_sect_idx, target_off)
        .ok_or_else(|| {
            LinkerError::Internal(format!(
                "section-relative target ({}, +{}) not found in '{}'",
                target_sect.sectname,
                target_off,
                obj.display_name()
            ))
        })?;
    let target_atom = &resolved.atoms[atom_idx];
    Ok(RelocTarget::LocalAddress {
        vmaddr: layout.atom_placements[atom_idx].vmaddr + off,
        is_tlv_template: is_tlv_template_atom(target_atom),
        is_absolute: false,
        name: &target_sect.sectname,
    })
}

fn lookup_got_addr<'a>(
    resolved: &'a ResolvedLink,
    layout: &Layout,
    obj_idx: usize,
    reloc: &Reloc,
) -> Result<(u64, &'a str)> {
    let obj = &resolved.objects[obj_idx];
    let sym = obj.symbols.get(reloc.symbol_or_section as usize).ok_or_else(|| {
        LinkerError::Internal(format!(
            "GOT relocation symbol index {} out of bounds in '{}'",
            reloc.symbol_or_section,
            obj.display_name()
        ))
    })?;
    let got_idx = if sym.is_external() {
        layout.got_global_map.get(sym.name.as_str()).copied()
    } else if let Some(sect_idx) = sym.section_index() {
        let (atom_idx, offset) = resolved
            .find_atom_for_section_offset(obj_idx, sect_idx, sym.section_offset)
            .ok_or_else(|| {
                LinkerError::Internal(format!(
                    "local GOT symbol '{}' not found in '{}'",
                    sym.name,
                    obj.display_name()
                ))
            })?;
        layout.got_local_map.get(&(atom_idx, offset)).copied()
    } else {
        layout.got_global_map.get(sym.name.as_str()).copied()
    };
    let got_idx = got_idx.ok_or_else(|| {
        LinkerError::Internal(format!(
            "missing GOT entry for '{}' in '{}'",
            sym.name,
            obj.display_name()
        ))
    })?;
    Ok((layout.got_entries[got_idx].vmaddr, &sym.name))
}

fn is_tlv_template_atom(atom: &Atom) -> bool {
    let stype = atom.flags & 0xff;
    stype == S_THREAD_LOCAL_REGULAR
        || stype == S_THREAD_LOCAL_ZEROFILL
        || atom.sectname == "__thread_data"
        || atom.sectname == "__thread_bss"
}

fn resolve_global_vmaddr(gsym: &GlobalSymbol, layout: &Layout) -> u64 {
    match gsym {
        GlobalSymbol::Defined {
            atom_idx,
            atom_offset,
            ..
        } => layout.atom_placements[*atom_idx].vmaddr + *atom_offset,
        GlobalSymbol::Common { atom_idx, .. } => layout.atom_placements[*atom_idx].vmaddr,
        GlobalSymbol::Absolute { value, .. } => *value,
        GlobalSymbol::LinkerDefined { kind } => resolve_linker_symbol(kind, layout),
        _ => 0,
    }
}

fn resolve_linker_symbol(kind: &LinkerSymbolKind, layout: &Layout) -> u64 {
    match kind {
        LinkerSymbolKind::MachHeader => layout.text_vmaddr(),
        LinkerSymbolKind::ObjcMsgSendStub(sel) => layout
            .objc_stub_map
            .get(sel)
            .map(|&idx| layout.objc_stubs[idx].stub_vmaddr)
            .unwrap_or(0),
        LinkerSymbolKind::SectionStart(seg, sect) => {
            if let Some(&(addr, _)) = layout.section_ranges.get(&(seg.clone(), sect.clone())) {
                addr
            } else {
                let (cseg, csect) = crate::linker::layout::canonical_output_section(seg, sect);
                layout
                    .section_ranges
                    .get(&(cseg.to_string(), csect.to_string()))
                    .map(|&(addr, _)| addr)
                    .unwrap_or(0)
            }
        }
        LinkerSymbolKind::SectionEnd(seg, sect) => {
            if let Some(&(addr, size)) = layout.section_ranges.get(&(seg.clone(), sect.clone())) {
                addr + size
            } else {
                let (cseg, csect) = crate::linker::layout::canonical_output_section(seg, sect);
                layout
                    .section_ranges
                    .get(&(cseg.to_string(), csect.to_string()))
                    .map(|&(addr, size)| addr + size)
                    .unwrap_or(0)
            }
        }
        LinkerSymbolKind::SegmentStart(seg) => layout
            .segments
            .iter()
            .find(|s| s.name == *seg)
            .map(|s| s.vmaddr)
            .unwrap_or(0),
        LinkerSymbolKind::SegmentEnd(seg) => layout
            .segments
            .iter()
            .find(|s| s.name == *seg)
            .map(|s| s.vmaddr + s.vmsize)
            .unwrap_or(0),
    }
}

fn read_signed_field(buf: &[u8], off: usize, length: u8) -> i64 {
    match length {
        3 => i64::from_le_bytes(buf[off..off + 8].try_into().unwrap()),
        2 => i32::from_le_bytes(buf[off..off + 4].try_into().unwrap()) as i64,
        1 => i16::from_le_bytes(buf[off..off + 2].try_into().unwrap()) as i64,
        _ => buf[off] as i8 as i64,
    }
}

fn write_field(buf: &mut [u8], off: usize, length: u8, val: u64) {
    match length {
        3 => buf[off..off + 8].copy_from_slice(&val.to_le_bytes()),
        2 => buf[off..off + 4].copy_from_slice(&(val as u32).to_le_bytes()),
        1 => buf[off..off + 2].copy_from_slice(&(val as u16).to_le_bytes()),
        _ => buf[off] = val as u8,
    }
}

// ============================================================================
// Exports Trie, Function Starts, Symtab & Dysymtab
// ============================================================================

fn collect_exports<'a>(
    config: &LinkerConfig,
    resolved: &'a ResolvedLink,
    layout: &Layout,
    sorted_global_names: &[&'a str],
) -> Vec<ExportEntry<'a>> {
    let text_vmaddr = layout.text_vmaddr();
    let mut entries = Vec::with_capacity(sorted_global_names.len() + 1);

    if config.output_kind == OutputKind::Executable {
        entries.push(ExportEntry {
            name: "__mh_execute_header",
            address: 0,
            flags: EXPORT_SYMBOL_FLAGS_KIND_REGULAR,
        });
    }

    for &name in sorted_global_names {
        if resolved.unexported_symbols.contains(name) {
            continue;
        }
        let gsym = &resolved.globals[name];
        let should_export = match &resolved.explicit_exports {
            Some(set) => set.contains(name),
            None => match gsym {
                GlobalSymbol::Defined { private_extern, .. } => !*private_extern,
                GlobalSymbol::Common { .. } => true,
                GlobalSymbol::Absolute { private_extern, .. } => !*private_extern,
                _ => false,
            },
        };
        if !should_export {
            continue;
        }

        match gsym {
            GlobalSymbol::Defined {
                atom_idx,
                atom_offset,
                weak,
                is_tlv,
                ..
            } => {
                if !resolved.atoms[*atom_idx].live {
                    continue;
                }
                let addr = (layout.atom_placements[*atom_idx].vmaddr + *atom_offset)
                    .wrapping_sub(text_vmaddr);
                let mut flags = if *is_tlv {
                    EXPORT_SYMBOL_FLAGS_KIND_THREAD_LOCAL
                } else {
                    EXPORT_SYMBOL_FLAGS_KIND_REGULAR
                };
                if *weak {
                    flags |= EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION;
                }
                entries.push(ExportEntry {
                    name,
                    address: addr,
                    flags,
                });
            }
            GlobalSymbol::Common { atom_idx, .. } => {
                if !resolved.atoms[*atom_idx].live {
                    continue;
                }
                let addr = layout.atom_placements[*atom_idx]
                    .vmaddr
                    .wrapping_sub(text_vmaddr);
                entries.push(ExportEntry {
                    name,
                    address: addr,
                    flags: EXPORT_SYMBOL_FLAGS_KIND_REGULAR,
                });
            }
            GlobalSymbol::Absolute { value, weak, .. } => {
                let mut flags = EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE;
                if *weak {
                    flags |= EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION;
                }
                entries.push(ExportEntry {
                    name,
                    address: *value,
                    flags,
                });
            }
            _ => {}
        }
    }

    entries
}

fn build_function_starts_payload(resolved: &ResolvedLink, layout: &Layout) -> Vec<u8> {
    let text_vmaddr = layout.text_vmaddr();
    let mut offsets = Vec::new();
    for gsym in resolved.globals.values() {
        if let GlobalSymbol::Defined {
            atom_idx,
            atom_offset,
            ..
        } = gsym
        {
            let atom = &resolved.atoms[*atom_idx];
            if atom.live && atom.segname == "__TEXT" && atom.sectname == "__text" {
                let off = (layout.atom_placements[*atom_idx].vmaddr + *atom_offset)
                    .wrapping_sub(text_vmaddr);
                offsets.push(off);
            }
        }
    }
    // Include local defined functions in `__TEXT,__text` for complete stack backtraces.
    for (obj_idx, obj) in resolved.objects.iter().enumerate() {
        for sym in &obj.symbols {
            if sym.is_stab() || sym.is_external() || !sym.is_defined() || sym.name.is_empty() {
                continue;
            }
            if sym.name.starts_with('L') || sym.name.starts_with('l') {
                continue;
            }
            if let Some(sect_idx) = sym.section_index() {
                if let Some((atom_idx, atom_off)) =
                    resolved.find_atom_for_section_offset(obj_idx, sect_idx, sym.section_offset)
                {
                    let atom = &resolved.atoms[atom_idx];
                    if atom.live && atom.segname == "__TEXT" && atom.sectname == "__text" {
                        let off = (layout.atom_placements[atom_idx].vmaddr + atom_off)
                            .wrapping_sub(text_vmaddr);
                        offsets.push(off);
                    }
                }
            }
        }
    }
    fixups::build_function_starts(offsets)
}

struct SymtabBuild {
    symtab_bytes: Vec<u8>,
    indirect_bytes: Vec<u8>,
    strtab_bytes: Vec<u8>,
    nsyms: u32,
    nindirectsyms: u32,
    dysym: DysymtabCommand,
}

fn build_symtab(
    config: &LinkerConfig,
    resolved: &ResolvedLink,
    layout: &Layout,
    sorted_global_names: &[&str],
) -> (SymtabBuild, u32, u32) {
    let mut strtab: Vec<u8> = Vec::with_capacity(resolved.globals.len() * 32 + 256);
    strtab.push(0); // index 0 is empty string
    let mut add_str = |s: &str| -> u32 {
        let off = strtab.len() as u32;
        strtab.extend_from_slice(s.as_bytes());
        strtab.push(0);
        off
    };

    let mut locals: Vec<Nlist64> = Vec::new();
    let mut extdefs: Vec<Nlist64> = Vec::with_capacity(sorted_global_names.len());
    let mut undefs: Vec<Nlist64> = Vec::new();
    let mut sym_name_to_idx: FxHashMap<&str, u32> =
        FxHashMap::with_capacity_and_hasher(sorted_global_names.len(), Default::default());

    // 0. Emit Apple STAB debug map (`N_OSO` / `N_BNSYM` / `N_FUN` / `N_ENSYM` / `N_GSYM` / `N_STSYM` / `N_SO`)
    //    for `dsymutil`, `lldb`, and `atos` unless `-S` (`strip_debug`) is set.
    if !config.strip_debug {
        emit_debug_map_stabs(resolved, layout, &mut add_str, &mut locals);
    }

    if !config.strip_local {
        for (obj_idx, obj) in resolved.objects.iter().enumerate() {
            for sym in &obj.symbols {
                if sym.is_stab() || sym.is_external() || !sym.is_defined() || sym.name.is_empty() {
                    continue;
                }
                if sym.name.starts_with('L') || sym.name.starts_with('l') {
                    continue;
                }
                let Some(sect_idx) = sym.section_index() else {
                    continue;
                };
                let Some((atom_idx, atom_off)) =
                    resolved.find_atom_for_section_offset(obj_idx, sect_idx, sym.section_offset)
                else {
                    continue;
                };
                if !resolved.atoms[atom_idx].live {
                    continue;
                }
                let p = layout.atom_placements[atom_idx];
                let n_strx = add_str(&sym.name);
                locals.push(Nlist64 {
                    n_strx,
                    n_type: N_SECT,
                    n_sect: p.output_sect_ordinal,
                    n_desc: sym.n_desc,
                    n_value: p.vmaddr + atom_off,
                });
            }
        }
    }

    let mut extdef_entries: Vec<(&str, Nlist64)> = Vec::with_capacity(sorted_global_names.len());
    let mut undef_entries: Vec<(&str, Nlist64)> = Vec::new();

    for &name in sorted_global_names {
        match &resolved.globals[name] {
            GlobalSymbol::Defined {
                atom_idx,
                atom_offset,
                weak,
                private_extern,
                ..
            } => {
                if !resolved.atoms[*atom_idx].live {
                    continue;
                }
                let p = layout.atom_placements[*atom_idx];
                let mut n_type = N_SECT | N_EXT;
                if *private_extern {
                    n_type |= N_PEXT;
                }
                let n_desc = if *weak { N_WEAK_DEF } else { 0 };
                let n_strx = add_str(name);
                let nl = Nlist64 {
                    n_strx,
                    n_type,
                    n_sect: p.output_sect_ordinal,
                    n_desc,
                    n_value: p.vmaddr + *atom_offset,
                };
                if *private_extern {
                    locals.push(nl);
                } else {
                    extdef_entries.push((name, nl));
                }
            }
            GlobalSymbol::Common { atom_idx, .. } => {
                if !resolved.atoms[*atom_idx].live {
                    continue;
                }
                let p = layout.atom_placements[*atom_idx];
                let n_strx = add_str(name);
                extdef_entries.push((
                    name,
                    Nlist64 {
                        n_strx,
                        n_type: N_SECT | N_EXT,
                        n_sect: p.output_sect_ordinal,
                        n_desc: 0,
                        n_value: p.vmaddr,
                    },
                ));
            }
            GlobalSymbol::Absolute {
                value,
                weak,
                private_extern,
            } => {
                let n_strx = add_str(name);
                let mut n_type = N_ABS | N_EXT;
                if *private_extern {
                    n_type |= N_PEXT;
                }
                let nl = Nlist64 {
                    n_strx,
                    n_type,
                    n_sect: NO_SECT,
                    n_desc: if *weak { N_WEAK_DEF } else { 0 },
                    n_value: *value,
                };
                if *private_extern {
                    locals.push(nl);
                } else {
                    extdef_entries.push((name, nl));
                }
            }
            GlobalSymbol::Dylib {
                dylib_idx,
                weak_def,
                ..
            } => {
                let ordinal = resolved
                    .dylib_to_ordinal
                    .get(dylib_idx)
                    .copied()
                    .unwrap_or(1);
                let n_strx = add_str(name);
                let mut nl = Nlist64 {
                    n_strx,
                    n_type: N_UNDF | N_EXT,
                    n_sect: NO_SECT,
                    n_desc: if *weak_def { N_WEAK_REF } else { 0 },
                    n_value: 0,
                };
                nl.set_library_ordinal(ordinal);
                undef_entries.push((name, nl));
            }
            GlobalSymbol::DynamicLookup { weak_ref } => {
                let n_strx = add_str(name);
                let mut nl = Nlist64 {
                    n_strx,
                    n_type: N_UNDF | N_EXT,
                    n_sect: NO_SECT,
                    n_desc: if *weak_ref { N_WEAK_REF } else { 0 },
                    n_value: 0,
                };
                nl.set_library_ordinal(DYNAMIC_LOOKUP_ORDINAL);
                undef_entries.push((name, nl));
            }
            GlobalSymbol::LinkerDefined { .. } | GlobalSymbol::Undefined { .. } => {}
        }
    }

    let ilocalsym = 0u32;
    let nlocalsym = locals.len() as u32;
    let iextdefsym = nlocalsym;
    let nextdefsym = extdef_entries.len() as u32;
    let iundefsym = iextdefsym + nextdefsym;
    let nundefsym = undef_entries.len() as u32;

    for (i, (name, nl)) in extdef_entries.into_iter().enumerate() {
        sym_name_to_idx.insert(name, iextdefsym + i as u32);
        extdefs.push(nl);
    }
    for (i, (name, nl)) in undef_entries.into_iter().enumerate() {
        sym_name_to_idx.insert(name, iundefsym + i as u32);
        undefs.push(nl);
    }

    let mut indirect_syms: Vec<u32> =
        Vec::with_capacity(layout.stub_entries.len() + layout.got_entries.len());
    let stubs_indirect_start = indirect_syms.len() as u32;
    for stub in &layout.stub_entries {
        let idx = sym_name_to_idx
            .get(stub.symbol_name.as_str())
            .copied()
            .unwrap_or(INDIRECT_SYMBOL_LOCAL);
        indirect_syms.push(idx);
    }
    let got_indirect_start = indirect_syms.len() as u32;
    for got in &layout.got_entries {
        let idx = match &got.target {
            GotTarget::GlobalSymbol(name) => sym_name_to_idx
                .get(name.as_str())
                .copied()
                .unwrap_or(INDIRECT_SYMBOL_LOCAL),
            GotTarget::LocalAtom { .. } => INDIRECT_SYMBOL_LOCAL,
        };
        indirect_syms.push(idx);
    }

    let nsyms = nlocalsym + nextdefsym + nundefsym;
    let mut symtab_bytes = Vec::with_capacity((nsyms as usize) * Nlist64::SIZE);
    for nl in locals.iter().chain(extdefs.iter()).chain(undefs.iter()) {
        nl.write_to(&mut symtab_bytes);
    }

    let mut indirect_bytes = Vec::with_capacity(align_up_usize(indirect_syms.len() * 4, 8));
    for idx in &indirect_syms {
        write_u32_le(&mut indirect_bytes, *idx);
    }
    let aligned_indirect = align_up_usize(indirect_bytes.len(), 8);
    indirect_bytes.resize(aligned_indirect, 0);

    let aligned_strtab = align_up_usize(strtab.len(), 8);
    strtab.resize(aligned_strtab, 0);

    let mut dysym = DysymtabCommand::new();
    dysym.ilocalsym = ilocalsym;
    dysym.nlocalsym = nlocalsym;
    dysym.iextdefsym = iextdefsym;
    dysym.nextdefsym = nextdefsym;
    dysym.iundefsym = iundefsym;
    dysym.nundefsym = nundefsym;
    dysym.nindirectsyms = indirect_syms.len() as u32;

    (
        SymtabBuild {
            symtab_bytes,
            indirect_bytes,
            strtab_bytes: strtab,
            nsyms,
            nindirectsyms: indirect_syms.len() as u32,
            dysym,
        },
        stubs_indirect_start,
        got_indirect_start,
    )
}

// ============================================================================
// Mach-O Header & Load Commands Serialization
// ============================================================================

fn estimate_header_space(config: &LinkerConfig, resolved: &ResolvedLink) -> u64 {
    let mut size: usize = 4096;
    for &d_idx in &resolved.used_dylibs {
        size += DylibCommand::HEADER_SIZE + resolved.dylibs[d_idx].install_name.len() + 16;
    }
    for rp in &config.rpaths {
        size += RpathCommand::HEADER_SIZE + rp.len() + 16;
    }
    if config.headerpad_max_install_names {
        size += 1024;
    }
    if let Some(pad) = config.headerpad {
        size += pad as usize;
    }
    align_up(size as u64, 16)
}

fn measure_header_and_cmds(
    config: &LinkerConfig,
    resolved: &ResolvedLink,
    layout: &Layout,
) -> u64 {
    let mut total = MachHeader64::SIZE;
    for seg in &layout.segments {
        total += SegmentCommand64::SIZE + seg.sections.len() * Section64::SIZE;
    }
    total += LinkeditDataCommand::SIZE; // LC_DYLD_CHAINED_FIXUPS
    total += LinkeditDataCommand::SIZE; // LC_DYLD_EXPORTS_TRIE
    total += SymtabCommand::SIZE;
    total += DysymtabCommand::SIZE;
    match config.output_kind {
        OutputKind::Executable => {
            total += DylinkerCommand::load_dyld().cmdsize as usize;
            total += EntryPointCommand::SIZE;
        }
        OutputKind::Dylib => {
            let id_name = dylib_install_name(config);
            total += DylibCommand::new(
                LC_ID_DYLIB,
                id_name,
                encode_version(1, 0, 0),
                encode_version(1, 0, 0),
            )
            .cmdsize as usize;
        }
        OutputKind::Bundle => {}
    }
    if !config.no_uuid {
        total += UuidCommand::SIZE;
    }
    total += BuildVersionCommand::HEADER_SIZE + BuildToolVersion::SIZE;
    total += SourceVersionCommand::SIZE;
    for &d_idx in &resolved.used_dylibs {
        let d = &resolved.dylibs[d_idx];
        total += DylibCommand::new(
            LC_LOAD_DYLIB,
            &d.install_name,
            d.current_version,
            d.compatibility_version,
        )
        .cmdsize as usize;
    }
    for rp in &config.rpaths {
        total += RpathCommand::new(rp).cmdsize as usize;
    }
    total += LinkeditDataCommand::SIZE; // LC_FUNCTION_STARTS
    total += LinkeditDataCommand::SIZE; // LC_DATA_IN_CODE
    if config.adhoc_codesign {
        total += LinkeditDataCommand::SIZE; // LC_CODE_SIGNATURE
    }
    total as u64
}

#[allow(clippy::too_many_arguments)]
fn serialize_header_and_cmds(
    config: &LinkerConfig,
    resolved: &ResolvedLink,
    layout: &Layout,
    symtab_cmd: &SymtabCommand,
    dysym_cmd: &DysymtabCommand,
    uuid: Option<[u8; 16]>,
    fixups_range: (u32, u32),
    exports_range: (u32, u32),
    func_starts_range: (u32, u32),
    data_in_code_range: (u32, u32),
    codesig_range: (u32, u32),
) -> Result<(Vec<u8>, Option<usize>)> {
    let mut cmds = Vec::new();
    let mut ncmds: u32 = 0;
    let mut uuid_field_offset: Option<usize> = None;

    // 1. LC_SEGMENT_64 commands
    for seg in &layout.segments {
        let mut sc = SegmentCommand64::new(&seg.name, seg.sections.len() as u32);
        sc.vmaddr = seg.vmaddr;
        sc.vmsize = seg.vmsize;
        sc.fileoff = seg.fileoff;
        sc.filesize = seg.filesize;
        sc.maxprot = seg.maxprot;
        sc.initprot = seg.initprot;
        sc.flags = seg.flags;
        sc.write_to(&mut cmds);

        for sect in &seg.sections {
            let mut s64 = Section64::new(&sect.segname, &sect.sectname);
            s64.addr = sect.vmaddr;
            s64.size = sect.size;
            s64.offset = sect.file_offset as u32;
            s64.align = sect.align_pow2;
            s64.flags = sect.flags;
            s64.reserved1 = sect.reserved1;
            s64.reserved2 = sect.reserved2;
            s64.write_to(&mut cmds);
        }
        ncmds += 1;
    }

    // 2. LC_DYLD_CHAINED_FIXUPS
    LinkeditDataCommand::new(LC_DYLD_CHAINED_FIXUPS, fixups_range.0, fixups_range.1)
        .write_to(&mut cmds);
    ncmds += 1;

    // 3. LC_DYLD_EXPORTS_TRIE
    LinkeditDataCommand::new(LC_DYLD_EXPORTS_TRIE, exports_range.0, exports_range.1)
        .write_to(&mut cmds);
    ncmds += 1;

    // 4. LC_SYMTAB & LC_DYSYMTAB
    symtab_cmd.write_to(&mut cmds);
    ncmds += 1;
    dysym_cmd.write_to(&mut cmds);
    ncmds += 1;

    // 5. LC_LOAD_DYLINKER (executables) or LC_ID_DYLIB (dylibs); bundles emit neither.
    match config.output_kind {
        OutputKind::Executable => {
            DylinkerCommand::load_dyld().write_to(&mut cmds);
            ncmds += 1;
        }
        OutputKind::Dylib => {
            let id_name = dylib_install_name(config);
            let cur_ver = config
                .current_version
                .unwrap_or_else(|| encode_version(1, 0, 0));
            let compat_ver = config
                .compatibility_version
                .unwrap_or_else(|| encode_version(1, 0, 0));
            DylibCommand::new(LC_ID_DYLIB, id_name, cur_ver, compat_ver).write_to(&mut cmds);
            ncmds += 1;
        }
        OutputKind::Bundle => {}
    }

    // 6. LC_UUID (omitted when `-no_uuid` is passed)
    if let Some(uuid_bytes) = uuid {
        uuid_field_offset = Some(MachHeader64::SIZE + cmds.len() + 8);
        UuidCommand::new(uuid_bytes).write_to(&mut cmds);
        ncmds += 1;
    }

    // 7. LC_BUILD_VERSION
    BuildVersionCommand::new(
        config.platform_version.platform,
        config.platform_version.min_os,
        config.platform_version.sdk_version,
        vec![BuildToolVersion {
            tool: TOOL_LD,
            version: encode_version(1, 0, 0),
        }],
    )
    .write_to(&mut cmds);
    ncmds += 1;

    // 8. LC_SOURCE_VERSION
    SourceVersionCommand::new(0).write_to(&mut cmds);
    ncmds += 1;

    // 9. LC_MAIN (for executables)
    if config.output_kind == OutputKind::Executable {
        let entry_sym = resolved.globals.get(&config.entry_symbol).ok_or_else(|| {
            LinkerError::UndefinedSymbol {
                name: config.entry_symbol.clone(),
                referenced_from: vec!["<entry point>".to_string()],
            }
        })?;
        let entry_vmaddr = resolve_global_vmaddr(entry_sym, layout);
        let entryoff = entry_vmaddr.wrapping_sub(layout.text_vmaddr());
        EntryPointCommand::new(entryoff, 0).write_to(&mut cmds);
        ncmds += 1;
    }

    // 10. LC_LOAD_DYLIB / LC_LOAD_WEAK_DYLIB / LC_REEXPORT_DYLIB
    for &d_idx in &resolved.used_dylibs {
        let d = &resolved.dylibs[d_idx];
        let cmd = if resolved.reexport_dylib_indices.contains(&d_idx) {
            LC_REEXPORT_DYLIB
        } else if d.is_weak_library {
            LC_LOAD_WEAK_DYLIB
        } else {
            LC_LOAD_DYLIB
        };
        DylibCommand::new(cmd, &d.install_name, d.current_version, d.compatibility_version)
            .write_to(&mut cmds);
        ncmds += 1;
    }

    // 11. LC_RPATH
    for rp in &config.rpaths {
        RpathCommand::new(rp).write_to(&mut cmds);
        ncmds += 1;
    }

    // 12. LC_FUNCTION_STARTS & LC_DATA_IN_CODE
    LinkeditDataCommand::new(LC_FUNCTION_STARTS, func_starts_range.0, func_starts_range.1)
        .write_to(&mut cmds);
    ncmds += 1;

    LinkeditDataCommand::new(LC_DATA_IN_CODE, data_in_code_range.0, data_in_code_range.1)
        .write_to(&mut cmds);
    ncmds += 1;

    // 13. LC_CODE_SIGNATURE (must be last)
    if config.adhoc_codesign {
        LinkeditDataCommand::new(LC_CODE_SIGNATURE, codesig_range.0, codesig_range.1)
            .write_to(&mut cmds);
        ncmds += 1;
    }

    let filetype = match config.output_kind {
        OutputKind::Executable => MH_EXECUTE,
        OutputKind::Dylib => MH_DYLIB,
        OutputKind::Bundle => MH_BUNDLE,
    };
    let mut flags = MH_DYLDLINK;
    if !config.flat_namespace {
        flags |= MH_TWOLEVEL;
    }
    if !resolved.has_dynamic_lookup {
        flags |= MH_NOUNDEFS;
    } else {
        flags |= MH_BINDS_TO_WEAK;
    }
    if config.output_kind == OutputKind::Executable && config.pie {
        flags |= MH_PIE;
    }
    if layout.has_tlv_descriptors {
        flags |= MH_HAS_TLV_DESCRIPTORS;
    }

    let mut hdr = MachHeader64::new_arm64(filetype, flags);
    hdr.ncmds = ncmds;
    hdr.sizeofcmds = cmds.len() as u32;

    let mut out = Vec::with_capacity(MachHeader64::SIZE + cmds.len());
    hdr.write_to(&mut out);
    out.extend_from_slice(&cmds);
    Ok((out, uuid_field_offset))
}

fn dylib_install_name(config: &LinkerConfig) -> String {
    if let Some(ref name) = config.install_name {
        return name.clone();
    }
    config
        .output_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("libout.dylib")
        .to_string()
}

fn output_identifier(path: &Path) -> String {
    path.file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("a.out")
        .to_string()
}

/// Emit Apple `dsymutil`/`lldb`/`atos`-compatible STAB debug map entries into `locals`
/// for every input object containing `__DWARF` debug info and at least one live symbol.
fn emit_debug_map_stabs<F>(
    resolved: &ResolvedLink,
    layout: &Layout,
    add_str: &mut F,
    locals: &mut Vec<Nlist64>,
) where
    F: FnMut(&str) -> u32,
{
    for (obj_idx, obj) in resolved.objects.iter().enumerate() {
        if !obj.has_debug_info {
            continue;
        }

        struct LiveSym<'a> {
            name: &'a str,
            vmaddr: u64,
            size: u64,
            sect_ord: u8,
            is_text: bool,
            is_external: bool,
            is_zerofill: bool,
        }

        let mut live_syms: Vec<LiveSym<'_>> = Vec::new();
        for sym in &obj.symbols {
            if sym.is_stab() || !sym.is_defined() || sym.name.is_empty() {
                continue;
            }
            if !sym.is_external() && (sym.name.starts_with('L') || sym.name.starts_with('l')) {
                continue;
            }
            let (atom_idx, atom_off) = if sym.is_external() {
                match resolved.globals.get(&sym.name) {
                    Some(GlobalSymbol::Defined {
                        obj_idx: win_obj,
                        atom_idx,
                        atom_offset,
                        ..
                    }) if *win_obj == obj_idx => (*atom_idx, *atom_offset),
                    _ => continue,
                }
            } else {
                let Some(sect_idx) = sym.section_index() else {
                    continue;
                };
                let Some(found) =
                    resolved.find_atom_for_section_offset(obj_idx, sect_idx, sym.section_offset)
                else {
                    continue;
                };
                found
            };

            let atom = &resolved.atoms[atom_idx];
            if !atom.live {
                continue;
            }
            let p = layout.atom_placements[atom_idx];
            let vmaddr = p.vmaddr + atom_off;
            let size = atom.size.saturating_sub(atom_off);
            let is_text = atom.segname.as_ref() == "__TEXT" && atom.sectname.as_ref() == "__text";
            live_syms.push(LiveSym {
                name: &sym.name,
                vmaddr,
                size,
                sect_ord: p.output_sect_ordinal,
                is_text,
                is_external: sym.is_external(),
                is_zerofill: atom.is_zerofill,
            });
        }

        if live_syms.is_empty() {
            continue;
        }

        // Open CU with `N_SO` (source dir) + `N_OSO` (canonical absolute path, with `(member.o)` for archives).
        let abs_path = std::fs::canonicalize(&obj.path).unwrap_or_else(|_| obj.path.clone());
        if let Some(dir) = abs_path.parent() {
            let mut dir_str = dir.to_string_lossy().into_owned();
            if !dir_str.ends_with('/') {
                dir_str.push('/');
            }
            let dir_strx = add_str(&dir_str);
            locals.push(Nlist64 {
                n_strx: dir_strx,
                n_type: N_SO,
                n_sect: 0,
                n_desc: 0,
                n_value: 0,
            });
        }
        let oso_name = match &obj.member_name {
            Some(member) => format!("{}({})", abs_path.display(), member),
            None => abs_path.display().to_string(),
        };
        let oso_strx = add_str(&oso_name);
        locals.push(Nlist64 {
            n_strx: oso_strx,
            n_type: N_OSO,
            n_sect: 0,
            n_desc: 1,
            n_value: obj.mtime as u64,
        });

        for s in &live_syms {
            if s.is_text {
                let fn_strx = add_str(s.name);
                // 1. N_BNSYM
                locals.push(Nlist64 {
                    n_strx: 0,
                    n_type: N_BNSYM,
                    n_sect: s.sect_ord,
                    n_desc: 0,
                    n_value: s.vmaddr,
                });
                // 2. N_FUN (symbol name & start address)
                locals.push(Nlist64 {
                    n_strx: fn_strx,
                    n_type: N_FUN,
                    n_sect: s.sect_ord,
                    n_desc: 0,
                    n_value: s.vmaddr,
                });
                // 3. N_FUN (size entry)
                locals.push(Nlist64 {
                    n_strx: 0,
                    n_type: N_FUN,
                    n_sect: 0,
                    n_desc: 0,
                    n_value: s.size,
                });
                // 4. N_ENSYM
                locals.push(Nlist64 {
                    n_strx: 0,
                    n_type: N_ENSYM,
                    n_sect: s.sect_ord,
                    n_desc: 0,
                    n_value: s.vmaddr,
                });
            } else if s.is_external {
                let strx = add_str(s.name);
                locals.push(Nlist64 {
                    n_strx: strx,
                    n_type: N_GSYM,
                    n_sect: 0,
                    n_desc: 0,
                    n_value: 0,
                });
            } else {
                let strx = add_str(s.name);
                locals.push(Nlist64 {
                    n_strx: strx,
                    n_type: if s.is_zerofill { N_LCSYM } else { N_STSYM },
                    n_sect: s.sect_ord,
                    n_desc: 0,
                    n_value: s.vmaddr,
                });
            }
        }

        // Close CU: N_SO
        locals.push(Nlist64 {
            n_strx: 0,
            n_type: N_SO,
            n_sect: 1,
            n_desc: 0,
            n_value: 0,
        });
    }
}

/// Write an Apple `ld64`-compatible `-map <file>` link map.
fn write_map_file(
    map_path: &Path,
    config: &LinkerConfig,
    resolved: &ResolvedLink,
    layout: &Layout,
) -> Result<()> {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(8192);
    let _ = writeln!(s, "# Path: {}", config.output_path.display());
    let _ = writeln!(s, "# Arch: {}", config.arch);
    let _ = writeln!(s, "# Object files:");
    for (idx, obj) in resolved.objects.iter().enumerate() {
        let _ = writeln!(s, "[{:3}] {}", idx, obj.display_name());
    }
    let _ = writeln!(s, "# Sections:");
    let _ = writeln!(s, "# Address\tSize\t\tSegment\tSection");
    for seg in &layout.segments {
        for sect in &seg.sections {
            let _ = writeln!(
                s,
                "0x{:08X}\t0x{:08X}\t{}\t{}",
                sect.vmaddr, sect.size, sect.segname, sect.sectname
            );
        }
    }
    let _ = writeln!(s, "# Symbols:");
    let _ = writeln!(s, "# Address\tSize\t\tFile  Name");
    let mut syms: Vec<(u64, u64, usize, &str)> = Vec::new();
    for (name, gsym) in &resolved.globals {
        match gsym {
            GlobalSymbol::Defined {
                obj_idx,
                atom_idx,
                atom_offset,
                ..
            } => {
                let atom = &resolved.atoms[*atom_idx];
                if atom.live {
                    let addr = layout.atom_placements[*atom_idx].vmaddr + *atom_offset;
                    syms.push((addr, atom.size.saturating_sub(*atom_offset), *obj_idx, name));
                }
            }
            GlobalSymbol::Common {
                obj_idx,
                size,
                atom_idx,
                ..
            } => {
                if resolved.atoms[*atom_idx].live {
                    let addr = layout.atom_placements[*atom_idx].vmaddr;
                    syms.push((addr, *size, *obj_idx, name));
                }
            }
            _ => {}
        }
    }
    syms.sort_by_key(|&(addr, _, _, name)| (addr, name));
    for (addr, size, obj_idx, name) in syms {
        let _ = writeln!(s, "0x{:08X}\t0x{:08X}\t[{:3}] {}", addr, size, obj_idx, name);
    }

    std::fs::write(map_path, s).map_err(|e| LinkerError::io(map_path, e))
}

/// Derive a deterministic 16-byte RFC 4122 UUID by hashing the header page(s) (with zeroed UUID)
/// concatenated with the already-computed 4 KiB code-signature SHA-256 digests of the remaining pages.
fn derive_uuid_from_header_and_digests(header_pages_bytes: &[u8], body_digests: &[u8]) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(header_pages_bytes);
    hasher.update(body_digests);
    let hash = hasher.finalize();
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&hash[..16]);
    uuid[6] = (uuid[6] & 0x0f) | 0x50;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
    uuid
}

/// Compute a deterministic 16-byte RFC 4122 UUID in parallel using hardware-accelerated SHA-256.
fn compute_deterministic_uuid(data: &[u8], max_threads: usize) -> [u8; 16] {
    const CHUNK_SIZE: usize = 256 * 1024;
    let hash = if max_threads <= 1 || data.len() <= CHUNK_SIZE * 2 {
        sha256(data)
    } else {
        let num_chunks = data.len().div_ceil(CHUNK_SIZE);
        let num_threads = max_threads.min(num_chunks);
        let chunks_per_thread = num_chunks.div_ceil(num_threads);
        let mut chunk_hashes = vec![[0u8; 32]; num_chunks];
        std::thread::scope(|scope| {
            for (t_idx, out_slice) in chunk_hashes.chunks_mut(chunks_per_thread).enumerate() {
                let start_chunk = t_idx * chunks_per_thread;
                scope.spawn(move || {
                    for (j, out_h) in out_slice.iter_mut().enumerate() {
                        let start = (start_chunk + j) * CHUNK_SIZE;
                        let end = (start + CHUNK_SIZE).min(data.len());
                        *out_h = sha256(&data[start..end]);
                    }
                });
            }
        });
        let mut final_hasher = Sha256::new();
        for h in &chunk_hashes {
            final_hasher.update(h);
        }
        final_hasher.finalize()
    };

    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&hash[..16]);
    uuid[6] = (uuid[6] & 0x0f) | 0x50;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
    uuid
}
