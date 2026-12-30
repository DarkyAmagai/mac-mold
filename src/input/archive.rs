//! BSD / GNU static archive (`.a`) and Rust `.rlib` parser.
//!
//! Supports:
//! - Standard `!<arch>\n` magic (and fat/universal archives via [`extract_arm64_slice`])
//! - Zero-copy `Arc<[u8]>` backing buffer (unextracted `.rlib` members are never copied)
//! - BSD extended member names (`#1/<len>`) and GNU extended names (`/<offset>` via `//`)
//! - `__.SYMDEF` / `__.SYMDEF SORTED` (32-bit) and `__.SYMDEF_64` / `__.SYMDEF_64 SORTED` (64-bit)
//! - Graceful skipping of non-linkable members (such as Rust's `lib.rmeta` / `lib.rmeta-link`)
//! - Fallback symbol indexing from member `LC_SYMTAB` when no `__.SYMDEF` table is present
//! - Parallel `parse_all_objects()` via `std::thread::scope` + `AtomicUsize` work-stealing

use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use crate::error::{LinkerError, Result};
use crate::hash::FxHashMap;
use crate::input::fat::{extract_arm64_slice, is_fat_binary};
use crate::input::object::{file_mtime_secs, ObjectFile};
use crate::input::InputBytes;
use crate::macho::{
    read_cstr, read_u32_le, read_u64_le, LoadCommandHeader, MachHeader64, Nlist64, Section64,
    SegmentCommand64, SymtabCommand, CPU_TYPE_ARM64, LC_SEGMENT_64, LC_SYMTAB, MH_MAGIC_64,
    MH_OBJECT, N_ABS, N_EXT, N_SECT, N_STAB, N_TYPE, N_UNDF,
};
use crate::mmap::MappedFile;

pub const ARCHIVE_MAGIC: &[u8; 8] = b"!<arch>\n";
const AR_HEADER_SIZE: usize = 60;

/// A single Mach-O object member inside an [`Archive`] (zero-copy slice into the archive buffer).
#[derive(Debug, Clone)]
pub struct ArchiveMember {
    pub name: String,
    /// Byte offset of this member's 60-byte archive header within the archive.
    pub file_offset: u64,
    /// Modification time from the archive member header (UNIX seconds, or 0).
    pub mtime: u32,
    backing: InputBytes,
    range: Range<usize>,
}

impl ArchiveMember {
    /// Zero-copy view of this member's raw Mach-O bytes.
    #[inline]
    pub fn bytes(&self) -> &[u8] {
        self.backing.get(self.range.clone()).unwrap_or(&[])
    }

    /// Parse this archive member into an [`ObjectFile`] (zero-copy from the archive backing buffer).
    pub fn parse_object(&self, archive_path: &Path) -> Result<ObjectFile> {
        let mtime = if self.mtime != 0 {
            self.mtime
        } else {
            file_mtime_secs(archive_path)
        };
        ObjectFile::parse_from_backing_with_mtime(
            self.backing.clone(),
            self.range.clone(),
            archive_path,
            Some(self.name.clone()),
            mtime,
        )
    }

    /// Parse this archive member into an [`ObjectFile`] using `archive_mtime` if the
    /// member header timestamp is 0.
    pub fn parse_object_with_archive_mtime(
        &self,
        archive_path: &Path,
        archive_mtime: u32,
    ) -> Result<ObjectFile> {
        let mtime = if self.mtime != 0 {
            self.mtime
        } else {
            archive_mtime
        };
        ObjectFile::parse_from_backing_with_mtime(
            self.backing.clone(),
            self.range.clone(),
            archive_path,
            Some(self.name.clone()),
            mtime,
        )
    }

    /// Fast scan checking if this member contains any `__objc_*` section or `_OBJC_CLASS_$_`
    /// symbol (used for `-ObjC` without paying full `ObjectFile` parse cost).
    pub fn has_objc(&self, archive_path: &Path) -> bool {
        member_has_objc_metadata(self.bytes(), archive_path)
    }
}

/// A parsed BSD/GNU static archive (`.a`) or Rust `.rlib`.
#[derive(Debug, Clone)]
pub struct Archive {
    pub path: PathBuf,
    /// Archive file modification time (UNIX seconds) for `N_OSO` debug map stabs.
    pub mtime: u32,
    /// Mach-O object members in archive order (non-object members like `lib.rmeta` are excluded).
    pub members: Vec<ArchiveMember>,
    /// Map from exported symbol name to index in [`Self::members`] for O(1) lazy extraction.
    pub symbol_map: FxHashMap<String, usize>,
}

impl Archive {
    /// Parse an archive from a borrowed slice (supports fat/universal archives).
    pub fn parse(data: &[u8], path: &Path) -> Result<Self> {
        let slice = extract_arm64_slice(data, path)?;
        let backing = InputBytes::Owned(Arc::from(slice));
        Self::parse_from_backing(backing, path)
    }

    /// Parse an archive taking ownership of `data` to avoid copying the archive buffer.
    pub fn parse_owned(data: Vec<u8>, path: &Path) -> Result<Self> {
        let backing = if is_fat_binary(&data) {
            let slice = extract_arm64_slice(&data, path)?;
            InputBytes::Owned(Arc::from(slice))
        } else {
            InputBytes::Owned(Arc::from(data))
        };
        Self::parse_from_backing(backing, path)
    }

    /// Parse an archive directly from a read-only `mmap` buffer with zero heap copies.
    pub fn parse_mapped(mapped: Arc<MappedFile>, path: &Path) -> Result<Self> {
        let backing = if is_fat_binary(&mapped) {
            let slice = extract_arm64_slice(&mapped, path)?;
            InputBytes::Owned(Arc::from(slice))
        } else {
            InputBytes::Mmap(mapped)
        };
        Self::parse_from_backing(backing, path)
    }

    fn parse_from_backing(backing: InputBytes, path: &Path) -> Result<Self> {
        let buf: &[u8] = &backing;
        if buf.len() < ARCHIVE_MAGIC.len() || &buf[..8] != ARCHIVE_MAGIC {
            return Err(LinkerError::invalid_archive(
                path,
                "missing '!<arch>\\n' magic header",
            ));
        }

        let mut symdef_ranges: Vec<(Range<usize>, bool)> = Vec::new();
        let mut gnu_strtab: Option<&[u8]> = None;
        let mut members: Vec<ArchiveMember> = Vec::new();
        let mut offset_to_member: FxHashMap<u64, usize> = FxHashMap::default();

        let mut pos = ARCHIVE_MAGIC.len();
        while let Some(hdr_end) = pos.checked_add(AR_HEADER_SIZE) {
            if hdr_end > buf.len() {
                break;
            }
            let hdr = &buf[pos..hdr_end];
            if &hdr[58..60] != b"`\n" {
                return Err(LinkerError::invalid_archive(
                    path,
                    format!("corrupt archive member header trailer at offset {:#x}", pos),
                ));
            }

            let raw_name = std::str::from_utf8(&hdr[0..16])
                .map_err(|_| LinkerError::invalid_archive(path, "non-UTF8 member name"))?;
            let member_mtime: u32 = std::str::from_utf8(&hdr[16..28])
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .map(|v| v as u32)
                .unwrap_or(0);
            let size_str = std::str::from_utf8(&hdr[48..58])
                .map_err(|_| LinkerError::invalid_archive(path, "non-UTF8 member size"))?
                .trim();
            let member_size: usize = size_str.parse().map_err(|_| {
                LinkerError::invalid_archive(
                    path,
                    format!("invalid member size '{}' at offset {:#x}", size_str, pos),
                )
            })?;

            let payload_start = pos + AR_HEADER_SIZE;
            let payload_end = payload_start.checked_add(member_size).ok_or_else(|| {
                LinkerError::invalid_archive(path, "archive member size overflow")
            })?;
            if payload_end > buf.len() {
                return Err(LinkerError::invalid_archive(
                    path,
                    format!(
                        "archive member at offset {:#x} extends past EOF ({} > {})",
                        pos,
                        payload_end,
                        buf.len()
                    ),
                ));
            }

            let member_offset = pos as u64;

            // Advance to next member (2-byte aligned).
            pos = payload_end;
            if pos % 2 != 0 && pos < buf.len() {
                pos += 1;
            }

            // Decode member name (BSD #1/<len>, GNU /<off>, or inline).
            let (name, body_range) = if let Some(len_str) = raw_name.trim_end().strip_prefix("#1/") {
                let name_len: usize = len_str.trim().parse().map_err(|_| {
                    LinkerError::invalid_archive(
                        path,
                        format!("invalid BSD extended name length '{}'", raw_name),
                    )
                })?;
                if name_len > member_size {
                    return Err(LinkerError::invalid_archive(
                        path,
                        "BSD extended name length exceeds member size",
                    ));
                }
                let name_bytes = &buf[payload_start..payload_start + name_len];
                let nul_pos = name_bytes.iter().position(|&b| b == 0).unwrap_or(name_len);
                let decoded = String::from_utf8_lossy(&name_bytes[..nul_pos]).into_owned();
                (decoded, (payload_start + name_len)..payload_end)
            } else {
                let trimmed = raw_name.trim_end();
                if trimmed == "//" {
                    gnu_strtab = Some(&buf[payload_start..payload_end]);
                    continue;
                } else if trimmed == "/" || trimmed == "/SYM64/" {
                    continue;
                } else if let Some(off_str) = trimmed.strip_prefix('/') {
                    if let (Ok(off), Some(tbl)) = (off_str.parse::<usize>(), gnu_strtab) {
                        let slice = tbl.get(off..).unwrap_or(&[]);
                        let end = slice
                            .iter()
                            .position(|&b| b == b'\n' || b == b'/' || b == 0)
                            .unwrap_or(slice.len());
                        let decoded = String::from_utf8_lossy(&slice[..end]).into_owned();
                        (decoded, payload_start..payload_end)
                    } else {
                        (trimmed.to_string(), payload_start..payload_end)
                    }
                } else {
                    let clean = trimmed.strip_suffix('/').unwrap_or(trimmed);
                    (clean.to_string(), payload_start..payload_end)
                }
            };

            // Record BSD symbol table ranges to parse directly into `symbol_map` once
            // `offset_to_member` is populated (avoids intermediate Vec<(String, u64)>).
            match name.as_str() {
                "__.SYMDEF" | "__.SYMDEF SORTED" => {
                    symdef_ranges.push((body_range, false));
                    continue;
                }
                "__.SYMDEF_64" | "__.SYMDEF_64 SORTED" => {
                    symdef_ranges.push((body_range, true));
                    continue;
                }
                _ => {}
            }

            let body = &buf[body_range.clone()];
            if is_non_linkable_metadata_member(&name) || !is_arm64_macho_object(body, path) {
                continue;
            }

            let idx = members.len();
            offset_to_member.insert(member_offset, idx);
            members.push(ArchiveMember {
                name,
                file_offset: member_offset,
                mtime: member_mtime,
                backing: backing.clone(),
                range: body_range,
            });
        }

        let mut symbol_map: FxHashMap<String, usize> = FxHashMap::default();
        if !symdef_ranges.is_empty() {
            for (range, is_64) in symdef_ranges {
                let body = &buf[range];
                if is_64 {
                    parse_symdef_64_into(body, &offset_to_member, &mut symbol_map, path)?;
                } else {
                    parse_symdef_32_into(body, &offset_to_member, &mut symbol_map, path)?;
                }
            }
        } else {
            // Fallback: scan LC_SYMTAB of each Mach-O member directly.
            for (member_idx, member) in members.iter().enumerate() {
                if let Ok(syms) = scan_defined_external_symbols(member.bytes(), path) {
                    for sym in syms {
                        symbol_map.entry(sym).or_insert(member_idx);
                    }
                }
            }
        }

        Ok(Self {
            path: path.to_path_buf(),
            mtime: file_mtime_secs(path),
            members,
            symbol_map,
        })
    }

    /// O(1) lookup of the archive member defining `symbol`.
    #[inline]
    pub fn find_member_for_symbol(&self, symbol: &str) -> Option<(usize, &ArchiveMember)> {
        let &idx = self.symbol_map.get(symbol)?;
        self.members.get(idx).map(|m| (idx, m))
    }

    /// Parse a specific member by index into an [`ObjectFile`].
    pub fn parse_member(&self, index: usize) -> Result<ObjectFile> {
        let member = self.members.get(index).ok_or_else(|| {
            LinkerError::invalid_archive(
                &self.path,
                format!("member index {} out of bounds", index),
            )
        })?;
        member.parse_object_with_archive_mtime(&self.path, self.mtime)
    }

    /// Parse all Mach-O object members in this archive in parallel (preserving member order).
    /// Respects `MAC_MOLD_THREADS` if set.
    pub fn parse_all_objects(&self) -> Result<Vec<ObjectFile>> {
        self.parse_all_objects_with_threads(crate::input::env_thread_cap())
    }

    /// Parse all Mach-O object members in this archive with an explicit thread cap,
    /// using LPT (Longest Processing Time first) work-stealing sorted by descending member size.
    pub fn parse_all_objects_with_threads(&self, max_threads: usize) -> Result<Vec<ObjectFile>> {
        let n = self.members.len();
        let threads = max_threads.max(1).min(n);
        let archive_mtime = self.mtime;
        if n <= 2 || threads <= 1 {
            return self
                .members
                .iter()
                .map(|m| m.parse_object_with_archive_mtime(&self.path, archive_mtime))
                .collect();
        }

        let weights: Vec<u64> = self.members.iter().map(|m| m.range.len() as u64).collect();
        let order = crate::input::lpt_order(&weights);
        let order_ref = &order;
        let next = AtomicUsize::new(0);
        let members = &self.members;
        let path = &self.path;

        let mut worker_results: Vec<Result<Vec<(usize, ObjectFile)>>> =
            Vec::with_capacity(threads);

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
                        let obj = members[idx].parse_object_with_archive_mtime(path, archive_mtime)?;
                        local.push((idx, obj));
                    }
                    Ok(local)
                }));
            }
            for h in handles {
                match h.join() {
                    Ok(res) => worker_results.push(res),
                    Err(_) => worker_results.push(Err(LinkerError::Internal(
                        "worker thread panicked while parsing archive members".to_string(),
                    ))),
                }
            }
        });

        let mut slots: Vec<Option<ObjectFile>> = (0..n).map(|_| None).collect();
        for res in worker_results {
            for (idx, obj) in res? {
                slots[idx] = Some(obj);
            }
        }
        Ok(slots.into_iter().map(|o| o.unwrap()).collect())
    }
}

fn parse_symdef_32_into(
    body: &[u8],
    offset_to_member: &FxHashMap<u64, usize>,
    symbol_map: &mut FxHashMap<String, usize>,
    path: &Path,
) -> Result<()> {
    let ranlib_bytes = read_u32_le(body, 0)
        .ok_or_else(|| LinkerError::invalid_archive(path, "truncated __.SYMDEF"))?
        as usize;
    let ranlib_end = 4usize
        .checked_add(ranlib_bytes)
        .ok_or_else(|| LinkerError::invalid_archive(path, "__.SYMDEF size overflow"))?;
    let strtab_size = read_u32_le(body, ranlib_end)
        .ok_or_else(|| LinkerError::invalid_archive(path, "truncated __.SYMDEF strtab size"))?
        as usize;
    let strtab_start = ranlib_end
        .checked_add(4)
        .ok_or_else(|| LinkerError::invalid_archive(path, "__.SYMDEF strtab offset overflow"))?;
    let strtab_end = strtab_start
        .checked_add(strtab_size)
        .ok_or_else(|| LinkerError::invalid_archive(path, "__.SYMDEF strtab overflow"))?;
    let strtab = body
        .get(strtab_start..strtab_end.min(body.len()))
        .ok_or_else(|| LinkerError::invalid_archive(path, "truncated __.SYMDEF strtab"))?;

    let count = ranlib_bytes / 8;
    symbol_map.reserve(count);
    for i in 0..count {
        let off = 4 + i * 8;
        let member_off = read_u32_le(body, off + 4).unwrap_or(0) as u64;
        let Some(&member_idx) = offset_to_member.get(&member_off) else {
            continue;
        };
        let strx = read_u32_le(body, off).unwrap_or(0) as usize;
        if let Some(name) = read_cstr(strtab, strx) {
            if !name.is_empty() && !symbol_map.contains_key(name) {
                symbol_map.insert(name.to_string(), member_idx);
            }
        }
    }
    Ok(())
}

fn parse_symdef_64_into(
    body: &[u8],
    offset_to_member: &FxHashMap<u64, usize>,
    symbol_map: &mut FxHashMap<String, usize>,
    path: &Path,
) -> Result<()> {
    let ranlib_bytes = read_u64_le(body, 0)
        .ok_or_else(|| LinkerError::invalid_archive(path, "truncated __.SYMDEF_64"))?
        as usize;
    let ranlib_end = 8usize
        .checked_add(ranlib_bytes)
        .ok_or_else(|| LinkerError::invalid_archive(path, "__.SYMDEF_64 size overflow"))?;
    let strtab_size = read_u64_le(body, ranlib_end)
        .ok_or_else(|| LinkerError::invalid_archive(path, "truncated __.SYMDEF_64 strtab size"))?
        as usize;
    let strtab_start = ranlib_end
        .checked_add(8)
        .ok_or_else(|| LinkerError::invalid_archive(path, "__.SYMDEF_64 strtab offset overflow"))?;
    let strtab_end = strtab_start
        .checked_add(strtab_size)
        .ok_or_else(|| LinkerError::invalid_archive(path, "__.SYMDEF_64 strtab overflow"))?;
    let strtab = body
        .get(strtab_start..strtab_end.min(body.len()))
        .ok_or_else(|| LinkerError::invalid_archive(path, "truncated __.SYMDEF_64 strtab"))?;

    let count = ranlib_bytes / 16;
    symbol_map.reserve(count);
    for i in 0..count {
        let off = 8 + i * 16;
        let member_off = read_u64_le(body, off + 8).unwrap_or(0);
        let Some(&member_idx) = offset_to_member.get(&member_off) else {
            continue;
        };
        let strx = read_u64_le(body, off).unwrap_or(0) as usize;
        if let Some(name) = read_cstr(strtab, strx) {
            if !name.is_empty() && !symbol_map.contains_key(name) {
                symbol_map.insert(name.to_string(), member_idx);
            }
        }
    }
    Ok(())
}

/// Returns `true` for Rust `.rlib` metadata members (`lib.rmeta`, `lib.rmeta-link`, etc.)
/// which in modern `rustc` are wrapped in a Mach-O container holding `.rustc` metadata
/// and must not be linked as code/data objects.
fn is_non_linkable_metadata_member(name: &str) -> bool {
    name == "lib.rmeta"
        || name == "lib.rmeta-link"
        || name.ends_with(".rmeta")
        || name.ends_with(".rmeta-link")
}

fn is_arm64_macho_object(data: &[u8], path: &Path) -> bool {
    let slice = if is_fat_binary(data) {
        match extract_arm64_slice(data, path) {
            Ok(s) => s,
            Err(_) => return false,
        }
    } else {
        data
    };
    let Some(hdr) = MachHeader64::read_from(slice, 0) else {
        return false;
    };
    hdr.magic == MH_MAGIC_64 && hdr.cputype == CPU_TYPE_ARM64 && hdr.filetype == MH_OBJECT
}

fn member_has_objc_metadata(data: &[u8], path: &Path) -> bool {
    let Ok(buf) = extract_arm64_slice(data, path) else {
        return false;
    };
    let Some(hdr) = MachHeader64::read_from(buf, 0) else {
        return false;
    };
    let cmds_end = MachHeader64::SIZE.saturating_add(hdr.sizeofcmds as usize);
    if cmds_end > buf.len() {
        return false;
    }
    let mut cmd_off = MachHeader64::SIZE;
    for _ in 0..hdr.ncmds {
        let Some(lc) = LoadCommandHeader::read_from(buf, cmd_off) else {
            break;
        };
        let cmdsize = lc.cmdsize as usize;
        if cmdsize < LoadCommandHeader::SIZE || cmd_off + cmdsize > cmds_end {
            break;
        }
        if lc.cmd == LC_SEGMENT_64 {
            if let Some(seg) = SegmentCommand64::read_from(buf, cmd_off) {
                let mut sect_off = cmd_off + SegmentCommand64::SIZE;
                for _ in 0..seg.nsects {
                    if sect_off + Section64::SIZE > cmd_off + cmdsize {
                        break;
                    }
                    if let Some(raw_sect) = Section64::read_from(buf, sect_off) {
                        if raw_sect.sectname_str().starts_with("__objc_") {
                            return true;
                        }
                    }
                    sect_off += Section64::SIZE;
                }
            }
        }
        cmd_off += cmdsize;
    }
    false
}

fn scan_defined_external_symbols(data: &[u8], path: &Path) -> Result<Vec<String>> {
    let buf = extract_arm64_slice(data, path)?;
    let Some(hdr) = MachHeader64::read_from(buf, 0) else {
        return Ok(Vec::new());
    };
    let cmds_end = MachHeader64::SIZE.saturating_add(hdr.sizeofcmds as usize);
    if cmds_end > buf.len() {
        return Ok(Vec::new());
    }
    let mut cmd_off = MachHeader64::SIZE;
    for _ in 0..hdr.ncmds {
        let Some(lc) = LoadCommandHeader::read_from(buf, cmd_off) else {
            break;
        };
        let cmdsize = lc.cmdsize as usize;
        let Some(cmd_end) = cmd_off.checked_add(cmdsize) else {
            break;
        };
        if cmdsize < LoadCommandHeader::SIZE || cmd_end > cmds_end {
            break;
        }
        if lc.cmd == LC_SYMTAB {
            if let Some(symtab) = SymtabCommand::read_from(buf, cmd_off) {
                let symoff = symtab.symoff as usize;
                let stroff = symtab.stroff as usize;
                let strsize = symtab.strsize as usize;
                let Some(strtab) = buf.get(stroff..stroff.saturating_add(strsize)) else {
                    return Ok(Vec::new());
                };
                let max_syms = buf.len().saturating_sub(symoff) / Nlist64::SIZE;
                let nsyms = (symtab.nsyms as usize).min(max_syms);
                let mut names = Vec::new();
                for i in 0..nsyms {
                    let Some(sym) = Nlist64::read_from(buf, symoff + i * Nlist64::SIZE) else {
                        break;
                    };
                    let is_stab = (sym.n_type & N_STAB) != 0;
                    let is_ext = (sym.n_type & N_EXT) != 0;
                    let ty = sym.n_type & N_TYPE;
                    let is_def =
                        ty == N_SECT || ty == N_ABS || (ty == N_UNDF && sym.n_value != 0);
                    if !is_stab && is_ext && is_def && sym.n_strx != 0 {
                        if let Some(name) = read_cstr(strtab, sym.n_strx as usize) {
                            if !name.is_empty() {
                                names.push(name.to_string());
                            }
                        }
                    }
                }
                return Ok(names);
            }
        }
        cmd_off += cmdsize;
    }
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::macho::{write_u32_le, Section64, SegmentCommand64, S_REGULAR};

    fn make_ar_member(name: &str, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let (hdr_name, prefix): (String, Vec<u8>) = if name.len() > 16 || name.contains(' ') {
            let mut p = name.as_bytes().to_vec();
            while p.len() % 4 != 0 {
                p.push(0);
            }
            (format!("#1/{}", p.len()), p)
        } else {
            (name.to_string(), Vec::new())
        };
        let total_size = prefix.len() + body.len();
        let header = format!(
            "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            hdr_name, 0, 0, 0, "100644", total_size
        );
        assert_eq!(header.len(), AR_HEADER_SIZE);
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(&prefix);
        out.extend_from_slice(body);
        if total_size % 2 != 0 {
            out.push(b'\n');
        }
        out
    }

    fn make_minimal_obj(sym_name: &str) -> Vec<u8> {
        let seg = SegmentCommand64::new("", 1);
        let mut sect = Section64::new("__TEXT", "__text");
        sect.size = 4;
        sect.align = 2;
        sect.flags = S_REGULAR;
        let sizeofcmds = seg.cmdsize as usize + SymtabCommand::SIZE;
        let data_off = MachHeader64::SIZE + sizeofcmds;
        sect.offset = data_off as u32;
        let sym_off = data_off + 4;
        let str_off = sym_off + Nlist64::SIZE;
        let mut strtab = vec![0u8];
        strtab.extend_from_slice(sym_name.as_bytes());
        strtab.push(0);

        let symtab = SymtabCommand::new(sym_off as u32, 1, str_off as u32, strtab.len() as u32);
        let mut hdr = MachHeader64::new_arm64(MH_OBJECT, 0);
        hdr.ncmds = 2;
        hdr.sizeofcmds = sizeofcmds as u32;

        let mut out = Vec::new();
        hdr.write_to(&mut out);
        seg.write_to(&mut out);
        sect.write_to(&mut out);
        symtab.write_to(&mut out);
        out.extend_from_slice(&0xd65f_03c0u32.to_le_bytes()); // ret
        Nlist64 {
            n_strx: 1,
            n_type: N_SECT | N_EXT,
            n_sect: 1,
            n_desc: 0,
            n_value: 0,
        }
        .write_to(&mut out);
        out.extend_from_slice(&strtab);
        out
    }

    #[test]
    fn parse_archive_with_symdef_bsd_names_and_rmeta() {
        let obj1 = make_minimal_obj("_foo_func");
        let obj2 = make_minimal_obj("_bar_func");
        let rmeta = b"rust metadata not macho";

        let mut symdef_body = Vec::new();
        let sym_strtab = b"_foo_func\0_bar_func\0";
        write_u32_le(&mut symdef_body, 16); // 2 ranlib entries
        write_u32_le(&mut symdef_body, 0);
        write_u32_le(&mut symdef_body, 0);
        write_u32_le(&mut symdef_body, 10);
        write_u32_le(&mut symdef_body, 0);
        write_u32_le(&mut symdef_body, sym_strtab.len() as u32);
        symdef_body.extend_from_slice(sym_strtab);

        let symdef_member = make_ar_member("__.SYMDEF SORTED", &symdef_body);
        let rmeta_member = make_ar_member("lib.rmeta", rmeta);
        let obj1_member = make_ar_member("long_rust_cgu_name_0.rcgu.o", &obj1);
        let obj2_member = make_ar_member("bar.o", &obj2);

        let off_obj1 = (ARCHIVE_MAGIC.len() + symdef_member.len() + rmeta_member.len()) as u32;
        let off_obj2 = off_obj1 + obj1_member.len() as u32;

        symdef_body[8..12].copy_from_slice(&off_obj1.to_le_bytes());
        symdef_body[16..20].copy_from_slice(&off_obj2.to_le_bytes());
        let symdef_member = make_ar_member("__.SYMDEF SORTED", &symdef_body);

        let mut ar = Vec::new();
        ar.extend_from_slice(ARCHIVE_MAGIC);
        ar.extend_from_slice(&symdef_member);
        ar.extend_from_slice(&rmeta_member);
        ar.extend_from_slice(&obj1_member);
        ar.extend_from_slice(&obj2_member);

        let parsed = Archive::parse_owned(ar, Path::new("libtest.rlib")).unwrap();
        assert_eq!(parsed.members.len(), 2);
        assert_eq!(parsed.members[0].name, "long_rust_cgu_name_0.rcgu.o");
        assert_eq!(parsed.members[1].name, "bar.o");

        let (idx1, m1) = parsed.find_member_for_symbol("_foo_func").unwrap();
        assert_eq!(idx1, 0);
        assert_eq!(m1.name, "long_rust_cgu_name_0.rcgu.o");
        let parsed_obj1 = parsed.parse_member(idx1).unwrap();
        assert_eq!(parsed_obj1.symbols[0].name, "_foo_func");

        let (idx2, _) = parsed.find_member_for_symbol("_bar_func").unwrap();
        assert_eq!(idx2, 1);
        assert!(parsed.find_member_for_symbol("_nonexistent").is_none());
    }

    #[test]
    fn parse_archive_without_symdef_falls_back_to_symtab() {
        let obj = make_minimal_obj("_fallback_sym");
        let mut ar = Vec::new();
        ar.extend_from_slice(ARCHIVE_MAGIC);
        ar.extend_from_slice(&make_ar_member("obj.o", &obj));

        let parsed = Archive::parse(&ar, Path::new("nosymdef.a")).unwrap();
        assert_eq!(parsed.members.len(), 1);
        assert!(parsed.find_member_for_symbol("_fallback_sym").is_some());
    }

    #[test]
    fn parse_real_host_rustc_rlib() {
        let output = std::process::Command::new("rustc")
            .args(["--print", "sysroot"])
            .output();
        let Ok(out) = output else { return };
        if !out.status.success() {
            return;
        }
        let sysroot = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let lib_dir = PathBuf::from(sysroot).join("lib/rustlib/aarch64-apple-darwin/lib");
        let Ok(entries) = std::fs::read_dir(&lib_dir) else {
            return;
        };
        let Some(rlib_path) = entries.filter_map(|e| e.ok()).map(|e| e.path()).find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.starts_with("liblibc-") && n.ends_with(".rlib"))
                .unwrap_or(false)
        }) else {
            return;
        };

        let bytes = std::fs::read(&rlib_path).unwrap();
        let ar = Archive::parse_owned(bytes, &rlib_path).unwrap();
        assert!(!ar.members.is_empty(), "expected Mach-O members in liblibc.rlib");
        let all_objs = ar.parse_all_objects().unwrap();
        assert_eq!(all_objs.len(), ar.members.len());
        for (member, obj) in ar.members.iter().zip(all_objs.iter()) {
            assert!(!member.name.ends_with(".rmeta"));
            assert!(!obj.sections.is_empty());
        }
    }
}
