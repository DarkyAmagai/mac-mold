//! Mach-O dynamic library (`.dylib`) parser and unified `DylibFile` representation
//! (constructed from either a binary `.dylib` or a `.tbd` stub).

use std::path::{Path, PathBuf};

use crate::error::{LinkerError, Result};
use crate::hash::FxHashSet;
use crate::input::fat::extract_arm64_slice;
use crate::input::tbd::{TbdCacheIndex, TbdLibrary};
use crate::macho::{
    encode_version, read_cstr, read_u32_le, DylibCommand, LinkeditDataCommand, LoadCommandHeader,
    MachHeader64, Nlist64, SymtabCommand, CPU_TYPE_ARM64, LC_DYLD_EXPORTS_TRIE, LC_DYLD_INFO,
    LC_DYLD_INFO_ONLY, LC_ID_DYLIB, LC_REEXPORT_DYLIB, LC_SYMTAB, MH_DYLIB, MH_MAGIC_64, N_ABS,
    N_EXT, N_PEXT, N_SECT, N_STAB, N_TYPE, N_WEAK_DEF,
};

const MH_DYLIB_STUB: u32 = 0x9;

// Export trie flags
const EXPORT_SYMBOL_FLAGS_KIND_MASK: u64 = 0x03;
const EXPORT_SYMBOL_FLAGS_KIND_THREAD_LOCAL: u64 = 0x01;
const EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION: u64 = 0x04;

/// A parsed dynamic library (from a Mach-O `.dylib` or a `.tbd` text stub).
#[derive(Debug, Clone)]
pub struct DylibFile {
    pub path: PathBuf,
    pub install_name: String,
    pub current_version: u32,
    pub compatibility_version: u32,
    /// Exported symbols available for binding against this dylib.
    pub symbols: FxHashSet<String>,
    /// Subset of `symbols` marked as weak definitions.
    pub weak_symbols: FxHashSet<String>,
    /// Subset of `symbols` marked as thread-local variables.
    pub tlv_symbols: FxHashSet<String>,
    /// Install names of libraries re-exported via `LC_REEXPORT_DYLIB` / `reexported-libraries`.
    pub reexported_dylibs: Vec<String>,
    /// Optional umbrella library/framework name.
    pub umbrella: Option<String>,
    /// True if linked weakly (e.g. `-weak-l` or `-weak_framework`).
    pub is_weak_library: bool,
    /// Optional zero-copy `mmap`-backed `.tbdcache` v2 sorted symbol indices
    /// (avoids allocating `HashSet<String>` on `.tbd` cache hits and re-export merges).
    pub cache_indices: Vec<TbdCacheIndex>,
}

impl DylibFile {
    /// Convert a parsed [`TbdLibrary`] into a [`DylibFile`].
    pub fn from_tbd(tbd: TbdLibrary) -> Self {
        let mut cache_indices = Vec::new();
        if let Some(idx) = tbd.cache_index {
            cache_indices.push(idx);
        }
        Self {
            path: tbd.path,
            install_name: tbd.install_name,
            current_version: tbd.current_version,
            compatibility_version: tbd.compatibility_version,
            symbols: tbd.symbols,
            weak_symbols: tbd.weak_symbols,
            tlv_symbols: tbd.tlv_symbols,
            reexported_dylibs: tbd.reexported_libraries,
            umbrella: tbd.umbrella,
            is_weak_library: false,
            cache_indices,
        }
    }

    /// Parse a Mach-O `.dylib` buffer (supports universal/fat binaries).
    pub fn parse(data: &[u8], path: &Path) -> Result<Self> {
        let buf = extract_arm64_slice(data, path)?;

        let header = MachHeader64::read_from(buf, 0)
            .ok_or_else(|| LinkerError::invalid_macho(path, "file too small for mach_header_64"))?;

        if header.magic != MH_MAGIC_64 {
            return Err(LinkerError::invalid_macho(
                path,
                format!("unexpected Mach-O magic {:#x} in dylib", header.magic),
            ));
        }

        if header.cputype != CPU_TYPE_ARM64 {
            return Err(LinkerError::UnsupportedArchitecture(format!(
                "dylib '{}' has cputype {:#x} (expected arm64)",
                path.display(),
                header.cputype
            )));
        }

        if header.filetype != MH_DYLIB && header.filetype != MH_DYLIB_STUB {
            return Err(LinkerError::invalid_macho(
                path,
                format!(
                    "expected MH_DYLIB ({}), got filetype {}",
                    MH_DYLIB, header.filetype
                ),
            ));
        }

        let cmds_end = MachHeader64::SIZE
            .checked_add(header.sizeofcmds as usize)
            .ok_or_else(|| LinkerError::invalid_macho(path, "sizeofcmds overflow"))?;
        if cmds_end > buf.len() {
            return Err(LinkerError::invalid_macho(
                path,
                "load commands extend past EOF",
            ));
        }

        let mut install_name = path.to_string_lossy().into_owned();
        let mut current_version = encode_version(1, 0, 0);
        let mut compatibility_version = encode_version(1, 0, 0);
        let mut reexported_dylibs = Vec::new();
        let mut exports_trie_range: Option<(usize, usize)> = None;
        let mut dyld_info_export_range: Option<(usize, usize)> = None;
        let mut symtab_cmd: Option<SymtabCommand> = None;

        let mut cmd_off = MachHeader64::SIZE;
        for _ in 0..header.ncmds {
            let lc = LoadCommandHeader::read_from(buf, cmd_off).ok_or_else(|| {
                LinkerError::invalid_macho(path, "truncated load command header")
            })?;
            let cmdsize = lc.cmdsize as usize;
            let cmd_end = cmd_off.checked_add(cmdsize).ok_or_else(|| {
                LinkerError::invalid_macho(path, "load command size overflow")
            })?;
            if cmdsize < LoadCommandHeader::SIZE || cmd_end > cmds_end {
                return Err(LinkerError::invalid_macho(
                    path,
                    format!("invalid load command size {} at {:#x}", cmdsize, cmd_off),
                ));
            }

            match lc.cmd {
                LC_ID_DYLIB => {
                    if let Some(dc) = DylibCommand::read_from(buf, cmd_off) {
                        install_name = dc.name;
                        current_version = dc.current_version;
                        compatibility_version = dc.compatibility_version;
                    }
                }
                LC_REEXPORT_DYLIB => {
                    if let Some(dc) = DylibCommand::read_from(buf, cmd_off) {
                        reexported_dylibs.push(dc.name);
                    }
                }
                LC_DYLD_EXPORTS_TRIE => {
                    if let Some(le) = LinkeditDataCommand::read_from(buf, cmd_off) {
                        if le.datasize > 0 {
                            exports_trie_range =
                                Some((le.dataoff as usize, le.datasize as usize));
                        }
                    }
                }
                LC_DYLD_INFO | LC_DYLD_INFO_ONLY => {
                    // dyld_info_command: export_off at +40, export_size at +44
                    if cmdsize >= 48 {
                        if let (Some(off), Some(size)) =
                            (read_u32_le(buf, cmd_off + 40), read_u32_le(buf, cmd_off + 44))
                        {
                            if size > 0 {
                                dyld_info_export_range = Some((off as usize, size as usize));
                            }
                        }
                    }
                }
                LC_SYMTAB => {
                    symtab_cmd = SymtabCommand::read_from(buf, cmd_off);
                }
                _ => {}
            }

            cmd_off += cmdsize;
        }

        let mut symbols = FxHashSet::default();
        let mut weak_symbols = FxHashSet::default();
        let mut tlv_symbols = FxHashSet::default();

        if let Some((off, size)) = exports_trie_range.or(dyld_info_export_range) {
            let end = off
                .checked_add(size)
                .ok_or_else(|| LinkerError::invalid_macho(path, "exports trie range overflow"))?;
            let trie = buf
                .get(off..end)
                .ok_or_else(|| LinkerError::invalid_macho(path, "exports trie out of bounds"))?;
            let mut prefix = String::new();
            walk_export_trie(
                trie,
                0,
                &mut prefix,
                0,
                &mut symbols,
                &mut weak_symbols,
                &mut tlv_symbols,
            );
        }

        // Fallback to LC_SYMTAB if no export trie was present or it yielded nothing.
        if symbols.is_empty() {
            if let Some(symtab) = symtab_cmd {
                collect_symtab_exports(buf, symtab, &mut symbols, &mut weak_symbols);
            }
        }

        Ok(Self {
            path: path.to_path_buf(),
            install_name,
            current_version,
            compatibility_version,
            symbols,
            weak_symbols,
            tlv_symbols,
            reexported_dylibs,
            umbrella: None,
            is_weak_library: false,
            cache_indices: Vec::new(),
        })
    }

    #[inline]
    pub fn has_symbol(&self, name: &str) -> bool {
        self.symbols.contains(name)
            || self.cache_indices.iter().any(|c| c.has_symbol(name))
    }

    #[inline]
    pub fn is_weak_symbol(&self, name: &str) -> bool {
        self.weak_symbols.contains(name)
            || self.cache_indices.iter().any(|c| c.is_weak_symbol(name))
    }

    #[inline]
    pub fn is_tlv_symbol(&self, name: &str) -> bool {
        self.tlv_symbols.contains(name)
            || self.cache_indices.iter().any(|c| c.is_tlv_symbol(name))
    }

    /// Merge all exported symbols (including zero-copy `.tbdcache` indices) from a
    /// re-exported sub-library into `self`.
    pub fn merge_from(&mut self, other: &DylibFile) {
        if !other.symbols.is_empty() {
            self.symbols.extend(other.symbols.iter().cloned());
        }
        if !other.weak_symbols.is_empty() {
            self.weak_symbols.extend(other.weak_symbols.iter().cloned());
        }
        if !other.tlv_symbols.is_empty() {
            self.tlv_symbols.extend(other.tlv_symbols.iter().cloned());
        }
        for idx in &other.cache_indices {
            self.cache_indices.push(idx.clone());
        }
    }
}

fn read_uleb128(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    loop {
        let byte = *buf.get(*pos)?;
        *pos += 1;
        if shift < 64 {
            result |= ((byte & 0x7f) as u64) << shift;
        }
        if (byte & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}

fn walk_export_trie(
    trie: &[u8],
    offset: usize,
    prefix: &mut String,
    depth: usize,
    symbols: &mut FxHashSet<String>,
    weak_symbols: &mut FxHashSet<String>,
    tlv_symbols: &mut FxHashSet<String>,
) {
    if depth > 256 || offset >= trie.len() {
        return;
    }
    let mut pos = offset;
    let Some(terminal_size) = read_uleb128(trie, &mut pos) else {
        return;
    };
    let terminal_size = terminal_size as usize;

    if terminal_size > 0 {
        let term_end = match pos.checked_add(terminal_size) {
            Some(e) if e <= trie.len() => e,
            _ => return,
        };
        let mut tpos = pos;
        if let Some(flags) = read_uleb128(trie, &mut tpos) {
            if !prefix.is_empty() {
                symbols.insert(prefix.clone());
                if (flags & EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION) != 0 {
                    weak_symbols.insert(prefix.clone());
                }
                if (flags & EXPORT_SYMBOL_FLAGS_KIND_MASK) == EXPORT_SYMBOL_FLAGS_KIND_THREAD_LOCAL
                {
                    tlv_symbols.insert(prefix.clone());
                }
            }
        }
        pos = term_end;
    }

    let Some(&child_count) = trie.get(pos) else {
        return;
    };
    pos += 1;

    let saved_len = prefix.len();
    for _ in 0..child_count {
        let Some(edge) = read_cstr(trie, pos) else {
            break;
        };
        pos += edge.len() + 1;
        let Some(child_off) = read_uleb128(trie, &mut pos) else {
            break;
        };
        prefix.push_str(edge);
        walk_export_trie(
            trie,
            child_off as usize,
            prefix,
            depth + 1,
            symbols,
            weak_symbols,
            tlv_symbols,
        );
        prefix.truncate(saved_len);
    }
}

fn collect_symtab_exports(
    buf: &[u8],
    symtab: SymtabCommand,
    symbols: &mut FxHashSet<String>,
    weak_symbols: &mut FxHashSet<String>,
) {
    let symoff = symtab.symoff as usize;
    let stroff = symtab.stroff as usize;
    let strsize = symtab.strsize as usize;
    let Some(strtab) = buf.get(stroff..stroff.saturating_add(strsize)) else {
        return;
    };

    let max_syms = buf.len().saturating_sub(symoff) / Nlist64::SIZE;
    let nsyms = (symtab.nsyms as usize).min(max_syms);
    for i in 0..nsyms {
        let Some(sym) = Nlist64::read_from(buf, symoff + i * Nlist64::SIZE) else {
            break;
        };
        let is_stab = (sym.n_type & N_STAB) != 0;
        let is_ext = (sym.n_type & N_EXT) != 0;
        let is_pext = (sym.n_type & N_PEXT) != 0;
        let ty = sym.n_type & N_TYPE;
        if !is_stab && is_ext && !is_pext && (ty == N_SECT || ty == N_ABS) && sym.n_strx != 0 {
            if let Some(name) = read_cstr(strtab, sym.n_strx as usize) {
                if !name.is_empty() {
                    symbols.insert(name.to_string());
                    if (sym.n_desc & N_WEAK_DEF) != 0 {
                        weak_symbols.insert(name.to_string());
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::macho::decode_version;

    fn write_uleb128(out: &mut Vec<u8>, mut v: u64) {
        loop {
            let mut byte = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if v == 0 {
                break;
            }
        }
    }

    #[test]
    fn parse_synthetic_dylib_with_exports_trie() {
        // Build a small export trie with:
        //   "_foo" (regular, offset 0x100)
        //   "_bar" (weak, offset 0x200)
        let mut trie = Vec::new();

        // Node 1: "_foo" terminal (at offset to be patched)
        // Node 2: "_bar" terminal
        // Let's construct root at 0 with 1 child edge "_" -> node_under
        let mut node_foo = Vec::new();
        let mut foo_term = Vec::new();
        write_uleb128(&mut foo_term, 0); // regular flags
        write_uleb128(&mut foo_term, 0x100); // address
        write_uleb128(&mut node_foo, foo_term.len() as u64);
        node_foo.extend_from_slice(&foo_term);
        node_foo.push(0); // 0 children

        let mut node_bar = Vec::new();
        let mut bar_term = Vec::new();
        write_uleb128(&mut bar_term, EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION);
        write_uleb128(&mut bar_term, 0x200);
        write_uleb128(&mut node_bar, bar_term.len() as u64);
        node_bar.extend_from_slice(&bar_term);
        node_bar.push(0); // 0 children

        // Root node: terminal_size=0, child_count=2: "_foo" -> off_foo, "_bar" -> off_bar
        // Root size: 1 (term=0) + 1 (cnt=2) + 5 ("_foo\0") + 1 (off) + 5 ("_bar\0") + 1 (off) = 14
        let off_foo = 14u64;
        let off_bar = off_foo + node_foo.len() as u64;
        trie.push(0); // terminal_size
        trie.push(2); // child_count
        trie.extend_from_slice(b"_foo\0");
        write_uleb128(&mut trie, off_foo);
        trie.extend_from_slice(b"_bar\0");
        write_uleb128(&mut trie, off_bar);
        assert_eq!(trie.len(), off_foo as usize);
        trie.extend_from_slice(&node_foo);
        trie.extend_from_slice(&node_bar);

        let id_cmd = DylibCommand::new(
            LC_ID_DYLIB,
            "/usr/local/lib/libdemo.dylib",
            encode_version(2, 1, 0),
            encode_version(1, 0, 0),
        );
        let reexp_cmd = DylibCommand::new(
            LC_REEXPORT_DYLIB,
            "/usr/lib/libSystem.B.dylib",
            encode_version(1, 0, 0),
            encode_version(1, 0, 0),
        );
        let sizeofcmds = id_cmd.cmdsize as usize
            + reexp_cmd.cmdsize as usize
            + LinkeditDataCommand::SIZE;
        let trie_off = MachHeader64::SIZE + sizeofcmds;
        let exp_cmd =
            LinkeditDataCommand::new(LC_DYLD_EXPORTS_TRIE, trie_off as u32, trie.len() as u32);

        let mut hdr = MachHeader64::new_arm64(MH_DYLIB, 0);
        hdr.ncmds = 3;
        hdr.sizeofcmds = sizeofcmds as u32;

        let mut buf = Vec::new();
        hdr.write_to(&mut buf);
        id_cmd.write_to(&mut buf);
        reexp_cmd.write_to(&mut buf);
        exp_cmd.write_to(&mut buf);
        buf.extend_from_slice(&trie);

        let dylib = DylibFile::parse(&buf, Path::new("libdemo.dylib")).unwrap();
        assert_eq!(dylib.install_name, "/usr/local/lib/libdemo.dylib");
        assert_eq!(decode_version(dylib.current_version), (2, 1, 0));
        assert_eq!(decode_version(dylib.compatibility_version), (1, 0, 0));
        assert_eq!(
            dylib.reexported_dylibs,
            vec!["/usr/lib/libSystem.B.dylib".to_string()]
        );
        assert!(dylib.has_symbol("_foo"));
        assert!(!dylib.is_weak_symbol("_foo"));
        assert!(dylib.has_symbol("_bar"));
        assert!(dylib.is_weak_symbol("_bar"));
    }
}
