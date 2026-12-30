//! Mach-O 64-bit arm64 relocatable object (`.o`) parser.

use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use crate::error::{LinkerError, Result};
use crate::input::fat::extract_arm64_slice;
use crate::input::{is_llvm_bitcode, InputBytes, InputSlice};
use crate::macho::{
    read_cstr, read_u32_le, BuildVersionCommand, LoadCommandHeader, MachHeader64, Nlist64,
    RelocationInfo, Section64, SegmentCommand64, SymtabCommand, CPU_TYPE_ARM64, LC_BUILD_VERSION,
    LC_LINKER_OPTION, LC_SEGMENT_64, LC_SYMTAB, MH_MAGIC_64, MH_OBJECT, MH_SUBSECTIONS_VIA_SYMBOLS,
    NO_SECT, N_ABS, N_ALT_ENTRY, N_EXT, N_NO_DEAD_STRIP, N_PEXT, N_SECT, N_STAB, N_TYPE, N_UNDF,
    N_WEAK_DEF, N_WEAK_REF, SECTION_TYPE, S_ATTR_DEBUG, S_ATTR_NO_DEAD_STRIP, S_GB_ZEROFILL,
    S_THREAD_LOCAL_ZEROFILL, S_ZEROFILL,
};

/// A single ARM64 relocation entry attached to an [`InputSection`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reloc {
    /// Byte offset within the section where the relocation applies.
    pub offset: u32,
    /// When `is_extern` is true: 0-based index into [`ObjectFile::symbols`].
    /// When `is_extern` is false (and not `ARM64_RELOC_ADDEND`): 1-based section ordinal.
    /// When `kind == ARM64_RELOC_ADDEND`: raw 24-bit signed addend (use [`Self::addend_24bit`]).
    pub symbol_or_section: u32,
    /// PC-relative relocation flag.
    pub pcrel: bool,
    /// Log2 byte length (`0` = 1B, `1` = 2B, `2` = 4B, `3` = 8B).
    pub length: u8,
    /// True if `symbol_or_section` is a symbol index; false if a 1-based section ordinal.
    pub is_extern: bool,
    /// ARM64 relocation type (`ARM64_RELOC_*`).
    pub kind: u8,
}

impl Reloc {
    pub fn from_raw(raw: RelocationInfo) -> Self {
        Self {
            offset: raw.r_address as u32,
            symbol_or_section: raw.r_symbolnum,
            pcrel: raw.r_pcrel,
            length: raw.r_length,
            is_extern: raw.r_extern,
            kind: raw.r_type,
        }
    }

    /// Sign-extended 24-bit addend for `ARM64_RELOC_ADDEND`.
    #[inline]
    pub fn addend_24bit(&self) -> i64 {
        let raw = self.symbol_or_section & 0x00ff_ffff;
        if (raw & 0x0080_0000) != 0 {
            (raw | 0xff00_0000) as i32 as i64
        } else {
            raw as i64
        }
    }

    /// Size of the relocated field in bytes (`1 << length`).
    #[inline]
    pub fn byte_size(&self) -> usize {
        1usize << (self.length & 0x3)
    }
}

/// A parsed section from an [`ObjectFile`].
#[derive(Debug, Clone)]
pub struct InputSection {
    /// 0-based section index in [`ObjectFile::sections`].
    pub index: usize,
    pub segname: String,
    pub sectname: String,
    /// Original virtual address in the object file.
    pub addr: u64,
    /// Size of the section in bytes (for zerofill sections, `data` is empty).
    pub size: u64,
    /// Alignment as a power of two (`align` exponent; alignment in bytes is `1 << align`).
    pub align: u32,
    pub flags: u32,
    pub reserved1: u32,
    pub reserved2: u32,
    /// Raw section contents (zero-copy slice into the object's backing buffer; empty for zerofill/debug).
    pub data: InputSlice,
    /// Relocations targeting this section.
    pub relocs: Vec<Reloc>,
    /// Sorted `(offset_in_section, sym_index)` for non-STAB, non-`N_ALT_ENTRY`
    /// symbols defined in this section, used for `MH_SUBSECTIONS_VIA_SYMBOLS`
    /// subsection splitting and dead stripping.
    pub symbol_offsets: Vec<(u64, usize)>,
}

impl InputSection {
    #[inline]
    pub fn section_type(&self) -> u32 {
        self.flags & SECTION_TYPE
    }

    #[inline]
    pub fn is_zerofill(&self) -> bool {
        matches!(
            self.section_type(),
            S_ZEROFILL | S_GB_ZEROFILL | S_THREAD_LOCAL_ZEROFILL
        )
    }

    #[inline]
    pub fn is_debug(&self) -> bool {
        (self.flags & S_ATTR_DEBUG) != 0 || self.segname == "__DWARF"
    }

    #[inline]
    pub fn is_no_dead_strip(&self) -> bool {
        (self.flags & S_ATTR_NO_DEAD_STRIP) != 0
    }

    /// Alignment in bytes (`1 << align`).
    #[inline]
    pub fn alignment(&self) -> u64 {
        1u64 << (self.align.min(63))
    }
}

/// A parsed `nlist_64` symbol from an [`ObjectFile`].
#[derive(Debug, Clone)]
pub struct InputSymbol {
    /// 0-based index in [`ObjectFile::symbols`].
    pub index: usize,
    pub name: String,
    pub n_type: u8,
    /// 1-based section ordinal (`0` = `NO_SECT`).
    pub n_sect: u8,
    pub n_desc: u16,
    /// Raw `n_value` from `nlist_64`.
    pub n_value: u64,
    /// For `N_SECT` symbols, `n_value - section.addr`; `0` otherwise.
    pub section_offset: u64,
}

impl InputSymbol {
    #[inline]
    pub fn is_stab(&self) -> bool {
        (self.n_type & N_STAB) != 0
    }

    #[inline]
    pub fn is_external(&self) -> bool {
        (self.n_type & N_EXT) != 0
    }

    #[inline]
    pub fn is_private_external(&self) -> bool {
        (self.n_type & N_PEXT) != 0
    }

    #[inline]
    pub fn sym_type(&self) -> u8 {
        self.n_type & N_TYPE
    }

    #[inline]
    pub fn is_undefined(&self) -> bool {
        !self.is_stab() && self.sym_type() == N_UNDF && self.n_value == 0
    }

    #[inline]
    pub fn is_common(&self) -> bool {
        !self.is_stab() && self.sym_type() == N_UNDF && self.is_external() && self.n_value != 0
    }

    #[inline]
    pub fn is_defined(&self) -> bool {
        !self.is_stab() && self.sym_type() == N_SECT && self.n_sect != NO_SECT
    }

    #[inline]
    pub fn is_abs(&self) -> bool {
        !self.is_stab() && self.sym_type() == N_ABS
    }

    #[inline]
    pub fn is_weak_def(&self) -> bool {
        (self.n_desc & N_WEAK_DEF) != 0
    }

    #[inline]
    pub fn is_weak_ref(&self) -> bool {
        (self.n_desc & N_WEAK_REF) != 0
    }

    #[inline]
    pub fn is_alt_entry(&self) -> bool {
        (self.n_desc & N_ALT_ENTRY) != 0
    }

    #[inline]
    pub fn is_no_dead_strip(&self) -> bool {
        (self.n_desc & N_NO_DEAD_STRIP) != 0
    }

    /// 0-based index into [`ObjectFile::sections`] if this symbol is defined in a section.
    #[inline]
    pub fn section_index(&self) -> Option<usize> {
        if self.is_defined() {
            Some((self.n_sect - 1) as usize)
        } else {
            None
        }
    }

    /// Alignment in bytes for a tentative/common (`N_UNDF` with `n_value > 0`) symbol.
    #[inline]
    pub fn common_alignment(&self) -> u64 {
        let pow = ((self.n_desc >> 8) & 0x0f) as u32;
        if pow == 0 {
            // Default alignment for common symbols if unspecified: next pow2 up to 16
            self.n_value.min(16).next_power_of_two().max(1)
        } else {
            1u64 << pow
        }
    }
}

/// A parsed 64-bit arm64 Mach-O relocatable object file (`.o`).
#[derive(Debug, Clone)]
pub struct ObjectFile {
    pub path: PathBuf,
    /// Archive member name if this object was extracted from a `.a` or `.rlib`.
    pub member_name: Option<String>,
    /// File modification time (UNIX seconds) for `N_OSO` debug map stabs (`dsymutil` / `lldb`).
    pub mtime: u32,
    /// True if this object contains any `__DWARF` debug section.
    pub has_debug_info: bool,
    pub header: MachHeader64,
    /// True if `MH_SUBSECTIONS_VIA_SYMBOLS` is set in `header.flags`.
    pub subsections_via_symbols: bool,
    pub sections: Vec<InputSection>,
    pub symbols: Vec<InputSymbol>,
    /// Linker options embedded via `LC_LINKER_OPTION` (e.g. `["-lSystem"]`, `["-framework", "Foundation"]`).
    pub linker_options: Vec<Vec<String>>,
    /// Optional `LC_BUILD_VERSION` recorded in the object file.
    pub build_version: Option<BuildVersionCommand>,
}

/// Read a file's modification time as UNIX seconds (`0` if unavailable).
pub(crate) fn file_mtime_secs(path: &Path) -> u32 {
    std::fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

impl ObjectFile {
    /// Human-readable name for diagnostics (`path` or `archive.a(member.o)`).
    pub fn display_name(&self) -> String {
        match &self.member_name {
            Some(member) => format!("{}({})", self.path.display(), member),
            None => self.path.display().to_string(),
        }
    }

    /// Parse a standalone Mach-O `.o` buffer (supports fat binaries containing an arm64 slice).
    pub fn parse(data: &[u8], path: &Path) -> Result<Self> {
        Self::parse_with_member(data, path, None)
    }

    /// Parse a Mach-O `.o` buffer with an optional archive member name.
    pub fn parse_with_member(
        data: &[u8],
        path: &Path,
        member_name: Option<String>,
    ) -> Result<Self> {
        let slice = extract_arm64_slice(data, path)?;
        let len = slice.len();
        let backing = InputBytes::Owned(Arc::from(slice));
        Self::parse_from_backing(backing, 0..len, path, member_name)
    }

    /// Zero-copy parse of a Mach-O `.o` directly from a shared [`InputBytes`] backing buffer
    /// (such as an `mmap`-backed `.o` file or an archive member slice).
    pub fn parse_from_backing(
        backing: InputBytes,
        range: Range<usize>,
        path: &Path,
        member_name: Option<String>,
    ) -> Result<Self> {
        let mtime = file_mtime_secs(path);
        Self::parse_from_backing_with_mtime(backing, range, path, member_name, mtime)
    }

    /// Zero-copy parse of a Mach-O `.o` with an explicit `mtime` (used for archive members).
    pub fn parse_from_backing_with_mtime(
        backing: InputBytes,
        range: Range<usize>,
        path: &Path,
        member_name: Option<String>,
        mtime: u32,
    ) -> Result<Self> {
        let raw_slice = backing.get(range.clone()).ok_or_else(|| {
            LinkerError::invalid_macho(path, "object slice range out of bounds")
        })?;
        if is_llvm_bitcode(raw_slice) {
            return Err(LinkerError::invalid_macho(
                path,
                "input file is LLVM bitcode (-flto); LTO bitcode objects require libLTO or compiling without -flto",
            ));
        }
        let buf = extract_arm64_slice(raw_slice, path)?;
        if is_llvm_bitcode(buf) {
            return Err(LinkerError::invalid_macho(
                path,
                "input slice is LLVM bitcode (-flto); LTO bitcode objects require libLTO or compiling without -flto",
            ));
        }
        let base_off = range.start + (buf.as_ptr() as usize - raw_slice.as_ptr() as usize);

        let header = MachHeader64::read_from(buf, 0)
            .ok_or_else(|| LinkerError::invalid_macho(path, "file too small for mach_header_64"))?;

        if header.magic != MH_MAGIC_64 {
            return Err(LinkerError::invalid_macho(
                path,
                format!("unexpected Mach-O magic {:#x} (expected MH_MAGIC_64)", header.magic),
            ));
        }

        if header.cputype != CPU_TYPE_ARM64 {
            return Err(LinkerError::UnsupportedArchitecture(format!(
                "object '{}' has cputype {:#x} (expected arm64)",
                path.display(),
                header.cputype
            )));
        }

        if header.filetype != MH_OBJECT {
            return Err(LinkerError::invalid_macho(
                path,
                format!(
                    "expected MH_OBJECT ({}), got filetype {}",
                    MH_OBJECT, header.filetype
                ),
            ));
        }

        let cmds_end = MachHeader64::SIZE
            .checked_add(header.sizeofcmds as usize)
            .ok_or_else(|| LinkerError::invalid_macho(path, "sizeofcmds overflow"))?;
        if cmds_end > buf.len() {
            return Err(LinkerError::invalid_macho(
                path,
                "load commands extend past end of object file",
            ));
        }

        let mut sections = Vec::new();
        let mut symtab_cmd: Option<SymtabCommand> = None;
        let mut linker_options: Vec<Vec<String>> = Vec::new();
        let mut build_version: Option<BuildVersionCommand> = None;
        let mut has_debug_info = false;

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
                    format!("invalid load command size {} at offset {:#x}", cmdsize, cmd_off),
                ));
            }

            match lc.cmd {
                LC_SEGMENT_64 => {
                    let seg = SegmentCommand64::read_from(buf, cmd_off).ok_or_else(|| {
                        LinkerError::invalid_macho(path, "truncated LC_SEGMENT_64")
                    })?;
                    let mut sect_off = cmd_off + SegmentCommand64::SIZE;
                    for _ in 0..seg.nsects {
                        let sect_end = sect_off.checked_add(Section64::SIZE).ok_or_else(|| {
                            LinkerError::invalid_macho(path, "section table offset overflow")
                        })?;
                        if sect_end > cmd_end {
                            return Err(LinkerError::invalid_macho(
                                path,
                                "LC_SEGMENT_64 section table overflows cmdsize",
                            ));
                        }
                        let raw_sect = Section64::read_from(buf, sect_off).ok_or_else(|| {
                            LinkerError::invalid_macho(path, "truncated section_64")
                        })?;
                        if raw_sect.segname_str() == "__DWARF" {
                            has_debug_info = true;
                        }
                        let sect =
                            parse_section(buf, &backing, base_off, raw_sect, sections.len(), path)?;
                        sections.push(sect);
                        sect_off = sect_end;
                    }
                }
                LC_SYMTAB => {
                    let symtab = SymtabCommand::read_from(buf, cmd_off)
                        .ok_or_else(|| LinkerError::invalid_macho(path, "truncated LC_SYMTAB"))?;
                    symtab_cmd = Some(symtab);
                }
                LC_LINKER_OPTION => {
                    let opts = parse_linker_option(buf, cmd_off, cmdsize, path)?;
                    if !opts.is_empty() {
                        linker_options.push(opts);
                    }
                }
                LC_BUILD_VERSION => {
                    if let Some(bv) = BuildVersionCommand::read_from(buf, cmd_off) {
                        build_version = Some(bv);
                    }
                }
                _ => {}
            }

            cmd_off += cmdsize;
        }

        let symbols = if let Some(symtab) = symtab_cmd {
            parse_symbols(buf, symtab, &mut sections, path)?
        } else {
            Vec::new()
        };

        Ok(Self {
            path: path.to_path_buf(),
            member_name,
            mtime,
            has_debug_info,
            header,
            subsections_via_symbols: (header.flags & MH_SUBSECTIONS_VIA_SYMBOLS) != 0,
            sections,
            symbols,
            linker_options,
            build_version,
        })
    }
}

fn parse_section(
    buf: &[u8],
    backing: &InputBytes,
    base_off: usize,
    raw: Section64,
    index: usize,
    path: &Path,
) -> Result<InputSection> {
    let segname = raw.segname_str();
    let sectname = raw.sectname_str();
    // Apple Mach-O marks `__LD,__compact_unwind` with `S_ATTR_DEBUG`, so preserve its
    // data and relocations for `__TEXT,__unwind_info` synthesis; skip all other debug sections.
    let is_compact_unwind = segname == "__LD" && sectname == "__compact_unwind";
    let skip_debug = !is_compact_unwind && ((raw.flags & S_ATTR_DEBUG) != 0 || segname == "__DWARF");
    let data = if raw.is_zerofill() || raw.size == 0 || skip_debug {
        InputSlice::empty()
    } else {
        let start = raw.offset as usize;
        let size = usize::try_from(raw.size)
            .map_err(|_| LinkerError::invalid_macho(path, "section size exceeds usize"))?;
        let end = start
            .checked_add(size)
            .ok_or_else(|| LinkerError::invalid_macho(path, "section data range overflow"))?;
        if end > buf.len() {
            return Err(LinkerError::invalid_macho(
                path,
                format!(
                    "section {},{} data ({:#x}..{:#x}) out of bounds",
                    segname, sectname, start, end
                ),
            ));
        }
        let backing_start = base_off.checked_add(start).ok_or_else(|| {
            LinkerError::invalid_macho(path, "section backing offset overflow")
        })?;
        let backing_end = base_off.checked_add(end).ok_or_else(|| {
            LinkerError::invalid_macho(path, "section backing end overflow")
        })?;
        if backing_end > backing.len() {
            return Err(LinkerError::invalid_macho(
                path,
                "section slice exceeds backing buffer",
            ));
        }
        InputSlice::new(backing.clone(), backing_start..backing_end)
    };

    let nreloc = if skip_debug { 0 } else { raw.nreloc as usize };
    let mut relocs = Vec::with_capacity(nreloc);
    if nreloc > 0 {
        let rel_start = raw.reloff as usize;
        let rel_bytes = nreloc
            .checked_mul(RelocationInfo::SIZE)
            .ok_or_else(|| LinkerError::invalid_macho(path, "relocation table size overflow"))?;
        let rel_end = rel_start
            .checked_add(rel_bytes)
            .ok_or_else(|| LinkerError::invalid_macho(path, "relocation table offset overflow"))?;
        if rel_end > buf.len() {
            return Err(LinkerError::invalid_macho(
                path,
                format!(
                    "relocations for section {},{} extend past EOF",
                    raw.segname_str(),
                    raw.sectname_str()
                ),
            ));
        }
        for i in 0..nreloc {
            let off = rel_start + i * RelocationInfo::SIZE;
            let raw_rel = RelocationInfo::read_from(buf, off)
                .ok_or_else(|| LinkerError::invalid_macho(path, "truncated relocation_info"))?;
            relocs.push(Reloc::from_raw(raw_rel));
        }
    }

    Ok(InputSection {
        index,
        segname: segname.to_string(),
        sectname: sectname.to_string(),
        addr: raw.addr,
        size: raw.size,
        align: raw.align,
        flags: raw.flags,
        reserved1: raw.reserved1,
        reserved2: raw.reserved2,
        data,
        relocs,
        symbol_offsets: Vec::new(),
    })
}

fn parse_symbols(
    buf: &[u8],
    symtab: SymtabCommand,
    sections: &mut [InputSection],
    path: &Path,
) -> Result<Vec<InputSymbol>> {
    let nsyms = symtab.nsyms as usize;
    let symoff = symtab.symoff as usize;
    let sym_bytes = nsyms
        .checked_mul(Nlist64::SIZE)
        .ok_or_else(|| LinkerError::invalid_macho(path, "symtab size overflow"))?;
    let sym_end = symoff
        .checked_add(sym_bytes)
        .ok_or_else(|| LinkerError::invalid_macho(path, "symtab range overflow"))?;
    if sym_end > buf.len() {
        return Err(LinkerError::invalid_macho(
            path,
            "symbol table extends past EOF",
        ));
    }

    let stroff = symtab.stroff as usize;
    let strsize = symtab.strsize as usize;
    let str_end = stroff
        .checked_add(strsize)
        .ok_or_else(|| LinkerError::invalid_macho(path, "string table range overflow"))?;
    let strtab = buf
        .get(stroff..str_end)
        .ok_or_else(|| LinkerError::invalid_macho(path, "string table extends past EOF"))?;

    let mut symbols = Vec::with_capacity(nsyms);
    for idx in 0..nsyms {
        let raw = Nlist64::read_from(buf, symoff + idx * Nlist64::SIZE)
            .ok_or_else(|| LinkerError::invalid_macho(path, "truncated nlist_64"))?;
        let is_stab = (raw.n_type & N_STAB) != 0;
        let name = if is_stab || raw.n_strx == 0 {
            String::new()
        } else {
            read_cstr(strtab, raw.n_strx as usize)
                .unwrap_or("")
                .to_string()
        };

        let mut section_offset = 0u64;
        if !is_stab && (raw.n_type & N_TYPE) == N_SECT && raw.n_sect != NO_SECT {
            let sect_idx = (raw.n_sect - 1) as usize;
            if let Some(sect) = sections.get_mut(sect_idx) {
                section_offset = raw.n_value.saturating_sub(sect.addr);
                if (raw.n_desc & N_ALT_ENTRY) == 0 {
                    sect.symbol_offsets.push((section_offset, idx));
                }
            }
        }

        symbols.push(InputSymbol {
            index: idx,
            name,
            n_type: raw.n_type,
            n_sect: raw.n_sect,
            n_desc: raw.n_desc,
            n_value: raw.n_value,
            section_offset,
        });
    }

    for sect in sections.iter_mut() {
        if !sect.symbol_offsets.windows(2).all(|w| w[0] <= w[1]) {
            sect.symbol_offsets.sort_unstable();
        }
    }

    Ok(symbols)
}

fn parse_linker_option(
    buf: &[u8],
    cmd_off: usize,
    cmdsize: usize,
    path: &Path,
) -> Result<Vec<String>> {
    if cmdsize < 12 {
        return Err(LinkerError::invalid_macho(
            path,
            "truncated LC_LINKER_OPTION",
        ));
    }
    let count = read_u32_le(buf, cmd_off + 8)
        .ok_or_else(|| LinkerError::invalid_macho(path, "truncated LC_LINKER_OPTION count"))?
        as usize;
    let payload = &buf[cmd_off + 12..cmd_off + cmdsize];
    let mut opts = Vec::with_capacity(count);
    let mut pos = 0usize;
    for _ in 0..count {
        if pos >= payload.len() {
            break;
        }
        let Some(s) = read_cstr(payload, pos) else {
            break;
        };
        opts.push(s.to_string());
        pos += s.len() + 1;
    }
    Ok(opts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::macho::{
        align_up_usize, write_u32_le, ARM64_RELOC_ADDEND, ARM64_RELOC_BRANCH26, S_REGULAR,
    };

    fn build_synthetic_object() -> Vec<u8> {
        let mut cmds = Vec::new();

        // 1. LC_SEGMENT_64 with 2 sections: __TEXT,__text (8 bytes, 2 relocs) and __DATA,__bss (16 bytes zerofill)
        let seg = SegmentCommand64::new("", 2);
        let mut text_sect = Section64::new("__TEXT", "__text");
        text_sect.addr = 0;
        text_sect.size = 8;
        text_sect.align = 2;
        text_sect.flags = S_REGULAR;
        text_sect.nreloc = 2;

        let mut bss_sect = Section64::new("__DATA", "__bss");
        bss_sect.addr = 8;
        bss_sect.size = 16;
        bss_sect.align = 3;
        bss_sect.flags = S_ZEROFILL;

        // 2. LC_LINKER_OPTION: ["-framework", "CoreFoundation"]
        let mut lo_cmd = Vec::new();
        let lo_payload = b"-framework\0CoreFoundation\0";
        let lo_size = align_up_usize(12 + lo_payload.len(), 8);
        write_u32_le(&mut lo_cmd, LC_LINKER_OPTION);
        write_u32_le(&mut lo_cmd, lo_size as u32);
        write_u32_le(&mut lo_cmd, 2);
        lo_cmd.extend_from_slice(lo_payload);
        lo_cmd.resize(lo_size, 0);

        let sizeofcmds = seg.cmdsize as usize + SymtabCommand::SIZE + lo_cmd.len();
        let data_off = MachHeader64::SIZE + sizeofcmds;
        text_sect.offset = data_off as u32;
        let rel_off = data_off + 8;
        text_sect.reloff = rel_off as u32;

        let sym_off = rel_off + 2 * RelocationInfo::SIZE;
        let strtab = b"\0_main\0_puts\0_local_var\0";
        let str_off = sym_off + 3 * Nlist64::SIZE;

        let symtab = SymtabCommand::new(sym_off as u32, 3, str_off as u32, strtab.len() as u32);

        seg.write_to(&mut cmds);
        text_sect.write_to(&mut cmds);
        bss_sect.write_to(&mut cmds);
        symtab.write_to(&mut cmds);
        cmds.extend_from_slice(&lo_cmd);

        let mut hdr = MachHeader64::new_arm64(MH_OBJECT, MH_SUBSECTIONS_VIA_SYMBOLS);
        hdr.ncmds = 3;
        hdr.sizeofcmds = cmds.len() as u32;

        let mut out = Vec::new();
        hdr.write_to(&mut out);
        out.extend_from_slice(&cmds);

        // __text bytes (2 instructions: bl 0; ret)
        out.extend_from_slice(&0x9400_0000u32.to_le_bytes());
        out.extend_from_slice(&0xd65f_03c0u32.to_le_bytes());

        // Relocations: ADDEND(-8) + BRANCH26 to sym 1 (_puts)
        let rel0 = RelocationInfo {
            r_address: 0,
            r_symbolnum: (-8i32 as u32) & 0x00ff_ffff,
            r_pcrel: false,
            r_length: 2,
            r_extern: false,
            r_type: ARM64_RELOC_ADDEND,
        };
        let rel1 = RelocationInfo {
            r_address: 0,
            r_symbolnum: 1,
            r_pcrel: true,
            r_length: 2,
            r_extern: true,
            r_type: ARM64_RELOC_BRANCH26,
        };
        rel0.write_to(&mut out);
        rel1.write_to(&mut out);

        // Symbols: _main (sect 1, off 0), _puts (undef ext), _local_var (sect 2, off 0)
        Nlist64 {
            n_strx: 1,
            n_type: N_SECT | N_EXT,
            n_sect: 1,
            n_desc: 0,
            n_value: 0,
        }
        .write_to(&mut out);
        Nlist64 {
            n_strx: 7,
            n_type: N_UNDF | N_EXT,
            n_sect: 0,
            n_desc: 0,
            n_value: 0,
        }
        .write_to(&mut out);
        Nlist64 {
            n_strx: 13,
            n_type: N_SECT,
            n_sect: 2,
            n_desc: 0,
            n_value: 8,
        }
        .write_to(&mut out);

        out.extend_from_slice(strtab);
        out
    }

    #[test]
    fn parse_synthetic_object_file() {
        let data = build_synthetic_object();
        let obj = ObjectFile::parse(&data, Path::new("test.o")).unwrap();
        assert!(obj.subsections_via_symbols);
        assert_eq!(obj.sections.len(), 2);
        assert_eq!(obj.sections[0].segname, "__TEXT");
        assert_eq!(obj.sections[0].sectname, "__text");
        assert_eq!(obj.sections[0].data.len(), 8);
        assert_eq!(obj.sections[0].relocs.len(), 2);
        assert_eq!(obj.sections[0].relocs[0].kind, ARM64_RELOC_ADDEND);
        assert_eq!(obj.sections[0].relocs[0].addend_24bit(), -8);
        assert_eq!(obj.sections[0].relocs[1].kind, ARM64_RELOC_BRANCH26);
        assert_eq!(obj.sections[0].relocs[1].symbol_or_section, 1);
        assert_eq!(obj.sections[0].symbol_offsets, vec![(0, 0)]);

        assert_eq!(obj.sections[1].sectname, "__bss");
        assert!(obj.sections[1].is_zerofill());
        assert!(obj.sections[1].data.is_empty());
        assert_eq!(obj.sections[1].size, 16);
        assert_eq!(obj.sections[1].symbol_offsets, vec![(0, 2)]);

        assert_eq!(obj.symbols.len(), 3);
        assert_eq!(obj.symbols[0].name, "_main");
        assert!(obj.symbols[0].is_defined());
        assert!(obj.symbols[0].is_external());
        assert_eq!(obj.symbols[0].section_index(), Some(0));
        assert_eq!(obj.symbols[0].section_offset, 0);

        assert_eq!(obj.symbols[1].name, "_puts");
        assert!(obj.symbols[1].is_undefined());

        assert_eq!(obj.symbols[2].name, "_local_var");
        assert_eq!(obj.symbols[2].section_index(), Some(1));
        assert_eq!(obj.symbols[2].section_offset, 0);

        assert_eq!(
            obj.linker_options,
            vec![vec!["-framework".to_string(), "CoreFoundation".to_string()]]
        );
    }
}
