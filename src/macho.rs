//! Mach-O 64-bit arm64 binary format definitions and little-endian read/write helpers.

// ============================================================================
// Magic Numbers
// ============================================================================

pub const MH_MAGIC: u32 = 0xfeed_face;
pub const MH_CIGAM: u32 = 0xcefa_edfe;
pub const MH_MAGIC_64: u32 = 0xfeed_facf;
pub const MH_CIGAM_64: u32 = 0xcffa_edfe;

pub const FAT_MAGIC: u32 = 0xcafe_babe;
pub const FAT_CIGAM: u32 = 0xbeba_feca;
pub const FAT_MAGIC_64: u32 = 0xcafe_babf;
pub const FAT_CIGAM_64: u32 = 0xbfba_feca;

// ============================================================================
// CPU Types & Subtypes
// ============================================================================

pub const CPU_ARCH_ABI64: u32 = 0x0100_0000;
pub const CPU_TYPE_X86_64: u32 = 7 | CPU_ARCH_ABI64;
pub const CPU_TYPE_ARM64: u32 = 12 | CPU_ARCH_ABI64;

pub const CPU_SUBTYPE_ARM64_ALL: u32 = 0;
pub const CPU_SUBTYPE_ARM64_V8: u32 = 1;
pub const CPU_SUBTYPE_ARM64E: u32 = 2;

// ============================================================================
// File Types
// ============================================================================

pub const MH_OBJECT: u32 = 0x1;
pub const MH_EXECUTE: u32 = 0x2;
pub const MH_FVMLIB: u32 = 0x3;
pub const MH_CORE: u32 = 0x4;
pub const MH_PRELOAD: u32 = 0x5;
pub const MH_DYLIB: u32 = 0x6;
pub const MH_DYLINKER: u32 = 0x7;
pub const MH_BUNDLE: u32 = 0x8;
pub const MH_DSYM: u32 = 0xa;

// ============================================================================
// Mach Header Flags
// ============================================================================

pub const MH_NOUNDEFS: u32 = 0x0000_0001;
pub const MH_INCRLINK: u32 = 0x0000_0002;
pub const MH_DYLDLINK: u32 = 0x0000_0004;
pub const MH_BINDATLOAD: u32 = 0x0000_0008;
pub const MH_PREBOUND: u32 = 0x0000_0010;
pub const MH_TWOLEVEL: u32 = 0x0000_0080;
pub const MH_FORCE_FLAT: u32 = 0x0000_0100;
pub const MH_SUBSECTIONS_VIA_SYMBOLS: u32 = 0x0000_2000;
pub const MH_WEAK_DEFINES: u32 = 0x0000_8000;
pub const MH_BINDS_TO_WEAK: u32 = 0x0001_0000;
pub const MH_ALLOW_STACK_EXECUTION: u32 = 0x0002_0000;
pub const MH_ROOT_SAFE: u32 = 0x0004_0000;
pub const MH_SETUID_SAFE: u32 = 0x0008_0000;
pub const MH_NO_REEXPORTED_DYLIBS: u32 = 0x0010_0000;
pub const MH_PIE: u32 = 0x0020_0000;
pub const MH_HAS_TLV_DESCRIPTORS: u32 = 0x0080_0000;
pub const MH_NO_HEAP_EXECUTION: u32 = 0x0100_0000;

// ============================================================================
// Load Commands
// ============================================================================

pub const LC_REQ_DYLD: u32 = 0x8000_0000;
pub const LC_SEGMENT: u32 = 0x1;
pub const LC_SYMTAB: u32 = 0x2;
pub const LC_SYMSEG: u32 = 0x3;
pub const LC_THREAD: u32 = 0x4;
pub const LC_UNIXTHREAD: u32 = 0x5;
pub const LC_DYSYMTAB: u32 = 0xb;
pub const LC_LOAD_DYLIB: u32 = 0xc;
pub const LC_ID_DYLIB: u32 = 0xd;
pub const LC_LOAD_DYLINKER: u32 = 0xe;
pub const LC_ID_DYLINKER: u32 = 0xf;
pub const LC_SUB_FRAMEWORK: u32 = 0x12;
pub const LC_SUB_UMBRELLA: u32 = 0x13;
pub const LC_SUB_CLIENT: u32 = 0x14;
pub const LC_SUB_LIBRARY: u32 = 0x15;
pub const LC_LOAD_WEAK_DYLIB: u32 = 0x18 | LC_REQ_DYLD;
pub const LC_SEGMENT_64: u32 = 0x19;
pub const LC_UUID: u32 = 0x1b;
pub const LC_RPATH: u32 = 0x1c | LC_REQ_DYLD;
pub const LC_CODE_SIGNATURE: u32 = 0x1d;
pub const LC_SEGMENT_SPLIT_INFO: u32 = 0x1e;
pub const LC_REEXPORT_DYLIB: u32 = 0x1f | LC_REQ_DYLD;
pub const LC_DYLD_INFO: u32 = 0x22;
pub const LC_DYLD_INFO_ONLY: u32 = 0x22 | LC_REQ_DYLD;
pub const LC_VERSION_MIN_MACOSX: u32 = 0x24;
pub const LC_FUNCTION_STARTS: u32 = 0x26;
pub const LC_DYLD_ENVIRONMENT: u32 = 0x27;
pub const LC_MAIN: u32 = 0x28 | LC_REQ_DYLD;
pub const LC_DATA_IN_CODE: u32 = 0x29;
pub const LC_SOURCE_VERSION: u32 = 0x2a;
pub const LC_DYLIB_CODE_SIGN_DRS: u32 = 0x2b;
pub const LC_LINKER_OPTION: u32 = 0x2d;
pub const LC_BUILD_VERSION: u32 = 0x32;
pub const LC_DYLD_EXPORTS_TRIE: u32 = 0x33 | LC_REQ_DYLD;
pub const LC_DYLD_CHAINED_FIXUPS: u32 = 0x34 | LC_REQ_DYLD;

// ============================================================================
// Platforms & Build Tools (LC_BUILD_VERSION)
// ============================================================================

pub const PLATFORM_MACOS: u32 = 1;
pub const PLATFORM_IOS: u32 = 2;
pub const PLATFORM_TVOS: u32 = 3;
pub const PLATFORM_WATCHOS: u32 = 4;
pub const PLATFORM_BRIDGEOS: u32 = 5;
pub const PLATFORM_MACCATALYST: u32 = 6;
pub const PLATFORM_IOSSIMULATOR: u32 = 7;

pub const TOOL_CLANG: u32 = 1;
pub const TOOL_SWIFT: u32 = 2;
pub const TOOL_LD: u32 = 3;
pub const TOOL_LLD: u32 = 4;

// ============================================================================
// VM Protections & Segment Flags
// ============================================================================

pub const VM_PROT_NONE: u32 = 0x00;
pub const VM_PROT_READ: u32 = 0x01;
pub const VM_PROT_WRITE: u32 = 0x02;
pub const VM_PROT_EXECUTE: u32 = 0x04;

pub const SG_HIGHVM: u32 = 0x1;
pub const SG_NORELOC: u32 = 0x4;
pub const SG_READ_ONLY: u32 = 0x10;

// ============================================================================
// Section Types & Attributes
// ============================================================================

pub const SECTION_TYPE: u32 = 0x0000_00ff;
pub const SECTION_ATTRIBUTES: u32 = 0xffff_ff00;
pub const SECTION_ATTRIBUTES_USR: u32 = 0xff00_0000;
pub const SECTION_ATTRIBUTES_SYS: u32 = 0x00ff_ff00;

pub const S_REGULAR: u32 = 0x0;
pub const S_ZEROFILL: u32 = 0x1;
pub const S_CSTRING_LITERALS: u32 = 0x2;
pub const S_4BYTE_LITERALS: u32 = 0x3;
pub const S_8BYTE_LITERALS: u32 = 0x4;
pub const S_LITERAL_POINTERS: u32 = 0x5;
pub const S_NON_LAZY_SYMBOL_POINTERS: u32 = 0x6;
pub const S_LAZY_SYMBOL_POINTERS: u32 = 0x7;
pub const S_SYMBOL_STUBS: u32 = 0x8;
pub const S_MOD_INIT_FUNC_POINTERS: u32 = 0x9;
pub const S_MOD_TERM_FUNC_POINTERS: u32 = 0xa;
pub const S_COALESCED: u32 = 0xb;
pub const S_GB_ZEROFILL: u32 = 0xc;
pub const S_INTERPOSING: u32 = 0xd;
pub const S_16BYTE_LITERALS: u32 = 0xe;
pub const S_DTRACE_DOF: u32 = 0xf;
pub const S_LAZY_DYLIB_SYMBOL_POINTERS: u32 = 0x10;
pub const S_THREAD_LOCAL_REGULAR: u32 = 0x11;
pub const S_THREAD_LOCAL_ZEROFILL: u32 = 0x12;
pub const S_THREAD_LOCAL_VARIABLES: u32 = 0x13;
pub const S_THREAD_LOCAL_VARIABLE_POINTERS: u32 = 0x14;
pub const S_THREAD_LOCAL_INIT_FUNCTION_POINTERS: u32 = 0x15;
pub const S_INIT_FUNC_OFFSETS: u32 = 0x16;

pub const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
pub const S_ATTR_NO_TOC: u32 = 0x4000_0000;
pub const S_ATTR_STRIP_STATIC_SYMS: u32 = 0x2000_0000;
pub const S_ATTR_NO_DEAD_STRIP: u32 = 0x1000_0000;
pub const S_ATTR_LIVE_SUPPORT: u32 = 0x0800_0000;
pub const S_ATTR_SELF_MODIFYING_CODE: u32 = 0x0400_0000;
pub const S_ATTR_DEBUG: u32 = 0x0200_0000;
pub const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;
pub const S_ATTR_EXT_RELOC: u32 = 0x0000_0200;
pub const S_ATTR_LOC_RELOC: u32 = 0x0000_0100;

// ============================================================================
// Symbol Table (nlist_64) Constants
// ============================================================================

pub const N_STAB: u8 = 0xe0;
pub const N_PEXT: u8 = 0x10;
pub const N_TYPE: u8 = 0x0e;
pub const N_EXT: u8 = 0x01;

pub const N_UNDF: u8 = 0x0;
pub const N_ABS: u8 = 0x2;
pub const N_INDR: u8 = 0xa;
pub const N_PBUD: u8 = 0xc;
pub const N_SECT: u8 = 0xe;

// STAB debug symbol types (for dsymutil / lldb debug map)
pub const N_GSYM: u8 = 0x20;
pub const N_FUN: u8 = 0x24;
pub const N_STSYM: u8 = 0x26;
pub const N_LCSYM: u8 = 0x28;
pub const N_BNSYM: u8 = 0x2e;
pub const N_AST: u8 = 0x32;
pub const N_ENSYM: u8 = 0x4e;
pub const N_SO: u8 = 0x64;
pub const N_OSO: u8 = 0x66;

pub const NO_SECT: u8 = 0;

pub const N_ARM_THUMB_DEF: u16 = 0x0008;
pub const N_NO_DEAD_STRIP: u16 = 0x0020;
pub const N_DESC_DISCARDED: u16 = 0x0020;
pub const N_WEAK_REF: u16 = 0x0040;
pub const N_WEAK_DEF: u16 = 0x0080;
pub const N_REF_TO_WEAK: u16 = 0x0080;
pub const N_SYMBOL_RESOLVER: u16 = 0x0100;
pub const N_ALT_ENTRY: u16 = 0x0200;
pub const N_COLD_FUNC: u16 = 0x0400;

pub const REFERENCE_TYPE: u16 = 0x7;
pub const REFERENCE_FLAG_UNDEFINED_NON_LAZY: u16 = 0;
pub const REFERENCE_FLAG_UNDEFINED_LAZY: u16 = 1;
pub const REFERENCE_FLAG_DEFINED: u16 = 2;
pub const REFERENCE_FLAG_PRIVATE_DEFINED: u16 = 3;
pub const REFERENCE_FLAG_PRIVATE_UNDEFINED_NON_LAZY: u16 = 4;
pub const REFERENCE_FLAG_PRIVATE_UNDEFINED_LAZY: u16 = 5;

pub const SELF_LIBRARY_ORDINAL: u8 = 0x00;
pub const DYNAMIC_LOOKUP_ORDINAL: u8 = 0xfe;
pub const EXECUTABLE_ORDINAL: u8 = 0xff;

// ============================================================================
// ARM64 Relocations
// ============================================================================

pub const ARM64_RELOC_UNSIGNED: u8 = 0;
pub const ARM64_RELOC_SUBTRACTOR: u8 = 1;
pub const ARM64_RELOC_BRANCH26: u8 = 2;
pub const ARM64_RELOC_PAGE21: u8 = 3;
pub const ARM64_RELOC_PAGEOFF12: u8 = 4;
pub const ARM64_RELOC_GOT_LOAD_PAGE21: u8 = 5;
pub const ARM64_RELOC_GOT_LOAD_PAGEOFF12: u8 = 6;
pub const ARM64_RELOC_POINTER_TO_GOT: u8 = 7;
pub const ARM64_RELOC_TLVP_LOAD_PAGE21: u8 = 8;
pub const ARM64_RELOC_TLVP_LOAD_PAGEOFF12: u8 = 9;
pub const ARM64_RELOC_ADDEND: u8 = 10;
pub const ARM64_RELOC_AUTHENTICATED_POINTER: u8 = 11;

// ============================================================================
// Chained Fixups (LC_DYLD_CHAINED_FIXUPS)
// ============================================================================

pub const DYLD_CHAINED_FIXUPS_VERSION: u32 = 0;

pub const DYLD_CHAINED_PTR_START_NONE: u16 = 0xffff;
pub const DYLD_CHAINED_PTR_START_MULTI: u16 = 0x8000;
pub const DYLD_CHAINED_PTR_START_LAST: u16 = 0x8000;

pub const DYLD_CHAINED_PTR_ARM64E: u16 = 1;
pub const DYLD_CHAINED_PTR_64: u16 = 2;
pub const DYLD_CHAINED_PTR_32: u16 = 3;
pub const DYLD_CHAINED_PTR_32_CACHE: u16 = 4;
pub const DYLD_CHAINED_PTR_32_FIRMWARE: u16 = 5;
pub const DYLD_CHAINED_PTR_64_OFFSET: u16 = 6;
pub const DYLD_CHAINED_PTR_ARM64E_OFFSET: u16 = 7;
pub const DYLD_CHAINED_PTR_ARM64E_KERNEL: u16 = 7;
pub const DYLD_CHAINED_PTR_64_KERNEL_CACHE: u16 = 8;
pub const DYLD_CHAINED_PTR_ARM64E_USERLAND: u16 = 9;
pub const DYLD_CHAINED_PTR_ARM64E_FIRMWARE: u16 = 10;
pub const DYLD_CHAINED_PTR_X86_64_KERNEL_CACHE: u16 = 11;
pub const DYLD_CHAINED_PTR_ARM64E_USERLAND24: u16 = 12;

pub const DYLD_CHAINED_IMPORT: u32 = 1;
pub const DYLD_CHAINED_IMPORT_ADDEND: u32 = 2;
pub const DYLD_CHAINED_IMPORT_ADDEND64: u32 = 3;

// ============================================================================
// Code Signature Constants (LC_CODE_SIGNATURE)
// ============================================================================

pub const CS_MAGIC_REQUIREMENT: u32 = 0xfade_0c00;
pub const CS_MAGIC_REQUIREMENTS: u32 = 0xfade_0c01;
pub const CS_MAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
pub const CS_MAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
pub const CS_MAGIC_DETACHED_SIGNATURE: u32 = 0xfade_0cc1;
pub const CS_MAGIC_BLOBWRAPPER: u32 = 0xfade_0b01;

pub const CS_ADHOC: u32 = 0x0000_0002;
pub const CS_LINKER_SIGNED: u32 = 0x0002_0000;

pub const CS_HASHTYPE_SHA256: u8 = 2;
pub const CS_EXECSEG_MAIN_BINARY: u64 = 0x1;
pub const CSSLOT_CODEDIRECTORY: u32 = 0;
pub const CS_CD_VERSION_EXECSEG: u32 = 0x0002_0400;
pub const CS_PAGE_SIZE: usize = 4096;
pub const CS_PAGE_SIZE_SHIFT: u8 = 12;

// Indirect symbol table special values
pub const INDIRECT_SYMBOL_LOCAL: u32 = 0x8000_0000;
pub const INDIRECT_SYMBOL_ABS: u32 = 0x4000_0000;

// Export trie flags
pub const EXPORT_SYMBOL_FLAGS_KIND_MASK: u64 = 0x03;
pub const EXPORT_SYMBOL_FLAGS_KIND_REGULAR: u64 = 0x00;
pub const EXPORT_SYMBOL_FLAGS_KIND_THREAD_LOCAL: u64 = 0x01;
pub const EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE: u64 = 0x02;
pub const EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION: u64 = 0x04;
pub const EXPORT_SYMBOL_FLAGS_REEXPORT: u64 = 0x08;
pub const EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER: u64 = 0x10;

// ============================================================================
// Apple Silicon / macOS Layout Constants
// ============================================================================

pub const ARM64_PAGE_SIZE: u64 = 0x4000; // 16 KiB
pub const PAGEZERO_SIZE: u64 = 0x1_0000_0000; // 4 GiB
pub const DYLD_PATH: &str = "/usr/lib/dyld";

// ============================================================================
// Byte & Alignment Helpers
// ============================================================================

#[inline]
pub fn align_up(value: u64, align: u64) -> u64 {
    if align <= 1 {
        return value;
    }
    debug_assert!(align.is_power_of_two());
    (value + align - 1) & !(align - 1)
}

#[inline]
pub fn align_up_usize(value: usize, align: usize) -> usize {
    if align <= 1 {
        return value;
    }
    debug_assert!(align.is_power_of_two());
    (value + align - 1) & !(align - 1)
}

#[inline]
pub fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let bytes: [u8; 2] = buf.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

#[inline]
pub fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

#[inline]
pub fn read_i32_le(buf: &[u8], off: usize) -> Option<i32> {
    let bytes: [u8; 4] = buf.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(i32::from_le_bytes(bytes))
}

#[inline]
pub fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let bytes: [u8; 8] = buf.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

#[inline]
pub fn read_u32_be(buf: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

#[inline]
pub fn read_u64_be(buf: &[u8], off: usize) -> Option<u64> {
    let bytes: [u8; 8] = buf.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_be_bytes(bytes))
}

#[inline]
pub fn write_u16_le(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

#[inline]
pub fn write_u32_le(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

#[inline]
pub fn write_i32_le(out: &mut Vec<u8>, v: i32) {
    out.extend_from_slice(&v.to_le_bytes());
}

#[inline]
pub fn write_u64_le(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

#[inline]
pub fn write_u32_be(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

#[inline]
pub fn write_u64_be(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

/// Convert a string into a fixed 16-byte NUL-padded Mach-O segment/section name.
pub fn make_fixed_name(s: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    let bytes = s.as_bytes();
    let len = bytes.len().min(16);
    out[..len].copy_from_slice(&bytes[..len]);
    out
}

/// Extract a UTF-8 string from a fixed 16-byte NUL-padded name.
pub fn fixed_name_str(bytes: &[u8; 16]) -> &str {
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(16);
    std::str::from_utf8(&bytes[..len]).unwrap_or("")
}

/// Extract a NUL-terminated UTF-8 string starting at `off` in `buf`.
pub fn read_cstr(buf: &[u8], off: usize) -> Option<&str> {
    let slice = buf.get(off..)?;
    let len = slice.iter().position(|&b| b == 0)?;
    std::str::from_utf8(&slice[..len]).ok()
}

/// Encode a `major.minor.patch` version into Mach-O's `XXXX.YY.ZZ` packed `u32`.
pub const fn encode_version(major: u32, minor: u32, patch: u32) -> u32 {
    ((major & 0xffff) << 16) | ((minor & 0xff) << 8) | (patch & 0xff)
}

/// Decode a Mach-O packed `u32` version into `(major, minor, patch)`.
pub const fn decode_version(v: u32) -> (u32, u32, u32) {
    ((v >> 16) & 0xffff, (v >> 8) & 0xff, v & 0xff)
}

// ============================================================================
// Mach-O Structs
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachHeader64 {
    pub magic: u32,
    pub cputype: u32,
    pub cpusubtype: u32,
    pub filetype: u32,
    pub ncmds: u32,
    pub sizeofcmds: u32,
    pub flags: u32,
    pub reserved: u32,
}

impl MachHeader64 {
    pub const SIZE: usize = 32;

    pub fn new_arm64(filetype: u32, flags: u32) -> Self {
        Self {
            magic: MH_MAGIC_64,
            cputype: CPU_TYPE_ARM64,
            cpusubtype: CPU_SUBTYPE_ARM64_ALL,
            filetype,
            ncmds: 0,
            sizeofcmds: 0,
            flags,
            reserved: 0,
        }
    }

    pub fn read_from(buf: &[u8], off: usize) -> Option<Self> {
        Some(Self {
            magic: read_u32_le(buf, off)?,
            cputype: read_u32_le(buf, off + 4)?,
            cpusubtype: read_u32_le(buf, off + 8)?,
            filetype: read_u32_le(buf, off + 12)?,
            ncmds: read_u32_le(buf, off + 16)?,
            sizeofcmds: read_u32_le(buf, off + 20)?,
            flags: read_u32_le(buf, off + 24)?,
            reserved: read_u32_le(buf, off + 28)?,
        })
    }

    pub fn write_to(&self, out: &mut Vec<u8>) {
        write_u32_le(out, self.magic);
        write_u32_le(out, self.cputype);
        write_u32_le(out, self.cpusubtype);
        write_u32_le(out, self.filetype);
        write_u32_le(out, self.ncmds);
        write_u32_le(out, self.sizeofcmds);
        write_u32_le(out, self.flags);
        write_u32_le(out, self.reserved);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadCommandHeader {
    pub cmd: u32,
    pub cmdsize: u32,
}

impl LoadCommandHeader {
    pub const SIZE: usize = 8;

    pub fn read_from(buf: &[u8], off: usize) -> Option<Self> {
        Some(Self {
            cmd: read_u32_le(buf, off)?,
            cmdsize: read_u32_le(buf, off + 4)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegmentCommand64 {
    pub cmd: u32,
    pub cmdsize: u32,
    pub segname: [u8; 16],
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
    pub maxprot: u32,
    pub initprot: u32,
    pub nsects: u32,
    pub flags: u32,
}

impl SegmentCommand64 {
    pub const SIZE: usize = 72;

    pub fn new(name: &str, nsects: u32) -> Self {
        Self {
            cmd: LC_SEGMENT_64,
            cmdsize: (Self::SIZE + (nsects as usize) * Section64::SIZE) as u32,
            segname: make_fixed_name(name),
            vmaddr: 0,
            vmsize: 0,
            fileoff: 0,
            filesize: 0,
            maxprot: VM_PROT_NONE,
            initprot: VM_PROT_NONE,
            nsects,
            flags: 0,
        }
    }

    pub fn segname_str(&self) -> &str {
        fixed_name_str(&self.segname)
    }

    pub fn read_from(buf: &[u8], off: usize) -> Option<Self> {
        let segname: [u8; 16] = buf.get(off + 8..off + 24)?.try_into().ok()?;
        Some(Self {
            cmd: read_u32_le(buf, off)?,
            cmdsize: read_u32_le(buf, off + 4)?,
            segname,
            vmaddr: read_u64_le(buf, off + 24)?,
            vmsize: read_u64_le(buf, off + 32)?,
            fileoff: read_u64_le(buf, off + 40)?,
            filesize: read_u64_le(buf, off + 48)?,
            maxprot: read_u32_le(buf, off + 56)?,
            initprot: read_u32_le(buf, off + 60)?,
            nsects: read_u32_le(buf, off + 64)?,
            flags: read_u32_le(buf, off + 68)?,
        })
    }

    pub fn write_to(&self, out: &mut Vec<u8>) {
        write_u32_le(out, self.cmd);
        write_u32_le(out, self.cmdsize);
        out.extend_from_slice(&self.segname);
        write_u64_le(out, self.vmaddr);
        write_u64_le(out, self.vmsize);
        write_u64_le(out, self.fileoff);
        write_u64_le(out, self.filesize);
        write_u32_le(out, self.maxprot);
        write_u32_le(out, self.initprot);
        write_u32_le(out, self.nsects);
        write_u32_le(out, self.flags);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Section64 {
    pub sectname: [u8; 16],
    pub segname: [u8; 16],
    pub addr: u64,
    pub size: u64,
    pub offset: u32,
    pub align: u32,
    pub reloff: u32,
    pub nreloc: u32,
    pub flags: u32,
    pub reserved1: u32,
    pub reserved2: u32,
    pub reserved3: u32,
}

impl Section64 {
    pub const SIZE: usize = 80;

    pub fn new(segname: &str, sectname: &str) -> Self {
        Self {
            sectname: make_fixed_name(sectname),
            segname: make_fixed_name(segname),
            addr: 0,
            size: 0,
            offset: 0,
            align: 0,
            reloff: 0,
            nreloc: 0,
            flags: S_REGULAR,
            reserved1: 0,
            reserved2: 0,
            reserved3: 0,
        }
    }

    pub fn sectname_str(&self) -> &str {
        fixed_name_str(&self.sectname)
    }

    pub fn segname_str(&self) -> &str {
        fixed_name_str(&self.segname)
    }

    pub fn section_type(&self) -> u32 {
        self.flags & SECTION_TYPE
    }

    pub fn section_attrs(&self) -> u32 {
        self.flags & SECTION_ATTRIBUTES
    }

    pub fn is_zerofill(&self) -> bool {
        matches!(
            self.section_type(),
            S_ZEROFILL | S_GB_ZEROFILL | S_THREAD_LOCAL_ZEROFILL
        )
    }

    pub fn read_from(buf: &[u8], off: usize) -> Option<Self> {
        let sectname: [u8; 16] = buf.get(off..off + 16)?.try_into().ok()?;
        let segname: [u8; 16] = buf.get(off + 16..off + 32)?.try_into().ok()?;
        Some(Self {
            sectname,
            segname,
            addr: read_u64_le(buf, off + 32)?,
            size: read_u64_le(buf, off + 40)?,
            offset: read_u32_le(buf, off + 48)?,
            align: read_u32_le(buf, off + 52)?,
            reloff: read_u32_le(buf, off + 56)?,
            nreloc: read_u32_le(buf, off + 60)?,
            flags: read_u32_le(buf, off + 64)?,
            reserved1: read_u32_le(buf, off + 68)?,
            reserved2: read_u32_le(buf, off + 72)?,
            reserved3: read_u32_le(buf, off + 76)?,
        })
    }

    pub fn write_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.sectname);
        out.extend_from_slice(&self.segname);
        write_u64_le(out, self.addr);
        write_u64_le(out, self.size);
        write_u32_le(out, self.offset);
        write_u32_le(out, self.align);
        write_u32_le(out, self.reloff);
        write_u32_le(out, self.nreloc);
        write_u32_le(out, self.flags);
        write_u32_le(out, self.reserved1);
        write_u32_le(out, self.reserved2);
        write_u32_le(out, self.reserved3);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SymtabCommand {
    pub cmd: u32,
    pub cmdsize: u32,
    pub symoff: u32,
    pub nsyms: u32,
    pub stroff: u32,
    pub strsize: u32,
}

impl SymtabCommand {
    pub const SIZE: usize = 24;

    pub fn new(symoff: u32, nsyms: u32, stroff: u32, strsize: u32) -> Self {
        Self {
            cmd: LC_SYMTAB,
            cmdsize: Self::SIZE as u32,
            symoff,
            nsyms,
            stroff,
            strsize,
        }
    }

    pub fn read_from(buf: &[u8], off: usize) -> Option<Self> {
        Some(Self {
            cmd: read_u32_le(buf, off)?,
            cmdsize: read_u32_le(buf, off + 4)?,
            symoff: read_u32_le(buf, off + 8)?,
            nsyms: read_u32_le(buf, off + 12)?,
            stroff: read_u32_le(buf, off + 16)?,
            strsize: read_u32_le(buf, off + 20)?,
        })
    }

    pub fn write_to(&self, out: &mut Vec<u8>) {
        write_u32_le(out, self.cmd);
        write_u32_le(out, self.cmdsize);
        write_u32_le(out, self.symoff);
        write_u32_le(out, self.nsyms);
        write_u32_le(out, self.stroff);
        write_u32_le(out, self.strsize);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DysymtabCommand {
    pub cmd: u32,
    pub cmdsize: u32,
    pub ilocalsym: u32,
    pub nlocalsym: u32,
    pub iextdefsym: u32,
    pub nextdefsym: u32,
    pub iundefsym: u32,
    pub nundefsym: u32,
    pub tocoff: u32,
    pub ntoc: u32,
    pub modtaboff: u32,
    pub nmodtab: u32,
    pub extrefsymoff: u32,
    pub nextrefsyms: u32,
    pub indirectsymoff: u32,
    pub nindirectsyms: u32,
    pub extreloff: u32,
    pub nextrel: u32,
    pub locreloff: u32,
    pub nlocrel: u32,
}

impl DysymtabCommand {
    pub const SIZE: usize = 80;

    pub fn new() -> Self {
        Self {
            cmd: LC_DYSYMTAB,
            cmdsize: Self::SIZE as u32,
            ..Self::default()
        }
    }

    pub fn read_from(buf: &[u8], off: usize) -> Option<Self> {
        Some(Self {
            cmd: read_u32_le(buf, off)?,
            cmdsize: read_u32_le(buf, off + 4)?,
            ilocalsym: read_u32_le(buf, off + 8)?,
            nlocalsym: read_u32_le(buf, off + 12)?,
            iextdefsym: read_u32_le(buf, off + 16)?,
            nextdefsym: read_u32_le(buf, off + 20)?,
            iundefsym: read_u32_le(buf, off + 24)?,
            nundefsym: read_u32_le(buf, off + 28)?,
            tocoff: read_u32_le(buf, off + 32)?,
            ntoc: read_u32_le(buf, off + 36)?,
            modtaboff: read_u32_le(buf, off + 40)?,
            nmodtab: read_u32_le(buf, off + 44)?,
            extrefsymoff: read_u32_le(buf, off + 48)?,
            nextrefsyms: read_u32_le(buf, off + 52)?,
            indirectsymoff: read_u32_le(buf, off + 56)?,
            nindirectsyms: read_u32_le(buf, off + 60)?,
            extreloff: read_u32_le(buf, off + 64)?,
            nextrel: read_u32_le(buf, off + 68)?,
            locreloff: read_u32_le(buf, off + 72)?,
            nlocrel: read_u32_le(buf, off + 76)?,
        })
    }

    pub fn write_to(&self, out: &mut Vec<u8>) {
        write_u32_le(out, self.cmd);
        write_u32_le(out, self.cmdsize);
        write_u32_le(out, self.ilocalsym);
        write_u32_le(out, self.nlocalsym);
        write_u32_le(out, self.iextdefsym);
        write_u32_le(out, self.nextdefsym);
        write_u32_le(out, self.iundefsym);
        write_u32_le(out, self.nundefsym);
        write_u32_le(out, self.tocoff);
        write_u32_le(out, self.ntoc);
        write_u32_le(out, self.modtaboff);
        write_u32_le(out, self.nmodtab);
        write_u32_le(out, self.extrefsymoff);
        write_u32_le(out, self.nextrefsyms);
        write_u32_le(out, self.indirectsymoff);
        write_u32_le(out, self.nindirectsyms);
        write_u32_le(out, self.extreloff);
        write_u32_le(out, self.nextrel);
        write_u32_le(out, self.locreloff);
        write_u32_le(out, self.nlocrel);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DylibCommand {
    pub cmd: u32,
    pub cmdsize: u32,
    pub name_offset: u32,
    pub timestamp: u32,
    pub current_version: u32,
    pub compatibility_version: u32,
    pub name: String,
}

impl DylibCommand {
    pub const HEADER_SIZE: usize = 24;

    pub fn new(
        cmd: u32,
        name: impl Into<String>,
        current_version: u32,
        compatibility_version: u32,
    ) -> Self {
        let name = name.into();
        let cmdsize = align_up_usize(Self::HEADER_SIZE + name.len() + 1, 8) as u32;
        Self {
            cmd,
            cmdsize,
            name_offset: Self::HEADER_SIZE as u32,
            timestamp: 2,
            current_version,
            compatibility_version,
            name,
        }
    }

    pub fn read_from(buf: &[u8], off: usize) -> Option<Self> {
        let cmd = read_u32_le(buf, off)?;
        let cmdsize = read_u32_le(buf, off + 4)?;
        let name_offset = read_u32_le(buf, off + 8)?;
        let timestamp = read_u32_le(buf, off + 12)?;
        let current_version = read_u32_le(buf, off + 16)?;
        let compatibility_version = read_u32_le(buf, off + 20)?;
        let end = off.checked_add(cmdsize as usize)?;
        let cmd_slice = buf.get(off..end)?;
        let name = read_cstr(cmd_slice, name_offset as usize)?.to_string();
        Some(Self {
            cmd,
            cmdsize,
            name_offset,
            timestamp,
            current_version,
            compatibility_version,
            name,
        })
    }

    pub fn write_to(&self, out: &mut Vec<u8>) {
        let start = out.len();
        let cmdsize = align_up_usize(Self::HEADER_SIZE + self.name.len() + 1, 8);
        write_u32_le(out, self.cmd);
        write_u32_le(out, cmdsize as u32);
        write_u32_le(out, Self::HEADER_SIZE as u32);
        write_u32_le(out, self.timestamp);
        write_u32_le(out, self.current_version);
        write_u32_le(out, self.compatibility_version);
        out.extend_from_slice(self.name.as_bytes());
        out.push(0);
        while out.len() - start < cmdsize {
            out.push(0);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DylinkerCommand {
    pub cmd: u32,
    pub cmdsize: u32,
    pub name_offset: u32,
    pub name: String,
}

impl DylinkerCommand {
    pub const HEADER_SIZE: usize = 12;

    pub fn new(cmd: u32, name: impl Into<String>) -> Self {
        let name = name.into();
        let cmdsize = align_up_usize(Self::HEADER_SIZE + name.len() + 1, 8) as u32;
        Self {
            cmd,
            cmdsize,
            name_offset: Self::HEADER_SIZE as u32,
            name,
        }
    }

    pub fn load_dyld() -> Self {
        Self::new(LC_LOAD_DYLINKER, DYLD_PATH)
    }

    pub fn read_from(buf: &[u8], off: usize) -> Option<Self> {
        let cmd = read_u32_le(buf, off)?;
        let cmdsize = read_u32_le(buf, off + 4)?;
        let name_offset = read_u32_le(buf, off + 8)?;
        let end = off.checked_add(cmdsize as usize)?;
        let cmd_slice = buf.get(off..end)?;
        let name = read_cstr(cmd_slice, name_offset as usize)?.to_string();
        Some(Self {
            cmd,
            cmdsize,
            name_offset,
            name,
        })
    }

    pub fn write_to(&self, out: &mut Vec<u8>) {
        let start = out.len();
        let cmdsize = align_up_usize(Self::HEADER_SIZE + self.name.len() + 1, 8);
        write_u32_le(out, self.cmd);
        write_u32_le(out, cmdsize as u32);
        write_u32_le(out, Self::HEADER_SIZE as u32);
        out.extend_from_slice(self.name.as_bytes());
        out.push(0);
        while out.len() - start < cmdsize {
            out.push(0);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryPointCommand {
    pub cmd: u32,
    pub cmdsize: u32,
    pub entryoff: u64,
    pub stacksize: u64,
}

impl EntryPointCommand {
    pub const SIZE: usize = 24;

    pub fn new(entryoff: u64, stacksize: u64) -> Self {
        Self {
            cmd: LC_MAIN,
            cmdsize: Self::SIZE as u32,
            entryoff,
            stacksize,
        }
    }

    pub fn read_from(buf: &[u8], off: usize) -> Option<Self> {
        Some(Self {
            cmd: read_u32_le(buf, off)?,
            cmdsize: read_u32_le(buf, off + 4)?,
            entryoff: read_u64_le(buf, off + 8)?,
            stacksize: read_u64_le(buf, off + 16)?,
        })
    }

    pub fn write_to(&self, out: &mut Vec<u8>) {
        write_u32_le(out, self.cmd);
        write_u32_le(out, self.cmdsize);
        write_u64_le(out, self.entryoff);
        write_u64_le(out, self.stacksize);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildToolVersion {
    pub tool: u32,
    pub version: u32,
}

impl BuildToolVersion {
    pub const SIZE: usize = 8;

    pub fn read_from(buf: &[u8], off: usize) -> Option<Self> {
        Some(Self {
            tool: read_u32_le(buf, off)?,
            version: read_u32_le(buf, off + 4)?,
        })
    }

    pub fn write_to(&self, out: &mut Vec<u8>) {
        write_u32_le(out, self.tool);
        write_u32_le(out, self.version);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildVersionCommand {
    pub cmd: u32,
    pub cmdsize: u32,
    pub platform: u32,
    pub minos: u32,
    pub sdk: u32,
    pub tools: Vec<BuildToolVersion>,
}

impl BuildVersionCommand {
    pub const HEADER_SIZE: usize = 24;

    pub fn new(platform: u32, minos: u32, sdk: u32, tools: Vec<BuildToolVersion>) -> Self {
        let cmdsize = (Self::HEADER_SIZE + tools.len() * BuildToolVersion::SIZE) as u32;
        Self {
            cmd: LC_BUILD_VERSION,
            cmdsize,
            platform,
            minos,
            sdk,
            tools,
        }
    }

    pub fn read_from(buf: &[u8], off: usize) -> Option<Self> {
        let cmd = read_u32_le(buf, off)?;
        let cmdsize = read_u32_le(buf, off + 4)?;
        let platform = read_u32_le(buf, off + 8)?;
        let minos = read_u32_le(buf, off + 12)?;
        let sdk = read_u32_le(buf, off + 16)?;
        let ntools = read_u32_le(buf, off + 20)? as usize;
        let mut tools = Vec::with_capacity(ntools);
        for i in 0..ntools {
            tools.push(BuildToolVersion::read_from(
                buf,
                off + Self::HEADER_SIZE + i * BuildToolVersion::SIZE,
            )?);
        }
        Some(Self {
            cmd,
            cmdsize,
            platform,
            minos,
            sdk,
            tools,
        })
    }

    pub fn write_to(&self, out: &mut Vec<u8>) {
        let cmdsize = (Self::HEADER_SIZE + self.tools.len() * BuildToolVersion::SIZE) as u32;
        write_u32_le(out, self.cmd);
        write_u32_le(out, cmdsize);
        write_u32_le(out, self.platform);
        write_u32_le(out, self.minos);
        write_u32_le(out, self.sdk);
        write_u32_le(out, self.tools.len() as u32);
        for t in &self.tools {
            t.write_to(out);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkeditDataCommand {
    pub cmd: u32,
    pub cmdsize: u32,
    pub dataoff: u32,
    pub datasize: u32,
}

impl LinkeditDataCommand {
    pub const SIZE: usize = 16;

    pub fn new(cmd: u32, dataoff: u32, datasize: u32) -> Self {
        Self {
            cmd,
            cmdsize: Self::SIZE as u32,
            dataoff,
            datasize,
        }
    }

    pub fn read_from(buf: &[u8], off: usize) -> Option<Self> {
        Some(Self {
            cmd: read_u32_le(buf, off)?,
            cmdsize: read_u32_le(buf, off + 4)?,
            dataoff: read_u32_le(buf, off + 8)?,
            datasize: read_u32_le(buf, off + 12)?,
        })
    }

    pub fn write_to(&self, out: &mut Vec<u8>) {
        write_u32_le(out, self.cmd);
        write_u32_le(out, self.cmdsize);
        write_u32_le(out, self.dataoff);
        write_u32_le(out, self.datasize);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UuidCommand {
    pub cmd: u32,
    pub cmdsize: u32,
    pub uuid: [u8; 16],
}

impl UuidCommand {
    pub const SIZE: usize = 24;

    pub fn new(uuid: [u8; 16]) -> Self {
        Self {
            cmd: LC_UUID,
            cmdsize: Self::SIZE as u32,
            uuid,
        }
    }

    pub fn read_from(buf: &[u8], off: usize) -> Option<Self> {
        let uuid: [u8; 16] = buf.get(off + 8..off + 24)?.try_into().ok()?;
        Some(Self {
            cmd: read_u32_le(buf, off)?,
            cmdsize: read_u32_le(buf, off + 4)?,
            uuid,
        })
    }

    pub fn write_to(&self, out: &mut Vec<u8>) {
        write_u32_le(out, self.cmd);
        write_u32_le(out, self.cmdsize);
        out.extend_from_slice(&self.uuid);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceVersionCommand {
    pub cmd: u32,
    pub cmdsize: u32,
    pub version: u64,
}

impl SourceVersionCommand {
    pub const SIZE: usize = 16;

    pub fn new(version: u64) -> Self {
        Self {
            cmd: LC_SOURCE_VERSION,
            cmdsize: Self::SIZE as u32,
            version,
        }
    }

    pub fn read_from(buf: &[u8], off: usize) -> Option<Self> {
        Some(Self {
            cmd: read_u32_le(buf, off)?,
            cmdsize: read_u32_le(buf, off + 4)?,
            version: read_u64_le(buf, off + 8)?,
        })
    }

    pub fn write_to(&self, out: &mut Vec<u8>) {
        write_u32_le(out, self.cmd);
        write_u32_le(out, self.cmdsize);
        write_u64_le(out, self.version);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpathCommand {
    pub cmd: u32,
    pub cmdsize: u32,
    pub path_offset: u32,
    pub path: String,
}

impl RpathCommand {
    pub const HEADER_SIZE: usize = 12;

    pub fn new(path: impl Into<String>) -> Self {
        let path = path.into();
        let cmdsize = align_up_usize(Self::HEADER_SIZE + path.len() + 1, 8) as u32;
        Self {
            cmd: LC_RPATH,
            cmdsize,
            path_offset: Self::HEADER_SIZE as u32,
            path,
        }
    }

    pub fn read_from(buf: &[u8], off: usize) -> Option<Self> {
        let cmd = read_u32_le(buf, off)?;
        let cmdsize = read_u32_le(buf, off + 4)?;
        let path_offset = read_u32_le(buf, off + 8)?;
        let end = off.checked_add(cmdsize as usize)?;
        let cmd_slice = buf.get(off..end)?;
        let path = read_cstr(cmd_slice, path_offset as usize)?.to_string();
        Some(Self {
            cmd,
            cmdsize,
            path_offset,
            path,
        })
    }

    pub fn write_to(&self, out: &mut Vec<u8>) {
        let start = out.len();
        let cmdsize = align_up_usize(Self::HEADER_SIZE + self.path.len() + 1, 8);
        write_u32_le(out, self.cmd);
        write_u32_le(out, cmdsize as u32);
        write_u32_le(out, Self::HEADER_SIZE as u32);
        out.extend_from_slice(self.path.as_bytes());
        out.push(0);
        while out.len() - start < cmdsize {
            out.push(0);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Nlist64 {
    pub n_strx: u32,
    pub n_type: u8,
    pub n_sect: u8,
    pub n_desc: u16,
    pub n_value: u64,
}

impl Nlist64 {
    pub const SIZE: usize = 16;

    pub fn is_stab(&self) -> bool {
        (self.n_type & N_STAB) != 0
    }

    pub fn is_external(&self) -> bool {
        (self.n_type & N_EXT) != 0
    }

    pub fn is_private_external(&self) -> bool {
        (self.n_type & N_PEXT) != 0
    }

    pub fn sym_type(&self) -> u8 {
        self.n_type & N_TYPE
    }

    pub fn is_undefined(&self) -> bool {
        !self.is_stab() && self.sym_type() == N_UNDF && self.n_value == 0
    }

    pub fn is_common(&self) -> bool {
        !self.is_stab() && self.sym_type() == N_UNDF && self.is_external() && self.n_value != 0
    }

    pub fn is_defined_in_section(&self) -> bool {
        !self.is_stab() && self.sym_type() == N_SECT
    }

    pub fn is_weak_def(&self) -> bool {
        (self.n_desc & N_WEAK_DEF) != 0
    }

    pub fn is_weak_ref(&self) -> bool {
        (self.n_desc & N_WEAK_REF) != 0
    }

    pub fn is_alt_entry(&self) -> bool {
        (self.n_desc & N_ALT_ENTRY) != 0
    }

    pub fn is_no_dead_strip(&self) -> bool {
        (self.n_desc & N_NO_DEAD_STRIP) != 0
    }

    pub fn library_ordinal(&self) -> u8 {
        (self.n_desc >> 8) as u8
    }

    pub fn set_library_ordinal(&mut self, ordinal: u8) {
        self.n_desc = (self.n_desc & 0x00ff) | ((ordinal as u16) << 8);
    }

    pub fn read_from(buf: &[u8], off: usize) -> Option<Self> {
        Some(Self {
            n_strx: read_u32_le(buf, off)?,
            n_type: *buf.get(off + 4)?,
            n_sect: *buf.get(off + 5)?,
            n_desc: read_u16_le(buf, off + 6)?,
            n_value: read_u64_le(buf, off + 8)?,
        })
    }

    pub fn write_to(&self, out: &mut Vec<u8>) {
        write_u32_le(out, self.n_strx);
        out.push(self.n_type);
        out.push(self.n_sect);
        write_u16_le(out, self.n_desc);
        write_u64_le(out, self.n_value);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelocationInfo {
    pub r_address: i32,
    pub r_symbolnum: u32,
    pub r_pcrel: bool,
    pub r_length: u8,
    pub r_extern: bool,
    pub r_type: u8,
}

impl RelocationInfo {
    pub const SIZE: usize = 8;

    /// Sign-extended 24-bit addend stored in `r_symbolnum` for `ARM64_RELOC_ADDEND`.
    pub fn addend_24bit(&self) -> i64 {
        let raw = self.r_symbolnum & 0x00ff_ffff;
        if (raw & 0x0080_0000) != 0 {
            (raw | 0xff00_0000) as i32 as i64
        } else {
            raw as i64
        }
    }

    pub fn read_from(buf: &[u8], off: usize) -> Option<Self> {
        let r_address = read_i32_le(buf, off)?;
        let word = read_u32_le(buf, off + 4)?;
        Some(Self {
            r_address,
            r_symbolnum: word & 0x00ff_ffff,
            r_pcrel: ((word >> 24) & 1) != 0,
            r_length: ((word >> 25) & 0x3) as u8,
            r_extern: ((word >> 27) & 1) != 0,
            r_type: ((word >> 28) & 0xf) as u8,
        })
    }

    pub fn write_to(&self, out: &mut Vec<u8>) {
        write_i32_le(out, self.r_address);
        let word = (self.r_symbolnum & 0x00ff_ffff)
            | ((self.r_pcrel as u32) << 24)
            | (((self.r_length as u32) & 0x3) << 25)
            | ((self.r_extern as u32) << 27)
            | (((self.r_type as u32) & 0xf) << 28);
        write_u32_le(out, word);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FatArch {
    pub cputype: u32,
    pub cpusubtype: u32,
    pub offset: u64,
    pub size: u64,
    pub align: u32,
}

impl FatArch {
    pub const SIZE_32: usize = 20;
    pub const SIZE_64: usize = 32;

    pub fn read_32_be(buf: &[u8], off: usize) -> Option<Self> {
        Some(Self {
            cputype: read_u32_be(buf, off)?,
            cpusubtype: read_u32_be(buf, off + 4)?,
            offset: read_u32_be(buf, off + 8)? as u64,
            size: read_u32_be(buf, off + 12)? as u64,
            align: read_u32_be(buf, off + 16)?,
        })
    }

    pub fn read_64_be(buf: &[u8], off: usize) -> Option<Self> {
        Some(Self {
            cputype: read_u32_be(buf, off)?,
            cpusubtype: read_u32_be(buf, off + 4)?,
            offset: read_u64_be(buf, off + 8)?,
            size: read_u64_be(buf, off + 16)?,
            align: read_u32_be(buf, off + 24)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_mach_header64() {
        let mut hdr = MachHeader64::new_arm64(MH_EXECUTE, MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL | MH_PIE);
        hdr.ncmds = 12;
        hdr.sizeofcmds = 1024;
        let mut buf = Vec::new();
        hdr.write_to(&mut buf);
        assert_eq!(buf.len(), MachHeader64::SIZE);
        assert_eq!(MachHeader64::read_from(&buf, 0), Some(hdr));
    }

    #[test]
    fn roundtrip_segment_and_section64() {
        let mut seg = SegmentCommand64::new("__TEXT", 2);
        seg.vmaddr = PAGEZERO_SIZE;
        seg.vmsize = ARM64_PAGE_SIZE;
        seg.fileoff = 0;
        seg.filesize = ARM64_PAGE_SIZE;
        seg.maxprot = VM_PROT_READ | VM_PROT_EXECUTE;
        seg.initprot = VM_PROT_READ | VM_PROT_EXECUTE;

        let mut sect = Section64::new("__TEXT", "__text");
        sect.addr = PAGEZERO_SIZE + 0x400;
        sect.size = 0x100;
        sect.offset = 0x400;
        sect.align = 2;
        sect.flags = S_REGULAR | S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS;

        let mut buf = Vec::new();
        seg.write_to(&mut buf);
        assert_eq!(buf.len(), SegmentCommand64::SIZE);
        sect.write_to(&mut buf);
        assert_eq!(buf.len(), SegmentCommand64::SIZE + Section64::SIZE);

        let seg2 = SegmentCommand64::read_from(&buf, 0).unwrap();
        assert_eq!(seg2, seg);
        assert_eq!(seg2.segname_str(), "__TEXT");

        let sect2 = Section64::read_from(&buf, SegmentCommand64::SIZE).unwrap();
        assert_eq!(sect2, sect);
        assert_eq!(sect2.sectname_str(), "__text");
        assert_eq!(sect2.segname_str(), "__TEXT");
        assert_eq!(sect2.section_type(), S_REGULAR);
        assert!(!sect2.is_zerofill());
    }

    #[test]
    fn roundtrip_load_commands() {
        let symtab = SymtabCommand::new(0x4000, 10, 0x4100, 128);
        let mut buf = Vec::new();
        symtab.write_to(&mut buf);
        assert_eq!(buf.len(), SymtabCommand::SIZE);
        assert_eq!(SymtabCommand::read_from(&buf, 0), Some(symtab));

        let mut dysym = DysymtabCommand::new();
        dysym.iextdefsym = 2;
        dysym.nextdefsym = 5;
        dysym.iundefsym = 7;
        dysym.nundefsym = 3;
        buf.clear();
        dysym.write_to(&mut buf);
        assert_eq!(buf.len(), DysymtabCommand::SIZE);
        assert_eq!(DysymtabCommand::read_from(&buf, 0), Some(dysym));

        let dylib = DylibCommand::new(
            LC_LOAD_DYLIB,
            "/usr/lib/libSystem.B.dylib",
            encode_version(1351, 0, 0),
            encode_version(1, 0, 0),
        );
        buf.clear();
        dylib.write_to(&mut buf);
        assert_eq!(buf.len() % 8, 0);
        assert_eq!(buf.len(), dylib.cmdsize as usize);
        assert_eq!(DylibCommand::read_from(&buf, 0), Some(dylib));

        let dylinker = DylinkerCommand::load_dyld();
        buf.clear();
        dylinker.write_to(&mut buf);
        assert_eq!(buf.len() % 8, 0);
        assert_eq!(DylinkerCommand::read_from(&buf, 0), Some(dylinker));

        let entry = EntryPointCommand::new(0x3f00, 0);
        buf.clear();
        entry.write_to(&mut buf);
        assert_eq!(buf.len(), EntryPointCommand::SIZE);
        assert_eq!(EntryPointCommand::read_from(&buf, 0), Some(entry));

        let bv = BuildVersionCommand::new(
            PLATFORM_MACOS,
            encode_version(15, 0, 0),
            encode_version(15, 2, 0),
            vec![BuildToolVersion {
                tool: TOOL_LD,
                version: encode_version(1, 0, 0),
            }],
        );
        buf.clear();
        bv.write_to(&mut buf);
        assert_eq!(buf.len(), bv.cmdsize as usize);
        assert_eq!(BuildVersionCommand::read_from(&buf, 0), Some(bv));

        let le = LinkeditDataCommand::new(LC_DYLD_CHAINED_FIXUPS, 0x8000, 0x200);
        buf.clear();
        le.write_to(&mut buf);
        assert_eq!(buf.len(), LinkeditDataCommand::SIZE);
        assert_eq!(LinkeditDataCommand::read_from(&buf, 0), Some(le));

        let uuid = UuidCommand::new([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
        buf.clear();
        uuid.write_to(&mut buf);
        assert_eq!(buf.len(), UuidCommand::SIZE);
        assert_eq!(UuidCommand::read_from(&buf, 0), Some(uuid));

        let sv = SourceVersionCommand::new(0);
        buf.clear();
        sv.write_to(&mut buf);
        assert_eq!(buf.len(), SourceVersionCommand::SIZE);
        assert_eq!(SourceVersionCommand::read_from(&buf, 0), Some(sv));

        let rpath = RpathCommand::new("@executable_path/../lib");
        buf.clear();
        rpath.write_to(&mut buf);
        assert_eq!(buf.len() % 8, 0);
        assert_eq!(RpathCommand::read_from(&buf, 0), Some(rpath));
    }

    #[test]
    fn roundtrip_nlist_and_relocation() {
        let mut sym = Nlist64 {
            n_strx: 42,
            n_type: N_UNDF | N_EXT,
            n_sect: NO_SECT,
            n_desc: N_WEAK_REF,
            n_value: 0,
        };
        sym.set_library_ordinal(1);
        assert!(sym.is_undefined());
        assert!(sym.is_external());
        assert!(sym.is_weak_ref());
        assert_eq!(sym.library_ordinal(), 1);

        let mut buf = Vec::new();
        sym.write_to(&mut buf);
        assert_eq!(buf.len(), Nlist64::SIZE);
        assert_eq!(Nlist64::read_from(&buf, 0), Some(sym));

        let reloc = RelocationInfo {
            r_address: 0x14,
            r_symbolnum: 7,
            r_pcrel: true,
            r_length: 2,
            r_extern: true,
            r_type: ARM64_RELOC_BRANCH26,
        };
        buf.clear();
        reloc.write_to(&mut buf);
        assert_eq!(buf.len(), RelocationInfo::SIZE);
        assert_eq!(RelocationInfo::read_from(&buf, 0), Some(reloc));

        // Negative 24-bit addend
        let addend_reloc = RelocationInfo {
            r_address: 0x20,
            r_symbolnum: (-16i32 as u32) & 0x00ff_ffff,
            r_pcrel: false,
            r_length: 2,
            r_extern: false,
            r_type: ARM64_RELOC_ADDEND,
        };
        assert_eq!(addend_reloc.addend_24bit(), -16);
    }

    #[test]
    fn version_encoding_and_alignment() {
        let v = encode_version(15, 2, 1);
        assert_eq!(decode_version(v), (15, 2, 1));
        assert_eq!(align_up(0, ARM64_PAGE_SIZE), 0);
        assert_eq!(align_up(1, ARM64_PAGE_SIZE), ARM64_PAGE_SIZE);
        assert_eq!(align_up(ARM64_PAGE_SIZE, ARM64_PAGE_SIZE), ARM64_PAGE_SIZE);
        assert_eq!(
            align_up(ARM64_PAGE_SIZE + 1, ARM64_PAGE_SIZE),
            ARM64_PAGE_SIZE * 2
        );
    }
}
