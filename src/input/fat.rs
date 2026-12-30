//! Universal / Fat Mach-O binary slicer.
//!
//! Extracts the `CPU_TYPE_ARM64` slice from 32-bit (`FAT_MAGIC`) and 64-bit
//! (`FAT_MAGIC_64`) universal binaries. Thin Mach-O files and archives pass
//! through unchanged.

use std::path::Path;

use crate::error::{LinkerError, Result};
use crate::macho::{
    read_u32_be, FatArch, CPU_SUBTYPE_ARM64_ALL, CPU_TYPE_ARM64, FAT_CIGAM, FAT_CIGAM_64,
    FAT_MAGIC, FAT_MAGIC_64,
};

/// Mask to strip capability bits (e.g. `CPU_SUBTYPE_PTRAUTH_ABI`) from `cpusubtype`.
const CPU_SUBTYPE_MASK: u32 = 0x00ff_ffff;

/// Returns `true` if `data` begins with a 32-bit or 64-bit Mach-O fat magic.
pub fn is_fat_binary(data: &[u8]) -> bool {
    let Some(magic_be) = read_u32_be(data, 0) else {
        return false;
    };
    matches!(magic_be, FAT_MAGIC | FAT_MAGIC_64 | FAT_CIGAM | FAT_CIGAM_64)
}

/// Extract the `arm64` (`CPU_TYPE_ARM64`) slice from a universal/fat binary.
///
/// If `data` is not a fat binary (e.g. already a thin Mach-O object, dylib, or
/// static archive), returns `Ok(data)` unchanged.
pub fn extract_arm64_slice<'a>(data: &'a [u8], path: &Path) -> Result<&'a [u8]> {
    let Some(magic_be) = read_u32_be(data, 0) else {
        return Ok(data);
    };

    let is_64 = match magic_be {
        FAT_MAGIC | FAT_CIGAM => false,
        FAT_MAGIC_64 | FAT_CIGAM_64 => true,
        _ => return Ok(data),
    };

    let nfat_arch = read_u32_be(data, 4).ok_or_else(|| {
        LinkerError::invalid_macho(path, "truncated fat binary header (missing nfat_arch)")
    })? as usize;

    // Guard against Java .class files (which share 0xcafebabe) or corrupted headers.
    if nfat_arch == 0 || nfat_arch > 64 {
        return Err(LinkerError::invalid_macho(
            path,
            format!("invalid fat binary architecture count: {}", nfat_arch),
        ));
    }

    let entry_size = if is_64 {
        FatArch::SIZE_64
    } else {
        FatArch::SIZE_32
    };
    let header_end = 8usize
        .checked_add(nfat_arch.checked_mul(entry_size).ok_or_else(|| {
            LinkerError::invalid_macho(path, "fat binary header size overflow")
        })?)
        .ok_or_else(|| LinkerError::invalid_macho(path, "fat binary header size overflow"))?;

    if header_end > data.len() {
        return Err(LinkerError::invalid_macho(
            path,
            "truncated fat binary arch table",
        ));
    }

    let mut fallback_arm64: Option<FatArch> = None;

    for i in 0..nfat_arch {
        let off = 8 + i * entry_size;
        let arch = if is_64 {
            FatArch::read_64_be(data, off)
        } else {
            FatArch::read_32_be(data, off)
        }
        .ok_or_else(|| LinkerError::invalid_macho(path, "truncated fat_arch entry"))?;

        if arch.cputype == CPU_TYPE_ARM64 {
            let subtype = arch.cpusubtype & CPU_SUBTYPE_MASK;
            if subtype == CPU_SUBTYPE_ARM64_ALL {
                return slice_arch(data, arch, path);
            }
            if fallback_arm64.is_none() {
                fallback_arm64 = Some(arch);
            }
        }
    }

    if let Some(arch) = fallback_arm64 {
        return slice_arch(data, arch, path);
    }

    Err(LinkerError::UnsupportedArchitecture(format!(
        "no arm64 slice in universal binary '{}'",
        path.display()
    )))
}

fn slice_arch<'a>(data: &'a [u8], arch: FatArch, path: &Path) -> Result<&'a [u8]> {
    let start = usize::try_from(arch.offset)
        .map_err(|_| LinkerError::invalid_macho(path, "fat slice offset exceeds usize"))?;
    let size = usize::try_from(arch.size)
        .map_err(|_| LinkerError::invalid_macho(path, "fat slice size exceeds usize"))?;
    let end = start
        .checked_add(size)
        .ok_or_else(|| LinkerError::invalid_macho(path, "fat slice range overflow"))?;

    data.get(start..end).ok_or_else(|| {
        LinkerError::invalid_macho(
            path,
            format!(
                "fat arm64 slice ({:#x}..{:#x}) exceeds file size ({:#x})",
                start,
                end,
                data.len()
            ),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::macho::{
        write_u32_be, write_u64_be, CPU_SUBTYPE_ARM64E, CPU_TYPE_X86_64, MH_MAGIC_64,
    };

    #[test]
    fn thin_binary_passes_through() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
        buf.extend_from_slice(&[0u8; 28]);
        let slice = extract_arm64_slice(&buf, Path::new("thin.o")).unwrap();
        assert_eq!(slice, buf.as_slice());
        assert!(!is_fat_binary(&buf));
    }

    #[test]
    fn fat32_extracts_arm64_all_over_arm64e() {
        let x86_payload = b"x86_slice";
        let arm64e_payload = b"arm64e_slice";
        let arm64_payload = b"arm64_all_slice";

        let header_size = 8 + 3 * FatArch::SIZE_32;
        let off_x86 = header_size as u32;
        let off_arm64e = off_x86 + x86_payload.len() as u32;
        let off_arm64 = off_arm64e + arm64e_payload.len() as u32;

        let mut buf = Vec::new();
        write_u32_be(&mut buf, FAT_MAGIC);
        write_u32_be(&mut buf, 3);

        // x86_64
        write_u32_be(&mut buf, CPU_TYPE_X86_64);
        write_u32_be(&mut buf, 3);
        write_u32_be(&mut buf, off_x86);
        write_u32_be(&mut buf, x86_payload.len() as u32);
        write_u32_be(&mut buf, 12);

        // arm64e
        write_u32_be(&mut buf, CPU_TYPE_ARM64);
        write_u32_be(&mut buf, CPU_SUBTYPE_ARM64E);
        write_u32_be(&mut buf, off_arm64e);
        write_u32_be(&mut buf, arm64e_payload.len() as u32);
        write_u32_be(&mut buf, 14);

        // arm64_all
        write_u32_be(&mut buf, CPU_TYPE_ARM64);
        write_u32_be(&mut buf, CPU_SUBTYPE_ARM64_ALL);
        write_u32_be(&mut buf, off_arm64);
        write_u32_be(&mut buf, arm64_payload.len() as u32);
        write_u32_be(&mut buf, 14);

        buf.extend_from_slice(x86_payload);
        buf.extend_from_slice(arm64e_payload);
        buf.extend_from_slice(arm64_payload);

        assert!(is_fat_binary(&buf));
        let slice = extract_arm64_slice(&buf, Path::new("fat.dylib")).unwrap();
        assert_eq!(slice, arm64_payload);
    }

    #[test]
    fn fat64_extracts_arm64() {
        let payload = b"arm64_64bit_fat_slice";
        let header_size = 8 + FatArch::SIZE_64;

        let mut buf = Vec::new();
        write_u32_be(&mut buf, FAT_MAGIC_64);
        write_u32_be(&mut buf, 1);

        write_u32_be(&mut buf, CPU_TYPE_ARM64);
        write_u32_be(&mut buf, CPU_SUBTYPE_ARM64_ALL);
        write_u64_be(&mut buf, header_size as u64);
        write_u64_be(&mut buf, payload.len() as u64);
        write_u32_be(&mut buf, 14);
        write_u32_be(&mut buf, 0); // reserved

        buf.extend_from_slice(payload);

        assert!(is_fat_binary(&buf));
        let slice = extract_arm64_slice(&buf, Path::new("fat64.dylib")).unwrap();
        assert_eq!(slice, payload);
    }

    #[test]
    fn fat_without_arm64_errors() {
        let payload = b"x86_only";
        let header_size = 8 + FatArch::SIZE_32;

        let mut buf = Vec::new();
        write_u32_be(&mut buf, FAT_MAGIC);
        write_u32_be(&mut buf, 1);
        write_u32_be(&mut buf, CPU_TYPE_X86_64);
        write_u32_be(&mut buf, 3);
        write_u32_be(&mut buf, header_size as u32);
        write_u32_be(&mut buf, payload.len() as u32);
        write_u32_be(&mut buf, 12);
        buf.extend_from_slice(payload);

        let err = extract_arm64_slice(&buf, Path::new("x86.o")).unwrap_err();
        assert!(matches!(err, LinkerError::UnsupportedArchitecture(_)));
    }
}
