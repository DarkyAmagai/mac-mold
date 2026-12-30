//! Apple Silicon ad-hoc code signature (`LC_CODE_SIGNATURE`) generator.
//!
//! Emits a big-endian `CS_SuperBlob` containing a single `CS_CodeDirectory` (v0x20400)
//! with `CS_ADHOC | CS_LINKER_SIGNED` (`0x20002`) and SHA-256 hashes of every 4 KiB page
//! of the Mach-O binary prior to `LC_CODE_SIGNATURE`.

use crate::linker::sha256::sha256;
use crate::macho::{
    write_u32_be, write_u64_be, CSSLOT_CODEDIRECTORY, CS_ADHOC, CS_EXECSEG_MAIN_BINARY,
    CS_HASHTYPE_SHA256, CS_LINKER_SIGNED, CS_MAGIC_CODEDIRECTORY, CS_MAGIC_EMBEDDED_SIGNATURE,
};

/// Code signature page size is 4 KiB (`2^12`), even on 16 KiB arm64 VM pages.
pub const CS_PAGE_SIZE_SHIFT: u8 = 12;
pub const CS_PAGE_SIZE: usize = 1 << CS_PAGE_SIZE_SHIFT; // 4096

/// `CS_CodeDirectory` version 0x20400 (includes execSegBase/Limit/Flags).
pub const CS_CD_VERSION: u32 = 0x0002_0400;

/// Fixed header size of `CS_SuperBlob` with 1 `CS_BlobIndex`: 12 + 8 = 20 bytes.
const SUPERBLOB_HEADER_SIZE: usize = 20;

/// Fixed header size of `CS_CodeDirectory` v0x20400: 88 bytes.
const CODE_DIRECTORY_HEADER_SIZE: usize = 88;

/// SHA-256 digest size in bytes.
const SHA256_SIZE: usize = 32;

/// Compute the exact byte size of the generated `LC_CODE_SIGNATURE` blob
/// given the byte offset where the signature starts (`code_limit`) and the identifier string.
pub fn estimate_signature_size(code_limit: usize, identifier: &str) -> usize {
    let n_code_slots = code_limit.div_ceil(CS_PAGE_SIZE);
    let ident_len = identifier.len() + 1; // NUL-terminated
    let cd_size = CODE_DIRECTORY_HEADER_SIZE + ident_len + n_code_slots * SHA256_SIZE;
    SUPERBLOB_HEADER_SIZE + cd_size
}

/// Generate an ad-hoc linker-signed `LC_CODE_SIGNATURE` blob for `binary_prefix`.
///
/// - `binary_prefix`: exact bytes `[0..code_limit)` of the Mach-O file (with all headers,
///   load commands including `LC_CODE_SIGNATURE` itself, segments, and `__LINKEDIT` data
///   already finalized).
/// - `identifier`: output binary basename (e.g., `"hello"`).
/// - `exec_seg_base`: file offset of `__TEXT` (usually `0`).
/// - `exec_seg_limit`: `__TEXT` vmsize / filesize.
/// - `is_main_binary`: `true` for `MH_EXECUTE`, `false` for `MH_DYLIB`.
pub fn generate_code_signature(
    binary_prefix: &[u8],
    identifier: &str,
    exec_seg_base: u64,
    exec_seg_limit: u64,
    is_main_binary: bool,
) -> Vec<u8> {
    let default_threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    generate_code_signature_with_threads(
        binary_prefix,
        identifier,
        exec_seg_base,
        exec_seg_limit,
        is_main_binary,
        default_threads,
    )
}

/// Generate an ad-hoc linker-signed `LC_CODE_SIGNATURE` blob using at most `max_threads` threads.
pub fn generate_code_signature_with_threads(
    binary_prefix: &[u8],
    identifier: &str,
    exec_seg_base: u64,
    exec_seg_limit: u64,
    is_main_binary: bool,
    max_threads: usize,
) -> Vec<u8> {
    let code_limit = binary_prefix.len();
    let total_length = estimate_signature_size(code_limit, identifier);
    let mut out = vec![0u8; total_length];
    let hash_start = write_code_signature_header_into(
        &mut out,
        code_limit,
        identifier,
        exec_seg_base,
        exec_seg_limit,
        is_main_binary,
    );
    let n_code_slots = code_limit.div_ceil(CS_PAGE_SIZE);
    hash_page_range_into(
        binary_prefix,
        0,
        n_code_slots,
        max_threads.max(1),
        &mut out[hash_start..],
    );
    out
}

/// Write `CS_SuperBlob` + `CS_CodeDirectory` v0x20400 header + NUL-terminated identifier
/// directly into `dst` (which must have length `>= estimate_signature_size(code_limit, identifier)`).
///
/// Returns `hash_start`, the byte offset within `dst` where the `n_code_slots * 32` SHA-256
/// page digests begin.
pub fn write_code_signature_header_into(
    dst: &mut [u8],
    code_limit: usize,
    identifier: &str,
    exec_seg_base: u64,
    exec_seg_limit: u64,
    is_main_binary: bool,
) -> usize {
    let n_code_slots = code_limit.div_ceil(CS_PAGE_SIZE);
    let ident_bytes = identifier.as_bytes();
    let ident_offset = CODE_DIRECTORY_HEADER_SIZE as u32;
    let hash_offset = ident_offset + (ident_bytes.len() as u32) + 1;
    let cd_length = (hash_offset as usize) + n_code_slots * SHA256_SIZE;
    let total_length = SUPERBLOB_HEADER_SIZE + cd_length;

    let mut hdr = Vec::with_capacity(SUPERBLOB_HEADER_SIZE + hash_offset as usize);

    // 1. CS_SuperBlob (big-endian)
    write_u32_be(&mut hdr, CS_MAGIC_EMBEDDED_SIGNATURE);
    write_u32_be(&mut hdr, total_length as u32);
    write_u32_be(&mut hdr, 1); // count = 1
    write_u32_be(&mut hdr, CSSLOT_CODEDIRECTORY);
    write_u32_be(&mut hdr, SUPERBLOB_HEADER_SIZE as u32);

    // 2. CS_CodeDirectory v0x20400 (big-endian)
    let (code_limit_32, code_limit_64) = if code_limit <= u32::MAX as usize {
        (code_limit as u32, 0u64)
    } else {
        (0u32, code_limit as u64)
    };
    let exec_seg_flags = if is_main_binary {
        CS_EXECSEG_MAIN_BINARY
    } else {
        0
    };

    write_u32_be(&mut hdr, CS_MAGIC_CODEDIRECTORY);
    write_u32_be(&mut hdr, cd_length as u32);
    write_u32_be(&mut hdr, CS_CD_VERSION);
    write_u32_be(&mut hdr, CS_ADHOC | CS_LINKER_SIGNED);
    write_u32_be(&mut hdr, hash_offset);
    write_u32_be(&mut hdr, ident_offset);
    write_u32_be(&mut hdr, 0); // nSpecialSlots
    write_u32_be(&mut hdr, n_code_slots as u32);
    write_u32_be(&mut hdr, code_limit_32);
    hdr.push(SHA256_SIZE as u8); // hashSize
    hdr.push(CS_HASHTYPE_SHA256); // hashType
    hdr.push(0); // platform
    hdr.push(CS_PAGE_SIZE_SHIFT); // pageSize (log2(4096) = 12)
    write_u32_be(&mut hdr, 0); // spare2
    write_u32_be(&mut hdr, 0); // scatterOffset (v0x20100)
    write_u32_be(&mut hdr, 0); // teamOffset (v0x20200)
    write_u32_be(&mut hdr, 0); // spare3 (v0x20300)
    write_u64_be(&mut hdr, code_limit_64); // codeLimit64 (v0x20300)
    write_u64_be(&mut hdr, exec_seg_base); // execSegBase (v0x20400)
    write_u64_be(&mut hdr, exec_seg_limit); // execSegLimit (v0x20400)
    write_u64_be(&mut hdr, exec_seg_flags); // execSegFlags (v0x20400)

    debug_assert_eq!(hdr.len(), SUPERBLOB_HEADER_SIZE + CODE_DIRECTORY_HEADER_SIZE);

    hdr.extend_from_slice(ident_bytes);
    hdr.push(0);

    let hash_start = hdr.len();
    dst[..hash_start].copy_from_slice(&hdr);
    hash_start
}

/// Hash 4 KiB pages `[start_page .. end_page)` of `binary_prefix` directly into
/// `out_hashes[0 .. (end_page - start_page) * 32]`, using up to `max_threads` threads.
pub fn hash_page_range_into(
    binary_prefix: &[u8],
    start_page: usize,
    end_page: usize,
    max_threads: usize,
    out_hashes: &mut [u8],
) {
    let count = end_page.saturating_sub(start_page);
    if count == 0 {
        return;
    }

    let num_threads = max_threads.max(1).min(count / 32);

    if num_threads <= 1 {
        for (i, slot_dst) in out_hashes[..count * SHA256_SIZE]
            .chunks_exact_mut(SHA256_SIZE)
            .enumerate()
        {
            let page_idx = start_page + i;
            let start = page_idx * CS_PAGE_SIZE;
            let end = (start + CS_PAGE_SIZE).min(binary_prefix.len());
            slot_dst.copy_from_slice(&sha256(&binary_prefix[start..end]));
        }
        return;
    }

    let slots_per_thread = count.div_ceil(num_threads);
    let bytes_per_thread = slots_per_thread * SHA256_SIZE;

    std::thread::scope(|scope| {
        for (t_idx, out_chunk) in out_hashes[..count * SHA256_SIZE]
            .chunks_mut(bytes_per_thread)
            .enumerate()
        {
            let thread_start_page = start_page + t_idx * slots_per_thread;
            scope.spawn(move || {
                for (i, slot_dst) in out_chunk.chunks_exact_mut(SHA256_SIZE).enumerate() {
                    let page_idx = thread_start_page + i;
                    let start = page_idx * CS_PAGE_SIZE;
                    let end = (start + CS_PAGE_SIZE).min(binary_prefix.len());
                    slot_dst.copy_from_slice(&sha256(&binary_prefix[start..end]));
                }
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::macho::{read_u32_be, read_u64_be};

    #[test]
    fn code_signature_structure_and_size() {
        let fake_binary = vec![0x42u8; 4096 * 2 + 123]; // 3 pages
        let ident = "hello_test";
        let estimated = estimate_signature_size(fake_binary.len(), ident);
        let sig = generate_code_signature(&fake_binary, ident, 0, 0x4000, true);
        assert_eq!(sig.len(), estimated);

        // Check SuperBlob header
        assert_eq!(read_u32_be(&sig, 0), Some(CS_MAGIC_EMBEDDED_SIGNATURE));
        assert_eq!(read_u32_be(&sig, 4), Some(sig.len() as u32));
        assert_eq!(read_u32_be(&sig, 8), Some(1));
        assert_eq!(read_u32_be(&sig, 12), Some(CSSLOT_CODEDIRECTORY));
        assert_eq!(read_u32_be(&sig, 16), Some(20));

        // Check CodeDirectory header
        let cd = &sig[20..];
        assert_eq!(read_u32_be(cd, 0), Some(CS_MAGIC_CODEDIRECTORY));
        assert_eq!(read_u32_be(cd, 4), Some(cd.len() as u32));
        assert_eq!(read_u32_be(cd, 8), Some(CS_CD_VERSION));
        assert_eq!(read_u32_be(cd, 12), Some(CS_ADHOC | CS_LINKER_SIGNED));
        assert_eq!(read_u32_be(cd, 20), Some(88)); // identOffset
        assert_eq!(read_u32_be(cd, 24), Some(0)); // nSpecialSlots
        assert_eq!(read_u32_be(cd, 28), Some(3)); // nCodeSlots
        assert_eq!(read_u32_be(cd, 32), Some(fake_binary.len() as u32));
        assert_eq!(cd[36], 32); // hashSize
        assert_eq!(cd[37], CS_HASHTYPE_SHA256);
        assert_eq!(cd[39], 12); // pageSize
        assert_eq!(read_u64_be(cd, 64), Some(0)); // execSegBase
        assert_eq!(read_u64_be(cd, 72), Some(0x4000)); // execSegLimit
        assert_eq!(read_u64_be(cd, 80), Some(CS_EXECSEG_MAIN_BINARY));

        // Verify identifier
        let ident_end = 88 + ident.len();
        assert_eq!(&cd[88..ident_end], ident.as_bytes());
        assert_eq!(cd[ident_end], 0);

        // Verify page hashes match direct SHA-256
        let hash_off = read_u32_be(cd, 16).unwrap() as usize;
        assert_eq!(&cd[hash_off..hash_off + 32], &sha256(&fake_binary[0..4096]));
        assert_eq!(
            &cd[hash_off + 32..hash_off + 64],
            &sha256(&fake_binary[4096..8192])
        );
        assert_eq!(
            &cd[hash_off + 64..hash_off + 96],
            &sha256(&fake_binary[8192..])
        );
    }
}
