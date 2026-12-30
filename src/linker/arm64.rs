//! ARM64 instruction patching, `__TEXT,__stubs` generator, and all 11 Mach-O
//! `ARM64_RELOC_*` relocation encoders.

use crate::error::{LinkerError, Result};
use crate::macho::{
    ARM64_RELOC_ADDEND, ARM64_RELOC_BRANCH26, ARM64_RELOC_GOT_LOAD_PAGE21,
    ARM64_RELOC_GOT_LOAD_PAGEOFF12, ARM64_RELOC_PAGE21, ARM64_RELOC_PAGEOFF12,
    ARM64_RELOC_POINTER_TO_GOT, ARM64_RELOC_SUBTRACTOR, ARM64_RELOC_TLVP_LOAD_PAGE21,
    ARM64_RELOC_TLVP_LOAD_PAGEOFF12, ARM64_RELOC_UNSIGNED,
};

/// Size of one `__TEXT,__stubs` entry on arm64 (3 instructions = 12 bytes).
pub const STUB_SIZE: u64 = 12;

/// Size of one ARM64 branch-island / range-extension thunk (3 instructions = 12 bytes).
pub const THUNK_SIZE: u64 = 12;

/// Size of one `__TEXT,__objc_stubs` entry on arm64 (8 instructions = 32 bytes, 32-byte aligned).
pub const OBJC_STUB_SIZE: u64 = 32;

/// Base ARM64 opcodes for a 3-instruction `__stubs` trampoline:
/// ```asm
/// adrp x16, <got@PAGE>
/// ldr  x16, [x16, #<got@PAGEOFF>]
/// br   x16
/// ```
const INSN_ADRP_X16: u32 = 0x9000_0010;
const INSN_LDR_X16_X16: u32 = 0xf940_0210;
const INSN_ADD_X16_X16: u32 = 0x9100_0210;
const INSN_BR_X16: u32 = 0xd61f_0200;

/// Generate a 12-byte ARM64 range-extension branch thunk at `thunk_addr` jumping to `target_addr`:
/// ```asm
/// adrp x16, <target@PAGE>
/// add  x16, x16, #<target@PAGEOFF>
/// br   x16
/// ```
pub fn encode_branch_thunk(thunk_addr: u64, target_addr: u64) -> Result<[u8; 12]> {
    let adrp = patch_page21(INSN_ADRP_X16, thunk_addr, target_addr, "<thunk>", "<thunks>")?;
    let add = patch_pageoff12(INSN_ADD_X16_X16, target_addr, "<thunk>", "<thunks>")?;
    let mut out = [0u8; 12];
    out[0..4].copy_from_slice(&adrp.to_le_bytes());
    out[4..8].copy_from_slice(&add.to_le_bytes());
    out[8..12].copy_from_slice(&INSN_BR_X16.to_le_bytes());
    Ok(out)
}

/// Additional opcodes for Objective-C `_objc_msgSend$<selector>` stubs:
/// ```asm
/// adrp x1, <selref@PAGE>
/// ldr  x1, [x1, #<selref@PAGEOFF>]
/// adrp x16, <objc_msgSend_got@PAGE>
/// ldr  x16, [x16, #<objc_msgSend_got@PAGEOFF>]
/// br   x16
/// brk  #1 (x3)
/// ```
const INSN_ADRP_X1: u32 = 0x9000_0001;
const INSN_LDR_X1_X1: u32 = 0xf940_0021;
const INSN_BRK_1: u32 = 0xd420_0020;

/// Generate a 32-byte `__TEXT,__objc_stubs` entry at `stub_addr` loading a selector from
/// `selref_addr` into `x1` and tail-calling `_objc_msgSend` through `objc_msg_send_got_addr`.
pub fn encode_objc_stub(
    stub_addr: u64,
    selref_addr: u64,
    objc_msg_send_got_addr: u64,
) -> Result<[u8; 32]> {
    let i0 = patch_page21(INSN_ADRP_X1, stub_addr, selref_addr, "<objc_stub>", "<objc_stubs>")?;
    let i1 = patch_pageoff12(INSN_LDR_X1_X1, selref_addr, "<objc_stub>", "<objc_stubs>")?;
    let i2 = patch_page21(
        INSN_ADRP_X16,
        stub_addr + 8,
        objc_msg_send_got_addr,
        "_objc_msgSend",
        "<objc_stubs>",
    )?;
    let i3 = patch_pageoff12(
        INSN_LDR_X16_X16,
        objc_msg_send_got_addr,
        "_objc_msgSend",
        "<objc_stubs>",
    )?;

    let mut out = [0u8; 32];
    out[0..4].copy_from_slice(&i0.to_le_bytes());
    out[4..8].copy_from_slice(&i1.to_le_bytes());
    out[8..12].copy_from_slice(&i2.to_le_bytes());
    out[12..16].copy_from_slice(&i3.to_le_bytes());
    out[16..20].copy_from_slice(&INSN_BR_X16.to_le_bytes());
    out[20..24].copy_from_slice(&INSN_BRK_1.to_le_bytes());
    out[24..28].copy_from_slice(&INSN_BRK_1.to_le_bytes());
    out[28..32].copy_from_slice(&INSN_BRK_1.to_le_bytes());
    Ok(out)
}

/// Generate a 12-byte `__TEXT,__stubs` entry at `stub_addr` jumping through `got_addr`.
pub fn encode_stub(stub_addr: u64, got_addr: u64) -> Result<[u8; 12]> {
    let adrp = patch_page21(INSN_ADRP_X16, stub_addr, got_addr, "<stub>", "<stubs>")?;
    let ldr = patch_pageoff12(INSN_LDR_X16_X16, got_addr, "<stub>", "<stubs>")?;
    let br = INSN_BR_X16;

    let mut out = [0u8; 12];
    out[0..4].copy_from_slice(&adrp.to_le_bytes());
    out[4..8].copy_from_slice(&ldr.to_le_bytes());
    out[8..12].copy_from_slice(&br.to_le_bytes());
    Ok(out)
}

/// Patch an `ARM64_RELOC_BRANCH26` (`b` / `bl`) instruction.
pub fn patch_branch26(
    insn: u32,
    pc: u64,
    target: u64,
    symbol: &str,
    file: &str,
) -> Result<u32> {
    let delta = (target as i64).wrapping_sub(pc as i64);
    if (delta & 0x3) != 0 || !(-0x0800_0000..0x0800_0000).contains(&delta) {
        return Err(LinkerError::RelocationOverflow {
            symbol: symbol.to_string(),
            kind: ARM64_RELOC_BRANCH26,
            value: delta,
            file: file.to_string(),
        });
    }
    let imm26 = ((delta >> 2) as u32) & 0x03ff_ffff;
    Ok((insn & 0xfc00_0000) | imm26)
}

/// Patch an `ARM64_RELOC_PAGE21` (`adrp`) instruction.
///
/// Note: ARM64 `adrp` always operates on 4 KiB (`0x1000`) pages, even on 16 KiB Apple Silicon.
pub fn patch_page21(
    insn: u32,
    pc: u64,
    target: u64,
    symbol: &str,
    file: &str,
) -> Result<u32> {
    let target_page = target & !0xfff;
    let pc_page = pc & !0xfff;
    let delta_pages = ((target_page as i64).wrapping_sub(pc_page as i64)) >> 12;
    if !(-(1 << 20)..(1 << 20)).contains(&delta_pages) {
        return Err(LinkerError::RelocationOverflow {
            symbol: symbol.to_string(),
            kind: ARM64_RELOC_PAGE21,
            value: delta_pages,
            file: file.to_string(),
        });
    }
    let imm = delta_pages as u32;
    let immlo = (imm & 0x3) << 29;
    let immhi = ((imm >> 2) & 0x7_ffff) << 5;
    Ok((insn & 0x9f00_001f) | immlo | immhi)
}

/// Patch an `ARM64_RELOC_PAGEOFF12` (`add`/`sub` immediate or `ldr`/`str` unsigned offset) instruction.
pub fn patch_pageoff12(
    insn: u32,
    target: u64,
    symbol: &str,
    file: &str,
) -> Result<u32> {
    let pageoff = (target & 0xfff) as u32;
    let shift = pageoff12_shift(insn);
    if (pageoff & ((1u32 << shift) - 1)) != 0 {
        return Err(LinkerError::RelocationOverflow {
            symbol: symbol.to_string(),
            kind: ARM64_RELOC_PAGEOFF12,
            value: pageoff as i64,
            file: file.to_string(),
        });
    }
    let imm12 = (pageoff >> shift) & 0xfff;
    Ok((insn & 0xffc0_03ff) | (imm12 << 10))
}

/// Determine the implicit scale shift for `PAGEOFF12` based on the ARM64 instruction opcode.
#[inline]
pub fn pageoff12_shift(insn: u32) -> u32 {
    // Load/store unsigned immediate: bits [29:27] == 0b111 and bit [24] == 1
    // (mask 0x3b00_0000 == 0x3900_0000).
    if (insn & 0x3b00_0000) == 0x3900_0000 {
        let size = (insn >> 30) & 0x3;
        let is_simd = ((insn >> 26) & 1) != 0;
        let opc = (insn >> 22) & 0x3;
        if size == 0 && is_simd && (opc & 0x2) != 0 {
            // 128-bit SIMD/FP load/store (q register): 16-byte scale
            4
        } else {
            size
        }
    } else {
        // ADD / SUB immediate: unscaled
        0
    }
}

/// Patch `ARM64_RELOC_TLVP_LOAD_PAGEOFF12`.
///
/// When `relax_to_add` is `true` (the TLV descriptor is defined in the same image in
/// `__DATA,__thread_vars`), an `ldr xD, [xN, #imm]` instruction is relaxed into
/// `add xD, xN, #pageoff`. When `false` (external TLV via GOT), it is patched as a
/// normal 8-byte-scaled `ldr` `PAGEOFF12`.
pub fn patch_tlvp_pageoff12(
    insn: u32,
    target: u64,
    relax_to_add: bool,
    symbol: &str,
    file: &str,
) -> Result<u32> {
    if relax_to_add {
        // Check if instruction is 64-bit `ldr xD, [xN, #imm]` (0xf940_0000).
        if (insn & 0xffc0_0000) == 0xf940_0000 {
            let pageoff = (target & 0xfff) as u32;
            let regs = insn & 0x03ff; // rn (bits 9:5) and rd (bits 4:0)
            return Ok(0x9100_0000 | (pageoff << 10) | regs);
        }
    }
    patch_pageoff12(insn, target, symbol, file)
}

/// Patch `ARM64_RELOC_POINTER_TO_GOT` (4-byte PC-relative or 8-byte absolute).
pub fn patch_pointer_to_got_pcrel32(
    pc: u64,
    got_addr: u64,
    symbol: &str,
    file: &str,
) -> Result<i32> {
    let delta = (got_addr as i64).wrapping_sub(pc as i64);
    i32::try_from(delta).map_err(|_| LinkerError::RelocationOverflow {
        symbol: symbol.to_string(),
        kind: ARM64_RELOC_POINTER_TO_GOT,
        value: delta,
        file: file.to_string(),
    })
}

/// Validate that a relocation type is one of the 11 supported ARM64 Mach-O relocations.
pub fn is_supported_reloc(r_type: u8) -> bool {
    matches!(
        r_type,
        ARM64_RELOC_UNSIGNED
            | ARM64_RELOC_SUBTRACTOR
            | ARM64_RELOC_BRANCH26
            | ARM64_RELOC_PAGE21
            | ARM64_RELOC_PAGEOFF12
            | ARM64_RELOC_GOT_LOAD_PAGE21
            | ARM64_RELOC_GOT_LOAD_PAGEOFF12
            | ARM64_RELOC_POINTER_TO_GOT
            | ARM64_RELOC_TLVP_LOAD_PAGE21
            | ARM64_RELOC_TLVP_LOAD_PAGEOFF12
            | ARM64_RELOC_ADDEND
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_encoding() {
        // Stub at 0x1_0000_3f00, GOT at 0x1_0000_4008 (next 4KB page, pageoff = 8)
        let bytes = encode_stub(0x1_0000_3f00, 0x1_0000_4008).unwrap();
        let i0 = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
        let i1 = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        let i2 = u32::from_le_bytes(bytes[8..12].try_into().unwrap());

        // adrp x16, +1 page => immlo = 1 << 29
        assert_eq!(i0, 0x9000_0010 | (1 << 29));
        // ldr x16, [x16, #8] => imm12 = (8 / 8) = 1 => 1 << 10
        assert_eq!(i1, 0xf940_0210 | (1 << 10));
        // br x16
        assert_eq!(i2, 0xd61f_0200);
    }

    #[test]
    fn branch26_forward_and_backward() {
        let bl = 0x9400_0000u32;
        let fwd = patch_branch26(bl, 0x1000, 0x1010, "_foo", "a.o").unwrap();
        assert_eq!(fwd, 0x9400_0004); // +4 instructions

        let bwd = patch_branch26(bl, 0x1010, 0x1000, "_foo", "a.o").unwrap();
        assert_eq!(bwd, 0x9400_0000 | ((-4i32 as u32) & 0x03ff_ffff));
    }

    #[test]
    fn page21_and_pageoff12_variants() {
        let adrp_x0 = 0x9000_0000u32;
        let patched_adrp = patch_page21(adrp_x0, 0x1_0000_3f00, 0x1_0000_8120, "_x", "a.o").unwrap();
        // delta = +5 pages (0x8000 - 0x3000 = 0x5000 => 5 = 0b101 => immlo=1, immhi=1)
        assert_eq!(patched_adrp, 0x9000_0000 | (1 << 29) | (1 << 5));

        // ADD x0, x0, #0 (unscaled)
        let add_x0 = 0x9100_0000u32;
        assert_eq!(
            patch_pageoff12(add_x0, 0x1_0000_8120, "_x", "a.o").unwrap(),
            0x9100_0000 | (0x120 << 10)
        );

        // LDR x0, [x0, #0] (8-byte scaled)
        let ldr_x0 = 0xf940_0000u32;
        assert_eq!(
            patch_pageoff12(ldr_x0, 0x1_0000_8120, "_x", "a.o").unwrap(),
            0xf940_0000 | ((0x120 / 8) << 10)
        );

        // LDR w0, [x0, #0] (4-byte scaled)
        let ldr_w0 = 0xb940_0000u32;
        assert_eq!(
            patch_pageoff12(ldr_w0, 0x1_0000_8120, "_x", "a.o").unwrap(),
            0xb940_0000 | ((0x120 / 4) << 10)
        );

        // LDR q0, [x0, #0] (16-byte scaled)
        let ldr_q0 = 0x3dc0_0000u32;
        assert_eq!(
            patch_pageoff12(ldr_q0, 0x1_0000_8120, "_x", "a.o").unwrap(),
            0x3dc0_0000 | ((0x120 / 16) << 10)
        );
    }

    #[test]
    fn tlvp_relaxation() {
        // ldr x0, [x0, #0] -> add x0, x0, #0x48
        let ldr_x0 = 0xf940_0000u32;
        let relaxed = patch_tlvp_pageoff12(ldr_x0, 0x1_0000_8048, true, "_tlv", "a.o").unwrap();
        assert_eq!(relaxed, 0x9100_0000 | (0x48 << 10));

        // External TLV: keep ldr with 8-byte scale
        let kept = patch_tlvp_pageoff12(ldr_x0, 0x1_0000_8048, false, "_tlv", "a.o").unwrap();
        assert_eq!(kept, 0xf940_0000 | ((0x48 / 8) << 10));
    }
}
