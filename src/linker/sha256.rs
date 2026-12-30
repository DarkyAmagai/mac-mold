//! Pure-Rust SHA-256 implementation (FIPS 180-4) with zero external dependencies
//! and ARMv8 Crypto (`sha2`) hardware acceleration on Apple Silicon (`aarch64`).

const H_INIT: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4,
    0xab1c_5ed5, 0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe,
    0x9bdc_06a7, 0xc19b_f174, 0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f,
    0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da, 0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
    0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967, 0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc,
    0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85, 0xa2bf_e8a1, 0xa81a_664b,
    0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070, 0x19a4_c116,
    0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7,
    0xc671_78f2,
];

/// Streaming SHA-256 hasher.
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub const fn new() -> Self {
        Self {
            state: H_INIT,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);

        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];

            if self.buf_len == 64 {
                let block = self.buf;
                compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }

        if data.len() >= 64 {
            let blocks_len = data.len() & !63;
            compress_blocks(&mut self.state, &data[..blocks_len]);
            data = &data[blocks_len..];
        }

        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);

        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            compress(&mut self.state, &block);
            self.buf_len = 0;
        }

        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        compress(&mut self.state, &block);

        let mut out = [0u8; 32];
        for (i, &word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// Compute the SHA-256 digest of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize()
}

#[inline]
fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("sha2") {
            unsafe {
                compress_blocks_aarch64_sha2(state, block);
            }
            return;
        }
    }
    compress_scalar(state, block);
}

#[inline]
fn compress_blocks(state: &mut [u32; 8], data: &[u8]) {
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("sha2") {
            unsafe {
                compress_blocks_aarch64_sha2(state, data);
            }
            return;
        }
    }
    for chunk in data.chunks_exact(64) {
        let block: &[u8; 64] = chunk.try_into().unwrap();
        compress_scalar(state, block);
    }
}

/// ARMv8 Crypto Extension hardware-accelerated SHA-256 block compression.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "sha2")]
unsafe fn compress_blocks_aarch64_sha2(state: &mut [u32; 8], data: &[u8]) {
    use std::arch::aarch64::*;

    let mut abcd = vld1q_u32(state.as_ptr());
    let mut efgh = vld1q_u32(state.as_ptr().add(4));

    let k_ptr = K.as_ptr();
    let k0 = vld1q_u32(k_ptr);
    let k1 = vld1q_u32(k_ptr.add(4));
    let k2 = vld1q_u32(k_ptr.add(8));
    let k3 = vld1q_u32(k_ptr.add(12));
    let k4 = vld1q_u32(k_ptr.add(16));
    let k5 = vld1q_u32(k_ptr.add(20));
    let k6 = vld1q_u32(k_ptr.add(24));
    let k7 = vld1q_u32(k_ptr.add(28));
    let k8 = vld1q_u32(k_ptr.add(32));
    let k9 = vld1q_u32(k_ptr.add(36));
    let k10 = vld1q_u32(k_ptr.add(40));
    let k11 = vld1q_u32(k_ptr.add(44));
    let k12 = vld1q_u32(k_ptr.add(48));
    let k13 = vld1q_u32(k_ptr.add(52));
    let k14 = vld1q_u32(k_ptr.add(56));
    let k15 = vld1q_u32(k_ptr.add(60));

    macro_rules! round4 {
        ($abcd:expr, $efgh:expr, $msg:expr, $k:expr) => {{
            let tmp = vaddq_u32($msg, $k);
            let abcd_prev = $abcd;
            $abcd = vsha256hq_u32($abcd, $efgh, tmp);
            $efgh = vsha256h2q_u32($efgh, abcd_prev, tmp);
        }};
    }

    macro_rules! schedule4 {
        ($m0:expr, $m1:expr, $m2:expr, $m3:expr) => {{
            $m0 = vsha256su0q_u32($m0, $m1);
            $m0 = vsha256su1q_u32($m0, $m2, $m3);
        }};
    }

    for chunk in data.chunks_exact(64) {
        let p = chunk.as_ptr();
        let mut m0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p)));
        let mut m1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p.add(16))));
        let mut m2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p.add(32))));
        let mut m3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p.add(48))));

        let abcd_save = abcd;
        let efgh_save = efgh;

        // Rounds 0..15
        round4!(abcd, efgh, m0, k0);
        round4!(abcd, efgh, m1, k1);
        round4!(abcd, efgh, m2, k2);
        round4!(abcd, efgh, m3, k3);

        // Rounds 16..31
        schedule4!(m0, m1, m2, m3);
        round4!(abcd, efgh, m0, k4);
        schedule4!(m1, m2, m3, m0);
        round4!(abcd, efgh, m1, k5);
        schedule4!(m2, m3, m0, m1);
        round4!(abcd, efgh, m2, k6);
        schedule4!(m3, m0, m1, m2);
        round4!(abcd, efgh, m3, k7);

        // Rounds 32..47
        schedule4!(m0, m1, m2, m3);
        round4!(abcd, efgh, m0, k8);
        schedule4!(m1, m2, m3, m0);
        round4!(abcd, efgh, m1, k9);
        schedule4!(m2, m3, m0, m1);
        round4!(abcd, efgh, m2, k10);
        schedule4!(m3, m0, m1, m2);
        round4!(abcd, efgh, m3, k11);

        // Rounds 48..63
        schedule4!(m0, m1, m2, m3);
        round4!(abcd, efgh, m0, k12);
        schedule4!(m1, m2, m3, m0);
        round4!(abcd, efgh, m1, k13);
        schedule4!(m2, m3, m0, m1);
        round4!(abcd, efgh, m2, k14);
        schedule4!(m3, m0, m1, m2);
        round4!(abcd, efgh, m3, k15);

        abcd = vaddq_u32(abcd, abcd_save);
        efgh = vaddq_u32(efgh, efgh_save);
    }

    vst1q_u32(state.as_mut_ptr(), abcd);
    vst1q_u32(state.as_mut_ptr().add(4), efgh);
}

#[inline]
fn compress_scalar(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_hex(bytes: &[u8; 32]) -> String {
        let mut s = String::with_capacity(64);
        for b in bytes {
            s.push_str(&format!("{:02x}", b));
        }
        s
    }

    #[test]
    fn nist_empty() {
        assert_eq!(
            to_hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn nist_abc() {
        assert_eq!(
            to_hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn nist_448_bit() {
        assert_eq!(
            to_hex(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn nist_896_bit() {
        assert_eq!(
            to_hex(&sha256(
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            )),
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
        );
    }

    #[test]
    fn nist_one_million_a() {
        let mut hasher = Sha256::new();
        let chunk = [b'a'; 1000];
        for _ in 0..1000 {
            hasher.update(&chunk);
        }
        assert_eq!(
            to_hex(&hasher.finalize()),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn streaming_matches_oneshot() {
        let data: Vec<u8> = (0..4096).map(|i| (i * 31 + 17) as u8).collect();
        let expected = sha256(&data);
        let mut hasher = Sha256::new();
        hasher.update(&data[..13]);
        hasher.update(&data[13..77]);
        hasher.update(&data[77..1024]);
        hasher.update(&data[1024..]);
        assert_eq!(hasher.finalize(), expected);
    }
}
