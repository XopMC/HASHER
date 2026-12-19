//! Port of the libtomcrypt SHA family (portable scalar) + ARM SHA NEON + SHA-512 fast path.
//! 1:1 with `src/hash/sha256_arm.c`, `src/hash/sha512_arm.c`, `src/hash/sha512_fast.c`
//! and the libtomcrypt portable `sha1`/`sha224`/`sha256`/`sha384`/`sha512` descriptors.
use crate::dispatch::{HashState, LtcDescriptor};
use crate::params::{CRYPT_INVALID_ARG, CRYPT_OK, CRYPT_OVERFLOW};

pub const SHA384_VARIANT: i32 = 1;
pub const SHA512_VARIANT: i32 = 2;
pub const SHA512_224_VARIANT: i32 = 3;
pub const SHA512_256_VARIANT: i32 = 4;

// ---- FIPS 180-4 IVs / K tables (values verbatim from the C sources) ----

const SHA1_IV: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
const SHA224_IV: [u32; 8] = [
    0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4,
];
const SHA512_IV: [u64; 8] = [
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
];
const SHA384_IV: [u64; 8] = [
    0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
    0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4,
];
const SHA512_224_IV: [u64; 8] = [
    0x8c3d37c819544da2, 0x73e1996689dcd4d6, 0x1dfab7ae32ff9c82, 0x679dd514582f9fcf,
    0x0f6d2b697bd44da8, 0x77e36f7304c48942, 0x3f9d85a86a1d36c8, 0x1112e6ad91d692a1,
];
const SHA512_256_IV: [u64; 8] = [
    0x22312194fc2bf72c, 0x9f555fa3c84c64c2, 0x2393b86b6f53b151, 0x963877195940eabd,
    0x96283ee2a88effe3, 0xbe5e1e2553863992, 0x2b0199fc2c85b8aa, 0x0eb72ddc81c52ca2,
];

/// 16-byte-aligned so the NEON `vld1q_u32(k + I)` loads are aligned LDR q.
#[repr(C, align(16))]
pub struct K32Table(pub [u32; 64]);

/// SHA-1 group constants (one word per 20-round group), 16-byte aligned.
#[repr(C, align(16))]
pub struct K1Table(pub [u32; 4]);

const SHA256_K: K32Table = K32Table([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

fn rol32(x: u32, n: u32) -> u32 {
    x.rotate_left(n)
}
fn ror32(x: u32, n: u32) -> u32 {
    x.rotate_right(n)
}
fn ror64(x: u64, n: u32) -> u64 {
    x.rotate_right(n)
}

// ---- typed states (libtomcrypt `hash_state` members) ----

/// `struct sha1_state` / `struct sha256_state`: 64-bit bit-length, word state, partial buffer.
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct Sha32State<const N: usize> {
    pub length: u64,
    pub state: [u32; N],
    pub curlen: u32,
    pub buf: [u8; 64],
}
pub type Sha1State = Sha32State<5>;
pub type Sha256State = Sha32State<8>;

/// `struct sha512_state`: 64-bit words and a 128-byte block buffer.
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct Sha512State {
    pub length: u64,
    pub state: [u64; 8],
    pub curlen: u32,
    pub buf: [u8; 128],
}

fn be32(block: &[u8; 64], i: usize) -> u32 {
    ((block[i] as u32) << 24) | ((block[i + 1] as u32) << 16) | ((block[i + 2] as u32) << 8) | (block[i + 3] as u32)
}
fn be64(block: &[u8; 128], i: usize) -> u64 {
    (block[i] as u64) << 56
        | (block[i + 1] as u64) << 48
        | (block[i + 2] as u64) << 40
        | (block[i + 3] as u64) << 32
        | (block[i + 4] as u64) << 24
        | (block[i + 5] as u64) << 16
        | (block[i + 6] as u64) << 8
        | (block[i + 7] as u64)
}

// ---- portable scalar compressions (FIPS 180-4) ----

fn sha1_compress(state: &mut [u32; 5], block: &[u8; 64]) {
    let mut w = [0u32; 80];
    for i in 0..16 {
        w[i] = be32(block, 4 * i);
    }
    for i in 16..80 {
        w[i] = rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }
    let (mut a, mut b, mut c, mut d, mut e) = (state[0], state[1], state[2], state[3], state[4]);
    for j in 0..80usize {
        let (f, k) = match j {
            0..20 => ((b & c) | (!b & d), 0x5a827999u32),
            20..40 => (b ^ c ^ d, 0x6ed9eba1u32),
            40..60 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdcu32),
            _ => (b ^ c ^ d, 0xca62c1d6u32),
        };
        let t = rol32(a, 5).wrapping_add(f).wrapping_add(e).wrapping_add(w[j]).wrapping_add(k);
        e = d;
        d = c;
        c = rol32(b, 30);
        b = a;
        a = t;
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
}

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = be32(block, 4 * i);
    }
    for i in 16..64 {
        let s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        let s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) =
        (state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7]);
    for i in 0..64usize {
        let s1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
        let ch = (e & f) ^ (!e & g);
        let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K.0[i]).wrapping_add(w[i]);
        let s0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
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

fn sha512_compress_scalar(state: &mut [u64; 8], block: &[u8; 128]) {
    let mut w = [0u64; 80];
    for i in 0..16 {
        w[i] = be64(block, 8 * i);
    }
    for i in 16..80 {
        let s0 = {
            let x = w[i - 15];
            ror64(x, 1) ^ ror64(x, 8) ^ (x >> 7)
        };
        let s1 = {
            let y = w[i - 2];
            ror64(y, 19) ^ ror64(y, 61) ^ (y >> 6)
        };
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) =
        (state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7]);
    for i in 0..80usize {
        let s1 = ror64(e, 14) ^ ror64(e, 18) ^ ror64(e, 41);
        let ch = (e & f) ^ (!e & g);
        let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA512_K[i]).wrapping_add(w[i]);
        let s0 = ror64(a, 28) ^ ror64(a, 34) ^ ror64(a, 39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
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

// ---- ARM NEON compression (aarch64) with scalar fallback (x86_64) ----

#[cfg(target_arch = "aarch64")]
mod neon {
    use super::{SHA256_K, SHA512_K};
    use core::arch::aarch64::*;

    unsafe fn load_be128(p: *const u8) -> uint32x4_t {
        vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p)))
    }

    /// Force a broadcast constant through an opaque `mov`: LLVM then keeps it in a
    /// v-register across all block loops instead of re-materializing dup/movk.
    #[inline(always)]
    pub unsafe fn pin_vec(v: uint32x4_t) -> uint32x4_t {
        let out: uint32x4_t;
        core::arch::asm!(
            "mov {0:v}.16b, {1:v}.16b",
            out(vreg) out,
            in(vreg) v,
            options(nomem, nostack)
        );
        out
    }

    /// `compress_sha1` (sha256_arm.c) looped over whole blocks: 4-lane abcd + scalar e
    /// stay in registers across the entire block run (state touches memory once).
    #[inline(always)]
    pub unsafe fn compress_sha1_blocks(state: *mut u32, data: *const u8, blocks: usize) {
        // Group constants broadcast once into v-registers (same layout as C's v0..v3).
        let kc = pin_vec(vdupq_n_u32(0x5a827999));
        let kp = pin_vec(vdupq_n_u32(0x6ed9eba1));
        let km = pin_vec(vdupq_n_u32(0x8f1bbcdc));
        let k4 = pin_vec(vdupq_n_u32(0xca62c1d6));
        compress_sha1_k(state, data, blocks, kc, kp, km, k4);
    }

    /// Core SHA-1 block loop with caller-provided K broadcasts so one-shot callers
    /// (full blocks + padded tail) broadcast the four constants only once.
    #[inline(always)]
    pub unsafe fn compress_sha1_k(
        state: *mut u32,
        data: *const u8,
        blocks: usize,
        kc: uint32x4_t,
        kp: uint32x4_t,
        km: uint32x4_t,
        k4: uint32x4_t,
    ) {
        let mut state_v = vld1q_u32(state);
        // Keep E in a vector register (lane 0) so the per-block feed-forward
        // `state_e = e + saved_e` stays in the SIMD domain instead of bouncing
        // through a GPR (fmov + scalar add + fmov) on the critical path.
        let mut state_e_v = vld1q_lane_u32::<0>(state.add(4), vdupq_n_u32(0));
        let mut abcd: uint32x4_t;
        let mut e: u32;
        macro_rules! sha1_round {
            ($FN:ident, $M:expr, $K:expr) => {{
                let wk = vaddq_u32($M, $K);
                let next = vsha1h_u32(vget_lane_u32(vget_low_u32(abcd), 0));
                abcd = $FN(abcd, e, wk);
                e = next;
            }};
        }
        let mut data = data;
        let mut blocks = blocks;
        while blocks > 0 {
            // Per-block Davies-Meyer feed-forward: working state starts from the
            // current chaining value and is added back after the 80 rounds.
            let saved = state_v;
            let saved_e_v = state_e_v;
            abcd = saved;
            e = vgetq_lane_u32::<0>(saved_e_v);
            let mut m0 = load_be128(data);
            let mut m1 = load_be128(data.add(16));
            let mut m2 = load_be128(data.add(32));
            let mut m3 = load_be128(data.add(48));
            // rounds 0..19 (ch)
            sha1_round!(vsha1cq_u32, m0, kc);
            m0 = vsha1su1q_u32(vsha1su0q_u32(m0, m1, m2), m3);
            sha1_round!(vsha1cq_u32, m1, kc);
            m1 = vsha1su1q_u32(vsha1su0q_u32(m1, m2, m3), m0);
            sha1_round!(vsha1cq_u32, m2, kc);
            m2 = vsha1su1q_u32(vsha1su0q_u32(m2, m3, m0), m1);
            sha1_round!(vsha1cq_u32, m3, kc);
            m3 = vsha1su1q_u32(vsha1su0q_u32(m3, m0, m1), m2);
            sha1_round!(vsha1cq_u32, m0, kc);
            m0 = vsha1su1q_u32(vsha1su0q_u32(m0, m1, m2), m3);
            // rounds 20..31 (par)
            sha1_round!(vsha1pq_u32, m1, kp);
            m1 = vsha1su1q_u32(vsha1su0q_u32(m1, m2, m3), m0);
            sha1_round!(vsha1pq_u32, m2, kp);
            m2 = vsha1su1q_u32(vsha1su0q_u32(m2, m3, m0), m1);
            sha1_round!(vsha1pq_u32, m3, kp);
            m3 = vsha1su1q_u32(vsha1su0q_u32(m3, m0, m1), m2);
            sha1_round!(vsha1pq_u32, m0, kp);
            m0 = vsha1su1q_u32(vsha1su0q_u32(m0, m1, m2), m3);
            sha1_round!(vsha1pq_u32, m1, kp);
            m1 = vsha1su1q_u32(vsha1su0q_u32(m1, m2, m3), m0);
            // rounds 32..47 (and)
            sha1_round!(vsha1mq_u32, m2, km);
            m2 = vsha1su1q_u32(vsha1su0q_u32(m2, m3, m0), m1);
            sha1_round!(vsha1mq_u32, m3, km);
            m3 = vsha1su1q_u32(vsha1su0q_u32(m3, m0, m1), m2);
            sha1_round!(vsha1mq_u32, m0, km);
            m0 = vsha1su1q_u32(vsha1su0q_u32(m0, m1, m2), m3);
            sha1_round!(vsha1mq_u32, m1, km);
            m1 = vsha1su1q_u32(vsha1su0q_u32(m1, m2, m3), m0);
            sha1_round!(vsha1mq_u32, m2, km);
            m2 = vsha1su1q_u32(vsha1su0q_u32(m2, m3, m0), m1);
            // rounds 48..79 (par)
            sha1_round!(vsha1pq_u32, m3, k4);
            m3 = vsha1su1q_u32(vsha1su0q_u32(m3, m0, m1), m2);
            sha1_round!(vsha1pq_u32, m0, k4);
            sha1_round!(vsha1pq_u32, m1, k4);
            sha1_round!(vsha1pq_u32, m2, k4);
            sha1_round!(vsha1pq_u32, m3, k4);
            state_v = vaddq_u32(abcd, saved);
            // Lane 0: e + saved_e. `e` is already in an s-register (result of
            // sha1h); passing it as a vreg operand lets the add stay in the SIMD
            // domain with no fmov round-trip through a GPR. Other lanes are
            // don't-care and never read (lane 0 is extracted/stored only).
            let next_e_v: uint32x4_t;
            core::arch::asm!(
                "add {0:v}.4s, {1:v}.4s, {2:v}.4s",
                lateout(vreg) next_e_v,
                in(vreg) e,
                in(vreg) saved_e_v,
                options(nomem, nostack)
            );
            state_e_v = next_e_v;
            data = data.add(64);
            blocks -= 1;
        }
        vst1q_u32(state, state_v);
        vst1q_lane_u32::<0>(state.add(4), state_e_v);
    }

    /// `compress` (sha256_arm.c) looped over whole blocks: two 4-lane halves stay in
    /// registers across the block run (state touches memory once per hash, not per block).
    #[inline(always)]
    pub unsafe fn compress_sha256_blocks(state: *mut u32, data: *const u8, blocks: usize) {
        let mut abcd = vld1q_u32(state);
        let mut efgh = vld1q_u32(state.add(4));
        macro_rules! round {
            ($M:expr, $I:expr) => {{
                let old = abcd;
                // Loop-invariant K vectors are hoisted into v-registers by LLVM
                // (same layout as C's q1..q24); no opaque barrier here.
                let k = vld1q_u32(SHA256_K.0.as_ptr().add($I));
                let wk = vaddq_u32($M, k);
                abcd = vsha256hq_u32(abcd, efgh, wk);
                efgh = vsha256h2q_u32(efgh, old, wk);
            }};
        }
        macro_rules! sched {
            ($A:ident, $B:expr, $C:expr, $D:expr) => {{
                let t = vsha256su0q_u32($A, $B);
                $A = vsha256su1q_u32(t, $C, $D);
            }};
        }
        let mut data = data;
        let mut blocks = blocks;
        macro_rules! block {
            () => {{
                // Per-block feed-forward: save chaining value, run 64 rounds, add back.
                let sa = abcd;
                let se = efgh;
                let mut m0 = load_be128(data);
                let mut m1 = load_be128(data.add(16));
                let mut m2 = load_be128(data.add(32));
                let mut m3 = load_be128(data.add(48));
                round!(m0, 0);
                sched!(m0, m1, m2, m3);
                round!(m1, 4);
                sched!(m1, m2, m3, m0);
                round!(m2, 8);
                sched!(m2, m3, m0, m1);
                round!(m3, 12);
                sched!(m3, m0, m1, m2);
                round!(m0, 16);
                sched!(m0, m1, m2, m3);
                round!(m1, 20);
                sched!(m1, m2, m3, m0);
                round!(m2, 24);
                sched!(m2, m3, m0, m1);
                round!(m3, 28);
                sched!(m3, m0, m1, m2);
                round!(m0, 32);
                sched!(m0, m1, m2, m3);
                round!(m1, 36);
                sched!(m1, m2, m3, m0);
                round!(m2, 40);
                sched!(m2, m3, m0, m1);
                round!(m3, 44);
                sched!(m3, m0, m1, m2);
                round!(m0, 48);
                round!(m1, 52);
                round!(m2, 56);
                round!(m3, 60);
                abcd = vaddq_u32(abcd, sa);
                efgh = vaddq_u32(efgh, se);
                data = data.add(64);
            }};
        }
        // Two blocks per iteration halve the loop-control instructions; the C loop
        // pays `add/cmp/b.lo` per block.
        while blocks >= 2 {
            block!();
            block!();
            blocks -= 2;
        }
        if blocks != 0 {
            block!();
        }
        vst1q_u32(state, abcd);
        vst1q_u32(state.add(4), efgh);
    }

    /// `hasher_sha512_arm_compress` (sha512_arm.c): 4×2-lane state.
    pub unsafe fn compress_sha512(state: *mut u64, data: *const u8, blocks: usize) {
        let mut ab = vld1q_u64(state);
        let mut cd = vld1q_u64(state.add(2));
        let mut ef = vld1q_u64(state.add(4));
        let mut gh = vld1q_u64(state.add(6));
        let mut blocks = blocks;
        let mut data = data;
        while blocks > 0 {
            let abo = ab;
            let cdo = cd;
            let efo = ef;
            let gho = gh;
            let mut s0 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(data)));
            let mut s1 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(data.add(16))));
            let mut s2 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(data.add(32))));
            let mut s3 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(data.add(48))));
            let mut s4 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(data.add(64))));
            let mut s5 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(data.add(80))));
            let mut s6 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(data.add(96))));
            let mut s7 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(data.add(112))));
            macro_rules! r2 {
                ($S:expr, $I:expr, $H:expr, $E:expr, $C:expr, $A:expr, $T:ident, $ADD:ident) => {{
                    let initial = vaddq_u64($S, vld1q_u64(SHA512_K.as_ptr().add($I)));
                    let sum = vaddq_u64(vextq_u64(initial, initial, 1), $H);
                    let mid = vsha512hq_u64(sum, vextq_u64($E, $H, 1), vextq_u64($C, $E, 1));
                    $T = vsha512h2q_u64(mid, $C, $A);
                    $ADD = vaddq_u64($ADD, mid);
                }};
            }
            macro_rules! sched512 {
                ($A:ident, $B:expr, $C:expr, $D:expr) => {{
                    let t = vsha512su0q_u64($A, $B);
                    $A = vsha512su1q_u64(t, $C, $D);
                }};
            }
            r2!(s0, 0, gh, ef, cd, ab, gh, cd);
            r2!(s1, 2, ef, cd, ab, gh, ef, ab);
            r2!(s2, 4, cd, ab, gh, ef, cd, gh);
            r2!(s3, 6, ab, gh, ef, cd, ab, ef);
            r2!(s4, 8, gh, ef, cd, ab, gh, cd);
            r2!(s5, 10, ef, cd, ab, gh, ef, ab);
            r2!(s6, 12, cd, ab, gh, ef, cd, gh);
            r2!(s7, 14, ab, gh, ef, cd, ab, ef);
            let mut t = 16usize;
            while t < 80 {
                sched512!(s0, s1, s7, vextq_u64(s4, s5, 1));
                r2!(s0, t, gh, ef, cd, ab, gh, cd);
                sched512!(s1, s2, s0, vextq_u64(s5, s6, 1));
                r2!(s1, t + 2, ef, cd, ab, gh, ef, ab);
                sched512!(s2, s3, s1, vextq_u64(s6, s7, 1));
                r2!(s2, t + 4, cd, ab, gh, ef, cd, gh);
                sched512!(s3, s4, s2, vextq_u64(s7, s0, 1));
                r2!(s3, t + 6, ab, gh, ef, cd, ab, ef);
                sched512!(s4, s5, s3, vextq_u64(s0, s1, 1));
                r2!(s4, t + 8, gh, ef, cd, ab, gh, cd);
                sched512!(s5, s6, s4, vextq_u64(s1, s2, 1));
                r2!(s5, t + 10, ef, cd, ab, gh, ef, ab);
                sched512!(s6, s7, s5, vextq_u64(s2, s3, 1));
                r2!(s6, t + 12, cd, ab, gh, ef, cd, gh);
                sched512!(s7, s0, s6, vextq_u64(s3, s4, 1));
                r2!(s7, t + 14, ab, gh, ef, cd, ab, ef);
                t += 16;
            }
            ab = vaddq_u64(ab, abo);
            cd = vaddq_u64(cd, cdo);
            ef = vaddq_u64(ef, efo);
            gh = vaddq_u64(gh, gho);
            data = data.add(128);
            blocks -= 1;
        }
        vst1q_u64(state, ab);
        vst1q_u64(state.add(2), cd);
        vst1q_u64(state.add(4), ef);
        vst1q_u64(state.add(6), gh);
    }
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
fn sha1_compress_neon(state: &mut [u32; 5], data: *const u8, blocks: usize) {
    unsafe { neon::compress_sha1_blocks(state.as_mut_ptr(), data, blocks) }
}
#[cfg(not(target_arch = "aarch64"))]
fn sha1_compress_neon(state: &mut [u32; 5], data: *const u8, blocks: usize) {
    for b in 0..blocks {
        sha1_compress(
            state,
            unsafe { core::slice::from_raw_parts(data.add(64 * b), 64).try_into().unwrap() },
        );
    }
}
#[cfg(target_arch = "aarch64")]
#[inline(always)]
fn sha256_compress_neon(state: &mut [u32; 8], data: *const u8, blocks: usize) {
    unsafe { neon::compress_sha256_blocks(state.as_mut_ptr(), data, blocks) }
}
#[cfg(not(target_arch = "aarch64"))]
fn sha256_compress_neon(state: &mut [u32; 8], data: *const u8, blocks: usize) {
    for b in 0..blocks {
        sha256_compress(
            state,
            unsafe { core::slice::from_raw_parts(data.add(64 * b), 64).try_into().unwrap() },
        );
    }
}
#[cfg(target_arch = "aarch64")]
fn sha512_compress_neon(state: &mut [u64; 8], block: &[u8; 128]) {
    unsafe { neon::compress_sha512(state.as_mut_ptr(), block.as_ptr(), 1) }
}
#[cfg(not(target_arch = "aarch64"))]
fn sha512_compress_neon(state: &mut [u64; 8], block: &[u8; 128]) {
    sha512_compress_scalar(state, block);
}

// ---- streaming init/process/done (ltc HASH_PROCESS pattern) ----

fn sha32_init<const N: usize>(md: &mut HashState, iv: &[u32; N]) {
    let st = md.as_typed::<Sha32State<N>>();
    st.length = 0;
    st.state = *iv;
    st.curlen = 0;
}

fn sha32_process<const N: usize>(
    md: &mut HashState,
    compress: fn(&mut [u32; N], *const u8, usize),
    in_: *const u8,
    inlen: usize,
) -> i32 {
    if in_.is_null() {
        return CRYPT_INVALID_ARG;
    }
    let st = md.as_typed::<Sha32State<N>>();
    if (st.curlen as usize) > 64 {
        return CRYPT_INVALID_ARG;
    }
    if st.length.wrapping_add((inlen as u64) * 8) < st.length {
        return CRYPT_OVERFLOW;
    }
    let mut in_ = in_;
    let mut inlen = inlen;
    while inlen > 0 {
        if st.curlen == 0 && inlen >= 64 {
            // Full-block run: one block-loop compress call, length credited once.
            let blocks = inlen >> 6;
            compress(&mut st.state, in_, blocks);
            st.length += (blocks as u64) << 9;
            in_ = unsafe { in_.add(blocks << 6) };
            inlen -= blocks << 6;
        } else {
            let n = inlen.min(64 - st.curlen as usize);
            unsafe { core::ptr::copy_nonoverlapping(in_, st.buf.as_mut_ptr().add(st.curlen as usize), n) };
            st.curlen += n as u32;
            in_ = unsafe { in_.add(n) };
            inlen -= n;
            if st.curlen == 64 {
                compress(&mut st.state, st.buf.as_ptr(), 1);
                st.length += 8 * 64;
                st.curlen = 0;
            }
        }
    }
    CRYPT_OK
}

fn sha32_done<const N: usize, const OUT: usize>(
    md: &mut HashState,
    compress: fn(&mut [u32; N], *const u8, usize),
    out: *mut u8,
) -> i32 {
    let st = md.as_typed::<Sha32State<N>>();
    if (st.curlen as usize) >= 64 {
        return CRYPT_INVALID_ARG;
    }
    st.length += (st.curlen as u64) * 8;
    st.buf[st.curlen as usize] = 0x80;
    st.curlen += 1;
    if st.curlen > 56 {
        while (st.curlen as usize) < 64 {
            st.buf[st.curlen as usize] = 0;
            st.curlen += 1;
        }
        compress(&mut st.state, st.buf.as_ptr(), 1);
        st.curlen = 0;
    }
    while (st.curlen as usize) < 56 {
        st.buf[st.curlen as usize] = 0;
        st.curlen += 1;
    }
    let bits = st.length;
    for i in 0..8usize {
        st.buf[56 + i] = (bits >> (56 - 8 * i)) as u8;
    }
    compress(&mut st.state, st.buf.as_ptr(), 1);
    for i in 0..OUT {
        let v = st.state[i];
        unsafe {
            *out.add(4 * i) = (v >> 24) as u8;
            *out.add(4 * i + 1) = (v >> 16) as u8;
            *out.add(4 * i + 2) = (v >> 8) as u8;
            *out.add(4 * i + 3) = v as u8;
        }
    }
    CRYPT_OK
}

fn sha512_init(md: &mut HashState, iv: &[u64; 8]) {
    let st = md.as_typed::<Sha512State>();
    st.length = 0;
    st.state = *iv;
    st.curlen = 0;
}

fn sha512_process(md: &mut HashState, in_: *const u8, inlen: usize) -> i32 {
    if in_.is_null() {
        return CRYPT_INVALID_ARG;
    }
    let st = md.as_typed::<Sha512State>();
    if (st.curlen as usize) > 128 {
        return CRYPT_INVALID_ARG;
    }
    if st.length.wrapping_add((inlen as u64) * 8) < st.length {
        return CRYPT_OVERFLOW;
    }
    let mut in_ = in_;
    let mut inlen = inlen;
    while inlen > 0 {
        if st.curlen == 0 && inlen >= 128 {
            while inlen >= 128 {
                sha512_compress_neon(&mut st.state, unsafe { core::slice::from_raw_parts(in_, 128).try_into().unwrap() });
                st.length += 128 * 8;
                in_ = unsafe { in_.add(128) };
                inlen -= 128;
            }
        } else {
            let n = inlen.min(128 - st.curlen as usize);
            unsafe { core::ptr::copy_nonoverlapping(in_, st.buf.as_mut_ptr().add(st.curlen as usize), n) };
            st.curlen += n as u32;
            in_ = unsafe { in_.add(n) };
            inlen -= n;
            if st.curlen == 128 {
                sha512_compress_neon(&mut st.state, &st.buf);
                st.length += 8 * 128;
                st.curlen = 0;
            }
        }
    }
    CRYPT_OK
}

fn sha512_done(md: &mut HashState, out: *mut u8) -> i32 {
    let st = md.as_typed::<Sha512State>();
    if (st.curlen as usize) >= 128 {
        return CRYPT_INVALID_ARG;
    }
    st.length += (st.curlen as u64) * 8;
    st.buf[st.curlen as usize] = 0x80;
    st.curlen += 1;
    // SHA-512 reserves a 16-byte length field (bytes 112..128): if 0x80 lands at
    // offset 112 or later, one more full padding block is required.
    if st.curlen > 112 {
        while (st.curlen as usize) < 128 {
            st.buf[st.curlen as usize] = 0;
            st.curlen += 1;
        }
        sha512_compress_neon(&mut st.state, &st.buf);
        st.curlen = 0;
    }
    while (st.curlen as usize) < 120 {
        st.buf[st.curlen as usize] = 0;
        st.curlen += 1;
    }
    let bits = st.length;
    for i in 0..8usize {
        st.buf[120 + i] = (bits >> (56 - 8 * i)) as u8;
    }
    sha512_compress_neon(&mut st.state, &st.buf);
    for i in 0..64usize {
        let v = st.state[i / 8];
        unsafe { *out.add(i) = (v >> (56 - 8 * (i % 8))) as u8 };
    }
    CRYPT_OK
}
fn sha512_done_384(md: &mut HashState, out: *mut u8) -> i32 {
    let mut tmp = [0u8; 64];
    if sha512_done(md, tmp.as_mut_ptr()) != CRYPT_OK {
        return CRYPT_INVALID_ARG;
    }
    unsafe { core::ptr::copy_nonoverlapping(tmp.as_ptr(), out, 48) };
    CRYPT_OK
}
fn sha512_done_224(md: &mut HashState, out: *mut u8) -> i32 {
    let mut tmp = [0u8; 64];
    if sha512_done(md, tmp.as_mut_ptr()) != CRYPT_OK {
        return CRYPT_INVALID_ARG;
    }
    unsafe { core::ptr::copy_nonoverlapping(tmp.as_ptr(), out, 28) };
    CRYPT_OK
}
fn sha512_done_256(md: &mut HashState, out: *mut u8) -> i32 {
    let mut tmp = [0u8; 64];
    if sha512_done(md, tmp.as_mut_ptr()) != CRYPT_OK {
        return CRYPT_INVALID_ARG;
    }
    unsafe { core::ptr::copy_nonoverlapping(tmp.as_ptr(), out, 32) };
    CRYPT_OK
}

// ---- descriptor records (`sha1_portable_desc` … `sha512_256_x86_desc`) ----

static SHA1_PORTABLE_DESC: LtcDescriptor =
    LtcDescriptor { hashsize: 20, blocksize: 64, init: sha1_init_desc, process: sha1_process_desc, done: sha1_done_desc };
static SHA224_PORTABLE_DESC: LtcDescriptor = LtcDescriptor {
    hashsize: 28,
    blocksize: 64,
    init: sha224_init_desc,
    process: sha256_process_desc,
    done: sha224_done_desc,
};
static SHA256_PORTABLE_DESC: LtcDescriptor = LtcDescriptor {
    hashsize: 32,
    blocksize: 64,
    init: sha256_init_desc,
    process: sha256_process_desc,
    done: sha256_done_desc,
};
static SHA384_PORTABLE_DESC: LtcDescriptor = LtcDescriptor {
    hashsize: 48,
    blocksize: 128,
    init: sha384_init_desc,
    process: sha512_process,
    done: sha512_done_384,
};
static SHA512_PORTABLE_DESC: LtcDescriptor =
    LtcDescriptor { hashsize: 64, blocksize: 128, init: sha512_init_desc, process: sha512_process, done: sha512_done };
static SHA512_224_PORTABLE_DESC: LtcDescriptor = LtcDescriptor {
    hashsize: 28,
    blocksize: 128,
    init: sha512_224_init_desc,
    process: sha512_process,
    done: sha512_done_224,
};
static SHA512_256_PORTABLE_DESC: LtcDescriptor = LtcDescriptor {
    hashsize: 32,
    blocksize: 128,
    init: sha512_256_init_desc,
    process: sha512_process,
    done: sha512_done_256,
};

fn sha1_init_desc(md: &mut HashState) -> i32 {
    sha32_init(md, &SHA1_IV);
    CRYPT_OK
}
fn sha1_process_desc(md: &mut HashState, in_: *const u8, inlen: usize) -> i32 {
    sha32_process(md, sha1_compress_neon, in_, inlen)
}
fn sha1_done_desc(md: &mut HashState, out: *mut u8) -> i32 {
    sha32_done::<5, 5>(md, sha1_compress_neon, out)
}
fn sha224_init_desc(md: &mut HashState) -> i32 {
    sha32_init(md, &SHA224_IV);
    CRYPT_OK
}
fn sha256_init_desc(md: &mut HashState) -> i32 {
    sha32_init(md, &SHA256_IV);
    CRYPT_OK
}
fn sha256_process_desc(md: &mut HashState, in_: *const u8, inlen: usize) -> i32 {
    sha32_process(md, sha256_compress_neon, in_, inlen)
}
fn sha224_done_desc(md: &mut HashState, out: *mut u8) -> i32 {
    sha32_done::<8, 7>(md, sha256_compress_neon, out)
}
fn sha256_done_desc(md: &mut HashState, out: *mut u8) -> i32 {
    sha32_done::<8, 8>(md, sha256_compress_neon, out)
}
fn sha384_init_desc(md: &mut HashState) -> i32 {
    sha512_init(md, &SHA384_IV);
    CRYPT_OK
}
fn sha512_init_desc(md: &mut HashState) -> i32 {
    sha512_init(md, &SHA512_IV);
    CRYPT_OK
}
fn sha512_224_init_desc(md: &mut HashState) -> i32 {
    sha512_init(md, &SHA512_224_IV);
    CRYPT_OK
}
fn sha512_256_init_desc(md: &mut HashState) -> i32 {
    sha512_init(md, &SHA512_256_IV);
    CRYPT_OK
}

pub fn sha1_portable_desc() -> &'static LtcDescriptor {
    &SHA1_PORTABLE_DESC
}
pub fn sha224_portable_desc() -> &'static LtcDescriptor {
    &SHA224_PORTABLE_DESC
}
pub fn sha256_portable_desc() -> &'static LtcDescriptor {
    &SHA256_PORTABLE_DESC
}
pub fn sha384_portable_desc() -> &'static LtcDescriptor {
    &SHA384_PORTABLE_DESC
}
pub fn sha512_portable_desc() -> &'static LtcDescriptor {
    &SHA512_PORTABLE_DESC
}
pub fn sha512_224_portable_desc() -> &'static LtcDescriptor {
    &SHA512_224_PORTABLE_DESC
}
pub fn sha512_256_portable_desc() -> &'static LtcDescriptor {
    &SHA512_256_PORTABLE_DESC
}

// The x86 descriptors in C wrap the SHA-NI intrinsic compressors; this port maps
// them onto the same scalar implementation (x86-sha table entries).
pub fn sha1_x86_desc() -> &'static LtcDescriptor {
    &SHA1_PORTABLE_DESC
}
pub fn sha224_x86_desc() -> &'static LtcDescriptor {
    &SHA224_PORTABLE_DESC
}
pub fn sha256_x86_desc() -> &'static LtcDescriptor {
    &SHA256_PORTABLE_DESC
}
pub fn sha384_x86_desc() -> &'static LtcDescriptor {
    &SHA384_PORTABLE_DESC
}
pub fn sha512_x86_desc() -> &'static LtcDescriptor {
    &SHA512_PORTABLE_DESC
}
pub fn sha512_224_x86_desc() -> &'static LtcDescriptor {
    &SHA512_224_PORTABLE_DESC
}
pub fn sha512_256_x86_desc() -> &'static LtcDescriptor {
    &SHA512_256_PORTABLE_DESC
}

// ---- ARM one-shots (hasher_sha1_arm / hasher_sha256_arm / sha512 compress) ----

/// Final digest store: big-endian words → out bytes.
#[cfg(target_arch = "aarch64")]
fn sha1_store_be(state: &[u32; 5], out: *mut u8) {
    use core::arch::aarch64::{vld1q_u8, vrev32q_u8, vst1q_u8};
    unsafe {
        // words 0..4 = first 16 bytes (one 16B LE-word → BE-bytes swap + store)
        vst1q_u8(out, vrev32q_u8(vld1q_u8(state.as_ptr().cast::<u8>())));
        core::ptr::write_unaligned(out.add(16).cast::<u32>(), state[4].swap_bytes());
    }
}
#[cfg(not(target_arch = "aarch64"))]
fn sha1_store_be(state: &[u32; 5], out: *mut u8) {
    for i in 0..5usize {
        let v = state[i];
        unsafe {
            *out.add(4 * i) = (v >> 24) as u8;
            *out.add(4 * i + 1) = (v >> 16) as u8;
            *out.add(4 * i + 2) = (v >> 8) as u8;
            *out.add(4 * i + 3) = v as u8;
        }
    }
}

#[cfg(target_arch = "aarch64")]
fn sha256_store_be(state: &[u32; 8], out: *mut u8, sha224: bool) {
    use core::arch::aarch64::{vld1q_u8, vrev32q_u8, vst1q_u8};
    unsafe {
        vst1q_u8(out, vrev32q_u8(vld1q_u8(state.as_ptr().cast::<u8>())));
        let hi = vrev32q_u8(vld1q_u8(state.as_ptr().add(4).cast::<u8>()));
        if sha224 {
            // sha224 digest is 28 bytes: store the second half via a 16B scratch.
            let mut tmp = [0u8; 16];
            vst1q_u8(tmp.as_mut_ptr(), hi);
            core::ptr::copy_nonoverlapping(tmp.as_ptr(), out.add(16), 12);
        } else {
            vst1q_u8(out.add(16), hi);
        }
    }
}
#[cfg(not(target_arch = "aarch64"))]
fn sha256_store_be(state: &[u32; 8], out: *mut u8, sha224: bool) {
    let words = if sha224 { 7usize } else { 8usize };
    for i in 0..words {
        let v = state[i];
        unsafe {
            *out.add(4 * i) = (v >> 24) as u8;
            *out.add(4 * i + 1) = (v >> 16) as u8;
            *out.add(4 * i + 2) = (v >> 8) as u8;
            *out.add(4 * i + 3) = v as u8;
        }
    }
}

/// `hasher_sha1_arm`: 5-word state, 64-byte blocks, BE64 bit length.
pub fn sha1_arm(input: *const u8, n: usize, out: *mut u8) {
    let mut state = SHA1_IV;
    let full = n & !63usize;
    let left = n - full;
    let pad = if left < 56 { 64usize } else { 128usize };
    let mut tail = [0u8; 128];
    if left != 0 {
        unsafe { core::ptr::copy_nonoverlapping(input.add(full), tail.as_mut_ptr(), left) };
    }
    tail[left] = 0x80;
    let bits = (n as u64) * 8;
    tail[pad - 8..pad].copy_from_slice(&bits.to_be_bytes());
    #[cfg(target_arch = "aarch64")]
    {
        use core::arch::aarch64::vdupq_n_u32;
        unsafe {
            let kc = neon::pin_vec(vdupq_n_u32(0x5a827999));
            let kp = neon::pin_vec(vdupq_n_u32(0x6ed9eba1));
            let km = neon::pin_vec(vdupq_n_u32(0x8f1bbcdc));
            let k4 = neon::pin_vec(vdupq_n_u32(0xca62c1d6));
            if full != 0 {
                neon::compress_sha1_k(state.as_mut_ptr(), input, full >> 6, kc, kp, km, k4);
            }
            neon::compress_sha1_k(state.as_mut_ptr(), tail.as_ptr(), 1, kc, kp, km, k4);
            if pad == 128 {
                neon::compress_sha1_k(
                    state.as_mut_ptr(),
                    tail.as_ptr().add(64),
                    1,
                    kc,
                    kp,
                    km,
                    k4,
                );
            }
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        if full != 0 {
            sha1_compress_neon(&mut state, input, full >> 6);
        }
        sha1_compress_neon(&mut state, tail.as_ptr(), pad >> 6);
    }
    sha1_store_be(&state, out);
}

/// Streaming segment hasher used by `hash_segments` for the arm-SHA path:
/// hashes `data[0] || data[1] || ...` directly without joining segments into
/// a contiguous buffer. Returns 0 or -1 (overflow / null output).
#[cfg(target_arch = "aarch64")]
pub fn sha1_arm_segments(
    data: *const *const u8,
    size: *const usize,
    count: usize,
    out: *mut u8,
) -> i32 {
    if out.is_null() {
        return -1;
    }
    let mut total: usize = 0;
    for i in 0..count {
        let s = unsafe { *size.add(i) };
        if s > usize::MAX - total {
            return -1;
        }
        total += s;
    }
    if total > (u64::MAX / 8) as usize {
        return -1;
    }
    let mut state = SHA1_IV;
    let mut buf = [0u8; 64];
    let mut curlen = 0usize;
    unsafe {
        use core::arch::aarch64::vdupq_n_u32;
        let kc = neon::pin_vec(vdupq_n_u32(0x5a827999));
        let kp = neon::pin_vec(vdupq_n_u32(0x6ed9eba1));
        let km = neon::pin_vec(vdupq_n_u32(0x8f1bbcdc));
        let k4 = neon::pin_vec(vdupq_n_u32(0xca62c1d6));
        for i in 0..count {
            let mut p = *data.add(i);
            let mut len = *size.add(i);
            if len == 0 {
                continue;
            }
            if curlen != 0 {
                let n = len.min(64 - curlen);
                core::ptr::copy_nonoverlapping(p, buf.as_mut_ptr().add(curlen), n);
                curlen += n;
                p = p.add(n);
                len -= n;
                if curlen == 64 {
                    neon::compress_sha1_k(state.as_mut_ptr(), buf.as_ptr(), 1, kc, kp, km, k4);
                    curlen = 0;
                }
            }
            if len >= 64 {
                let blocks = len >> 6;
                neon::compress_sha1_k(state.as_mut_ptr(), p, blocks, kc, kp, km, k4);
                p = p.add(blocks << 6);
                len -= blocks << 6;
            }
            if len != 0 {
                core::ptr::copy_nonoverlapping(p, buf.as_mut_ptr(), len);
                curlen = len;
            }
        }
        let bits = (total as u64) * 8;
        buf[curlen] = 0x80;
        curlen += 1;
        if curlen > 56 {
            for b in buf[curlen..64].iter_mut() {
                *b = 0;
            }
            neon::compress_sha1_k(state.as_mut_ptr(), buf.as_ptr(), 1, kc, kp, km, k4);
            buf = [0u8; 64];
            curlen = 0;
        }
        for b in buf[curlen..56].iter_mut() {
            *b = 0;
        }
        buf[56..64].copy_from_slice(&bits.to_be_bytes());
        neon::compress_sha1_k(state.as_mut_ptr(), buf.as_ptr(), 1, kc, kp, km, k4);
    }
    sha1_store_be(&state, out);
    0
}

#[cfg(not(target_arch = "aarch64"))]
pub fn sha1_arm_segments(
    data: *const *const u8,
    size: *const usize,
    count: usize,
    out: *mut u8,
) -> i32 {
    sha32_segments_generic::<5, 5>(&SHA1_IV, sha1_compress_neon, data, size, count, out)
}

#[cfg(not(target_arch = "aarch64"))]
fn sha32_segments_generic<const N: usize, const OUT: usize>(
    iv: &[u32; N],
    compress: fn(&mut [u32; N], *const u8, usize),
    data: *const *const u8,
    size: *const usize,
    count: usize,
    out: *mut u8,
) -> i32 {
    if out.is_null() {
        return -1;
    }
    let mut total: usize = 0;
    for i in 0..count {
        let s = unsafe { *size.add(i) };
        if s > usize::MAX - total {
            return -1;
        }
        total += s;
    }
    if total > (u64::MAX / 8) as usize {
        return -1;
    }
    let mut state = *iv;
    let mut buf = [0u8; 64];
    let mut curlen = 0usize;
    for i in 0..count {
        let mut p = unsafe { *data.add(i) };
        let mut len = unsafe { *size.add(i) };
        if len == 0 {
            continue;
        }
        if curlen != 0 {
            let n = len.min(64 - curlen);
            unsafe { core::ptr::copy_nonoverlapping(p, buf.as_mut_ptr().add(curlen), n) };
            curlen += n;
            p = unsafe { p.add(n) };
            len -= n;
            if curlen == 64 {
                compress(&mut state, buf.as_ptr(), 1);
                curlen = 0;
            }
        }
        if len >= 64 {
            let blocks = len >> 6;
            compress(&mut state, p, blocks);
            p = unsafe { p.add(blocks << 6) };
            len -= blocks << 6;
        }
        if len != 0 {
            unsafe { core::ptr::copy_nonoverlapping(p, buf.as_mut_ptr(), len) };
            curlen = len;
        }
    }
    let bits = (total as u64) * 8;
    buf[curlen] = 0x80;
    curlen += 1;
    if curlen > 56 {
        for b in buf[curlen..64].iter_mut() {
            *b = 0;
        }
        compress(&mut state, buf.as_ptr(), 1);
        buf = [0u8; 64];
        curlen = 0;
    }
    for b in buf[curlen..56].iter_mut() {
        *b = 0;
    }
    buf[56..64].copy_from_slice(&bits.to_be_bytes());
    compress(&mut state, buf.as_ptr(), 1);
    for i in 0..OUT {
        let v = state[i];
        unsafe {
            *out.add(4 * i) = (v >> 24) as u8;
            *out.add(4 * i + 1) = (v >> 16) as u8;
            *out.add(4 * i + 2) = (v >> 8) as u8;
            *out.add(4 * i + 3) = v as u8;
        }
    }
    0
}

/// Streaming segment hasher for SHA-224/SHA-256 arm path (see `sha1_arm_segments`).
#[cfg(target_arch = "aarch64")]
pub fn sha256_arm_segments(
    data: *const *const u8,
    size: *const usize,
    count: usize,
    out: *mut u8,
    sha224: bool,
) -> i32 {
    if out.is_null() {
        return -1;
    }
    let mut total: usize = 0;
    for i in 0..count {
        let s = unsafe { *size.add(i) };
        if s > usize::MAX - total {
            return -1;
        }
        total += s;
    }
    if total > (u64::MAX / 8) as usize {
        return -1;
    }
    let mut state = if sha224 { SHA224_IV } else { SHA256_IV };
    let mut buf = [0u8; 64];
    let mut curlen = 0usize;
    for i in 0..count {
        let mut p = unsafe { *data.add(i) };
        let mut len = unsafe { *size.add(i) };
        if len == 0 {
            continue;
        }
        if curlen != 0 {
            let n = len.min(64 - curlen);
            unsafe { core::ptr::copy_nonoverlapping(p, buf.as_mut_ptr().add(curlen), n) };
            curlen += n;
            p = unsafe { p.add(n) };
            len -= n;
            if curlen == 64 {
                sha256_compress_neon(&mut state, buf.as_ptr(), 1);
                curlen = 0;
            }
        }
        if len >= 64 {
            let blocks = len >> 6;
            sha256_compress_neon(&mut state, p, blocks);
            p = unsafe { p.add(blocks << 6) };
            len -= blocks << 6;
        }
        if len != 0 {
            unsafe { core::ptr::copy_nonoverlapping(p, buf.as_mut_ptr(), len) };
            curlen = len;
        }
    }
    let bits = (total as u64) * 8;
    buf[curlen] = 0x80;
    curlen += 1;
    if curlen > 56 {
        for b in buf[curlen..64].iter_mut() {
            *b = 0;
        }
        sha256_compress_neon(&mut state, buf.as_ptr(), 1);
        buf = [0u8; 64];
        curlen = 0;
    }
    for b in buf[curlen..56].iter_mut() {
        *b = 0;
    }
    buf[56..64].copy_from_slice(&bits.to_be_bytes());
    sha256_compress_neon(&mut state, buf.as_ptr(), 1);
    sha256_store_be(&state, out, sha224);
    0
}

#[cfg(not(target_arch = "aarch64"))]
pub fn sha256_arm_segments(
    data: *const *const u8,
    size: *const usize,
    count: usize,
    out: *mut u8,
    sha224: bool,
) -> i32 {
    if sha224 {
        sha32_segments_generic::<8, 7>(&SHA224_IV, sha256_compress_neon, data, size, count, out)
    } else {
        sha32_segments_generic::<8, 8>(&SHA256_IV, sha256_compress_neon, data, size, count, out)
    }
}

/// Prepared SHA-224/256 state for the PBKDF2-direct chain: the password prefix is
/// compressed once in `prepare`; every `sha256_arm_prepared_segments` call clones
/// this midstate and hashes only the suffix. Identical results to
/// `sha256_arm_segments(password || suffix)` without re-reading the prefix.
#[derive(Clone, Copy)]
pub struct Sha256ArmPrepared {
    state: [u32; 8],
    buf: [u8; 64],
    curlen: usize,
    total: usize,
    sha224: bool,
}

impl Sha256ArmPrepared {
    pub fn prepare(input: *const u8, n: usize, sha224: bool) -> Self {
        let mut st = Self {
            state: if sha224 { SHA224_IV } else { SHA256_IV },
            buf: [0u8; 64],
            curlen: 0,
            total: n,
            sha224,
        };
        if n != 0 && !input.is_null() {
            let full = n & !63usize;
            if full != 0 {
                sha256_compress_neon(&mut st.state, input, full >> 6);
            }
            let left = n - full;
            if left != 0 {
                unsafe {
                    core::ptr::copy_nonoverlapping(input.add(full), st.buf.as_mut_ptr(), left);
                }
                st.curlen = left;
            }
        }
        st
    }
}

/// `hasher_kdf_hash_segments_fn` over a `Sha256ArmPrepared` pointer.
pub fn sha256_arm_prepared_segments(
    user: usize,
    data: *const *const u8,
    size: *const usize,
    count: usize,
    out: *mut u8,
) -> i32 {
    if out.is_null() {
        return -1;
    }
    let prep = unsafe { &*(user as *const Sha256ArmPrepared) };
    let mut state = prep.state;
    let mut buf = prep.buf;
    let mut curlen = prep.curlen;
    let mut total = prep.total;
    for i in 0..count {
        let mut p = unsafe { *data.add(i) };
        let mut len = unsafe { *size.add(i) };
        if len == 0 {
            continue;
        }
        if len > usize::MAX - total {
            return -1;
        }
        total += len;
        if curlen != 0 {
            let n = len.min(64 - curlen);
            unsafe { core::ptr::copy_nonoverlapping(p, buf.as_mut_ptr().add(curlen), n) };
            curlen += n;
            p = unsafe { p.add(n) };
            len -= n;
            if curlen == 64 {
                sha256_compress_neon(&mut state, buf.as_ptr(), 1);
                curlen = 0;
            }
        }
        if len >= 64 {
            let blocks = len >> 6;
            sha256_compress_neon(&mut state, p, blocks);
            p = unsafe { p.add(blocks << 6) };
            len -= blocks << 6;
        }
        if len != 0 {
            unsafe { core::ptr::copy_nonoverlapping(p, buf.as_mut_ptr(), len) };
            curlen = len;
        }
    }
    if total > (u64::MAX / 8) as usize {
        return -1;
    }
    let bits = (total as u64) * 8;
    buf[curlen] = 0x80;
    curlen += 1;
    if curlen > 56 {
        for b in buf[curlen..64].iter_mut() {
            *b = 0;
        }
        sha256_compress_neon(&mut state, buf.as_ptr(), 1);
        buf = [0u8; 64];
        curlen = 0;
    }
    for b in buf[curlen..56].iter_mut() {
        *b = 0;
    }
    buf[56..64].copy_from_slice(&bits.to_be_bytes());
    sha256_compress_neon(&mut state, buf.as_ptr(), 1);
    sha256_store_be(&state, out, prep.sha224);
    0
}

/// `hasher_sha256_arm`: 8-word state; `sha224` selects the 7-word digest.
pub fn sha256_arm(input: *const u8, n: usize, out: *mut u8, sha224: bool) {
    let mut state = if sha224 { SHA224_IV } else { SHA256_IV };
    let full = n & !63usize;
    let left = n - full;
    let pad = if left < 56 { 64usize } else { 128usize };
    if full != 0 {
        sha256_compress_neon(&mut state, input, full >> 6);
    }
    let mut tail = [0u8; 128];
    if left != 0 {
        unsafe { core::ptr::copy_nonoverlapping(input.add(full), tail.as_mut_ptr(), left) };
    }
    tail[left] = 0x80;
    let bits = (n as u64) * 8;
    tail[pad - 8..pad].copy_from_slice(&bits.to_be_bytes());
    sha256_compress_neon(&mut state, tail.as_ptr(), pad >> 6);
    sha256_store_be(&state, out, sha224);
}

/// `hasher_sha512_arm_compress`: NEON on aarch64, scalar on x86_64.
pub fn sha512_arm_compress(state: *mut u64, data: *const u8, blocks: usize) {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        neon::compress_sha512(state, data, blocks)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let st = unsafe { &mut *(state as *mut [u64; 8]) };
        for b in 0..blocks {
            sha512_compress_scalar(st, unsafe { core::slice::from_raw_parts(data.add(128 * b), 128).try_into().unwrap() });
        }
    }
}

// ---- sha512_fast (one-shot family path; selector mirrors `selected_avx/selected_arm`) ----

struct FastSel(core::cell::UnsafeCell<(bool, bool)>);
unsafe impl Sync for FastSel {}
impl FastSel {
    const fn new() -> Self { Self(core::cell::UnsafeCell::new((false, false))) }
    fn get(&self) -> (bool, bool) { unsafe { *self.0.get() } }
    fn set(&self, v: (bool, bool)) { unsafe { *self.0.get() = v } }
}
static SHA512_FAST_SELECTED: FastSel = FastSel::new();

pub fn sha512_fast_select(use_avx: bool, use_arm_sha512: bool) {
    SHA512_FAST_SELECTED.set((use_avx, use_arm_sha512));
}

/// `hasher_sha512_fast_backend`
pub fn sha512_fast_backend() -> &'static str {
    let (avx, arm) = SHA512_FAST_SELECTED.get();
    if avx {
        "avx-c"
    } else if arm {
        "arm-sha512"
    } else {
        "portable"
    }
}

fn fast_iv(variant: i32) -> [u64; 8] {
    match variant {
        SHA384_VARIANT => SHA384_IV,
        SHA512_VARIANT => SHA512_IV,
        SHA512_224_VARIANT => SHA512_224_IV,
        _ => SHA512_256_IV,
    }
}

/// `hasher_sha512_fast`: init+process+done in one call (C `fast_state` is only `w[8]`).
pub fn sha512_fast(input: *const u8, n: usize, out: *mut u8, out_size: usize, variant: i32) -> i32 {
    let (avx, arm) = SHA512_FAST_SELECTED.get();
    if (!avx && !arm) || (input.is_null() && n != 0) || out.is_null() || (n as u64) > u64::MAX / 8 {
        return -1;
    }
    let mut state = fast_iv(variant);
    let full = n & !127usize;
    let left = n - full;
    let pad = if left < 112 { 128usize } else { 256usize };
    let bits = (n as u64) * 8;
    if full != 0 {
        sha512_arm_compress(state.as_mut_ptr(), input, full / 128);
    }
    let mut tail = [0u8; 256];
    if left != 0 {
        unsafe { core::ptr::copy_nonoverlapping(input.add(full), tail.as_mut_ptr(), left) };
    }
    tail[left] = 0x80;
    // store_be64(tail + pad - 8, bits)
    for i in 0..8usize {
        tail[pad - 8 + i] = (bits >> (56 - 8 * i)) as u8;
    }
    sha512_arm_compress(state.as_mut_ptr(), tail.as_ptr(), pad / 128);
    let mut i = 0usize;
    while i < out_size / 8 {
        let v = state[i];
        unsafe {
            *out.add(8 * i) = (v >> 56) as u8;
            *out.add(8 * i + 1) = (v >> 48) as u8;
            *out.add(8 * i + 2) = (v >> 40) as u8;
            *out.add(8 * i + 3) = (v >> 32) as u8;
            *out.add(8 * i + 4) = (v >> 24) as u8;
            *out.add(8 * i + 5) = (v >> 16) as u8;
            *out.add(8 * i + 6) = (v >> 8) as u8;
            *out.add(8 * i + 7) = v as u8;
        }
        i += 1;
    }
    if out_size & 7 != 0 {
        let v = state[i];
        let mut last = [0u8; 8];
        for j in 0..8usize {
            last[j] = (v >> (56 - 8 * j)) as u8;
        }
        unsafe { core::ptr::copy_nonoverlapping(last.as_ptr(), out.add(8 * i), out_size & 7) };
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(desc: &'static LtcDescriptor, msg: &[u8]) -> Vec<u8> {
        let mut st = HashState::zeroed();
        assert_eq!((desc.init)(&mut st), CRYPT_OK);
        assert_eq!((desc.process)(&mut st, msg.as_ptr(), msg.len()), CRYPT_OK);
        let mut out = vec![0u8; desc.hashsize];
        assert_eq!((desc.done)(&mut st, out.as_mut_ptr()), CRYPT_OK);
        out
    }
    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn sha256_abc_kat() {
        assert_eq!(
            hex(&digest(sha256_portable_desc(), b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
    #[test]
    fn sha1_abc_kat() {
        assert_eq!(hex(&digest(sha1_portable_desc(), b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
    }
    #[test]
    fn sha512_abc_kat() {
        assert_eq!(
            hex(&digest(sha512_portable_desc(), b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a21\
             92992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }
    #[test]
    fn sha512_fast_abc_kat_and_arm_one_shot() {
        sha512_fast_select(true, true);
        let mut out = [0u8; 64];
        assert_eq!(sha512_fast(b"abc".as_ptr(), 3, out.as_mut_ptr(), 64, SHA512_VARIANT), 0);
        assert_eq!(
            hex(&out),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a21\
             92992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        let mut o2 = [0u8; 20];
        sha1_arm(b"abc".as_ptr(), 3, o2.as_mut_ptr());
        assert_eq!(hex(&o2), "a9993e364706816aba3e25717850c26c9cd0d89d");
        let mut o3 = [0u8; 32];
        sha256_arm(b"abc".as_ptr(), 3, o3.as_mut_ptr(), false);
        assert_eq!(
            hex(&o3),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
