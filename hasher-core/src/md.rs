//! Port of libtomcrypt MD2/MD4/MD5 portable descriptors + RHash md4/md5/rmd160
//! one-shots, rhash prefix/HMAC-MD5 prepared states (legacy_rhash.c).
//! MD2 mirrors `md2.c` (PI substitution, 48-byte X, 18 passes); MD4/MD5 mirror
//! `md4.c`/`md5.c` (little-endian words, LE64 bit-length padding).
use crate::dispatch::{HashState, LtcDescriptor};
use crate::params::{CRYPT_INVALID_ARG, CRYPT_OK, CRYPT_OVERFLOW};
use crate::ripemd::Rmd160State;

/// `HASHER_RHASH_HMAC_MD5_MAGIC`
pub const RHASH_HMAC_MD5_MAGIC: u64 = 0x3544_4d48_4d48_5352;
/// `HASHER_RHASH_PREFIX_MAGIC`
pub const RHASH_PREFIX_MAGIC: u64 = 0x5849_4645_5250_4852;

// ---- typed states (libtomcrypt `hash_state` members) ----

/// `struct md2_state { unsigned char X[48]; unsigned char chksum[16]; unsigned char buf[16]; ulong32 curlen; }`
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct Md2State {
    pub x: [u8; 48],
    pub chksum: [u8; 16],
    pub buf: [u8; 16],
    pub curlen: u32,
}

/// `struct md4_state` / `struct md5_state` (LE words, LE64 bit length, LE32 words).
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct Md5State {
    pub length: u64,
    pub state: [u32; 4],
    pub curlen: u32,
    pub buf: [u8; 64],
}
/// `md5_ctx` as embedded by `rhash_prefix_prepared`/`rhash_hmac_md5_prepared`.
pub type RhashMd5Ctx = Md5State;
/// `md4_ctx` (same shape as `md5_ctx`).
pub type RhashMd4Ctx = Md5State;

/// `rhash_prefix_prepared` (C union → co-located fields, same as `DirectPrefixState`).
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct RhashPrefixPrepared {
    pub magic: u64,
    pub ripemd160: i32,
    pub md5: RhashMd5Ctx,
    pub rmd: Rmd160State,
}

/// `rhash_hmac_md5_prepared`
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct RhashHmacMd5Prepared {
    pub magic: u64,
    pub inner: RhashMd5Ctx,
    pub outer: RhashMd5Ctx,
}

// ---- MD2 ----

/// `md2_pi` (RFC 1319) — verbatim decimal values.
const PI: [u8; 256] = [
    41, 46, 67, 201, 162, 216, 124, 1, 61, 54, 84, 161, 236, 240, 6, 19, 98, 167, 5, 243, 192, 199, 115,
    140, 152, 147, 43, 217, 188, 76, 130, 202, 30, 155, 87, 60, 253, 212, 224, 22, 103, 66, 111, 24, 138,
    23, 229, 18, 190, 78, 196, 214, 218, 158, 222, 73, 160, 251, 245, 142, 187, 47, 238, 122, 169, 104,
    121, 145, 21, 178, 7, 63, 148, 194, 16, 137, 11, 34, 95, 33, 128, 127, 93, 154, 90, 144, 50, 39, 53,
    62, 204, 231, 191, 247, 151, 3, 255, 25, 48, 179, 72, 165, 181, 209, 215, 94, 146, 42, 172, 86, 170,
    198, 79, 184, 56, 210, 150, 164, 125, 182, 118, 252, 107, 226, 156, 116, 4, 241, 69, 157, 112, 89,
    100, 113, 135, 32, 134, 91, 207, 101, 230, 45, 168, 2, 27, 96, 37, 173, 174, 176, 185, 246, 28, 70,
    97, 105, 52, 64, 126, 15, 85, 71, 163, 35, 221, 81, 175, 58, 195, 92, 249, 206, 186, 197, 234, 38,
    44, 83, 13, 110, 133, 40, 132, 9, 211, 223, 205, 244, 65, 129, 77, 82, 106, 220, 55, 200, 108, 193,
    171, 250, 36, 225, 123, 8, 12, 189, 177, 74, 120, 136, 149, 139, 227, 99, 232, 109, 233, 203, 213,
    254, 59, 0, 29, 57, 242, 239, 183, 14, 102, 88, 208, 228, 166, 119, 114, 248, 235, 117, 75, 10, 49,
    68, 80, 180, 143, 237, 31, 26, 219, 153, 141, 51, 159, 17, 131, 20,
];

/// `s_md2_compress` — 18 passes × 48 bytes; serial chain t = X[k] ^= PI[t].
/// aarch64: NEON block init + tight loop keeping t in an x register so the
/// PI load uses it directly (no `and #0xff` on the critical path, no spills).
#[cfg(target_arch = "aarch64")]
fn md2_compress(x: &mut [u8; 48], block: &[u8; 16]) {
    use core::arch::asm;
    unsafe {
        asm!(
            "ldr q0, [{block}]",
            "ldr q1, [{x}]",
            "str q0, [{x}, #16]",
            "eor v1.16b, v1.16b, v0.16b",
            "str q1, [{x}, #32]",
            "mov w10, #0",
            "mov w11, #0",
            "2:",
            "mov w12, #0",
            "3:",
            "ldrb w13, [{x}, x12]",
            "ldrb w14, [{pi}, x11]",
            "eor w11, w13, w14",
            "strb w11, [{x}, x12]",
            "add x12, x12, #1",
            "cmp x12, #48",
            "b.ne 3b",
            "add w11, w11, w10",
            "and w11, w11, #0xff",
            "add w10, w10, #1",
            "cmp w10, #18",
            "b.ne 2b",
            x = in(reg) x.as_mut_ptr(),
            block = in(reg) block.as_ptr(),
            pi = in(reg) PI.as_ptr(),
            out("w10") _, out("w11") _, out("w12") _, out("w13") _, out("w14") _,
            out("v0") _, out("v1") _,
            options(nostack),
        );
    }
}

/// `s_md2_compress` (portable unrolled fallback)
#[cfg(not(target_arch = "aarch64"))]
fn md2_compress(x: &mut [u8; 48], block: &[u8; 16]) {
    for j in 0..16 {
        x[16 + j] = block[j];
        x[32 + j] = x[j] ^ block[j];
    }
    macro_rules! step {
        ($k:expr, $t:ident) => {{
            x[$k] ^= PI[usize::from($t)];
            $t = x[$k];
        }};
    }
    let mut t: u8 = 0;
    for j in 0..18u8 {
        step!(0, t); step!(1, t); step!(2, t); step!(3, t);
        step!(4, t); step!(5, t); step!(6, t); step!(7, t);
        step!(8, t); step!(9, t); step!(10, t); step!(11, t);
        step!(12, t); step!(13, t); step!(14, t); step!(15, t);
        step!(16, t); step!(17, t); step!(18, t); step!(19, t);
        step!(20, t); step!(21, t); step!(22, t); step!(23, t);
        step!(24, t); step!(25, t); step!(26, t); step!(27, t);
        step!(28, t); step!(29, t); step!(30, t); step!(31, t);
        step!(32, t); step!(33, t); step!(34, t); step!(35, t);
        step!(36, t); step!(37, t); step!(38, t); step!(39, t);
        step!(40, t); step!(41, t); step!(42, t); step!(43, t);
        step!(44, t); step!(45, t); step!(46, t); step!(47, t);
        t = t.wrapping_add(j as u8);
    }
}

/// `s_md2_update_chksum`
fn md2_update_chksum(chksum: &mut [u8; 16], buf: &[u8; 16]) {
    let mut l = chksum[15];
    for j in 0..16 {
        l = chksum[j] ^ PI[usize::from(buf[j] ^ l)];
        chksum[j] = l;
    }
}

fn md2_init_desc(md: &mut HashState) -> i32 {
    let st = md.as_typed::<Md2State>();
    st.x = [0; 48];
    st.chksum = [0; 16];
    st.buf = [0; 16];
    st.curlen = 0;
    CRYPT_OK
}

fn md2_process_desc(md: &mut HashState, in_: *const u8, inlen: usize) -> i32 {
    if in_.is_null() {
        return CRYPT_INVALID_ARG;
    }
    let st = md.as_typed::<Md2State>();
    if (st.curlen as usize) > 16 {
        return CRYPT_INVALID_ARG;
    }
    let mut in_ = in_;
    let mut inlen = inlen;
    while inlen > 0 {
        let n = inlen.min(16 - st.curlen as usize);
        unsafe { core::ptr::copy_nonoverlapping(in_, st.buf.as_mut_ptr().add(st.curlen as usize), n) };
        st.curlen += n as u32;
        in_ = unsafe { in_.add(n) };
        inlen -= n;
        if st.curlen == 16 {
            md2_compress(&mut st.x, &st.buf);
            md2_update_chksum(&mut st.chksum, &st.buf);
            st.curlen = 0;
        }
    }
    CRYPT_OK
}

fn md2_done_desc(md: &mut HashState, out: *mut u8) -> i32 {
    let st = md.as_typed::<Md2State>();
    if (st.curlen as usize) >= 16 {
        return CRYPT_INVALID_ARG;
    }
    let k = (16 - st.curlen) as u8;
    for i in (st.curlen as usize)..16 {
        st.buf[i] = k;
    }
    md2_compress(&mut st.x, &st.buf);
    md2_update_chksum(&mut st.chksum, &st.buf);
    st.buf = st.chksum;
    md2_compress(&mut st.x, &st.buf);
    unsafe { core::ptr::copy_nonoverlapping(st.x.as_ptr(), out, 16) };
    CRYPT_OK
}

// ---- MD4 / MD5 (shared LE streaming core) ----

const MD_IV: [u32; 4] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];

fn le32(block: &[u8; 64], i: usize) -> u32 {
    (block[i] as u32) | ((block[i + 1] as u32) << 8) | ((block[i + 2] as u32) << 16) | ((block[i + 3] as u32) << 24)
}

/// LE32 block → 16 words. `read_unaligned` lets the compiler emit the wide
/// loads directly from any input pointer (no per-block copy into an aligned
/// buffer); portable targets do per-word LE loads.
#[inline(always)]
fn load_block_le32(block: &[u8; 64]) -> [u32; 16] {
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { core::ptr::read_unaligned(block.as_ptr() as *const [u32; 16]) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        core::array::from_fn(|i| le32(block, 4 * i))
    }
}

// ---- fully unrolled scalar MD4/MD5 core (rhash-style macros) ----
//
// Each step folds the message word and round constant off the critical path
// (`xk = x[k] + K`, `ax = a + xk`) and picks the Boolean-function form whose
// dependence on the just-computed state word is shortest:
//   F(b,c,d) = d ^ (b & (c ^ d))        -> 2 ops after b
//   G(b,c,d) = (b & d) | (c & !d)       -> 2 ops after b (c & !d precomputed)
//   H(b,c,d) = b ^ (c ^ d)              -> 1 op  after b
//   I(b,c,d) = c ^ (b | !d)             -> 2 ops after b

macro_rules! md4_round1 {
    ($x:ident, $a:ident, $b:ident, $c:ident, $d:ident, $k:expr, $s:expr) => {{
        // Off-chain part (x[k] + f) is independent of a: keep only
        // add a -> rotate on the serial dependency chain.
        let f = $d ^ ($b & ($c ^ $d));
        let t = $x[$k].wrapping_add(f);
        $a = $a.wrapping_add(t).rotate_left($s);
    }};
}
macro_rules! md4_round2 {
    ($x:ident, $a:ident, $b:ident, $c:ident, $d:ident, $k:expr, $s:expr) => {{
        // majority(b,c,d) = (b & (c | d)) | (c & d): c|d and c&d precomputed.
        let cor = $c | $d;
        let cd = $c & $d;
        let f = ($b & cor) | cd;
        let t = $x[$k].wrapping_add(0x5a82_7999).wrapping_add(f);
        $a = $a.wrapping_add(t).rotate_left($s);
    }};
}
macro_rules! md4_round3 {
    ($x:ident, $a:ident, $b:ident, $c:ident, $d:ident, $k:expr, $s:expr) => {{
        let f = $b ^ ($c ^ $d);
        let t = $x[$k].wrapping_add(0x6ed9_eba1).wrapping_add(f);
        $a = $a.wrapping_add(t).rotate_left($s);
    }};
}

/// `md4_compress` — 48 unrolled scalar steps, sequence verbatim from `md4.c`.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
fn md4_compress(state: &mut [u32; 4], block: &[u8; 64]) {
    let x: [u32; 16] = load_block_le32(block);
    let (mut a, mut b, mut c, mut d) = (state[0], state[1], state[2], state[3]);

    md4_round1!(x, a, b, c, d, 0, 3);
    md4_round1!(x, d, a, b, c, 1, 7);
    md4_round1!(x, c, d, a, b, 2, 11);
    md4_round1!(x, b, c, d, a, 3, 19);
    md4_round1!(x, a, b, c, d, 4, 3);
    md4_round1!(x, d, a, b, c, 5, 7);
    md4_round1!(x, c, d, a, b, 6, 11);
    md4_round1!(x, b, c, d, a, 7, 19);
    md4_round1!(x, a, b, c, d, 8, 3);
    md4_round1!(x, d, a, b, c, 9, 7);
    md4_round1!(x, c, d, a, b, 10, 11);
    md4_round1!(x, b, c, d, a, 11, 19);
    md4_round1!(x, a, b, c, d, 12, 3);
    md4_round1!(x, d, a, b, c, 13, 7);
    md4_round1!(x, c, d, a, b, 14, 11);
    md4_round1!(x, b, c, d, a, 15, 19);

    md4_round2!(x, a, b, c, d, 0, 3);
    md4_round2!(x, d, a, b, c, 4, 5);
    md4_round2!(x, c, d, a, b, 8, 9);
    md4_round2!(x, b, c, d, a, 12, 13);
    md4_round2!(x, a, b, c, d, 1, 3);
    md4_round2!(x, d, a, b, c, 5, 5);
    md4_round2!(x, c, d, a, b, 9, 9);
    md4_round2!(x, b, c, d, a, 13, 13);
    md4_round2!(x, a, b, c, d, 2, 3);
    md4_round2!(x, d, a, b, c, 6, 5);
    md4_round2!(x, c, d, a, b, 10, 9);
    md4_round2!(x, b, c, d, a, 14, 13);
    md4_round2!(x, a, b, c, d, 3, 3);
    md4_round2!(x, d, a, b, c, 7, 5);
    md4_round2!(x, c, d, a, b, 11, 9);
    md4_round2!(x, b, c, d, a, 15, 13);

    md4_round3!(x, a, b, c, d, 0, 3);
    md4_round3!(x, d, a, b, c, 8, 9);
    md4_round3!(x, c, d, a, b, 4, 11);
    md4_round3!(x, b, c, d, a, 12, 15);
    md4_round3!(x, a, b, c, d, 2, 3);
    md4_round3!(x, d, a, b, c, 10, 9);
    md4_round3!(x, c, d, a, b, 6, 11);
    md4_round3!(x, b, c, d, a, 14, 15);
    md4_round3!(x, a, b, c, d, 1, 3);
    md4_round3!(x, d, a, b, c, 9, 9);
    md4_round3!(x, c, d, a, b, 5, 11);
    md4_round3!(x, b, c, d, a, 13, 15);
    md4_round3!(x, a, b, c, d, 3, 3);
    md4_round3!(x, d, a, b, c, 11, 9);
    md4_round3!(x, c, d, a, b, 7, 11);
    md4_round3!(x, b, c, d, a, 15, 15);

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
}

/// Portable scalar `md4_compress` fallback (`cfg(not(target_arch = "aarch64"))`).
#[cfg(not(target_arch = "aarch64"))]
fn md4_compress(state: &mut [u32; 4], block: &[u8; 64]) {
    let x: [u32; 16] = load_block_le32(block);
    let (mut a, mut b, mut c, mut d) = (state[0], state[1], state[2], state[3]);
    for j in 0..16usize {
        let f = (b & c) | (!b & d);
        a = a.wrapping_add(f).wrapping_add(x[j]).rotate_left([3u32, 7, 11, 19][j % 4]);
        let (na, nb, nc, nd) = (d, a, b, c);
        a = na;
        b = nb;
        c = nc;
        d = nd;
    }
    for j in 0..16usize {
        let k = [0usize, 4, 8, 12][j % 4] + j / 4;
        let f = (b & c) | (b & d) | (c & d);
        a = a.wrapping_add(f).wrapping_add(x[k]).wrapping_add(0x5a82_7999).rotate_left([3u32, 5, 9, 13][j % 4]);
        let (na, nb, nc, nd) = (d, a, b, c);
        a = na;
        b = nb;
        c = nc;
        d = nd;
    }
    for j in 0..16usize {
        let k = [0usize, 8, 4, 12][j % 4] + [0usize, 2, 1, 3][j / 4];
        let f = b ^ c ^ d;
        a = a.wrapping_add(f).wrapping_add(x[k]).wrapping_add(0x6ed9_eba1).rotate_left([3u32, 9, 11, 15][j % 4]);
        let (na, nb, nc, nd) = (d, a, b, c);
        a = na;
        b = nb;
        c = nc;
        d = nd;
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
}

#[cfg(not(target_arch = "aarch64"))]
const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

/// `md5_compress` (portable pair-scalar fallback)
#[cfg(not(target_arch = "aarch64"))]
fn md5_compress(state: &mut [u32; 4], block: &[u8; 64]) {
    let x: [u32; 16] = load_block_le32(block);
    let (mut a, mut b, mut c, mut d) = (state[0], state[1], state[2], state[3]);
    for j in 0..64usize {
        let g = j / 16;
        let i = j % 16;
        let k = match g {
            0 => i,
            1 => [1usize, 6, 11, 0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12][i],
            2 => [5usize, 8, 11, 14, 1, 4, 7, 10, 13, 0, 3, 6, 9, 12, 15, 2][i],
            _ => [0usize, 7, 14, 5, 12, 3, 10, 1, 8, 15, 6, 13, 4, 11, 2, 9][i],
        };
        let s = [[7u32, 12, 17, 22], [5, 9, 14, 20], [4, 11, 16, 23], [6, 10, 15, 21]][g][i % 4];
        let f = match g {
            0 => (b & c) | (!b & d),
            1 => (b & d) | (c & !d),
            2 => b ^ c ^ d,
            _ => c ^ (b | !d),
        };
        let t = a.wrapping_add(f).wrapping_add(x[k]).wrapping_add(MD5_K[j]).rotate_left(s);
        let t = t.wrapping_add(b);
        a = d;
        d = c;
        c = b;
        b = t;
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
}

macro_rules! md5_round1 {
    ($x:ident, $a:ident, $b:ident, $c:ident, $d:ident, $k:expr, $s:expr, $ac:expr) => {{
        // x + ac + f depends only on old b,c,d; the serial chain is
        // a -> add -> rotate -> add b (3 cycles instead of 5).
        let f = $d ^ ($b & ($c ^ $d));
        let t = $x[$k].wrapping_add($ac).wrapping_add(f);
        $a = $a.wrapping_add(t).rotate_left($s).wrapping_add($b);
    }};
}
macro_rules! md5_round2 {
    ($x:ident, $a:ident, $b:ident, $c:ident, $d:ident, $k:expr, $s:expr, $ac:expr) => {{
        let cd = $c & !$d;
        let f = ($b & $d) | cd;
        let t = $x[$k].wrapping_add($ac).wrapping_add(f);
        $a = $a.wrapping_add(t).rotate_left($s).wrapping_add($b);
    }};
}
macro_rules! md5_round3 {
    ($x:ident, $a:ident, $b:ident, $c:ident, $d:ident, $k:expr, $s:expr, $ac:expr) => {{
        let f = $b ^ ($c ^ $d);
        let t = $x[$k].wrapping_add($ac).wrapping_add(f);
        $a = $a.wrapping_add(t).rotate_left($s).wrapping_add($b);
    }};
}
macro_rules! md5_round4 {
    ($x:ident, $a:ident, $b:ident, $c:ident, $d:ident, $k:expr, $s:expr, $ac:expr) => {{
        let nd = !$d;
        let f = $c ^ ($b | nd);
        let t = $x[$k].wrapping_add($ac).wrapping_add(f);
        $a = $a.wrapping_add(t).rotate_left($s).wrapping_add($b);
    }};
}

/// `md5_compress` — 64 unrolled scalar steps, sequence verbatim from `md5.c`.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
fn md5_compress(state: &mut [u32; 4], block: &[u8; 64]) {
    let x: [u32; 16] = load_block_le32(block);
    let (mut a, mut b, mut c, mut d) = (state[0], state[1], state[2], state[3]);

    md5_round1!(x, a, b, c, d, 0, 7, 0xd76a_a478);
    md5_round1!(x, d, a, b, c, 1, 12, 0xe8c7_b756);
    md5_round1!(x, c, d, a, b, 2, 17, 0x2420_70db);
    md5_round1!(x, b, c, d, a, 3, 22, 0xc1bd_ceee);
    md5_round1!(x, a, b, c, d, 4, 7, 0xf57c_0faf);
    md5_round1!(x, d, a, b, c, 5, 12, 0x4787_c62a);
    md5_round1!(x, c, d, a, b, 6, 17, 0xa830_4613);
    md5_round1!(x, b, c, d, a, 7, 22, 0xfd46_9501);
    md5_round1!(x, a, b, c, d, 8, 7, 0x6980_98d8);
    md5_round1!(x, d, a, b, c, 9, 12, 0x8b44_f7af);
    md5_round1!(x, c, d, a, b, 10, 17, 0xffff_5bb1);
    md5_round1!(x, b, c, d, a, 11, 22, 0x895c_d7be);
    md5_round1!(x, a, b, c, d, 12, 7, 0x6b90_1122);
    md5_round1!(x, d, a, b, c, 13, 12, 0xfd98_7193);
    md5_round1!(x, c, d, a, b, 14, 17, 0xa679_438e);
    md5_round1!(x, b, c, d, a, 15, 22, 0x49b4_0821);

    md5_round2!(x, a, b, c, d, 1, 5, 0xf61e_2562);
    md5_round2!(x, d, a, b, c, 6, 9, 0xc040_b340);
    md5_round2!(x, c, d, a, b, 11, 14, 0x265e_5a51);
    md5_round2!(x, b, c, d, a, 0, 20, 0xe9b6_c7aa);
    md5_round2!(x, a, b, c, d, 5, 5, 0xd62f_105d);
    md5_round2!(x, d, a, b, c, 10, 9, 0x0244_1453);
    md5_round2!(x, c, d, a, b, 15, 14, 0xd8a1_e681);
    md5_round2!(x, b, c, d, a, 4, 20, 0xe7d3_fbc8);
    md5_round2!(x, a, b, c, d, 9, 5, 0x21e1_cde6);
    md5_round2!(x, d, a, b, c, 14, 9, 0xc337_07d6);
    md5_round2!(x, c, d, a, b, 3, 14, 0xf4d5_0d87);
    md5_round2!(x, b, c, d, a, 8, 20, 0x455a_14ed);
    md5_round2!(x, a, b, c, d, 13, 5, 0xa9e3_e905);
    md5_round2!(x, d, a, b, c, 2, 9, 0xfcef_a3f8);
    md5_round2!(x, c, d, a, b, 7, 14, 0x676f_02d9);
    md5_round2!(x, b, c, d, a, 12, 20, 0x8d2a_4c8a);

    md5_round3!(x, a, b, c, d, 5, 4, 0xfffa_3942);
    md5_round3!(x, d, a, b, c, 8, 11, 0x8771_f681);
    md5_round3!(x, c, d, a, b, 11, 16, 0x6d9d_6122);
    md5_round3!(x, b, c, d, a, 14, 23, 0xfde5_380c);
    md5_round3!(x, a, b, c, d, 1, 4, 0xa4be_ea44);
    md5_round3!(x, d, a, b, c, 4, 11, 0x4bde_cfa9);
    md5_round3!(x, c, d, a, b, 7, 16, 0xf6bb_4b60);
    md5_round3!(x, b, c, d, a, 10, 23, 0xbebf_bc70);
    md5_round3!(x, a, b, c, d, 13, 4, 0x289b_7ec6);
    md5_round3!(x, d, a, b, c, 0, 11, 0xeaa1_27fa);
    md5_round3!(x, c, d, a, b, 3, 16, 0xd4ef_3085);
    md5_round3!(x, b, c, d, a, 6, 23, 0x0488_1d05);
    md5_round3!(x, a, b, c, d, 9, 4, 0xd9d4_d039);
    md5_round3!(x, d, a, b, c, 12, 11, 0xe6db_99e5);
    md5_round3!(x, c, d, a, b, 15, 16, 0x1fa2_7cf8);
    md5_round3!(x, b, c, d, a, 2, 23, 0xc4ac_5665);

    md5_round4!(x, a, b, c, d, 0, 6, 0xf429_2244);
    md5_round4!(x, d, a, b, c, 7, 10, 0x432a_ff97);
    md5_round4!(x, c, d, a, b, 14, 15, 0xab94_23a7);
    md5_round4!(x, b, c, d, a, 5, 21, 0xfc93_a039);
    md5_round4!(x, a, b, c, d, 12, 6, 0x655b_59c3);
    md5_round4!(x, d, a, b, c, 3, 10, 0x8f0c_cc92);
    md5_round4!(x, c, d, a, b, 10, 15, 0xffef_f47d);
    md5_round4!(x, b, c, d, a, 1, 21, 0x8584_5dd1);
    md5_round4!(x, a, b, c, d, 8, 6, 0x6fa8_7e4f);
    md5_round4!(x, d, a, b, c, 15, 10, 0xfe2c_e6e0);
    md5_round4!(x, c, d, a, b, 6, 15, 0xa301_4314);
    md5_round4!(x, b, c, d, a, 13, 21, 0x4e08_11a1);
    md5_round4!(x, a, b, c, d, 4, 6, 0xf753_7e82);
    md5_round4!(x, d, a, b, c, 11, 10, 0xbd3a_f235);
    md5_round4!(x, c, d, a, b, 2, 15, 0x2ad7_d2bb);
    md5_round4!(x, b, c, d, a, 9, 21, 0xeb86_d391);

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
}

/// Shared MD4/MD5 finalization (C rhash `*_final`): word-wise padding, one or
/// two final blocks, LE32 digest store.
#[inline(always)]
fn md_finalize<const IS_MD4: bool>(st: &mut Md5State, out: *mut u8) -> i32 {
    if (st.curlen as usize) >= 64 {
        return CRYPT_INVALID_ARG;
    }
    let len_bits = st.length.wrapping_add((st.curlen as u64) * 8);
    let cur = st.curlen as usize;
    let compress = |st: &mut Md5State| {
        if IS_MD4 {
            md4_compress(&mut st.state, &st.buf);
        } else {
            md5_compress(&mut st.state, &st.buf);
        }
    };
    #[cfg(target_endian = "little")]
    {
        let words = st.buf.as_mut_ptr() as *mut u32;
        let word_idx = cur >> 2;
        let shift = ((cur & 3) * 8) as u32;
        let old = unsafe { core::ptr::read_unaligned(words.add(word_idx)) };
        let val = (old & !(0xffff_ffffu32 << shift)) ^ (0x80u32 << shift);
        unsafe { core::ptr::write_unaligned(words.add(word_idx), val) };
        let mut index = word_idx + 1;
        if index > 14 {
            while index < 16 {
                unsafe { core::ptr::write_unaligned(words.add(index), 0) };
                index += 1;
            }
            compress(st);
            index = 0;
        }
        while index < 14 {
            unsafe { core::ptr::write_unaligned(words.add(index), 0) };
            index += 1;
        }
        unsafe {
            core::ptr::write_unaligned(words.add(14), len_bits as u32);
            core::ptr::write_unaligned(words.add(15), (len_bits >> 32) as u32);
        }
        compress(st);
    }
    #[cfg(not(target_endian = "little"))]
    {
        let mut index = cur;
        st.buf[index] = 0x80;
        index += 1;
        if index > 56 {
            while index < 64 {
                st.buf[index] = 0;
                index += 1;
            }
            compress(st);
            index = 0;
        }
        while index < 56 {
            st.buf[index] = 0;
            index += 1;
        }
        st.buf[56..64].copy_from_slice(&len_bits.to_le_bytes());
        compress(st);
    }
    st.length = len_bits;
    st.curlen = 56;
    unsafe {
        for i in 0..4usize {
            core::ptr::write_unaligned(out.add(4 * i) as *mut u32, st.state[i].to_le());
        }
    }
    CRYPT_OK
}

/// `HASH_PROCESS`-style streaming shared by md4/md5 (`md5_*` descriptor fns).
fn md5_process_desc(md: &mut HashState, in_: *const u8, inlen: usize) -> i32 {
    if in_.is_null() {
        return CRYPT_INVALID_ARG;
    }
    let st = md.as_typed::<Md5State>();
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
            while inlen >= 64 {
                let blk = unsafe { &*(in_ as *const [u8; 64]) };
                md5_compress(&mut st.state, blk);
                st.length += 64 * 8;
                in_ = unsafe { in_.add(64) };
                inlen -= 64;
            }
        } else {
            let n = inlen.min(64 - st.curlen as usize);
            unsafe { core::ptr::copy_nonoverlapping(in_, st.buf.as_mut_ptr().add(st.curlen as usize), n) };
            st.curlen += n as u32;
            in_ = unsafe { in_.add(n) };
            inlen -= n;
            if st.curlen == 64 {
                md5_compress(&mut st.state, &st.buf);
                st.length += 8 * 64;
                st.curlen = 0;
            }
        }
    }
    CRYPT_OK
}

fn md5_done_desc(md: &mut HashState, out: *mut u8) -> i32 {
    let st = md.as_typed::<Md5State>();
    md_finalize::<false>(st, out)
}

fn md4_process_desc(md: &mut HashState, in_: *const u8, inlen: usize) -> i32 {
    if in_.is_null() {
        return CRYPT_INVALID_ARG;
    }
    let st = md.as_typed::<Md5State>();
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
            while inlen >= 64 {
                let blk = unsafe { &*(in_ as *const [u8; 64]) };
                md4_compress(&mut st.state, blk);
                st.length += 64 * 8;
                in_ = unsafe { in_.add(64) };
                inlen -= 64;
            }
        } else {
            let n = inlen.min(64 - st.curlen as usize);
            unsafe { core::ptr::copy_nonoverlapping(in_, st.buf.as_mut_ptr().add(st.curlen as usize), n) };
            st.curlen += n as u32;
            in_ = unsafe { in_.add(n) };
            inlen -= n;
            if st.curlen == 64 {
                md4_compress(&mut st.state, &st.buf);
                st.length += 8 * 64;
                st.curlen = 0;
            }
        }
    }
    CRYPT_OK
}

fn md4_done_desc(md: &mut HashState, out: *mut u8) -> i32 {
    let st = md.as_typed::<Md5State>();
    md_finalize::<true>(st, out)
}

fn md4_init_desc(md: &mut HashState) -> i32 {
    let st = md.as_typed::<Md5State>();
    st.length = 0;
    st.state = MD_IV;
    st.curlen = 0;
    CRYPT_OK
}
fn md5_init_desc(md: &mut HashState) -> i32 {
    let st = md.as_typed::<Md5State>();
    st.length = 0;
    st.state = MD_IV;
    st.curlen = 0;
    CRYPT_OK
}

static MD2_DESC: LtcDescriptor =
    LtcDescriptor { hashsize: 16, blocksize: 16, init: md2_init_desc, process: md2_process_desc, done: md2_done_desc };
static MD4_DESC: LtcDescriptor =
    LtcDescriptor { hashsize: 16, blocksize: 64, init: md4_init_desc, process: md4_process_desc, done: md4_done_desc };
static MD5_DESC: LtcDescriptor =
    LtcDescriptor { hashsize: 16, blocksize: 64, init: md5_init_desc, process: md5_process_desc, done: md5_done_desc };

pub fn md2_desc() -> &'static LtcDescriptor {
    &MD2_DESC
}
pub fn md4_desc() -> &'static LtcDescriptor {
    &MD4_DESC
}
pub fn md5_desc() -> &'static LtcDescriptor {
    &MD5_DESC
}

fn md4_update(ctx: &mut Md5State, data: *const u8, size: usize) {
    md4_process_desc_raw(ctx, data, size);
}
/// `rhash_md4_final`
fn md4_final(ctx: &mut Md5State, out: *mut u8) {
    md4_done_desc_raw(ctx, out);
}
fn md4_process_desc_raw(st: &mut Md5State, in_: *const u8, inlen: usize) -> i32 {
    if st.curlen as usize > 64 {
        return CRYPT_INVALID_ARG;
    }
    let mut in_ = in_;
    let mut inlen = inlen;
    while inlen > 0 {
        if st.curlen == 0 && inlen >= 64 {
            while inlen >= 64 {
                let blk = unsafe { &*(in_ as *const [u8; 64]) };
                md4_compress(&mut st.state, blk);
                st.length += 64 * 8;
                in_ = unsafe { in_.add(64) };
                inlen -= 64;
            }
        } else {
            let n = inlen.min(64 - st.curlen as usize);
            unsafe { core::ptr::copy_nonoverlapping(in_, st.buf.as_mut_ptr().add(st.curlen as usize), n) };
            st.curlen += n as u32;
            in_ = unsafe { in_.add(n) };
            inlen -= n;
            if st.curlen == 64 {
                md4_compress(&mut st.state, &st.buf);
                st.length += 8 * 64;
                st.curlen = 0;
            }
        }
    }
    CRYPT_OK
}
fn md4_done_desc_raw(st: &mut Md5State, out: *mut u8) -> i32 {
    md_finalize::<true>(st, out)
}

// ---- RHash legacy ctx streaming (legacy_rhash.c → md5.h/ripemd-160.h) ----

/// One-shot MD4/MD5 (C `hasher_rhash_md4/md5` = init+update+final). Full blocks
/// go straight from the input pointer; the final block is built as LE words.
#[inline(always)]
fn md_one_shot<const IS_MD4: bool>(input: *const u8, n: usize, out: *mut u8) {
    #[cfg(not(target_endian = "little"))]
    {
        let mut st = Md5State { length: 0, state: MD_IV, curlen: 0, buf: [0; 64] };
        if IS_MD4 {
            md4_update(&mut st, input, n);
            md4_final(&mut st, out);
        } else {
            md5_update(&mut st, input, n);
            md5_final(&mut st, out);
        }
        return;
    }
    #[cfg(target_endian = "little")]
    {
        let mut state = MD_IV;
        let full = n & !63usize;
        let left = n - full;
        let mut p = input;
        let mut blocks = full >> 6;
        while blocks > 0 {
            let blk = unsafe { &*(p as *const [u8; 64]) };
            if IS_MD4 {
                md4_compress(&mut state, blk);
            } else {
                md5_compress(&mut state, blk);
            }
            p = unsafe { p.add(64) };
            blocks -= 1;
        }
        let len_bits = (n as u64) * 8;
        let mut words = [0u32; 16];
        if left != 0 {
            unsafe {
                core::ptr::copy_nonoverlapping(input.add(full), words.as_mut_ptr() as *mut u8, left);
            }
        }
        let word_idx = left >> 2;
        let shift = ((left & 3) * 8) as u32;
        words[word_idx] ^= 0x80u32 << shift;
        if word_idx + 1 > 14 {
            let blk = unsafe { &*(words.as_ptr() as *const [u8; 64]) };
            if IS_MD4 {
                md4_compress(&mut state, blk);
            } else {
                md5_compress(&mut state, blk);
            }
            words = [0u32; 16];
        }
        words[14] = len_bits as u32;
        words[15] = (len_bits >> 32) as u32;
        let blk = unsafe { &*(words.as_ptr() as *const [u8; 64]) };
        if IS_MD4 {
            md4_compress(&mut state, blk);
        } else {
            md5_compress(&mut state, blk);
        }
        unsafe {
            for i in 0..4usize {
                core::ptr::write_unaligned(out.add(4 * i) as *mut u32, state[i].to_le());
            }
        }
    }
}

pub fn rhash_md4(input: *const u8, n: usize, out: *mut u8) {
    md_one_shot::<true>(input, n, out);
}

pub fn rhash_md5(input: *const u8, n: usize, out: *mut u8) {
    md_one_shot::<false>(input, n, out);
}

/// Streaming MD5 over a segment list (avoids concatenation copy in KDF paths).
pub fn md5_segments(data: *const *const u8, size: *const usize, count: usize, out: *mut u8) -> i32 {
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
    let mut st = Md5State { length: 0, state: MD_IV, curlen: 0, buf: [0u8; 64] };
    for i in 0..count {
        let mut p = unsafe { *data.add(i) };
        let mut len = unsafe { *size.add(i) };
        if len == 0 {
            continue;
        }
        if st.curlen != 0 {
            let n = len.min(64 - st.curlen as usize);
            unsafe { core::ptr::copy_nonoverlapping(p, st.buf.as_mut_ptr().add(st.curlen as usize), n) };
            st.curlen += n as u32;
            p = unsafe { p.add(n) };
            len -= n;
            if st.curlen == 64 {
                md5_compress(&mut st.state, &st.buf);
                st.curlen = 0;
            }
        }
        if len >= 64 {
            let blocks = len >> 6;
            let mut q = p;
            for _ in 0..blocks {
                let blk = unsafe { &*(q as *const [u8; 64]) };
                md5_compress(&mut st.state, blk);
                q = unsafe { q.add(64) };
            }
            let done = blocks << 6;
            p = unsafe { p.add(done) };
            len -= done;
        }
        if len != 0 {
            unsafe { core::ptr::copy_nonoverlapping(p, st.buf.as_mut_ptr(), len) };
            st.curlen = len as u32;
        }
    }
    st.length = ((total - st.curlen as usize) as u64) * 8;
    md_finalize::<false>(&mut st, out);
    0
}

pub fn rhash_rmd160(input: *const u8, n: usize, out: *mut u8) {
    let mut st = Rmd160State { length: 0, state: crate::ripemd::RMD160_IV, curlen: 0, buf: [0; 64] };
    crate::ripemd::rmd160_update(&mut st, input, n);
    crate::ripemd::rmd160_final(&mut st, out);
}

/// `rhash_md5_init`
fn md5_update(ctx: &mut Md5State, data: *const u8, size: usize) {
    md5_process_desc_raw(ctx, data, size);
}
/// `rhash_md5_final`
fn md5_final(ctx: &mut Md5State, out: *mut u8) {
    md5_done_desc_raw(ctx, out);
}
fn md5_process_on(st: &mut Md5State, in_: *const u8, inlen: usize) {
    md5_process_desc_raw(st, in_, inlen);
}
fn md5_process_desc_raw(st: &mut Md5State, in_: *const u8, inlen: usize) -> i32 {
    // Same as md5_process_desc but on a direct ctx (rhash embeds the struct).
    if st.curlen as usize > 64 {
        return CRYPT_INVALID_ARG;
    }
    let mut in_ = in_;
    let mut inlen = inlen;
    while inlen > 0 {
        if st.curlen == 0 && inlen >= 64 {
            while inlen >= 64 {
                let blk = unsafe { &*(in_ as *const [u8; 64]) };
                md5_compress(&mut st.state, blk);
                st.length += 64 * 8;
                in_ = unsafe { in_.add(64) };
                inlen -= 64;
            }
        } else {
            let n = inlen.min(64 - st.curlen as usize);
            unsafe { core::ptr::copy_nonoverlapping(in_, st.buf.as_mut_ptr().add(st.curlen as usize), n) };
            st.curlen += n as u32;
            in_ = unsafe { in_.add(n) };
            inlen -= n;
            if st.curlen == 64 {
                md5_compress(&mut st.state, &st.buf);
                st.length += 8 * 64;
                st.curlen = 0;
            }
        }
    }
    CRYPT_OK
}
fn md5_done_on(st: &mut Md5State, out: *mut u8) -> i32 {
    md5_done_desc_raw(st, out)
}
fn md5_done_desc_raw(st: &mut Md5State, out: *mut u8) -> i32 {
    md_finalize::<false>(st, out)
}

/// `hasher_rhash_prefix_prepare`
pub fn rhash_prefix_prepare(
    storage: *mut u8,
    storage_size: usize,
    ripemd160: i32,
    prefix: *const u8,
    prefix_size: usize,
) -> i32 {
    if storage.is_null()
        || storage_size < core::mem::size_of::<RhashPrefixPrepared>()
        || (prefix.is_null() && prefix_size != 0)
    {
        return -1;
    }
    let p = unsafe { &mut *(storage as *mut RhashPrefixPrepared) };
    *p = RhashPrefixPrepared {
        magic: 0,
        ripemd160: 0,
        md5: Md5State { length: 0, state: MD_IV, curlen: 0, buf: [0; 64] },
        rmd: Rmd160State { length: 0, state: crate::ripemd::RMD160_IV, curlen: 0, buf: [0; 64] },
    };
    p.magic = RHASH_PREFIX_MAGIC;
    p.ripemd160 = (ripemd160 != 0) as i32;
    if p.ripemd160 != 0 {
        p.rmd.length = 0;
        p.rmd.state = crate::ripemd::RMD160_IV;
        p.rmd.curlen = 0;
        if prefix_size != 0 {
            crate::ripemd::rmd160_update(&mut p.rmd, prefix, prefix_size);
        }
    } else {
        p.md5.length = 0;
        p.md5.state = MD_IV;
        p.md5.curlen = 0;
        if prefix_size != 0 {
            md5_process_on(&mut p.md5, prefix, prefix_size);
        }
    }
    0
}

/// `hasher_rhash_prefix_compute`
pub fn rhash_prefix_compute(
    storage: *const u8,
    suffix: *const *const u8,
    size: *const usize,
    count: usize,
    output: *mut u8,
) -> i32 {
    let p = unsafe { &*(storage as *const RhashPrefixPrepared) };
    if p.magic != RHASH_PREFIX_MAGIC || output.is_null() {
        return -1;
    }
    if p.ripemd160 != 0 {
        let mut c = p.rmd;
        for i in 0..count {
            let s = unsafe { *size.add(i) };
            if s != 0 {
                crate::ripemd::rmd160_update(&mut c, unsafe { *suffix.add(i) }, s);
            }
        }
        crate::ripemd::rmd160_final(&mut c, output);
    } else {
        let mut c = p.md5;
        for i in 0..count {
            let s = unsafe { *size.add(i) };
            if s != 0 {
                md5_process_on(&mut c, unsafe { *suffix.add(i) }, s);
            }
        }
        md5_final(&mut c, output);
    }
    0
}

/// Fast path for PBKDF2-direct over MD5 (`pbkdf2-md5`): same chain, validation
/// and result as `kdf::pbkdf2_direct_derive_prepared` with the RHash MD5 prefix
/// state, specialized for the fixed 16-byte digest.  The padding block(s) for
/// `prefix || digest` depend only on the prefix tail and are built once; every
/// iteration rewrites the 16-byte digest slot and runs `md5_compress` directly.
pub fn pbkdf2_direct_md5(
    password: *const u8,
    password_size: usize,
    salt: *const u8,
    salt_size: usize,
    iterations: u64,
    output: *mut u8,
    output_size: usize,
) -> i32 {
    if iterations == 0
        || (password.is_null() && password_size != 0)
        || (salt.is_null() && salt_size != 0)
        || (output.is_null() && output_size != 0)
        || (output_size as u64) > 16u64 * (u32::MAX as u64)
    {
        return -1;
    }
    // `direct_prefix_prepare` (MD5 branch): state after absorbing `password`.
    let mut prefix = Md5State { length: 0, state: MD_IV, curlen: 0, buf: [0u8; 64] };
    if password_size != 0 {
        md5_process_on(&mut prefix, password, password_size);
    }
    let c = prefix.curlen as usize; // 0..=63 bytes buffered from the prefix
    // `md_finalize`'s bit length for `prefix || digest(16)`.
    let len_bits = prefix
        .length
        .wrapping_add((c as u64).wrapping_mul(8))
        .wrapping_add(16 * 8);

    // Scratch: block 1 at [0..64], block 2 at [64..128].  When `c >= 40` the
    // 0x80 pad byte no longer fits before the length field of block 1, so the
    // length moves to block 2 (which also holds the digest tail when c >= 48).
    let mut template = [0u8; 128];
    template[..c].copy_from_slice(&prefix.buf[..c]);
    template[c + 16] = 0x80;
    let len_off = if c <= 39 { 56 } else { 120 };
    template[len_off..len_off + 8].copy_from_slice(&len_bits.to_le_bytes());
    let two_blocks = c >= 40;

    let mut produced = 0usize;
    let mut block_index: u32 = 1;
    while produced < output_size {
        let remaining = output_size - produced;
        if remaining > 16 && block_index < u32::MAX {
            // Two independent output blocks (default output size 32 = 2 blocks):
            // run both PBKDF2 chains in lockstep.  The MD5 compressions are
            // independent, so the out-of-order core overlaps their 5-cycle
            // serial round chains instead of paying the latency twice.
            let mut scratch0 = template;
            let mut scratch1 = template;
            let mut u0 = [0u8; 16];
            let mut u1 = [0u8; 16];
            md5_pbkdf2_first(&prefix, salt, salt_size, block_index, u0.as_mut_ptr());
            md5_pbkdf2_first(&prefix, salt, salt_size, block_index + 1, u1.as_mut_ptr());
            let mut acc0 = words_from_le16(&u0);
            let mut acc1 = words_from_le16(&u1);
            let p0 = scratch0.as_mut_ptr();
            let p1 = scratch1.as_mut_ptr();
            let b0_ptr = scratch0.as_ptr().cast::<[u8; 64]>();
            let b1_ptr = scratch1.as_ptr().cast::<[u8; 64]>();
            let mut round: u64 = 1;
            if two_blocks {
                while round < iterations {
                    unsafe {
                        core::ptr::copy_nonoverlapping(u0.as_ptr(), p0.add(c), 16);
                        core::ptr::copy_nonoverlapping(u1.as_ptr(), p1.add(c), 16);
                    }
                    let mut st0 = prefix.state;
                    let mut st1 = prefix.state;
                    let (b1_0, b2_0) = unsafe { (&*b0_ptr, &*b0_ptr.add(1)) };
                    let (b1_1, b2_1) = unsafe { (&*b1_ptr, &*b1_ptr.add(1)) };
                    md5_compress(&mut st0, b1_0);
                    md5_compress(&mut st1, b1_1);
                    md5_compress(&mut st0, b2_0);
                    md5_compress(&mut st1, b2_1);
                    store_words_le16(&mut u0, &st0);
                    store_words_le16(&mut u1, &st1);
                    for i in 0..4 {
                        acc0[i] ^= st0[i];
                        acc1[i] ^= st1[i];
                    }
                    round += 1;
                }
            } else {
                while round < iterations {
                    unsafe {
                        core::ptr::copy_nonoverlapping(u0.as_ptr(), p0.add(c), 16);
                        core::ptr::copy_nonoverlapping(u1.as_ptr(), p1.add(c), 16);
                    }
                    let mut st0 = prefix.state;
                    let mut st1 = prefix.state;
                    let b1_0 = unsafe { &*b0_ptr };
                    let b1_1 = unsafe { &*b1_ptr };
                    md5_compress(&mut st0, b1_0);
                    md5_compress(&mut st1, b1_1);
                    store_words_le16(&mut u0, &st0);
                    store_words_le16(&mut u1, &st1);
                    for i in 0..4 {
                        acc0[i] ^= st0[i];
                        acc1[i] ^= st1[i];
                    }
                    round += 1;
                }
            }
            let mut acc_bytes0 = [0u8; 16];
            let mut acc_bytes1 = [0u8; 16];
            store_words_le16(&mut acc_bytes0, &acc0);
            store_words_le16(&mut acc_bytes1, &acc1);
            unsafe {
                core::ptr::copy_nonoverlapping(acc_bytes0.as_ptr(), output.add(produced), 16);
            }
            produced += 16;
            let take1 = (output_size - produced).min(16);
            unsafe {
                core::ptr::copy_nonoverlapping(acc_bytes1.as_ptr(), output.add(produced), take1);
            }
            produced += take1;
            let i1 = block_index.wrapping_add(1);
            if produced < output_size && i1 == u32::MAX {
                return -1;
            }
            block_index = i1.wrapping_add(1);
        } else {
            let mut scratch = template;
            let mut u = [0u8; 16];
            md5_pbkdf2_first(&prefix, salt, salt_size, block_index, u.as_mut_ptr());
            let mut acc = words_from_le16(&u);
            let mut round: u64 = 1;
            let b1_ptr = scratch.as_ptr().cast::<[u8; 64]>();
            while round < iterations {
                unsafe { core::ptr::copy_nonoverlapping(u.as_ptr(), scratch.as_mut_ptr().add(c), 16) };
                let mut state = prefix.state;
                let b1 = unsafe { &*b1_ptr };
                md5_compress(&mut state, b1);
                if two_blocks {
                    let b2 = unsafe { &*b1_ptr.add(1) };
                    md5_compress(&mut state, b2);
                }
                store_words_le16(&mut u, &state);
                for i in 0..4 {
                    acc[i] ^= state[i];
                }
                round += 1;
            }
            let mut acc_bytes = [0u8; 16];
            store_words_le16(&mut acc_bytes, &acc);
            let take = remaining.min(16);
            unsafe { core::ptr::copy_nonoverlapping(acc_bytes.as_ptr(), output.add(produced), take) };
            produced += take;
            if produced < output_size && block_index == u32::MAX {
                return -1;
            }
            block_index += 1;
        }
    }
    0
}

/// First PBKDF2 block digest: `MD5(prefix || salt || INT32BE(index))`.
#[inline(always)]
fn md5_pbkdf2_first(
    prefix: &Md5State,
    salt: *const u8,
    salt_size: usize,
    index: u32,
    out: *mut u8,
) {
    let mut st = *prefix;
    if salt_size != 0 {
        md5_process_on(&mut st, salt, salt_size);
    }
    let counter = index.to_be_bytes();
    md5_process_on(&mut st, counter.as_ptr(), 4);
    md5_final(&mut st, out);
}

#[inline(always)]
fn words_from_le16(b: &[u8; 16]) -> [u32; 4] {
    #[cfg(target_endian = "little")]
    {
        unsafe { core::ptr::read_unaligned(b.as_ptr().cast::<[u32; 4]>()) }
    }
    #[cfg(not(target_endian = "little"))]
    {
        core::array::from_fn(|i| u32::from_le_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]))
    }
}

#[inline(always)]
fn store_words_le16(b: &mut [u8; 16], w: &[u32; 4]) {
    #[cfg(target_endian = "little")]
    {
        unsafe { core::ptr::write_unaligned(b.as_mut_ptr().cast::<[u32; 4]>(), *w) }
    }
    #[cfg(not(target_endian = "little"))]
    {
        for i in 0..4 {
            b[4 * i..4 * i + 4].copy_from_slice(&w[i].to_le_bytes());
        }
    }
}

/// `hasher_rhash_hmac_md5_prepare`
pub fn rhash_hmac_md5_prepare(prepared: *mut u8, prepared_size: usize, key: *const u8, key_size: usize) -> i32 {
    if prepared.is_null()
        || prepared_size < core::mem::size_of::<RhashHmacMd5Prepared>()
        || (key.is_null() && key_size != 0)
    {
        return -1;
    }
    let mut block = [0u8; 64];
    let mut digest = [0u8; 16];
    if key_size > 64 {
        rhash_md5(key, key_size, digest.as_mut_ptr());
        block[..16].copy_from_slice(&digest);
    } else if key_size != 0 {
        block[..key_size].copy_from_slice(unsafe { core::slice::from_raw_parts(key, key_size) });
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = block[i] ^ 0x36;
        opad[i] = block[i] ^ 0x5c;
    }
    // Same post-prepare state as `init + update(ipad/opad, 64)` (one full block
    // absorbed: length 512 bits, empty buffer), without the generic update path.
    let mut inner_state = MD_IV;
    md5_compress(&mut inner_state, &ipad);
    let mut outer_state = MD_IV;
    md5_compress(&mut outer_state, &opad);
    let p = unsafe { &mut *(prepared as *mut RhashHmacMd5Prepared) };
    *p = RhashHmacMd5Prepared {
        magic: RHASH_HMAC_MD5_MAGIC,
        inner: Md5State { length: 64 * 8, state: inner_state, curlen: 0, buf: [0; 64] },
        outer: Md5State { length: 64 * 8, state: outer_state, curlen: 0, buf: [0; 64] },
    };
    0
}

/// `hasher_rhash_hmac_md5_is_prepared`
pub fn rhash_hmac_md5_is_prepared(prepared: *const u8) -> bool {
    if prepared.is_null() {
        return false;
    }
    let p = unsafe { &*(prepared as *const RhashHmacMd5Prepared) };
    p.magic == RHASH_HMAC_MD5_MAGIC
}

/// Fast path for `rhash_hmac_md5_compute` on a single 16-byte segment with the
/// canonical post-prepare states (64 bytes absorbed, empty buffer) — the hot
/// case of PBKDF2-HMAC-MD5, where every iteration is `HMAC(prepared, U)`.
/// Builds the padded block once and runs the two MD5 compressions directly,
/// skipping the general update/finalize bookkeeping.
#[inline(always)]
fn md5_hmac_compute16_fast(
    inner_state: &[u32; 4],
    outer_state: &[u32; 4],
    msg: *const u8,
    out: *mut u8,
) {
    let mut block = [0u8; 64];
    unsafe {
        core::ptr::copy_nonoverlapping(msg, block.as_mut_ptr(), 16);
    }
    block[16] = 0x80;
    block[56..64].copy_from_slice(&640u64.to_le_bytes());
    let mut inner = *inner_state;
    md5_compress(&mut inner, &block);
    unsafe {
        let bp = block.as_mut_ptr() as *mut u32;
        for i in 0..4 {
            bp.add(i).write_unaligned(inner[i].to_le());
        }
    }
    let mut outer = *outer_state;
    md5_compress(&mut outer, &block);
    unsafe {
        let op = out as *mut u32;
        for i in 0..4 {
            op.add(i).write_unaligned(outer[i].to_le());
        }
    }
}

/// Fused path for `rhash_hmac_md5_compute` on a single segment with the
/// canonical post-prepare states (64 bytes absorbed, empty buffer) — the hot
/// case of `hasher_compute` for HMAC-MD5. Runs the full input blocks, the
/// padded final block and the outer digest block in one sequence, skipping
/// the generic update/final bookkeeping and the inner/outer context copies.
fn md5_hmac_canonical_fast(
    inner_state: &[u32; 4],
    outer_state: &[u32; 4],
    msg: *const u8,
    len: usize,
    out: *mut u8,
) {
    let mut inner = *inner_state;
    let full = len & !63usize;
    let left = len - full;
    let mut p = msg;
    let mut blocks = full >> 6;
    while blocks > 0 {
        let blk = unsafe { &*(p as *const [u8; 64]) };
        md5_compress(&mut inner, blk);
        p = unsafe { p.add(64) };
        blocks -= 1;
    }
    // Inner message = 64-byte ipad block + input; total length in bits.
    let len_bits = ((len as u64).wrapping_add(64)) * 8;
    let mut tail = [0u8; 64];
    if left != 0 {
        unsafe { core::ptr::copy_nonoverlapping(p, tail.as_mut_ptr(), left) };
    }
    tail[left] = 0x80;
    if left >= 56 {
        md5_compress(&mut inner, &tail);
        tail = [0u8; 64];
    }
    tail[56..64].copy_from_slice(&len_bits.to_le_bytes());
    md5_compress(&mut inner, &tail);
    // Outer message = 64-byte opad block + 16-byte inner digest (640 bits).
    let mut oblock = [0u8; 64];
    unsafe {
        let bp = oblock.as_mut_ptr() as *mut u32;
        for i in 0..4 {
            bp.add(i).write_unaligned(inner[i].to_le());
        }
    }
    oblock[16] = 0x80;
    oblock[56..64].copy_from_slice(&640u64.to_le_bytes());
    let mut outer = *outer_state;
    md5_compress(&mut outer, &oblock);
    unsafe {
        let op = out as *mut u32;
        for i in 0..4 {
            op.add(i).write_unaligned(outer[i].to_le());
        }
    }
}

/// `hasher_rhash_hmac_md5_compute`
pub fn rhash_hmac_md5_compute(
    prepared: *const u8,
    data: *const *const u8,
    size: *const usize,
    count: usize,
    output: *mut u8,
) -> i32 {
    if !rhash_hmac_md5_is_prepared(prepared) || output.is_null() {
        return -1;
    }
    let p = unsafe { &*(prepared as *const RhashHmacMd5Prepared) };
    if count == 1 {
        let s = unsafe { *size };
        if p.inner.curlen == 0
            && p.inner.length == 64 * 8
            && p.outer.curlen == 0
            && p.outer.length == 64 * 8
        {
            let msg = unsafe { *data };
            if s == 16 {
                md5_hmac_compute16_fast(&p.inner.state, &p.outer.state, msg, output);
            } else {
                md5_hmac_canonical_fast(&p.inner.state, &p.outer.state, msg, s, output);
            }
            return 0;
        }
    }
    let mut inner = p.inner;
    let mut outer = p.outer;
    for i in 0..count {
        let s = unsafe { *size.add(i) };
        if s != 0 {
            md5_process_on(&mut inner, unsafe { *data.add(i) }, s);
        }
    }
    let mut digest = [0u8; 16];
    md5_final(&mut inner, digest.as_mut_ptr());
    md5_process_on(&mut outer, digest.as_ptr(), 16);
    md5_final(&mut outer, output);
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
    fn md5_abc_kat() {
        assert_eq!(hex(&digest(md5_desc(), b"abc")), "900150983cd24fb0d6963f7d28e17f72");
    }
    #[test]
    fn md4_abc_kat() {
        assert_eq!(hex(&digest(md4_desc(), b"abc")), "a448017aaf21d8525fc10ae87aa6729d");
    }
    #[test]
    fn md2_abc_kat() {
        assert_eq!(hex(&digest(md2_desc(), b"abc")), "da853b0d3f88d99b30283a69e6ded6bb");
    }
    #[test]
    fn rhash_md5_one_shot_matches_descriptor() {
        let mut out = [0u8; 16];
        rhash_md5(b"abc".as_ptr(), 3, out.as_mut_ptr());
        assert_eq!(hex(&out), "900150983cd24fb0d6963f7d28e17f72");
        let mut out4 = [0u8; 16];
        rhash_md4(b"abc".as_ptr(), 3, out4.as_mut_ptr());
        assert_eq!(hex(&out4), "a448017aaf21d8525fc10ae87aa6729d");
    }
    #[test]
    fn hmac_md5_prepared_round_trip() {
        let mut st = HashState::zeroed();
        assert_eq!(rhash_hmac_md5_prepare(st.opaque.as_mut_ptr(), st.opaque.len(), b"key".as_ptr(), 3), 0);
        assert!(rhash_hmac_md5_is_prepared(st.opaque.as_ptr()));
        let data: [*const u8; 1] = [b"abc".as_ptr()];
        let size: [usize; 1] = [3];
        let mut out = [0u8; 16];
        assert_eq!(rhash_hmac_md5_compute(st.opaque.as_ptr(), data.as_ptr(), size.as_ptr(), 1, out.as_mut_ptr()), 0);
        assert_eq!(hex(&out), "d2fe98063f876b03193afb49b4979591");
    }
    #[test]
    fn hmac_md5_fast_path_matches_reference() {
        fn ref_hmac(key: &[u8], msg: &[u8]) -> [u8; 16] {
            let mut block = [0u8; 64];
            if key.len() > 64 {
                let mut d = [0u8; 16];
                rhash_md5(key.as_ptr(), key.len(), d.as_mut_ptr());
                block[..16].copy_from_slice(&d);
            } else {
                block[..key.len()].copy_from_slice(key);
            }
            let mut ipad = [0u8; 64];
            let mut opad = [0u8; 64];
            for i in 0..64 {
                ipad[i] = block[i] ^ 0x36;
                opad[i] = block[i] ^ 0x5c;
            }
            let mut inner = Vec::with_capacity(64 + msg.len());
            inner.extend_from_slice(&ipad);
            inner.extend_from_slice(msg);
            let mut d = [0u8; 16];
            rhash_md5(inner.as_ptr(), inner.len(), d.as_mut_ptr());
            let mut outer = Vec::with_capacity(80);
            outer.extend_from_slice(&opad);
            outer.extend_from_slice(&d);
            let mut out = [0u8; 16];
            rhash_md5(outer.as_ptr(), outer.len(), out.as_mut_ptr());
            out
        }
        let key = b"0123456789abcdef";
        let mut st = HashState::zeroed();
        assert_eq!(rhash_hmac_md5_prepare(st.opaque.as_mut_ptr(), st.opaque.len(), key.as_ptr(), key.len()), 0);
        let mut msg = vec![0u8; 1100];
        for (i, b) in msg.iter_mut().enumerate() {
            *b = (i * 131 + 17) as u8;
        }
        for len in [0usize, 1, 15, 16, 17, 55, 56, 63, 64, 65, 119, 120, 127, 128, 129, 1023, 1024, 1025, 1100] {
            let data: [*const u8; 1] = [msg.as_ptr()];
            let size: [usize; 1] = [len];
            let mut out = [0u8; 16];
            assert_eq!(rhash_hmac_md5_compute(st.opaque.as_ptr(), data.as_ptr(), size.as_ptr(), 1, out.as_mut_ptr()), 0);
            assert_eq!(out, ref_hmac(key, &msg[..len]), "len={len}");
        }
        let long_key = vec![0xabu8; 100];
        assert_eq!(rhash_hmac_md5_prepare(st.opaque.as_mut_ptr(), st.opaque.len(), long_key.as_ptr(), long_key.len()), 0);
        for len in [0usize, 16, 56, 64, 1024] {
            let data: [*const u8; 1] = [msg.as_ptr()];
            let size: [usize; 1] = [len];
            let mut out = [0u8; 16];
            assert_eq!(rhash_hmac_md5_compute(st.opaque.as_ptr(), data.as_ptr(), size.as_ptr(), 1, out.as_mut_ptr()), 0);
            assert_eq!(out, ref_hmac(&long_key, &msg[..len]), "long key len={len}");
        }
        assert_eq!(rhash_hmac_md5_prepare(st.opaque.as_mut_ptr(), st.opaque.len(), key.as_ptr(), key.len()), 0);
        let data: [*const u8; 2] = [msg.as_ptr(), unsafe { msg.as_ptr().add(16) }];
        let size: [usize; 2] = [16, 1008];
        let mut out = [0u8; 16];
        assert_eq!(rhash_hmac_md5_compute(st.opaque.as_ptr(), data.as_ptr(), size.as_ptr(), 2, out.as_mut_ptr()), 0);
        assert_eq!(out, ref_hmac(key, &msg[..1024]));
    }
    #[test]
    fn prefix_prepare_compute() {
        let mut st = HashState::zeroed();
        assert_eq!(rhash_prefix_prepare(st.opaque.as_mut_ptr(), st.opaque.len(), 0, b"ab".as_ptr(), 2), 0);
        let suffix: [*const u8; 1] = [b"c".as_ptr()];
        let size: [usize; 1] = [1];
        let mut out = [0u8; 16];
        assert_eq!(rhash_prefix_compute(st.opaque.as_ptr(), suffix.as_ptr(), size.as_ptr(), 1, out.as_mut_ptr()), 0);
        assert_eq!(hex(&out), "900150983cd24fb0d6963f7d28e17f72");
    }
}
