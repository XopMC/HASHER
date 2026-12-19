//! Port of libtomcrypt RIPEMD-128/160/256/320 portable descriptors (rmd160 shared
//! with RHash — the descriptor is the portable ltc table entry).
use crate::dispatch::{HashState, LtcDescriptor};
use crate::params::{CRYPT_INVALID_ARG, CRYPT_OK};

// ---- typed states (ltc `rmd*_state`) ----

#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct Rmd128State {
    pub length: u64,
    pub state: [u32; 4],
    pub curlen: u32,
    pub buf: [u8; 64],
}
/// `ripemd160_ctx` (rhash legacy) / `struct rmd160_state` (ltc).
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct Rmd160State {
    pub length: u64,
    pub state: [u32; 5],
    pub curlen: u32,
    pub buf: [u8; 64],
}
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct Rmd256State {
    pub length: u64,
    pub state: [u32; 8],
    pub curlen: u32,
    pub buf: [u8; 64],
}
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct Rmd320State {
    pub length: u64,
    pub state: [u32; 10],
    pub curlen: u32,
    pub buf: [u8; 64],
}

pub const RMD128_IV: [u32; 4] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
pub const RMD160_IV: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
pub const RMD256_IV: [u32; 8] = [
    0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0x76543210, 0xfedcba98, 0x89abcdef, 0x01234567,
];
pub const RMD320_IV: [u32; 10] = [
    0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0, 0x76543210, 0xfedcba98, 0x89abcdef, 0x01234567,
    0x3c2d1e0f,
];

// Boolean functions ordered so the newest state word (`x`) enters the
// dependency chain as late as possible (depth 1 for F1/F5, 2 for F2/F3/F4).
#[inline(always)]
fn f1(x: u32, y: u32, z: u32) -> u32 {
    x ^ (y ^ z)
}
#[inline(always)]
fn f2(x: u32, y: u32, z: u32) -> u32 {
    z ^ (x & (y ^ z))
}
#[inline(always)]
fn f3(x: u32, y: u32, z: u32) -> u32 {
    (x | !y) ^ z
}
#[inline(always)]
fn f4(x: u32, y: u32, z: u32) -> u32 {
    (x & z) ^ (y & !z)
}
#[inline(always)]
fn f5(x: u32, y: u32, z: u32) -> u32 {
    x ^ (y | !z)
}
/// LE32 block → 16 words. Takes a raw pointer so the fast process path can feed
/// full blocks straight from the caller's input without copying into `st.buf`.
/// On aarch64 this is the bulk 4×16-byte load of the 64-byte block; portable
/// targets do per-word LE loads.
#[inline(always)]
fn load_block_le32(block: *const u8) -> [u32; 16] {
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        // Unaligned-safe: arbitrary caller alignment, little-endian aarch64.
        unsafe { (block as *const [u32; 16]).read_unaligned() }
    }
    #[cfg(not(all(target_arch = "aarch64", target_endian = "little")))]
    {
        unsafe {
            core::array::from_fn(|i| {
                let p = block.add(4 * i);
                u32::from_le_bytes([*p, *p.add(1), *p.add(2), *p.add(3)])
            })
        }
    }
}

// ---- round tables (canonical ltc/rhash sequences) ----

pub const RMD160_RL: [u8; 80] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, 1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
];
pub const RMD160_SL: [u8; 80] = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13,
    12, 11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, 11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6,
    5, 12, 9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
];
pub const RMD160_RR: [u8; 80] = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, 8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
];
pub const RMD160_SR: [u8; 80] = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13,
    11, 9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, 15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5,
    15, 8, 8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
];
pub const RMD128_R: [u8; 64] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, 1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
];
pub const RMD128_S: [u8; 64] = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13,
    12, 11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, 11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6,
    5, 12,
];
pub const RMD128_RR: [u8; 64] = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, 8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
];
pub const RMD128_SR: [u8; 64] = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13,
    11, 9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, 15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5,
    15, 8,
];
pub const RMD128_KL: [u32; 4] = [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc];
pub const RMD128_KR: [u32; 4] = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x00000000];
pub const RMD256_KL: [u32; 4] = [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc];
pub const RMD256_KR: [u32; 4] = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x00000000];
pub const RMD160_KL: [u32; 5] = [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e];
pub const RMD160_KR: [u32; 5] = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000];
pub const RMD320_KL: [u32; 5] = [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e];
pub const RMD320_KR: [u32; 5] = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000];

/// One RIPEMD-128/256 step: `a = ROL(a + x + K + f(b,c,d), s)`.
/// `a + x + K` is independent of the freshly updated `b` and can be issued
/// while `f(b,c,d)` is still in flight, shortening the critical path.
macro_rules! rmd_step4 {
    ($f:ident, $a:ident, $b:ident, $c:ident, $d:ident, $x:expr, $s:expr, $k:expr) => {{
        let t = $a.wrapping_add($x).wrapping_add($k);
        $a = t.wrapping_add($f($b, $c, $d)).rotate_left($s);
    }};
}

/// One RIPEMD-160/320 step: `a = ROL(a + x + K + f(b,c,d), s) + e; c = ROL(c,10)`.
macro_rules! rmd_step5 {
    ($f:ident, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $x:expr, $s:expr, $k:expr) => {{
        let t = $a.wrapping_add($x).wrapping_add($k);
        $a = t.wrapping_add($f($b, $c, $d)).rotate_left($s).wrapping_add($e);
        $c = $c.rotate_left(10);
    }};
}

/// One RIPEMD-128/256 `f4` step. `f4(b,c,d) = (b&d) ^ (c&!d)`; the two terms
/// have disjoint bits, so XOR equals ADD. Pre-adding the b-independent term
/// `c&!d` into `t` before the fresh `b` arrives shortens the path through `b`.
macro_rules! rmd_step4_f4 {
    ($a:ident, $b:ident, $c:ident, $d:ident, $x:expr, $s:expr, $k:expr) => {{
        let t = $a.wrapping_add($x).wrapping_add($k).wrapping_add($c & !$d);
        $a = t.wrapping_add($b & $d).rotate_left($s);
    }};
}

/// One RIPEMD-160/320 `f4` step: same disjoint-add rewrite as `rmd_step4_f4`.
macro_rules! rmd_step5_f4 {
    ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $x:expr, $s:expr, $k:expr) => {{
        let t = $a.wrapping_add($x).wrapping_add($k).wrapping_add($c & !$d);
        $a = t.wrapping_add($b & $d).rotate_left($s).wrapping_add($e);
        $c = $c.rotate_left(10);
    }};
}

/// RIPEMD-128 core — fully unrolled scalar, left/right chains interleaved.
fn rmd128_compress(state: &mut [u32; 4], block: *const u8) {
    let x: [u32; 16] = load_block_le32(block);
    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut a1 = state[0];
    let mut b1 = state[1];
    let mut c1 = state[2];
    let mut d1 = state[3];
    // round 1
    rmd_step4!(f1, a, b, c, d, x[0], 11u32, 0x00000000u32);
    rmd_step4_f4!(a1, b1, c1, d1, x[5], 8u32, 0x50a28be6u32);
    rmd_step4!(f1, d, a, b, c, x[1], 14u32, 0x00000000u32);
    rmd_step4_f4!(d1, a1, b1, c1, x[14], 9u32, 0x50a28be6u32);
    rmd_step4!(f1, c, d, a, b, x[2], 15u32, 0x00000000u32);
    rmd_step4_f4!(c1, d1, a1, b1, x[7], 9u32, 0x50a28be6u32);
    rmd_step4!(f1, b, c, d, a, x[3], 12u32, 0x00000000u32);
    rmd_step4_f4!(b1, c1, d1, a1, x[0], 11u32, 0x50a28be6u32);
    rmd_step4!(f1, a, b, c, d, x[4], 5u32, 0x00000000u32);
    rmd_step4_f4!(a1, b1, c1, d1, x[9], 13u32, 0x50a28be6u32);
    rmd_step4!(f1, d, a, b, c, x[5], 8u32, 0x00000000u32);
    rmd_step4_f4!(d1, a1, b1, c1, x[2], 15u32, 0x50a28be6u32);
    rmd_step4!(f1, c, d, a, b, x[6], 7u32, 0x00000000u32);
    rmd_step4_f4!(c1, d1, a1, b1, x[11], 15u32, 0x50a28be6u32);
    rmd_step4!(f1, b, c, d, a, x[7], 9u32, 0x00000000u32);
    rmd_step4_f4!(b1, c1, d1, a1, x[4], 5u32, 0x50a28be6u32);
    rmd_step4!(f1, a, b, c, d, x[8], 11u32, 0x00000000u32);
    rmd_step4_f4!(a1, b1, c1, d1, x[13], 7u32, 0x50a28be6u32);
    rmd_step4!(f1, d, a, b, c, x[9], 13u32, 0x00000000u32);
    rmd_step4_f4!(d1, a1, b1, c1, x[6], 7u32, 0x50a28be6u32);
    rmd_step4!(f1, c, d, a, b, x[10], 14u32, 0x00000000u32);
    rmd_step4_f4!(c1, d1, a1, b1, x[15], 8u32, 0x50a28be6u32);
    rmd_step4!(f1, b, c, d, a, x[11], 15u32, 0x00000000u32);
    rmd_step4_f4!(b1, c1, d1, a1, x[8], 11u32, 0x50a28be6u32);
    rmd_step4!(f1, a, b, c, d, x[12], 6u32, 0x00000000u32);
    rmd_step4_f4!(a1, b1, c1, d1, x[1], 14u32, 0x50a28be6u32);
    rmd_step4!(f1, d, a, b, c, x[13], 7u32, 0x00000000u32);
    rmd_step4_f4!(d1, a1, b1, c1, x[10], 14u32, 0x50a28be6u32);
    rmd_step4!(f1, c, d, a, b, x[14], 9u32, 0x00000000u32);
    rmd_step4_f4!(c1, d1, a1, b1, x[3], 12u32, 0x50a28be6u32);
    rmd_step4!(f1, b, c, d, a, x[15], 8u32, 0x00000000u32);
    rmd_step4_f4!(b1, c1, d1, a1, x[12], 6u32, 0x50a28be6u32);
    // round 2
    rmd_step4!(f2, a, b, c, d, x[7], 7u32, 0x5a827999u32);
    rmd_step4!(f3, a1, b1, c1, d1, x[6], 9u32, 0x5c4dd124u32);
    rmd_step4!(f2, d, a, b, c, x[4], 6u32, 0x5a827999u32);
    rmd_step4!(f3, d1, a1, b1, c1, x[11], 13u32, 0x5c4dd124u32);
    rmd_step4!(f2, c, d, a, b, x[13], 8u32, 0x5a827999u32);
    rmd_step4!(f3, c1, d1, a1, b1, x[3], 15u32, 0x5c4dd124u32);
    rmd_step4!(f2, b, c, d, a, x[1], 13u32, 0x5a827999u32);
    rmd_step4!(f3, b1, c1, d1, a1, x[7], 7u32, 0x5c4dd124u32);
    rmd_step4!(f2, a, b, c, d, x[10], 11u32, 0x5a827999u32);
    rmd_step4!(f3, a1, b1, c1, d1, x[0], 12u32, 0x5c4dd124u32);
    rmd_step4!(f2, d, a, b, c, x[6], 9u32, 0x5a827999u32);
    rmd_step4!(f3, d1, a1, b1, c1, x[13], 8u32, 0x5c4dd124u32);
    rmd_step4!(f2, c, d, a, b, x[15], 7u32, 0x5a827999u32);
    rmd_step4!(f3, c1, d1, a1, b1, x[5], 9u32, 0x5c4dd124u32);
    rmd_step4!(f2, b, c, d, a, x[3], 15u32, 0x5a827999u32);
    rmd_step4!(f3, b1, c1, d1, a1, x[10], 11u32, 0x5c4dd124u32);
    rmd_step4!(f2, a, b, c, d, x[12], 7u32, 0x5a827999u32);
    rmd_step4!(f3, a1, b1, c1, d1, x[14], 7u32, 0x5c4dd124u32);
    rmd_step4!(f2, d, a, b, c, x[0], 12u32, 0x5a827999u32);
    rmd_step4!(f3, d1, a1, b1, c1, x[15], 7u32, 0x5c4dd124u32);
    rmd_step4!(f2, c, d, a, b, x[9], 15u32, 0x5a827999u32);
    rmd_step4!(f3, c1, d1, a1, b1, x[8], 12u32, 0x5c4dd124u32);
    rmd_step4!(f2, b, c, d, a, x[5], 9u32, 0x5a827999u32);
    rmd_step4!(f3, b1, c1, d1, a1, x[12], 7u32, 0x5c4dd124u32);
    rmd_step4!(f2, a, b, c, d, x[2], 11u32, 0x5a827999u32);
    rmd_step4!(f3, a1, b1, c1, d1, x[4], 6u32, 0x5c4dd124u32);
    rmd_step4!(f2, d, a, b, c, x[14], 7u32, 0x5a827999u32);
    rmd_step4!(f3, d1, a1, b1, c1, x[9], 15u32, 0x5c4dd124u32);
    rmd_step4!(f2, c, d, a, b, x[11], 13u32, 0x5a827999u32);
    rmd_step4!(f3, c1, d1, a1, b1, x[1], 13u32, 0x5c4dd124u32);
    rmd_step4!(f2, b, c, d, a, x[8], 12u32, 0x5a827999u32);
    rmd_step4!(f3, b1, c1, d1, a1, x[2], 11u32, 0x5c4dd124u32);
    // round 3
    rmd_step4!(f3, a, b, c, d, x[3], 11u32, 0x6ed9eba1u32);
    rmd_step4!(f2, a1, b1, c1, d1, x[15], 9u32, 0x6d703ef3u32);
    rmd_step4!(f3, d, a, b, c, x[10], 13u32, 0x6ed9eba1u32);
    rmd_step4!(f2, d1, a1, b1, c1, x[5], 7u32, 0x6d703ef3u32);
    rmd_step4!(f3, c, d, a, b, x[14], 6u32, 0x6ed9eba1u32);
    rmd_step4!(f2, c1, d1, a1, b1, x[1], 15u32, 0x6d703ef3u32);
    rmd_step4!(f3, b, c, d, a, x[4], 7u32, 0x6ed9eba1u32);
    rmd_step4!(f2, b1, c1, d1, a1, x[3], 11u32, 0x6d703ef3u32);
    rmd_step4!(f3, a, b, c, d, x[9], 14u32, 0x6ed9eba1u32);
    rmd_step4!(f2, a1, b1, c1, d1, x[7], 8u32, 0x6d703ef3u32);
    rmd_step4!(f3, d, a, b, c, x[15], 9u32, 0x6ed9eba1u32);
    rmd_step4!(f2, d1, a1, b1, c1, x[14], 6u32, 0x6d703ef3u32);
    rmd_step4!(f3, c, d, a, b, x[8], 13u32, 0x6ed9eba1u32);
    rmd_step4!(f2, c1, d1, a1, b1, x[6], 6u32, 0x6d703ef3u32);
    rmd_step4!(f3, b, c, d, a, x[1], 15u32, 0x6ed9eba1u32);
    rmd_step4!(f2, b1, c1, d1, a1, x[9], 14u32, 0x6d703ef3u32);
    rmd_step4!(f3, a, b, c, d, x[2], 14u32, 0x6ed9eba1u32);
    rmd_step4!(f2, a1, b1, c1, d1, x[11], 12u32, 0x6d703ef3u32);
    rmd_step4!(f3, d, a, b, c, x[7], 8u32, 0x6ed9eba1u32);
    rmd_step4!(f2, d1, a1, b1, c1, x[8], 13u32, 0x6d703ef3u32);
    rmd_step4!(f3, c, d, a, b, x[0], 13u32, 0x6ed9eba1u32);
    rmd_step4!(f2, c1, d1, a1, b1, x[12], 5u32, 0x6d703ef3u32);
    rmd_step4!(f3, b, c, d, a, x[6], 6u32, 0x6ed9eba1u32);
    rmd_step4!(f2, b1, c1, d1, a1, x[2], 14u32, 0x6d703ef3u32);
    rmd_step4!(f3, a, b, c, d, x[13], 5u32, 0x6ed9eba1u32);
    rmd_step4!(f2, a1, b1, c1, d1, x[10], 13u32, 0x6d703ef3u32);
    rmd_step4!(f3, d, a, b, c, x[11], 12u32, 0x6ed9eba1u32);
    rmd_step4!(f2, d1, a1, b1, c1, x[0], 13u32, 0x6d703ef3u32);
    rmd_step4!(f3, c, d, a, b, x[5], 7u32, 0x6ed9eba1u32);
    rmd_step4!(f2, c1, d1, a1, b1, x[4], 7u32, 0x6d703ef3u32);
    rmd_step4!(f3, b, c, d, a, x[12], 5u32, 0x6ed9eba1u32);
    rmd_step4!(f2, b1, c1, d1, a1, x[13], 5u32, 0x6d703ef3u32);
    // round 4
    rmd_step4_f4!(a, b, c, d, x[1], 11u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, a1, b1, c1, d1, x[8], 15u32, 0x00000000u32);
    rmd_step4_f4!(d, a, b, c, x[9], 12u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, d1, a1, b1, c1, x[6], 5u32, 0x00000000u32);
    rmd_step4_f4!(c, d, a, b, x[11], 14u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, c1, d1, a1, b1, x[4], 8u32, 0x00000000u32);
    rmd_step4_f4!(b, c, d, a, x[10], 15u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, b1, c1, d1, a1, x[1], 11u32, 0x00000000u32);
    rmd_step4_f4!(a, b, c, d, x[0], 14u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, a1, b1, c1, d1, x[3], 14u32, 0x00000000u32);
    rmd_step4_f4!(d, a, b, c, x[8], 15u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, d1, a1, b1, c1, x[11], 14u32, 0x00000000u32);
    rmd_step4_f4!(c, d, a, b, x[12], 9u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, c1, d1, a1, b1, x[15], 6u32, 0x00000000u32);
    rmd_step4_f4!(b, c, d, a, x[4], 8u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, b1, c1, d1, a1, x[0], 14u32, 0x00000000u32);
    rmd_step4_f4!(a, b, c, d, x[13], 9u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, a1, b1, c1, d1, x[5], 6u32, 0x00000000u32);
    rmd_step4_f4!(d, a, b, c, x[3], 14u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, d1, a1, b1, c1, x[12], 9u32, 0x00000000u32);
    rmd_step4_f4!(c, d, a, b, x[7], 5u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, c1, d1, a1, b1, x[2], 12u32, 0x00000000u32);
    rmd_step4_f4!(b, c, d, a, x[15], 6u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, b1, c1, d1, a1, x[13], 9u32, 0x00000000u32);
    rmd_step4_f4!(a, b, c, d, x[14], 8u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, a1, b1, c1, d1, x[9], 12u32, 0x00000000u32);
    rmd_step4_f4!(d, a, b, c, x[5], 6u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, d1, a1, b1, c1, x[7], 5u32, 0x00000000u32);
    rmd_step4_f4!(c, d, a, b, x[6], 5u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, c1, d1, a1, b1, x[10], 15u32, 0x00000000u32);
    rmd_step4_f4!(b, c, d, a, x[2], 12u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, b1, c1, d1, a1, x[14], 8u32, 0x00000000u32);
    // combine results (reads old state before overwriting; matches C order)
    let new0 = d1.wrapping_add(c).wrapping_add(state[1]);
    state[1] = state[2].wrapping_add(d).wrapping_add(a1);
    state[2] = state[3].wrapping_add(a).wrapping_add(b1);
    state[3] = state[0].wrapping_add(b).wrapping_add(c1);
    state[0] = new0;
}

/// RIPEMD-160 core — fully unrolled scalar, left/right chains interleaved.
/// Takes and returns the chaining value by value so the process loop can keep
/// it in registers across blocks instead of reloading/storing state memory.
#[inline(always)]
fn rmd160_compress(state: [u32; 5], block: *const u8) -> [u32; 5] {
    let x: [u32; 16] = load_block_le32(block);
    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut a1 = state[0];
    let mut b1 = state[1];
    let mut c1 = state[2];
    let mut d1 = state[3];
    let mut e1 = state[4];
    // round 1
    rmd_step5!(f1, a, b, c, d, e, x[0], 11u32, 0x00000000u32);
    rmd_step5!(f5, a1, b1, c1, d1, e1, x[5], 8u32, 0x50a28be6u32);
    rmd_step5!(f1, e, a, b, c, d, x[1], 14u32, 0x00000000u32);
    rmd_step5!(f5, e1, a1, b1, c1, d1, x[14], 9u32, 0x50a28be6u32);
    rmd_step5!(f1, d, e, a, b, c, x[2], 15u32, 0x00000000u32);
    rmd_step5!(f5, d1, e1, a1, b1, c1, x[7], 9u32, 0x50a28be6u32);
    rmd_step5!(f1, c, d, e, a, b, x[3], 12u32, 0x00000000u32);
    rmd_step5!(f5, c1, d1, e1, a1, b1, x[0], 11u32, 0x50a28be6u32);
    rmd_step5!(f1, b, c, d, e, a, x[4], 5u32, 0x00000000u32);
    rmd_step5!(f5, b1, c1, d1, e1, a1, x[9], 13u32, 0x50a28be6u32);
    rmd_step5!(f1, a, b, c, d, e, x[5], 8u32, 0x00000000u32);
    rmd_step5!(f5, a1, b1, c1, d1, e1, x[2], 15u32, 0x50a28be6u32);
    rmd_step5!(f1, e, a, b, c, d, x[6], 7u32, 0x00000000u32);
    rmd_step5!(f5, e1, a1, b1, c1, d1, x[11], 15u32, 0x50a28be6u32);
    rmd_step5!(f1, d, e, a, b, c, x[7], 9u32, 0x00000000u32);
    rmd_step5!(f5, d1, e1, a1, b1, c1, x[4], 5u32, 0x50a28be6u32);
    rmd_step5!(f1, c, d, e, a, b, x[8], 11u32, 0x00000000u32);
    rmd_step5!(f5, c1, d1, e1, a1, b1, x[13], 7u32, 0x50a28be6u32);
    rmd_step5!(f1, b, c, d, e, a, x[9], 13u32, 0x00000000u32);
    rmd_step5!(f5, b1, c1, d1, e1, a1, x[6], 7u32, 0x50a28be6u32);
    rmd_step5!(f1, a, b, c, d, e, x[10], 14u32, 0x00000000u32);
    rmd_step5!(f5, a1, b1, c1, d1, e1, x[15], 8u32, 0x50a28be6u32);
    rmd_step5!(f1, e, a, b, c, d, x[11], 15u32, 0x00000000u32);
    rmd_step5!(f5, e1, a1, b1, c1, d1, x[8], 11u32, 0x50a28be6u32);
    rmd_step5!(f1, d, e, a, b, c, x[12], 6u32, 0x00000000u32);
    rmd_step5!(f5, d1, e1, a1, b1, c1, x[1], 14u32, 0x50a28be6u32);
    rmd_step5!(f1, c, d, e, a, b, x[13], 7u32, 0x00000000u32);
    rmd_step5!(f5, c1, d1, e1, a1, b1, x[10], 14u32, 0x50a28be6u32);
    rmd_step5!(f1, b, c, d, e, a, x[14], 9u32, 0x00000000u32);
    rmd_step5!(f5, b1, c1, d1, e1, a1, x[3], 12u32, 0x50a28be6u32);
    rmd_step5!(f1, a, b, c, d, e, x[15], 8u32, 0x00000000u32);
    rmd_step5!(f5, a1, b1, c1, d1, e1, x[12], 6u32, 0x50a28be6u32);
    // round 2
    rmd_step5!(f2, e, a, b, c, d, x[7], 7u32, 0x5a827999u32);
    rmd_step5_f4!(e1, a1, b1, c1, d1, x[6], 9u32, 0x5c4dd124u32);
    rmd_step5!(f2, d, e, a, b, c, x[4], 6u32, 0x5a827999u32);
    rmd_step5_f4!(d1, e1, a1, b1, c1, x[11], 13u32, 0x5c4dd124u32);
    rmd_step5!(f2, c, d, e, a, b, x[13], 8u32, 0x5a827999u32);
    rmd_step5_f4!(c1, d1, e1, a1, b1, x[3], 15u32, 0x5c4dd124u32);
    rmd_step5!(f2, b, c, d, e, a, x[1], 13u32, 0x5a827999u32);
    rmd_step5_f4!(b1, c1, d1, e1, a1, x[7], 7u32, 0x5c4dd124u32);
    rmd_step5!(f2, a, b, c, d, e, x[10], 11u32, 0x5a827999u32);
    rmd_step5_f4!(a1, b1, c1, d1, e1, x[0], 12u32, 0x5c4dd124u32);
    rmd_step5!(f2, e, a, b, c, d, x[6], 9u32, 0x5a827999u32);
    rmd_step5_f4!(e1, a1, b1, c1, d1, x[13], 8u32, 0x5c4dd124u32);
    rmd_step5!(f2, d, e, a, b, c, x[15], 7u32, 0x5a827999u32);
    rmd_step5_f4!(d1, e1, a1, b1, c1, x[5], 9u32, 0x5c4dd124u32);
    rmd_step5!(f2, c, d, e, a, b, x[3], 15u32, 0x5a827999u32);
    rmd_step5_f4!(c1, d1, e1, a1, b1, x[10], 11u32, 0x5c4dd124u32);
    rmd_step5!(f2, b, c, d, e, a, x[12], 7u32, 0x5a827999u32);
    rmd_step5_f4!(b1, c1, d1, e1, a1, x[14], 7u32, 0x5c4dd124u32);
    rmd_step5!(f2, a, b, c, d, e, x[0], 12u32, 0x5a827999u32);
    rmd_step5_f4!(a1, b1, c1, d1, e1, x[15], 7u32, 0x5c4dd124u32);
    rmd_step5!(f2, e, a, b, c, d, x[9], 15u32, 0x5a827999u32);
    rmd_step5_f4!(e1, a1, b1, c1, d1, x[8], 12u32, 0x5c4dd124u32);
    rmd_step5!(f2, d, e, a, b, c, x[5], 9u32, 0x5a827999u32);
    rmd_step5_f4!(d1, e1, a1, b1, c1, x[12], 7u32, 0x5c4dd124u32);
    rmd_step5!(f2, c, d, e, a, b, x[2], 11u32, 0x5a827999u32);
    rmd_step5_f4!(c1, d1, e1, a1, b1, x[4], 6u32, 0x5c4dd124u32);
    rmd_step5!(f2, b, c, d, e, a, x[14], 7u32, 0x5a827999u32);
    rmd_step5_f4!(b1, c1, d1, e1, a1, x[9], 15u32, 0x5c4dd124u32);
    rmd_step5!(f2, a, b, c, d, e, x[11], 13u32, 0x5a827999u32);
    rmd_step5_f4!(a1, b1, c1, d1, e1, x[1], 13u32, 0x5c4dd124u32);
    rmd_step5!(f2, e, a, b, c, d, x[8], 12u32, 0x5a827999u32);
    rmd_step5_f4!(e1, a1, b1, c1, d1, x[2], 11u32, 0x5c4dd124u32);
    // round 3
    rmd_step5!(f3, d, e, a, b, c, x[3], 11u32, 0x6ed9eba1u32);
    rmd_step5!(f3, d1, e1, a1, b1, c1, x[15], 9u32, 0x6d703ef3u32);
    rmd_step5!(f3, c, d, e, a, b, x[10], 13u32, 0x6ed9eba1u32);
    rmd_step5!(f3, c1, d1, e1, a1, b1, x[5], 7u32, 0x6d703ef3u32);
    rmd_step5!(f3, b, c, d, e, a, x[14], 6u32, 0x6ed9eba1u32);
    rmd_step5!(f3, b1, c1, d1, e1, a1, x[1], 15u32, 0x6d703ef3u32);
    rmd_step5!(f3, a, b, c, d, e, x[4], 7u32, 0x6ed9eba1u32);
    rmd_step5!(f3, a1, b1, c1, d1, e1, x[3], 11u32, 0x6d703ef3u32);
    rmd_step5!(f3, e, a, b, c, d, x[9], 14u32, 0x6ed9eba1u32);
    rmd_step5!(f3, e1, a1, b1, c1, d1, x[7], 8u32, 0x6d703ef3u32);
    rmd_step5!(f3, d, e, a, b, c, x[15], 9u32, 0x6ed9eba1u32);
    rmd_step5!(f3, d1, e1, a1, b1, c1, x[14], 6u32, 0x6d703ef3u32);
    rmd_step5!(f3, c, d, e, a, b, x[8], 13u32, 0x6ed9eba1u32);
    rmd_step5!(f3, c1, d1, e1, a1, b1, x[6], 6u32, 0x6d703ef3u32);
    rmd_step5!(f3, b, c, d, e, a, x[1], 15u32, 0x6ed9eba1u32);
    rmd_step5!(f3, b1, c1, d1, e1, a1, x[9], 14u32, 0x6d703ef3u32);
    rmd_step5!(f3, a, b, c, d, e, x[2], 14u32, 0x6ed9eba1u32);
    rmd_step5!(f3, a1, b1, c1, d1, e1, x[11], 12u32, 0x6d703ef3u32);
    rmd_step5!(f3, e, a, b, c, d, x[7], 8u32, 0x6ed9eba1u32);
    rmd_step5!(f3, e1, a1, b1, c1, d1, x[8], 13u32, 0x6d703ef3u32);
    rmd_step5!(f3, d, e, a, b, c, x[0], 13u32, 0x6ed9eba1u32);
    rmd_step5!(f3, d1, e1, a1, b1, c1, x[12], 5u32, 0x6d703ef3u32);
    rmd_step5!(f3, c, d, e, a, b, x[6], 6u32, 0x6ed9eba1u32);
    rmd_step5!(f3, c1, d1, e1, a1, b1, x[2], 14u32, 0x6d703ef3u32);
    rmd_step5!(f3, b, c, d, e, a, x[13], 5u32, 0x6ed9eba1u32);
    rmd_step5!(f3, b1, c1, d1, e1, a1, x[10], 13u32, 0x6d703ef3u32);
    rmd_step5!(f3, a, b, c, d, e, x[11], 12u32, 0x6ed9eba1u32);
    rmd_step5!(f3, a1, b1, c1, d1, e1, x[0], 13u32, 0x6d703ef3u32);
    rmd_step5!(f3, e, a, b, c, d, x[5], 7u32, 0x6ed9eba1u32);
    rmd_step5!(f3, e1, a1, b1, c1, d1, x[4], 7u32, 0x6d703ef3u32);
    rmd_step5!(f3, d, e, a, b, c, x[12], 5u32, 0x6ed9eba1u32);
    rmd_step5!(f3, d1, e1, a1, b1, c1, x[13], 5u32, 0x6d703ef3u32);
    // round 4
    rmd_step5_f4!(c, d, e, a, b, x[1], 11u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, c1, d1, e1, a1, b1, x[8], 15u32, 0x7a6d76e9u32);
    rmd_step5_f4!(b, c, d, e, a, x[9], 12u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, b1, c1, d1, e1, a1, x[6], 5u32, 0x7a6d76e9u32);
    rmd_step5_f4!(a, b, c, d, e, x[11], 14u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, a1, b1, c1, d1, e1, x[4], 8u32, 0x7a6d76e9u32);
    rmd_step5_f4!(e, a, b, c, d, x[10], 15u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, e1, a1, b1, c1, d1, x[1], 11u32, 0x7a6d76e9u32);
    rmd_step5_f4!(d, e, a, b, c, x[0], 14u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, d1, e1, a1, b1, c1, x[3], 14u32, 0x7a6d76e9u32);
    rmd_step5_f4!(c, d, e, a, b, x[8], 15u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, c1, d1, e1, a1, b1, x[11], 14u32, 0x7a6d76e9u32);
    rmd_step5_f4!(b, c, d, e, a, x[12], 9u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, b1, c1, d1, e1, a1, x[15], 6u32, 0x7a6d76e9u32);
    rmd_step5_f4!(a, b, c, d, e, x[4], 8u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, a1, b1, c1, d1, e1, x[0], 14u32, 0x7a6d76e9u32);
    rmd_step5_f4!(e, a, b, c, d, x[13], 9u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, e1, a1, b1, c1, d1, x[5], 6u32, 0x7a6d76e9u32);
    rmd_step5_f4!(d, e, a, b, c, x[3], 14u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, d1, e1, a1, b1, c1, x[12], 9u32, 0x7a6d76e9u32);
    rmd_step5_f4!(c, d, e, a, b, x[7], 5u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, c1, d1, e1, a1, b1, x[2], 12u32, 0x7a6d76e9u32);
    rmd_step5_f4!(b, c, d, e, a, x[15], 6u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, b1, c1, d1, e1, a1, x[13], 9u32, 0x7a6d76e9u32);
    rmd_step5_f4!(a, b, c, d, e, x[14], 8u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, a1, b1, c1, d1, e1, x[9], 12u32, 0x7a6d76e9u32);
    rmd_step5_f4!(e, a, b, c, d, x[5], 6u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, e1, a1, b1, c1, d1, x[7], 5u32, 0x7a6d76e9u32);
    rmd_step5_f4!(d, e, a, b, c, x[6], 5u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, d1, e1, a1, b1, c1, x[10], 15u32, 0x7a6d76e9u32);
    rmd_step5_f4!(c, d, e, a, b, x[2], 12u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, c1, d1, e1, a1, b1, x[14], 8u32, 0x7a6d76e9u32);
    // round 5
    rmd_step5!(f5, b, c, d, e, a, x[4], 9u32, 0xa953fd4eu32);
    rmd_step5!(f1, b1, c1, d1, e1, a1, x[12], 8u32, 0x00000000u32);
    rmd_step5!(f5, a, b, c, d, e, x[0], 15u32, 0xa953fd4eu32);
    rmd_step5!(f1, a1, b1, c1, d1, e1, x[15], 5u32, 0x00000000u32);
    rmd_step5!(f5, e, a, b, c, d, x[5], 5u32, 0xa953fd4eu32);
    rmd_step5!(f1, e1, a1, b1, c1, d1, x[10], 12u32, 0x00000000u32);
    rmd_step5!(f5, d, e, a, b, c, x[9], 11u32, 0xa953fd4eu32);
    rmd_step5!(f1, d1, e1, a1, b1, c1, x[4], 9u32, 0x00000000u32);
    rmd_step5!(f5, c, d, e, a, b, x[7], 6u32, 0xa953fd4eu32);
    rmd_step5!(f1, c1, d1, e1, a1, b1, x[1], 12u32, 0x00000000u32);
    rmd_step5!(f5, b, c, d, e, a, x[12], 8u32, 0xa953fd4eu32);
    rmd_step5!(f1, b1, c1, d1, e1, a1, x[5], 5u32, 0x00000000u32);
    rmd_step5!(f5, a, b, c, d, e, x[2], 13u32, 0xa953fd4eu32);
    rmd_step5!(f1, a1, b1, c1, d1, e1, x[8], 14u32, 0x00000000u32);
    rmd_step5!(f5, e, a, b, c, d, x[10], 12u32, 0xa953fd4eu32);
    rmd_step5!(f1, e1, a1, b1, c1, d1, x[7], 6u32, 0x00000000u32);
    rmd_step5!(f5, d, e, a, b, c, x[14], 5u32, 0xa953fd4eu32);
    rmd_step5!(f1, d1, e1, a1, b1, c1, x[6], 8u32, 0x00000000u32);
    rmd_step5!(f5, c, d, e, a, b, x[1], 12u32, 0xa953fd4eu32);
    rmd_step5!(f1, c1, d1, e1, a1, b1, x[2], 13u32, 0x00000000u32);
    rmd_step5!(f5, b, c, d, e, a, x[3], 13u32, 0xa953fd4eu32);
    rmd_step5!(f1, b1, c1, d1, e1, a1, x[13], 6u32, 0x00000000u32);
    rmd_step5!(f5, a, b, c, d, e, x[8], 14u32, 0xa953fd4eu32);
    rmd_step5!(f1, a1, b1, c1, d1, e1, x[14], 5u32, 0x00000000u32);
    rmd_step5!(f5, e, a, b, c, d, x[11], 11u32, 0xa953fd4eu32);
    rmd_step5!(f1, e1, a1, b1, c1, d1, x[0], 15u32, 0x00000000u32);
    rmd_step5!(f5, d, e, a, b, c, x[6], 8u32, 0xa953fd4eu32);
    rmd_step5!(f1, d1, e1, a1, b1, c1, x[3], 13u32, 0x00000000u32);
    rmd_step5!(f5, c, d, e, a, b, x[15], 5u32, 0xa953fd4eu32);
    rmd_step5!(f1, c1, d1, e1, a1, b1, x[9], 11u32, 0x00000000u32);
    rmd_step5!(f5, b, c, d, e, a, x[13], 6u32, 0xa953fd4eu32);
    rmd_step5!(f1, b1, c1, d1, e1, a1, x[11], 11u32, 0x00000000u32);
    // combine results
    [
        d1.wrapping_add(c).wrapping_add(state[1]),
        state[2].wrapping_add(d).wrapping_add(e1),
        state[3].wrapping_add(e).wrapping_add(a1),
        state[4].wrapping_add(a).wrapping_add(b1),
        state[0].wrapping_add(b).wrapping_add(c1),
    ]
}

/// RIPEMD-256 core — fully unrolled scalar, left/right chains interleaved,
/// lane pair swapped after each round (C `tmp` swap).
fn rmd256_compress(state: &mut [u32; 8], block: *const u8) {
    let x: [u32; 16] = load_block_le32(block);
    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut a1 = state[4];
    let mut b1 = state[5];
    let mut c1 = state[6];
    let mut d1 = state[7];
    // round 1
    rmd_step4!(f1, a, b, c, d, x[0], 11u32, 0x00000000u32);
    rmd_step4_f4!(a1, b1, c1, d1, x[5], 8u32, 0x50a28be6u32);
    rmd_step4!(f1, d, a, b, c, x[1], 14u32, 0x00000000u32);
    rmd_step4_f4!(d1, a1, b1, c1, x[14], 9u32, 0x50a28be6u32);
    rmd_step4!(f1, c, d, a, b, x[2], 15u32, 0x00000000u32);
    rmd_step4_f4!(c1, d1, a1, b1, x[7], 9u32, 0x50a28be6u32);
    rmd_step4!(f1, b, c, d, a, x[3], 12u32, 0x00000000u32);
    rmd_step4_f4!(b1, c1, d1, a1, x[0], 11u32, 0x50a28be6u32);
    rmd_step4!(f1, a, b, c, d, x[4], 5u32, 0x00000000u32);
    rmd_step4_f4!(a1, b1, c1, d1, x[9], 13u32, 0x50a28be6u32);
    rmd_step4!(f1, d, a, b, c, x[5], 8u32, 0x00000000u32);
    rmd_step4_f4!(d1, a1, b1, c1, x[2], 15u32, 0x50a28be6u32);
    rmd_step4!(f1, c, d, a, b, x[6], 7u32, 0x00000000u32);
    rmd_step4_f4!(c1, d1, a1, b1, x[11], 15u32, 0x50a28be6u32);
    rmd_step4!(f1, b, c, d, a, x[7], 9u32, 0x00000000u32);
    rmd_step4_f4!(b1, c1, d1, a1, x[4], 5u32, 0x50a28be6u32);
    rmd_step4!(f1, a, b, c, d, x[8], 11u32, 0x00000000u32);
    rmd_step4_f4!(a1, b1, c1, d1, x[13], 7u32, 0x50a28be6u32);
    rmd_step4!(f1, d, a, b, c, x[9], 13u32, 0x00000000u32);
    rmd_step4_f4!(d1, a1, b1, c1, x[6], 7u32, 0x50a28be6u32);
    rmd_step4!(f1, c, d, a, b, x[10], 14u32, 0x00000000u32);
    rmd_step4_f4!(c1, d1, a1, b1, x[15], 8u32, 0x50a28be6u32);
    rmd_step4!(f1, b, c, d, a, x[11], 15u32, 0x00000000u32);
    rmd_step4_f4!(b1, c1, d1, a1, x[8], 11u32, 0x50a28be6u32);
    rmd_step4!(f1, a, b, c, d, x[12], 6u32, 0x00000000u32);
    rmd_step4_f4!(a1, b1, c1, d1, x[1], 14u32, 0x50a28be6u32);
    rmd_step4!(f1, d, a, b, c, x[13], 7u32, 0x00000000u32);
    rmd_step4_f4!(d1, a1, b1, c1, x[10], 14u32, 0x50a28be6u32);
    rmd_step4!(f1, c, d, a, b, x[14], 9u32, 0x00000000u32);
    rmd_step4_f4!(c1, d1, a1, b1, x[3], 12u32, 0x50a28be6u32);
    rmd_step4!(f1, b, c, d, a, x[15], 8u32, 0x00000000u32);
    rmd_step4_f4!(b1, c1, d1, a1, x[12], 6u32, 0x50a28be6u32);
    core::mem::swap(&mut a, &mut a1);
    // round 2
    rmd_step4!(f2, a, b, c, d, x[7], 7u32, 0x5a827999u32);
    rmd_step4!(f3, a1, b1, c1, d1, x[6], 9u32, 0x5c4dd124u32);
    rmd_step4!(f2, d, a, b, c, x[4], 6u32, 0x5a827999u32);
    rmd_step4!(f3, d1, a1, b1, c1, x[11], 13u32, 0x5c4dd124u32);
    rmd_step4!(f2, c, d, a, b, x[13], 8u32, 0x5a827999u32);
    rmd_step4!(f3, c1, d1, a1, b1, x[3], 15u32, 0x5c4dd124u32);
    rmd_step4!(f2, b, c, d, a, x[1], 13u32, 0x5a827999u32);
    rmd_step4!(f3, b1, c1, d1, a1, x[7], 7u32, 0x5c4dd124u32);
    rmd_step4!(f2, a, b, c, d, x[10], 11u32, 0x5a827999u32);
    rmd_step4!(f3, a1, b1, c1, d1, x[0], 12u32, 0x5c4dd124u32);
    rmd_step4!(f2, d, a, b, c, x[6], 9u32, 0x5a827999u32);
    rmd_step4!(f3, d1, a1, b1, c1, x[13], 8u32, 0x5c4dd124u32);
    rmd_step4!(f2, c, d, a, b, x[15], 7u32, 0x5a827999u32);
    rmd_step4!(f3, c1, d1, a1, b1, x[5], 9u32, 0x5c4dd124u32);
    rmd_step4!(f2, b, c, d, a, x[3], 15u32, 0x5a827999u32);
    rmd_step4!(f3, b1, c1, d1, a1, x[10], 11u32, 0x5c4dd124u32);
    rmd_step4!(f2, a, b, c, d, x[12], 7u32, 0x5a827999u32);
    rmd_step4!(f3, a1, b1, c1, d1, x[14], 7u32, 0x5c4dd124u32);
    rmd_step4!(f2, d, a, b, c, x[0], 12u32, 0x5a827999u32);
    rmd_step4!(f3, d1, a1, b1, c1, x[15], 7u32, 0x5c4dd124u32);
    rmd_step4!(f2, c, d, a, b, x[9], 15u32, 0x5a827999u32);
    rmd_step4!(f3, c1, d1, a1, b1, x[8], 12u32, 0x5c4dd124u32);
    rmd_step4!(f2, b, c, d, a, x[5], 9u32, 0x5a827999u32);
    rmd_step4!(f3, b1, c1, d1, a1, x[12], 7u32, 0x5c4dd124u32);
    rmd_step4!(f2, a, b, c, d, x[2], 11u32, 0x5a827999u32);
    rmd_step4!(f3, a1, b1, c1, d1, x[4], 6u32, 0x5c4dd124u32);
    rmd_step4!(f2, d, a, b, c, x[14], 7u32, 0x5a827999u32);
    rmd_step4!(f3, d1, a1, b1, c1, x[9], 15u32, 0x5c4dd124u32);
    rmd_step4!(f2, c, d, a, b, x[11], 13u32, 0x5a827999u32);
    rmd_step4!(f3, c1, d1, a1, b1, x[1], 13u32, 0x5c4dd124u32);
    rmd_step4!(f2, b, c, d, a, x[8], 12u32, 0x5a827999u32);
    rmd_step4!(f3, b1, c1, d1, a1, x[2], 11u32, 0x5c4dd124u32);
    core::mem::swap(&mut b, &mut b1);
    // round 3
    rmd_step4!(f3, a, b, c, d, x[3], 11u32, 0x6ed9eba1u32);
    rmd_step4!(f2, a1, b1, c1, d1, x[15], 9u32, 0x6d703ef3u32);
    rmd_step4!(f3, d, a, b, c, x[10], 13u32, 0x6ed9eba1u32);
    rmd_step4!(f2, d1, a1, b1, c1, x[5], 7u32, 0x6d703ef3u32);
    rmd_step4!(f3, c, d, a, b, x[14], 6u32, 0x6ed9eba1u32);
    rmd_step4!(f2, c1, d1, a1, b1, x[1], 15u32, 0x6d703ef3u32);
    rmd_step4!(f3, b, c, d, a, x[4], 7u32, 0x6ed9eba1u32);
    rmd_step4!(f2, b1, c1, d1, a1, x[3], 11u32, 0x6d703ef3u32);
    rmd_step4!(f3, a, b, c, d, x[9], 14u32, 0x6ed9eba1u32);
    rmd_step4!(f2, a1, b1, c1, d1, x[7], 8u32, 0x6d703ef3u32);
    rmd_step4!(f3, d, a, b, c, x[15], 9u32, 0x6ed9eba1u32);
    rmd_step4!(f2, d1, a1, b1, c1, x[14], 6u32, 0x6d703ef3u32);
    rmd_step4!(f3, c, d, a, b, x[8], 13u32, 0x6ed9eba1u32);
    rmd_step4!(f2, c1, d1, a1, b1, x[6], 6u32, 0x6d703ef3u32);
    rmd_step4!(f3, b, c, d, a, x[1], 15u32, 0x6ed9eba1u32);
    rmd_step4!(f2, b1, c1, d1, a1, x[9], 14u32, 0x6d703ef3u32);
    rmd_step4!(f3, a, b, c, d, x[2], 14u32, 0x6ed9eba1u32);
    rmd_step4!(f2, a1, b1, c1, d1, x[11], 12u32, 0x6d703ef3u32);
    rmd_step4!(f3, d, a, b, c, x[7], 8u32, 0x6ed9eba1u32);
    rmd_step4!(f2, d1, a1, b1, c1, x[8], 13u32, 0x6d703ef3u32);
    rmd_step4!(f3, c, d, a, b, x[0], 13u32, 0x6ed9eba1u32);
    rmd_step4!(f2, c1, d1, a1, b1, x[12], 5u32, 0x6d703ef3u32);
    rmd_step4!(f3, b, c, d, a, x[6], 6u32, 0x6ed9eba1u32);
    rmd_step4!(f2, b1, c1, d1, a1, x[2], 14u32, 0x6d703ef3u32);
    rmd_step4!(f3, a, b, c, d, x[13], 5u32, 0x6ed9eba1u32);
    rmd_step4!(f2, a1, b1, c1, d1, x[10], 13u32, 0x6d703ef3u32);
    rmd_step4!(f3, d, a, b, c, x[11], 12u32, 0x6ed9eba1u32);
    rmd_step4!(f2, d1, a1, b1, c1, x[0], 13u32, 0x6d703ef3u32);
    rmd_step4!(f3, c, d, a, b, x[5], 7u32, 0x6ed9eba1u32);
    rmd_step4!(f2, c1, d1, a1, b1, x[4], 7u32, 0x6d703ef3u32);
    rmd_step4!(f3, b, c, d, a, x[12], 5u32, 0x6ed9eba1u32);
    rmd_step4!(f2, b1, c1, d1, a1, x[13], 5u32, 0x6d703ef3u32);
    core::mem::swap(&mut c, &mut c1);
    // round 4
    rmd_step4_f4!(a, b, c, d, x[1], 11u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, a1, b1, c1, d1, x[8], 15u32, 0x00000000u32);
    rmd_step4_f4!(d, a, b, c, x[9], 12u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, d1, a1, b1, c1, x[6], 5u32, 0x00000000u32);
    rmd_step4_f4!(c, d, a, b, x[11], 14u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, c1, d1, a1, b1, x[4], 8u32, 0x00000000u32);
    rmd_step4_f4!(b, c, d, a, x[10], 15u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, b1, c1, d1, a1, x[1], 11u32, 0x00000000u32);
    rmd_step4_f4!(a, b, c, d, x[0], 14u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, a1, b1, c1, d1, x[3], 14u32, 0x00000000u32);
    rmd_step4_f4!(d, a, b, c, x[8], 15u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, d1, a1, b1, c1, x[11], 14u32, 0x00000000u32);
    rmd_step4_f4!(c, d, a, b, x[12], 9u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, c1, d1, a1, b1, x[15], 6u32, 0x00000000u32);
    rmd_step4_f4!(b, c, d, a, x[4], 8u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, b1, c1, d1, a1, x[0], 14u32, 0x00000000u32);
    rmd_step4_f4!(a, b, c, d, x[13], 9u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, a1, b1, c1, d1, x[5], 6u32, 0x00000000u32);
    rmd_step4_f4!(d, a, b, c, x[3], 14u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, d1, a1, b1, c1, x[12], 9u32, 0x00000000u32);
    rmd_step4_f4!(c, d, a, b, x[7], 5u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, c1, d1, a1, b1, x[2], 12u32, 0x00000000u32);
    rmd_step4_f4!(b, c, d, a, x[15], 6u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, b1, c1, d1, a1, x[13], 9u32, 0x00000000u32);
    rmd_step4_f4!(a, b, c, d, x[14], 8u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, a1, b1, c1, d1, x[9], 12u32, 0x00000000u32);
    rmd_step4_f4!(d, a, b, c, x[5], 6u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, d1, a1, b1, c1, x[7], 5u32, 0x00000000u32);
    rmd_step4_f4!(c, d, a, b, x[6], 5u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, c1, d1, a1, b1, x[10], 15u32, 0x00000000u32);
    rmd_step4_f4!(b, c, d, a, x[2], 12u32, 0x8f1bbcdcu32);
    rmd_step4!(f1, b1, c1, d1, a1, x[14], 8u32, 0x00000000u32);
    core::mem::swap(&mut d, &mut d1);
    // combine results
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(a1);
    state[5] = state[5].wrapping_add(b1);
    state[6] = state[6].wrapping_add(c1);
    state[7] = state[7].wrapping_add(d1);
}

/// RIPEMD-320 core — fully unrolled scalar, left/right chains interleaved,
/// lane pair swapped after each round (C `tmp` swap).
fn rmd320_compress(state: &mut [u32; 10], block: *const u8) {
    let x: [u32; 16] = load_block_le32(block);
    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut a1 = state[5];
    let mut b1 = state[6];
    let mut c1 = state[7];
    let mut d1 = state[8];
    let mut e1 = state[9];
    // round 1
    rmd_step5!(f1, a, b, c, d, e, x[0], 11u32, 0x00000000u32);
    rmd_step5!(f5, a1, b1, c1, d1, e1, x[5], 8u32, 0x50a28be6u32);
    rmd_step5!(f1, e, a, b, c, d, x[1], 14u32, 0x00000000u32);
    rmd_step5!(f5, e1, a1, b1, c1, d1, x[14], 9u32, 0x50a28be6u32);
    rmd_step5!(f1, d, e, a, b, c, x[2], 15u32, 0x00000000u32);
    rmd_step5!(f5, d1, e1, a1, b1, c1, x[7], 9u32, 0x50a28be6u32);
    rmd_step5!(f1, c, d, e, a, b, x[3], 12u32, 0x00000000u32);
    rmd_step5!(f5, c1, d1, e1, a1, b1, x[0], 11u32, 0x50a28be6u32);
    rmd_step5!(f1, b, c, d, e, a, x[4], 5u32, 0x00000000u32);
    rmd_step5!(f5, b1, c1, d1, e1, a1, x[9], 13u32, 0x50a28be6u32);
    rmd_step5!(f1, a, b, c, d, e, x[5], 8u32, 0x00000000u32);
    rmd_step5!(f5, a1, b1, c1, d1, e1, x[2], 15u32, 0x50a28be6u32);
    rmd_step5!(f1, e, a, b, c, d, x[6], 7u32, 0x00000000u32);
    rmd_step5!(f5, e1, a1, b1, c1, d1, x[11], 15u32, 0x50a28be6u32);
    rmd_step5!(f1, d, e, a, b, c, x[7], 9u32, 0x00000000u32);
    rmd_step5!(f5, d1, e1, a1, b1, c1, x[4], 5u32, 0x50a28be6u32);
    rmd_step5!(f1, c, d, e, a, b, x[8], 11u32, 0x00000000u32);
    rmd_step5!(f5, c1, d1, e1, a1, b1, x[13], 7u32, 0x50a28be6u32);
    rmd_step5!(f1, b, c, d, e, a, x[9], 13u32, 0x00000000u32);
    rmd_step5!(f5, b1, c1, d1, e1, a1, x[6], 7u32, 0x50a28be6u32);
    rmd_step5!(f1, a, b, c, d, e, x[10], 14u32, 0x00000000u32);
    rmd_step5!(f5, a1, b1, c1, d1, e1, x[15], 8u32, 0x50a28be6u32);
    rmd_step5!(f1, e, a, b, c, d, x[11], 15u32, 0x00000000u32);
    rmd_step5!(f5, e1, a1, b1, c1, d1, x[8], 11u32, 0x50a28be6u32);
    rmd_step5!(f1, d, e, a, b, c, x[12], 6u32, 0x00000000u32);
    rmd_step5!(f5, d1, e1, a1, b1, c1, x[1], 14u32, 0x50a28be6u32);
    rmd_step5!(f1, c, d, e, a, b, x[13], 7u32, 0x00000000u32);
    rmd_step5!(f5, c1, d1, e1, a1, b1, x[10], 14u32, 0x50a28be6u32);
    rmd_step5!(f1, b, c, d, e, a, x[14], 9u32, 0x00000000u32);
    rmd_step5!(f5, b1, c1, d1, e1, a1, x[3], 12u32, 0x50a28be6u32);
    rmd_step5!(f1, a, b, c, d, e, x[15], 8u32, 0x00000000u32);
    rmd_step5!(f5, a1, b1, c1, d1, e1, x[12], 6u32, 0x50a28be6u32);
    core::mem::swap(&mut a, &mut a1);
    // round 2
    rmd_step5!(f2, e, a, b, c, d, x[7], 7u32, 0x5a827999u32);
    rmd_step5_f4!(e1, a1, b1, c1, d1, x[6], 9u32, 0x5c4dd124u32);
    rmd_step5!(f2, d, e, a, b, c, x[4], 6u32, 0x5a827999u32);
    rmd_step5_f4!(d1, e1, a1, b1, c1, x[11], 13u32, 0x5c4dd124u32);
    rmd_step5!(f2, c, d, e, a, b, x[13], 8u32, 0x5a827999u32);
    rmd_step5_f4!(c1, d1, e1, a1, b1, x[3], 15u32, 0x5c4dd124u32);
    rmd_step5!(f2, b, c, d, e, a, x[1], 13u32, 0x5a827999u32);
    rmd_step5_f4!(b1, c1, d1, e1, a1, x[7], 7u32, 0x5c4dd124u32);
    rmd_step5!(f2, a, b, c, d, e, x[10], 11u32, 0x5a827999u32);
    rmd_step5_f4!(a1, b1, c1, d1, e1, x[0], 12u32, 0x5c4dd124u32);
    rmd_step5!(f2, e, a, b, c, d, x[6], 9u32, 0x5a827999u32);
    rmd_step5_f4!(e1, a1, b1, c1, d1, x[13], 8u32, 0x5c4dd124u32);
    rmd_step5!(f2, d, e, a, b, c, x[15], 7u32, 0x5a827999u32);
    rmd_step5_f4!(d1, e1, a1, b1, c1, x[5], 9u32, 0x5c4dd124u32);
    rmd_step5!(f2, c, d, e, a, b, x[3], 15u32, 0x5a827999u32);
    rmd_step5_f4!(c1, d1, e1, a1, b1, x[10], 11u32, 0x5c4dd124u32);
    rmd_step5!(f2, b, c, d, e, a, x[12], 7u32, 0x5a827999u32);
    rmd_step5_f4!(b1, c1, d1, e1, a1, x[14], 7u32, 0x5c4dd124u32);
    rmd_step5!(f2, a, b, c, d, e, x[0], 12u32, 0x5a827999u32);
    rmd_step5_f4!(a1, b1, c1, d1, e1, x[15], 7u32, 0x5c4dd124u32);
    rmd_step5!(f2, e, a, b, c, d, x[9], 15u32, 0x5a827999u32);
    rmd_step5_f4!(e1, a1, b1, c1, d1, x[8], 12u32, 0x5c4dd124u32);
    rmd_step5!(f2, d, e, a, b, c, x[5], 9u32, 0x5a827999u32);
    rmd_step5_f4!(d1, e1, a1, b1, c1, x[12], 7u32, 0x5c4dd124u32);
    rmd_step5!(f2, c, d, e, a, b, x[2], 11u32, 0x5a827999u32);
    rmd_step5_f4!(c1, d1, e1, a1, b1, x[4], 6u32, 0x5c4dd124u32);
    rmd_step5!(f2, b, c, d, e, a, x[14], 7u32, 0x5a827999u32);
    rmd_step5_f4!(b1, c1, d1, e1, a1, x[9], 15u32, 0x5c4dd124u32);
    rmd_step5!(f2, a, b, c, d, e, x[11], 13u32, 0x5a827999u32);
    rmd_step5_f4!(a1, b1, c1, d1, e1, x[1], 13u32, 0x5c4dd124u32);
    rmd_step5!(f2, e, a, b, c, d, x[8], 12u32, 0x5a827999u32);
    rmd_step5_f4!(e1, a1, b1, c1, d1, x[2], 11u32, 0x5c4dd124u32);
    core::mem::swap(&mut b, &mut b1);
    // round 3
    rmd_step5!(f3, d, e, a, b, c, x[3], 11u32, 0x6ed9eba1u32);
    rmd_step5!(f3, d1, e1, a1, b1, c1, x[15], 9u32, 0x6d703ef3u32);
    rmd_step5!(f3, c, d, e, a, b, x[10], 13u32, 0x6ed9eba1u32);
    rmd_step5!(f3, c1, d1, e1, a1, b1, x[5], 7u32, 0x6d703ef3u32);
    rmd_step5!(f3, b, c, d, e, a, x[14], 6u32, 0x6ed9eba1u32);
    rmd_step5!(f3, b1, c1, d1, e1, a1, x[1], 15u32, 0x6d703ef3u32);
    rmd_step5!(f3, a, b, c, d, e, x[4], 7u32, 0x6ed9eba1u32);
    rmd_step5!(f3, a1, b1, c1, d1, e1, x[3], 11u32, 0x6d703ef3u32);
    rmd_step5!(f3, e, a, b, c, d, x[9], 14u32, 0x6ed9eba1u32);
    rmd_step5!(f3, e1, a1, b1, c1, d1, x[7], 8u32, 0x6d703ef3u32);
    rmd_step5!(f3, d, e, a, b, c, x[15], 9u32, 0x6ed9eba1u32);
    rmd_step5!(f3, d1, e1, a1, b1, c1, x[14], 6u32, 0x6d703ef3u32);
    rmd_step5!(f3, c, d, e, a, b, x[8], 13u32, 0x6ed9eba1u32);
    rmd_step5!(f3, c1, d1, e1, a1, b1, x[6], 6u32, 0x6d703ef3u32);
    rmd_step5!(f3, b, c, d, e, a, x[1], 15u32, 0x6ed9eba1u32);
    rmd_step5!(f3, b1, c1, d1, e1, a1, x[9], 14u32, 0x6d703ef3u32);
    rmd_step5!(f3, a, b, c, d, e, x[2], 14u32, 0x6ed9eba1u32);
    rmd_step5!(f3, a1, b1, c1, d1, e1, x[11], 12u32, 0x6d703ef3u32);
    rmd_step5!(f3, e, a, b, c, d, x[7], 8u32, 0x6ed9eba1u32);
    rmd_step5!(f3, e1, a1, b1, c1, d1, x[8], 13u32, 0x6d703ef3u32);
    rmd_step5!(f3, d, e, a, b, c, x[0], 13u32, 0x6ed9eba1u32);
    rmd_step5!(f3, d1, e1, a1, b1, c1, x[12], 5u32, 0x6d703ef3u32);
    rmd_step5!(f3, c, d, e, a, b, x[6], 6u32, 0x6ed9eba1u32);
    rmd_step5!(f3, c1, d1, e1, a1, b1, x[2], 14u32, 0x6d703ef3u32);
    rmd_step5!(f3, b, c, d, e, a, x[13], 5u32, 0x6ed9eba1u32);
    rmd_step5!(f3, b1, c1, d1, e1, a1, x[10], 13u32, 0x6d703ef3u32);
    rmd_step5!(f3, a, b, c, d, e, x[11], 12u32, 0x6ed9eba1u32);
    rmd_step5!(f3, a1, b1, c1, d1, e1, x[0], 13u32, 0x6d703ef3u32);
    rmd_step5!(f3, e, a, b, c, d, x[5], 7u32, 0x6ed9eba1u32);
    rmd_step5!(f3, e1, a1, b1, c1, d1, x[4], 7u32, 0x6d703ef3u32);
    rmd_step5!(f3, d, e, a, b, c, x[12], 5u32, 0x6ed9eba1u32);
    rmd_step5!(f3, d1, e1, a1, b1, c1, x[13], 5u32, 0x6d703ef3u32);
    core::mem::swap(&mut c, &mut c1);
    // round 4
    rmd_step5_f4!(c, d, e, a, b, x[1], 11u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, c1, d1, e1, a1, b1, x[8], 15u32, 0x7a6d76e9u32);
    rmd_step5_f4!(b, c, d, e, a, x[9], 12u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, b1, c1, d1, e1, a1, x[6], 5u32, 0x7a6d76e9u32);
    rmd_step5_f4!(a, b, c, d, e, x[11], 14u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, a1, b1, c1, d1, e1, x[4], 8u32, 0x7a6d76e9u32);
    rmd_step5_f4!(e, a, b, c, d, x[10], 15u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, e1, a1, b1, c1, d1, x[1], 11u32, 0x7a6d76e9u32);
    rmd_step5_f4!(d, e, a, b, c, x[0], 14u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, d1, e1, a1, b1, c1, x[3], 14u32, 0x7a6d76e9u32);
    rmd_step5_f4!(c, d, e, a, b, x[8], 15u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, c1, d1, e1, a1, b1, x[11], 14u32, 0x7a6d76e9u32);
    rmd_step5_f4!(b, c, d, e, a, x[12], 9u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, b1, c1, d1, e1, a1, x[15], 6u32, 0x7a6d76e9u32);
    rmd_step5_f4!(a, b, c, d, e, x[4], 8u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, a1, b1, c1, d1, e1, x[0], 14u32, 0x7a6d76e9u32);
    rmd_step5_f4!(e, a, b, c, d, x[13], 9u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, e1, a1, b1, c1, d1, x[5], 6u32, 0x7a6d76e9u32);
    rmd_step5_f4!(d, e, a, b, c, x[3], 14u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, d1, e1, a1, b1, c1, x[12], 9u32, 0x7a6d76e9u32);
    rmd_step5_f4!(c, d, e, a, b, x[7], 5u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, c1, d1, e1, a1, b1, x[2], 12u32, 0x7a6d76e9u32);
    rmd_step5_f4!(b, c, d, e, a, x[15], 6u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, b1, c1, d1, e1, a1, x[13], 9u32, 0x7a6d76e9u32);
    rmd_step5_f4!(a, b, c, d, e, x[14], 8u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, a1, b1, c1, d1, e1, x[9], 12u32, 0x7a6d76e9u32);
    rmd_step5_f4!(e, a, b, c, d, x[5], 6u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, e1, a1, b1, c1, d1, x[7], 5u32, 0x7a6d76e9u32);
    rmd_step5_f4!(d, e, a, b, c, x[6], 5u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, d1, e1, a1, b1, c1, x[10], 15u32, 0x7a6d76e9u32);
    rmd_step5_f4!(c, d, e, a, b, x[2], 12u32, 0x8f1bbcdcu32);
    rmd_step5!(f2, c1, d1, e1, a1, b1, x[14], 8u32, 0x7a6d76e9u32);
    core::mem::swap(&mut d, &mut d1);
    // round 5
    rmd_step5!(f5, b, c, d, e, a, x[4], 9u32, 0xa953fd4eu32);
    rmd_step5!(f1, b1, c1, d1, e1, a1, x[12], 8u32, 0x00000000u32);
    rmd_step5!(f5, a, b, c, d, e, x[0], 15u32, 0xa953fd4eu32);
    rmd_step5!(f1, a1, b1, c1, d1, e1, x[15], 5u32, 0x00000000u32);
    rmd_step5!(f5, e, a, b, c, d, x[5], 5u32, 0xa953fd4eu32);
    rmd_step5!(f1, e1, a1, b1, c1, d1, x[10], 12u32, 0x00000000u32);
    rmd_step5!(f5, d, e, a, b, c, x[9], 11u32, 0xa953fd4eu32);
    rmd_step5!(f1, d1, e1, a1, b1, c1, x[4], 9u32, 0x00000000u32);
    rmd_step5!(f5, c, d, e, a, b, x[7], 6u32, 0xa953fd4eu32);
    rmd_step5!(f1, c1, d1, e1, a1, b1, x[1], 12u32, 0x00000000u32);
    rmd_step5!(f5, b, c, d, e, a, x[12], 8u32, 0xa953fd4eu32);
    rmd_step5!(f1, b1, c1, d1, e1, a1, x[5], 5u32, 0x00000000u32);
    rmd_step5!(f5, a, b, c, d, e, x[2], 13u32, 0xa953fd4eu32);
    rmd_step5!(f1, a1, b1, c1, d1, e1, x[8], 14u32, 0x00000000u32);
    rmd_step5!(f5, e, a, b, c, d, x[10], 12u32, 0xa953fd4eu32);
    rmd_step5!(f1, e1, a1, b1, c1, d1, x[7], 6u32, 0x00000000u32);
    rmd_step5!(f5, d, e, a, b, c, x[14], 5u32, 0xa953fd4eu32);
    rmd_step5!(f1, d1, e1, a1, b1, c1, x[6], 8u32, 0x00000000u32);
    rmd_step5!(f5, c, d, e, a, b, x[1], 12u32, 0xa953fd4eu32);
    rmd_step5!(f1, c1, d1, e1, a1, b1, x[2], 13u32, 0x00000000u32);
    rmd_step5!(f5, b, c, d, e, a, x[3], 13u32, 0xa953fd4eu32);
    rmd_step5!(f1, b1, c1, d1, e1, a1, x[13], 6u32, 0x00000000u32);
    rmd_step5!(f5, a, b, c, d, e, x[8], 14u32, 0xa953fd4eu32);
    rmd_step5!(f1, a1, b1, c1, d1, e1, x[14], 5u32, 0x00000000u32);
    rmd_step5!(f5, e, a, b, c, d, x[11], 11u32, 0xa953fd4eu32);
    rmd_step5!(f1, e1, a1, b1, c1, d1, x[0], 15u32, 0x00000000u32);
    rmd_step5!(f5, d, e, a, b, c, x[6], 8u32, 0xa953fd4eu32);
    rmd_step5!(f1, d1, e1, a1, b1, c1, x[3], 13u32, 0x00000000u32);
    rmd_step5!(f5, c, d, e, a, b, x[15], 5u32, 0xa953fd4eu32);
    rmd_step5!(f1, c1, d1, e1, a1, b1, x[9], 11u32, 0x00000000u32);
    rmd_step5!(f5, b, c, d, e, a, x[13], 6u32, 0xa953fd4eu32);
    rmd_step5!(f1, b1, c1, d1, e1, a1, x[11], 11u32, 0x00000000u32);
    core::mem::swap(&mut e, &mut e1);
    // combine results
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(a1);
    state[6] = state[6].wrapping_add(b1);
    state[7] = state[7].wrapping_add(c1);
    state[8] = state[8].wrapping_add(d1);
    state[9] = state[9].wrapping_add(e1);
}

// ---- streaming (ltc HASH_PROCESS pattern, LE words, LE64 bit length) ----

fn rmd128_init_desc(md: &mut HashState) -> i32 {
    let st = md.as_typed::<Rmd128State>();
    st.length = 0;
    st.state = RMD128_IV;
    st.curlen = 0;
    CRYPT_OK
}
fn rmd160_init_desc(md: &mut HashState) -> i32 {
    let st = md.as_typed::<Rmd160State>();
    st.length = 0;
    st.state = RMD160_IV;
    st.curlen = 0;
    CRYPT_OK
}
fn rmd256_init_desc(md: &mut HashState) -> i32 {
    let st = md.as_typed::<Rmd256State>();
    st.length = 0;
    st.state = RMD256_IV;
    st.curlen = 0;
    CRYPT_OK
}
fn rmd320_init_desc(md: &mut HashState) -> i32 {
    let st = md.as_typed::<Rmd320State>();
    st.length = 0;
    st.state = RMD320_IV;
    st.curlen = 0;
    CRYPT_OK
}

fn rmd128_process_desc(md: &mut HashState, in_: *const u8, inlen: usize) -> i32 {
    let st = md.as_typed::<Rmd128State>();
    if (st.curlen as usize) > 64 {
        return CRYPT_INVALID_ARG;
    }
    let mut in_ = in_;
    let mut inlen = inlen;
    if st.curlen == 64 {
        if inlen == 0 {
            return CRYPT_OK;
        }
        rmd128_compress(&mut st.state, st.buf.as_ptr());
        st.length += 8 * 64;
        st.curlen = 0;
    }
    if st.curlen != 0 {
        let n = (64 - st.curlen as usize).min(inlen);
        unsafe { core::ptr::copy_nonoverlapping(in_, st.buf.as_mut_ptr().add(st.curlen as usize), n) };
        st.curlen += n as u32;
        if st.curlen < 64 {
            return CRYPT_OK;
        }
        rmd128_compress(&mut st.state, st.buf.as_ptr());
        st.length += 8 * 64;
        st.curlen = 0;
        in_ = unsafe { in_.add(n) };
        inlen -= n;
    }
    if inlen >= 64 {
        let blocks = inlen >> 6;
        st.length += (blocks as u64) * 512;
        for _ in 0..blocks {
            rmd128_compress(&mut st.state, in_);
            in_ = unsafe { in_.add(64) };
        }
        inlen &= 63;
    }
    if inlen != 0 {
        unsafe { core::ptr::copy_nonoverlapping(in_, st.buf.as_mut_ptr(), inlen) };
        st.curlen = inlen as u32;
    }
    CRYPT_OK
}
fn rmd128_done_desc(md: &mut HashState, out: *mut u8) -> i32 {
    let st = md.as_typed::<Rmd128State>();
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
        rmd128_compress(&mut st.state, st.buf.as_ptr());
        st.curlen = 0;
    }
    while (st.curlen as usize) < 56 {
        st.buf[st.curlen as usize] = 0;
        st.curlen += 1;
    }
    let bits = st.length;
    for i in 0..8usize {
        st.buf[56 + i] = (bits >> (8 * i)) as u8;
    }
    rmd128_compress(&mut st.state, st.buf.as_ptr());
    for i in 0..4usize {
        let v = st.state[i];
        unsafe {
            *out.add(4 * i) = v as u8;
            *out.add(4 * i + 1) = (v >> 8) as u8;
            *out.add(4 * i + 2) = (v >> 16) as u8;
            *out.add(4 * i + 3) = (v >> 24) as u8;
        }
    }
    CRYPT_OK
}

fn rmd160_process_desc(md: &mut HashState, in_: *const u8, inlen: usize) -> i32 {
    let st = md.as_typed::<Rmd160State>();
    if (st.curlen as usize) > 64 {
        return CRYPT_INVALID_ARG;
    }
    let mut in_ = in_;
    let mut inlen = inlen;
    let mut s = st.state;
    if st.curlen == 64 {
        if inlen == 0 {
            return CRYPT_OK;
        }
        s = rmd160_compress(s, st.buf.as_ptr());
        st.length += 8 * 64;
        st.curlen = 0;
    }
    if st.curlen != 0 {
        let n = (64 - st.curlen as usize).min(inlen);
        unsafe { core::ptr::copy_nonoverlapping(in_, st.buf.as_mut_ptr().add(st.curlen as usize), n) };
        st.curlen += n as u32;
        if st.curlen < 64 {
            st.state = s;
            return CRYPT_OK;
        }
        s = rmd160_compress(s, st.buf.as_ptr());
        st.length += 8 * 64;
        st.curlen = 0;
        in_ = unsafe { in_.add(n) };
        inlen -= n;
    }
    if inlen >= 64 {
        let blocks = inlen >> 6;
        st.length += (blocks as u64) * 512;
        for _ in 0..blocks {
            s = rmd160_compress(s, in_);
            in_ = unsafe { in_.add(64) };
        }
        inlen &= 63;
    }
    if inlen != 0 {
        unsafe { core::ptr::copy_nonoverlapping(in_, st.buf.as_mut_ptr(), inlen) };
        st.curlen = inlen as u32;
    }
    st.state = s;
    CRYPT_OK
}
fn rmd160_done_desc(md: &mut HashState, out: *mut u8) -> i32 {
    let st = md.as_typed::<Rmd160State>();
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
        st.state = rmd160_compress(st.state, st.buf.as_ptr());
        st.curlen = 0;
    }
    while (st.curlen as usize) < 56 {
        st.buf[st.curlen as usize] = 0;
        st.curlen += 1;
    }
    let bits = st.length;
    for i in 0..8usize {
        st.buf[56 + i] = (bits >> (8 * i)) as u8;
    }
    st.state = rmd160_compress(st.state, st.buf.as_ptr());
    for i in 0..5usize {
        let v = st.state[i];
        unsafe {
            *out.add(4 * i) = v as u8;
            *out.add(4 * i + 1) = (v >> 8) as u8;
            *out.add(4 * i + 2) = (v >> 16) as u8;
            *out.add(4 * i + 3) = (v >> 24) as u8;
        }
    }
    CRYPT_OK
}

fn rmd256_process_desc(md: &mut HashState, in_: *const u8, inlen: usize) -> i32 {
    let st = md.as_typed::<Rmd256State>();
    if (st.curlen as usize) > 64 {
        return CRYPT_INVALID_ARG;
    }
    let mut in_ = in_;
    let mut inlen = inlen;
    if st.curlen == 64 {
        if inlen == 0 {
            return CRYPT_OK;
        }
        rmd256_compress(&mut st.state, st.buf.as_ptr());
        st.length += 8 * 64;
        st.curlen = 0;
    }
    if st.curlen != 0 {
        let n = (64 - st.curlen as usize).min(inlen);
        unsafe { core::ptr::copy_nonoverlapping(in_, st.buf.as_mut_ptr().add(st.curlen as usize), n) };
        st.curlen += n as u32;
        if st.curlen < 64 {
            return CRYPT_OK;
        }
        rmd256_compress(&mut st.state, st.buf.as_ptr());
        st.length += 8 * 64;
        st.curlen = 0;
        in_ = unsafe { in_.add(n) };
        inlen -= n;
    }
    if inlen >= 64 {
        let blocks = inlen >> 6;
        st.length += (blocks as u64) * 512;
        for _ in 0..blocks {
            rmd256_compress(&mut st.state, in_);
            in_ = unsafe { in_.add(64) };
        }
        inlen &= 63;
    }
    if inlen != 0 {
        unsafe { core::ptr::copy_nonoverlapping(in_, st.buf.as_mut_ptr(), inlen) };
        st.curlen = inlen as u32;
    }
    CRYPT_OK
}
fn rmd256_done_desc(md: &mut HashState, out: *mut u8) -> i32 {
    let st = md.as_typed::<Rmd256State>();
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
        rmd256_compress(&mut st.state, st.buf.as_ptr());
        st.curlen = 0;
    }
    while (st.curlen as usize) < 56 {
        st.buf[st.curlen as usize] = 0;
        st.curlen += 1;
    }
    let bits = st.length;
    for i in 0..8usize {
        st.buf[56 + i] = (bits >> (8 * i)) as u8;
    }
    rmd256_compress(&mut st.state, st.buf.as_ptr());
    for i in 0..8usize {
        let v = st.state[i];
        unsafe {
            *out.add(4 * i) = v as u8;
            *out.add(4 * i + 1) = (v >> 8) as u8;
            *out.add(4 * i + 2) = (v >> 16) as u8;
            *out.add(4 * i + 3) = (v >> 24) as u8;
        }
    }
    CRYPT_OK
}

fn rmd320_process_desc(md: &mut HashState, in_: *const u8, inlen: usize) -> i32 {
    let st = md.as_typed::<Rmd320State>();
    if (st.curlen as usize) > 64 {
        return CRYPT_INVALID_ARG;
    }
    let mut in_ = in_;
    let mut inlen = inlen;
    if st.curlen == 64 {
        if inlen == 0 {
            return CRYPT_OK;
        }
        rmd320_compress(&mut st.state, st.buf.as_ptr());
        st.length += 8 * 64;
        st.curlen = 0;
    }
    if st.curlen != 0 {
        let n = (64 - st.curlen as usize).min(inlen);
        unsafe { core::ptr::copy_nonoverlapping(in_, st.buf.as_mut_ptr().add(st.curlen as usize), n) };
        st.curlen += n as u32;
        if st.curlen < 64 {
            return CRYPT_OK;
        }
        rmd320_compress(&mut st.state, st.buf.as_ptr());
        st.length += 8 * 64;
        st.curlen = 0;
        in_ = unsafe { in_.add(n) };
        inlen -= n;
    }
    if inlen >= 64 {
        let blocks = inlen >> 6;
        st.length += (blocks as u64) * 512;
        for _ in 0..blocks {
            rmd320_compress(&mut st.state, in_);
            in_ = unsafe { in_.add(64) };
        }
        inlen &= 63;
    }
    if inlen != 0 {
        unsafe { core::ptr::copy_nonoverlapping(in_, st.buf.as_mut_ptr(), inlen) };
        st.curlen = inlen as u32;
    }
    CRYPT_OK
}
fn rmd320_done_desc(md: &mut HashState, out: *mut u8) -> i32 {
    let st = md.as_typed::<Rmd320State>();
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
        rmd320_compress(&mut st.state, st.buf.as_ptr());
        st.curlen = 0;
    }
    while (st.curlen as usize) < 56 {
        st.buf[st.curlen as usize] = 0;
        st.curlen += 1;
    }
    let bits = st.length;
    for i in 0..8usize {
        st.buf[56 + i] = (bits >> (8 * i)) as u8;
    }
    rmd320_compress(&mut st.state, st.buf.as_ptr());
    for i in 0..10usize {
        let v = st.state[i];
        unsafe {
            *out.add(4 * i) = v as u8;
            *out.add(4 * i + 1) = (v >> 8) as u8;
            *out.add(4 * i + 2) = (v >> 16) as u8;
            *out.add(4 * i + 3) = (v >> 24) as u8;
        }
    }
    CRYPT_OK
}

static RMD128_DESC: LtcDescriptor = LtcDescriptor {
    hashsize: 16,
    blocksize: 64,
    init: rmd128_init_desc,
    process: rmd128_process_desc,
    done: rmd128_done_desc,
};
static RMD160_DESC: LtcDescriptor = LtcDescriptor {
    hashsize: 20,
    blocksize: 64,
    init: rmd160_init_desc,
    process: rmd160_process_desc,
    done: rmd160_done_desc,
};
static RMD256_DESC: LtcDescriptor = LtcDescriptor {
    hashsize: 32,
    blocksize: 64,
    init: rmd256_init_desc,
    process: rmd256_process_desc,
    done: rmd256_done_desc,
};
static RMD320_DESC: LtcDescriptor = LtcDescriptor {
    hashsize: 40,
    blocksize: 64,
    init: rmd320_init_desc,
    process: rmd320_process_desc,
    done: rmd320_done_desc,
};

pub fn rmd128_desc() -> &'static LtcDescriptor {
    &RMD128_DESC
}
pub fn rmd160_desc() -> &'static LtcDescriptor {
    &RMD160_DESC
}
pub fn rmd256_desc() -> &'static LtcDescriptor {
    &RMD256_DESC
}
pub fn rmd320_desc() -> &'static LtcDescriptor {
    &RMD320_DESC
}

// ---- rhash legacy streaming (prefix/hmac embed these structs) ----

/// `rhash_ripemd160_init`
pub fn rhash_rmd160_init(ctx: &mut Rmd160State) {
    ctx.length = 0;
    ctx.state = RMD160_IV;
    ctx.curlen = 0;
}
/// `rhash_ripemd160_update`
pub fn rmd160_update(ctx: &mut Rmd160State, data: *const u8, size: usize) {
    let _ = rmd160_process_desc_raw(ctx, data, size);
}
fn rmd160_process_desc_raw(st: &mut Rmd160State, in_: *const u8, inlen: usize) -> i32 {
    if (st.curlen as usize) > 64 {
        return CRYPT_INVALID_ARG;
    }
    let mut in_ = in_;
    let mut inlen = inlen;
    let mut s = st.state;
    if st.curlen == 64 {
        if inlen == 0 {
            return CRYPT_OK;
        }
        s = rmd160_compress(s, st.buf.as_ptr());
        st.length += 8 * 64;
        st.curlen = 0;
    }
    if st.curlen != 0 {
        let n = (64 - st.curlen as usize).min(inlen);
        unsafe { core::ptr::copy_nonoverlapping(in_, st.buf.as_mut_ptr().add(st.curlen as usize), n) };
        st.curlen += n as u32;
        if st.curlen < 64 {
            st.state = s;
            return CRYPT_OK;
        }
        s = rmd160_compress(s, st.buf.as_ptr());
        st.length += 8 * 64;
        st.curlen = 0;
        in_ = unsafe { in_.add(n) };
        inlen -= n;
    }
    if inlen >= 64 {
        let blocks = inlen >> 6;
        st.length += (blocks as u64) * 512;
        for _ in 0..blocks {
            s = rmd160_compress(s, in_);
            in_ = unsafe { in_.add(64) };
        }
        inlen &= 63;
    }
    if inlen != 0 {
        unsafe { core::ptr::copy_nonoverlapping(in_, st.buf.as_mut_ptr(), inlen) };
        st.curlen = inlen as u32;
    }
    st.state = s;
    CRYPT_OK
}
/// `rhash_ripemd160_final`
pub fn rmd160_final(ctx: &mut Rmd160State, out: *mut u8) {
    let st = ctx;
    if (st.curlen as usize) >= 64 {
        return;
    }
    st.length += (st.curlen as u64) * 8;
    if st.curlen == 0 {
        // Common case (message length multiple of 64): build the padding block
        // with a few wide stores instead of a byte loop.
        unsafe {
            let p = st.buf.as_mut_ptr();
            core::ptr::write_unaligned(p as *mut u64, 0x80u64.to_le());
            let mut off = 8usize;
            while off < 56 {
                core::ptr::write_unaligned(p.add(off) as *mut u64, 0u64);
                off += 8;
            }
        }
        st.curlen = 56;
    } else {
        st.buf[st.curlen as usize] = 0x80;
        st.curlen += 1;
        if st.curlen > 56 {
            while (st.curlen as usize) < 64 {
                st.buf[st.curlen as usize] = 0;
                st.curlen += 1;
            }
            st.state = rmd160_compress(st.state, st.buf.as_ptr());
            st.curlen = 0;
        }
        while (st.curlen as usize) < 56 {
            st.buf[st.curlen as usize] = 0;
            st.curlen += 1;
        }
    }
    unsafe {
        core::ptr::write_unaligned(st.buf.as_mut_ptr().add(56) as *mut u64, st.length.to_le());
    }
    st.state = rmd160_compress(st.state, st.buf.as_ptr());
    for i in 0..5usize {
        unsafe {
            core::ptr::write_unaligned(out.add(4 * i) as *mut u32, st.state[i].to_le());
        }
    }
}

/// Streaming RIPEMD-160 over a segment list (avoids concatenation copy in KDF paths).
pub fn rmd160_segments(data: *const *const u8, size: *const usize, count: usize, out: *mut u8) -> i32 {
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
    let mut st = Rmd160State { length: 0, state: RMD160_IV, curlen: 0, buf: [0u8; 64] };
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
                st.state = rmd160_compress(st.state, st.buf.as_ptr());
                st.curlen = 0;
            }
        }
        if len >= 64 {
            let blocks = len >> 6;
            let mut q = p;
            let mut s = st.state;
            for _ in 0..blocks {
                s = rmd160_compress(s, q);
                q = unsafe { q.add(64) };
            }
            st.state = s;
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
    rmd160_final(&mut st, out);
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
    fn rmd160_abc_kat() {
        assert_eq!(
            hex(&digest(rmd160_desc(), b"abc")),
            "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
        );
    }
    #[test]
    fn rmd160_alphabet_kat() {
        let msg = b"abcdefghijklmnopqrstuvwxyz";
        assert_eq!(
            hex(&digest(rmd160_desc(), msg)),
            "f71c27109c692c1b56bbdceb5b9d2865b3708dbc"
        );
    }
    #[test]
    fn rmd128_empty_kat() {
        assert_eq!(hex(&digest(rmd128_desc(), b"")), "cdf26213a150dc3ecb610f18f6b38b46");
    }
    #[test]
    fn rmd128_abc_kat() {
        assert_eq!(hex(&digest(rmd128_desc(), b"abc")), "c14a12199c66e4ba84636b0f69144c77");
    }
    #[test]
    fn rmd256_abc_kat() {
        assert_eq!(
            hex(&digest(rmd256_desc(), b"abc")),
            "afbd6e228b9d8cbbcef5ca2d03e6dba10ac0bc7dcbe4680e1e42d2e975459b65"
        );
    }
    #[test]
    fn rmd320_abc_kat() {
        assert_eq!(
            hex(&digest(rmd320_desc(), b"abc")),
            "de4c01b3054f8930a79d09ae738e92301e5a17085beffdc1b8d116713e74f82fa942d64cdbc4682d"
        );
    }
}
