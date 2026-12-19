//! Port of the BLAKE3 C hasher (`blake3.h`/`blake3.c`): compression + runtime
//! SIMD selector (`blake3_control.c`).
//!
//! On aarch64 the compression core is the NEON port of `blake3_neon.c`:
//! single-block compress works on four `uint32x4_t` rows (state word `4j+l`
//! in row `j` lane `l`, vext-diagonalized message rows) and `hash_many`
//! processes four chunks/parents at a time in the transposed 16-vector
//! layout. The portable scalar core remains for other architectures.
//!
//! The 184-byte opaque bag holds the compact typed state below (the C
//! `blake3_hasher` struct with its fixed-size CV stack shrunk to one slot).

pub const BLAKE3_OUT_LEN: usize = 32;
pub const BLAKE3_BLOCK_LEN: usize = 64;
pub const BLAKE3_CHUNK_LEN: usize = 1024;
pub const BLAKE3_MAX_DEPTH: usize = 54;
/// `(BLAKE3_MAX_DEPTH + 1) * BLAKE3_OUT_LEN` — one CV slot per possible depth.
pub const BLAKE3_CV_STACK_LEN: usize = (BLAKE3_MAX_DEPTH + 1) * BLAKE3_OUT_LEN;

#[derive(Clone, Copy)]
#[repr(C, align(8))]
pub struct Blake3ChunkState {
    pub cv: [u32; 8],
    pub chunk_counter: u64,
    pub buf: [u8; BLAKE3_BLOCK_LEN],
    pub buf_len: u8,
    pub blocks_compressed: u8,
    pub flags: u8,
}


/// Typed view of `Blake3Hasher::opaque` (C `blake3_hasher`).
#[derive(Clone, Copy)]
#[repr(C, align(8))]
pub struct Blake3State {
    pub chunk: Blake3ChunkState,
    pub cv_stack_len: u8,
    // C: `uint8_t cv_stack[(BLAKE3_MAX_DEPTH+1)*BLAKE3_OUT_LEN]`.
    // (The C `key` words are the constant IV in this non-keyed port.)
    pub cv_stack: [u8; BLAKE3_CV_STACK_LEN],
}

#[derive(Clone, Copy)]
#[repr(C, align(64))]
pub struct Blake3Hasher {
    pub opaque: [u8; core::mem::size_of::<Blake3State>()],
}

/// internal flags (`enum blake3_flags`)
pub const CHUNK_START: u8 = 1 << 0;
pub const CHUNK_END: u8 = 1 << 1;
pub const PARENT: u8 = 1 << 2;
pub const ROOT: u8 = 1 << 3;
pub const KEYED_HASH: u8 = 1 << 4;
pub const DERIVE_KEY_CONTEXT: u8 = 1 << 5;
pub const DERIVE_KEY_MATERIAL: u8 = 1 << 6;

/// `IV[8]`
pub const IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB,
    0x5BE0CD19,
];

/// `MSG_SCHEDULE[7][16]`
const MSG_SCHEDULE: [[u8; 16]; 7] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
    [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
    [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
    [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
    [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
    [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13],
];

#[inline(always)]
fn rotr32(w: u32, c: u32) -> u32 {
    w.rotate_right(c)
}

#[inline(always)]
fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(x);
    state[d] = rotr32(state[d] ^ state[a], 16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = rotr32(state[b] ^ state[c], 12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(y);
    state[d] = rotr32(state[d] ^ state[a], 8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = rotr32(state[b] ^ state[c], 7);
}

#[inline(always)]
fn round_fn(state: &mut [u32; 16], msg: &[u32; 16], round: usize) {
    let schedule = &MSG_SCHEDULE[round];
    // Mix the columns.
    g(state, 0, 4, 8, 12, msg[schedule[0] as usize], msg[schedule[1] as usize]);
    g(state, 1, 5, 9, 13, msg[schedule[2] as usize], msg[schedule[3] as usize]);
    g(state, 2, 6, 10, 14, msg[schedule[4] as usize], msg[schedule[5] as usize]);
    g(state, 3, 7, 11, 15, msg[schedule[6] as usize], msg[schedule[7] as usize]);
    // Mix the rows.
    g(state, 0, 5, 10, 15, msg[schedule[8] as usize], msg[schedule[9] as usize]);
    g(state, 1, 6, 11, 12, msg[schedule[10] as usize], msg[schedule[11] as usize]);
    g(state, 2, 7, 8, 13, msg[schedule[12] as usize], msg[schedule[13] as usize]);
    g(state, 3, 4, 9, 14, msg[schedule[14] as usize], msg[schedule[15] as usize]);
}

#[inline(always)]
fn load32(p: &[u8]) -> u32 {
    u32::from_le_bytes(p[..4].try_into().unwrap())
}

#[inline(always)]
fn store32(dst: &mut [u8], w: u32) {
    dst[..4].copy_from_slice(&w.to_le_bytes());
}

#[inline(always)]
fn store_cv_words(bytes_out: &mut [u8], cv_words: [u32; 8]) {
    for i in 0..8 {
        store32(&mut bytes_out[i * 4..], cv_words[i]);
    }
}

#[inline(always)]
fn load_key_words(key: &[u8]) -> [u32; 8] {
    let mut kw = [0u32; 8];
    for i in 0..8 {
        kw[i] = load32(&key[i * 4..]);
    }
    kw
}

#[inline(always)]
fn load_block_words(block: &[u8]) -> [u32; 16] {
    let mut bw = [0u32; 16];
    for i in 0..16 {
        bw[i] = load32(&block[i * 4..]);
    }
    bw
}

#[inline(always)]
fn counter_low(counter: u64) -> u32 {
    counter as u32
}

#[inline(always)]
fn counter_high(counter: u64) -> u32 {
    (counter >> 32) as u32
}

#[inline(always)]
fn compress_pre(state: &mut [u32; 16], cv: &[u32; 8], block: &[u8], block_len: u8, counter: u64, flags: u8) {
    // All callers pass a full 64-byte block (zero-padded for partial blocks);
    // the fixed-size view lets LLVM drop the per-word slice bounds checks.
    let block: &[u8; BLAKE3_BLOCK_LEN] = block.try_into().unwrap();
    let block_words = load_block_words(block);
    state[..8].copy_from_slice(cv);
    state[8] = IV[0];
    state[9] = IV[1];
    state[10] = IV[2];
    state[11] = IV[3];
    state[12] = counter_low(counter);
    state[13] = counter_high(counter);
    state[14] = block_len as u32;
    state[15] = flags as u32;
    round_fn(state, &block_words, 0);
    round_fn(state, &block_words, 1);
    round_fn(state, &block_words, 2);
    round_fn(state, &block_words, 3);
    round_fn(state, &block_words, 4);
    round_fn(state, &block_words, 5);
    round_fn(state, &block_words, 6);
}

#[inline(always)]
fn blake3_compress_in_place_portable(
    cv: &mut [u32; 8],
    block: &[u8],
    block_len: u8,
    counter: u64,
    flags: u8,
) {
    let mut state: [u32; 16] = [0; 16];
    compress_pre(&mut state, cv, block, block_len, counter, flags);
    for i in 0..8 {
        cv[i] = state[i] ^ state[i + 8];
    }
}

#[inline(always)]
fn blake3_compress_xof_portable(
    cv: &[u32; 8],
    block: &[u8],
    block_len: u8,
    counter: u64,
    flags: u8,
    out: &mut [u8],
) {
    let mut state: [u32; 16] = [0; 16];
    compress_pre(&mut state, cv, block, block_len, counter, flags);
    for i in 0..8 {
        store32(&mut out[i * 4..], state[i] ^ state[i + 8]);
    }
    for i in 0..8 {
        store32(&mut out[(i + 8) * 4..], state[i + 8] ^ cv[i]);
    }
}

/* ---- NEON backend (port of blake3_neon.c) ---- */

#[cfg(target_arch = "aarch64")]
mod neon {
    use core::arch::aarch64::*;
    use super::{
        counter_high, counter_low, store_cv_words, BLAKE3_BLOCK_LEN, BLAKE3_OUT_LEN, IV,
        MSG_SCHEDULE,
    };

    type V = uint32x4_t;

    /// `rot8` shuffle mask (byte rotate-by-1 inside each u32 lane).
    const R8: [u8; 16] = [1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12];

    #[inline(always)]
    unsafe fn loadu_128(src: *const u8) -> V {
        // vld1q_u32 has alignment requirements. Don't use it.
        vreinterpretq_u32_u8(vld1q_u8(src))
    }

    #[inline(always)]
    unsafe fn storeu_128(src: V, dest: *mut u8) {
        vst1q_u8(dest, vreinterpretq_u8_u32(src))
    }

    #[inline(always)]
    fn add_128(a: V, b: V) -> V {
        unsafe { vaddq_u32(a, b) }
    }

    #[inline(always)]
    fn xor_128(a: V, b: V) -> V {
        unsafe { veorq_u32(a, b) }
    }

    #[inline(always)]
    fn rot16_128(x: V) -> V {
        unsafe { vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(x))) }
    }

    #[inline(always)]
    fn rot12_128(x: V) -> V {
        unsafe { vsriq_n_u32(vshlq_n_u32(x, 32 - 12), x, 12) }
    }

    #[inline(always)]
    fn rot8_128(x: V) -> V {
        unsafe { vreinterpretq_u32_u8(vqtbl1q_u8(vreinterpretq_u8_u32(x), vld1q_u8(R8.as_ptr()))) }
    }

    #[inline(always)]
    fn rot7_128(x: V) -> V {
        unsafe { vsriq_n_u32(vshlq_n_u32(x, 32 - 7), x, 7) }
    }

    /// Lane-wise BLAKE3 `G` on four row vectors (matches the portable `g`).
    #[inline(always)]
    unsafe fn g1(a: &mut V, b: &mut V, c: &mut V, d: &mut V, x: V, y: V) {
        *a = add_128(*a, *b);
        *a = add_128(*a, x);
        *d = rot16_128(xor_128(*d, *a));
        *c = add_128(*c, *d);
        *b = rot12_128(xor_128(*b, *c));
        *a = add_128(*a, *b);
        *a = add_128(*a, y);
        *d = rot8_128(xor_128(*d, *a));
        *c = add_128(*c, *d);
        *b = rot7_128(xor_128(*b, *c));
    }

    /// Gather message word `(J,N)` of `m` into lane `L` (literal slots:
    /// the lane accessors are const-generic on stable).
    macro_rules! sel4step {
        ($m:expr, $lane:literal, $j:literal, $n:literal, $t:expr) => {
            vsetq_lane_u32::<$lane>(vgetq_lane_u32::<$n>($m[$j]), $t)
        };
    }

    /// Gather four message words (as `m[j]` lane `n` pairs) into lanes 0..3.
    macro_rules! sel4 {
        ($m:expr; $j0:literal, $n0:literal; $j1:literal, $n1:literal;
         $j2:literal, $n2:literal; $j3:literal, $n3:literal) => {{
            let t = vdupq_n_u32(0);
            let t = sel4step!($m, 0, $j0, $n0, t);
            let t = sel4step!($m, 1, $j1, $n1, t);
            let t = sel4step!($m, 2, $j2, $n2, t);
            sel4step!($m, 3, $j3, $n3, t)
        }};
    }

    /// One round on row-layout state: column mix lane-wise, row mix through
    /// the rotate-by-j rows (the vext diagonalization).
    /// Word `w` of the message lives at `m[w >> 2]` lane `w & 3`; the
    /// per-round tables below encode that.
    #[inline(always)]
    unsafe fn round_fn1(v: &mut [V; 4], m: &[V; 4], r: usize) {
        let mut v0 = v[0];
        let mut v1 = v[1];
        let mut v2 = v[2];
        let mut v3 = v[3];
        let (cx, cy, rx, ry) = match r {
            0 => {
                // Round 0 words sit in 2x2 sub-blocks: two vtrn pairs build
                // all four message vectors.
                let p = vuzpq_u32(m[0], m[1]);
                let p2 = vuzpq_u32(m[2], m[3]);
                (p.0, p.1, p2.0, p2.1)
            }
            1 => (
                sel4!(m; 0,2; 0,3; 1,3; 1,0),
                sel4!(m; 1,2; 2,2; 0,0; 3,1),
                sel4!(m; 0,1; 3,0; 2,1; 3,3),
                sel4!(m; 2,3; 1,1; 3,2; 2,0),
            ),
            2 => (
                sel4!(m; 0,3; 2,2; 3,1; 1,3),
                sel4!(m; 1,0; 3,0; 0,2; 3,2),
                sel4!(m; 1,2; 2,1; 2,3; 2,0),
                sel4!(m; 1,1; 0,0; 3,3; 0,1),
            ),
            3 => (
                sel4!(m; 2,2; 3,0; 3,2; 3,1),
                sel4!(m; 1,3; 2,1; 0,3; 3,3),
                sel4!(m; 1,0; 2,3; 1,1; 0,1),
                sel4!(m; 0,0; 0,2; 2,0; 1,2),
            ),
            4 => (
                sel4!(m; 3,0; 2,1; 3,3; 3,2),
                sel4!(m; 3,1; 2,3; 2,2; 2,0),
                sel4!(m; 1,3; 1,1; 0,0; 1,2),
                sel4!(m; 0,2; 0,3; 0,1; 1,0),
            ),
            5 => (
                sel4!(m; 2,1; 2,3; 2,0; 3,3),
                sel4!(m; 3,2; 1,1; 3,0; 0,1),
                sel4!(m; 3,1; 0,0; 0,2; 1,0),
                sel4!(m; 0,3; 2,2; 1,2; 1,3),
            ),
            _ => (
                sel4!(m; 2,3; 1,1; 0,1; 2,0),
                sel4!(m; 3,3; 0,0; 2,1; 1,2),
                sel4!(m; 3,2; 0,2; 0,3; 1,3),
                sel4!(m; 2,2; 3,0; 1,0; 3,1),
            )
        };
        g1(&mut v0, &mut v1, &mut v2, &mut v3, cx, cy);
        let mut a = v0;
        let mut b = vextq_u32(v1, v1, 1);
        let mut c = vextq_u32(v2, v2, 2);
        let mut d = vextq_u32(v3, v3, 3);
        g1(&mut a, &mut b, &mut c, &mut d, rx, ry);
        v[0] = a;
        v[1] = vextq_u32(b, b, 3);
        v[2] = vextq_u32(c, c, 2);
        v[3] = vextq_u32(d, d, 1);
    }

    /// `compress_pre` in row layout: rows[k] lane l = state word 4k+l.
    #[inline(always)]
    unsafe fn compress_pre_neon(
        cv: &[u32; 8],
        block: &[u8],
        block_len: u8,
        counter: u64,
        flags: u8,
    ) -> ([V; 4], [V; 4]) {
        let mut v: [V; 4] = [vdupq_n_u32(0); 4];
        v[0] = loadu_128(cv.as_ptr().cast());
        v[1] = loadu_128(cv.as_ptr().cast::<u8>().add(16));
        v[2] = loadu_128(IV.as_ptr().cast());
        let blcw: [u32; 4] = [
            counter_low(counter),
            counter_high(counter),
            block_len as u32,
            flags as u32,
        ];
        v[3] = loadu_128(blcw.as_ptr().cast());
        let m: [V; 4] = [
            loadu_128(block.as_ptr()),
            loadu_128(block.as_ptr().add(16)),
            loadu_128(block.as_ptr().add(32)),
            loadu_128(block.as_ptr().add(48)),
        ];
        (v, m)
    }

    pub fn blake3_compress_in_place_neon(
        cv: &mut [u32; 8],
        block: &[u8],
        block_len: u8,
        counter: u64,
        flags: u8,
    ) {
        unsafe {
            let (mut v, m) = compress_pre_neon(cv, block, block_len, counter, flags);
            round_fn1(&mut v, &m, 0);
            round_fn1(&mut v, &m, 1);
            round_fn1(&mut v, &m, 2);
            round_fn1(&mut v, &m, 3);
            round_fn1(&mut v, &m, 4);
            round_fn1(&mut v, &m, 5);
            round_fn1(&mut v, &m, 6);
            storeu_128(xor_128(v[0], v[2]), cv.as_mut_ptr().cast());
            storeu_128(xor_128(v[1], v[3]), cv.as_mut_ptr().cast::<u8>().add(16));
        }
    }

    pub fn blake3_compress_xof_neon(
        cv: &[u32; 8],
        block: &[u8],
        block_len: u8,
        counter: u64,
        flags: u8,
        out: &mut [u8],
    ) {
        unsafe {
            let (mut v, m) = compress_pre_neon(cv, block, block_len, counter, flags);
            round_fn1(&mut v, &m, 0);
            round_fn1(&mut v, &m, 1);
            round_fn1(&mut v, &m, 2);
            round_fn1(&mut v, &m, 3);
            round_fn1(&mut v, &m, 4);
            round_fn1(&mut v, &m, 5);
            round_fn1(&mut v, &m, 6);
            storeu_128(xor_128(v[0], v[2]), out.as_mut_ptr());
            storeu_128(xor_128(v[1], v[3]), out.as_mut_ptr().add(16));
            storeu_128(
                xor_128(v[2], loadu_128(cv.as_ptr().cast())),
                out.as_mut_ptr().add(32),
            );
            storeu_128(
                xor_128(v[3], loadu_128(cv.as_ptr().cast::<u8>().add(16))),
                out.as_mut_ptr().add(48),
            );
        }
    }

    /// 4x4 in-register transpose of the vecs at `k..k+4`.
    #[inline(always)]
    unsafe fn transpose4(v: &mut [V; 16], k: usize) {
        let rows01 = vtrnq_u32(v[k], v[k + 1]);
        let rows23 = vtrnq_u32(v[k + 2], v[k + 3]);
        v[k] = vcombine_u32(vget_low_u32(rows01.0), vget_low_u32(rows23.0));
        v[k + 1] = vcombine_u32(vget_low_u32(rows01.1), vget_low_u32(rows23.1));
        v[k + 2] = vcombine_u32(vget_high_u32(rows01.0), vget_high_u32(rows23.0));
        v[k + 3] = vcombine_u32(vget_high_u32(rows01.1), vget_high_u32(rows23.1));
    }

    /// Load the block of every input at `off` and transpose, so that
    /// msg[i] lane j = word i of input j (the hash4 decomposed layout).
    #[inline(always)]
    unsafe fn transpose_msg_vecs4(inputs: &[&[u8]], off: usize, out: &mut [V; 16]) {
        for j in 0..4 {
            let p = inputs[j].as_ptr().add(off);
            out[j] = loadu_128(p);
            out[4 + j] = loadu_128(p.add(16));
            out[8 + j] = loadu_128(p.add(32));
            out[12 + j] = loadu_128(p.add(48));
        }
        transpose4(out, 0);
        transpose4(out, 4);
        transpose4(out, 8);
        transpose4(out, 12);
    }

    #[inline(always)]
    unsafe fn load_counters4(counter: u64, increment_counter: bool) -> (V, V) {
        let mask: u64 = if increment_counter { !0 } else { 0 };
        let lo: [u32; 4] = [
            counter_low(counter + (mask & 0)),
            counter_low(counter + (mask & 1)),
            counter_low(counter + (mask & 2)),
            counter_low(counter + (mask & 3)),
        ];
        let hi: [u32; 4] = [
            counter_high(counter + (mask & 0)),
            counter_high(counter + (mask & 1)),
            counter_high(counter + (mask & 2)),
            counter_high(counter + (mask & 3)),
        ];
        (loadu_128(lo.as_ptr().cast()), loadu_128(hi.as_ptr().cast()))
    }

    /// One round of the decomposed (hash4) layout: v[i] lane j = word i of
    /// input j; the message slot lookup is a register alias.
    #[inline(always)]
    unsafe fn round_fn4(v: &mut [V; 16], m: &[V; 16], r: usize) {
        let s = &MSG_SCHEDULE[r];
        // Mix the columns.
        v[0] = add_128(v[0], m[s[0] as usize]);
        v[1] = add_128(v[1], m[s[2] as usize]);
        v[2] = add_128(v[2], m[s[4] as usize]);
        v[3] = add_128(v[3], m[s[6] as usize]);
        v[0] = add_128(v[0], v[4]);
        v[1] = add_128(v[1], v[5]);
        v[2] = add_128(v[2], v[6]);
        v[3] = add_128(v[3], v[7]);
        v[12] = xor_128(v[12], v[0]);
        v[13] = xor_128(v[13], v[1]);
        v[14] = xor_128(v[14], v[2]);
        v[15] = xor_128(v[15], v[3]);
        v[12] = rot16_128(v[12]);
        v[13] = rot16_128(v[13]);
        v[14] = rot16_128(v[14]);
        v[15] = rot16_128(v[15]);
        v[8] = add_128(v[8], v[12]);
        v[9] = add_128(v[9], v[13]);
        v[10] = add_128(v[10], v[14]);
        v[11] = add_128(v[11], v[15]);
        v[4] = xor_128(v[4], v[8]);
        v[5] = xor_128(v[5], v[9]);
        v[6] = xor_128(v[6], v[10]);
        v[7] = xor_128(v[7], v[11]);
        v[4] = rot12_128(v[4]);
        v[5] = rot12_128(v[5]);
        v[6] = rot12_128(v[6]);
        v[7] = rot12_128(v[7]);
        v[0] = add_128(v[0], m[s[1] as usize]);
        v[1] = add_128(v[1], m[s[3] as usize]);
        v[2] = add_128(v[2], m[s[5] as usize]);
        v[3] = add_128(v[3], m[s[7] as usize]);
        v[0] = add_128(v[0], v[4]);
        v[1] = add_128(v[1], v[5]);
        v[2] = add_128(v[2], v[6]);
        v[3] = add_128(v[3], v[7]);
        v[12] = xor_128(v[12], v[0]);
        v[13] = xor_128(v[13], v[1]);
        v[14] = xor_128(v[14], v[2]);
        v[15] = xor_128(v[15], v[3]);
        v[12] = rot8_128(v[12]);
        v[13] = rot8_128(v[13]);
        v[14] = rot8_128(v[14]);
        v[15] = rot8_128(v[15]);
        v[8] = add_128(v[8], v[12]);
        v[9] = add_128(v[9], v[13]);
        v[10] = add_128(v[10], v[14]);
        v[11] = add_128(v[11], v[15]);
        v[4] = xor_128(v[4], v[8]);
        v[5] = xor_128(v[5], v[9]);
        v[6] = xor_128(v[6], v[10]);
        v[7] = xor_128(v[7], v[11]);
        v[4] = rot7_128(v[4]);
        v[5] = rot7_128(v[5]);
        v[6] = rot7_128(v[6]);
        v[7] = rot7_128(v[7]);
        // Mix the rows.
        v[0] = add_128(v[0], m[s[8] as usize]);
        v[1] = add_128(v[1], m[s[10] as usize]);
        v[2] = add_128(v[2], m[s[12] as usize]);
        v[3] = add_128(v[3], m[s[14] as usize]);
        v[0] = add_128(v[0], v[5]);
        v[1] = add_128(v[1], v[6]);
        v[2] = add_128(v[2], v[7]);
        v[3] = add_128(v[3], v[4]);
        v[15] = xor_128(v[15], v[0]);
        v[12] = xor_128(v[12], v[1]);
        v[13] = xor_128(v[13], v[2]);
        v[14] = xor_128(v[14], v[3]);
        v[15] = rot16_128(v[15]);
        v[12] = rot16_128(v[12]);
        v[13] = rot16_128(v[13]);
        v[14] = rot16_128(v[14]);
        v[10] = add_128(v[10], v[15]);
        v[11] = add_128(v[11], v[12]);
        v[8] = add_128(v[8], v[13]);
        v[9] = add_128(v[9], v[14]);
        v[5] = xor_128(v[5], v[10]);
        v[6] = xor_128(v[6], v[11]);
        v[7] = xor_128(v[7], v[8]);
        v[4] = xor_128(v[4], v[9]);
        v[5] = rot12_128(v[5]);
        v[6] = rot12_128(v[6]);
        v[7] = rot12_128(v[7]);
        v[4] = rot12_128(v[4]);
        v[0] = add_128(v[0], m[s[9] as usize]);
        v[1] = add_128(v[1], m[s[11] as usize]);
        v[2] = add_128(v[2], m[s[13] as usize]);
        v[3] = add_128(v[3], m[s[15] as usize]);
        v[0] = add_128(v[0], v[5]);
        v[1] = add_128(v[1], v[6]);
        v[2] = add_128(v[2], v[7]);
        v[3] = add_128(v[3], v[4]);
        v[15] = xor_128(v[15], v[0]);
        v[12] = xor_128(v[12], v[1]);
        v[13] = xor_128(v[13], v[2]);
        v[14] = xor_128(v[14], v[3]);
        v[15] = rot8_128(v[15]);
        v[12] = rot8_128(v[12]);
        v[13] = rot8_128(v[13]);
        v[14] = rot8_128(v[14]);
        v[10] = add_128(v[10], v[15]);
        v[11] = add_128(v[11], v[12]);
        v[8] = add_128(v[8], v[13]);
        v[9] = add_128(v[9], v[14]);
        v[5] = xor_128(v[5], v[10]);
        v[6] = xor_128(v[6], v[11]);
        v[7] = xor_128(v[7], v[8]);
        v[4] = xor_128(v[4], v[9]);
        v[5] = rot7_128(v[5]);
        v[6] = rot7_128(v[6]);
        v[7] = rot7_128(v[7]);
        v[4] = rot7_128(v[4]);
    }

    pub fn blake3_hash4_neon(
        inputs: &[&[u8]],
        blocks: usize,
        key: &[u32; 8],
        counter: u64,
        increment_counter: bool,
        flags: u8,
        flags_start: u8,
        flags_end: u8,
        out: &mut [u8],
    ) {
        unsafe {
            let mut h: [V; 8] = [vdupq_n_u32(0); 8];
            for i in 0..8 {
                h[i] = vld1q_dup_u32(key.as_ptr().add(i));
            }
            let (counter_low_vec, counter_high_vec) = load_counters4(counter, increment_counter);
            let iv0 = vld1q_dup_u32(IV.as_ptr().add(0));
            let iv1 = vld1q_dup_u32(IV.as_ptr().add(1));
            let iv2 = vld1q_dup_u32(IV.as_ptr().add(2));
            let iv3 = vld1q_dup_u32(IV.as_ptr().add(3));
            let block_len_vec = vdupq_n_u32(BLAKE3_BLOCK_LEN as u32);
            let mut block_flags = flags | flags_start;
            for block in 0..blocks {
                if block + 1 == blocks {
                    block_flags |= flags_end;
                }
                let block_flags_vec = vdupq_n_u32(block_flags as u32);
                let mut msg: [V; 16] = [vdupq_n_u32(0); 16];
                transpose_msg_vecs4(inputs, block * BLAKE3_BLOCK_LEN, &mut msg);
                let mut v: [V; 16] = [
                    h[0],
                    h[1],
                    h[2],
                    h[3],
                    h[4],
                    h[5],
                    h[6],
                    h[7],
                    iv0,
                    iv1,
                    iv2,
                    iv3,
                    counter_low_vec,
                    counter_high_vec,
                    block_len_vec,
                    block_flags_vec,
                ];
                round_fn4(&mut v, &msg, 0);
                round_fn4(&mut v, &msg, 1);
                round_fn4(&mut v, &msg, 2);
                round_fn4(&mut v, &msg, 3);
                round_fn4(&mut v, &msg, 4);
                round_fn4(&mut v, &msg, 5);
                round_fn4(&mut v, &msg, 6);
                h[0] = xor_128(v[0], v[8]);
                h[1] = xor_128(v[1], v[9]);
                h[2] = xor_128(v[2], v[10]);
                h[3] = xor_128(v[3], v[11]);
                h[4] = xor_128(v[4], v[12]);
                h[5] = xor_128(v[5], v[13]);
                h[6] = xor_128(v[6], v[14]);
                h[7] = xor_128(v[7], v[15]);
                block_flags = flags;
            }
            // Transpose the final CV vectors back to per-input order and store.
            let rows01 = vtrnq_u32(h[0], h[1]);
            let rows23 = vtrnq_u32(h[2], h[3]);
            let a0 = vcombine_u32(vget_low_u32(rows01.0), vget_low_u32(rows23.0));
            let a1 = vcombine_u32(vget_low_u32(rows01.1), vget_low_u32(rows23.1));
            let a2 = vcombine_u32(vget_high_u32(rows01.0), vget_high_u32(rows23.0));
            let a3 = vcombine_u32(vget_high_u32(rows01.1), vget_high_u32(rows23.1));
            let rows45 = vtrnq_u32(h[4], h[5]);
            let rows67 = vtrnq_u32(h[6], h[7]);
            let a4 = vcombine_u32(vget_low_u32(rows45.0), vget_low_u32(rows67.0));
            let a5 = vcombine_u32(vget_low_u32(rows45.1), vget_low_u32(rows67.1));
            let a6 = vcombine_u32(vget_high_u32(rows45.0), vget_high_u32(rows67.0));
            let a7 = vcombine_u32(vget_high_u32(rows45.1), vget_high_u32(rows67.1));
            let p = out.as_mut_ptr();
            storeu_128(a0, p);
            storeu_128(a4, p.add(16));
            storeu_128(a1, p.add(32));
            storeu_128(a5, p.add(48));
            storeu_128(a2, p.add(64));
            storeu_128(a6, p.add(80));
            storeu_128(a3, p.add(96));
            storeu_128(a7, p.add(112));
        }
    }

    pub fn hash_one_neon(
        mut input: &[u8],
        mut blocks: usize,
        key: &[u32; 8],
        counter: u64,
        flags: u8,
        flags_start: u8,
        flags_end: u8,
        out: &mut [u8],
    ) {
        let mut cv = *key;
        let mut block_flags = flags | flags_start;
        while blocks > 0 {
            if blocks == 1 {
                block_flags |= flags_end;
            }
            super::blake3_compress_in_place_portable(
                &mut cv,
                &input[..BLAKE3_BLOCK_LEN],
                BLAKE3_BLOCK_LEN as u8,
                counter,
                block_flags,
            );
            input = &input[BLAKE3_BLOCK_LEN..];
            blocks -= 1;
            block_flags = flags;
        }
        store_cv_words(out, cv);
    }

    pub fn blake3_hash_many_neon(
        inputs: &[u8],
        num_inputs: usize,
        blocks: usize,
        key: &[u32; 8],
        mut counter: u64,
        increment_counter: bool,
        flags: u8,
        flags_start: u8,
        flags_end: u8,
        mut out: &mut [u8],
    ) {
        let blen = blocks * BLAKE3_BLOCK_LEN;
        let mut inp = inputs;
        let mut num_inputs = num_inputs;
        while num_inputs >= 4 {
            let group: [&[u8]; 4] = [
                &inp[0..blen],
                &inp[blen..2 * blen],
                &inp[2 * blen..3 * blen],
                &inp[3 * blen..4 * blen],
            ];
            blake3_hash4_neon(
                &group,
                blocks,
                key,
                counter,
                increment_counter,
                flags,
                flags_start,
                flags_end,
                &mut out[..4 * BLAKE3_OUT_LEN],
            );
            if increment_counter {
                counter += 4;
            }
            inp = &inp[4 * blen..];
            num_inputs -= 4;
            out = &mut out[4 * BLAKE3_OUT_LEN..];
        }
        while num_inputs > 0 {
            hash_one_neon(
                &inp[..blen],
                blocks,
                key,
                counter,
                flags,
                flags_start,
                flags_end,
                &mut out[..BLAKE3_OUT_LEN],
            );
            if increment_counter {
                counter += 1;
            }
            inp = &inp[blen..];
            num_inputs -= 1;
            out = &mut out[BLAKE3_OUT_LEN..];
        }
    }
}

#[cfg(target_arch = "aarch64")]
use self::{
    blake3_compress_in_place_portable as blake3_compress_in_place,
    blake3_compress_xof_portable as blake3_compress_xof,
};
#[cfg(target_arch = "aarch64")]
use neon::blake3_hash_many_neon as blake3_hash_many;

fn blake3_xof_many(
    cv: &[u32; 8],
    block: &[u8],
    block_len: u8,
    mut counter: u64,
    flags: u8,
    mut out: &mut [u8],
    outblocks: usize,
) {
    for b in 0..outblocks {
        blake3_compress_xof(cv, block, block_len, counter, flags, &mut out[b * 64..b * 64 + 64]);
        counter += 1;
    }
}

fn hash_one_portable(
    mut input: &[u8],
    mut blocks: usize,
    key: &[u32; 8],
    counter: u64,
    flags: u8,
    flags_start: u8,
    flags_end: u8,
    out: &mut [u8],
) {
    let mut cv = *key;
    let mut block_flags = flags | flags_start;
    while blocks > 0 {
        if blocks == 1 {
            block_flags |= flags_end;
        }
        blake3_compress_in_place_portable(
            &mut cv,
            &input[..BLAKE3_BLOCK_LEN],
            BLAKE3_BLOCK_LEN as u8,
            counter,
            block_flags,
        );
        input = &input[BLAKE3_BLOCK_LEN..];
        blocks -= 1;
        block_flags = flags;
    }
    store_cv_words(out, cv);
}

#[cfg(not(target_arch = "aarch64"))]
fn blake3_hash_many_portable(
    inputs: &[u8],
    num_inputs: usize,
    blocks: usize,
    key: &[u32; 8],
    counter: u64,
    increment_counter: bool,
    flags: u8,
    flags_start: u8,
    flags_end: u8,
    out: &mut [u8],
) {
    let blen = blocks * BLAKE3_BLOCK_LEN;
    for i in 0..num_inputs {
        let c = if increment_counter {
            counter + i as u64
        } else {
            counter
        };
        hash_one_portable(
            &inputs[i * blen..i * blen + blen],
            blocks,
            key,
            c,
            flags,
            flags_start,
            flags_end,
            &mut out[i * BLAKE3_OUT_LEN..i * BLAKE3_OUT_LEN + BLAKE3_OUT_LEN],
        );
    }
}

/* ---- chunk_state / output / tree layer (blake3.c) ---- */

#[inline(always)]
fn chunk_state_len(chunk: &Blake3ChunkState) -> usize {
    (BLAKE3_BLOCK_LEN * (chunk.blocks_compressed as usize)) + (chunk.buf_len as usize)
}

fn chunk_state_fill_buf(chunk: &mut Blake3ChunkState, input: &[u8], input_len: usize) -> usize {
    let mut take = BLAKE3_BLOCK_LEN - (chunk.buf_len as usize);
    if take > input_len {
        take = input_len;
    }
    let dest = chunk.buf_len as usize;
    chunk.buf[dest..dest + take].copy_from_slice(&input[..take]);
    chunk.buf_len += take as u8;
    take
}

#[inline(always)]
fn chunk_state_maybe_start_flag(chunk: &Blake3ChunkState) -> u8 {
    if chunk.blocks_compressed == 0 {
        CHUNK_START
    } else {
        0
    }
}

fn chunk_state_update(chunk: &mut Blake3ChunkState, input: &[u8], input_len: usize) {
    let mut input = input;
    let mut input_len = input_len;
    if chunk.buf_len > 0 {
        let take = chunk_state_fill_buf(chunk, input, input_len);
        input = &input[take..];
        input_len -= take;
        if input_len > 0 {
            let f = chunk.flags | chunk_state_maybe_start_flag(chunk);
            blake3_compress_in_place(
                &mut chunk.cv,
                &chunk.buf,
                BLAKE3_BLOCK_LEN as u8,
                chunk.chunk_counter,
                f,
            );
            chunk.blocks_compressed += 1;
            chunk.buf_len = 0;
            chunk.buf = [0u8; BLAKE3_BLOCK_LEN];
        }
    }

    while input_len > BLAKE3_BLOCK_LEN {
        let f = chunk.flags | chunk_state_maybe_start_flag(chunk);
        blake3_compress_in_place(
            &mut chunk.cv,
            &input[..BLAKE3_BLOCK_LEN],
            BLAKE3_BLOCK_LEN as u8,
            chunk.chunk_counter,
            f,
        );
        chunk.blocks_compressed += 1;
        input = &input[BLAKE3_BLOCK_LEN..];
        input_len -= BLAKE3_BLOCK_LEN;
    }

    chunk_state_fill_buf(chunk, input, input_len);
}

/// C `output_t`: an un-finalised node ready to be compressed to a CV.
#[derive(Clone, Copy)]
pub struct Blake3Output {
    pub input_cv: [u32; 8],
    pub block: [u8; BLAKE3_BLOCK_LEN],
    pub block_len: u8,
    pub counter: u64,
    pub flags: u8,
}

#[inline(always)]
fn make_output(input_cv: &[u32; 8], block: &[u8], block_len: u8, counter: u64, flags: u8) -> Blake3Output {
    Blake3Output {
        input_cv: *input_cv,
        block: {
            let mut b = [0u8; BLAKE3_BLOCK_LEN];
            b[..BLAKE3_BLOCK_LEN].copy_from_slice(&block[..BLAKE3_BLOCK_LEN]);
            b
        },
        block_len,
        counter,
        flags,
    }
}

#[inline(always)]
fn output_chaining_value(o: &Blake3Output, cv: &mut [u8]) {
    let mut cv_words = o.input_cv;
    blake3_compress_in_place(&mut cv_words, &o.block, o.block_len, o.counter, o.flags);
    store_cv_words(cv, cv_words);
}

#[inline(always)]
fn output_root_bytes(o: &Blake3Output, seek: u64, out: &mut [u8], out_len: usize) {
    if out_len == 0 {
        return;
    }
    let mut out = &mut out[..out_len];
    let mut out_len = out_len;
    let mut output_block_counter = seek / 64;
    let offset_within_block = (seek % 64) as usize;
    if offset_within_block != 0 {
        let mut wide_buf = [0u8; 64];
        blake3_compress_xof(
            &o.input_cv,
            &o.block,
            o.block_len,
            output_block_counter,
            o.flags | ROOT,
            &mut wide_buf,
        );
        let available_bytes = 64 - offset_within_block;
        let bytes = if out_len > available_bytes { available_bytes } else { out_len };
        out[..bytes].copy_from_slice(&wide_buf[offset_within_block..offset_within_block + bytes]);
        let (_head, tail) = out.split_at_mut(bytes);
        out = tail;
        out_len -= bytes;
        output_block_counter += 1;
    }
    if out_len / 64 != 0 {
        blake3_xof_many(
            &o.input_cv,
            &o.block,
            o.block_len,
            output_block_counter,
            o.flags | ROOT,
            out,
            out_len / 64,
        );
    }
    output_block_counter += (out_len / 64) as u64;
    let whole = out_len & !63usize;
    let (_head, tail) = out.split_at_mut(whole);
    out = tail;
    out_len -= whole;
    if out_len != 0 {
        let mut wide_buf = [0u8; 64];
        blake3_compress_xof(
            &o.input_cv,
            &o.block,
            o.block_len,
            output_block_counter,
            o.flags | ROOT,
            &mut wide_buf,
        );
        out[..out_len].copy_from_slice(&wide_buf[..out_len]);
    }
}

#[inline(always)]
fn chunk_state_output(chunk: &Blake3ChunkState) -> Blake3Output {
    let block_flags = chunk.flags | chunk_state_maybe_start_flag(chunk) | CHUNK_END;
    make_output(&chunk.cv, &chunk.buf, chunk.buf_len, chunk.chunk_counter, block_flags)
}

#[inline(always)]
fn parent_output(block: &[u8], key: &[u32; 8], flags: u8) -> Blake3Output {
    make_output(key, block, BLAKE3_BLOCK_LEN as u8, 0, flags | PARENT)
}

/// `left_subtree_len`: largest power-of-2 chunks that leaves ≥1 byte right.
#[inline(always)]
fn left_subtree_len(input_len: usize) -> usize {
    let full_chunks = (input_len - 1) / BLAKE3_CHUNK_LEN;
    round_down_to_power_of_2(full_chunks as u64) as usize * BLAKE3_CHUNK_LEN
}

#[inline(always)]
fn highest_one(x: u64) -> u32 {
    63 - x.leading_zeros()
}

#[inline(always)]
fn round_down_to_power_of_2(x: u64) -> u64 {
    1u64 << highest_one(x | 1)
}

#[inline(always)]
fn popcnt(x: u64) -> u32 {
    x.count_ones()
}

#[cfg(not(target_arch = "aarch64"))]
fn blake3_simd_degree() -> usize {
    1
}

#[cfg(target_arch = "aarch64")]
fn blake3_simd_degree() -> usize {
    4
}

/// `MAX_SIMD_DEGREE_OR_2`: max(simd_degree, 2) — 4 on NEON, 2 on scalar.
#[cfg(target_arch = "aarch64")]
const MAX_SIMD_DEGREE_OR_2: usize = 4;
#[cfg(not(target_arch = "aarch64"))]
const MAX_SIMD_DEGREE_OR_2: usize = 2;

fn compress_chunks_parallel(
    input: &[u8],
    input_len: usize,
    key: &[u32; 8],
    chunk_counter: u64,
    flags: u8,
    out: &mut [u8],
) -> usize {
    // Hash full chunks in parallel (blake3_hash_many: 4 lanes on NEON).
    let full_chunks = input_len / BLAKE3_CHUNK_LEN;
    if full_chunks > 0 {
        blake3_hash_many(
            input,
            full_chunks,
            BLAKE3_CHUNK_LEN / BLAKE3_BLOCK_LEN,
            key,
            chunk_counter,
            true,
            flags,
            CHUNK_START,
            CHUNK_END,
            out,
        );
    }
    // Hash the remaining partial chunk, if there is one.
    let rest = input_len - full_chunks * BLAKE3_CHUNK_LEN;
    if rest > 0 {
        let mut chunk_state = Blake3ChunkState {
            cv: *key,
            chunk_counter: chunk_counter + full_chunks as u64,
            buf: [0u8; BLAKE3_BLOCK_LEN],
            buf_len: 0,
            blocks_compressed: 0,
            flags,
        };
        chunk_state_update(
            &mut chunk_state,
            &input[full_chunks * BLAKE3_CHUNK_LEN..],
            rest,
        );
        let output = chunk_state_output(&chunk_state);
        output_chaining_value(&output, &mut out[full_chunks * BLAKE3_OUT_LEN..]);
        return full_chunks + 1;
    }
    full_chunks
}

fn compress_parents_parallel(
    child_chaining_values: &[u8],
    num_chaining_values: usize,
    key: &[u32; 8],
    flags: u8,
    out: &mut [u8],
) -> usize {
    // One parent per pair of child CVs; hash_many batches pairs 4 by 4.
    let num_parents = num_chaining_values / 2;
    if num_parents > 0 {
        blake3_hash_many(
            child_chaining_values,
            num_parents,
            1,
            key,
            0,
            false,
            flags | PARENT,
            0,
            0,
            out,
        );
    }
    // If there's an odd child left over, it becomes an output.
    if num_chaining_values > 2 * num_parents {
        out[0..BLAKE3_OUT_LEN].copy_from_slice(
            &child_chaining_values
                [2 * num_parents * BLAKE3_OUT_LEN..(2 * num_parents + 1) * BLAKE3_OUT_LEN],
        );
        return num_parents + 1;
    }
    num_parents
}

fn compress_subtree_wide(
    input: &[u8],
    input_len: usize,
    key: &[u32; 8],
    chunk_counter: u64,
    flags: u8,
    out: &mut [u8],
) -> usize {
    if input_len <= blake3_simd_degree() * BLAKE3_CHUNK_LEN {
        return compress_chunks_parallel(input, input_len, key, chunk_counter, flags, out);
    }

    let left_input_len = left_subtree_len(input_len);
    let right_input_len = input_len - left_input_len;
    let right_input = &input[left_input_len..];
    let right_chunk_counter = chunk_counter + (left_input_len / BLAKE3_CHUNK_LEN) as u64;

    let mut cv_array = [0u8; 2 * MAX_SIMD_DEGREE_OR_2 * BLAKE3_OUT_LEN];
    let mut degree = blake3_simd_degree();
    if left_input_len > BLAKE3_CHUNK_LEN && degree == 1 {
        degree = 2;
    }
    let right_cvs_start = degree * BLAKE3_OUT_LEN;

    let left_n = compress_subtree_wide(input, left_input_len, key, chunk_counter, flags, &mut cv_array);
    let right_n = compress_subtree_wide(
        right_input,
        right_input_len,
        key,
        right_chunk_counter,
        flags,
        &mut cv_array[right_cvs_start..],
    );

    // The special case: simd_degree=1 ⇒ left_n=1 and right_n=1 ⇒ return both.
    if left_n == 1 {
        out[..2 * BLAKE3_OUT_LEN].copy_from_slice(&cv_array[..2 * BLAKE3_OUT_LEN]);
        return 2;
    }

    let num_chaining_values = left_n + right_n;
    compress_parents_parallel(&cv_array, num_chaining_values, key, flags, out)
}

fn compress_subtree_to_parent_node(
    input: &[u8],
    input_len: usize,
    key: &[u32; 8],
    chunk_counter: u64,
    flags: u8,
    out: &mut [u8],
) {
    let mut cv_array = [0u8; MAX_SIMD_DEGREE_OR_2 * BLAKE3_OUT_LEN];
    let mut num_cvs = compress_subtree_wide(input, input_len, key, chunk_counter, flags, &mut cv_array);
    debug_assert!(num_cvs <= MAX_SIMD_DEGREE_OR_2);
    if MAX_SIMD_DEGREE_OR_2 > 2 {
        // Condense >2 chaining values down to 2 parent inputs.
        let mut out_array = [0u8; MAX_SIMD_DEGREE_OR_2 * BLAKE3_OUT_LEN / 2];
        while num_cvs > 2 {
            num_cvs = compress_parents_parallel(&cv_array, num_cvs, key, flags, &mut out_array);
            cv_array[..num_cvs * BLAKE3_OUT_LEN].copy_from_slice(&out_array[..num_cvs * BLAKE3_OUT_LEN]);
        }
    }
    out[..2 * BLAKE3_OUT_LEN].copy_from_slice(&cv_array[..2 * BLAKE3_OUT_LEN]);
}

fn hasher_merge_cv_stack(self_: &mut Blake3State, total_len: u64) {
    let post_merge_stack_len = popcnt(total_len) as usize;
    while (self_.cv_stack_len as usize) > post_merge_stack_len {
        let top = self_.cv_stack_len as usize;
        let parent_node = &mut self_.cv_stack[(top - 2) * BLAKE3_OUT_LEN..top * BLAKE3_OUT_LEN];
        let output = parent_output(parent_node, &IV, self_.chunk.flags);
        // output_chaining_value writes into the same slot.
        let mut cvw = output.input_cv;
        blake3_compress_in_place(&mut cvw, &output.block, output.block_len, output.counter, output.flags);
        let mut tmp = [0u8; 32];
        store_cv_words(&mut tmp, cvw);
        self_.cv_stack[(top - 2) * BLAKE3_OUT_LEN..(top - 1) * BLAKE3_OUT_LEN]
            .copy_from_slice(&tmp);
        self_.cv_stack_len -= 1;
    }
}

fn hasher_push_cv(self_: &mut Blake3State, new_cv: &[u8], chunk_counter: u64) {
    hasher_merge_cv_stack(self_, chunk_counter);
    let top = self_.cv_stack_len as usize;
    self_.cv_stack[top * BLAKE3_OUT_LEN..(top + 1) * BLAKE3_OUT_LEN]
        .copy_from_slice(&new_cv[..BLAKE3_OUT_LEN]);
    self_.cv_stack_len += 1;
}

fn blake3_hasher_update_base(self_: &mut Blake3State, input: &[u8], input_len: usize) {
    let mut input = input;
    let mut input_len = input_len;
    if input_len == 0 {
        return;
    }

    // Finish a partial chunk that is already in the chunk_state.
    if chunk_state_len(&self_.chunk) > 0 {
        let mut take = BLAKE3_CHUNK_LEN - chunk_state_len(&self_.chunk);
        if take > input_len {
            take = input_len;
        }
        chunk_state_update(&mut self_.chunk, input, take);
        input = &input[take..];
        input_len -= take;
        if input_len > 0 {
            let output = chunk_state_output(&self_.chunk);
            let mut chunk_cv = [0u8; BLAKE3_OUT_LEN];
            output_chaining_value(&output, &mut chunk_cv);
            hasher_push_cv(self_, &chunk_cv, self_.chunk.chunk_counter);
            // chunk_state_reset (keeps flags, resets cv to key)
            self_.chunk.cv = IV;
            self_.chunk.chunk_counter += 1;
            self_.chunk.buf = [0u8; BLAKE3_BLOCK_LEN];
            self_.chunk.buf_len = 0;
            self_.chunk.blocks_compressed = 0;
        } else {
            return;
        }
    }

    while input_len > BLAKE3_CHUNK_LEN {
        let mut subtree_len = round_down_to_power_of_2(input_len as u64) as usize;
        let count_so_far = self_.chunk.chunk_counter * BLAKE3_CHUNK_LEN as u64;
        while (((subtree_len - 1) as u64) & count_so_far) != 0 {
            subtree_len /= 2;
        }
        let subtree_chunks = (subtree_len / BLAKE3_CHUNK_LEN) as u64;
        if subtree_len <= BLAKE3_CHUNK_LEN {
            let mut chunk_state = Blake3ChunkState {
                cv: IV,
                chunk_counter: self_.chunk.chunk_counter,
                buf: [0u8; BLAKE3_BLOCK_LEN],
                buf_len: 0,
                blocks_compressed: 0,
                flags: self_.chunk.flags,
            };
            chunk_state_update(&mut chunk_state, &input[..subtree_len], subtree_len);
            let output = chunk_state_output(&chunk_state);
            let mut cv = [0u8; BLAKE3_OUT_LEN];
            output_chaining_value(&output, &mut cv);
            hasher_push_cv(self_, &cv, chunk_state.chunk_counter);
        } else {
            let mut cv_pair = [0u8; 2 * BLAKE3_OUT_LEN];
            compress_subtree_to_parent_node(
                &input[..subtree_len],
                subtree_len,
                &IV,
                self_.chunk.chunk_counter,
                self_.chunk.flags,
                &mut cv_pair,
            );
            hasher_push_cv(self_, &cv_pair[..BLAKE3_OUT_LEN], self_.chunk.chunk_counter);
            hasher_push_cv(
                self_,
                &cv_pair[BLAKE3_OUT_LEN..],
                self_.chunk.chunk_counter + (subtree_chunks / 2),
            );
        }
        self_.chunk.chunk_counter += subtree_chunks;
        input = &input[subtree_len..];
        input_len -= subtree_len;
    }

    if input_len > 0 {
        chunk_state_update(&mut self_.chunk, input, input_len);
        hasher_merge_cv_stack(self_, self_.chunk.chunk_counter);
    }
}

fn blake3_hasher_finalize_seek(
    self_: &Blake3State,
    seek: u64,
    out: &mut [u8],
    out_len: usize,
) {
    if out_len == 0 {
        return;
    }

    if self_.cv_stack_len == 0 {
        let output = chunk_state_output(&self_.chunk);
        output_root_bytes(&output, seek, out, out_len);
        return;
    }
    let mut cvs_remaining;
    let mut output: Blake3Output;
    if chunk_state_len(&self_.chunk) > 0 {
        cvs_remaining = self_.cv_stack_len as usize;
        output = chunk_state_output(&self_.chunk);
    } else {
        cvs_remaining = (self_.cv_stack_len as usize) - 2;
        output = parent_output(
            &self_.cv_stack[cvs_remaining * 32..],
            &IV,
            self_.chunk.flags,
        );
    }
    while cvs_remaining > 0 {
        cvs_remaining -= 1;
        let mut parent_block = [0u8; BLAKE3_BLOCK_LEN];
        parent_block[..BLAKE3_OUT_LEN].copy_from_slice(&self_.cv_stack[cvs_remaining * 32..cvs_remaining * 32 + BLAKE3_OUT_LEN]);
        output_chaining_value(&output, &mut parent_block[BLAKE3_OUT_LEN..]);
        output = parent_output(&parent_block, &IV, self_.chunk.flags);
    }
    output_root_bytes(&output, seek, out, out_len);
}

impl Blake3Hasher {
    /// `blake3_hasher_init`: `hasher_init_base(self, IV, 0)`.
    pub fn blake3_hasher_init(&mut self) {
        let s = self.as_state();
        s.chunk = Blake3ChunkState {
            cv: IV,
            chunk_counter: 0,
            buf: [0u8; BLAKE3_BLOCK_LEN],
            buf_len: 0,
            blocks_compressed: 0,
            flags: 0,
        };
        s.cv_stack_len = 0;
    }

    /// `blake3_hasher_update`.
    pub fn blake3_hasher_update(&mut self, input: *const u8, n: usize) {
        let s = self.as_state();
        blake3_hasher_update_base(s, unsafe { core::slice::from_raw_parts(input, n) }, n);
    }

    /// `blake3_hasher_finalize` (`seek = 0`).
    pub fn blake3_hasher_finalize(&mut self, out: *mut u8, out_size: usize) {
        let s = self.as_state();
        blake3_hasher_finalize_seek(s, 0, unsafe { core::slice::from_raw_parts_mut(out, out_size) }, out_size);
    }

    #[inline(always)]
    fn as_state(&mut self) -> &mut Blake3State {
        debug_assert!(core::mem::size_of::<Blake3State>() == self.opaque.len());
        debug_assert!(core::mem::align_of::<Blake3State>() <= core::mem::align_of::<Blake3Hasher>());
        unsafe { &mut *(core::ptr::addr_of_mut!(self.opaque).cast::<Blake3State>()) }
    }
}

impl Default for Blake3Hasher {
    fn default() -> Self {
        Self { opaque: [0u8; core::mem::size_of::<Blake3State>()] }
    }
}

/// `hasher_blake3_force_portable()`: on the arm64 build the C control clears
/// nothing (SIMD NEON path and portable path agree); on x86 it forces the
/// portable compression. The Rust port uses the NEON compression on arm64 and
/// the portable compression elsewhere, so this is a no-op.
pub fn force_portable() {}

/// One-shot BLAKE3 (what `hash_api.c` does: init/update/finalize).
/// For inputs up to one chunk (1024 B — every CLI line) the tree state is not
/// needed, so skip the 1880-byte `Blake3Hasher` zeroing entirely.
pub fn blake3_hash(input: *const u8, n: usize, out: *mut u8, out_size: usize) {
    if n <= BLAKE3_CHUNK_LEN {
        let mut chunk = Blake3ChunkState {
            cv: IV,
            chunk_counter: 0,
            buf: [0u8; BLAKE3_BLOCK_LEN],
            buf_len: 0,
            blocks_compressed: 0,
            flags: 0,
        };
        let data: &[u8] = if n == 0 { &[] } else { unsafe { core::slice::from_raw_parts(input, n) } };
        chunk_state_update(&mut chunk, data, n);
        let output = chunk_state_output(&chunk);
        let dst: &mut [u8] = if out_size == 0 { &mut [] } else { unsafe { core::slice::from_raw_parts_mut(out, out_size) } };
        output_root_bytes(&output, 0, dst, out_size);
        return;
    }
    let mut h = Blake3Hasher::default();
    h.blake3_hasher_init();
    h.blake3_hasher_update(input, n);
    h.blake3_hasher_finalize(out, out_size);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn digest(msg: &[u8], out_len: usize) -> Vec<u8> {
        let mut h = Blake3Hasher::default();
        h.blake3_hasher_init();
        h.blake3_hasher_update(msg.as_ptr(), msg.len());
        let mut out = vec![0u8; out_len];
        h.blake3_hasher_finalize(out.as_mut_ptr(), out_len);
        out
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn neon_matches_portable() {
        let cv = [1u32, 2, 3, 4, 5, 6, 7, 8];
        let block: Vec<u8> = (0..64u8).map(|i| i.wrapping_mul(7).wrapping_add(1)).collect();
        let mut a = cv;
        let mut b = cv;
        neon::blake3_compress_in_place_neon(&mut a, &block, 64, 0x123456789abcdef0, 7);
        blake3_compress_in_place_portable(&mut b, &block, 64, 0x123456789abcdef0, 7);
        assert_eq!(a, b);
    }

    #[test]
    fn kat_blake3() {
        assert_eq!(
            hex(&digest(b"abc", 32)),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );
        let msg = vec![b'a'; 1024];
        assert_eq!(
            hex(&digest(&msg, 32)),
            "5a1c9e5d85d9898297037e8e24f69bb0e604a84c91c3b3ef4784a374812900d9"
        );
    }

    #[test]
    fn kat_blake3_official_multi_chunk() {
        // Official test_vectors.json cases: input[i] = i % 251.
        let vectors: &[(usize, &str)] = &[
            (1024, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"),
            (1025, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"),
            (2048, "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"),
            (2049, "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030"),
            (3072, "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2"),
            (3073, "7124b49501012f81cc7f11ca069ec9226cecb8a2c850cfe644e327d22d3e1cd3"),
            (4096, "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969"),
            (4097, "9b4052b38f1c5fc8b1f9ff7ac7b27cd242487b3d890d15c96a1c25b8aa0fb995"),
            (8192, "aae792484c8efe4f19e2ca7d371d8c467ffb10748d8a5a1ae579948f718a2a63"),
            (8193, "bab6c09cb8ce8cf459261398d2e7aef35700bf488116ceb94a36d0f5f1b7bc3b"),
            (16384, "f875d6646de28985646f34ee13be9a576fd515f76b5b0a26bb324735041ddde4"),
            (31744, "62b6960e1a44bcc1eb1a611a8d6235b6b4b78f32e7abc4fb4c6cdcce94895c47"),
            (102400, "bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085"),
        ];
        for &(len, expect) in vectors {
            let msg: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            assert_eq!(hex(&digest(&msg, 32)), expect, "one-shot len={len}");
            // Streaming with an awkward split must agree too.
            let mut h = Blake3Hasher::default();
            h.blake3_hasher_init();
            let split = len / 3;
            h.blake3_hasher_update(msg.as_ptr(), split);
            h.blake3_hasher_update(unsafe { msg.as_ptr().add(split) }, len - split);
            let mut out = [0u8; 32];
            h.blake3_hasher_finalize(out.as_mut_ptr(), 32);
            assert_eq!(hex(&out), expect, "streaming len={len}");
        }
    }

    #[test]
    fn force_portable_is_noop() {
        force_portable();
        assert_eq!(
            hex(&digest(b"abc", 32)),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );
    }
}
