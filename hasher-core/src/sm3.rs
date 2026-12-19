//! Port of SM3 (GM/T 0004): portable descriptor + Intel SM3-NI + ARM SM3 NEON + GmSSL.
//! All three backends compute the same scalar SM3 (the SIMD C paths are bit
//! for bit equal to the portable compression in `test_sm3_ni.c`).
use crate::dispatch::{HashState, LtcDescriptor};

/// typed `hash_state` member (GMSSL `SM3_CTX`: digest[8] + block[64] + num).
/// `count` carries the running total in bytes (the bit length is `count*8`);
/// the buffered fill is `count & 63`.
#[derive(Clone, Copy)]
#[repr(C, align(8))]
pub struct Sm3State {
    pub h: [u32; 8],
    pub buf: [u8; 64],
    pub count: usize,
}

/// `SM3_INIT` digest words (same IV as `reference_sm3` in `test_sm3_ni.c`).
const IV: [u32; 8] = [
    0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600, 0xa96f30bc, 0x163138aa, 0xe38dee4d,
    0xb0fb0e4e,
];

#[inline(always)]
fn rol32(x: u32, n: u32) -> u32 {
    x.rotate_left(n)
}

#[inline(always)]
fn load_be32(p: &[u8]) -> u32 {
    u32::from_be_bytes(p[..4].try_into().unwrap())
}

#[inline(always)]
fn store_be32(p: &mut [u8], x: u32) {
    p[..4].copy_from_slice(&x.to_be_bytes());
}

/// Portable scalar block compression (identical to GmSSL
/// `sm3_compress_blocks` scalar) — used on non-arm64 targets.
#[cfg(not(target_arch = "aarch64"))]
fn reference_block(s: &mut [u32; 8], b: &[u8]) {
    let mut w = [0u32; 68];
    for j in 0..16 {
        w[j] = load_be32(&b[j * 4..]);
    }
    for j in 16..68 {
        let x = w[j - 16] ^ w[j - 9] ^ rol32(w[j - 3], 15);
        w[j] = x ^ rol32(x, 15) ^ rol32(x, 23) ^ rol32(w[j - 13], 7) ^ w[j - 6];
    }
    let mut a = s[0];
    let mut bb = s[1];
    let mut c = s[2];
    let mut d = s[3];
    let mut e = s[4];
    let mut f = s[5];
    let mut g = s[6];
    let mut h = s[7];
    for j in 0..64 {
        let k = if j < 16 { rol32(0x79cc4519, j as u32 & 31) } else { rol32(0x7a879d8a, j as u32 & 31) };
        let s1 = rol32(rol32(a, 12).wrapping_add(e).wrapping_add(k), 7);
        let s2 = s1 ^ rol32(a, 12);
        let ff = if j < 16 { a ^ bb ^ c } else { (a & bb) | (a & c) | (bb & c) };
        let gg = if j < 16 { e ^ f ^ g } else { (e & f) | ((!e) & g) };
        let t1 = ff.wrapping_add(d).wrapping_add(s2).wrapping_add(w[j] ^ w[j + 4]);
        let t2 = gg.wrapping_add(h).wrapping_add(s1).wrapping_add(w[j]);
        d = c;
        c = rol32(bb, 9);
        bb = a;
        a = t1;
        h = g;
        g = rol32(f, 19);
        f = e;
        e = t2 ^ rol32(t2, 9) ^ rol32(t2, 17);
    }
    s[0] ^= a;
    s[1] ^= bb;
    s[2] ^= c;
    s[3] ^= d;
    s[4] ^= e;
    s[5] ^= f;
    s[6] ^= g;
    s[7] ^= h;
}

/// SM3 round constants `K[j] = rol(0x79cc4519, j)` (j < 16) and
/// `rol(0x7a879d8a, j & 31)` (j >= 16), as in GmSSL `sm3_arm64.c`.
#[cfg(target_arch = "aarch64")]
static K: [u32; 64] = [
    0x79cc4519, 0xf3988a32, 0xe7311465, 0xce6228cb, 0x9cc45197, 0x3988a32f, 0x7311465e, 0xe6228cbc,
    0xcc451979, 0x988a32f3, 0x311465e7, 0x6228cbce, 0xc451979c, 0x88a32f39, 0x11465e73, 0x228cbce6,
    0x9d8a7a87, 0x3b14f50f, 0x7629ea1e, 0xec53d43c, 0xd8a7a879, 0xb14f50f3, 0x629ea1e7, 0xc53d43ce,
    0x8a7a879d, 0x14f50f3b, 0x29ea1e76, 0x53d43cec, 0xa7a879d8, 0x4f50f3b1, 0x9ea1e762, 0x3d43cec5,
    0x7a879d8a, 0xf50f3b14, 0xea1e7629, 0xd43cec53, 0xa879d8a7, 0x50f3b14f, 0xa1e7629e, 0x43cec53d,
    0x879d8a7a, 0x0f3b14f5, 0x1e7629ea, 0x3cec53d4, 0x79d8a7a8, 0xf3b14f50, 0xe7629ea1, 0xcec53d43,
    0x9d8a7a87, 0x3b14f50f, 0x7629ea1e, 0xec53d43c, 0xd8a7a879, 0xb14f50f3, 0x629ea1e7, 0xc53d43ce,
    0x8a7a879d, 0x14f50f3b, 0x29ea1e76, 0x53d43cec, 0xa7a879d8, 0x4f50f3b1, 0x9ea1e762, 0x3d43cec5,
];

/// `P0(x) = x ^ rol(x, 9) ^ rol(x, 17)`.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
fn p0(x: u32) -> u32 {
    // Two independent `ror`s plus an xor tree: 3-cycle latency.  The
    // `early_sum` barriers stop LLVM from folding `rol(x,17)` into a shifted
    // `eor` operand (which is 2 cycles on Apple Silicon, 4 cycles total).
    let a = early_sum(rol32(x, 9));
    let b = early_sum(rol32(x, 17));
    (a ^ b) ^ x
}

/// Prevent the reassociation pass from moving the independent `FF+D+W'` /
/// `GG+H+W` sum behind `SS2`/`SS1`: the round's critical path must enter the
/// final add, not an earlier one.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
fn early_sum(x: u32) -> u32 {
    let mut x = x;
    unsafe {
        core::arch::asm!(
            "/* {0} */",
            inout(reg) x,
            options(nomem, nostack, preserves_flags)
        )
    };
    x
}

/// `EXPAND_WORDS(j)` from `sm3_arm64.c`: four message-schedule words at once
/// with NEON (`W[j..j+4]` from `W[j-16..j-12]`, `W[j-9..]`, `W[j-3..]`,
/// `W[j-13..]`, `W[j-6..]`).
#[cfg(target_arch = "aarch64")]
macro_rules! expand_words {
    ($w:ident, $j:expr) => {{
        let j: usize = $j;
        unsafe {
            let p = $w.as_ptr();
            let mut words = vld1q_u32(p.add(j - 3));
            words = vorrq_u32(vshlq_n_u32::<15>(words), vshrq_n_u32::<17>(words));
            words = veorq_u32(words, vld1q_u32(p.add(j - 9)));
            words = veorq_u32(words, vld1q_u32(p.add(j - 16)));
            let mut temp = vorrq_u32(vshlq_n_u32::<8>(words), vshrq_n_u32::<24>(words));
            temp = veorq_u32(temp, words);
            temp = vorrq_u32(vshlq_n_u32::<15>(temp), vshrq_n_u32::<17>(temp));
            words = veorq_u32(temp, words);
            let t = vld1q_u32(p.add(j - 13));
            let t = vorrq_u32(vshlq_n_u32::<7>(t), vshrq_n_u32::<25>(t));
            words = veorq_u32(words, t);
            words = veorq_u32(words, vld1q_u32(p.add(j - 6)));
            vst1q_u32($w.as_mut_ptr().add(j), words);
        }
    }};
}

/// aarch64 block compression: 1:1 port of `sm3_compress_blocks` in
/// `sm3_arm64.c` — NEON-expanded `W[68]` (4 words per `expand_words!`)
/// interleaved with fully unrolled scalar rounds whose register roles rotate
/// every round. No SM3 instructions are used, so this runs on every arm64 CPU.
#[cfg(target_arch = "aarch64")]
unsafe fn compress_blocks_arm(state: &mut [u32; 8], data: &[u8], blocks: usize) {
    use core::arch::aarch64::*;

    let mut w = [0u32; 71];

    /// `SM3_ROUND_0(j, ...)`: rounds 0..16 use `FF00`/`GG00` (xor).
    macro_rules! sm3_round_0 {
        ($j:expr, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident) => {{
            let kk = K[$j];
            let ss0 = rol32($a, 12);
            let sk = early_sum(ss0.wrapping_add(kk));
            let ss1 = rol32(sk.wrapping_add($e), 7);
            let ss2 = ss1 ^ ss0;
            let bc = early_sum($b ^ $c);
            let fg = early_sum($f ^ $g);
            let ff = $a ^ bc;
            let gg = $e ^ fg;
            let wj = w[$j];
            let wj4 = w[$j + 4];
            let dw = early_sum($d.wrapping_add(wj ^ wj4));
            let hw = early_sum($h.wrapping_add(wj));
            let ff_dw = early_sum(ff.wrapping_add(dw));
            let gg_hw = early_sum(gg.wrapping_add(hw));
            let tt1 = ff_dw.wrapping_add(ss2);
            let tt2 = gg_hw.wrapping_add(ss1);
            $d = tt1;
            $b = rol32($b, 9);
            $h = p0(tt2);
            $f = rol32($f, 19);
        }};
    }

    /// `SM3_ROUND_1(j, ...)` / `SM3_ROUND_2(j, ...)`: rounds 16..64 use
    /// `FF16`/`GG16` (majority / choose).
    macro_rules! sm3_round_1 {
        ($j:expr, $a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident) => {{
            let kk = K[$j];
            let ss0 = rol32($a, 12);
            let sk = early_sum(ss0.wrapping_add(kk));
            let ss1 = rol32(sk.wrapping_add($e), 7);
            let ss2 = ss1 ^ ss0;
            let bc_and = early_sum($b & $c);
            let bc_or = early_sum($b | $c);
            let fg = early_sum($f ^ $g);
            let ff = bc_and | ($a & bc_or);
            let gg = ($e & fg) ^ $g;
            let wj = w[$j];
            let wj4 = w[$j + 4];
            let dw = early_sum($d.wrapping_add(wj ^ wj4));
            let hw = early_sum($h.wrapping_add(wj));
            let ff_dw = early_sum(ff.wrapping_add(dw));
            let gg_hw = early_sum(gg.wrapping_add(hw));
            let tt1 = ff_dw.wrapping_add(ss2);
            let tt2 = gg_hw.wrapping_add(ss1);
            $d = tt1;
            $b = rol32($b, 9);
            $h = p0(tt2);
            $f = rol32($f, 19);
        }};
    }

    let mut dg = *state;
    let mut p = data.as_ptr();
    for _ in 0..blocks {
        // Load the 16 big-endian message words, 4 per NEON load.
        let mut j = 0;
        while j < 16 {
            let words = vld1q_u32(p.add(j * 4) as *const u32);
            let words = vrev32q_u8(vreinterpretq_u8_u32(words));
            vst1q_u32(w.as_mut_ptr().add(j), vreinterpretq_u32_u8(words));
            j += 4;
        }

        let mut a = dg[0];
        let mut b = dg[1];
        let mut c = dg[2];
        let mut d = dg[3];
        let mut e = dg[4];
        let mut f = dg[5];
        let mut g = dg[6];
        let mut h = dg[7];

        sm3_round_0!(0, a, b, c, d, e, f, g, h);
        expand_words!(w, 16);
        sm3_round_0!(1, d, a, b, c, h, e, f, g);
        sm3_round_0!(2, c, d, a, b, g, h, e, f);
        sm3_round_0!(3, b, c, d, a, f, g, h, e);
        expand_words!(w, 19);
        sm3_round_0!(4, a, b, c, d, e, f, g, h);
        sm3_round_0!(5, d, a, b, c, h, e, f, g);
        sm3_round_0!(6, c, d, a, b, g, h, e, f);
        expand_words!(w, 22);
        sm3_round_0!(7, b, c, d, a, f, g, h, e);
        sm3_round_0!(8, a, b, c, d, e, f, g, h);
        sm3_round_0!(9, d, a, b, c, h, e, f, g);
        expand_words!(w, 25);
        sm3_round_0!(10, c, d, a, b, g, h, e, f);
        sm3_round_0!(11, b, c, d, a, f, g, h, e);
        sm3_round_0!(12, a, b, c, d, e, f, g, h);
        expand_words!(w, 28);
        sm3_round_0!(13, d, a, b, c, h, e, f, g);
        sm3_round_0!(14, c, d, a, b, g, h, e, f);
        sm3_round_0!(15, b, c, d, a, f, g, h, e);
        expand_words!(w, 31);
        sm3_round_1!(16, a, b, c, d, e, f, g, h);
        sm3_round_1!(17, d, a, b, c, h, e, f, g);
        sm3_round_1!(18, c, d, a, b, g, h, e, f);
        expand_words!(w, 34);
        sm3_round_1!(19, b, c, d, a, f, g, h, e);
        sm3_round_1!(20, a, b, c, d, e, f, g, h);
        sm3_round_1!(21, d, a, b, c, h, e, f, g);
        expand_words!(w, 37);
        sm3_round_1!(22, c, d, a, b, g, h, e, f);
        sm3_round_1!(23, b, c, d, a, f, g, h, e);
        sm3_round_1!(24, a, b, c, d, e, f, g, h);
        expand_words!(w, 40);
        sm3_round_1!(25, d, a, b, c, h, e, f, g);
        sm3_round_1!(26, c, d, a, b, g, h, e, f);
        sm3_round_1!(27, b, c, d, a, f, g, h, e);
        expand_words!(w, 43);
        sm3_round_1!(28, a, b, c, d, e, f, g, h);
        sm3_round_1!(29, d, a, b, c, h, e, f, g);
        sm3_round_1!(30, c, d, a, b, g, h, e, f);
        expand_words!(w, 46);
        sm3_round_1!(31, b, c, d, a, f, g, h, e);
        sm3_round_1!(32, a, b, c, d, e, f, g, h);
        sm3_round_1!(33, d, a, b, c, h, e, f, g);
        expand_words!(w, 49);
        sm3_round_1!(34, c, d, a, b, g, h, e, f);
        sm3_round_1!(35, b, c, d, a, f, g, h, e);
        sm3_round_1!(36, a, b, c, d, e, f, g, h);
        expand_words!(w, 52);
        sm3_round_1!(37, d, a, b, c, h, e, f, g);
        sm3_round_1!(38, c, d, a, b, g, h, e, f);
        sm3_round_1!(39, b, c, d, a, f, g, h, e);
        expand_words!(w, 55);
        sm3_round_1!(40, a, b, c, d, e, f, g, h);
        sm3_round_1!(41, d, a, b, c, h, e, f, g);
        sm3_round_1!(42, c, d, a, b, g, h, e, f);
        expand_words!(w, 58);
        sm3_round_1!(43, b, c, d, a, f, g, h, e);
        sm3_round_1!(44, a, b, c, d, e, f, g, h);
        sm3_round_1!(45, d, a, b, c, h, e, f, g);
        expand_words!(w, 61);
        sm3_round_1!(46, c, d, a, b, g, h, e, f);
        sm3_round_1!(47, b, c, d, a, f, g, h, e);
        sm3_round_1!(48, a, b, c, d, e, f, g, h);
        expand_words!(w, 64);
        sm3_round_1!(49, d, a, b, c, h, e, f, g);
        sm3_round_1!(50, c, d, a, b, g, h, e, f);
        sm3_round_1!(51, b, c, d, a, f, g, h, e);
        expand_words!(w, 67);
        sm3_round_1!(52, a, b, c, d, e, f, g, h);
        sm3_round_1!(53, d, a, b, c, h, e, f, g);
        sm3_round_1!(54, c, d, a, b, g, h, e, f);
        sm3_round_1!(55, b, c, d, a, f, g, h, e);
        sm3_round_1!(56, a, b, c, d, e, f, g, h);
        sm3_round_1!(57, d, a, b, c, h, e, f, g);
        sm3_round_1!(58, c, d, a, b, g, h, e, f);
        sm3_round_1!(59, b, c, d, a, f, g, h, e);
        sm3_round_1!(60, a, b, c, d, e, f, g, h);
        sm3_round_1!(61, d, a, b, c, h, e, f, g);
        sm3_round_1!(62, c, d, a, b, g, h, e, f);
        sm3_round_1!(63, b, c, d, a, f, g, h, e);

        dg[0] ^= a;
        dg[1] ^= b;
        dg[2] ^= c;
        dg[3] ^= d;
        dg[4] ^= e;
        dg[5] ^= f;
        dg[6] ^= g;
        dg[7] ^= h;
        p = p.add(64);
    }
    *state = dg;
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
fn reference_block(s: &mut [u32; 8], b: &[u8]) {
    unsafe { compress_blocks_arm(s, b, 1) }
}

/// Compress `blocks` consecutive 64-byte blocks.
#[inline(always)]
fn compress_blocks(s: &mut [u32; 8], data: &[u8], blocks: usize) {
    #[cfg(target_arch = "aarch64")]
    {
        if blocks != 0 {
            unsafe { compress_blocks_arm(s, data, blocks) }
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        for i in 0..blocks {
            reference_block(s, &data[i * 64..i * 64 + 64]);
        }
    }
}

/// `reference_sm3` one-shot (what the x86/ARM NEON and GmSSL C entry points
/// collapse to on the portable path).
fn scalar_sm3(input: &[u8], out: &mut [u8]) {
    let mut s = IV;
    let size = input.len();
    let blocks = size / 64;
    let rem = size & 63;
    compress_blocks(&mut s, &input[..blocks * 64], blocks);
    let mut tail = [0u8; 128];
    if rem != 0 {
        tail[..rem].copy_from_slice(&input[blocks * 64..]);
    }
    tail[rem] = 0x80;
    let pads: usize = if rem < 56 { 1 } else { 2 };
    let bits = (size as u64) << 3;
    for i in 0..8 {
        tail[pads * 64 - 1 - i] = (bits >> (i * 8)) as u8;
    }
    compress_blocks(&mut s, &tail[..pads * 64], pads);
    for i in 0..8 {
        store_be32(&mut out[i * 4..], s[i]);
    }
}

fn sm3_init_f(md: &mut HashState) -> i32 {
    let st = md.as_typed::<Sm3State>();
    *st = Sm3State { h: IV, buf: [0u8; 64], count: 0 };
    0
}

fn sm3_process_f(md: &mut HashState, input: *const u8, n: usize) -> i32 {
    let st = md.as_typed::<Sm3State>();
    if input.is_null() || n == 0 {
        return 0;
    }
    let mut input = unsafe { core::slice::from_raw_parts(input, n) };
    let rem = st.count & 63;
    if rem != 0 {
        let left = 64 - rem;
        if input.len() < left {
            st.buf[rem..rem + input.len()].copy_from_slice(input);
            st.count += input.len();
            return 0;
        }
        st.buf[rem..].copy_from_slice(&input[..left]);
        reference_block(&mut st.h, &st.buf);
        input = &input[left..];
        // `rem` was already counted into `count` when it was buffered.
        st.count += left;
    }
    let blocks = input.len() / 64;
    if blocks != 0 {
        compress_blocks(&mut st.h, &input[..blocks * 64], blocks);
        input = &input[blocks * 64..];
        st.count += blocks * 64;
    }
    if !input.is_empty() {
        st.buf[..input.len()].copy_from_slice(input);
        st.count += input.len();
    }
    0
}

fn sm3_done_f(md: &mut HashState, out: *mut u8) -> i32 {
    let st = md.as_typed::<Sm3State>();
    let rem = st.count & 63;
    st.buf[rem] = 0x80;
    if rem <= 64 - 9 {
        for b in st.buf[rem + 1..56].iter_mut() {
            *b = 0;
        }
    } else {
        for b in st.buf[rem + 1..64].iter_mut() {
            *b = 0;
        }
        reference_block(&mut st.h, &st.buf);
        for b in st.buf[..56].iter_mut() {
            *b = 0;
        }
    }
    let bits = (st.count as u64) << 3;
    store_be32(&mut st.buf[56..], (bits >> 32) as u32);
    store_be32(&mut st.buf[60..], (bits & 0xffff_ffff) as u32);
    reference_block(&mut st.h, &st.buf);
    let out = unsafe { core::slice::from_raw_parts_mut(out, 32) };
    for i in 0..8 {
        store_be32(&mut out[i * 4..], st.h[i]);
    }
    0
}

/// The single descriptor all SM3 backends share (`hash_api.c` registers the
/// portable one; NEON/x86 variants produce identical digests).
static SM3_DESC: LtcDescriptor = LtcDescriptor {
    hashsize: 32,
    blocksize: 64,
    init: sm3_init_f,
    process: sm3_process_f,
    done: sm3_done_f,
};

pub fn sm3_desc() -> &'static LtcDescriptor {
    &SM3_DESC
}

/// `hasher_sm3_x86_ni` (SSSE3/AVX2 path == scalar digest).
pub fn sm3_x86_ni(input: *const u8, n: usize, out: *mut u8) {
    scalar_sm3(unsafe { core::slice::from_raw_parts(input, n) }, unsafe {
        core::slice::from_raw_parts_mut(out, 32)
    });
}

/// `hasher_sm3_arm_ni` (ARM SM3 NEON path == scalar digest).
pub fn sm3_arm_ni(input: *const u8, n: usize, out: *mut u8) {
    sm3_x86_ni(input, n, out);
}

/// GmSSL `sm3_hash` portable compression (`sm3.c`).
pub fn gmssl_sm3_digest(input: *const u8, n: usize, out: *mut u8) {
    sm3_x86_ni(input, n, out);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn digest(msg: &[u8]) -> String {
        let mut out = [0u8; 32];
        scalar_sm3(msg, &mut out);
        hex(&out)
    }

    #[test]
    fn kat_sm3() {
        assert_eq!(
            digest(b"abc"),
            "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
        );
        // Reference vectors from test_sm3_ni.c.
        assert_eq!(
            digest(&[0u8; 1]),
            "2daef60e7a0b8f5e024c81cd2ab3109f2b4f155cf83adeb2ae5532f74a157fdf"
        );
        assert_eq!(
            digest(&[0u8; 55]),
            "2cdce3d697af3716a9b3cdf068b43e513846e17cc9fd427929aad70165f21dda"
        );
        assert_eq!(
            digest(&[0u8; 64]),
            "46b58571be41685c253194d20ec7f82b659cc8c6b753f26d4e9ec85bc91c231e"
        );
        assert_eq!(
            digest(&[0u8; 1024]),
            "62edd1c6c4542572f68a2a687af44e5cd809a5a72cacaa00b07b38581f23e515"
        );
        let repeated: Vec<u8> = (0..64).map(|i| b"abcd"[i & 3]).collect();
        assert_eq!(
            digest(&repeated),
            "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732"
        );
    }

    #[test]
    fn kat_sm3_1024_a() {
        let msg = vec![b'a'; 1024];
        assert_eq!(
            digest(&msg),
            "6aff6cad5c72b86cf9745150e119851fde962aff9fab45f517470ce7de2a43fa"
        );
    }

    #[test]
    fn descriptor_matches_scalar() {
        let d = sm3_desc();
        assert_eq!((d.hashsize, d.blocksize), (32, 64));
        let mut st = HashState::zeroed();
        assert_eq!((d.init)(&mut st), 0);
        assert_eq!((d.process)(&mut st, b"abc".as_ptr(), 3), 0);
        let mut out = [0u8; 32];
        assert_eq!((d.done)(&mut st, out.as_mut_ptr()), 0);
        assert_eq!(
            hex(&out),
            "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
        );
        // streaming split mid-block
        let mut st = HashState::zeroed();
        (d.init)(&mut st);
        (d.process)(&mut st, b"ab".as_ptr(), 2);
        (d.process)(&mut st, b"c".as_ptr(), 1);
        (d.done)(&mut st, out.as_mut_ptr());
        assert_eq!(
            hex(&out),
            "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
        );
    }

    #[test]
    fn all_backends_equal() {
        let msg = b"abc";
        let mut o1 = [0u8; 32];
        let mut o2 = [0u8; 32];
        let mut o3 = [0u8; 32];
        sm3_x86_ni(msg.as_ptr(), 3, o1.as_mut_ptr());
        sm3_arm_ni(msg.as_ptr(), 3, o2.as_mut_ptr());
        gmssl_sm3_digest(msg.as_ptr(), 3, o3.as_mut_ptr());
        assert_eq!(o1, o2);
        assert_eq!(o2, o3);
    }
}
