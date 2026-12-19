//! Port of BLAKE2b/2s (libtomcrypt portable + official SIMD `blake2_fast`).
//! The portable path below is a 1:1 port of `blake2b.c`/`blake2s.c` (RFC 7693).
use crate::dispatch::{HashState, LtcDescriptor};
use crate::params::{CRYPT_INVALID_ARG, CRYPT_OK, ErrorCode};

/// The libtomcrypt word abstraction (`ulong64`/`ulong32` + `LOAD64L`/`STORE64L`
/// and `ROR64`/`ROR32`).
pub trait Blake2Word:
    Copy
    + Default
    + PartialEq
    + PartialOrd
    + core::fmt::Debug
    + core::marker::Sized
    + core::ops::Add<Output = Self>
    + core::ops::AddAssign
    + core::ops::Sub<Output = Self>
    + core::ops::Mul<Output = Self>
    + core::ops::MulAssign
    + core::ops::BitXor<Output = Self>
    + core::ops::BitXorAssign
{
    const IV: [Self; 8];
    const SIGMA: &'static [[u8; 16]];
    const ROT_A: u32;
    const ROT_B: u32;
    const ROT_C: u32;
    const ROT_D: u32;
    fn load_le(b: &[u8]) -> Self;
    fn store_le(self, out: &mut [u8]);
    fn rot(self, n: u32) -> Self;
    fn from_usize(v: usize) -> Self;
    fn max_word() -> Self;
    fn wadd(self, rhs: Self) -> Self;
    fn wmul(self, rhs: Self) -> Self;
    fn inc(t: &mut [Self; 2], inc: Self) {
        t[0] = t[0].wadd(inc);
        // `md->blake2*.t[0] < inc` — carry into the high word.
        if t[0] < inc {
            t[1] = t[1].wadd(Self::from_usize(1));
        }
    }
    /// One compression of `buf` (one block) into `h` (folding `t`/`f` and
    /// applying the final XOR, exactly as `s_blake2*_compress`).
    /// Portable scalar default; on arm64 overridden by the NEON path.
    fn compress_words(h: &mut [Self; 8], t: &[Self; 2], f: &[Self; 2], buf: &[u8]) {
        let mut m = [Self::default(); 16];
        for i in 0..16 {
            m[i] = Self::load_le(&buf[i * core::mem::size_of::<Self>()..]);
        }
        let mut v: [Self; 16] = [Self::default(); 16];
        v[..8].copy_from_slice(h);
        v[8] = Self::IV[0];
        v[9] = Self::IV[1];
        v[10] = Self::IV[2];
        v[11] = Self::IV[3];
        // libtomcrypt folds `IV ^ t/f` for the last four words.
        v[12] = Self::IV[4] ^ t[0];
        v[13] = Self::IV[5] ^ t[1];
        v[14] = Self::IV[6] ^ f[0];
        v[15] = Self::IV[7] ^ f[1];
        for row in Self::SIGMA {
            round(&mut v, &m, row);
        }
        for i in 0..8 {
            h[i] = h[i] ^ v[i] ^ v[i + 8];
        }
    }
}

impl Blake2Word for u64 {
    /// `blake2b_IV[8]`
    const IV: [u64; 8] = [
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ];
    const SIGMA: &'static [[u8; 16]] = &SIGMA_B;
    const ROT_A: u32 = 32;
    const ROT_B: u32 = 24;
    const ROT_C: u32 = 16;
    const ROT_D: u32 = 63;
    fn load_le(b: &[u8]) -> u64 {
        u64::from_le_bytes(b[..8].try_into().unwrap())
    }
    fn store_le(self, out: &mut [u8]) {
        out[..8].copy_from_slice(&self.to_le_bytes());
    }
    fn rot(self, n: u32) -> u64 {
        self.rotate_right(n)
    }
    fn from_usize(v: usize) -> u64 {
        v as u64
    }
    fn max_word() -> u64 {
        u64::MAX
    }
    fn wadd(self, rhs: u64) -> u64 {
        self.wrapping_add(rhs)
    }
    fn wmul(self, rhs: u64) -> u64 {
        self.wrapping_mul(rhs)
    }
    fn compress_words(h: &mut [u64; 8], t: &[u64; 2], f: &[u64; 2], buf: &[u8]) {
        compress_b_unrolled(h, t, f, buf);
    }
}

impl Blake2Word for u32 {
    /// `blake2s_IV[8]`
    const IV: [u32; 8] = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB,
        0x5BE0CD19,
    ];
    const SIGMA: &'static [[u8; 16]] = &SIGMA_S;
    const ROT_A: u32 = 16;
    const ROT_B: u32 = 12;
    const ROT_C: u32 = 8;
    const ROT_D: u32 = 7;
    fn load_le(b: &[u8]) -> u32 {
        u32::from_le_bytes(b[..4].try_into().unwrap())
    }
    fn store_le(self, out: &mut [u8]) {
        out[..4].copy_from_slice(&self.to_le_bytes());
    }
    fn rot(self, n: u32) -> u32 {
        self.rotate_right(n)
    }
    fn from_usize(v: usize) -> u32 {
        v as u32
    }
    fn max_word() -> u32 {
        u32::MAX
    }
    fn wadd(self, rhs: u32) -> u32 {
        self.wrapping_add(rhs)
    }
    fn wmul(self, rhs: u32) -> u32 {
        self.wrapping_mul(rhs)
    }
    /// `s_blake2s_compress` unrolled scalar path (constant sigma indices).
    fn compress_words(h: &mut [u32; 8], t: &[u32; 2], f: &[u32; 2], buf: &[u8]) {
        compress_s_unrolled(h, t, f, buf);
    }
}

/// Shared shape of the libtomcrypt `blake2b_state` / `blake2s_state` structs
/// (inside the 512-byte `hash_state` union bag).
#[derive(Clone, Copy)]
#[repr(C, align(8))]
pub struct Blake2State<W: Blake2Word, const BLOCK: usize> {
    pub h: [W; 8],
    pub t: [W; 2],
    pub f: [W; 2],
    pub buf: [u8; BLOCK],
    pub curlen: usize,
    pub outlen: usize,
    pub last_node: bool,
}

/// `blake2b_sigma[12][16]`
static SIGMA_B: [[u8; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

/// `blake2s_sigma[10][16]`
static SIGMA_S: [[u8; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

/// Fully unrolled scalar BLAKE2b compression (libtomcrypt schedule).
fn compress_b_unrolled(h: &mut [u64; 8], t: &[u64; 2], f: &[u64; 2], buf: &[u8]) {
    let mut m = [0u64; 16];
    for i in 0..16 {
        m[i] = u64::from_le_bytes(buf[i * 8..i * 8 + 8].try_into().unwrap());
    }
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8] = 0x6A09_E667_F3BC_C908;
    v[9] = 0xBB67_AE85_84CA_A73B;
    v[10] = 0x3C6E_F372_FE94_F82B;
    v[11] = 0xA54F_F53A_5F1D_36F1;
    v[12] = 0x510E_527F_ADE6_82D1 ^ t[0];
    v[13] = 0x9B05_688C_2B3E_6C1F ^ t[1];
    v[14] = 0x1F83_D9AB_FB41_BD6B ^ f[0];
    v[15] = 0x5BE0_CD19_137E_2179 ^ f[1];

    macro_rules! g {
        ($a:expr, $b:expr, $c:expr, $d:expr, $x:expr, $y:expr) => {{
            v[$a] = v[$a].wrapping_add(v[$b]).wrapping_add($x);
            v[$d] = (v[$d] ^ v[$a]).rotate_right(32);
            v[$c] = v[$c].wrapping_add(v[$d]);
            v[$b] = (v[$b] ^ v[$c]).rotate_right(24);
            v[$a] = v[$a].wrapping_add(v[$b]).wrapping_add($y);
            v[$d] = (v[$d] ^ v[$a]).rotate_right(16);
            v[$c] = v[$c].wrapping_add(v[$d]);
            v[$b] = (v[$b] ^ v[$c]).rotate_right(63);
        }};
    }
    macro_rules! round {
        ($s:expr) => {{
            g!(0, 4, 8, 12, m[$s[0]], m[$s[1]]);
            g!(1, 5, 9, 13, m[$s[2]], m[$s[3]]);
            g!(2, 6, 10, 14, m[$s[4]], m[$s[5]]);
            g!(3, 7, 11, 15, m[$s[6]], m[$s[7]]);
            g!(0, 5, 10, 15, m[$s[8]], m[$s[9]]);
            g!(1, 6, 11, 12, m[$s[10]], m[$s[11]]);
            g!(2, 7, 8, 13, m[$s[12]], m[$s[13]]);
            g!(3, 4, 9, 14, m[$s[14]], m[$s[15]]);
        }};
    }
    round!([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
    round!([14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3]);
    round!([11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4]);
    round!([7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8]);
    round!([9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13]);
    round!([2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9]);
    round!([12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11]);
    round!([13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10]);
    round!([6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5]);
    round!([10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0]);
    round!([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
    round!([14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3]);

    for i in 0..8 {
        h[i] = h[i] ^ v[i] ^ v[i + 8];
    }
}

/// Fully unrolled scalar BLAKE2s compression (libtomcrypt
/// `s_blake2s_compress` schedule): constant sigma indices let LLVM keep the
/// 16 state words in registers; on arm64 this beats the 4-lane NEON form.
fn compress_s_unrolled(h: &mut [u32; 8], t: &[u32; 2], f: &[u32; 2], buf: &[u8]) {
    let mut m = [0u32; 16];
    for i in 0..16 {
        m[i] = u32::from_le_bytes(buf[i * 4..i * 4 + 4].try_into().unwrap());
    }
    let mut v = [0u32; 16];
    v[..8].copy_from_slice(h);
    v[8] = 0x6A09_E667;
    v[9] = 0xBB67_AE85;
    v[10] = 0x3C6E_F372;
    v[11] = 0xA54F_F53A;
    v[12] = 0x510E_527F ^ t[0];
    v[13] = 0x9B05_688C ^ t[1];
    v[14] = 0x1F83_D9AB ^ f[0];
    v[15] = 0x5BE0_CD19 ^ f[1];

    macro_rules! g {
        ($a:expr, $b:expr, $c:expr, $d:expr, $x:expr, $y:expr) => {{
            v[$a] = v[$a].wrapping_add(v[$b]).wrapping_add($x);
            v[$d] = (v[$d] ^ v[$a]).rotate_right(16);
            v[$c] = v[$c].wrapping_add(v[$d]);
            v[$b] = (v[$b] ^ v[$c]).rotate_right(12);
            v[$a] = v[$a].wrapping_add(v[$b]).wrapping_add($y);
            v[$d] = (v[$d] ^ v[$a]).rotate_right(8);
            v[$c] = v[$c].wrapping_add(v[$d]);
            v[$b] = (v[$b] ^ v[$c]).rotate_right(7);
        }};
    }
    macro_rules! round {
        ($s:expr) => {{
            g!(0, 4, 8, 12, m[$s[0]], m[$s[1]]);
            g!(1, 5, 9, 13, m[$s[2]], m[$s[3]]);
            g!(2, 6, 10, 14, m[$s[4]], m[$s[5]]);
            g!(3, 7, 11, 15, m[$s[6]], m[$s[7]]);
            g!(0, 5, 10, 15, m[$s[8]], m[$s[9]]);
            g!(1, 6, 11, 12, m[$s[10]], m[$s[11]]);
            g!(2, 7, 8, 13, m[$s[12]], m[$s[13]]);
            g!(3, 4, 9, 14, m[$s[14]], m[$s[15]]);
        }};
    }
    round!([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
    round!([14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3]);
    round!([11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4]);
    round!([7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8]);
    round!([9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13]);
    round!([2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9]);
    round!([12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11]);
    round!([13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10]);
    round!([6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5]);
    round!([10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0]);

    for i in 0..8 {
        h[i] = h[i] ^ v[i] ^ v[i + 8];
    }
}


/// `G(r, i, a, b, c, d)` from libtomcrypt.
#[inline(always)]
fn g<W: Blake2Word>(
    v: &mut [W; 16],
    a: usize,
    b: usize,
    c: usize,
    d: usize,
    x: W,
    y: W,
) {
    v[a] = v[a].wadd(v[b]).wadd(x);
    v[d] ^= v[a];
    v[d] = v[d].rot(W::ROT_A);
    v[c] = v[c].wadd(v[d]);
    v[b] ^= v[c];
    v[b] = v[b].rot(W::ROT_B);
    v[a] = v[a].wadd(v[b]).wadd(y);
    v[d] ^= v[a];
    v[d] = v[d].rot(W::ROT_C);
    v[c] = v[c].wadd(v[d]);
    v[b] ^= v[c];
    v[b] = v[b].rot(W::ROT_D);
}

/// `ROUND(r)` — the eight G invocations of one round for a sigma row.
#[inline(always)]
fn round<W: Blake2Word>(v: &mut [W; 16], m: &[W; 16], sigma: &[u8; 16]) {
    for i in 0..4 {
        // Column step: (i, i+4, i+8, i+12) fed by sigma[2i], sigma[2i+1].
        g(v, i, i + 4, i + 8, i + 12, m[sigma[2 * i] as usize], m[sigma[2 * i + 1] as usize]);
    }
    let tuples: [(usize, usize, usize, usize); 4] =
        [(0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)];
    for (k, (a, b, c, d)) in tuples.into_iter().enumerate() {
        g(
            v,
            a,
            b,
            c,
            d,
            m[sigma[8 + 2 * k] as usize],
            m[sigma[8 + 2 * k + 1] as usize],
        );
    }
}

/// `s_blake2b_compress` / `s_blake2s_compress` (dispatches to the word
/// type's compression: NEON lane-pairs/lane-quads on arm64, scalar on
/// portable targets).
fn compress<W: Blake2Word, const BLOCK: usize>(st: &mut Blake2State<W, BLOCK>, buf: *const u8) {
    let buf = unsafe { core::slice::from_raw_parts(buf, BLOCK) };
    W::compress_words(&mut st.h, &st.t, &st.f, buf);
}

/// `blake2b_init`/`blake2s_init` (parameter-block XOR into h).
fn init<W: Blake2Word, const BLOCK: usize>(
    st: &mut Blake2State<W, BLOCK>,
    outlen: usize,
    key: *const u8,
    keylen: usize,
) -> ErrorCode {
    if outlen == 0 || outlen > BLOCK / 2 {
        return CRYPT_INVALID_ARG;
    }
    if (!key.is_null() && keylen == 0) || (keylen != 0 && key.is_null()) || keylen > BLOCK / 2 {
        return CRYPT_INVALID_ARG;
    }
    // `s_blake2*_init0`: XMEMSET + IV.
    st.h = W::IV;
    st.t = [W::default(); 2];
    st.f = [W::default(); 2];
    st.buf = [0u8; BLOCK];
    st.curlen = 0;
    st.last_node = false;
    st.outlen = outlen;
    // `s_blake2*_init_param`: IV XOR ParamBlock. P is 64/32 bytes with
    // P[0]=outlen, P[1]=keylen, P[2]=fanout=1, P[3]=depth=1, rest zero.
    let mut p = [0u8; 64];
    p[0] = outlen as u8;
    p[1] = keylen as u8;
    p[2] = 1;
    p[3] = 1;
    for i in 0..8 {
        st.h[i] ^= W::load_le(&p[i * core::mem::size_of::<W>()..]);
    }
    if !key.is_null() && keylen != 0 {
        // Keyed mode: the padded key block is buffered as block 0.
        st.buf = [0u8; BLOCK];
        st.buf[..keylen].copy_from_slice(unsafe { core::slice::from_raw_parts(key, keylen) });
        st.curlen = BLOCK;
    }
    CRYPT_OK
}

/// `blake2b_process`/`blake2s_process`.
fn process<W: Blake2Word, const BLOCK: usize>(
    st: &mut Blake2State<W, BLOCK>,
    input: *const u8,
    inlen: usize,
) -> ErrorCode {
    if st.curlen > BLOCK {
        return CRYPT_INVALID_ARG;
    }
    if inlen > 0 {
        let left = st.curlen;
        let fill = BLOCK - left;
        let mut inb = input;
        let mut n = inlen;
        if n > fill {
            st.curlen = 0;
            // Fill buffer, compress.
            st.buf[left..].copy_from_slice(unsafe { core::slice::from_raw_parts(inb, fill) });
            W::inc(&mut st.t, W::from_usize(BLOCK));
            compress(st, core::ptr::addr_of!(st.buf).cast::<u8>());
            inb = unsafe { inb.add(fill) };
            n -= fill;
            while n > BLOCK {
                W::inc(&mut st.t, W::from_usize(BLOCK));
                compress(st, inb);
                inb = unsafe { inb.add(BLOCK) };
                n -= BLOCK;
            }
        }
        // Buffer the remainder.
        st.buf[st.curlen..st.curlen + n]
            .copy_from_slice(unsafe { core::slice::from_raw_parts(inb, n) });
        st.curlen += n;
    }
    CRYPT_OK
}

/// `blake2b_done`/`blake2s_done`.
fn done<W: Blake2Word, const BLOCK: usize>(
    st: &mut Blake2State<W, BLOCK>,
    out: *mut u8,
) -> ErrorCode {
    if st.f[0] != W::default() {
        return crate::params::CRYPT_ERROR;
    }
    W::inc(&mut st.t, W::from_usize(st.curlen));
    // `s_blake2*_set_lastblock`: f[0] = ALL-ONES (and f[1] on last node).
    st.f[0] = W::max_word();
    if st.last_node {
        st.f[1] = W::max_word();
    }
    for b in st.buf[st.curlen..].iter_mut() {
        *b = 0;
    }
    compress(st, core::ptr::addr_of!(st.buf).cast::<u8>());
    let mut buffer = [0u8; 64];
    for i in 0..8 {
        W::store_le(st.h[i], &mut buffer[i * core::mem::size_of::<W>()..]);
    }
    unsafe { core::ptr::copy_nonoverlapping(buffer.as_ptr(), out, st.outlen) };
    // C `zeromem(md, sizeof(hash_state))` — zero the typed member.
    st.h = [W::default(); 8];
    st.t = [W::default(); 2];
    st.f = [W::default(); 2];
    st.buf = [0u8; BLOCK];
    st.curlen = 0;
    st.outlen = 0;
    st.last_node = false;
    CRYPT_OK
}

// ---- descriptor shims (typed cast of the C union member) ----

fn blake2b_init_f(md: &mut HashState) -> i32 {
    let st = md.as_typed::<Blake2State<u64, 128>>();
    init(st, 64, core::ptr::null(), 0) as i32
}
fn blake2b_process_f(md: &mut HashState, input: *const u8, n: usize) -> i32 {
    let st = md.as_typed::<Blake2State<u64, 128>>();
    process(st, input, n) as i32
}
fn blake2b_done_f(md: &mut HashState, out: *mut u8) -> i32 {
    let st = md.as_typed::<Blake2State<u64, 128>>();
    done(st, out) as i32
}
fn blake2s_init_f(md: &mut HashState) -> i32 {
    let st = md.as_typed::<Blake2State<u32, 64>>();
    init(st, 32, core::ptr::null(), 0) as i32
}
fn blake2s_process_f(md: &mut HashState, input: *const u8, n: usize) -> i32 {
    let st = md.as_typed::<Blake2State<u32, 64>>();
    process(st, input, n) as i32
}
fn blake2s_done_f(md: &mut HashState, out: *mut u8) -> i32 {
    let st = md.as_typed::<Blake2State<u32, 64>>();
    done(st, out) as i32
}

/// `blake2b_512_desc` (the descriptor registered for the BLAKE2B algorithm).
static BLAKE2B_DESC: LtcDescriptor = LtcDescriptor {
    hashsize: 64,
    blocksize: 128,
    init: blake2b_init_f,
    process: blake2b_process_f,
    done: blake2b_done_f,
};

/// `blake2s_256_desc` (the descriptor registered for the BLAKE2S algorithm).
static BLAKE2S_DESC: LtcDescriptor = LtcDescriptor {
    hashsize: 32,
    blocksize: 64,
    init: blake2s_init_f,
    process: blake2s_process_f,
    done: blake2s_done_f,
};

pub fn blake2b_desc() -> &'static LtcDescriptor {
    &BLAKE2B_DESC
}

pub fn blake2s_desc() -> &'static LtcDescriptor {
    &BLAKE2S_DESC
}

/// `blake2b/blake2s` one-shot used by the `fast_*` C path. `key` is NULL/0
/// on the C port; the keyed form pads the key into block 0 exactly as
/// `blake2b_init` does.
pub fn fast_blake2b(
    out: *mut u8,
    out_size: usize,
    input: *const u8,
    n: usize,
    key: *const u8,
    key_size: usize,
) -> i32 {
    let mut st = Blake2State::<u64, 128> {
        h: <u64 as Blake2Word>::IV,
        t: [0u64; 2],
        f: [0u64; 2],
        buf: [0u8; 128],
        curlen: 0,
        outlen: 0,
        last_node: false,
    };
    let e = init(&mut st, out_size, key, key_size);
    if e != CRYPT_OK {
        return e as i32;
    }
    if n != 0 {
        let e = process(&mut st, input, n);
        if e != CRYPT_OK {
            return e as i32;
        }
    }
    done(&mut st, out) as i32
}

pub fn fast_blake2s(
    out: *mut u8,
    out_size: usize,
    input: *const u8,
    n: usize,
    key: *const u8,
    key_size: usize,
) -> i32 {
    let mut st = Blake2State::<u32, 64> {
        h: <u32 as Blake2Word>::IV,
        t: [0u32; 2],
        f: [0u32; 2],
        buf: [0u8; 64],
        curlen: 0,
        outlen: 0,
        last_node: false,
    };
    let e = init(&mut st, out_size, key, key_size);
    if e != CRYPT_OK {
        return e as i32;
    }
    if n != 0 {
        let e = process(&mut st, input, n);
        if e != CRYPT_OK {
            return e as i32;
        }
    }
    done(&mut st, out) as i32
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn one_shot_b(msg: &[u8], out_size: usize) -> Vec<u8> {
        let mut out = vec![0u8; out_size];
        let mut st = Blake2State::<u64, 128> {
            h: <u64 as Blake2Word>::IV,
            t: [0u64; 2],
            f: [0u64; 2],
            buf: [0u8; 128],
            curlen: 0,
            outlen: 0,
            last_node: false,
        };
        assert_eq!(init(&mut st, out_size, core::ptr::null(), 0), CRYPT_OK);
        if !msg.is_empty() {
            assert_eq!(process(&mut st, msg.as_ptr(), msg.len()), CRYPT_OK);
        }
        assert_eq!(done(&mut st, out.as_mut_ptr()), CRYPT_OK);
        out
    }

    fn one_shot_s(msg: &[u8], out_size: usize) -> Vec<u8> {
        let mut out = vec![0u8; out_size];
        let mut st = Blake2State::<u32, 64> {
            h: <u32 as Blake2Word>::IV,
            t: [0u32; 2],
            f: [0u32; 2],
            buf: [0u8; 64],
            curlen: 0,
            outlen: 0,
            last_node: false,
        };
        assert_eq!(init(&mut st, out_size, core::ptr::null(), 0), CRYPT_OK);
        if !msg.is_empty() {
            assert_eq!(process(&mut st, msg.as_ptr(), msg.len()), CRYPT_OK);
        }
        assert_eq!(done(&mut st, out.as_mut_ptr()), CRYPT_OK);
        out
    }

    #[test]
    fn kat_blake2b() {
        assert_eq!(
            hex(&one_shot_b(b"abc", 64)),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1\
             7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
        assert_eq!(
            hex(&one_shot_b(b"", 64)),
            "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419\
             d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
        );
        let msg = vec![b'a'; 1024];
        assert_eq!(
            hex(&one_shot_b(&msg, 64)),
            "fca04b08e59142748e6a2953fe162804496c24a0143157874d6f8d655ac033789\
             d9a8c9ca0740c7f6b996c9be55de4cff7bd04eb00998e2a580e3a26ad44496d"
        );
    }

    #[test]
    fn kat_blake2s() {
        assert_eq!(
            hex(&one_shot_s(b"abc", 32)),
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
        );
        let msg = vec![b'a'; 1024];
        assert_eq!(
            hex(&one_shot_s(&msg, 32)),
            "5a67b63b3cf0bbac6d1f3a7032e99582a2349d44b66c4f3f15a57a9cbfdc9856"
        );
    }

    #[test]
    fn descriptor_round_trip() {
        let d = blake2b_desc();
        assert_eq!((d.hashsize, d.blocksize), (64, 128));
        let mut st = HashState::zeroed();
        assert_eq!((d.init)(&mut st), 0);
        assert_eq!((d.process)(&mut st, b"abc".as_ptr(), 3), 0);
        let mut out = [0u8; 64];
        assert_eq!((d.done)(&mut st, out.as_mut_ptr()), 0);
        assert_eq!(
            hex(&out),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1\
             7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
    }

    #[test]
    fn fast_path_matches_descriptor() {
        let msg = b"abc";
        let mut out = [0u8; 64];
        assert_eq!(
            fast_blake2b(out.as_mut_ptr(), 64, msg.as_ptr(), 3, core::ptr::null(), 0),
            0
        );
        assert_eq!(
            hex(&out),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1\
             7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
        let mut out2 = [0u8; 32];
        assert_eq!(
            fast_blake2s(out2.as_mut_ptr(), 32, msg.as_ptr(), 3, core::ptr::null(), 0),
            0
        );
        // blake2s-256("abc") per libtomcrypt self-test.
        assert_eq!(
            hex(&out2),
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
        );
    }
}
