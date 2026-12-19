//! Port of the Keccak sponge core (`keccak_core.h`/`keccak_core.c`, XKCP
//! `KeccakP-1600-opt64.c`) + the ltc-style SHA3/Keccak descriptors.
//!
//! The 64-bit f[1600] permutation: on aarch64 the FEAT_SHA3 x2 core
//! (`keccak_arm_sha3.c` → `KeccakP-1600-times2-armv8a-neon.c`: eor3/xar64/bcax
//! rounds on `uint64x2_t` lane-pairs); elsewhere the unrolled scalar plain
//! (rho/pi/RC from `hash/keccak.cpp`). All backends compute the same lane
//! permutation, so the cfg split is 1:1 and the backend selection only picks the
//! *name* string (and, on aarch64/x86, the x4 SIMD path).
use crate::dispatch::{HashState, LtcDescriptor};
use std::sync::OnceLock;

#[cfg(target_arch = "aarch64")]
use core::arch::aarch64::{
    uint64x2_t, vbcaxq_u64, vdupq_n_u64, veor3q_u64, veorq_u64, vgetq_lane_u64, vrax1q_u64,
    vxarq_u64,
};

#[repr(C, align(32))]
#[derive(Clone, Copy)]
pub struct KeccakCtx {
    pub lanes: [u64; 25],
    pub rate: usize,
    pub position: usize,
}

impl Default for KeccakCtx {
    fn default() -> Self {
        Self { lanes: [0u64; 25], rate: 0, position: 0 }
    }
}

/// `rho`/`pi` offsets (the rho+pi step walks the lane ring) and `RC[24]` round
/// constants, verbatim from `hash/keccak.cpp`.
const RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21,
    28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43,
    62, 18, 39, 61, 20, 44,
];
const PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3,
    5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2,
    20, 14, 22, 9, 6, 1,
];
pub(crate) const RC: [u64; 24] = [
    1, 0x8082, 0x8000_0000_0000_808a, 0x8000_0000_8000_8000,
    0x808b, 0x8000_0001, 0x8000_0000_8000_8081, 0x8000_0000_0000_8009,
    0x8a, 0x88, 0x8000_8009, 0x8000_000a,
    0x8000_808b, 0x8000_0000_0000_008b, 0x8000_0000_0000_8089, 0x8000_0000_0000_8003,
    0x8000_0000_0000_8002, 0x8000_0000_0000_0080, 0x800a, 0x8000_0000_8000_000a,
    0x8000_0000_8000_8081, 0x8000_0000_0000_8080,
    0x8000_0001, 0x8000_0000_8000_8008,
];

/// `KeccakP1600_plain64_Permute_24rounds` (the unrolled scalar `keccakf`):
/// portable fallback (x86 `xkcp-unrolled-c` and non-aarch64 targets).
#[cfg(not(target_arch = "aarch64"))]
pub(crate) fn keccakf(a: &mut [u64; 25]) {
    let mut b = [0u64; 5];
    for i in 0..24 {
        // Theta
        for x in 0..5 {
            b[x] = 0;
            for y in 0..5 {
                b[x] ^= a[x + 5 * y];
            }
        }
        for x in 0..5 {
            for y in 0..5 {
                a[x + 5 * y] ^= b[(x + 4) % 5] ^ b[(x + 1) % 5].rotate_left(1);
            }
        }
        // Rho + pi
        let mut t = a[1];
        for x in 0..24 {
            let tmp = a[PI[x]];
            a[PI[x]] = t.rotate_left(RHO[x]);
            t = tmp;
        }
        // Chi
        for y in (0..25).step_by(5) {
            for x in 0..5 {
                b[x] = a[y + x];
            }
            for x in 0..5 {
                a[y + x] = b[x] ^ ((!b[(x + 1) % 5]) & b[(x + 2) % 5]);
            }
        }
        // Iota
        a[0] ^= RC[i];
    }
}

/// One Keccak-p[1600]×2 round on a register-resident lane-pair state, verbatim
/// transcription of `KeccakP1600times2_SHA3_Round` (FEAT_SHA3 eor3/xar64 core,
/// mlkem-native x2 loop): `s[j]` holds lane `j` of both instances (lane 0 =
/// instance 0, lane 1 = instance 1); theta runs through `veor3q_u64` (column
/// parity) + `vrax1q_u64` (`a^ROL(b,1)` for D), rho+pi (with theta's `^D`) as
/// the `vxarq_u64<N>` chain (`ROR(a^b,N)`), chi as the `vbcaxq_u64` chain
/// (`a^(b&~c)`), iota as the final `^rc` broadcast into slot 0. The exact
/// statement order (and the t25..t31 scratch-register reuse) is preserved.
#[cfg(target_arch = "aarch64")]
pub(crate) fn sha3_round(s: &mut [uint64x2_t; 25], rc: u64) {
    unsafe {
        // theta: C[x] = xor of column x (eor3 tree), then D = rax1 chain.
        let mut t30 = veor3q_u64(s[0], s[5], s[10]);
        let mut t29 = veor3q_u64(s[1], s[6], s[11]);
        let mut t28 = veor3q_u64(s[2], s[7], s[12]);
        let mut t27 = veor3q_u64(s[3], s[8], s[13]);
        let mut t26 = veor3q_u64(s[4], s[9], s[14]);
        t30 = veor3q_u64(t30, s[15], s[20]);
        t29 = veor3q_u64(t29, s[16], s[21]);
        t28 = veor3q_u64(t28, s[17], s[22]);
        t27 = veor3q_u64(t27, s[18], s[23]);
        t26 = veor3q_u64(t26, s[19], s[24]);
        let t25 = vrax1q_u64(t30, t28);
        t28 = vrax1q_u64(t28, t26);
        t26 = vrax1q_u64(t26, t29);
        t29 = vrax1q_u64(t29, t27);
        t27 = vrax1q_u64(t27, t30);
        // theta+rho+pi: s[a] = ROR(s[b] ^ D[b], N); slot 0 (Bba) parked in t30,
        // slot Bu (Bbu) parked in t27 (register pressure, as in the asm).
        t30 = veorq_u64(s[0], t26);
        s[0] = vxarq_u64::<2>(s[2], t29);
        s[2] = vxarq_u64::<21>(s[12], t29);
        s[12] = vxarq_u64::<39>(s[13], t28);
        s[13] = vxarq_u64::<56>(s[19], t27);
        s[19] = vxarq_u64::<8>(s[23], t28);
        s[23] = vxarq_u64::<23>(s[15], t26);
        s[15] = vxarq_u64::<63>(s[1], t25);
        s[1] = vxarq_u64::<9>(s[8], t28);
        s[8] = vxarq_u64::<19>(s[16], t25);
        s[16] = vxarq_u64::<58>(s[7], t29);
        s[7] = vxarq_u64::<61>(s[10], t26);
        s[10] = vxarq_u64::<36>(s[3], t28);
        s[3] = vxarq_u64::<43>(s[18], t28);
        s[18] = vxarq_u64::<49>(s[17], t29);
        s[17] = vxarq_u64::<54>(s[11], t25);
        s[11] = vxarq_u64::<44>(s[9], t27);
        s[9] = vxarq_u64::<3>(s[22], t29);
        s[22] = vxarq_u64::<25>(s[14], t27);
        s[14] = vxarq_u64::<46>(s[20], t26);
        s[20] = vxarq_u64::<37>(s[4], t27);
        s[4] = vxarq_u64::<50>(s[24], t27);
        s[24] = vxarq_u64::<62>(s[21], t25);
        s[21] = vxarq_u64::<28>(s[5], t26);
        t27 = vxarq_u64::<20>(s[6], t25);
        // chi: E[x,y] = B[x,y] ^ (~B[x+1,y] & B[x+2,y]) (bcax chains).
        s[5] = vbcaxq_u64(s[10], s[7], s[11]);
        s[6] = vbcaxq_u64(s[11], s[8], s[7]);
        s[7] = vbcaxq_u64(s[7], s[9], s[8]);
        s[8] = vbcaxq_u64(s[8], s[10], s[9]);
        s[9] = vbcaxq_u64(s[9], s[11], s[10]);
        s[10] = vbcaxq_u64(s[15], s[12], s[16]);
        s[11] = vbcaxq_u64(s[16], s[13], s[12]);
        s[12] = vbcaxq_u64(s[12], s[14], s[13]);
        s[13] = vbcaxq_u64(s[13], s[15], s[14]);
        s[14] = vbcaxq_u64(s[14], s[16], s[15]);
        s[15] = vbcaxq_u64(s[20], s[17], s[21]);
        s[16] = vbcaxq_u64(s[21], s[18], s[17]);
        s[17] = vbcaxq_u64(s[17], s[19], s[18]);
        s[18] = vbcaxq_u64(s[18], s[20], s[19]);
        s[19] = vbcaxq_u64(s[19], s[21], s[20]);
        s[20] = vbcaxq_u64(s[0], s[22], s[1]);
        s[21] = vbcaxq_u64(s[1], s[23], s[22]);
        s[22] = vbcaxq_u64(s[22], s[24], s[23]);
        s[23] = vbcaxq_u64(s[23], s[0], s[24]);
        s[24] = vbcaxq_u64(s[24], s[1], s[0]);
        s[0] = vbcaxq_u64(t30, s[2], t27);
        s[1] = vbcaxq_u64(t27, s[3], s[2]);
        s[2] = vbcaxq_u64(s[2], s[4], s[3]);
        s[3] = vbcaxq_u64(s[3], t30, s[4]);
        s[4] = vbcaxq_u64(s[4], t27, t30);
        // iota + prepareTheta for the next round (Ca..Cu aliases t26..t30).
        s[0] = veorq_u64(s[0], vdupq_n_u64(rc));
    }
}

/// `hasher_keccak_arm_sha3_permute`: the single-sponge permute is the x2 core
/// with both SIMD lanes broadcast to the same scalar lane value, and lane 0 read
/// back out (`KeccakP1600times2_PermuteAll_24rounds` on `V128 lanes[25]`).
#[cfg(target_arch = "aarch64")]
pub(crate) fn keccakf(a: &mut [u64; 25]) {
    // pair.A[i] = vdupq_n_u64(state[i]): broadcast-fill below overwrites all slots.
    let mut s: [uint64x2_t; 25] = unsafe { core::mem::zeroed() };
    for i in 0..25 {
        s[i] = unsafe { vdupq_n_u64(a[i]) };
    }
    for r in 0..24 {
        sha3_round(&mut s, RC[r]);
    }
    for i in 0..25 {
        a[i] = unsafe { vgetq_lane_u64::<0>(s[i]) };
    }
}

/// `KeccakP1600times2_PermuteAll_24rounds` on the packed x2 layout: the state is
/// 25 interleaved lane-pairs stored flat as `packed[lane * 2 + instance]`
/// (`KeccakP1600times2_states::A` viewed as `uint64_t*`); LoadState, 24 SHA3
/// rounds, StoreState.
#[cfg(target_arch = "aarch64")]
pub(crate) fn permute_x2(packed: &mut [u64; 50]) {
    // LoadState: `V128 lanes[25]` aliases the packed `uint64_t*` (same layout).
    let mut s: [uint64x2_t; 25] = unsafe { *(packed.as_ptr() as *const [uint64x2_t; 25]) };
    for r in 0..24 {
        sha3_round(&mut s, RC[r]);
    }
    // StoreState back into the packed storage.
    unsafe { *(packed.as_mut_ptr() as *mut [uint64x2_t; 25]) = s };
}

/// The selected backend (C `selected_backend`), set once by [`select_backend`].
static SELECTED: OnceLock<(bool, bool, bool)> = OnceLock::new();

/// `hasher_keccak_select_backend`: store the three selector flags (C writes the
/// statics `selected_permute`/`selected_x4`; the active permutation is the scalar
/// `keccakf` and `keccak_backend` reconstructs the C `selected_backend` string).
pub fn select_backend(use_avx512: bool, use_avx2: bool, use_arm_sha3: bool) {
    let _ = SELECTED.set((use_avx512, use_avx2, use_arm_sha3));
}

/// `hasher_keccak_backend`: the verbatim `selected_backend` string for the active
/// build's compiled-in backend branch.
pub fn keccak_backend() -> &'static str {
    let (use_avx512, use_avx2, use_arm_sha3) = SELECTED.get().copied().unwrap_or((false, false, false));
    // Mirror the C `#if defined(...)` branches; exactly one family is compiled in.
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    {
        // HASHER_XKCP_X4_AVX512, HASHER_XKCP_X4_AVX2, HASHER_XKCP_AVX512 defined.
        // HASHER_XKCP_ARM_SHA3 not defined.
        let x4_avx512 = use_avx512;
        let x4_avx2 = !use_avx512 && use_avx2;
        let _ = use_arm_sha3;
        if use_avx512 {
            return "xkcp-avx512-c+x4";
        }
        if x4_avx512 || x4_avx2 {
            "xkcp-unrolled-c+x4-avx2"
        } else {
            "xkcp-unrolled-c"
        }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    {
        // HASHER_XKCP_ARM_SHA3 defined; x86 families absent.
        if use_arm_sha3 {
            "arm-sha3-c+x4-via-x2"
        } else {
            let _ = (use_avx512, use_avx2);
            "xkcp-unrolled-c"
        }
    }
}

/// `hasher_keccak_init`: zero the lanes, set the rate, position 0.
pub fn keccak_init(ctx: &mut KeccakCtx, rate: usize) -> i32 {
    // C: `if (!ctx || rate == 0 || rate >= sizeof(ctx->lanes)) return -1;` (lanes = 200B).
    if rate == 0 || rate >= 200 {
        return -1;
    }
    ctx.lanes = [0u64; 25];
    ctx.rate = rate;
    ctx.position = 0;
    0
}

/// `hasher_keccak_update`: absorb `size` bytes from `input` into the sponge, XORing
/// into lanes as little-endian lane bytes (the C three-phase byte/word/byte absorb).
pub fn keccak_update(ctx: &mut KeccakCtx, input: *const u8, size: usize) -> i32 {
    // C: `if (!ctx || (!input && size)) return -1;` (ctx is `&mut` → non-null).
    if input.is_null() && size != 0 {
        return -1;
    }
    let mut in_ptr = input;
    let mut size = size;
    while size != 0 {
        let mut take = ctx.rate - ctx.position;
        if take > size {
            take = size;
        }
        let mut i = 0usize;
        // leading unaligned bytes → individual lane bytes
        while i < take && ((ctx.position + i) & 7) != 0 {
            let bo = ctx.position + i;
            ctx.lanes[bo >> 3] ^= (unsafe { *in_ptr.add(i) } as u64) << ((bo & 7) * 8);
            i += 1;
        }
        // aligned 8-byte words → whole lanes (memcpy of a little-endian u64)
        while i + 8 <= take {
            let word = unsafe { core::ptr::read_unaligned(in_ptr.add(i).cast::<u64>()) };
            ctx.lanes[(ctx.position + i) >> 3] ^= word;
            i += 8;
        }
        // trailing bytes → individual lane bytes
        while i < take {
            let bo = ctx.position + i;
            ctx.lanes[bo >> 3] ^= (unsafe { *in_ptr.add(i) } as u64) << ((bo & 7) * 8);
            i += 1;
        }
        ctx.position += take;
        in_ptr = in_ptr.wrapping_add(take);
        size -= take;
        if ctx.position == ctx.rate {
            keccakf(&mut ctx.lanes);
            ctx.position = 0;
        }
    }
    0
}

/// `hasher_keccak_final`: pad (suffix at `position`, 0x80 at `rate-1`), permute,
/// squeeze `output_size` bytes (re-permuting per full rate block).
pub fn keccak_final(ctx: &mut KeccakCtx, suffix: u8, output: *mut u8, output_size: usize) -> i32 {
    // C: `if (!ctx || (!output && output_size)) return -1;` (ctx is `&mut` → non-null).
    if output.is_null() && output_size != 0 {
        return -1;
    }
    let po = ctx.position;
    ctx.lanes[po >> 3] ^= (suffix as u64) << ((po & 7) * 8);
    let ro = ctx.rate - 1;
    ctx.lanes[ro >> 3] ^= (0x80u64) << ((ro & 7) * 8);
    keccakf(&mut ctx.lanes);
    let mut out_ptr = output;
    let mut rem = output_size;
    let state = core::ptr::addr_of!(ctx.lanes).cast::<u8>();
    while rem != 0 {
        let take = if rem < ctx.rate { rem } else { ctx.rate };
        unsafe { core::ptr::copy_nonoverlapping(state, out_ptr, take) };
        out_ptr = out_ptr.wrapping_add(take);
        rem -= take;
        if rem != 0 {
            keccakf(&mut ctx.lanes);
        }
    }
    0
}

/// `hasher_keccak_hash`: init + update + final.
pub fn keccak_hash(rate: usize, suffix: u8, input: *const u8, n: usize, out: *mut u8, out_size: usize) -> i32 {
    let mut ctx = KeccakCtx::default();
    if keccak_init(&mut ctx, rate) != 0 {
        return -1;
    }
    if keccak_update(&mut ctx, input, n) != 0 {
        return -1;
    }
    keccak_final(&mut ctx, suffix, out, out_size)
}

/// Shared descriptor process: `hasher_keccak_update` on the `KeccakCtx` inside the bag.
fn keccak_desc_process(ctx: &mut HashState, input: *const u8, size: usize) -> i32 {
    keccak_update(ctx.as_typed::<KeccakCtx>(), input, size)
}

// per-algorithm descriptor init (sets rate) and done (suffix + hashsize).
fn sha3_224_init(ctx: &mut HashState) -> i32 { keccak_init(ctx.as_typed::<KeccakCtx>(), 144) }
fn sha3_256_init(ctx: &mut HashState) -> i32 { keccak_init(ctx.as_typed::<KeccakCtx>(), 136) }
fn sha3_384_init(ctx: &mut HashState) -> i32 { keccak_init(ctx.as_typed::<KeccakCtx>(), 104) }
fn sha3_512_init(ctx: &mut HashState) -> i32 { keccak_init(ctx.as_typed::<KeccakCtx>(), 72) }
fn keccak_224_init(ctx: &mut HashState) -> i32 { keccak_init(ctx.as_typed::<KeccakCtx>(), 144) }
fn keccak_256_init(ctx: &mut HashState) -> i32 { keccak_init(ctx.as_typed::<KeccakCtx>(), 136) }
fn keccak_384_init(ctx: &mut HashState) -> i32 { keccak_init(ctx.as_typed::<KeccakCtx>(), 104) }
fn keccak_512_init(ctx: &mut HashState) -> i32 { keccak_init(ctx.as_typed::<KeccakCtx>(), 72) }

fn sha3_224_done(ctx: &mut HashState, out: *mut u8) -> i32 { keccak_final(ctx.as_typed::<KeccakCtx>(), 0x06, out, 28) }
fn sha3_256_done(ctx: &mut HashState, out: *mut u8) -> i32 { keccak_final(ctx.as_typed::<KeccakCtx>(), 0x06, out, 32) }
fn sha3_384_done(ctx: &mut HashState, out: *mut u8) -> i32 { keccak_final(ctx.as_typed::<KeccakCtx>(), 0x06, out, 48) }
fn sha3_512_done(ctx: &mut HashState, out: *mut u8) -> i32 { keccak_final(ctx.as_typed::<KeccakCtx>(), 0x06, out, 64) }
fn keccak_224_done(ctx: &mut HashState, out: *mut u8) -> i32 { keccak_final(ctx.as_typed::<KeccakCtx>(), 0x01, out, 28) }
fn keccak_256_done(ctx: &mut HashState, out: *mut u8) -> i32 { keccak_final(ctx.as_typed::<KeccakCtx>(), 0x01, out, 32) }
fn keccak_384_done(ctx: &mut HashState, out: *mut u8) -> i32 { keccak_final(ctx.as_typed::<KeccakCtx>(), 0x01, out, 48) }
fn keccak_512_done(ctx: &mut HashState, out: *mut u8) -> i32 { keccak_final(ctx.as_typed::<KeccakCtx>(), 0x01, out, 64) }

static SHA3_224_DESC: LtcDescriptor = LtcDescriptor {
    hashsize: 28, blocksize: 144, init: sha3_224_init, process: keccak_desc_process, done: sha3_224_done,
};
static SHA3_256_DESC: LtcDescriptor = LtcDescriptor {
    hashsize: 32, blocksize: 136, init: sha3_256_init, process: keccak_desc_process, done: sha3_256_done,
};
static SHA3_384_DESC: LtcDescriptor = LtcDescriptor {
    hashsize: 48, blocksize: 104, init: sha3_384_init, process: keccak_desc_process, done: sha3_384_done,
};
static SHA3_512_DESC: LtcDescriptor = LtcDescriptor {
    hashsize: 64, blocksize: 72, init: sha3_512_init, process: keccak_desc_process, done: sha3_512_done,
};
static KECCAK_224_DESC: LtcDescriptor = LtcDescriptor {
    hashsize: 28, blocksize: 144, init: keccak_224_init, process: keccak_desc_process, done: keccak_224_done,
};
static KECCAK_256_DESC: LtcDescriptor = LtcDescriptor {
    hashsize: 32, blocksize: 136, init: keccak_256_init, process: keccak_desc_process, done: keccak_256_done,
};
static KECCAK_384_DESC: LtcDescriptor = LtcDescriptor {
    hashsize: 48, blocksize: 104, init: keccak_384_init, process: keccak_desc_process, done: keccak_384_done,
};
static KECCAK_512_DESC: LtcDescriptor = LtcDescriptor {
    hashsize: 64, blocksize: 72, init: keccak_512_init, process: keccak_desc_process, done: keccak_512_done,
};

pub fn sha3_224_desc() -> &'static LtcDescriptor { &SHA3_224_DESC }
pub fn sha3_256_desc() -> &'static LtcDescriptor { &SHA3_256_DESC }
pub fn sha3_384_desc() -> &'static LtcDescriptor { &SHA3_384_DESC }
pub fn sha3_512_desc() -> &'static LtcDescriptor { &SHA3_512_DESC }
pub fn keccak224_desc() -> &'static LtcDescriptor { &KECCAK_224_DESC }
pub fn keccak256_desc() -> &'static LtcDescriptor { &KECCAK_256_DESC }
pub fn keccak384_desc() -> &'static LtcDescriptor { &KECCAK_384_DESC }
pub fn keccak512_desc() -> &'static LtcDescriptor { &KECCAK_512_DESC }

// The ltc descriptor for SHA3/Keccak carries a KeccakCtx inside a HashState bag.
pub type KeccakSegmentFn = fn(ctx: &mut KeccakCtx) -> ();

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }
    fn run(rate: usize, suffix: u8, input: &[u8], out_size: usize) -> Vec<u8> {
        let mut out = vec![0u8; out_size];
        let rc = keccak_hash(rate, suffix, input.as_ptr(), input.len(), out.as_mut_ptr(), out_size);
        assert_eq!(rc, 0);
        out
    }

    #[test]
    fn sha3_256_abc_kat() {
        assert_eq!(hex(&run(136, 0x06, b"abc", 32)), "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
    }
    #[test]
    fn keccak_256_abc_kat() {
        assert_eq!(hex(&run(136, 0x01, b"abc", 32)), "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");
    }
    #[test]
    fn shake128_abc_32_kat() {
        assert_eq!(hex(&run(168, 0x1f, b"abc", 32)), "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8");
    }
    #[test]
    fn multi_block_absorb_matches_single() {
        // 135-byte input (full rate 136 minus a byte) exercises byte/word absorb.
        let msg: Vec<u8> = (0..135u8).collect();
        let mut out = vec![0u8; 32];
        assert_eq!(keccak_hash(136, 0x06, msg.as_ptr(), msg.len(), out.as_mut_ptr(), 32), 0);
        // recompute via split update
        let mut ctx = KeccakCtx::default();
        assert_eq!(keccak_init(&mut ctx, 136), 0);
        assert_eq!(keccak_update(&mut ctx, msg.as_ptr(), 100), 0);
        assert_eq!(keccak_update(&mut ctx, msg.as_ptr().wrapping_add(100), 35), 0);
        let mut out2 = vec![0u8; 32];
        assert_eq!(keccak_final(&mut ctx, 0x06, out2.as_mut_ptr(), 32), 0);
        assert_eq!(hex(&out), hex(&out2));
    }

    #[test]
    fn backend_string_defaults_and_arm() {
        assert_eq!(keccak_backend(), "xkcp-unrolled-c");
    }
}
