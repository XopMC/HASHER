//! Port of XXH3-128 (xxHash xxh3.h/xxhash.h): full short/long paths, 64-bit seed.
//! The portable scalar path of the vendored header; on arm64 the long path's
//! 64-byte stripe accumulation runs on `uint64x2_t` lane-pairs (bit-exact
//! against the scalar rounds — same numbers, vectorized lane helper).
#[cfg(target_arch = "aarch64")]
use core::arch::aarch64::*;

// ---- constants (xxhash.h) ----

const PRIME32_1: u64 = 0x9E37_79B1;
const PRIME32_2: u64 = 0x85EB_CA77;
const PRIME32_3: u64 = 0xC2B2_AE3D;
const PRIME64_1: u64 = 0x9E37_79B1_85EB_CA87;
const PRIME64_2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const PRIME64_3: u64 = 0x1656_67B1_9E37_79F9;
const PRIME64_4: u64 = 0x85EB_CA77_C2B2_AE63;
const PRIME64_5: u64 = 0x27D4_EB2F_1656_67C5;
const PRIME_MX1: u64 = 0x1656_6791_9E37_79F9;
const PRIME_MX2: u64 = 0x9FB2_1C65_1E98_DF25;

const SECRET_DEFAULT_SIZE: usize = 192;
const SECRET_SIZE_MIN: usize = 136;
const MIDSIZE_MAX: usize = 240;
const STRIPE_LEN: usize = 64;
const SECRET_CONSUME_RATE: usize = 8;
const ACC_NB: usize = STRIPE_LEN / 8;
const SECRET_LASTACC_START: usize = 7;
const SECRET_MERGEACCS_START: usize = 11;
const MIDSIZE_STARTOFFSET: usize = 3;
const MIDSIZE_LASTOFFSET: usize = 17;

/// `XXH3_kSecret[192]`
static K_SECRET: [u8; SECRET_DEFAULT_SIZE] = [
    0xb8, 0xfe, 0x6c, 0x39, 0x23, 0xa4, 0x4b, 0xbe, 0x7c, 0x01, 0x81, 0x2c, 0xf7, 0x21, 0xad, 0x1c,
    0xde, 0xd4, 0x6d, 0xe9, 0x83, 0x90, 0x97, 0xdb, 0x72, 0x40, 0xa4, 0xa4, 0xb7, 0xb3, 0x67, 0x1f,
    0xcb, 0x79, 0xe6, 0x4e, 0xcc, 0xc0, 0xe5, 0x78, 0x82, 0x5a, 0xd0, 0x7d, 0xcc, 0xff, 0x72, 0x21,
    0xb8, 0x08, 0x46, 0x74, 0xf7, 0x43, 0x24, 0x8e, 0xe0, 0x35, 0x90, 0xe6, 0x81, 0x3a, 0x26, 0x4c,
    0x3c, 0x28, 0x52, 0xbb, 0x91, 0xc3, 0x00, 0xcb, 0x88, 0xd0, 0x65, 0x8b, 0x1b, 0x53, 0x2e, 0xa3,
    0x71, 0x64, 0x48, 0x97, 0xa2, 0x0d, 0xf9, 0x4e, 0x38, 0x19, 0xef, 0x46, 0xa9, 0xde, 0xac, 0xd8,
    0xa8, 0xfa, 0x76, 0x3f, 0xe3, 0x9c, 0x34, 0x3f, 0xf9, 0xdc, 0xbb, 0xc7, 0xc7, 0x0b, 0x4f, 0x1d,
    0x8a, 0x51, 0xe0, 0x4b, 0xcd, 0xb4, 0x59, 0x31, 0xc8, 0x9f, 0x7e, 0xc9, 0xd9, 0x78, 0x73, 0x64,
    0xea, 0xc5, 0xac, 0x83, 0x34, 0xd3, 0xeb, 0xc3, 0xc5, 0x81, 0xa0, 0xff, 0xfa, 0x13, 0x63, 0xeb,
    0x17, 0x0d, 0xdd, 0x51, 0xb7, 0xf0, 0xda, 0x49, 0xd3, 0x16, 0x55, 0x26, 0x29, 0xd4, 0x68, 0x9e,
    0x2b, 0x16, 0xbe, 0x58, 0x7d, 0x47, 0xa1, 0xfc, 0x8f, 0xf8, 0xb8, 0xd1, 0x7a, 0xd0, 0x31, 0xce,
    0x45, 0xcb, 0x3a, 0x8f, 0x95, 0x16, 0x04, 0x28, 0xaf, 0xd7, 0xfb, 0xca, 0xbb, 0x4b, 0x40, 0x7e,
];

/// `XXH3_INIT_ACC`
const ACC_INIT: [u64; ACC_NB] = [
    PRIME32_3,
    PRIME64_1,
    PRIME64_2,
    PRIME64_3,
    PRIME64_4,
    PRIME32_2,
    PRIME64_5,
    PRIME32_1,
];

#[inline(always)]
fn read32(p: &[u8]) -> u32 {
    u32::from_le_bytes(p[..4].try_into().unwrap())
}
#[inline(always)]
fn read64(p: &[u8]) -> u64 {
    u64::from_le_bytes(p[..8].try_into().unwrap())
}
#[inline(always)]
fn write64(p: &mut [u8], v: u64) {
    // The CLI/KAT hex encodes each 64-bit word as a big-endian number.
    p[..8].copy_from_slice(&v.to_be_bytes());
}
#[inline(always)]
fn swap32(x: u32) -> u32 {
    x.swap_bytes()
}
#[inline(always)]
fn swap64(x: u64) -> u64 {
    x.swap_bytes()
}
#[inline(always)]
fn rotl32(x: u32, r: u32) -> u32 {
    x.rotate_left(r)
}
#[inline(always)]
fn xorshift64(v: u64, shift: u32) -> u64 {
    v ^ (v >> shift)
}
/// `XXH3_avalanche` (the 64-bit "avalanche" of XXH3).
#[inline(always)]
fn aval3(h: u64) -> u64 {
    let h = xorshift64(h, 37);
    let h = h.wrapping_mul(PRIME_MX1);
    xorshift64(h, 32)
}
/// `XXH64_avalanche`
#[inline(always)]
fn aval64(h: u64) -> u64 {
    let h = h ^ (h >> 33);
    let h = h.wrapping_mul(PRIME64_2);
    let h = h ^ (h >> 29);
    let h = h.wrapping_mul(PRIME64_3);
    h ^ (h >> 32)
}
/// `XXH3_rrmxmx`
#[inline(always)]
fn rrmxmx(h: u64, len: usize) -> u64 {
    let mut h = h ^ (h.rotate_left(49) ^ h.rotate_left(24));
    h = h.wrapping_mul(PRIME_MX2);
    h ^= (h >> 35).wrapping_add(len as u64);
    h = h.wrapping_mul(PRIME_MX2);
    xorshift64(h, 28)
}
/// `XXH_mult64to128`
#[inline(always)]
fn mult64to128(lhs: u64, rhs: u64) -> (u64, u64) {
    let p = (lhs as u128).wrapping_mul(rhs as u128);
    (p as u64, (p >> 64) as u64)
}
/// `XXH3_mul128_fold64`
#[inline(always)]
fn mul128fold64(lhs: u64, rhs: u64) -> u64 {
    let (lo, hi) = mult64to128(lhs, rhs);
    lo ^ hi
}
/// `XXH_mult32to64`
#[inline(always)]
fn mult32to64(x: u64, y: u64) -> u64 {
    (x as u32 as u64).wrapping_mul(y as u32 as u64)
}
/// `XXH_mult32to64_add64` (scalar branch: `(u32)lhs * (u64)(u32)rhs + acc`)
#[inline(always)]
fn mult32to64_add64(lhs: u64, rhs: u64, acc: u64) -> u64 {
    mult32to64(lhs, rhs).wrapping_add(acc)
}

/* ---- short paths (lengths 0..240) ---- */

fn len_1to3_128b(input: &[u8], len: usize, secret: &[u8], seed: u64) -> (u64, u64) {
    let c1 = input[0];
    let c2 = input[len >> 1];
    let c3 = input[len - 1];
    let combinedl: u32 = ((c1 as u32) << 16)
        | ((c2 as u32) << 24)
        | (c3 as u32)
        | ((len as u32) << 8);
    let combinedh = rotl32(swap32(combinedl), 13);
    let bitflipl = ((read32(secret) ^ read32(&secret[4..])) as u64).wrapping_add(seed);
    let bitfliph = ((read32(&secret[8..]) ^ read32(&secret[12..])) as u64).wrapping_sub(seed);
    let keyed_lo = (combinedl as u64) ^ bitflipl;
    let keyed_hi = (combinedh as u64) ^ bitfliph;
    (aval64(keyed_lo), aval64(keyed_hi))
}

fn len_4to8_128b(input: &[u8], len: usize, secret: &[u8], seed: u64) -> (u64, u64) {
    let seed = seed ^ ((swap32(seed as u32)) as u64) << 32;
    let input_lo = read32(input);
    let input_hi = read32(&input[len - 4..]);
    let input_64 = (input_lo as u64) + ((input_hi as u64) << 32);
    let bitflip = (read64(&secret[16..]) ^ read64(&secret[24..])).wrapping_add(seed);
    let keyed = input_64 ^ bitflip;
    // Shift len to the left to ensure it is even, this avoids even multiplies.
    let (mut lo, mut hi) = mult64to128(keyed, PRIME64_1.wrapping_add((len as u64) << 2));
    hi = hi.wrapping_add(lo << 1);
    lo ^= hi >> 3;
    lo = xorshift64(lo, 35);
    lo = lo.wrapping_mul(PRIME_MX2);
    lo = xorshift64(lo, 28);
    hi = aval3(hi);
    (lo, hi)
}

fn len_9to16_128b(input: &[u8], len: usize, secret: &[u8], seed: u64) -> (u64, u64) {
    let bitflipl = (read64(&secret[32..]) ^ read64(&secret[40..])).wrapping_sub(seed);
    let bitfliph = (read64(&secret[48..]) ^ read64(&secret[56..])).wrapping_add(seed);
    let input_lo = read64(input);
    let mut input_hi = read64(&input[len - 8..]);
    let (mut lo, mut hi) = mult64to128(input_lo ^ input_hi ^ bitflipl, PRIME64_1);
    // Put len in the middle of the product so it mixes into both halves.
    lo = lo.wrapping_add((len as u64 - 1) << 54);
    input_hi ^= bitfliph;
    // 64-bit path: hi += input_hi + mult32to64((u32)input_hi, PRIME32_2-1)
    hi = hi.wrapping_add(input_hi).wrapping_add(mult32to64(
        input_hi as u32 as u64,
        PRIME32_2 - 1,
    ));
    lo ^= swap64(hi);
    let (mut h_lo, mut h_hi) = mult64to128(lo, PRIME64_2);
    h_hi = h_hi.wrapping_add(hi.wrapping_mul(PRIME64_2));
    h_hi = aval3(h_hi);
    h_lo = aval3(h_lo);
    (h_lo, h_hi)
}

fn len_0to16_128b(input: &[u8], len: usize, secret: &[u8], seed: u64) -> (u64, u64) {
    if len > 8 {
        return len_9to16_128b(input, len, secret, seed);
    }
    if len >= 4 {
        return len_4to8_128b(input, len, secret, seed);
    }
    if len != 0 {
        return len_1to3_128b(input, len, secret, seed);
    }
    let bitflipl = read64(&secret[64..]) ^ read64(&secret[72..]);
    let bitfliph = read64(&secret[80..]) ^ read64(&secret[88..]);
    (aval64(seed ^ bitflipl), aval64(seed ^ bitfliph))
}

/// `XXH3_mix16B`
#[inline(always)]
fn mix16b(input: &[u8], secret: &[u8], seed: u64) -> u64 {
    let input_lo = read64(input);
    let input_hi = read64(&input[8..]);
    mul128fold64(
        input_lo ^ (read64(secret).wrapping_add(seed)),
        input_hi ^ (read64(&secret[8..]).wrapping_sub(seed)),
    )
}

/// `XXH128_mix32B`
#[inline(always)]
fn mix32b(acc: (u64, u64), input_1: &[u8], input_2: &[u8], secret: &[u8], seed: u64) -> (u64, u64) {
    let (mut lo, mut hi) = acc;
    lo = lo.wrapping_add(mix16b(input_1, secret, seed));
    lo ^= read64(input_2).wrapping_add(read64(&input_2[8..]));
    hi = hi.wrapping_add(mix16b(input_2, &secret[16..], seed));
    hi ^= read64(input_1).wrapping_add(read64(&input_1[8..]));
    (lo, hi)
}

#[inline(always)]
fn sub_at(input: &[u8], off: usize) -> &[u8] {
    &input[off..]
}

fn len_17to128_128b(input: &[u8], len: usize, secret: &[u8], seed: u64) -> (u64, u64) {
    let mut acc = ((len as u64).wrapping_mul(PRIME64_1), 0u64);
    if len > 32 {
        if len > 64 {
            if len > 96 {
                acc = mix32b(acc, sub_at(input, 48), sub_at(input, len - 64), sub_at(secret, 96), seed);
            }
            acc = mix32b(acc, sub_at(input, 32), sub_at(input, len - 48), sub_at(secret, 64), seed);
        }
        acc = mix32b(acc, sub_at(input, 16), sub_at(input, len - 32), sub_at(secret, 32), seed);
    }
    acc = mix32b(acc, input, sub_at(input, len - 16), secret, seed);
    let (lo, hi) = acc;
    let h_lo = aval3(lo.wrapping_add(hi));
    let h_hi_raw = lo.wrapping_mul(PRIME64_1).wrapping_add(
        hi.wrapping_mul(PRIME64_4).wrapping_add((len as u64).wrapping_sub(seed).wrapping_mul(PRIME64_2)),
    );
    let h_hi = 0u64.wrapping_sub(aval3(h_hi_raw));
    (h_lo, h_hi)
}

fn len_129to240_128b(input: &[u8], len: usize, secret: &[u8], seed: u64) -> (u64, u64) {
    let mut acc = ((len as u64).wrapping_mul(PRIME64_1), 0u64);
    let mut i = 32usize;
    while i < 160 {
        acc = mix32b(
            acc,
            sub_at(input, i - 32),
            sub_at(input, i - 16),
            sub_at(secret, i - 32),
            seed,
        );
        i += 32;
    }
    let (lo, hi) = acc;
    acc = (aval3(lo), aval3(hi));
    while i <= len {
        acc = mix32b(
            acc,
            sub_at(input, i - 32),
            sub_at(input, i - 16),
            sub_at(secret, MIDSIZE_STARTOFFSET + (i - 160)),
            seed,
        );
        i += 32;
    }
    // last bytes
    acc = mix32b(
        acc,
        sub_at(input, len - 16),
        sub_at(input, len - 32),
        sub_at(secret, SECRET_SIZE_MIN - MIDSIZE_LASTOFFSET - 16),
        0u64.wrapping_sub(seed),
    );
    let (lo, hi) = acc;
    let h_lo = aval3(lo.wrapping_add(hi));
    let h_hi_raw = lo.wrapping_mul(PRIME64_1).wrapping_add(
        hi.wrapping_mul(PRIME64_4).wrapping_add((len as u64).wrapping_sub(seed).wrapping_mul(PRIME64_2)),
    );
    (h_lo, 0u64.wrapping_sub(aval3(h_hi_raw)))
}

/* ---- long path (lengths > 240) ---- */

/// Accumulator storage: on arm64 the 8 u64 lanes live as 4 `uint64x2_t`
/// lane-pairs; portable targets keep the scalar `[u64; 8]`.
#[cfg(target_arch = "aarch64")]
type Acc = [uint64x2_t; ACC_NB / 2];
#[cfg(not(target_arch = "aarch64"))]
type Acc = [u64; ACC_NB];

#[cfg(target_arch = "aarch64")]
fn acc_from_words(w: [u64; ACC_NB]) -> Acc {
    let mut a: Acc = [unsafe { vdupq_n_u64(0) }; ACC_NB / 2];
    for k in 0..ACC_NB / 2 {
        a[k] = unsafe { vld1q_u64(w.as_ptr().add(2 * k)) };
    }
    a
}
#[cfg(not(target_arch = "aarch64"))]
fn acc_from_words(w: [u64; ACC_NB]) -> Acc {
    w
}

/// Verbatim port of `XXH3_accumulate_512_neon` (xxhash.h): 4 lanes per
/// iteration via `vuzpq_u32` + low/high `vmlal_u32`, two iterations cover
/// all 8 accumulator lanes.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
fn accumulate_512(acc: &mut Acc, ip: *const u8, sp: *const u8) {
    unsafe {
        let mut i = 0usize;
        while i + 1 < ACC_NB / 2 {
            let data_vec_1 = vreinterpretq_u64_u8(vld1q_u8(ip.add(i * 16)));
            let data_vec_2 = vreinterpretq_u64_u8(vld1q_u8(ip.add((i + 1) * 16)));
            let key_vec_1 = vreinterpretq_u64_u8(vld1q_u8(sp.add(i * 16)));
            let key_vec_2 = vreinterpretq_u64_u8(vld1q_u8(sp.add((i + 1) * 16)));
            let data_swap_1 = vextq_u64::<1>(data_vec_1, data_vec_1);
            let data_swap_2 = vextq_u64::<1>(data_vec_2, data_vec_2);
            let data_key_1 = veorq_u64(data_vec_1, key_vec_1);
            let data_key_2 = veorq_u64(data_vec_2, key_vec_2);
            let unzipped = vuzpq_u32(
                vreinterpretq_u32_u64(data_key_1),
                vreinterpretq_u32_u64(data_key_2),
            );
            let data_key_lo = unzipped.0;
            let data_key_hi = unzipped.1;
            let sum_1 = vmlal_u32(data_swap_1, vget_low_u32(data_key_lo), vget_low_u32(data_key_hi));
            let sum_2 = vmlal_u32(data_swap_2, vget_high_u32(data_key_lo), vget_high_u32(data_key_hi));
            // Keep the multiply-add in a temp vector before adding to the
            // accumulator (matches XXH_COMPILER_GUARD_CLANG_NEON in xxhash.h:
            // LLVM otherwise reassociates to add-then-umlal into acc, which
            // lengthens the accumulator dependency chain).
            core::arch::asm!("/* {0} */", in(vreg) sum_1);
            core::arch::asm!("/* {0} */", in(vreg) sum_2);
            acc[i] = vaddq_u64(acc[i], sum_1);
            acc[i + 1] = vaddq_u64(acc[i + 1], sum_2);
            i += 2;
        }
    }
}
#[cfg(not(target_arch = "aarch64"))]
#[inline(always)]
fn accumulate_512(acc: &mut Acc, ip: *const u8, sp: *const u8) {
    for lane in 0..ACC_NB {
        let data_val = unsafe { read64_ptr(ip.add(lane * 8)) };
        let data_key = data_val ^ unsafe { read64_ptr(sp.add(lane * 8)) };
        acc[lane ^ 1] = acc[lane ^ 1].wrapping_add(data_val); // swap adjacent lanes
        acc[lane] = mult32to64_add64(data_key, data_key >> 32, acc[lane]);
    }
}

#[inline(always)]
unsafe fn read64_ptr(p: *const u8) -> u64 {
    u64::from_le_bytes(core::ptr::read_unaligned(p as *const [u8; 8]))
}

#[inline(always)]
fn accumulate(acc: &mut Acc, input: &[u8], secret: &[u8], nb_stripes: usize) {
    let ip = input.as_ptr();
    let sp = secret.as_ptr();
    for n in 0..nb_stripes {
        accumulate_512(acc, unsafe { ip.add(n * STRIPE_LEN) }, unsafe {
            sp.add(n * SECRET_CONSUME_RATE)
        });
    }
}

/// Verbatim port of `XXH3_scrambleAcc_neon`: all 4 lane-pairs via
/// `vmulq_u32` (high half) + `vmlal_u32` (low half).
#[cfg(target_arch = "aarch64")]
#[inline(always)]
fn scramble_acc(acc: &mut Acc, secret: &[u8]) {
    unsafe {
        let sp = secret.as_ptr();
        let k_prime_lo = vdup_n_u32(PRIME32_1 as u32);
        let k_prime_hi = vreinterpretq_u32_u64(vdupq_n_u64(PRIME32_1 << 32));
        for i in 0..ACC_NB / 2 {
            let acc_vec = acc[i];
            let shifted = vshrq_n_u64::<47>(acc_vec);
            let data_vec = veorq_u64(acc_vec, shifted);
            let key_vec = vreinterpretq_u64_u8(vld1q_u8(sp.add(i * 16)));
            let data_key = veorq_u64(data_vec, key_vec);
            let prod_hi = vmulq_u32(vreinterpretq_u32_u64(data_key), k_prime_hi);
            let data_key_lo = vmovn_u64(data_key);
            acc[i] = vmlal_u32(vreinterpretq_u64_u32(prod_hi), data_key_lo, k_prime_lo);
        }
    }
}
#[cfg(not(target_arch = "aarch64"))]
fn scramble_acc(acc: &mut Acc, secret: &[u8]) {
    for lane in 0..ACC_NB {
        let key64 = read64(&secret[lane * 8..]);
        let mut acc64 = acc[lane];
        acc64 = xorshift64(acc64, 47);
        acc64 ^= key64;
        acc64 = acc64.wrapping_mul(PRIME32_1);
        acc[lane] = acc64;
    }
}

#[inline(always)]
fn hash_long_internal_loop(acc: &mut Acc, input: &[u8], len: usize, secret: &[u8], secret_size: usize) {
    let nb_stripes_per_block = (secret_size - STRIPE_LEN) / SECRET_CONSUME_RATE;
    let block_len = STRIPE_LEN * nb_stripes_per_block;
    let nb_blocks = (len - 1) / block_len;

    for n in 0..nb_blocks {
        accumulate(acc, sub_at(input, n * block_len), secret, nb_stripes_per_block);
        scramble_acc(acc, sub_at(secret, secret_size - STRIPE_LEN));
    }

    // last partial block
    let nb_stripes = ((len - 1) - (block_len * nb_blocks)) / STRIPE_LEN;
    accumulate(acc, sub_at(input, nb_blocks * block_len), secret, nb_stripes);
    // last stripe
    {
        let p = unsafe { input.as_ptr().add(len - STRIPE_LEN) };
        let sp = unsafe { secret.as_ptr().add(secret_size - STRIPE_LEN - SECRET_LASTACC_START) };
        accumulate_512(acc, p, sp);
    }
}

#[cfg(target_arch = "aarch64")]
fn mix2accs(acc: &Acc, pair: usize, secret: &[u8]) -> u64 {
    mul128fold64(
        unsafe { vgetq_lane_u64::<0>(acc[pair]) } ^ read64(secret),
        unsafe { vgetq_lane_u64::<1>(acc[pair]) } ^ read64(&secret[8..]),
    )
}
#[cfg(not(target_arch = "aarch64"))]
fn mix2accs(acc: &Acc, pair: usize, secret: &[u8]) -> u64 {
    mul128fold64(
        acc[2 * pair] ^ read64(secret),
        acc[2 * pair + 1] ^ read64(&secret[8..]),
    )
}

fn merge_accs(acc: &Acc, secret: &[u8], start: u64) -> u64 {
    let mut result = start;
    for i in 0..4 {
        result = result.wrapping_add(mix2accs(acc, i, &secret[16 * i..]));
    }
    aval3(result)
}

fn finalize_long_64b(acc: &Acc, secret: &[u8], len: usize) -> u64 {
    merge_accs(acc, sub_at(secret, SECRET_MERGEACCS_START), (len as u64).wrapping_mul(PRIME64_1))
}

fn finalize_long_128b(acc: &Acc, secret: &[u8], secret_size: usize, len: usize) -> (u64, u64) {
    let lo = finalize_long_64b(acc, secret, len);
    let hi = merge_accs(
        acc,
        sub_at(secret, secret_size - STRIPE_LEN - SECRET_MERGEACCS_START),
        !((len as u64).wrapping_mul(PRIME64_2)),
    );
    (lo, hi)
}

fn init_custom_secret(dest: &mut [u8], seed: u64) {
    let nb_rounds = SECRET_DEFAULT_SIZE / 16;
    for i in 0..nb_rounds {
        let lo = read64(&K_SECRET[16 * i..]).wrapping_add(seed);
        write64(&mut dest[16 * i..], lo);
        let hi = read64(&K_SECRET[16 * i + 8..]).wrapping_sub(seed);
        write64(&mut dest[16 * i + 8..], hi);
    }
}

fn hash_long_128b_with_seed(input: &[u8], len: usize, seed: u64) -> (u64, u64) {
    if seed == 0 {
        let mut acc = acc_from_words(ACC_INIT);
        hash_long_internal_loop(&mut acc, input, len, &K_SECRET, SECRET_DEFAULT_SIZE);
        return finalize_long_128b(&acc, &K_SECRET, SECRET_DEFAULT_SIZE, len);
    }
    let mut secret = [0u8; SECRET_DEFAULT_SIZE];
    init_custom_secret(&mut secret, seed);
    let mut acc = acc_from_words(ACC_INIT);
    hash_long_internal_loop(&mut acc, input, len, &secret, SECRET_DEFAULT_SIZE);
    finalize_long_128b(&acc, &secret, SECRET_DEFAULT_SIZE, len)
}

/* ---- top-level ---- */

fn internal(input: &[u8], len: usize, seed: u64) -> (u64, u64) {
    if len <= 16 {
        return len_0to16_128b(input, len, &K_SECRET, seed);
    }
    if len <= 128 {
        return len_17to128_128b(input, len, &K_SECRET, seed);
    }
    if len <= MIDSIZE_MAX {
        return len_129to240_128b(input, len, &K_SECRET, seed);
    }
    hash_long_128b_with_seed(input, len, seed)
}

/// `XXH3_128bits_withSeed` → canonical little-endian 16-byte digest
/// (`XXH128_canonicalFromHash`: low64 ‖ high64, both LE).
pub fn xxh3_128_with_seed(input: *const u8, n: usize, seed: u64) -> [u8; 16] {
    // C accepts a null pointer with n == 0; `from_raw_parts` requires non-null.
    let input: &[u8] = if n == 0 { &[] } else { unsafe { core::slice::from_raw_parts(input, n) } };
    let (lo, hi) = internal(input, n, seed);
    let mut out = [0u8; 16];
    write64(&mut out[0..], hi);
    write64(&mut out[8..], lo);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(msg: &[u8], seed: u64) -> String {
        let h = xxh3_128_with_seed(msg.as_ptr(), msg.len(), seed);
        h.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn kat_xxh128() {
        assert_eq!(digest(b"abc", 0), "06b05ab6733a618578af5f94892f3950");
        assert_eq!(digest(b"", 0), "99aa06d3014798d86001c324468d497f");
    }

    /// Multi-chunk KATs harvested from the vendored C build (`HASHER -xxh128 -i`,
    /// seed = 0): short 0..16, midsize 17..128, midsize2 129..240 and the
    /// vec128/NEON-backed long path (241+).
    #[test]
    fn kat_xxh128_lengths() {
        for (len, want) in [
            (32usize, "feb26bb0143e4088b532b75851958497"),
            (129, "a7758bdd09a0b20fd53a57a017f40a2f"),
            (240, "0163721cdafde206ea57d24533760a39"),
            (241, "3e7bebe4a2c07b0bf6cfef5c5aca1930"),
            (256, "81730296e694d87f3fdb4ff1846c90f3"),
            (300, "5e563f2cb28d2005c1d17581d8eb7e21"),
            (1024, "52628c92ccb242754a5d6b09a9587a1c"),
        ] {
            let msg = vec![b'a'; len];
            assert_eq!(digest(&msg, 0), want, "len={len}");
        }
    }
}
