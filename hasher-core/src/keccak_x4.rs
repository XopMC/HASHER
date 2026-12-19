//! Port of the batch-4 Keccak permutation paths (`keccak_x4_avx2.c`,
//! `keccak_x4_avx512.c`, `keccak_arm_sha3.c` / XKCP times4/times2 files).
//!
//! On aarch64 the C x4 path is the NEON *times2* pair (two lanes SIMD, four
//! instances over two passes); on x86 it is the *times4* AVX2/AVX512 path. Every
//! variant computes the same scalar lane permutation, so this port keeps a
//! scalar-4-way fallback: four independent sponges (`[KeccakCtx; 4]`)
//! absorbed/padded/squeezed per lane, yielding byte-for-byte identical digests.
use crate::keccak::{keccakf, KeccakCtx};

/// `hasher_keccak_x4_arm_sha3` → `KeccakP1600times2_*`: batch-4 as two x2 passes,
/// each x2 state being 25 NEON `uint64x2_t` lane-pairs (slot `j` = lane `j` of
/// instance `base+0` in vector lane 0 and instance `base+1` in vector lane 1;
/// `laneIndex = lane*2 + instance`). Absorb/pad XORs a little-endian word/byte
/// into slot `(offset>>3)*2 + instance` of the flat packed `[u64; 50]`
/// (`states.A` as `uint64_t*`), permutes via the eor3/xar64 round core, and
/// extracts bytes from the same packed layout.
#[cfg(target_arch = "aarch64")]
pub fn keccak_hash4(
    rate: usize,
    suffix: u8,
    inputs: *const *const u8,
    input_sizes: *const usize,
    outputs: *mut *mut u8,
    out_size: usize,
) -> i32 {
    // C: `if (!rate || rate > 200 || output_size > rate) return -1;`
    if rate == 0 || rate > 200 || out_size > rate {
        return -1;
    }
    for i in 0..4 {
        let sz = unsafe { *input_sizes.add(i) };
        let inp = unsafe { *inputs.add(i) };
        let out = unsafe { *outputs.add(i) };
        // C: `if (input_size[base] >= rate || (!input[base] && input_size[base]) || !output[base]) return -1;`
        if sz >= rate || (inp.is_null() && sz != 0) || out.is_null() {
            return -1;
        }
    }
    for base in [0usize, 2usize] {
        // `KeccakP1600times2_states states; memset(&states, 0, sizeof(states));`
        let mut packed = [0u64; 50];
        for instance in 0..2usize {
            let index = base + instance;
            let inp = unsafe { *inputs.add(index) };
            let sz = unsafe { *input_sizes.add(index) };
            // pair_add_bytes: 8-byte words, then trailing bytes, into instance lane
            let mut off = 0usize;
            while off + 8 <= sz {
                let word = unsafe { core::ptr::read_unaligned(inp.add(off).cast::<u64>()) };
                packed[(off >> 3) * 2 + instance] ^= word;
                off += 8;
            }
            while off < sz {
                let b = unsafe { *inp.add(off) };
                packed[(off >> 3) * 2 + instance] ^= (b as u64) << ((off & 7) * 8);
                off += 1;
            }
            // pair_add_byte(input_size, suffix); pair_add_byte(rate - 1, 0x80)
            packed[(sz >> 3) * 2 + instance] ^= (suffix as u64) << ((sz & 7) * 8);
            let ro = rate - 1;
            packed[(ro >> 3) * 2 + instance] ^= (0x80u64) << ((ro & 7) * 8);
        }
        // KeccakP1600times2_PermuteAll_24rounds
        crate::keccak::permute_x2(&mut packed);
        // pair_extract
        for instance in 0..2usize {
            let out = unsafe { *outputs.add(base + instance) };
            let mut off = 0usize;
            while off + 8 <= out_size {
                unsafe {
                    core::ptr::write_unaligned(
                        out.add(off).cast::<u64>(),
                        packed[(off >> 3) * 2 + instance],
                    );
                }
                off += 8;
            }
            if off < out_size {
                // memcpy of the remaining (out_size - off) LE bytes of the slot
                let word = packed[(off >> 3) * 2 + instance];
                let bytes = word.to_le_bytes();
                for k in 0..(out_size - off) {
                    unsafe { *out.add(off + k) = bytes[k] };
                }
            }
        }
    }
    0
}

/// `hasher_keccak_x4_avx2` (portable stand-in): hash four single-block messages
/// at the same rate/suffix, each through its own scalar sponge.
/// C validation: `!rate || rate > 200 || output_size > rate` and per lane
/// `input_size[i] >= rate || (!input[i] && input_size[i]) || !output[i]`.
#[cfg(not(target_arch = "aarch64"))]
pub fn keccak_hash4(
    rate: usize,
    suffix: u8,
    inputs: *const *const u8,
    input_sizes: *const usize,
    outputs: *mut *mut u8,
    out_size: usize,
) -> i32 {
    // C: `if (!rate || rate > 200 || output_size > rate) return -1;`
    if rate == 0 || rate > 200 || out_size > rate {
        return -1;
    }
    for i in 0..4 {
        let sz = unsafe { *input_sizes.add(i) };
        let inp = unsafe { *inputs.add(i) };
        let out = unsafe { *outputs.add(i) };
        // C: `if (input_size[i] >= rate || (!input[i] && input_size[i]) || !output[i]) return -1;`
        if sz >= rate || (inp.is_null() && sz != 0) || out.is_null() {
            return -1;
        }
    }
    for i in 0..4 {
        let sz = unsafe { *input_sizes.add(i) };
        let inp = unsafe { *inputs.add(i) };
        let out = unsafe { *outputs.add(i) };
        let mut ctx = KeccakCtx::default();
        // absorb message bytes into lanes[0..] (little-endian lane bytes)
        let mut off = 0usize;
        while off < sz {
            let b = unsafe { *inp.add(off) };
            ctx.lanes[off >> 3] ^= (b as u64) << ((off & 7) * 8);
            off += 1;
        }
        // pad: suffix byte at input_size, 0x80 at rate-1
        ctx.lanes[sz >> 3] ^= (suffix as u64) << ((sz & 7) * 8);
        ctx.lanes[(rate - 1) >> 3] ^= (0x80u64) << (((rate - 1) & 7) * 8);
        // one permutation (single block: input_size < rate)
        keccakf(&mut ctx.lanes);
        // extract output bytes from lanes-as-bytes
        let state = core::ptr::addr_of!(ctx.lanes).cast::<u8>();
        unsafe { core::ptr::copy_nonoverlapping(state, out, out_size) };
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keccak::keccak_hash;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    #[test]
    fn batch4_matches_single() {
        // four messages at sha3-256 rate (136), all single-block
        let m0: [u8; 0] = [];
        let m1 = *b"a";
        let m2: Vec<u8> = (0..64u8).collect();
        let m3: Vec<u8> = (0..135u8).map(|v| v.wrapping_mul(131).wrapping_add(9)).collect();
        let ins: [*const u8; 4] = [m0.as_ptr(), m1.as_ptr(), m2.as_ptr(), m3.as_ptr()];
        let szs: [usize; 4] = [m0.len(), m1.len(), m2.len(), m3.len()];
        let mut o0 = [0u8; 32];
        let mut o1 = [0u8; 32];
        let mut o2 = [0u8; 32];
        let mut o3 = [0u8; 32];
        let mut outs: [*mut u8; 4] = [o0.as_mut_ptr(), o1.as_mut_ptr(), o2.as_mut_ptr(), o3.as_mut_ptr()];
        assert_eq!(keccak_hash4(136, 0x06, ins.as_ptr(), szs.as_ptr(), outs.as_mut_ptr(), 32), 0);
        // compare each against the single sponge
        let all: [&[u8]; 4] = [&m0[..], &m1[..], &m2[..], &m3[..]];
        let got: [&[u8]; 4] = [&o0[..], &o1[..], &o2[..], &o3[..]];
        for i in 0..4 {
            let mut ref_out = [0u8; 32];
            assert_eq!(keccak_hash(136, 0x06, all[i].as_ptr(), all[i].len(), ref_out.as_mut_ptr(), 32), 0);
            assert_eq!(hex(got[i]), hex(&ref_out), "lane {i}");
        }
    }

    #[test]
    fn batch4_validation() {
        let m = *b"abc";
        let mut out = [0u8; 32];
        let ins: [*const u8; 4] = [m.as_ptr(), m.as_ptr(), m.as_ptr(), m.as_ptr()];
        let szs: [usize; 4] = [3, 3, 3, 3];
        let mut outs: [*mut u8; 4] = [out.as_mut_ptr(), out.as_mut_ptr(), out.as_mut_ptr(), out.as_mut_ptr()];
        // rate 0 → -1
        assert_eq!(keccak_hash4(0, 0x06, ins.as_ptr(), szs.as_ptr(), outs.as_mut_ptr(), 32), -1);
        // out_size > rate → -1
        assert_eq!(keccak_hash4(4, 0x06, ins.as_ptr(), szs.as_ptr(), outs.as_mut_ptr(), 5), -1);
    }
}
