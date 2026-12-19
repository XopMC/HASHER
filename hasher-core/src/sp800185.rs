//! Port of `sp800185.h`/`sp800185.c` (cSHAKE/KMAC/TupleHash/ParallelHash + prepared).
//! 1:1: NIST SP 800-185 functions over the Keccak sponge (`keccak.rs`), including
//! the left/right encoding helpers and the prepared (opaque 512-byte bag) pair.

use crate::api::{Algorithm, AlgorithmId};
use crate::dispatch::AsParts;
use crate::keccak::{keccak_final, keccak_init, keccak_update, KeccakCtx};
use crate::params::{CRYPT_INVALID_ARG, CRYPT_OK, ErrorCode, Params, Sp800185Prepared};

/// `enum { PREP_CSHAKE=1, PREP_KMAC=2, PREP_TUPLE=3, PREP_PARALLEL=4 }`
const PREP_CSHAKE: u32 = 1;
const PREP_KMAC: u32 = 2;
const PREP_TUPLE: u32 = 3;
const PREP_PARALLEL: u32 = 4;

/// `sp800185_internal` — stored verbatim in the 512-byte `opaque` bag
/// (`_Static_assert(sizeof(sp800185_internal) <= sizeof(opaque))`).
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct Sp800185Internal {
    pub base: KeccakCtx,
    pub kind: u32,
    pub strength: u32,
    pub xof: i32,
    pub plain: i32,
    pub block_size: usize,
}

impl Default for Sp800185Internal {
    fn default() -> Self {
        Self { base: KeccakCtx::default(), kind: 0, strength: 0, xof: 0, plain: 0, block_size: 0 }
    }
}

/// `static size_t left_encode(uint64_t value, uint8_t out[9])` — big-endian byte
/// count prefix, then the value bytes little-endian (`out[n - i] = value >> 8*i`).
fn left_encode(value: u64, out: &mut [u8; 9]) -> usize {
    let mut n: usize = 1;
    let mut v = value;
    while v > 255 {
        v >>= 8;
        n += 1;
    }
    out[0] = n as u8;
    for i in 0..n {
        out[n - i] = (value >> (8 * i)) as u8;
    }
    n + 1
}

/// `static size_t right_encode(uint64_t value, uint8_t out[9])` — value bytes
/// little-endian, then the byte count suffix.
fn right_encode(value: u64, out: &mut [u8; 9]) -> usize {
    let mut n: usize = 1;
    let mut v = value;
    while v > 255 {
        v >>= 8;
        n += 1;
    }
    for i in 0..n {
        out[n - 1 - i] = (value >> (8 * i)) as u8;
    }
    out[n] = n as u8;
    n + 1
}

/// `static int absorb(...)` — update wrapper mapping 0 → CRYPT_OK.
fn absorb(st: &mut KeccakCtx, data: *const u8, size: usize) -> ErrorCode {
    if keccak_update(st, data, size) == 0 {
        CRYPT_OK
    } else {
        CRYPT_INVALID_ARG
    }
}

/// `static int absorb_encode_string(...)`: absorb `left_encode(size*8)` + `size`
/// bytes of `s`, accumulating the absorbed byte count into `*total`.
fn absorb_encode_string(st: &mut KeccakCtx, s: *const u8, size: usize, total: &mut usize) -> ErrorCode {
    let mut enc = [0u8; 9];
    if size > (u64::MAX / 8) as usize {
        return CRYPT_INVALID_ARG;
    }
    let n = left_encode((size as u64) * 8, &mut enc);
    let mut err = absorb(st, enc.as_ptr(), n);
    if err != CRYPT_OK {
        return err;
    }
    err = absorb(st, s, size);
    if err != CRYPT_OK {
        return err;
    }
    *total += n + size;
    CRYPT_OK
}

/// `static int cshake_init(st, strength, name, name_size, custom, custom_size)`:
/// init at rate 168 (128) / 136 (256); when both strings are empty, plain SHAKE;
/// otherwise absorb `rate`-encoding + both encoded strings + zero padding to rate.
fn cshake_init(
    st: &mut KeccakCtx,
    strength: usize,
    name: *const u8,
    name_size: usize,
    custom: *const u8,
    custom_size: usize,
) -> ErrorCode {
    let mut enc = [0u8; 9];
    let zero = [0u8; 168];
    let rate = if strength == 128 { 168usize } else { 136usize };
    if strength != 128 && strength != 256 {
        return CRYPT_INVALID_ARG;
    }
    if keccak_init(st, rate) != 0 {
        return CRYPT_INVALID_ARG;
    }
    if name_size == 0 && custom_size == 0 {
        return CRYPT_OK;
    }
    let n = left_encode(rate as u64, &mut enc);
    let mut err = absorb(st, enc.as_ptr(), n);
    if err != CRYPT_OK {
        return err;
    }
    let mut total = n;
    err = absorb_encode_string(st, name, name_size, &mut total);
    if err != CRYPT_OK {
        return err;
    }
    err = absorb_encode_string(st, custom, custom_size, &mut total);
    if err != CRYPT_OK {
        return err;
    }
    let padding = (rate - (total % rate)) % rate;
    absorb(st, zero.as_ptr(), padding)
}

/// `static int cshake_finish(st, plain_shake, output, output_size)` — suffix 0x1f
/// (plain SHAKE) else 0x04 (cSHAKE framing), squeeze `output_size`.
fn cshake_finish(st: &mut KeccakCtx, plain_shake: bool, output: *mut u8, output_size: usize) -> ErrorCode {
    let suffix = if plain_shake { 0x1f } else { 0x04 };
    if keccak_final(st, suffix, output, output_size) == 0 {
        CRYPT_OK
    } else {
        CRYPT_INVALID_ARG
    }
}

/// `hasher_cshake` — cSHAKE128/cSHAKE256 one-shot. `plain` (function name and
/// customization empty) degrades to SHAKE.
pub fn cshake(
    strength: usize,
    input: *const u8,
    input_size: usize,
    function_name: *const u8,
    function_name_size: usize,
    custom: *const u8,
    custom_size: usize,
    output: *mut u8,
    output_size: usize,
) -> i32 {
    let mut st = KeccakCtx::default();
    let plain = function_name_size == 0 && custom_size == 0;
    let mut err = cshake_init(&mut st, strength, function_name, function_name_size, custom, custom_size);
    if err != CRYPT_OK {
        return err;
    }
    err = absorb(&mut st, input, input_size);
    if err != CRYPT_OK {
        return err;
    }
    cshake_finish(&mut st, plain, output, output_size)
}

/// `hasher_tuplehash` — cSHAKE with function name "TupleHash"; the single element
/// is absorbed as an encoded string, then (non-XOF) the right-encoded output bit
/// length; the xof flag selects the trailing encoding.
pub fn tuplehash(
    strength: usize,
    xof: i32,
    input: *const u8,
    input_size: usize,
    custom: *const u8,
    custom_size: usize,
    output: *mut u8,
    output_size: usize,
) -> i32 {
    static NAME: &[u8] = b"TupleHash";
    let mut st = KeccakCtx::default();
    let mut enc = [0u8; 9];
    let mut total: usize = 0;
    if output_size > (u64::MAX / 8) as usize {
        return CRYPT_INVALID_ARG;
    }
    let mut err = cshake_init(&mut st, strength, NAME.as_ptr(), NAME.len(), custom, custom_size);
    if err != CRYPT_OK {
        return err;
    }
    err = absorb_encode_string(&mut st, input, input_size, &mut total);
    if err != CRYPT_OK {
        return err;
    }
    let _ = total;
    let n = right_encode(if xof != 0 { 0 } else { (output_size as u64) * 8 }, &mut enc);
    err = absorb(&mut st, enc.as_ptr(), n);
    if err != CRYPT_OK {
        return err;
    }
    cshake_finish(&mut st, false, output, output_size)
}

/// `hasher_parallelhash` — cSHAKE with name "ParallelHash"; absorbs left-encoded
/// `block_size`, then every `block_size` chunk hashed with plain cSHAKE at the
/// same strength into an `inner_size`-byte leaf digest; finally right-encoded
/// block count and (non-XOF) output bit length.
pub fn parallelhash(
    strength: usize,
    xof: i32,
    input: *const u8,
    input_size: usize,
    custom: *const u8,
    custom_size: usize,
    block_size: usize,
    output: *mut u8,
    output_size: usize,
) -> i32 {
    static NAME: &[u8] = b"ParallelHash";
    let mut outer = KeccakCtx::default();
    let mut enc = [0u8; 9];
    let mut digest = [0u8; 64];
    let inner_size = if strength == 128 { 32usize } else { 64usize };
    let mut offset: usize = 0;
    let mut blocks: u64 = 0;
    // C: `block_size == 0 || block_size > UINT64_MAX || output_size > UINT64_MAX/8`
    // (the middle test is a tautology for size_t == uint64_t on all supported ABIs).
    if block_size == 0 || output_size > (u64::MAX / 8) as usize {
        return CRYPT_INVALID_ARG;
    }
    let mut err = cshake_init(&mut outer, strength, NAME.as_ptr(), NAME.len(), custom, custom_size);
    if err != CRYPT_OK {
        return err;
    }
    let n = left_encode(block_size as u64, &mut enc);
    err = absorb(&mut outer, enc.as_ptr(), n);
    if err != CRYPT_OK {
        return err;
    }
    while offset < input_size {
        let mut chunk = input_size - offset;
        if chunk > block_size {
            chunk = block_size;
        }
        err = cshake(
            strength,
            unsafe { input.add(offset) },
            chunk,
            core::ptr::null(),
            0,
            core::ptr::null(),
            0,
            digest.as_mut_ptr(),
            inner_size,
        );
        if err != CRYPT_OK {
            return err;
        }
        err = absorb(&mut outer, digest.as_ptr(), inner_size);
        if err != CRYPT_OK {
            return err;
        }
        offset += chunk;
        blocks += 1;
    }
    let n = right_encode(blocks, &mut enc);
    err = absorb(&mut outer, enc.as_ptr(), n);
    if err != CRYPT_OK {
        return err;
    }
    let n = right_encode(if xof != 0 { 0 } else { (output_size as u64) * 8 }, &mut enc);
    err = absorb(&mut outer, enc.as_ptr(), n);
    if err != CRYPT_OK {
        return err;
    }
    cshake_finish(&mut outer, false, output, output_size)
}

/// `hasher_kmac` — KMAC128/KMAC256 (and the XOF variants): after the cSHAKE
/// framing with name "KMAC" it absorbs left-encoded `rate` + the encoded key +
/// zero padding, then the message and (non-XOF) the right-encoded output bit
/// length; finished with suffix 0x04.
pub fn kmac(
    strength: usize,
    xof: i32,
    key: *const u8,
    key_size: usize,
    input: *const u8,
    input_size: usize,
    custom: *const u8,
    custom_size: usize,
    output: *mut u8,
    output_size: usize,
) -> i32 {
    static NAME: &[u8] = b"KMAC";
    let mut st = KeccakCtx::default();
    let mut enc = [0u8; 9];
    let zero = [0u8; 168];
    let rate = if strength == 128 { 168usize } else { 136usize };
    if key.is_null() || output_size > (u64::MAX / 8) as usize {
        return CRYPT_INVALID_ARG;
    }
    let mut err = cshake_init(&mut st, strength, NAME.as_ptr(), NAME.len(), custom, custom_size);
    if err != CRYPT_OK {
        return err;
    }
    let n = left_encode(rate as u64, &mut enc);
    err = absorb(&mut st, enc.as_ptr(), n);
    if err != CRYPT_OK {
        return err;
    }
    let mut total = n;
    err = absorb_encode_string(&mut st, key, key_size, &mut total);
    if err != CRYPT_OK {
        return err;
    }
    let padding = (rate - (total % rate)) % rate;
    err = absorb(&mut st, zero.as_ptr(), padding);
    if err != CRYPT_OK {
        return err;
    }
    err = absorb(&mut st, input, input_size);
    if err != CRYPT_OK {
        return err;
    }
    let n = right_encode(if xof != 0 { 0 } else { (output_size as u64) * 8 }, &mut enc);
    err = absorb(&mut st, enc.as_ptr(), n);
    if err != CRYPT_OK {
        return err;
    }
    cshake_finish(&mut st, false, output, output_size)
}

/// C `if ((e = f) != CRYPT_OK) return e;`
macro_rules! check {
    ($e:expr) => {
        match $e {
            ok if ok == CRYPT_OK => {}
            bad => return bad,
        }
    };
}

/// `hasher_sp800185_prepare(a, p, prepared)`: map the registry id onto
/// kind/strength/xof (and cSHAKE `plain` / ParallelHash `block_size`), run the
/// cSHAKE init (KMAC additionally absorbs the encoded key + padding; ParallelHash
/// additionally absorbs the left-encoded block size) into the bag.
pub fn prepare(a: &Algorithm, p: &Params, prepared: &mut Sp800185Prepared) -> ErrorCode {
    // C: `if(!a||!p||!prepared) return CRYPT_INVALID_ARG;` — Rust refs are non-null.
    *prepared = Sp800185Prepared::default();
    let h: &mut Sp800185Internal =
        unsafe { &mut *(core::ptr::addr_of_mut!(prepared.opaque).cast::<Sp800185Internal>()) };
    let id = a.id;
    h.strength = if matches!(
        id,
        AlgorithmId::CSHAKE128
            | AlgorithmId::KMAC128
            | AlgorithmId::KMACXOF128
            | AlgorithmId::TUPLEHASH128
            | AlgorithmId::TUPLEHASHXOF128
            | AlgorithmId::PARALLELHASH128
            | AlgorithmId::PARALLELHASHXOF128
    ) {
        128
    } else {
        256
    };
    let (fn_ptr, fn_size) = p.function_name_bytes().as_parts();
    let (cu_ptr, cu_size) = p.customization_bytes().as_parts();
    match id {
        AlgorithmId::CSHAKE128 | AlgorithmId::CSHAKE256 => {
            h.kind = PREP_CSHAKE;
            h.plain = (fn_size == 0 && cu_size == 0) as i32;
            check!(cshake_init(&mut h.base, h.strength as usize, fn_ptr, fn_size, cu_ptr, cu_size));
            CRYPT_OK
        }
        AlgorithmId::KMAC128 | AlgorithmId::KMAC256 | AlgorithmId::KMACXOF128 | AlgorithmId::KMACXOF256 => {
            // C: `if(!p->key && p->key_size)` — an Option slice can never be (NULL, >0).
            if p.key.is_none() && p.key_bytes().len() != 0 {
                return CRYPT_INVALID_ARG;
            }
            h.kind = PREP_KMAC;
            h.xof = matches!(id, AlgorithmId::KMACXOF128 | AlgorithmId::KMACXOF256) as i32;
            check!(cshake_init(&mut h.base, h.strength as usize, NAME_KMAC.as_ptr(), NAME_KMAC.len(), cu_ptr, cu_size));
            let rate = if h.strength == 128 { 168usize } else { 136usize };
            let mut enc = [0u8; 9];
            let n = left_encode(rate as u64, &mut enc);
            check!(absorb(&mut h.base, enc.as_ptr(), n));
            let mut total = n;
            let (k_ptr, k_len) = p.key_bytes().as_parts();
            check!(absorb_encode_string(&mut h.base, k_ptr, k_len, &mut total));
            let padding = (rate - total % rate) % rate;
            check!(absorb(&mut h.base, ZERO168.as_ptr(), padding));
            CRYPT_OK
        }
        AlgorithmId::TUPLEHASH128 | AlgorithmId::TUPLEHASH256 | AlgorithmId::TUPLEHASHXOF128
        | AlgorithmId::TUPLEHASHXOF256 => {
            h.kind = PREP_TUPLE;
            h.xof = matches!(id, AlgorithmId::TUPLEHASHXOF128 | AlgorithmId::TUPLEHASHXOF256) as i32;
            check!(cshake_init(
                &mut h.base,
                h.strength as usize,
                NAME_TUPLE.as_ptr(),
                NAME_TUPLE.len(),
                cu_ptr,
                cu_size
            ));
            CRYPT_OK
        }
        AlgorithmId::PARALLELHASH128 | AlgorithmId::PARALLELHASH256 | AlgorithmId::PARALLELHASHXOF128
        | AlgorithmId::PARALLELHASHXOF256 => {
            h.kind = PREP_PARALLEL;
            h.xof = matches!(id, AlgorithmId::PARALLELHASHXOF128 | AlgorithmId::PARALLELHASHXOF256) as i32;
            h.block_size = if p.parallel_block_size != 0 { p.parallel_block_size } else { 1024 };
            check!(cshake_init(
                &mut h.base,
                h.strength as usize,
                NAME_PARALLEL.as_ptr(),
                NAME_PARALLEL.len(),
                cu_ptr,
                cu_size
            ));
            let mut enc = [0u8; 9];
            let n = left_encode(h.block_size as u64, &mut enc);
            check!(absorb(&mut h.base, enc.as_ptr(), n));
            CRYPT_OK
        }
        _ => CRYPT_INVALID_ARG,
    }
}

/// `hasher_sp800185_compute_prepared(prepared, input, input_size, output, output_size)`:
/// clone the prepared base sponge and absorb the message per kind; PARALLEL hashes
/// the block tree (batch-4 fast path when `block_size < rate`, else one chunk at a
/// time), then right-encodes the block count and the (non-XOF) output bit length.
pub fn compute_prepared(
    prepared: &Sp800185Prepared,
    input: *const u8,
    input_size: usize,
    output: *mut u8,
    output_size: usize,
) -> ErrorCode {
    if (input.is_null() && input_size != 0)
        || (output.is_null() && output_size != 0)
        || output_size > (u64::MAX / 8) as usize
    {
        return CRYPT_INVALID_ARG;
    }
    let h: &Sp800185Internal =
        unsafe { &*(core::ptr::addr_of!(prepared.opaque).cast::<Sp800185Internal>()) };
    if h.kind == 0 {
        return CRYPT_INVALID_ARG;
    }
    // C: `st = h->base;` — the prepared base sponge is copied into a local context.
    let mut st = h.base;
    if h.kind == PREP_CSHAKE {
        check!(absorb(&mut st, input, input_size));
        return cshake_finish(&mut st, h.plain != 0, output, output_size);
    }
    if h.kind == PREP_KMAC {
        check!(absorb(&mut st, input, input_size));
        let mut enc = [0u8; 9];
        let n = right_encode(if h.xof != 0 { 0 } else { (output_size as u64) * 8 }, &mut enc);
        check!(absorb(&mut st, enc.as_ptr(), n));
        return cshake_finish(&mut st, false, output, output_size);
    }
    if h.kind == PREP_TUPLE {
        let mut total: usize = 0;
        check!(absorb_encode_string(&mut st, input, input_size, &mut total));
        let mut enc = [0u8; 9];
        let n = right_encode(if h.xof != 0 { 0 } else { (output_size as u64) * 8 }, &mut enc);
        check!(absorb(&mut st, enc.as_ptr(), n));
        return cshake_finish(&mut st, false, output, output_size);
    }
    // PREP_PARALLEL
    let strength = h.strength as usize;
    let inner_size = if strength == 128 { 32usize } else { 64usize };
    let rate = if strength == 128 { 168usize } else { 136usize };
    let bs = h.block_size;
    let mut batch_digest = [[0u8; 64]; 4];
    let mut digest = [0u8; 64];
    let mut offset: usize = 0;
    let mut blocks: u64 = 0;
    while bs < rate && bs <= usize::MAX / 4 && input_size - offset >= bs * 4 {
        let batch_input: [*const u8; 4] = [
            unsafe { input.add(offset) },
            unsafe { input.add(offset + bs) },
            unsafe { input.add(offset + bs * 2) },
            unsafe { input.add(offset + bs * 3) },
        ];
        let batch_size: [usize; 4] = [bs, bs, bs, bs];
        let mut batch_output: [*mut u8; 4] = [
            batch_digest[0].as_mut_ptr(),
            batch_digest[1].as_mut_ptr(),
            batch_digest[2].as_mut_ptr(),
            batch_digest[3].as_mut_ptr(),
        ];
        if crate::keccak_x4::keccak_hash4(
            rate,
            0x1f,
            batch_input.as_ptr(),
            batch_size.as_ptr(),
            batch_output.as_mut_ptr(),
            inner_size,
        ) != 0
        {
            break;
        }
        for i in 0..4 {
            check!(absorb(&mut st, batch_digest[i].as_ptr(), inner_size));
        }
        offset += bs * 4;
        blocks += 4;
    }
    while offset < input_size {
        let mut chunk = input_size - offset;
        if chunk > bs {
            chunk = bs;
        }
        check!(cshake(
            strength,
            unsafe { input.add(offset) },
            chunk,
            core::ptr::null(),
            0,
            core::ptr::null(),
            0,
            digest.as_mut_ptr(),
            inner_size
        ));
        check!(absorb(&mut st, digest.as_ptr(), inner_size));
        offset += chunk;
        blocks += 1;
    }
    let mut enc = [0u8; 9];
    let n = right_encode(blocks, &mut enc);
    check!(absorb(&mut st, enc.as_ptr(), n));
    let n = right_encode(if h.xof != 0 { 0 } else { (output_size as u64) * 8 }, &mut enc);
    check!(absorb(&mut st, enc.as_ptr(), n));
    cshake_finish(&mut st, false, output, output_size)
}

static NAME_KMAC: &[u8] = b"KMAC";
static NAME_TUPLE: &[u8] = b"TupleHash";
static NAME_PARALLEL: &[u8] = b"ParallelHash";
static ZERO168: &[u8] = &[0u8; 168];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::find_algorithm;
    use crate::dispatch::compute;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    // ---- KAT vectors (verbatim from tests/kat_data.rs / test_hashes.cpp) ----
    const EMPTY: &[u8] = b"";
    const ABC: &[u8] = b"abc";
    const X4: &[u8] = &[0, 1, 2, 3];
    const P24: &[u8] = &[
        0, 1, 2, 3, 4, 5, 6, 7, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25,
        0x26, 0x27,
    ];
    const KEY16: &[u8] = b"0123456789abcdef";
    const KEY32: &[u8] = &[
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51,
        0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f,
    ];
    const CUSTOM_SIG: &[u8] = b"Email Signature";
    const TAG: &[u8] = b"My Tagged Application";
    const CUSTOM6: &[u8] = b"custom";

    #[derive(Clone, Copy)]
    struct Row {
        name: &'static str,
        input: &'static [u8],
        key: &'static [u8],
        customization: &'static [u8],
        output_size: usize,
        pbs: usize,
        hex: &'static str,
    }

    const ROWS: &[Row] = &[
        Row {
            name: "cshake128",
            input: X4,
            key: EMPTY,
            customization: CUSTOM_SIG,
            output_size: 32,
            pbs: 0,
            hex: "c1c36925b6409a04f1b504fcbca9d82b4017277cb5ed2b2065fc1d3814d5aaf5",
        },
        Row {
            name: "cshake256",
            input: X4,
            key: EMPTY,
            customization: CUSTOM_SIG,
            output_size: 64,
            pbs: 0,
            hex: "d008828e2b80ac9d2218ffee1d070c48b8e4c87bff32c9699d5b6896eee0edd164020e2be0560858d9c00c037e34a96937c561a74c412bb4c746469527281c8c",
        },
        Row {
            name: "kmac128",
            input: X4,
            key: KEY32,
            customization: EMPTY,
            output_size: 32,
            pbs: 0,
            hex: "e5780b0d3ea6f7d3a429c5706aa43a00fadbd7d49628839e3187243f456ee14e",
        },
        Row {
            name: "kmacxof128",
            input: X4,
            key: KEY32,
            customization: EMPTY,
            output_size: 32,
            pbs: 0,
            hex: "cd83740bbd92ccc8cf032b1481a0f4460e7ca9dd12b08a0c4031178bacd6ec35",
        },
        Row {
            name: "kmac256",
            input: X4,
            key: KEY32,
            customization: TAG,
            output_size: 64,
            pbs: 0,
            hex: "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd",
        },
        Row {
            name: "kmacxof256",
            input: X4,
            key: KEY32,
            customization: TAG,
            output_size: 64,
            pbs: 0,
            hex: "1755133f1534752aad0748f2c706fb5c784512cab835cd15676b16c0c6647fa96faa7af634a0bf8ff6df39374fa00fad9a39e322a7c92065a64eb1fb0801eb2b",
        },
        Row {
            name: "kmac128",
            input: ABC,
            key: KEY16,
            customization: CUSTOM6,
            output_size: 32,
            pbs: 0,
            hex: "d36173a4855dcab670d4aafb69f9d38b2a5f9899779753e41064497c0a6e2d58",
        },
        Row {
            name: "tuplehash128",
            input: ABC,
            key: EMPTY,
            customization: EMPTY,
            output_size: 32,
            pbs: 0,
            hex: "873195cadfea6bc6a71cdd903da87afb49fd232d71db817c3abcad48ad8a7898",
        },
        Row {
            name: "parallelhash128",
            input: ABC,
            key: EMPTY,
            customization: EMPTY,
            output_size: 32,
            pbs: 8,
            hex: "10e25248a5b5ef8cfbbcb0f9d14c7e1786d0a3a2304197fbd1351617dc7e74a8",
        },
        Row {
            name: "parallelhash128",
            input: P24,
            key: EMPTY,
            customization: EMPTY,
            output_size: 32,
            pbs: 8,
            hex: "ba8dc1d1d979331d3f813603c67f72609ab5e44b94a0b8f9af46514454a2b4f5",
        },
        Row {
            name: "parallelhashxof128",
            input: P24,
            key: EMPTY,
            customization: EMPTY,
            output_size: 32,
            pbs: 8,
            hex: "fe47d661e49ffe5b7d999922c062356750caf552985b8e8ce6667f2727c3c8d3",
        },
        Row {
            name: "parallelhash256",
            input: P24,
            key: EMPTY,
            customization: EMPTY,
            output_size: 64,
            pbs: 8,
            hex: "bc1ef124da34495e948ead207dd9842235da432d2bbc54b4c110e64c451105531b7f2a3e0ce055c02805e7c2de1fb746af97a1dd01f43b824e31b87612410429",
        },
        Row {
            name: "parallelhashxof256",
            input: P24,
            key: EMPTY,
            customization: EMPTY,
            output_size: 64,
            pbs: 8,
            hex: "c10a052722614684144d28474850b410757e3cba87651ba167a5cbddff7f466675fbf84bcae7378ac444be681d729499afca667fb879348bfdda427863c82f1c",
        },
    ];

    #[test]
    fn sp800185_kat_direct_and_prepared() {
        for row in ROWS {
            let a = find_algorithm(row.name).expect(row.name);
            let p = Params {
                key: Some(row.key),
                function_name: Some(EMPTY),
                customization: Some(row.customization),
                output_size: row.output_size,
                parallel_block_size: row.pbs,
                seed: 0,
                salt: Some(EMPTY),
                kdf_iterations: 0,
            };
            let out_len = row.hex.len() / 2;
            // Direct (raw-pointer) API.
            let mut out = vec![0u8; out_len];
            assert_eq!(
                compute(a, Some(&p), row.input.as_ptr(), row.input.len(), out.as_mut_ptr(), out_len),
                CRYPT_OK,
                "{}",
                row.name
            );
            assert_eq!(hex(&out), row.hex, "direct {}", row.name);
            // Prepared pair (same KAT, parity with the C check_prepared_sp800185 suite).
            let mut prepared = Sp800185Prepared::default();
            assert_eq!(prepare(a, &p, &mut prepared), CRYPT_OK, "prepare {}", row.name);
            let mut out2 = vec![0u8; out_len];
            assert_eq!(
                compute_prepared(&prepared, row.input.as_ptr(), row.input.len(), out2.as_mut_ptr(), out_len),
                CRYPT_OK,
                "compute_prepared {}",
                row.name
            );
            assert_eq!(hex(&out2), row.hex, "prepared {}", row.name);
        }
    }

    #[test]
    fn encode_helpers_and_storage_contract() {
        let mut out = [0u8; 9];
        // left_encode(168): single LE byte payload → count byte 1, then 0xa8.
        assert_eq!(left_encode(168, &mut out), 2);
        assert_eq!(&out[..2], &[1u8, 168u8][..]);
        // left_encode(256): count 2, then big-endian payload {0x01, 0x00}.
        assert_eq!(left_encode(256, &mut out), 3);
        assert_eq!(&out[..3], &[2u8, 1u8, 0u8][..]);
        // right_encode(1): payload byte first, count byte last.
        assert_eq!(right_encode(1, &mut out), 2);
        assert_eq!(&out[..2], &[1u8, 1u8][..]);
        assert!(core::mem::size_of::<Sp800185Internal>() <= 512, "SP800-185 prepared storage is too small");
        assert_eq!(core::mem::align_of::<Sp800185Internal>(), 64);
    }
}
