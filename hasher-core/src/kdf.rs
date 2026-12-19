//! Port of `evpkdf.c`, `pbkdf.c`, `pbkdf2.c` (chain and prepared-HMAC KDFs).
//!
//! Loop, counter and XOR-merge order are verbatim 1:1 with the C sources; the
//! per-segment hash is the injected function pointer (`hash_segments` /
//! `direct_prefix_compute` / `hmac_prepared_segments` from `dispatch.rs`).

use crate::dispatch::{KdfHashSegmentsFn, KdfSegmentsFn};
use core::ptr::copy_nonoverlapping;

/// `hasher_evpkdf_derive` (evpkdf.c): per output block
/// `D = H(D_prev || P || S)` re-hashed `iterations` times (`D_prev` empty in the
/// first round), streaming `take = min(output_size - produced, digest_size)` bytes.
pub fn evpkdf_derive(
    hash: KdfHashSegmentsFn,
    user: usize,
    digest_size: usize,
    password: *const u8,
    password_size: usize,
    salt: *const u8,
    salt_size: usize,
    iterations: u64,
    output: *mut u8,
    output_size: usize,
) -> i32 {
    // C: `if (!hash || !digest_size || digest_size > sizeof(digest) || !iterations || ...)`
    if digest_size == 0
        || digest_size > 64
        || iterations == 0
        || (password.is_null() && password_size != 0)
        || (salt.is_null() && salt_size != 0)
        || (output.is_null() && output_size != 0)
    {
        return -1;
    }
    let mut digest = [0u8; 64];
    let mut produced: usize = 0;
    let mut previous_size: usize = 0;
    while produced < output_size {
        let parts: [*const u8; 3] = [digest.as_ptr(), password, salt];
        let sizes: [usize; 3] = [previous_size, password_size, salt_size];
        if hash(user, parts.as_ptr(), sizes.as_ptr(), 3, digest.as_mut_ptr(), digest_size) != 0 {
            return -1;
        }
        let mut round: u64 = 1;
        while round < iterations {
            let one: [*const u8; 1] = [digest.as_ptr()];
            let one_size: [usize; 1] = [digest_size];
            if hash(user, one.as_ptr(), one_size.as_ptr(), 1, digest.as_mut_ptr(), digest_size) != 0 {
                return -1;
            }
            round += 1;
        }
        let mut take = output_size - produced;
        if take > digest_size {
            take = digest_size;
        }
        unsafe { copy_nonoverlapping(digest.as_ptr(), output.add(produced), take) };
        produced += take;
        previous_size = digest_size;
    }
    0
}

/// `hasher_pbkdf1_derive` (pbkdf.c): single block `T = H(P||S)` chained
/// `H(T)` `iterations-1` more times; output is the truncated digest.
pub fn pbkdf1_derive(
    hash: KdfHashSegmentsFn,
    user: usize,
    digest_size: usize,
    password: *const u8,
    password_size: usize,
    salt: *const u8,
    salt_size: usize,
    iterations: u64,
    output: *mut u8,
    output_size: usize,
) -> i32 {
    // C: `if (!hash || !iterations || output_size > digest_size || digest_size > sizeof(digest))`
    if digest_size == 0 || digest_size > 64 || iterations == 0 || output_size > digest_size {
        return -1;
    }
    let mut digest = [0u8; 64];
    let first: [*const u8; 2] = [password, salt];
    let first_size: [usize; 2] = [password_size, salt_size];
    if hash(user, first.as_ptr(), first_size.as_ptr(), 2, digest.as_mut_ptr(), digest_size) != 0 {
        return -1;
    }
    let mut round: u64 = 1;
    while round < iterations {
        let one: [*const u8; 1] = [digest.as_ptr()];
        let one_size: [usize; 1] = [digest_size];
        if hash(user, one.as_ptr(), one_size.as_ptr(), 1, digest.as_mut_ptr(), digest_size) != 0 {
            return -1;
        }
        round += 1;
    }
    unsafe { copy_nonoverlapping(digest.as_ptr(), output, output_size) };
    0
}

/// `hasher_pbkdf2_direct_derive` (pbkdf2.c): PKCS#5-PBKDF2 over the raw hash —
/// `U = H(P || S || INT32BE(i))` then `U = H(U)` chaining with XOR merge into
/// `accumulator`; the message buffer is a 1156-byte C `local`, heap when larger.
pub fn pbkdf2_direct_derive(
    hash: KdfHashSegmentsFn,
    user: usize,
    digest_size: usize,
    password: *const u8,
    password_size: usize,
    salt: *const u8,
    salt_size: usize,
    iterations: u64,
    output: *mut u8,
    output_size: usize,
) -> i32 {
    // C: `if (!hash || !iterations || !digest_size || digest_size > sizeof(u) || (!password && password_size)
    //     || (!salt && salt_size) || (!output && output_size) || output_size > (uint64_t)digest_size*UINT32_MAX)`
    if digest_size == 0
        || digest_size > 64
        || iterations == 0
        || (password.is_null() && password_size != 0)
        || (salt.is_null() && salt_size != 0)
        || (output.is_null() && output_size != 0)
        || (output_size as u64) > (digest_size as u64) * (u32::MAX as u64)
    {
        return -1;
    }
    let mut u = [0u8; 64];
    let mut accumulator = [0u8; 64];
    let mut counter = [0u8; 4];
    // C: `uint8_t local[1156]; uint8_t* message = local;` (+malloc when bigger).
    let mut local = core::mem::MaybeUninit::<[u8; 1156]>::uninit();
    let mut heap: Vec<u8> = Vec::new();
    if salt_size > usize::MAX - 4 {
        return -1;
    }
    let mut suffix_capacity = salt_size + 4;
    if suffix_capacity < digest_size {
        suffix_capacity = digest_size;
    }
    if password_size > usize::MAX - suffix_capacity {
        return -1;
    }
    let message_capacity = password_size + suffix_capacity;
    let message: *mut u8 = if message_capacity > 1156 {
        heap.resize(message_capacity, 0);
        heap.as_mut_ptr()
    } else {
        local.as_mut_ptr().cast::<u8>()
    };
    if password_size != 0 {
        unsafe { copy_nonoverlapping(password, message, password_size) };
    }
    let mut produced: usize = 0;
    let mut block_index: u32 = 1;
    while produced < output_size {
        counter[0] = (block_index >> 24) as u8;
        counter[1] = (block_index >> 16) as u8;
        counter[2] = (block_index >> 8) as u8;
        counter[3] = block_index as u8;
        if salt_size != 0 {
            unsafe { copy_nonoverlapping(salt, message.add(password_size), salt_size) };
        }
        unsafe { copy_nonoverlapping(counter.as_ptr(), message.add(password_size + salt_size), 4) };
        let one: [*const u8; 1] = [message as *const u8];
        let mut one_size: [usize; 1] = [password_size + salt_size + 4];
        if hash(user, one.as_ptr(), one_size.as_ptr(), 1, u.as_mut_ptr(), digest_size) != 0 {
            return -1;
        }
        accumulator[..digest_size].copy_from_slice(&u[..digest_size]);
        let mut round: u64 = 1;
        while round < iterations {
            unsafe { copy_nonoverlapping(u.as_ptr(), message.add(password_size), digest_size) };
            one_size[0] = password_size + digest_size;
            if hash(user, one.as_ptr(), one_size.as_ptr(), 1, u.as_mut_ptr(), digest_size) != 0 {
                return -1;
            }
            for i in 0..digest_size {
                accumulator[i] ^= u[i];
            }
            round += 1;
        }
        let mut take = output_size - produced;
        if take > digest_size {
            take = digest_size;
        }
        unsafe { copy_nonoverlapping(accumulator.as_ptr(), output.add(produced), take) };
        produced += take;
        if produced < output_size && block_index == u32::MAX {
            return -1;
        }
        block_index += 1;
    }
    0
}

/// `hasher_pbkdf2_direct_derive_prepared` (pbkdf2.c): same PKCS#5 chain over a
/// prepared prefix (`keccak`/`rhash`/ltc prefix state in `user`); the suffix
/// segments are `S || INT32BE(i)`, later rounds hash the raw digest alone.
pub fn pbkdf2_direct_derive_prepared(
    hash: KdfSegmentsFn,
    user: usize,
    digest_size: usize,
    salt: *const u8,
    salt_size: usize,
    iterations: u64,
    output: *mut u8,
    output_size: usize,
) -> i32 {
    // C: `if (!hash || !iterations || !digest_size || digest_size > sizeof(u) || (!salt && salt_size)
    //     || (!output && output_size) || output_size > (uint64_t)digest_size*UINT32_MAX)`
    if digest_size == 0
        || digest_size > 64
        || iterations == 0
        || (salt.is_null() && salt_size != 0)
        || (output.is_null() && output_size != 0)
        || (output_size as u64) > (digest_size as u64) * (u32::MAX as u64)
    {
        return -1;
    }
    let mut u = [0u8; 64];
    let mut accumulator = [0u8; 64];
    let mut counter = [0u8; 4];
    let mut produced: usize = 0;
    let mut block_index: u32 = 1;
    while produced < output_size {
        counter[0] = (block_index >> 24) as u8;
        counter[1] = (block_index >> 16) as u8;
        counter[2] = (block_index >> 8) as u8;
        counter[3] = block_index as u8;
        let first: [*const u8; 2] = [salt, counter.as_ptr()];
        let first_size: [usize; 2] = [salt_size, 4];
        if hash(user, first.as_ptr(), first_size.as_ptr(), 2, u.as_mut_ptr()) != 0 {
            return -1;
        }
        accumulator[..digest_size].copy_from_slice(&u[..digest_size]);
        let mut round: u64 = 1;
        while round < iterations {
            let one: [*const u8; 1] = [u.as_ptr()];
            let one_size: [usize; 1] = [digest_size];
            if hash(user, one.as_ptr(), one_size.as_ptr(), 1, u.as_mut_ptr()) != 0 {
                return -1;
            }
            for i in 0..digest_size {
                accumulator[i] ^= u[i];
            }
            round += 1;
        }
        let mut take = output_size - produced;
        if take > digest_size {
            take = digest_size;
        }
        unsafe { copy_nonoverlapping(accumulator.as_ptr(), output.add(produced), take) };
        produced += take;
        if produced < output_size && block_index == u32::MAX {
            return -1;
        }
        block_index += 1;
    }
    0
}

/// `hasher_pbkdf2_derive_prepared` (pbkdf2.c): PBKDF2-HMAC over the prepared PRF;
/// `U = PRF(salt || INT32BE(i))` chain with XOR merge, `block_index` is a
/// `uint64_t` counter (no 32-bit cap check in C).
pub fn pbkdf2_derive_prepared(
    prf: KdfSegmentsFn,
    user: usize,
    digest_size: usize,
    salt: *const u8,
    salt_size: usize,
    iterations: u64,
    output: *mut u8,
    output_size: usize,
) -> i32 {
    // C: `if (!prf || !iterations || !digest_size || digest_size > sizeof(u)
    //     || output_size > (uint64_t)digest_size*UINT32_MAX)`
    if digest_size == 0 || digest_size > 64 || iterations == 0 || (output_size as u64) > (digest_size as u64) * (u32::MAX as u64) {
        return -1;
    }
    let mut u = [0u8; 64];
    let mut accumulator = [0u8; 64];
    let mut counter = [0u8; 4];
    let mut produced: usize = 0;
    let mut block_index: u64 = 1;
    while produced < output_size {
        counter[0] = (block_index >> 24) as u8;
        counter[1] = (block_index >> 16) as u8;
        counter[2] = (block_index >> 8) as u8;
        counter[3] = block_index as u8;
        let first: [*const u8; 2] = [salt, counter.as_ptr()];
        let first_size: [usize; 2] = [salt_size, 4];
        if prf(user, first.as_ptr(), first_size.as_ptr(), 2, u.as_mut_ptr()) != 0 {
            return -1;
        }
        accumulator[..digest_size].copy_from_slice(&u[..digest_size]);
        let mut round: u64 = 1;
        while round < iterations {
            let one: [*const u8; 1] = [u.as_ptr()];
            let one_size: [usize; 1] = [digest_size];
            if prf(user, one.as_ptr(), one_size.as_ptr(), 1, u.as_mut_ptr()) != 0 {
                return -1;
            }
            for i in 0..digest_size {
                accumulator[i] ^= u[i];
            }
            round += 1;
        }
        let mut take = output_size - produced;
        if take > digest_size {
            take = digest_size;
        }
        unsafe { copy_nonoverlapping(accumulator.as_ptr(), output.add(produced), take) };
        produced += take;
        block_index += 1;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::find_algorithm;
    use crate::dispatch::compute;
    use crate::params::{Params, CRYPT_OK};

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    // ---- KAT vectors (verbatim from tests/kat_data.rs / test_hashes.cpp) ----
    const PASSWORD: &[u8] = b"password";
    const SALT4: &[u8] = b"salt";
    const SALT8: &[u8] = b"saltsalt";

    #[derive(Clone, Copy)]
    struct Row {
        name: &'static str,
        salt: &'static [u8],
        output_size: usize,
        kiter: u64,
        hex: &'static str,
    }

    const ROWS: &[Row] = &[
        // evpkdf-* (salt "saltsalt", iter 1, output 32; plus the md5 out-48 pair)
        Row { name: "evpkdf-md5", salt: SALT8, output_size: 32, kiter: 1, hex: "fdbdf3419fff98bdb0241390f62a9db35f4aba29d77566377997314ebfc709f2" },
        Row { name: "evpkdf-sha1", salt: SALT8, output_size: 32, kiter: 1, hex: "cab86dd6261710891e8cb56ee3625691a75df344f0bff4c12cf3596fc00b39c7" },
        Row { name: "evpkdf-sha224", salt: SALT8, output_size: 32, kiter: 1, hex: "f251913e30ff7e49e9a805c713e3c7176f42b6d5d0b337662bfd9187c3099139" },
        Row { name: "evpkdf-sha256", salt: SALT8, output_size: 32, kiter: 1, hex: "0c8cde87480244c4d1bbd7401f70b7aebedf5a4453d01a7665db51aaf4d7dd72" },
        Row { name: "evpkdf-sha384", salt: SALT8, output_size: 32, kiter: 1, hex: "a03622583be880c4428d90e6af25ea7f826e670359d714e166d31f79e070da37" },
        Row { name: "evpkdf-sha512", salt: SALT8, output_size: 32, kiter: 1, hex: "f59c47563e18a26c2aa8589829c22313130bc7665b9587d744673828ca9b82f1" },
        Row { name: "evpkdf-rmd160", salt: SALT8, output_size: 32, kiter: 1, hex: "3438f2e8b1d4d639ce440b69a8d46ea33fbb95eb9d574713d87183513472535f" },
        Row { name: "evpkdf-keccak256", salt: SALT8, output_size: 32, kiter: 1, hex: "0b2b3ec7e67c16c207807b150471571c8d7eee985c8503f6a52249ee010cacb6" },
        Row { name: "evpkdf-keccak512", salt: SALT8, output_size: 32, kiter: 1, hex: "e5a1aa7293a456bb8092457a86d66fefc977ade939eaa37424a2bf5b177ffb0e" },
        Row { name: "evpkdf-md5", salt: SALT8, output_size: 48, kiter: 1, hex: "fdbdf3419fff98bdb0241390f62a9db35f4aba29d77566377997314ebfc709f20b5ca7b1081f94b1ac12e3c8ba87d05a" },
        // pbkdf-* chains (password/salt "salt"/kiter 2; registry defaults)
        Row { name: "pbkdf-md5", salt: SALT4, output_size: 0, kiter: 2, hex: "5b6dad229782c6547d1b20d5668eb834" },
        Row { name: "pbkdf-sha1", salt: SALT4, output_size: 0, kiter: 2, hex: "47e97e39e2b32b15eb9278e53f7bfca57f8e6b2c" },
        Row { name: "pbkdf-sha224", salt: SALT4, output_size: 0, kiter: 2, hex: "a3a102fae8f409305769897a349cb538d742633c91b980d6615dfd03" },
        Row { name: "pbkdf-sha256", salt: SALT4, output_size: 0, kiter: 2, hex: "a6b9d96cc74d52749372886896349c07e2137fe8788b496d76f6d56e49a9bd52" },
        Row { name: "pbkdf-sha384", salt: SALT4, output_size: 0, kiter: 2, hex: "9f491e14c1c201ac0eb48928370b6efb9371d0a026b82becafa547399072d5ef2917fb46b3d9ee049ddc5fc53d8f1c43" },
        Row { name: "pbkdf-sha512", salt: SALT4, output_size: 0, kiter: 2, hex: "e79c79d0608a4b278ece52f6d0b59768a4f08bddc7708d23b7ac0e95a2fdcc2fb1c4638a2d15c30eb3b19ad23bd3539b91a74ff896897d0da1b6d8cd0b109470" },
        Row { name: "pbkdf-rmd160", salt: SALT4, output_size: 0, kiter: 2, hex: "ddf4eb0c202623aca8c40897cf4f987c0e1bbb85" },
        Row { name: "pbkdf-keccak256", salt: SALT4, output_size: 0, kiter: 2, hex: "3e182714af4c63d444a89cb71afcbc87aa4aa6898def19a1a5884499e0e93be3" },
        Row { name: "pbkdf-keccak512", salt: SALT4, output_size: 0, kiter: 2, hex: "0e81fff3a4cabbb7e24d12d4017b7d4850c4e8ee385e87b1ab6e041e20847174704e438f0d0d80f6f25f64c731fa9cfdd2d9b953127a87e52f939eb6a042da24" },
        // pbkdf2-direct chains (output 32 = registry default)
        Row { name: "pbkdf2-md5", salt: SALT4, output_size: 0, kiter: 2, hex: "4750c1b18f304e41a55ba1ff157a62cefc3d5e1070d970dd943490a881f167cd" },
        Row { name: "pbkdf2-sha1", salt: SALT4, output_size: 0, kiter: 2, hex: "9daaf515c937a9ecf7952dd2d35b44d28305b8a80a5d2ae1115c7b4abb1bc602" },
        Row { name: "pbkdf2-sha224", salt: SALT4, output_size: 0, kiter: 2, hex: "20ec85d05aedaecd1033657c9c0cd65168639bc0c19375144061ab7982e31f02" },
        Row { name: "pbkdf2-sha256", salt: SALT4, output_size: 0, kiter: 2, hex: "eb81bb537eb16b0b73d0ad1ed9fb8727a6138a8c7c4b69496028e39d2ea0375a" },
        Row { name: "pbkdf2-sha384", salt: SALT4, output_size: 0, kiter: 2, hex: "826464287c69591594676ecee79a0c883117ae312a677d6a14f35176be6b5e3d" },
        Row { name: "pbkdf2-sha512", salt: SALT4, output_size: 0, kiter: 2, hex: "7568e7424be4bffd24a9ac11005b452029d8435b4290ae981568d36586080831" },
        Row { name: "pbkdf2-rmd160", salt: SALT4, output_size: 0, kiter: 2, hex: "cb55caf5448d5e6f1b8faa97cac6733e94667318257373aba293eecbed4340cd" },
        Row { name: "pbkdf2-keccak256", salt: SALT4, output_size: 0, kiter: 2, hex: "8532501f786cb3e232726005ecc2bc527e3f0191e56098eacd4681dcdaa844e9" },
        Row { name: "pbkdf2-keccak512", salt: SALT4, output_size: 0, kiter: 2, hex: "71053ad5225f13698250299abaca5c553a019b7c370683e9fa7716587cf0e1fc" },
        // pbkdf2-hmac chains (password = HMAC key via input; output 32)
        Row { name: "pbkdf2-hmac-md5", salt: SALT4, output_size: 32, kiter: 2, hex: "042407b552be345ad6eee2cf2f7ed01dd9662d8f0c6950eaec7124aa0c82279e" },
        Row { name: "pbkdf2-hmac-sha1", salt: SALT4, output_size: 32, kiter: 2, hex: "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957cae93136266537a8d7bf4b76" },
        Row { name: "pbkdf2-hmac-sha224", salt: SALT4, output_size: 32, kiter: 2, hex: "93200ffa96c5776d38fa10abdf8f5bfc0054b9718513df472d2331d2d1e66a3f" },
        Row { name: "pbkdf2-hmac-sha256", salt: SALT4, output_size: 32, kiter: 2, hex: "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43" },
        Row { name: "pbkdf2-hmac-sha384", salt: SALT4, output_size: 32, kiter: 2, hex: "54f775c6d790f21930459162fc535dbf04a939185127016a04176a0730c6f1f4" },
        Row { name: "pbkdf2-hmac-sha512", salt: SALT4, output_size: 32, kiter: 2, hex: "e1d9c16aa681708a45f5c7c4e215ceb66e011a2e9f0040713f18aefdb866d53c" },
        // pbkdf2-hmac-sha256 with the registry-default kiter (0 → 1)
        Row { name: "pbkdf2-hmac-sha256", salt: SALT4, output_size: 32, kiter: 0, hex: "5ec02b91a4b59c6f59dd5fbe4ca649ece4fa8568cdb8ba36cf41426e8805522b" },
    ];

    #[test]
    fn kdf_kat_via_dispatch_compute() {
        // Run every row; collect mismatches so one foreign family (rmd160) does not
        // hide the rows behind it.
        let mut bad: Vec<&'static str> = Vec::new();
        for row in ROWS {
            let a = find_algorithm(row.name).expect(row.name);
            let p = Params {
                salt: Some(row.salt),
                output_size: row.output_size,
                kdf_iterations: row.kiter,
                ..Default::default()
            };
            let out_len = row.hex.len() / 2;
            let mut out = vec![0u8; out_len];
            assert_eq!(
                compute(a, Some(&p), PASSWORD.as_ptr(), PASSWORD.len(), out.as_mut_ptr(), out_len),
                CRYPT_OK,
                "{}",
                row.name
            );
            if hex(&out) != row.hex {
                bad.push(row.name);
            }
        }
        assert!(bad.is_empty(), "kdf KAT mismatches: {bad:?}");
    }

    fn md5_concat(parts: &[&[u8]]) -> [u8; 16] {
        let mut joined: Vec<u8> = Vec::new();
        for p in parts {
            joined.extend_from_slice(p);
        }
        let mut out = [0u8; 16];
        crate::md::rhash_md5(joined.as_ptr(), joined.len(), out.as_mut_ptr());
        out
    }

    #[test]
    fn evpkdf_chain_rehash_matches_single_round() {
        // C evpkdf, iterations=2: block = H(P||S) then a single-segment H(D) rehash.
        let a = find_algorithm("evpkdf-md5").expect("evpkdf-md5");
        let mut out = vec![0u8; 16];
        let p = Params { salt: Some(SALT8), output_size: 16, kdf_iterations: 2, ..Default::default() };
        assert_eq!(
            compute(a, Some(&p), PASSWORD.as_ptr(), PASSWORD.len(), out.as_mut_ptr(), 16),
            CRYPT_OK
        );
        let d1 = md5_concat(&[PASSWORD, SALT8]);
        let d2 = md5_concat(&[&d1[..]]);
        assert_eq!(hex(&out), hex(&d2[..]));
    }
}
