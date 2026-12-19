//! Integration tests ported 1:1 from HASHER/tests/test_hashes.cpp.
//!
//! The C contract exercises the public API surface (`find_algorithm`,
//! `output_size`, `compute`, prepared-path helpers, batch-4 keccak) against
//! the same KAT table, prepared-HMAC/SP800-185 parity sweeps, cSHAKE/shake
//! equivalence, and the ARM keccak batch-4 path. Each `#[test]` below mirrors
//! one C `check_*` function.

mod kat_data;

use hasher_core::{
    algorithms, compute, compute_batch4, find_algorithm, hmac_compute_prepared, hmac_prepare,
    library_init, output_size, selected_backend, sp800185_compute_prepared, sp800185_prepare,
    AlgorithmId, CRYPT_OK, HmacPrepared, Params, Sp800185Prepared, ALGORITHM_COUNT,
};
use kat_data::{
    gen_key, gen_key64, gen_msg, gen_msg1024, ABC, HMAC_KEY_LENS, HMAC_MSG_LENS, KATS, KEY16,
    SHAKE_SIZES, SP800_MSG_LENS, ZERO137,
};

/// C passes NULL/0 for absent parameters; the Rust API uses `None`.
fn opt(s: &[u8]) -> Option<&[u8]> {
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// C: `main()` loops over the KAT table calling `check_data` for each entry.
/// Rust: iterate `KATS`, resolve the algorithm, build `Params` with the C
/// fallback semantics (output_size 0 -> registry default via `output_size`,
/// kiter 0 -> dispatch default, pbs 0 -> 1024), compute, compare hex.
#[test]
fn kat_all() {
    assert_eq!(library_init(), 0, "library_init failed");
    for kat in KATS {
        eprintln!("kat {}", kat.name);
        let a =
            find_algorithm(kat.name).unwrap_or_else(|| panic!("unknown algorithm: {}", kat.name));
        // C `hasher_params p{}` leaves parallel_block_size at 0; the CLI and
        // the C test rely on the 1024 fallback for parallelhash only.
        let pbs = if kat.pbs == 0 { 1024 } else { kat.pbs };
        let p = Params {
            key: opt(kat.key),
            function_name: opt(kat.function_name),
            customization: opt(kat.customization),
            salt: opt(kat.salt),
            output_size: kat.output_size,
            parallel_block_size: pbs,
            kdf_iterations: kat.kiter,
            ..Params::default()
        };
        let n = output_size(a, &p);
        let mut out = vec![0u8; n];
        let code = unsafe {
            compute(
                a,
                Some(&p),
                kat.input.as_ptr(),
                kat.input.len(),
                out.as_mut_ptr(),
                n,
            )
        };
        assert_eq!(code, CRYPT_OK, "compute failed for {}", kat.name);
        assert_eq!(to_hex(&out), kat.hex, "KAT mismatch for {}", kat.name);
    }
}

/// C: `smoke_all()` — every registered algorithm must compute "abc" without
/// error within a 128-byte buffer. PBKDF1-range algorithms use their
/// default_output_size instead of the fixed 32. Final count must equal
/// `ALGORITHM_COUNT`.
#[test]
fn smoke_all() {
    assert_eq!(library_init(), 0, "library_init failed");
    let (all, count) = algorithms();
    for a in all {
        let mut p = Params {
            key: Some(KEY16),
            output_size: 32,
            parallel_block_size: 8,
            ..Params::default()
        };
        if (a.id as u32) >= (AlgorithmId::PBKDF_MD5 as u32)
            && (a.id as u32) <= (AlgorithmId::PBKDF_KECCAK512 as u32)
        {
            p.output_size = a.default_output_size;
        }
        let n = output_size(a, &p);
        assert!(n <= 128, "smoke: {} needs {} bytes > 128", a.name, n);
        let mut out = [0u8; 128];
        let code =
            unsafe { compute(a, Some(&p), ABC.as_ptr(), ABC.len(), out.as_mut_ptr(), n) };
        assert_eq!(code, CRYPT_OK, "smoke_all failed for {}", a.name);
    }
    assert_eq!(count, ALGORITHM_COUNT);
    assert_eq!(all.len(), ALGORITHM_COUNT);
}

/// C: `check_prepared_hmac()` — for each of the 6 HMAC algorithms, prepare
/// once per key length, then verify `hmac_compute_prepared` matches a fresh
/// `compute` for every message length.
#[test]
fn prepared_hmac_parity() {
    assert_eq!(library_init(), 0, "library_init failed");
    let key = gen_key(1024);
    let msg = gen_msg(1024);
    for name in [
        "hmac-md5",
        "hmac-sha1",
        "hmac-sha224",
        "hmac-sha256",
        "hmac-sha384",
        "hmac-sha512",
    ] {
        let a = find_algorithm(name).unwrap_or_else(|| panic!("missing {}", name));
        let out = a.fixed_output_size;
        assert!(out > 0 && out <= 64, "{}: unexpected fixed output {}", name, out);
        for kn in HMAC_KEY_LENS {
            let p = Params {
                key: Some(&key[..*kn]),
                ..Params::default()
            };
            let mut prepared = HmacPrepared::default();
            assert_eq!(
                hmac_prepare(a, &p, &mut prepared),
                CRYPT_OK,
                "hmac_prepare {} kn={}",
                name,
                kn
            );
            for mn in HMAC_MSG_LENS {
                let m = &msg[..*mn];
                let mut x = vec![0u8; out];
                let mut y = vec![0u8; out];
                assert_eq!(
                    unsafe { compute(a, Some(&p), m.as_ptr(), m.len(), x.as_mut_ptr(), out) },
                    CRYPT_OK,
                    "compute {} kn={} mn={}",
                    name,
                    kn,
                    mn
                );
                assert_eq!(
                    unsafe { hmac_compute_prepared(&prepared, m.as_ptr(), m.len(), y.as_mut_ptr(), out) },
                    CRYPT_OK,
                    "hmac_compute_prepared {} kn={} mn={}",
                    name,
                    kn,
                    mn
                );
                assert_eq!(x, y, "prepared hmac mismatch {} kn={} mn={}", name, kn, mn);
            }
        }
    }
}

/// C: `check_prepared_sp800185()` — for each of the 14 SP800-185 algorithms,
/// prepare once, then verify `sp800185_compute_prepared` matches `compute`
/// for every message length in the sweep table.
#[test]
fn prepared_sp800185_parity() {
    assert_eq!(library_init(), 0, "library_init failed");
    let key = gen_key64();
    let msg = gen_msg1024();
    let custom: &[u8] = b"prepared-test";
    let names = [
        "cshake128",
        "cshake256",
        "kmac128",
        "kmac256",
        "kmacxof128",
        "kmacxof256",
        "tuplehash128",
        "tuplehash256",
        "tuplehashxof128",
        "tuplehashxof256",
        "parallelhash128",
        "parallelhash256",
        "parallelhashxof128",
        "parallelhashxof256",
    ];
    for name in names {
        let a = find_algorithm(name).unwrap_or_else(|| panic!("missing {}", name));
        let p = Params {
            key: Some(&key),
            customization: Some(custom),
            parallel_block_size: 8,
            output_size: a.default_output_size,
            ..Params::default()
        };
        let mut prepared = Sp800185Prepared::default();
        assert_eq!(
            sp800185_prepare(a, &p, &mut prepared),
            CRYPT_OK,
            "sp800185_prepare {}",
            name
        );
        let out = output_size(a, &p);
        for mn in SP800_MSG_LENS {
            let m = &msg[..*mn];
            let mut x = vec![0u8; out];
            let mut y = vec![0u8; out];
            assert_eq!(
                unsafe { compute(a, Some(&p), m.as_ptr(), m.len(), x.as_mut_ptr(), out) },
                CRYPT_OK,
                "compute {} mn={}",
                name,
                mn
            );
            assert_eq!(
                unsafe { sp800185_compute_prepared(&prepared, m.as_ptr(), m.len(), y.as_mut_ptr(), out) },
                CRYPT_OK,
                "sp800185_compute_prepared {} mn={}",
                name,
                mn
            );
            assert_eq!(x, y, "sp800185 prepared mismatch {} mn={}", name, mn);
        }
    }
}

/// C: `check_cshake_empty_equals_shake()` — cSHAKE with empty S/L must equal
/// the corresponding shake for every output size in the sweep table.
#[test]
fn cshake_empty_equals_shake() {
    assert_eq!(library_init(), 0, "library_init failed");
    for strength in ["128", "256"] {
        let shake = format!("shake{}", strength);
        let cshake = format!("cshake{}", strength);
        let sa = find_algorithm(&shake).unwrap_or_else(|| panic!("missing {}", shake));
        let ca = find_algorithm(&cshake).unwrap_or_else(|| panic!("missing {}", cshake));
        for n in SHAKE_SIZES {
            let p = Params {
                output_size: *n,
                ..Params::default()
            };
            let mut a = vec![0u8; *n];
            let mut b = vec![0u8; *n];
            assert_eq!(
                unsafe { compute(sa, Some(&p), ZERO137.as_ptr(), ZERO137.len(), a.as_mut_ptr(), *n) },
                CRYPT_OK,
                "compute {} n={}",
                shake,
                n
            );
            assert_eq!(
                unsafe { compute(ca, Some(&p), ZERO137.as_ptr(), ZERO137.len(), b.as_mut_ptr(), *n) },
                CRYPT_OK,
                "compute {} n={}",
                cshake,
                n
            );
            assert_eq!(a, b, "cSHAKE != shake at {} n={}", strength, n);
        }
    }
}

/// C: `check_arm_keccak_batch4()` — only runs when the selected keccak backend
/// starts with "arm-sha3-c". Builds 4 messages of 135 bytes, runs the batch-4
/// API, and compares each result against a single-message compute.
#[test]
fn arm_keccak_batch4_parity() {
    assert_eq!(library_init(), 0, "library_init failed");
    let a = find_algorithm("sha3-256").expect("sha3-256");
    if !selected_backend(a.id).starts_with("arm-sha3-c") {
        // C returns 0 (pass) when the backend is not the ARM SHA3 path.
        return;
    }
    let mut messages = [[0u8; 135]; 4];
    for i in 0..4usize {
        for j in 0..135usize {
            messages[i][j] = (i * 47 + j * 131 + 9) as u8;
        }
    }
    let sizes = [0usize, 1, 64, 135];
    let p = Params::default();
    let mut batch = [[0u8; 32]; 4];
    let inputs: [*const u8; 4] = [
        messages[0].as_ptr(),
        messages[1].as_ptr(),
        messages[2].as_ptr(),
        messages[3].as_ptr(),
    ];
    let mut outputs: [*mut u8; 4] = [
        batch[0].as_mut_ptr(),
        batch[1].as_mut_ptr(),
        batch[2].as_mut_ptr(),
        batch[3].as_mut_ptr(),
    ];
    unsafe {
        assert_eq!(
            compute_batch4(
                a,
                Some(&p),
                inputs.as_ptr(),
                sizes.as_ptr(),
                outputs.as_mut_ptr(),
                32,
            ),
            CRYPT_OK,
            "ARM KECCAK BATCH unavailable"
        );
        for i in 0..4usize {
            let mut single = [0u8; 32];
            assert_eq!(
                compute(a, Some(&p), inputs[i], sizes[i], single.as_mut_ptr(), 32),
                CRYPT_OK,
                "single compute i={}",
                i
            );
            assert_eq!(batch[i], single, "ARM KECCAK BATCH mismatch {}", i);
        }
    }
}

#[test]
fn kat_entry5_sha512_probe() {
    library_init();
    eprintln!("PROBE before 4 sha384");
    let a = find_algorithm("sha384").expect("algo");
    let p = Params::default();
    let n = output_size(a, &p);
    eprintln!("PROBE output_size={n}");
    let mut out = vec![0u8; n];
    let code = unsafe { compute(a, Some(&p), ABC.as_ptr(), ABC.len(), out.as_mut_ptr(), out.len()) };
    eprintln!("PROBE after code={code} hex={}", to_hex(&out));
}
