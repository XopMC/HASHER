//! HASHER core library — 1:1 Rust port of the C project (`src/hash`, `include/hasher`).
//! Module map: each file ports its C counterpart (`api` ← `hash_api.{h,c}`,
//! `sha`/`md`/`ripemd` ← libtomcrypt descriptors + RHash, `keccak*` ← XKCP,
//! `blake2`/`blake3`/`xxh3_128`/`sm3` ← BLAKE2/BLAKE3/xxHash-3/GmSSL-Intel-ARM,
//! `sp800185` ← `sp800185.{h,c}`, `hmac`/`kdf` ← `evpkdf`/`pbkdf`/`pbkdf2`).
// The SM3 arm path uses the core::arch SM3 group (feature-gated intrinsics);
// `nightly_sm3` is set from build.rs only when a nightly toolchain compiles
// the crate — on stable the portable scalar SM3 compression is used.
#![cfg_attr(nightly_sm3, feature(stdarch_neon_sm4))]

pub mod api;
pub mod params;
pub mod cpu;
pub mod descriptors;
pub mod sha;
pub mod md;
pub mod ripemd;
pub mod keccak;
pub mod keccak_x4;
pub mod blake2;
pub mod blake3;
pub mod xxh3_128;
pub mod sm3;
pub mod sp800185;
pub mod kdf;
pub mod dispatch;

pub use api::{Algorithm, AlgorithmId, Flags, ALGORITHMS, ALGORITHM_COUNT, algorithms, find_algorithm, output_size};
pub use params::{
    ErrorCode, HmacPrepared, Params, Sp800185Prepared, CRYPT_INVALID_ARG, CRYPT_OK, error_string,
};
pub use cpu::CpuFeatures;
pub use dispatch::{
    compute, compute_batch4, hmac_compute_prepared, hmac_prepare, library_init, selected_backend,
    sp800185_compute_prepared, sp800185_prepare,
};
