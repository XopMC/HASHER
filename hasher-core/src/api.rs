//! Port of `include/hasher/hash_api.h` + the registry part of `src/hash/hash_api.c`.
//! Registry order, names, sizes and flags are verbatim 1:1.

use core::ffi::c_char;

pub type CChar = c_char;

/// `enum hasher_flags` — битовая маска в `uint32_t`, те же значения.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Flags(pub u32);

#[allow(non_upper_case_globals)]
impl Flags {
    pub const FIXED_OUTPUT: u32 = 1u32 << 0;
    pub const VARIABLE_OUTPUT: u32 = 1u32 << 1;
    pub const KEY_REQUIRED: u32 = 1u32 << 2;
    pub const CUSTOM_SUPPORTED: u32 = 1u32 << 3;
    pub const FUNCTION_NAME_SUPPORTED: u32 = 1u32 << 4;
    pub const BLOCK_SIZE_SUPPORTED: u32 = 1u32 << 5;
    pub const SEED_SUPPORTED: u32 = 1u32 << 6;
    pub const KDF: u32 = 1u32 << 7;
}

/// `hasher_algorithm_id` — discriminants equal the C enum values 0..82.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[repr(u32)]
pub enum AlgorithmId {
    SHA1 = 0,
    SHA224,
    SHA256,
    SHA384,
    SHA512,
    SHA512_224,
    SHA512_256,
    SHA3_224,
    SHA3_256,
    SHA3_384,
    SHA3_512,
    KECCAK_224,
    KECCAK_256,
    KECCAK_384,
    KECCAK_512,
    SHAKE128,
    SHAKE256,
    CSHAKE128,
    CSHAKE256,
    MD2,
    MD4,
    MD5,
    RMD128,
    RMD160,
    RMD256,
    RMD320,
    BLAKE2B,
    BLAKE2S,
    BLAKE3,
    XXH128,
    SM3,
    KMAC128,
    KMAC256,
    KMACXOF128,
    KMACXOF256,
    TUPLEHASH128,
    TUPLEHASH256,
    TUPLEHASHXOF128,
    TUPLEHASHXOF256,
    PARALLELHASH128,
    PARALLELHASH256,
    PARALLELHASHXOF128,
    PARALLELHASHXOF256,
    HMAC_MD5,
    HMAC_SHA1,
    HMAC_SHA224,
    HMAC_SHA256,
    HMAC_SHA384,
    HMAC_SHA512,
    EVP_KDF_MD5,
    EVP_KDF_SHA1,
    EVP_KDF_SHA224,
    EVP_KDF_SHA256,
    EVP_KDF_SHA384,
    EVP_KDF_SHA512,
    EVP_KDF_RMD160,
    EVP_KDF_KECCAK256,
    EVP_KDF_KECCAK512,
    PBKDF_MD5,
    PBKDF_SHA1,
    PBKDF_SHA224,
    PBKDF_SHA256,
    PBKDF_SHA384,
    PBKDF_SHA512,
    PBKDF_RMD160,
    PBKDF_KECCAK256,
    PBKDF_KECCAK512,
    PBKDF2_DIRECT_MD5,
    PBKDF2_DIRECT_SHA1,
    PBKDF2_DIRECT_SHA224,
    PBKDF2_DIRECT_SHA256,
    PBKDF2_DIRECT_SHA384,
    PBKDF2_DIRECT_SHA512,
    PBKDF2_DIRECT_RMD160,
    PBKDF2_DIRECT_KECCAK256,
    PBKDF2_DIRECT_KECCAK512,
    PBKDF2_MD5,
    PBKDF2_SHA1,
    PBKDF2_SHA224,
    PBKDF2_SHA256,
    PBKDF2_SHA384,
    PBKDF2_SHA512,
    /// `HASHER_ALGORITHM_COUNT` sentinel (= 82).
    COUNT,
}

/// `hasher_algorithm`.
#[derive(Clone, Copy)]
pub struct Algorithm {
    pub id: AlgorithmId,
    pub name: &'static str,
    pub fixed_output_size: usize,
    pub default_output_size: usize,
    pub flags: Flags,
}

impl Algorithm {
    /// C calls `hasher_compute(a, &p, in, n, out, out_size)`; the Rust surface keeps
    /// it as a method on the registry entry (same dispatch).
    pub fn compute(&self, p: &crate::params::Params, input: *const u8, n: usize, out: *mut u8, out_size: usize) -> crate::params::ErrorCode {
        crate::dispatch::compute(self, Some(p), input, n, out, out_size)
    }
}

#[allow(non_snake_case)]
pub const fn f(flags: u32) -> Flags {
    Flags(flags)
}

const FIXED: u32 = Flags::FIXED_OUTPUT;
const VAR: u32 = Flags::VARIABLE_OUTPUT;
const VAR_CUST: u32 = Flags::VARIABLE_OUTPUT | Flags::CUSTOM_SUPPORTED;
const VAR_CUST_FUNC: u32 =
    Flags::VARIABLE_OUTPUT | Flags::CUSTOM_SUPPORTED | Flags::FUNCTION_NAME_SUPPORTED;
const VAR_CUST_BLK: u32 =
    Flags::VARIABLE_OUTPUT | Flags::CUSTOM_SUPPORTED | Flags::BLOCK_SIZE_SUPPORTED;
const FIXED_SEED: u32 = Flags::FIXED_OUTPUT | Flags::SEED_SUPPORTED;
const VAR_KDF: u32 = Flags::VARIABLE_OUTPUT | Flags::KDF;

/// `static const hasher_algorithm algorithms[]` — verbatim 82 entries.
pub static ALGORITHMS: [Algorithm; 82] = [
    Algorithm { id: AlgorithmId::SHA1, name: "sha1", fixed_output_size: 20, default_output_size: 20, flags: f(FIXED) },
    Algorithm { id: AlgorithmId::SHA224, name: "sha224", fixed_output_size: 28, default_output_size: 28, flags: f(FIXED) },
    Algorithm { id: AlgorithmId::SHA256, name: "sha256", fixed_output_size: 32, default_output_size: 32, flags: f(FIXED) },
    Algorithm { id: AlgorithmId::SHA384, name: "sha384", fixed_output_size: 48, default_output_size: 48, flags: f(FIXED) },
    Algorithm { id: AlgorithmId::SHA512, name: "sha512", fixed_output_size: 64, default_output_size: 64, flags: f(FIXED) },
    Algorithm { id: AlgorithmId::SHA512_224, name: "sha512/224", fixed_output_size: 28, default_output_size: 28, flags: f(FIXED) },
    Algorithm { id: AlgorithmId::SHA512_256, name: "sha512/256", fixed_output_size: 32, default_output_size: 32, flags: f(FIXED) },
    Algorithm { id: AlgorithmId::SHA3_224, name: "sha3-224", fixed_output_size: 28, default_output_size: 28, flags: f(FIXED) },
    Algorithm { id: AlgorithmId::SHA3_256, name: "sha3-256", fixed_output_size: 32, default_output_size: 32, flags: f(FIXED) },
    Algorithm { id: AlgorithmId::SHA3_384, name: "sha3-384", fixed_output_size: 48, default_output_size: 48, flags: f(FIXED) },
    Algorithm { id: AlgorithmId::SHA3_512, name: "sha3-512", fixed_output_size: 64, default_output_size: 64, flags: f(FIXED) },
    Algorithm { id: AlgorithmId::KECCAK_224, name: "keccak-224", fixed_output_size: 28, default_output_size: 28, flags: f(FIXED) },
    Algorithm { id: AlgorithmId::KECCAK_256, name: "keccak-256", fixed_output_size: 32, default_output_size: 32, flags: f(FIXED) },
    Algorithm { id: AlgorithmId::KECCAK_384, name: "keccak-384", fixed_output_size: 48, default_output_size: 48, flags: f(FIXED) },
    Algorithm { id: AlgorithmId::KECCAK_512, name: "keccak-512", fixed_output_size: 64, default_output_size: 64, flags: f(FIXED) },
    Algorithm { id: AlgorithmId::SHAKE128, name: "shake128", fixed_output_size: 0, default_output_size: 32, flags: f(VAR) },
    Algorithm { id: AlgorithmId::SHAKE256, name: "shake256", fixed_output_size: 0, default_output_size: 64, flags: f(VAR) },
    Algorithm { id: AlgorithmId::CSHAKE128, name: "cshake128", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_CUST_FUNC) },
    Algorithm { id: AlgorithmId::CSHAKE256, name: "cshake256", fixed_output_size: 0, default_output_size: 64, flags: f(VAR_CUST_FUNC) },
    Algorithm { id: AlgorithmId::MD2, name: "md2", fixed_output_size: 16, default_output_size: 16, flags: f(FIXED) },
    Algorithm { id: AlgorithmId::MD4, name: "md4", fixed_output_size: 16, default_output_size: 16, flags: f(FIXED) },
    Algorithm { id: AlgorithmId::MD5, name: "md5", fixed_output_size: 16, default_output_size: 16, flags: f(FIXED) },
    Algorithm { id: AlgorithmId::RMD128, name: "rmd-128", fixed_output_size: 16, default_output_size: 16, flags: f(FIXED) },
    Algorithm { id: AlgorithmId::RMD160, name: "rmd-160", fixed_output_size: 20, default_output_size: 20, flags: f(FIXED) },
    Algorithm { id: AlgorithmId::RMD256, name: "rmd-256", fixed_output_size: 32, default_output_size: 32, flags: f(FIXED) },
    Algorithm { id: AlgorithmId::RMD320, name: "rmd-320", fixed_output_size: 40, default_output_size: 40, flags: f(FIXED) },
    Algorithm { id: AlgorithmId::BLAKE2B, name: "blake2b", fixed_output_size: 0, default_output_size: 64, flags: f(VAR) },
    Algorithm { id: AlgorithmId::BLAKE2S, name: "blake2s", fixed_output_size: 0, default_output_size: 32, flags: f(VAR) },
    Algorithm { id: AlgorithmId::BLAKE3, name: "blake3", fixed_output_size: 0, default_output_size: 32, flags: f(VAR) },
    Algorithm { id: AlgorithmId::XXH128, name: "xxh128", fixed_output_size: 16, default_output_size: 16, flags: f(FIXED_SEED) },
    Algorithm { id: AlgorithmId::SM3, name: "sm3", fixed_output_size: 32, default_output_size: 32, flags: f(FIXED) },
    Algorithm { id: AlgorithmId::KMAC128, name: "kmac128", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_CUST) },
    Algorithm { id: AlgorithmId::KMAC256, name: "kmac256", fixed_output_size: 0, default_output_size: 64, flags: f(VAR_CUST) },
    Algorithm { id: AlgorithmId::KMACXOF128, name: "kmacxof128", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_CUST) },
    Algorithm { id: AlgorithmId::KMACXOF256, name: "kmacxof256", fixed_output_size: 0, default_output_size: 64, flags: f(VAR_CUST) },
    Algorithm { id: AlgorithmId::TUPLEHASH128, name: "tuplehash128", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_CUST) },
    Algorithm { id: AlgorithmId::TUPLEHASH256, name: "tuplehash256", fixed_output_size: 0, default_output_size: 64, flags: f(VAR_CUST) },
    Algorithm { id: AlgorithmId::TUPLEHASHXOF128, name: "tuplehashxof128", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_CUST) },
    Algorithm { id: AlgorithmId::TUPLEHASHXOF256, name: "tuplehashxof256", fixed_output_size: 0, default_output_size: 64, flags: f(VAR_CUST) },
    Algorithm { id: AlgorithmId::PARALLELHASH128, name: "parallelhash128", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_CUST_BLK) },
    Algorithm { id: AlgorithmId::PARALLELHASH256, name: "parallelhash256", fixed_output_size: 0, default_output_size: 64, flags: f(VAR_CUST_BLK) },
    Algorithm { id: AlgorithmId::PARALLELHASHXOF128, name: "parallelhashxof128", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_CUST_BLK) },
    Algorithm { id: AlgorithmId::PARALLELHASHXOF256, name: "parallelhashxof256", fixed_output_size: 0, default_output_size: 64, flags: f(VAR_CUST_BLK) },
    Algorithm { id: AlgorithmId::HMAC_MD5, name: "hmac-md5", fixed_output_size: 16, default_output_size: 16, flags: f(FIXED) },
    Algorithm { id: AlgorithmId::HMAC_SHA1, name: "hmac-sha1", fixed_output_size: 20, default_output_size: 20, flags: f(FIXED) },
    Algorithm { id: AlgorithmId::HMAC_SHA224, name: "hmac-sha224", fixed_output_size: 28, default_output_size: 28, flags: f(FIXED) },
    Algorithm { id: AlgorithmId::HMAC_SHA256, name: "hmac-sha256", fixed_output_size: 32, default_output_size: 32, flags: f(FIXED) },
    Algorithm { id: AlgorithmId::HMAC_SHA384, name: "hmac-sha384", fixed_output_size: 48, default_output_size: 48, flags: f(FIXED) },
    Algorithm { id: AlgorithmId::HMAC_SHA512, name: "hmac-sha512", fixed_output_size: 64, default_output_size: 64, flags: f(FIXED) },
    Algorithm { id: AlgorithmId::EVP_KDF_MD5, name: "evpkdf-md5", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::EVP_KDF_SHA1, name: "evpkdf-sha1", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::EVP_KDF_SHA224, name: "evpkdf-sha224", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::EVP_KDF_SHA256, name: "evpkdf-sha256", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::EVP_KDF_SHA384, name: "evpkdf-sha384", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::EVP_KDF_SHA512, name: "evpkdf-sha512", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::EVP_KDF_RMD160, name: "evpkdf-rmd160", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::EVP_KDF_KECCAK256, name: "evpkdf-keccak256", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::EVP_KDF_KECCAK512, name: "evpkdf-keccak512", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::PBKDF_MD5, name: "pbkdf-md5", fixed_output_size: 0, default_output_size: 16, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::PBKDF_SHA1, name: "pbkdf-sha1", fixed_output_size: 0, default_output_size: 20, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::PBKDF_SHA224, name: "pbkdf-sha224", fixed_output_size: 0, default_output_size: 28, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::PBKDF_SHA256, name: "pbkdf-sha256", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::PBKDF_SHA384, name: "pbkdf-sha384", fixed_output_size: 0, default_output_size: 48, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::PBKDF_SHA512, name: "pbkdf-sha512", fixed_output_size: 0, default_output_size: 64, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::PBKDF_RMD160, name: "pbkdf-rmd160", fixed_output_size: 0, default_output_size: 20, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::PBKDF_KECCAK256, name: "pbkdf-keccak256", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::PBKDF_KECCAK512, name: "pbkdf-keccak512", fixed_output_size: 0, default_output_size: 64, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::PBKDF2_DIRECT_MD5, name: "pbkdf2-md5", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::PBKDF2_DIRECT_SHA1, name: "pbkdf2-sha1", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::PBKDF2_DIRECT_SHA224, name: "pbkdf2-sha224", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::PBKDF2_DIRECT_SHA256, name: "pbkdf2-sha256", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::PBKDF2_DIRECT_SHA384, name: "pbkdf2-sha384", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::PBKDF2_DIRECT_SHA512, name: "pbkdf2-sha512", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::PBKDF2_DIRECT_RMD160, name: "pbkdf2-rmd160", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::PBKDF2_DIRECT_KECCAK256, name: "pbkdf2-keccak256", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::PBKDF2_DIRECT_KECCAK512, name: "pbkdf2-keccak512", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::PBKDF2_MD5, name: "pbkdf2-hmac-md5", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::PBKDF2_SHA1, name: "pbkdf2-hmac-sha1", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::PBKDF2_SHA224, name: "pbkdf2-hmac-sha224", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::PBKDF2_SHA256, name: "pbkdf2-hmac-sha256", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::PBKDF2_SHA384, name: "pbkdf2-hmac-sha384", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_KDF) },
    Algorithm { id: AlgorithmId::PBKDF2_SHA512, name: "pbkdf2-hmac-sha512", fixed_output_size: 0, default_output_size: 32, flags: f(VAR_KDF) },
];

/// `HASHER_ALGORITHM_COUNT`
pub const ALGORITHM_COUNT: usize = 82;

/// `hasher_algorithms(size_t* count)`
pub fn algorithms() -> (&'static [Algorithm], usize) {
    (&ALGORITHMS, ALGORITHMS.len())
}

/// `hasher_find_algorithm(const char* option)` — alias handling is verbatim:
/// leading `-` stripped, exact-match aliases, then the `pbkdf-hmac-` prefix rewrite
/// (alias buffer in C is 64 bytes: the rewrite is kept only when `rest_len + 13 < 64`).
pub fn find_algorithm(option: &str) -> Option<&'static Algorithm> {
    let stripped = option.strip_prefix('-').unwrap_or(option);
    let n: &str = match stripped {
        "keccak256" => "keccak-256",
        "rmd128" => "rmd-128",
        "rmd160" => "rmd-160",
        "rmd256" | "rmd260" => "rmd-256",
        "rmd320" => "rmd-320",
        "turplehash128" => "tuplehash128",
        "turplehash256" => "tuplehash256",
        "turplehashxof128" => "tuplehashxof128",
        "turplehashxof256" => "tuplehashxof256",
        _ => {
            if let Some(rest) = stripped.strip_prefix("pbkdf-hmac-") {
                // C: `if (length + 13 < sizeof(alias))` with `sizeof(alias) == 64`;
                // otherwise the original (unmatched) name stays.
                if rest.len() + 13 < 64 {
                    return lookup_by_name(&format!("pbkdf2-hmac-{rest}"));
                }
            }
            stripped
        }
    };
    lookup_by_name(n)
}

fn lookup_by_name(n: &str) -> Option<&'static Algorithm> {
    ALGORITHMS.iter().find(|a| a.name == n)
}

/// `hasher_output_size(const hasher_algorithm* a, const hasher_params* p)`
pub fn output_size(a: &Algorithm, p: &crate::params::Params) -> usize {
    if a.fixed_output_size != 0 {
        return a.fixed_output_size;
    }
    if p.output_size != 0 {
        p.output_size
    } else {
        a.default_output_size
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_has_82_entries_and_aliases_resolve() {
        assert_eq!(ALGORITHMS.len(), ALGORITHM_COUNT);
        assert_eq!(find_algorithm("-sha256").map(|a| a.id), Some(AlgorithmId::SHA256));
        assert_eq!(find_algorithm("keccak256").map(|a| a.id), Some(AlgorithmId::KECCAK_256));
        assert_eq!(find_algorithm("rmd260").map(|a| a.id), Some(AlgorithmId::RMD256));
        assert_eq!(find_algorithm("turplehash128").map(|a| a.id), Some(AlgorithmId::TUPLEHASH128));
        assert_eq!(find_algorithm("pbkdf-hmac-sha256").map(|a| a.id), Some(AlgorithmId::PBKDF2_SHA256));
        assert_eq!(find_algorithm("snake128").map(|a| a.id), None);
    }
}

impl Default for AlgorithmId {
    /// C default-initialised id is the first enumerator.
    fn default() -> Self {
        AlgorithmId::SHA1
    }
}
