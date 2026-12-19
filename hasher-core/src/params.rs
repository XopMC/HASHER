//! Port of `hasher_params`, prepared opaque buffers and `hasher_error_string`
//! (libtomcrypt `crypt_errors` table). 1:1 observable semantics.

/// `hasher_params` — the C struct keeps `key`/`key_size` pairs; the Rust port
/// stores slices (`key_size == key.map(|k| k.len()).unwrap_or(0)`).
#[derive(Clone, Copy, Default)]
pub struct Params<'a> {
    pub key: Option<&'a [u8]>,
    pub function_name: Option<&'a [u8]>,
    pub customization: Option<&'a [u8]>,
    pub output_size: usize,
    pub parallel_block_size: usize,
    pub seed: u64,
    pub salt: Option<&'a [u8]>,
    pub kdf_iterations: u64,
}

impl Params<'_> {
    /// C normalises an absent key to a pointer to one `0` byte with size 0.
    pub fn key_bytes(&self) -> &[u8] {
        self.key.unwrap_or(&[])
    }
    pub fn function_name_bytes(&self) -> &[u8] {
        self.function_name.unwrap_or(&[])
    }
    pub fn customization_bytes(&self) -> &[u8] {
        self.customization.unwrap_or(&[])
    }
    pub fn salt_bytes(&self) -> &[u8] {
        self.salt.unwrap_or(&[])
    }
}

/// `hasher_hmac_prepared` — `alignas(64) unsigned char opaque[4096]`.
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct HmacPrepared {
    pub opaque: [u8; 4096],
}

impl Default for HmacPrepared {
    fn default() -> Self {
        Self { opaque: [0u8; 4096] }
    }
}

/// `hasher_sp800185_prepared` — `alignas(64) unsigned char opaque[512]`.
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct Sp800185Prepared {
    pub opaque: [u8; 512],
}

impl Default for Sp800185Prepared {
    fn default() -> Self {
        Self { opaque: [0u8; 512] }
    }
}

/// `crypt_errors` from libtomcrypt `tomcrypt.h`.
pub type ErrorCode = i32;

pub const CRYPT_OK: ErrorCode = 0;
pub const CRYPT_ERROR: ErrorCode = 1;
pub const CRYPT_NOP: ErrorCode = 2;
pub const CRYPT_INVALID_BLOCKSIZE: ErrorCode = 3;
pub const CRYPT_INVALID_ARG: ErrorCode = 4;
pub const CRYPT_OVERFLOW: ErrorCode = 5;
pub const CRYPT_PK_NOT_FOUND: ErrorCode = 6;
pub const CRYPT_NO_CALLBACK: ErrorCode = 7;
pub const CRYPT_NOT_INITIALIZED: ErrorCode = 8;
pub const CRYPT_FILE_NOT_FOUND: ErrorCode = 9;
pub const CRYPT_INVALID_CB: ErrorCode = 10;
pub const CRYPT_BUFFER_OVERFLOW: ErrorCode = 11;

/// `hasher_error_string` → `error_to_string` table.
pub fn error_string(code: ErrorCode) -> &'static str {
    match code {
        CRYPT_OK => "ok",
        CRYPT_ERROR => "Invalid parameter",
        CRYPT_NOP => "Not implemented for this hash/cipher",
        CRYPT_INVALID_BLOCKSIZE => "Invalid block size",
        CRYPT_INVALID_ARG => "Invalid argument",
        CRYPT_OVERFLOW => "Input too large",
        CRYPT_PK_NOT_FOUND => "Public-key algorithm not found",
        CRYPT_NO_CALLBACK => "No memory callback registered",
        CRYPT_NOT_INITIALIZED => "LibTomCrypt not initialized",
        CRYPT_FILE_NOT_FOUND => "File not found",
        CRYPT_INVALID_CB => "Cipher block size too large",
        CRYPT_BUFFER_OVERFLOW => "Buffer overflow",
        _ => "Unknown error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_strings_match_ltc_table() {
        assert_eq!(error_string(0), "ok");
        assert_eq!(error_string(4), "Invalid argument");
    }

    #[test]
    fn prepared_sizes_match_c_abi() {
        assert_eq!(core::mem::size_of::<HmacPrepared>(), 4096);
        assert_eq!(core::mem::align_of::<HmacPrepared>(), 64);
        assert_eq!(core::mem::size_of::<Sp800185Prepared>(), 512);
        assert_eq!(core::mem::align_of::<Sp800185Prepared>(), 64);
    }
}
