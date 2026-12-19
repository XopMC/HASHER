//! 1:1 port of `src/hash/hash_api.c` (registry descriptor layer, runtime backend
//! selection, `hasher_compute`, `hasher_compute_batch4`, prepared HMAC).
//! Backend-selection rules mirror the C source branch-for-branch.

use std::sync::OnceLock;

use crate::api::{Algorithm, AlgorithmId, Flags, ALGORITHMS, output_size};
use crate::cpu::CpuFeatures;
use crate::params::{CRYPT_INVALID_ARG, CRYPT_OK, ErrorCode, HmacPrepared, Params};

/// `struct ltc_hash_descriptor` — hashsize/blocksize + init/process/done.
#[derive(Clone, Copy)]
pub struct LtcDescriptor {
    pub hashsize: usize,
    pub blocksize: usize,
    pub init: fn(&mut HashState) -> i32,
    pub process: fn(&mut HashState, *const u8, usize) -> i32,
    pub done: fn(&mut HashState, *mut u8) -> i32,
}

/// libtomcrypt `hash_state` (a C union of all hash contexts). In this port it is
/// the fixed-size aligned storage every descriptor function casts into.
#[derive(Clone, Copy)]
#[repr(C, align(64))]
pub struct HashState {
    pub opaque: [u8; 512],
}

impl HashState {
    pub fn zeroed() -> Self {
        Self { opaque: [0u8; 512] }
    }
    /// Reinterpret the bag as the typed state (the C union-member cast).
    pub fn as_typed<S>(&mut self) -> &mut S {
        debug_assert!(core::mem::size_of::<S>() <= 512);
        debug_assert!(core::mem::align_of::<S>() <= 64);
        unsafe { &mut *(core::ptr::addr_of_mut!(self.opaque).cast::<S>()) }
    }
    /// Borrow the bag itself (C passes `&state` to descriptor fns).
    pub fn as_mut(&mut self) -> &mut Self {
        self
    }
}

impl Default for HashState {
    fn default() -> Self {
        Self::zeroed()
    }
}

/// `HASHER_ARM_HMAC_MAGIC`
pub const ARM_HMAC_MAGIC: u64 = 0x4341_4d48_4d52_4148;

/// `arm_hmac_prepared`
#[derive(Clone, Copy)]
#[repr(C, align(64))]
pub struct ArmHmacPrepared {
    pub magic: u64,
    pub base: u32,
    pub block: usize,
    pub digest: usize,
    pub ipad: [u8; 128],
    pub opad: [u8; 128],
}

/// `prepared_hmac_internal`
#[derive(Clone, Copy)]
#[repr(C, align(64))]
pub struct PreparedHmacInternal {
    pub inner: HashState,
    pub outer: HashState,
    pub descriptor: Option<&'static LtcDescriptor>,
    pub digest_size: usize,
}

/// `hasher_kdf_hash_segments_fn`
pub type KdfHashSegmentsFn = fn(
    user: usize,
    data: *const *const u8,
    size: *const usize,
    count: usize,
    output: *mut u8,
    output_size: usize,
) -> i32;
/// `hasher_kdf_prf_segments_fn` / `hasher_kdf_hash_suffix_fn`
pub type KdfSegmentsFn =
    fn(user: usize, data: *const *const u8, size: *const usize, count: usize, output: *mut u8) -> i32;

/// Slice → (ptr,len) spread — the raw-pointer shape of the C API.
pub trait AsParts {
    fn as_parts(self) -> (*const u8, usize);
}
impl AsParts for &[u8] {
    fn as_parts(self) -> (*const u8, usize) {
        (self.as_ptr(), self.len())
    }
}

/// The selected per-family runtime state (the C `selected_*` statics).
#[derive(Clone, Copy)]
pub struct Selected {
    pub features: CpuFeatures,
    pub force_portable: bool,
    pub sha_native: bool,
    pub sha512_native: bool,
    pub arm_sha1: bool,
    pub arm_sha2: bool,
    pub blake2_fast: bool,
    pub sm3_fast: bool,
    pub sm3_x86_ni: bool,
    pub sm3_arm_ni: bool,
    pub blake3_simd: bool,
    pub xxh_dispatch: bool,
}

static SELECTED: OnceLock<Selected> = OnceLock::new();

pub fn selected() -> &'static Selected {
    SELECTED.get_or_init(Selected::portable)
}

impl Selected {
    fn portable() -> Self {
        Self {
            features: CpuFeatures::default(),
            force_portable: true,
            sha_native: false,
            sha512_native: false,
            arm_sha1: false,
            arm_sha2: false,
            blake2_fast: false,
            sm3_fast: false,
            sm3_x86_ni: false,
            sm3_arm_ni: false,
            blake3_simd: true,
            xxh_dispatch: false,
        }
    }
}

/// `hasher_library_init()`
pub fn library_init() -> i32 {
    let force = std::env::var("HASHER_FORCE_IMPL").ok();
    let fv: &str = force.as_deref().unwrap_or("auto");
    let force_portable = fv == "portable";
    let force_native = fv == "native" || fv == "simd";
    if fv != "portable" && fv != "native" && fv != "simd" && fv != "auto" {
        return -1;
    }
    let features = crate::cpu::detect_cpu_features();
    let mut s = Selected::portable();
    s.features = features;
    s.force_portable = force_portable;
    if force_portable {
        crate::blake3::force_portable();
        s.blake3_simd = false;
    }
    crate::keccak::select_backend(
        !force_portable && features.avx512f == 1 && features.avx512vl == 1,
        !force_portable && features.avx2 == 1,
        !force_portable && features.arm_sha3 == 1,
    );
    crate::sha::sha512_fast_select(
        !force_portable && features.avx == 1,
        !force_portable && features.arm_sha512 == 1,
    );
    s.blake2_fast = !force_portable && {
        #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
        {
            features.sse41 == 1
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
        {
            features.neon == 1
        }
    };
    s.sm3_fast = !force_portable && {
        #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
        {
            features.ssse3 == 1
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
        {
            features.neon == 1
        }
    };
    s.sm3_x86_ni = !force_portable && features.sm3 == 1 && features.ssse3 == 1 && features.avx2 == 1;
    s.sm3_arm_ni = !force_portable && features.arm_sm3 == 1;
    s.xxh_dispatch = !force_portable;
    s.arm_sha1 = !force_portable && features.arm_sha1 == 1;
    s.arm_sha2 = !force_portable && features.arm_sha2 == 1;
    if !force_portable && features.sha == 1 {
        s.sha_native = true;
    }
    if !force_portable && features.sha512 == 1 {
        s.sha512_native = true;
    }
    if force_native
        && !(s.sha_native
            || s.sha512_native
            || s.arm_sha1
            || s.arm_sha2
            || s.sm3_x86_ni
            || s.sm3_arm_ni
            || s.sm3_fast)
    {
        return -1;
    }
    // `sha256_index/sha512_index = register_hash(selected_*)` — these built-in
    // descriptors always register successfully.
    let _ = SELECTED.set(s);
    0
}

/// `static const hasher_algorithm* algorithm_by_id(hasher_algorithm_id id)`
pub fn algorithm_by_id(id: AlgorithmId) -> Option<&'static Algorithm> {
    ALGORITHMS.iter().find(|a| a.id == id)
}

/// `underlying_base`
pub fn underlying_base(id: AlgorithmId) -> AlgorithmId {
    match id {
        AlgorithmId::HMAC_MD5
        | AlgorithmId::EVP_KDF_MD5
        | AlgorithmId::PBKDF_MD5
        | AlgorithmId::PBKDF2_DIRECT_MD5
        | AlgorithmId::PBKDF2_MD5 => AlgorithmId::MD5,
        AlgorithmId::HMAC_SHA1
        | AlgorithmId::EVP_KDF_SHA1
        | AlgorithmId::PBKDF_SHA1
        | AlgorithmId::PBKDF2_DIRECT_SHA1
        | AlgorithmId::PBKDF2_SHA1 => AlgorithmId::SHA1,
        AlgorithmId::HMAC_SHA224
        | AlgorithmId::EVP_KDF_SHA224
        | AlgorithmId::PBKDF_SHA224
        | AlgorithmId::PBKDF2_DIRECT_SHA224
        | AlgorithmId::PBKDF2_SHA224 => AlgorithmId::SHA224,
        AlgorithmId::HMAC_SHA256
        | AlgorithmId::EVP_KDF_SHA256
        | AlgorithmId::PBKDF_SHA256
        | AlgorithmId::PBKDF2_DIRECT_SHA256
        | AlgorithmId::PBKDF2_SHA256 => AlgorithmId::SHA256,
        AlgorithmId::HMAC_SHA384
        | AlgorithmId::EVP_KDF_SHA384
        | AlgorithmId::PBKDF_SHA384
        | AlgorithmId::PBKDF2_DIRECT_SHA384
        | AlgorithmId::PBKDF2_SHA384 => AlgorithmId::SHA384,
        AlgorithmId::HMAC_SHA512
        | AlgorithmId::EVP_KDF_SHA512
        | AlgorithmId::PBKDF_SHA512
        | AlgorithmId::PBKDF2_DIRECT_SHA512
        | AlgorithmId::PBKDF2_SHA512 => AlgorithmId::SHA512,
        AlgorithmId::EVP_KDF_RMD160 | AlgorithmId::PBKDF_RMD160 | AlgorithmId::PBKDF2_DIRECT_RMD160 => {
            AlgorithmId::RMD160
        }
        AlgorithmId::EVP_KDF_KECCAK256
        | AlgorithmId::PBKDF_KECCAK256
        | AlgorithmId::PBKDF2_DIRECT_KECCAK256 => AlgorithmId::KECCAK_256,
        AlgorithmId::EVP_KDF_KECCAK512
        | AlgorithmId::PBKDF_KECCAK512
        | AlgorithmId::PBKDF2_DIRECT_KECCAK512 => AlgorithmId::KECCAK_512,
        other => other,
    }
}

/// `descriptor(hasher_algorithm_id)`
pub fn descriptor(id: AlgorithmId) -> Option<&'static LtcDescriptor> {
    let s = selected();
    match id {
        AlgorithmId::SHA1 => Some(if s.sha_native { crate::sha::sha1_x86_desc() } else { crate::sha::sha1_portable_desc() }),
        AlgorithmId::SHA224 => {
            Some(if s.sha_native { crate::sha::sha224_x86_desc() } else { crate::sha::sha224_portable_desc() })
        }
        AlgorithmId::SHA256 => {
            Some(if s.sha_native { crate::sha::sha256_x86_desc() } else { crate::sha::sha256_portable_desc() })
        }
        AlgorithmId::SHA384 => {
            Some(if s.sha512_native { crate::sha::sha384_x86_desc() } else { crate::sha::sha384_portable_desc() })
        }
        AlgorithmId::SHA512 => {
            Some(if s.sha512_native { crate::sha::sha512_x86_desc() } else { crate::sha::sha512_portable_desc() })
        }
        AlgorithmId::SHA512_224 => Some(
            if s.sha512_native {
                crate::sha::sha512_224_x86_desc()
            } else {
                crate::sha::sha512_224_portable_desc()
            },
        ),
        AlgorithmId::SHA512_256 => Some(
            if s.sha512_native {
                crate::sha::sha512_256_x86_desc()
            } else {
                crate::sha::sha512_256_portable_desc()
            },
        ),
        AlgorithmId::SHA3_224 => Some(crate::keccak::sha3_224_desc()),
        AlgorithmId::SHA3_256 => Some(crate::keccak::sha3_256_desc()),
        AlgorithmId::SHA3_384 => Some(crate::keccak::sha3_384_desc()),
        AlgorithmId::SHA3_512 => Some(crate::keccak::sha3_512_desc()),
        AlgorithmId::KECCAK_224 => Some(crate::keccak::keccak224_desc()),
        AlgorithmId::KECCAK_256 => Some(crate::keccak::keccak256_desc()),
        AlgorithmId::KECCAK_384 => Some(crate::keccak::keccak384_desc()),
        AlgorithmId::KECCAK_512 => Some(crate::keccak::keccak512_desc()),
        AlgorithmId::MD2 => Some(crate::md::md2_desc()),
        AlgorithmId::MD4 => Some(crate::md::md4_desc()),
        AlgorithmId::MD5 => Some(crate::md::md5_desc()),
        AlgorithmId::RMD128 => Some(crate::ripemd::rmd128_desc()),
        AlgorithmId::RMD160 => Some(crate::ripemd::rmd160_desc()),
        AlgorithmId::RMD256 => Some(crate::ripemd::rmd256_desc()),
        AlgorithmId::RMD320 => Some(crate::ripemd::rmd320_desc()),
        AlgorithmId::SM3 => Some(crate::sm3::sm3_desc()),
        _ => None,
    }
}

/// `use_arm_hmac(base, pbkdf2)` (active branch = macOS aarch64; others kept as cfg).
pub fn use_arm_hmac(base: AlgorithmId, _pbkdf2: bool) -> bool {
    arm_hmac_supported(base)
        && {
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            {
                matches!(
                    base,
                    AlgorithmId::SHA1 | AlgorithmId::SHA224 | AlgorithmId::SHA256 | AlgorithmId::SHA512
                )
            }
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            {
                matches!(base, AlgorithmId::SHA224 | AlgorithmId::SHA256)
            }
            #[cfg(not(any(
                all(target_os = "linux", target_arch = "aarch64"),
                all(target_os = "macos", target_arch = "aarch64")
            )))]
            {
                true
            }
        }
}

/// `use_arm_hash_segments(base)` (active branch = macOS aarch64).
pub fn use_arm_hash_segments(base: AlgorithmId) -> bool {
    arm_hmac_supported(base)
        && {
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            {
                base != AlgorithmId::SHA512
            }
            #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
            {
                matches!(base, AlgorithmId::SHA1 | AlgorithmId::SHA224 | AlgorithmId::SHA256)
            }
            #[cfg(not(any(
                all(target_os = "linux", target_arch = "aarch64"),
                all(target_os = "macos", target_arch = "aarch64")
            )))]
            {
                true
            }
        }
}

/// `arm_hmac_supported`
fn arm_hmac_supported(base: AlgorithmId) -> bool {
    let s = selected();
    if base == AlgorithmId::SHA1 {
        return s.arm_sha1;
    }
    if base == AlgorithmId::SHA224 || base == AlgorithmId::SHA256 {
        return s.arm_sha2;
    }
    if base == AlgorithmId::SHA384 || base == AlgorithmId::SHA512 {
        return crate::sha::sha512_fast_backend() == "arm-sha512";
    }
    false
}

/// `direct_prefix_worthwhile` (C keeps all platform variants; Rust via cfg).
fn direct_prefix_worthwhile(id: AlgorithmId) -> bool {
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        matches!(
            id,
            AlgorithmId::MD5
                | AlgorithmId::RMD160
                | AlgorithmId::SHA224
                | AlgorithmId::SHA256
                | AlgorithmId::SHA384
                | AlgorithmId::KECCAK_256
        )
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        matches!(
            id,
            AlgorithmId::MD5 | AlgorithmId::RMD160 | AlgorithmId::KECCAK_256 | AlgorithmId::KECCAK_512
        )
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        matches!(id, AlgorithmId::MD5 | AlgorithmId::RMD160 | AlgorithmId::KECCAK_256)
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        matches!(id, AlgorithmId::MD5 | AlgorithmId::RMD160 | AlgorithmId::SHA224 | AlgorithmId::KECCAK_512)
    }
    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    {
        matches!(
            id,
            AlgorithmId::MD5 | AlgorithmId::RMD160 | AlgorithmId::KECCAK_256 | AlgorithmId::KECCAK_512
        )
    }
    #[cfg(not(any(
        all(target_os = "windows", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "windows", target_arch = "aarch64")
    )))]
    {
        let _ = id;
        false
    }
}

/// `hash_segments` — dispatch to a descriptor / keccak / rhash segment hasher.
pub fn hash_segments(
    user: usize,
    data: *const *const u8,
    size: *const usize,
    count: usize,
    output: *mut u8,
    output_size: usize,
) -> i32 {
    let id: AlgorithmId = unsafe { core::mem::transmute(user as u32) };
    if (id == AlgorithmId::SHA1 || id == AlgorithmId::SHA224 || id == AlgorithmId::SHA256)
        && use_arm_hash_segments(id)
    {
        let want = match id {
            AlgorithmId::SHA1 => 20usize,
            AlgorithmId::SHA224 => 28,
            _ => 32,
        };
        if output_size != want {
            return -1;
        }
        let r = match id {
            AlgorithmId::SHA1 => crate::sha::sha1_arm_segments(data, size, count, output),
            AlgorithmId::SHA224 => crate::sha::sha256_arm_segments(data, size, count, output, true),
            _ => crate::sha::sha256_arm_segments(data, size, count, output, false),
        };
        return if r == 0 { 0 } else { -1 };
    }
    if id == AlgorithmId::MD5 && count != 1 {
        if output_size != 16 {
            return -1;
        }
        let r = crate::md::md5_segments(data, size, count, output);
        return if r == 0 { 0 } else { -1 };
    }
    if id == AlgorithmId::RMD160 && count != 1 {
        if output_size != 20 {
            return -1;
        }
        let r = crate::ripemd::rmd160_segments(data, size, count, output);
        return if r == 0 { 0 } else { -1 };
    }
    if id == AlgorithmId::MD5 || id == AlgorithmId::RMD160 || use_arm_hash_segments(id) {
        // C joins segments into an uninitialized 1156-byte stack buffer (heap when bigger).
        let joined: *const u8;
        let total: usize;
        let mut local = core::mem::MaybeUninit::<[u8; 1156]>::uninit();
        let mut heap: Vec<u8> = Vec::new();
        if count == 1 {
            joined = unsafe { *data };
            total = unsafe { *size };
        } else {
            let mut sum: usize = 0;
            for i in 0..count {
                let s = unsafe { *size.add(i) };
                if s > usize::MAX - sum {
                    return -1;
                }
                sum += s;
            }
            total = sum;
            let buf: *mut u8 = if total > 1156 {
                heap.resize(total, 0);
                heap.as_mut_ptr()
            } else {
                local.as_mut_ptr().cast::<u8>()
            };
            let mut position = 0usize;
            for i in 0..count {
                let s = unsafe { *size.add(i) };
                if s != 0 {
                    unsafe {
                        core::ptr::copy_nonoverlapping(*data.add(i), buf.add(position), s);
                    }
                }
                position += s;
            }
            joined = buf;
        }
        if id == AlgorithmId::MD5 {
            if output_size != 16 {
                return -1;
            }
            crate::md::rhash_md5(joined, total, output);
            return 0;
        }
        if id == AlgorithmId::RMD160 {
            if output_size != 20 {
                return -1;
            }
            crate::md::rhash_rmd160(joined, total, output);
            return 0;
        }
        let a = match algorithm_by_id(id) {
            Some(a) => a,
            None => return -1,
        };
        let p = Params::default();
        return if a.compute(&p, joined, total, output, output_size) == CRYPT_OK {
            0
        } else {
            -1
        };
    }
    if id == AlgorithmId::KECCAK_256 || id == AlgorithmId::KECCAK_512 {
        let rate = if id == AlgorithmId::KECCAK_256 { 136usize } else { 72usize };
        let want = if id == AlgorithmId::KECCAK_256 { 32usize } else { 64usize };
        let mut ctx = crate::keccak::KeccakCtx::default();
        if want != output_size || crate::keccak::keccak_init(&mut ctx, rate) != 0 {
            return -1;
        }
        for i in 0..count {
            let s = unsafe { *size.add(i) };
            if s != 0 && crate::keccak::keccak_update(&mut ctx, unsafe { *data.add(i) }, s) != 0 {
                return -1;
            }
        }
        return crate::keccak::keccak_final(&mut ctx, 0x01, output, output_size);
    }
    let d = match descriptor(id) {
        Some(d) => d,
        None => return -1,
    };
    let mut st = HashState::zeroed();
    if d.hashsize != output_size {
        return -1;
    }
    let mut err = (d.init)(&mut st);
    if err != CRYPT_OK {
        return err;
    }
    for i in 0..count {
        let s = unsafe { *size.add(i) };
        if s != 0 {
            err = (d.process)(&mut st, unsafe { *data.add(i) }, s);
            if err != CRYPT_OK {
                return err;
            }
        }
    }
    (d.done)(&mut st, output)
}

/// `direct_prefix_state` (C union → co-located fields; same byte footprint).
#[derive(Clone, Copy)]
#[repr(C, align(64))]
pub struct DirectPrefixState {
    pub id: AlgorithmId,
    pub descriptor: Option<&'static LtcDescriptor>,
    pub ltc: HashState,
    pub keccak: crate::keccak::KeccakCtx,
    pub rhash: [u8; 512],
}

impl Default for DirectPrefixState {
    fn default() -> Self {
        Self {
            id: AlgorithmId::SHA1,
            descriptor: None,
            ltc: HashState::zeroed(),
            keccak: crate::keccak::KeccakCtx::default(),
            rhash: [0u8; 512],
        }
    }
}

/// `direct_prefix_prepare`
pub fn direct_prefix_prepare(
    state: &mut DirectPrefixState,
    id: AlgorithmId,
    prefix: *const u8,
    prefix_size: usize,
) -> i32 {
    state.id = id;
    state.descriptor = None;
    if id == AlgorithmId::MD5 || id == AlgorithmId::RMD160 {
        return crate::md::rhash_prefix_prepare(
            state.rhash.as_mut_ptr(),
            state.rhash.len(),
            (id == AlgorithmId::RMD160) as i32,
            prefix,
            prefix_size,
        );
    }
    if id == AlgorithmId::KECCAK_256 || id == AlgorithmId::KECCAK_512 {
        let rate = if id == AlgorithmId::KECCAK_256 { 136usize } else { 72usize };
        if crate::keccak::keccak_init(&mut state.keccak, rate) != 0 {
            return -1;
        }
        return if prefix_size != 0 {
            crate::keccak::keccak_update(&mut state.keccak, prefix, prefix_size)
        } else {
            0
        };
    }
    let d = match descriptor(id) {
        Some(d) => d,
        None => return -1,
    };
    state.descriptor = Some(d);
    let mut st = HashState::zeroed();
    if (d.init)(&mut st) != CRYPT_OK {
        return -1;
    }
    if prefix_size != 0 && (d.process)(&mut st, prefix, prefix_size) != CRYPT_OK {
        return -1;
    }
    state.ltc = st;
    0
}

/// `direct_prefix_compute`
pub fn direct_prefix_compute(
    user: usize,
    suffix: *const *const u8,
    size: *const usize,
    count: usize,
    output: *mut u8,
) -> i32 {
    let state = unsafe { &*(user as *const DirectPrefixState) };
    if state.id == AlgorithmId::MD5 || state.id == AlgorithmId::RMD160 {
        return crate::md::rhash_prefix_compute(state.rhash.as_ptr(), suffix, size, count, output);
    }
    if state.id == AlgorithmId::KECCAK_256 || state.id == AlgorithmId::KECCAK_512 {
        let mut ctx = state.keccak;
        for i in 0..count {
            let s = unsafe { *size.add(i) };
            if s != 0 && crate::keccak::keccak_update(&mut ctx, unsafe { *suffix.add(i) }, s) != 0 {
                return -1;
            }
        }
        let want = if state.id == AlgorithmId::KECCAK_256 { 32usize } else { 64usize };
        return crate::keccak::keccak_final(&mut ctx, 0x01, output, want);
    }
    if let Some(d) = state.descriptor {
        let mut ctx = state.ltc;
        for i in 0..count {
            let s = unsafe { *size.add(i) };
            if s != 0 && (d.process)(ctx.as_mut(), unsafe { *suffix.add(i) }, s) != CRYPT_OK {
                return -1;
            }
        }
        return (d.done)(ctx.as_mut(), output);
    }
    -1
}

/// `hasher_compute`
pub fn compute(
    a: &Algorithm,
    p: Option<&Params>,
    input: *const u8,
    n: usize,
    out: *mut u8,
    out_size: usize,
) -> ErrorCode {
    if out.is_null() || (input.is_null() && n != 0) {
        return CRYPT_INVALID_ARG;
    }
    // Hot path: XXH3-128 has a fixed 16-byte output and no KDF/HMAC state.
    // Handling it before the generic dispatch keeps `compute`'s own stack frame
    // small (the HMAC branch needs a 4 KiB `HmacPrepared`) and skips the
    // `selected()` OnceLock load and the flag/id checks.
    if a.id == AlgorithmId::XXH128 {
        if out_size != 16 {
            return CRYPT_INVALID_ARG;
        }
        let seed = match p {
            Some(pp) => pp.seed,
            None => 0,
        };
        let h = crate::xxh3_128::xxh3_128_with_seed(input, n, seed);
        unsafe { core::ptr::copy_nonoverlapping(h.as_ptr(), out, 16) };
        return CRYPT_OK;
    }
    // C normalises an absent key: `defaults = *p; defaults.key = &empty (size 0)`.
    let mut owned: Params;
    let p: &Params = match p {
        Some(pp) => {
            if pp.key.is_none() {
                owned = *pp;
                owned.key = Some(&[][..]);
                &owned
            } else {
                pp
            }
        }
        None => {
            owned = Params::default();
            owned.key = Some(&[][..]);
            &owned
        }
    };
    if out_size != output_size(a, p) {
        return CRYPT_INVALID_ARG;
    }
    compute_slow(a, p, input, n, out, out_size)
}

/// Rest of `hasher_compute` after validation. Kept out of line so the common
/// path in `compute` does not pay for the 4 KiB `HmacPrepared` stack frame.
#[inline(never)]
fn compute_slow(
    a: &Algorithm,
    p: &Params,
    input: *const u8,
    n: usize,
    out: *mut u8,
    out_size: usize,
) -> ErrorCode {
    let s = selected();
    if a.flags.0 & Flags::KDF != 0 {
        let (base, digest_size);
        let mut block_size = 0usize;
        let mut kind = 3u8; // 0=evpkdf, 1=pbkdf, 2=pbkdf2-direct, 3=pbkdf2-hmac
        if let Some((b, d)) = evpkdf_base(a.id) {
            (base, digest_size) = (b, d);
            kind = 0;
        } else if let Some((b, d)) = pbkdf_base(a.id) {
            (base, digest_size) = (b, d);
            kind = 1;
        } else if let Some((b, d)) = pbkdf2_direct_base(a.id) {
            (base, digest_size) = (b, d);
            kind = 2;
        } else if let Some((b, d, bs)) = pbkdf2_base(a.id) {
            (base, digest_size) = (b, d);
            block_size = bs;
            kind = 3;
        } else {
            return CRYPT_INVALID_ARG;
        }
        let _ = block_size;
        let iterations = match p.kdf_iterations {
            0 => {
                if a.id >= AlgorithmId::PBKDF2_DIRECT_MD5 && a.id <= AlgorithmId::PBKDF2_SHA512 {
                    10000u64
                } else {
                    1u64
                }
            }
            v => v,
        };
        let (salt_ptr, salt_len) = p.salt.unwrap_or(&[]).as_parts();
        let user = base as usize;
        let result: i32 = match kind {
            0 => crate::kdf::evpkdf_derive(
                hash_segments,
                user,
                digest_size,
                input,
                n,
                salt_ptr,
                salt_len,
                iterations,
                out,
                out_size,
            ),
            1 => crate::kdf::pbkdf1_derive(
                hash_segments,
                user,
                digest_size,
                input,
                n,
                salt_ptr,
                salt_len,
                iterations,
                out,
                out_size,
            ),
            2 => {
                if base == AlgorithmId::MD5 {
                    crate::md::pbkdf2_direct_md5(
                        input,
                        n,
                        salt_ptr,
                        salt_len,
                        iterations,
                        out,
                        out_size,
                    )
                } else if (base == AlgorithmId::SHA224 || base == AlgorithmId::SHA256)
                    && use_arm_hash_segments(base)
                {
                    let mut prepared =
                        crate::sha::Sha256ArmPrepared::prepare(input, n, base == AlgorithmId::SHA224);
                    crate::kdf::pbkdf2_direct_derive_prepared(
                        crate::sha::sha256_arm_prepared_segments,
                        core::ptr::addr_of_mut!(prepared) as usize,
                        digest_size,
                        salt_ptr,
                        salt_len,
                        iterations,
                        out,
                        out_size,
                    )
                } else if use_arm_hash_segments(base) || !direct_prefix_worthwhile(base) {
                    crate::kdf::pbkdf2_direct_derive(
                        hash_segments,
                        user,
                        digest_size,
                        input,
                        n,
                        salt_ptr,
                        salt_len,
                        iterations,
                        out,
                        out_size,
                    )
                } else {
                    let mut state = DirectPrefixState::default();
                    if direct_prefix_prepare(&mut state, base, input, n) != 0 {
                        -1
                    } else {
                        crate::kdf::pbkdf2_direct_derive_prepared(
                            direct_prefix_compute,
                            core::ptr::addr_of_mut!(state).cast::<core::ffi::c_void>() as usize,
                            digest_size,
                            salt_ptr,
                            salt_len,
                            iterations,
                            out,
                            out_size,
                        )
                    }
                }
            }
            _ => {
                // C: uninitialized `hasher_hmac_prepared prepared;` — prepare_base_hmac
                // zeroes it for arm/descriptor paths and writes its own struct for md5.
                let mut prepared = core::mem::MaybeUninit::<HmacPrepared>::uninit();
                let prepared_ref = unsafe { &mut *prepared.as_mut_ptr() };
                if prepare_base_hmac(base, input, n, prepared_ref, true) != CRYPT_OK {
                    return CRYPT_INVALID_ARG;
                }
                crate::kdf::pbkdf2_derive_prepared(
                    hmac_prepared_segments,
                    core::ptr::addr_of!(prepared).cast::<core::ffi::c_void>() as usize,
                    digest_size,
                    salt_ptr,
                    salt_len,
                    iterations,
                    out,
                    out_size,
                )
            }
        };
        return if result == 0 { CRYPT_OK } else { CRYPT_INVALID_ARG };
    }
    if a.id == AlgorithmId::MD4 {
        crate::md::rhash_md4(input, n, out);
        return CRYPT_OK;
    }
    if a.id == AlgorithmId::MD5 {
        crate::md::rhash_md5(input, n, out);
        return CRYPT_OK;
    }
    if a.id == AlgorithmId::RMD160 {
        crate::md::rhash_rmd160(input, n, out);
        return CRYPT_OK;
    }
    match a.id {
        AlgorithmId::SHA3_224 => return keccak_result(crate::keccak::keccak_hash(144, 0x06, input, n, out, out_size)),
        AlgorithmId::SHA3_256 => return keccak_result(crate::keccak::keccak_hash(136, 0x06, input, n, out, out_size)),
        AlgorithmId::SHA3_384 => return keccak_result(crate::keccak::keccak_hash(104, 0x06, input, n, out, out_size)),
        AlgorithmId::SHA3_512 => return keccak_result(crate::keccak::keccak_hash(72, 0x06, input, n, out, out_size)),
        AlgorithmId::KECCAK_224 => return keccak_result(crate::keccak::keccak_hash(144, 0x01, input, n, out, out_size)),
        AlgorithmId::KECCAK_256 => return keccak_result(crate::keccak::keccak_hash(136, 0x01, input, n, out, out_size)),
        AlgorithmId::KECCAK_384 => return keccak_result(crate::keccak::keccak_hash(104, 0x01, input, n, out, out_size)),
        AlgorithmId::KECCAK_512 => return keccak_result(crate::keccak::keccak_hash(72, 0x01, input, n, out, out_size)),
        _ => {}
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    if !s.sha512_native {
        let variant = match a.id {
            AlgorithmId::SHA384 => crate::sha::SHA384_VARIANT,
            AlgorithmId::SHA512 => crate::sha::SHA512_VARIANT,
            AlgorithmId::SHA512_224 => crate::sha::SHA512_224_VARIANT,
            AlgorithmId::SHA512_256 => crate::sha::SHA512_256_VARIANT,
            _ => 0,
        };
        if variant != 0 && crate::sha::sha512_fast(input, n, out, out_size, variant) == 0 {
            return CRYPT_OK;
        }
    }
    if s.sm3_x86_ni && a.id == AlgorithmId::SM3 {
        crate::sm3::sm3_x86_ni(input, n, out);
        return CRYPT_OK;
    }
    if s.sm3_arm_ni && a.id == AlgorithmId::SM3 {
        crate::sm3::sm3_arm_ni(input, n, out);
        return CRYPT_OK;
    }
    if s.sm3_fast && a.id == AlgorithmId::SM3 {
        crate::sm3::gmssl_sm3_digest(input, n, out);
        return CRYPT_OK;
    }
    if s.arm_sha1 && a.id == AlgorithmId::SHA1 {
        crate::sha::sha1_arm(input, n, out);
        return CRYPT_OK;
    }
    if s.arm_sha2 && (a.id == AlgorithmId::SHA224 || a.id == AlgorithmId::SHA256) {
        crate::sha::sha256_arm(input, n, out, a.id == AlgorithmId::SHA224);
        return CRYPT_OK;
    }
    if let Some(d) = descriptor(a.id) {
        return fixed_hash(d, input, n, out);
    }
    match a.id {
        AlgorithmId::SHAKE128 => keccak_result(crate::keccak::keccak_hash(168, 0x1f, input, n, out, out_size)),
        AlgorithmId::SHAKE256 => keccak_result(crate::keccak::keccak_hash(136, 0x1f, input, n, out, out_size)),
        AlgorithmId::CSHAKE128 | AlgorithmId::CSHAKE256 => {
            let strength = if a.id == AlgorithmId::CSHAKE128 { 128usize } else { 256usize };
            let (fn_ptr, fn_len) = p.function_name.unwrap_or(&[]).as_parts();
            let (cu_ptr, cu_len) = p.customization.unwrap_or(&[]).as_parts();
            keccak_result(crate::sp800185::cshake(strength, input, n, fn_ptr, fn_len, cu_ptr, cu_len, out, out_size))
        }
        AlgorithmId::BLAKE2B => {
            if out_size < 1 || out_size > 64 {
                return CRYPT_INVALID_ARG;
            }
            if s.blake2_fast {
                return keccak_result(crate::blake2::fast_blake2b(out, out_size, input, n, core::ptr::null(), 0));
            }
            let d = crate::blake2::blake2b_desc();
            let mut st = HashState::zeroed();
            let mut e = (d.init)(&mut st);
            if e != CRYPT_OK {
                return e;
            }
            if n != 0 {
                e = (d.process)(&mut st, input, n);
                if e != CRYPT_OK {
                    return e;
                }
            }
            (d.done)(&mut st, out)
        }
        AlgorithmId::BLAKE2S => {
            if out_size < 1 || out_size > 32 {
                return CRYPT_INVALID_ARG;
            }
            if s.blake2_fast {
                return keccak_result(crate::blake2::fast_blake2s(out, out_size, input, n, core::ptr::null(), 0));
            }
            let d = crate::blake2::blake2s_desc();
            let mut st = HashState::zeroed();
            let mut e = (d.init)(&mut st);
            if e != CRYPT_OK {
                return e;
            }
            if n != 0 {
                e = (d.process)(&mut st, input, n);
                if e != CRYPT_OK {
                    return e;
                }
            }
            (d.done)(&mut st, out)
        }
        AlgorithmId::BLAKE3 => {
            crate::blake3::blake3_hash(input, n, out, out_size);
            CRYPT_OK
        }
        AlgorithmId::XXH128 => {
            let h = crate::xxh3_128::xxh3_128_with_seed(input, n, p.seed);
            unsafe { core::ptr::copy_nonoverlapping(h.as_ptr(), out, 16) };
            CRYPT_OK
        }
        AlgorithmId::KMAC128 | AlgorithmId::KMAC256 | AlgorithmId::KMACXOF128 | AlgorithmId::KMACXOF256 => {
            let strength = if matches!(a.id, AlgorithmId::KMAC128 | AlgorithmId::KMACXOF128) { 128usize } else { 256usize };
            let xof = matches!(a.id, AlgorithmId::KMACXOF128 | AlgorithmId::KMACXOF256) as i32;
            let (k_ptr, k_len) = p.key.unwrap_or(&[]).as_parts();
            let (cu_ptr, cu_len) = p.customization.unwrap_or(&[]).as_parts();
            keccak_result(crate::sp800185::kmac(strength, xof, k_ptr, k_len, input, n, cu_ptr, cu_len, out, out_size))
        }
        AlgorithmId::TUPLEHASH128
        | AlgorithmId::TUPLEHASH256
        | AlgorithmId::TUPLEHASHXOF128
        | AlgorithmId::TUPLEHASHXOF256 => {
            let strength =
                if matches!(a.id, AlgorithmId::TUPLEHASH128 | AlgorithmId::TUPLEHASHXOF128) { 128usize } else { 256usize };
            let xof = matches!(a.id, AlgorithmId::TUPLEHASHXOF128 | AlgorithmId::TUPLEHASHXOF256) as i32;
            let (cu_ptr, cu_len) = p.customization.unwrap_or(&[]).as_parts();
            keccak_result(crate::sp800185::tuplehash(strength, xof, input, n, cu_ptr, cu_len, out, out_size))
        }
        AlgorithmId::PARALLELHASH128
        | AlgorithmId::PARALLELHASH256
        | AlgorithmId::PARALLELHASHXOF128
        | AlgorithmId::PARALLELHASHXOF256 => {
            let strength =
                if matches!(a.id, AlgorithmId::PARALLELHASH128 | AlgorithmId::PARALLELHASHXOF128) { 128usize } else { 256usize };
            let xof = matches!(a.id, AlgorithmId::PARALLELHASHXOF128 | AlgorithmId::PARALLELHASHXOF256) as i32;
            let (cu_ptr, cu_len) = p.customization.unwrap_or(&[]).as_parts();
            keccak_result(crate::sp800185::parallelhash(
                strength,
                xof,
                input,
                n,
                cu_ptr,
                cu_len,
                p.parallel_block_size,
                out,
                out_size,
            ))
        }
        AlgorithmId::HMAC_MD5
        | AlgorithmId::HMAC_SHA1
        | AlgorithmId::HMAC_SHA224
        | AlgorithmId::HMAC_SHA256
        | AlgorithmId::HMAC_SHA384
        | AlgorithmId::HMAC_SHA512 => {
            // C: uninitialized `hasher_hmac_prepared prepared;`; prepare_arm_hmac /
            // prepare_hmac_descriptor memset it once, while rhash-md5 only writes
            // its ~200-byte state (no 4 KiB zeroing on that path).
            let mut prepared = core::mem::MaybeUninit::<HmacPrepared>::uninit();
            let prepared_ref = unsafe { &mut *prepared.as_mut_ptr() };
            let h = hmac_prepare(a, p, prepared_ref);
            if h != CRYPT_OK {
                return h;
            }
            hmac_compute_prepared(unsafe { &*prepared.as_ptr() }, input, n, out, out_size)
        }
        _ => CRYPT_INVALID_ARG,
    }
}

fn keccak_result(code: i32) -> ErrorCode {
    if code == 0 {
        CRYPT_OK
    } else {
        CRYPT_INVALID_ARG
    }
}

/// `fixed_hash`
pub fn fixed_hash(d: &'static LtcDescriptor, input: *const u8, n: usize, out: *mut u8) -> ErrorCode {
    let mut st = HashState::zeroed();
    let mut e = (d.init)(&mut st);
    if e != CRYPT_OK {
        return e;
    }
    if n != 0 {
        e = (d.process)(&mut st, input, n);
        if e != CRYPT_OK {
            return e;
        }
    }
    (d.done)(&mut st, out)
}

/// `hasher_compute_batch4`
pub fn compute_batch4(
    a: &Algorithm,
    p: Option<&Params>,
    inputs: *const *const u8,
    input_sizes: *const usize,
    outputs: *mut *mut u8,
    out_size: usize,
) -> ErrorCode {
    let pp = p.copied().unwrap_or_default();
    if inputs.is_null() || input_sizes.is_null() || outputs.is_null() || out_size != output_size(a, &pp) {
        return CRYPT_INVALID_ARG;
    }
    let (rate, suffix) = match a.id {
        AlgorithmId::SHA3_224 => (144usize, 0x06u8),
        AlgorithmId::SHA3_256 => (136, 0x06),
        AlgorithmId::SHA3_384 => (104, 0x06),
        AlgorithmId::SHA3_512 => (72, 0x06),
        AlgorithmId::KECCAK_224 => (144, 0x01),
        AlgorithmId::KECCAK_256 => (136, 0x01),
        AlgorithmId::KECCAK_384 => (104, 0x01),
        AlgorithmId::KECCAK_512 => (72, 0x01),
        AlgorithmId::SHAKE128 => (168, 0x1f),
        AlgorithmId::SHAKE256 => (136, 0x1f),
        AlgorithmId::CSHAKE128 => (168, 0x1f),
        AlgorithmId::CSHAKE256 => (136, 0x1f),
        _ => return CRYPT_INVALID_ARG,
    };
    keccak_result(crate::keccak_x4::keccak_hash4(rate, suffix, inputs, input_sizes, outputs, out_size))
}

/// `hasher_selected_backend`
pub fn selected_backend(id: AlgorithmId) -> &'static str {
    let s = selected();
    let base = underlying_base(id);
    match id {
        AlgorithmId::SHA1 | AlgorithmId::SHA224 | AlgorithmId::SHA256 => {
            if id == AlgorithmId::SHA1 && s.arm_sha1 {
                "arm-sha1"
            } else if (id == AlgorithmId::SHA224 || id == AlgorithmId::SHA256) && s.arm_sha2 {
                "arm-sha2"
            } else if s.sha_native {
                "x86-sha"
            } else {
                "portable"
            }
        }
        AlgorithmId::SHA384 | AlgorithmId::SHA512 | AlgorithmId::SHA512_224 | AlgorithmId::SHA512_256 => {
            if s.sha512_native {
                "x86-sha512"
            } else {
                crate::sha::sha512_fast_backend()
            }
        }
        AlgorithmId::BLAKE3 => {
            if s.blake3_simd {
                "runtime-simd"
            } else {
                "portable"
            }
        }
        AlgorithmId::BLAKE2B | AlgorithmId::BLAKE2S => {
            if s.blake2_fast {
                "official-simd-c"
            } else {
                "portable"
            }
        }
        AlgorithmId::MD4 | AlgorithmId::MD5 | AlgorithmId::RMD160 => "rhash-c",
        AlgorithmId::SM3 => {
            if s.sm3_x86_ni {
                "x86-sm3ni"
            } else if s.sm3_arm_ni {
                "arm-sm3"
            } else if s.sm3_fast {
                "gmssl-simd-c"
            } else {
                "portable"
            }
        }
        AlgorithmId::HMAC_SHA1 | AlgorithmId::HMAC_SHA224 | AlgorithmId::HMAC_SHA256 => {
            if s.sha_native {
                "x86-sha-hmac"
            } else if use_arm_hmac(base, false) {
                "arm-sha-hmac"
            } else {
                "portable-hmac"
            }
        }
        AlgorithmId::HMAC_SHA384 | AlgorithmId::HMAC_SHA512 => {
            if s.sha512_native {
                "x86-sha512-hmac"
            } else if use_arm_hmac(base, false) {
                "arm-sha512-hmac"
            } else {
                "portable-hmac"
            }
        }
        AlgorithmId::HMAC_MD5 => {
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            {
                "portable-hmac"
            }
            #[cfg(not(all(target_os = "linux", target_arch = "aarch64")))]
            {
                "rhash-hmac"
            }
        }
        AlgorithmId::EVP_KDF_MD5 | AlgorithmId::EVP_KDF_RMD160 => "evpkdf/rhash-c",
        AlgorithmId::EVP_KDF_SHA1
        | AlgorithmId::EVP_KDF_SHA224
        | AlgorithmId::EVP_KDF_SHA256
        | AlgorithmId::EVP_KDF_SHA384
        | AlgorithmId::EVP_KDF_SHA512 => {
            if (base == AlgorithmId::SHA1 || base == AlgorithmId::SHA224 || base == AlgorithmId::SHA256) && s.sha_native {
                "evpkdf/x86-sha"
            } else if (base == AlgorithmId::SHA384 || base == AlgorithmId::SHA512) && s.sha512_native {
                "evpkdf/x86-sha512"
            } else if use_arm_hash_segments(base) {
                "evpkdf/arm-sha"
            } else {
                "evpkdf/portable"
            }
        }
        AlgorithmId::EVP_KDF_KECCAK256 | AlgorithmId::EVP_KDF_KECCAK512 => crate::keccak::keccak_backend(),
        AlgorithmId::PBKDF_MD5
        | AlgorithmId::PBKDF_SHA1
        | AlgorithmId::PBKDF_SHA224
        | AlgorithmId::PBKDF_SHA256
        | AlgorithmId::PBKDF_SHA384
        | AlgorithmId::PBKDF_SHA512
        | AlgorithmId::PBKDF_RMD160
        | AlgorithmId::PBKDF_KECCAK256
        | AlgorithmId::PBKDF_KECCAK512 => {
            if base == AlgorithmId::MD5 || base == AlgorithmId::RMD160 {
                "pbkdf/rhash-c"
            } else if base == AlgorithmId::KECCAK_256 || base == AlgorithmId::KECCAK_512 {
                crate::keccak::keccak_backend()
            } else if (base == AlgorithmId::SHA1 || base == AlgorithmId::SHA224 || base == AlgorithmId::SHA256) && s.sha_native
            {
                "pbkdf/x86-sha"
            } else if (base == AlgorithmId::SHA384 || base == AlgorithmId::SHA512) && s.sha512_native {
                "pbkdf/x86-sha512"
            } else if use_arm_hash_segments(base) {
                "pbkdf/arm-sha"
            } else {
                "pbkdf/portable"
            }
        }
        AlgorithmId::PBKDF2_DIRECT_MD5
        | AlgorithmId::PBKDF2_DIRECT_SHA1
        | AlgorithmId::PBKDF2_DIRECT_SHA224
        | AlgorithmId::PBKDF2_DIRECT_SHA256
        | AlgorithmId::PBKDF2_DIRECT_SHA384
        | AlgorithmId::PBKDF2_DIRECT_SHA512
        | AlgorithmId::PBKDF2_DIRECT_RMD160
        | AlgorithmId::PBKDF2_DIRECT_KECCAK256
        | AlgorithmId::PBKDF2_DIRECT_KECCAK512 => {
            if base == AlgorithmId::MD5 || base == AlgorithmId::RMD160 {
                "pbkdf2-direct/rhash-c"
            } else if base == AlgorithmId::KECCAK_256 || base == AlgorithmId::KECCAK_512 {
                crate::keccak::keccak_backend()
            } else if (base == AlgorithmId::SHA1 || base == AlgorithmId::SHA224 || base == AlgorithmId::SHA256) && s.sha_native
            {
                "pbkdf2-direct/x86-sha"
            } else if (base == AlgorithmId::SHA384 || base == AlgorithmId::SHA512) && s.sha512_native {
                "pbkdf2-direct/x86-sha512"
            } else if use_arm_hash_segments(base) {
                "pbkdf2-direct/arm-sha"
            } else {
                "pbkdf2-direct/portable"
            }
        }
        AlgorithmId::PBKDF2_MD5
        | AlgorithmId::PBKDF2_SHA1
        | AlgorithmId::PBKDF2_SHA224
        | AlgorithmId::PBKDF2_SHA256
        | AlgorithmId::PBKDF2_SHA384
        | AlgorithmId::PBKDF2_SHA512 => {
            if base == AlgorithmId::MD5 {
                "pbkdf2/rhash-hmac"
            } else if (base == AlgorithmId::SHA1 || base == AlgorithmId::SHA224 || base == AlgorithmId::SHA256) && s.sha_native
            {
                "pbkdf2/x86-sha-hmac"
            } else if (base == AlgorithmId::SHA384 || base == AlgorithmId::SHA512) && s.sha512_native {
                "pbkdf2/x86-sha512-hmac"
            } else if use_arm_hmac(base, true) {
                "pbkdf2/arm-sha-hmac"
            } else {
                "pbkdf2/portable-hmac"
            }
        }
        AlgorithmId::SHA3_224
        | AlgorithmId::SHA3_256
        | AlgorithmId::SHA3_384
        | AlgorithmId::SHA3_512
        | AlgorithmId::KECCAK_224
        | AlgorithmId::KECCAK_256
        | AlgorithmId::KECCAK_384
        | AlgorithmId::KECCAK_512
        | AlgorithmId::SHAKE128
        | AlgorithmId::SHAKE256
        | AlgorithmId::CSHAKE128
        | AlgorithmId::CSHAKE256
        | AlgorithmId::KMAC128
        | AlgorithmId::KMAC256
        | AlgorithmId::KMACXOF128
        | AlgorithmId::KMACXOF256
        | AlgorithmId::TUPLEHASH128
        | AlgorithmId::TUPLEHASH256
        | AlgorithmId::TUPLEHASHXOF128
        | AlgorithmId::TUPLEHASHXOF256
        | AlgorithmId::PARALLELHASH128
        | AlgorithmId::PARALLELHASH256
        | AlgorithmId::PARALLELHASHXOF128
        | AlgorithmId::PARALLELHASHXOF256 => crate::keccak::keccak_backend(),
        AlgorithmId::XXH128 => {
            #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
            {
                if s.xxh_dispatch {
                    "x86-runtime-simd"
                } else {
                    "portable"
                }
            }
            #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
            {
                "neon"
            }
        }
        _ => "portable",
    }
}

/// `hasher_hmac_prepare`
pub fn hmac_prepare(a: &Algorithm, p: &Params, prepared: &mut HmacPrepared) -> ErrorCode {
    let base = match a.id {
        AlgorithmId::HMAC_MD5 => AlgorithmId::MD5,
        AlgorithmId::HMAC_SHA1 => AlgorithmId::SHA1,
        AlgorithmId::HMAC_SHA224 => AlgorithmId::SHA224,
        AlgorithmId::HMAC_SHA256 => AlgorithmId::SHA256,
        AlgorithmId::HMAC_SHA384 => AlgorithmId::SHA384,
        AlgorithmId::HMAC_SHA512 => AlgorithmId::SHA512,
        _ => return CRYPT_INVALID_ARG,
    };
    let (key, key_size) = match p.key {
        Some(k) => (k.as_ptr(), k.len()),
        None => (empty_key_ptr(), 0usize),
    };
    prepare_base_hmac(base, key, key_size, prepared, false)
}

fn empty_key_ptr() -> *const u8 {
    static EMPTY: [u8; 1] = [0];
    EMPTY.as_ptr()
}

/// `prepare_base_hmac`
fn prepare_base_hmac(base: AlgorithmId, key: *const u8, key_size: usize, prepared: &mut HmacPrepared, pbkdf2: bool) -> ErrorCode {
    if use_arm_hmac(base, pbkdf2) {
        return if prepare_arm_hmac(base, key, key_size, prepared) == 0 { CRYPT_OK } else { CRYPT_INVALID_ARG };
    }
    if base == AlgorithmId::MD5 {
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        if !pbkdf2 {
            return match descriptor(base) {
                Some(d) => prepare_hmac_descriptor(d, key, key_size, prepared),
                None => CRYPT_INVALID_ARG,
            };
        }
        return if crate::md::rhash_hmac_md5_prepare(
            prepared.opaque.as_mut_ptr(),
            prepared.opaque.len(),
            key,
            key_size,
        ) == 0
        {
            CRYPT_OK
        } else {
            CRYPT_INVALID_ARG
        };
    }
    match descriptor(base) {
        Some(d) => prepare_hmac_descriptor(d, key, key_size, prepared),
        None => CRYPT_INVALID_ARG,
    }
}

/// `prepare_hmac_descriptor`
fn prepare_hmac_descriptor(d: &'static LtcDescriptor, key: *const u8, key_size: usize, prepared: &mut HmacPrepared) -> ErrorCode {
    let block = d.blocksize;
    let digest = d.hashsize;
    if block > 128 || digest > 64 {
        return CRYPT_INVALID_ARG;
    }
    let mut key_block = [0u8; 128];
    if key_size > block {
        let mut key_hash = [0u8; 64];
        let e = fixed_hash(d, key, key_size, key_hash.as_mut_ptr());
        if e != CRYPT_OK {
            return e;
        }
        key_block[..digest].copy_from_slice(&key_hash[..digest]);
    } else if key_size != 0 {
        key_block[..key_size].copy_from_slice(unsafe { core::slice::from_raw_parts(key, key_size) });
    }
    // C: `memset(prepared, 0, sizeof(*prepared))` before writing the struct.
    *prepared = HmacPrepared::default();
    let h: *mut PreparedHmacInternal = core::ptr::addr_of_mut!(prepared.opaque).cast();
    unsafe {
        (*h).descriptor = Some(d);
        (*h).digest_size = digest;
        let mut e = (d.init)((*h).inner.as_mut());
        if e != CRYPT_OK {
            return e;
        }
        let mut ipad = [0u8; 128];
        for (i, item) in ipad.iter_mut().enumerate().take(block) {
            *item = key_block[i] ^ 0x36;
        }
        e = (d.process)((*h).inner.as_mut(), ipad.as_ptr(), block);
        if e != CRYPT_OK {
            return e;
        }
        e = (d.init)((*h).outer.as_mut());
        if e != CRYPT_OK {
            return e;
        }
        let mut opad = [0u8; 128];
        for (i, item) in opad.iter_mut().enumerate().take(block) {
            *item = key_block[i] ^ 0x5c;
        }
        (d.process)((*h).outer.as_mut(), opad.as_ptr(), block)
    }
}

/// `prepare_arm_hmac`
fn prepare_arm_hmac(base: AlgorithmId, key: *const u8, key_size: usize, prepared: &mut HmacPrepared) -> i32 {
    let a = match algorithm_by_id(base) {
        Some(a) => a,
        None => return -1,
    };
    let block_size = if base == AlgorithmId::SHA384 || base == AlgorithmId::SHA512 { 128usize } else { 64usize };
    let digest_size = a.fixed_output_size;
    let mut block = [0u8; 128];
    if key_size > block_size {
        let mut digest = [0u8; 64];
        let p = Params::default();
        if a.compute(&p, key, key_size, digest.as_mut_ptr(), digest_size) != CRYPT_OK {
            return -1;
        }
        block[..digest_size].copy_from_slice(&digest[..digest_size]);
    } else if key_size != 0 {
        block[..key_size].copy_from_slice(unsafe { core::slice::from_raw_parts(key, key_size) });
    }
    // C: `memset(prepared, 0, sizeof(*prepared))` before writing the struct.
    *prepared = HmacPrepared::default();
    let h: *mut ArmHmacPrepared = core::ptr::addr_of_mut!(prepared.opaque).cast();
    unsafe {
        (*h).magic = ARM_HMAC_MAGIC;
        (*h).base = base as u32;
        (*h).block = block_size;
        (*h).digest = digest_size;
        for i in 0..block_size {
            (*h).ipad[i] = block[i] ^ 0x36;
            (*h).opad[i] = block[i] ^ 0x5c;
        }
    }
    0
}

/// `arm_hmac_compute_segments`
fn arm_hmac_compute_segments(h: &ArmHmacPrepared, data: *const *const u8, size: *const usize, count: usize, output: *mut u8) -> i32 {
    let a = match ALGORITHMS.iter().find(|a| a.id as u32 == h.base) {
        Some(a) => a,
        None => return -1,
    };
    let p = Params::default();
    let mut total = h.block;
    for i in 0..count {
        let s = unsafe { *size.add(i) };
        if s > usize::MAX - total {
            return -1;
        }
        total += s;
    }
    // Match C's uninitialized `local[128+1028]` stack buffer; heap only for larger inputs.
    let mut local = core::mem::MaybeUninit::<[u8; 128 + 1028]>::uninit();
    let mut heap: Vec<u8> = Vec::new();
    let buffer: *mut u8 = if total <= 128 + 1028 {
        local.as_mut_ptr().cast::<u8>()
    } else {
        heap.resize(total, 0);
        heap.as_mut_ptr()
    };
    unsafe {
        core::ptr::copy_nonoverlapping(h.ipad.as_ptr(), buffer, h.block);
        let mut position = h.block;
        for i in 0..count {
            let s = *size.add(i);
            if s != 0 {
                core::ptr::copy_nonoverlapping(*data.add(i), buffer.add(position), s);
            }
            position += s;
        }
    }
    let mut inner = core::mem::MaybeUninit::<[u8; 64]>::uninit();
    let inner_ptr = inner.as_mut_ptr().cast::<u8>();
    if a.compute(&p, buffer, total, inner_ptr, h.digest) != CRYPT_OK {
        return -1;
    }
    let mut outer = core::mem::MaybeUninit::<[u8; 192]>::uninit();
    let outer_ptr = outer.as_mut_ptr().cast::<u8>();
    unsafe {
        core::ptr::copy_nonoverlapping(h.opad.as_ptr(), outer_ptr, h.block);
        core::ptr::copy_nonoverlapping(inner_ptr, outer_ptr.add(h.block), h.digest);
    }
    if a.compute(&p, outer_ptr, h.block + h.digest, output, h.digest) != CRYPT_OK {
        return -1;
    }
    0
}

/// `hmac_prepared_segments`
fn hmac_prepared_segments(user: usize, data: *const *const u8, size: *const usize, count: usize, output: *mut u8) -> i32 {
    let prepared = unsafe { &*(user as *const HmacPrepared) };
    let arm = unsafe { &*(prepared.opaque.as_ptr().cast::<ArmHmacPrepared>()) };
    if arm.magic == ARM_HMAC_MAGIC {
        return arm_hmac_compute_segments(arm, data, size, count, output);
    }
    if crate::md::rhash_hmac_md5_is_prepared(prepared.opaque.as_ptr()) {
        return crate::md::rhash_hmac_md5_compute(prepared.opaque.as_ptr(), data, size, count, output);
    }
    let h = unsafe { &*(prepared.opaque.as_ptr().cast::<PreparedHmacInternal>()) };
    let d = match h.descriptor {
        Some(d) => d,
        None => return -1,
    };
    let mut inner = h.inner;
    for i in 0..count {
        let s = unsafe { *size.add(i) };
        if s != 0 && (d.process)(inner.as_mut(), unsafe { *data.add(i) }, s) != CRYPT_OK {
            return -1;
        }
    }
    let mut digest = [0u8; 64];
    if (d.done)(inner.as_mut(), digest.as_mut_ptr()) != CRYPT_OK {
        return -1;
    }
    let mut outer_st = h.outer;
    if (d.process)(outer_st.as_mut(), digest.as_ptr(), h.digest_size) != CRYPT_OK {
        return -1;
    }
    if (d.done)(outer_st.as_mut(), output) != CRYPT_OK {
        return -1;
    }
    0
}

/// `hasher_hmac_compute_prepared`
pub fn hmac_compute_prepared(
    prepared: &HmacPrepared,
    input: *const u8,
    input_size: usize,
    output: *mut u8,
    output_size: usize,
) -> ErrorCode {
    if output.is_null() || (input.is_null() && input_size != 0) {
        return CRYPT_INVALID_ARG;
    }
    let arm = unsafe { &*(prepared.opaque.as_ptr().cast::<ArmHmacPrepared>()) };
    if arm.magic == ARM_HMAC_MAGIC {
        let data: [*const u8; 1] = [input];
        let size: [usize; 1] = [input_size];
        return if output_size == arm.digest
            && arm_hmac_compute_segments(arm, data.as_ptr(), size.as_ptr(), 1, output) == 0
        {
            CRYPT_OK
        } else {
            CRYPT_INVALID_ARG
        };
    }
    if crate::md::rhash_hmac_md5_is_prepared(prepared.opaque.as_ptr()) {
        let data: [*const u8; 1] = [input];
        let size: [usize; 1] = [input_size];
        return if output_size == 16
            && crate::md::rhash_hmac_md5_compute(prepared.opaque.as_ptr(), data.as_ptr(), size.as_ptr(), 1, output) == 0
        {
            CRYPT_OK
        } else {
            CRYPT_INVALID_ARG
        };
    }
    let h = unsafe { &*(prepared.opaque.as_ptr().cast::<PreparedHmacInternal>()) };
    if h.descriptor.is_none() || output_size != h.digest_size {
        return CRYPT_INVALID_ARG;
    }
    let d = h.descriptor.unwrap();
    let mut inner = h.inner;
    if input_size != 0 {
        let e = (d.process)(inner.as_mut(), input, input_size);
        if e != CRYPT_OK {
            return e;
        }
    }
    let mut digest = [0u8; 64];
    let e = (d.done)(inner.as_mut(), digest.as_mut_ptr());
    if e != CRYPT_OK {
        return e;
    }
    let mut outer_st = h.outer;
    let e = (d.process)(outer_st.as_mut(), digest.as_ptr(), h.digest_size);
    if e != CRYPT_OK {
        return e;
    }
    (d.done)(outer_st.as_mut(), output)
}

// ---- KDF base mapping (port of evpkdf_base/pbkdf_base/pbkdf2_direct_base/pbkdf2_base) ----

fn evpkdf_base(id: AlgorithmId) -> Option<(AlgorithmId, usize)> {
    match id {
        AlgorithmId::EVP_KDF_MD5 => Some((AlgorithmId::MD5, 16)),
        AlgorithmId::EVP_KDF_SHA1 => Some((AlgorithmId::SHA1, 20)),
        AlgorithmId::EVP_KDF_SHA224 => Some((AlgorithmId::SHA224, 28)),
        AlgorithmId::EVP_KDF_SHA256 => Some((AlgorithmId::SHA256, 32)),
        AlgorithmId::EVP_KDF_SHA384 => Some((AlgorithmId::SHA384, 48)),
        AlgorithmId::EVP_KDF_SHA512 => Some((AlgorithmId::SHA512, 64)),
        AlgorithmId::EVP_KDF_RMD160 => Some((AlgorithmId::RMD160, 20)),
        AlgorithmId::EVP_KDF_KECCAK256 => Some((AlgorithmId::KECCAK_256, 32)),
        AlgorithmId::EVP_KDF_KECCAK512 => Some((AlgorithmId::KECCAK_512, 64)),
        _ => None,
    }
}
fn pbkdf_base(id: AlgorithmId) -> Option<(AlgorithmId, usize)> {
    match id {
        AlgorithmId::PBKDF_MD5 => Some((AlgorithmId::MD5, 16)),
        AlgorithmId::PBKDF_SHA1 => Some((AlgorithmId::SHA1, 20)),
        AlgorithmId::PBKDF_SHA224 => Some((AlgorithmId::SHA224, 28)),
        AlgorithmId::PBKDF_SHA256 => Some((AlgorithmId::SHA256, 32)),
        AlgorithmId::PBKDF_SHA384 => Some((AlgorithmId::SHA384, 48)),
        AlgorithmId::PBKDF_SHA512 => Some((AlgorithmId::SHA512, 64)),
        AlgorithmId::PBKDF_RMD160 => Some((AlgorithmId::RMD160, 20)),
        AlgorithmId::PBKDF_KECCAK256 => Some((AlgorithmId::KECCAK_256, 32)),
        AlgorithmId::PBKDF_KECCAK512 => Some((AlgorithmId::KECCAK_512, 64)),
        _ => None,
    }
}
fn pbkdf2_direct_base(id: AlgorithmId) -> Option<(AlgorithmId, usize)> {
    match id {
        AlgorithmId::PBKDF2_DIRECT_MD5 => Some((AlgorithmId::MD5, 16)),
        AlgorithmId::PBKDF2_DIRECT_SHA1 => Some((AlgorithmId::SHA1, 20)),
        AlgorithmId::PBKDF2_DIRECT_SHA224 => Some((AlgorithmId::SHA224, 28)),
        AlgorithmId::PBKDF2_DIRECT_SHA256 => Some((AlgorithmId::SHA256, 32)),
        AlgorithmId::PBKDF2_DIRECT_SHA384 => Some((AlgorithmId::SHA384, 48)),
        AlgorithmId::PBKDF2_DIRECT_SHA512 => Some((AlgorithmId::SHA512, 64)),
        AlgorithmId::PBKDF2_DIRECT_RMD160 => Some((AlgorithmId::RMD160, 20)),
        AlgorithmId::PBKDF2_DIRECT_KECCAK256 => Some((AlgorithmId::KECCAK_256, 32)),
        AlgorithmId::PBKDF2_DIRECT_KECCAK512 => Some((AlgorithmId::KECCAK_512, 64)),
        _ => None,
    }
}
fn pbkdf2_base(id: AlgorithmId) -> Option<(AlgorithmId, usize, usize)> {
    match id {
        AlgorithmId::PBKDF2_MD5 => Some((AlgorithmId::MD5, 16, 64)),
        AlgorithmId::PBKDF2_SHA1 => Some((AlgorithmId::SHA1, 20, 64)),
        AlgorithmId::PBKDF2_SHA224 => Some((AlgorithmId::SHA224, 28, 64)),
        AlgorithmId::PBKDF2_SHA256 => Some((AlgorithmId::SHA256, 32, 64)),
        AlgorithmId::PBKDF2_SHA384 => Some((AlgorithmId::SHA384, 48, 128)),
        AlgorithmId::PBKDF2_SHA512 => Some((AlgorithmId::SHA512, 64, 128)),
        _ => None,
    }
}

// Re-export surface aliases (C names live in `hash_api.c`).
pub use crate::sp800185::{compute_prepared as sp800185_compute_prepared, prepare as sp800185_prepare};
