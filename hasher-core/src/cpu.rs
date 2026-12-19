//! Port of `include/hasher/cpu_features.h` + `src/runtime/cpu_features.c`.

/// `hasher_cpu_features` — all fields are `uint8_t` booleans, verbatim order.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
#[repr(C)]
pub struct CpuFeatures {
    pub sse2: u8,
    pub ssse3: u8,
    pub sse41: u8,
    pub sha: u8,
    pub sha512: u8,
    pub sm3: u8,
    pub avx: u8,
    pub avx2: u8,
    pub avx512f: u8,
    pub avx512bw: u8,
    pub avx512vl: u8,
    pub neon: u8,
    pub arm_sha1: u8,
    pub arm_sha2: u8,
    pub arm_sha3: u8,
    pub arm_sha512: u8,
    pub arm_sm3: u8,
}

fn read_xcr0() -> u64 {
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    {
        // C: `xgetbv(0)` — Rust exposes the same via core::arch.
        let lo = unsafe { core::arch::x86_64::_xgetbv(0) };
        lo as u64
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    {
        0
    }
}

/// `hasher_detect_cpu_features(hasher_cpu_features* f)`.
pub fn detect_cpu_features() -> CpuFeatures {
    let mut f = CpuFeatures::default();
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    {
        // GCC/Clang branch (`__get_cpuid`/`__get_cpuid_count`): leaf 0 max, leaf 1, leaf 7.
        let max_leaf = unsafe { core::arch::x86_64::__get_cpuid_max(0, core::ptr::null_mut()).0 };
        let mut a = 0u32;
        let mut b = 0u32;
        let mut c = 0u32;
        let mut d = 0u32;
        let mut xcr0 = 0u64;
        if unsafe { core::arch::x86_64::__get_cpuid(1, &mut a, &mut b, &mut c, &mut d) } != 0 {
            f.sse2 = ((d >> 26) & 1) as u8;
            f.ssse3 = ((c >> 9) & 1) as u8;
            f.sse41 = ((c >> 19) & 1) as u8;
            if ((c >> 27) & 1) != 0 && ((c >> 28) & 1) != 0 {
                xcr0 = read_xcr0();
            }
            f.avx = if (xcr0 & 0x6) == 0x6 { 1 } else { 0 };
        }
        if max_leaf >= 7 && unsafe { core::arch::x86_64::__get_cpuid_count(7, 0, &mut a, &mut b, &mut c, &mut d) } != 0 {
            f.sha = ((b >> 29) & 1) as u8;
            f.avx2 = if f.avx != 0 && ((b >> 5) & 1) != 0 { 1 } else { 0 };
            f.avx512f = if (xcr0 & 0xe6) == 0xe6 && ((b >> 16) & 1) != 0 { 1 } else { 0 };
            f.avx512bw = if f.avx512f != 0 && ((b >> 30) & 1) != 0 { 1 } else { 0 };
            f.avx512vl = if f.avx512f != 0 && ((b >> 31) & 1) != 0 { 1 } else { 0 };
            if unsafe { core::arch::x86_64::__get_cpuid_count(7, 1, &mut a, &mut b, &mut c, &mut d) } != 0 {
                f.sha512 = if f.avx2 != 0 && ((a >> 0) & 1) != 0 { 1 } else { 0 };
                f.sm3 = ((a >> 1) & 1) as u8;
            }
        }
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        // macOS branch: neon=1 + sysctlbyname("hw.optional.arm.FEAT_*").
        f.neon = 1;
        f.arm_sha1 = read_sysctl("hw.optional.arm.FEAT_SHA1\0");
        f.arm_sha2 = read_sysctl("hw.optional.arm.FEAT_SHA256\0");
        f.arm_sha3 = read_sysctl("hw.optional.arm.FEAT_SHA3\0");
        f.arm_sha512 = read_sysctl("hw.optional.arm.FEAT_SHA512\0");
        f.arm_sm3 = read_sysctl("hw.optional.arm.FEAT_SM3\0");
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        // Linux aarch64 branch: getauxval(AT_HWCAP) with asm/hwcap.h bit masks.
        const HWCAP_ASIMD: u64 = 1 << 1;
        const HWCAP_SHA1: u64 = 1 << 5;
        const HWCAP_SHA2: u64 = 1 << 6;
        const HWCAP_SHA3: u64 = 1 << 14;
        const HWCAP_SHA512: u64 = 1 << 13;
        const HWCAP_SM3: u64 = 1 << 15;
        const AT_HWCAP: u64 = 16;
        let hw = unsafe { libc::getauxval(AT_HWCAP as libc::c_ulong) } as u64;
        f.neon = if hw & HWCAP_ASIMD != 0 { 1 } else { 0 };
        f.arm_sha1 = if hw & HWCAP_SHA1 != 0 { 1 } else { 0 };
        f.arm_sha2 = if hw & HWCAP_SHA2 != 0 { 1 } else { 0 };
        f.arm_sha3 = if hw & HWCAP_SHA3 != 0 { 1 } else { 0 };
        f.arm_sha512 = if hw & HWCAP_SHA512 != 0 { 1 } else { 0 };
        f.arm_sm3 = if hw & HWCAP_SM3 != 0 { 1 } else { 0 };
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "x86",
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "aarch64"),
    )))]
    {
        // Windows-aarch64 fallback parity: neon=1, crypto base features.
        f.neon = 1;
    }
    f
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn read_sysctl(name: &str) -> u8 {
    // C: `int v=0; size_t n=sizeof(v); sysctlbyname(name,&v,&n,NULL,0)==0 && v!=0`
    let mut v: libc::c_int = 0;
    let mut n: libc::size_t = core::mem::size_of::<libc::c_int>();
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr() as *const libc::c_char,
            &mut v as *mut libc::c_int as *mut libc::c_void,
            &mut n,
            core::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 && v != 0 {
        1
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_is_safe() {
        let f = detect_cpu_features();
        // On this host (macOS arm64) neon is hard-set; on x86 the table fills.
        assert!(f.neon == 0 || f.neon == 1);
    }
}
