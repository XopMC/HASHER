//! CLI entry — 1:1 port of `HASHER/src/cli/main.cpp`.
//!
//! Every branch, message, table and exit code mirrors the C++ original; the core
//! layer (`hasher_core`) provides the C-equivalent dispatch surface.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use hasher_core::api::{Algorithm, AlgorithmId, Flags, ALGORITHM_COUNT, find_algorithm, output_size};
use hasher_core::dispatch::{
    compute, compute_batch4, hmac_compute_prepared, hmac_prepare, library_init, selected_backend,
    sp800185_compute_prepared, sp800185_prepare,
};
use hasher_core::params::{
    CRYPT_OK, ErrorCode, HmacPrepared, Params, Sp800185Prepared, error_string,
};

/// `static const char kHelp[] = R"HELP(...)HELP"` — verbatim.
const K_HELP: &str = r"[!] ================== HASHER FULL HELP ==================

[!] HASHER BY @XopMC

[!] [!] QUICK START [!]
[!] -h / -help                    Show this help and exit.
[!] -i FILE                       Input file, repeatable. STDIN when absent.
[!] -hex                          Fast permissive hexadecimal decoding.
[!] -iter LIST                    Iterations, example: 1,3-5.
[!]
[!] Default: SHA-256, iteration 1, auto threads, STDIN when -i is absent.
[!]
[!] [!] INPUT / OUTPUT [!] [!]
[!] UTF-8 by default; bytes are hashed unchanged. -hex never rejects a line.
[!] Odd -hex lines are padded with zero on the left: 123 -> 0123.
[!] First 1024 bytes per line are used; LF/CRLF is removed.
[!] Repeat -i for multiple files. Without -i, input comes from STDIN.
[!] Each lowercase hex digest is printed on its own line with \n.
[!] Order: input line -> selected algorithm -> requested iteration.
[!]
[!] [!] HASH ALGORITHMS [!] [!]
[!] -sha1                                            SHA-1, 20-byte digest.
[!] -sha224 -sha256                                  SHA-2, 28/32-byte digest.
[!] -sha384 -sha512                                  SHA-2, 48/64-byte digest.
[!] -sha512/224 -sha512/256                          SHA-512 truncated variants, 28/32 bytes.
[!] -sha3-224 -sha3-256 -sha3-384 -sha3-512          FIPS 202 SHA-3.
[!] -keccak-224 -keccak-256 -keccak-384 -keccak-512  Original Keccak.
[!] -shake128 -shake256                              FIPS 202 XOF; default 32/64 output bytes.
[!] -cshake128 -cshake256                            SP 800-185 customizable XOF; 32/64 bytes.
[!] -md2 -md4 -md5                                   Legacy 16-byte digests.
[!] -rmd-128 -rmd-160 -rmd-256 -rmd-320              RIPEMD, 16/20/32/40 bytes.
[!] -blake2b -blake2s                                BLAKE2, default 64/32 bytes.
[!] -blake3                                          BLAKE3 XOF, default 32 bytes.
[!] -xxh128                                          XXH3 128-bit, 16 bytes; optional seed.
[!] -sm3                                             SM3, 32-byte digest.
[!] -kmac128 -kmac256                                SP 800-185 KMAC; default 32/64 bytes.
[!] -kmacxof128 -kmacxof256                          SP 800-185 KMAC XOF; default 32/64 bytes.
[!] -tuplehash128 -tuplehash256                      One-element TupleHash; default 32/64 bytes.
[!] -tuplehashxof128 -tuplehashxof256                TupleHash XOF; default 32/64 bytes.
[!] -parallelhash128 -parallelhash256                ParallelHash; default 32/64 bytes.
[!] -parallelhashxof128 -parallelhashxof256          ParallelHash XOF; 32/64 bytes.
[!]
[!] -hmac-md5 -hmac-sha1 -hmac-sha224 -hmac-sha256 
[!] -hmac-sha384 -hmac-sha512                        HMAC with the selected digest; key optional.
[!]
[!] -pbkdf-md5 -pbkdf-sha1 -pbkdf-sha224
[!] -pbkdf-sha256 -pbkdf-sha384
[!] -pbkdf-sha512 -pbkdf-rmd160
[!] -pbkdf-keccak256 -pbkdf-keccak512                Direct PBKDF hash chain.
[!]
[!] -pbkdf2-md5 -pbkdf2-sha1 -pbkdf2-sha224
[!] -pbkdf2-sha256 -pbkdf2-sha384
[!] -pbkdf2-sha512 -pbkdf2-rmd160
[!] -pbkdf2-keccak256 -pbkdf2-keccak512              Direct PBKDF2 hash chain.
[!]
[!] -pbkdf2-hmac-md5 -pbkdf2-hmac-sha1
[!] -pbkdf2-hmac-sha224 -pbkdf2-hmac-sha256
[!] -pbkdf2-hmac-sha384 -pbkdf2-hmac-sha512          Standard PBKDF2-HMAC.
[!]
[!] -evpkdf-md5 -evpkdf-sha1 -evpkdf-sha224
[!] -evpkdf-sha256 -evpkdf-sha384
[!] -evpkdf-sha512 -evpkdf-rmd160
[!] -evpkdf-keccak256 -evpkdf-keccak512              OpenSSL/CryptoJS-compatible EvpKDF.
[!]
[!] [!] XOF / KEYED PARAMETERS [!] [!]
[!] -key TEXT / -key-hex HEX       HMAC/KMAC key (default: empty, 0 bytes).
[!] -func TEXT / -func-hex HEX     cSHAKE function name (default: empty).
[!] -custom TEXT / -custom-hex HEX Customization string (default: empty).
[!] -len BYTES                     XOF/BLAKE output size, max 1048576.
[!] -bsize BYTES                   ParallelHash block size, default 1024.
[!] -seed HEX                      XXH128 seed, default 0.
[!] -salt TEXT / -salt-hex HEX     KDF salt (default: empty).
[!] -kiter N                       KDF rounds; PBKDF2 default 10000, others 1.
[!]
[!] PBKDF is the direct hash chain (standard PBKDF1 for MD5/SHA1; extended for others).
[!] XOF 128 variants output 32 bytes by default; 256 variants output 64.
[!] Empty -func and -custom make cSHAKE equal to SHAKE.
[!]
[!] [!] ITERATIONS [!] [!]
[!] digest1=H(input); digestN=H(binary digestN-1).
[!] Only requested iterations are printed; the chain is calculated once.
[!] -iter repeats the whole selected algorithm; -kiter controls rounds inside a KDF.
[!]
[!] Examples:
[!] HASHER.exe -sha256 -sha512 -rmd256 -i file.txt
[!] type file.txt | HASHER.exe -sha256
[!] ./HASHER -shake128 -len 64 -iter 1,3-5
[!] ./HASHER -hmac-sha256 -key-hex 001122 -i file.txt
[!] ./HASHER -cshake128 -custom App -len 48 -i first -i second
[!] ./HASHER -parallelhash256 -bsize 256 -len 64 -i data.txt
[!] ./HASHER -pbkdf2-hmac-sha256 -salt saltsalt -kiter 10000 -len 32 -i passwords.txt
[!]
[!] Compatibility aliases: -keccak256, -rmd160, -rmd256, -rmd260, -turplehash*.
[!] Legacy aliases: -key-utf8, -function-name-utf8/-function-name-hex,
[!] -custom-utf8, -out-len, -block-size and -seed-hex remain supported.
[!] Repeating an algorithm does not repeat output; its first position is kept.
[!] Explicit algorithm options disable the implicit default SHA-256.
[!]
[!] Limitations:
[!] Lines are limited to 1024 input bytes; the remaining bytes are discarded.
[!] -len and -bsize accept 1..1048576 bytes; -t accepts 0..8.
[!] Output has no names or separators: exactly one hexadecimal digest per line.
[!]
[!] Errors:
[!] Exit codes: 0 success/help, 1 CLI/input, 2 I/O, 3 internal/runtime.
[!] I/O failures are reported; malformed -hex lines never stop the stream.
[!]
[!] [!] OPTIONAL [!] [!]
[!] -t N                          CPU threads: 0=auto (default), 1-8 explicit.
[!] =================================================================
";

/// `write_text(FILE* f, const std::string& s)` (stderr-only usage in main.cpp).
fn write_text(s: &str) {
    if !s.is_empty() {
        let mut e = std::io::stderr().lock();
        let _ = e.write_all(s.as_bytes());
    }
}

/// `static int fail(const std::string& s, int code = 1)`
fn fail(s: &str) -> i32 {
    fail_code(s, 1)
}
fn fail_code(s: &str, code: i32) -> i32 {
    write_text(&format!("[!] {s} [!]\n"));
    code
}

/// `struct Config` — the C struct stores `hasher_params` with key/salt/function
/// vectors normalised into pointers; Rust keeps the vectors and builds `Params`
/// per computation (`Config::params`).
#[derive(Clone)]
struct Config {
    algorithms: Vec<&'static Algorithm>,
    files: Vec<OsString>,
    iterations: Vec<u64>,
    key: Vec<u8>,
    function_name: Vec<u8>,
    custom: Vec<u8>,
    salt: Vec<u8>,
    // `hasher_params` fields
    output_size_: usize,
    parallel_block_size_: usize,
    seed: u64,
    kdf_iterations: u64,
    /// C stores `hasher_hmac_prepared hmac[COUNT]` / `sp800185[COUNT]` + ready
    /// flags inline in `Config`; grouping them lets `parse_args` mutate them
    /// while the key/salt slices borrowed by `Params` stay alive (disjoint fields).
    prep: Prepared,
    hex: bool,
    key_set: bool,
    salt_set: bool,
    out_len_set: bool,
    threads_set: bool,
    threads: u32,
}

/// `hasher_hmac_prepared hmac[HASHER_ALGORITHM_COUNT]{}; bool hmac_ready[..]{};
/// hasher_sp800185_prepared sp800185[..]{}; bool sp800185_ready[..]{};`
#[derive(Clone)]
struct Prepared {
    hmac: Vec<HmacPrepared>,
    hmac_ready: Vec<bool>,
    sp800185: Vec<Sp800185Prepared>,
    sp800185_ready: Vec<bool>,
}

impl Default for Prepared {
    fn default() -> Self {
        Prepared {
            hmac: vec![HmacPrepared::default(); ALGORITHM_COUNT],
            hmac_ready: vec![false; ALGORITHM_COUNT],
            sp800185: vec![Sp800185Prepared::default(); ALGORITHM_COUNT],
            sp800185_ready: vec![false; ALGORITHM_COUNT],
        }
    }
}

impl Default for Config {
    /// C: `iterations{1}`; `params{}`/arrays zero-initialised.
    fn default() -> Self {
        Config {
            algorithms: Vec::new(),
            files: Vec::new(),
            iterations: vec![1],
            key: Vec::new(),
            function_name: Vec::new(),
            custom: Vec::new(),
            salt: Vec::new(),
            output_size_: 0,
            parallel_block_size_: 0,
            seed: 0,
            kdf_iterations: 0,
            prep: Prepared::default(),
            hex: false,
            key_set: false,
            salt_set: false,
            out_len_set: false,
            threads_set: false,
            threads: 0,
        }
    }
}

impl Config {
    /// The C `c.params` object: vectors normalised into slices exactly as the C
    /// normalisation assigns `key = empty ? &empty : data()`, `key_size = size()`.
    fn params(&self) -> Params<'_> {
        Params {
            key: Some(&self.key),
            function_name: Some(&self.function_name),
            customization: Some(&self.custom),
            output_size: self.output_size_,
            parallel_block_size: self.parallel_block_size_,
            seed: self.seed,
            salt: Some(&self.salt),
            kdf_iterations: self.kdf_iterations,
        }
    }
}

/// `static uint16_t kHexPairs[256]` and the strict table behind `decode_hex`.
/// C fills these in `init_hex_decode()`; Rust evaluates the same constants at
/// compile time, so the init call is a no-op.
const fn build_hex_pairs() -> [u16; 256] {
    let h: &[u8; 16] = b"0123456789abcdef";
    let mut t = [0u16; 256];
    let mut i = 0usize;
    while i < 256 {
        // `kHexPairs[i] = (uint16_t)h[i >> 4] | ((uint16_t)h[i & 15] << 8)` (LE).
        t[i] = (h[i >> 4] as u16) | ((h[i & 15] as u16) << 8);
        i += 1;
    }
    t
}
static K_HEX_PAIRS: [u16; 256] = build_hex_pairs();

/// `kHexDecode[256]`: `memset 0xff`, `'0'..'9' -> 0..9`, `'a'..'f'/'A'..'F' -> 10..15`.
fn hex_decode(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => 0xff,
    }
}

/// `static bool decode_hex(const uint8_t* in, size_t n, std::vector<uint8_t>& out)`
fn decode_hex(in_: &[u8], out: &mut Vec<u8>) -> bool {
    if in_.len() & 1 == 1 {
        return false;
    }
    out.clear();
    out.resize(in_.len() / 2, 0);
    let mut i = 0usize;
    while i < in_.len() {
        let a = hex_decode(in_[i]);
        let b = hex_decode(in_[i + 1]);
        if a | b == 0xff {
            return false;
        }
        out[i / 2] = (a << 4) | b;
        i += 2;
    }
    true
}

/// `static bool parse_u64(const char* s, int base, uint64_t& v)` over
/// `strtoull` semantics (whitespace skip, optional sign, base digits, ERANGE).
fn parse_u64(s: &[u8], base: u32) -> Option<u64> {
    if s.is_empty() || s[0] == b'-' {
        return None;
    }
    let (v, e, overflow) = strtoull(s, 0, base);
    if overflow || e < s.len() {
        return None;
    }
    Some(v)
}

/// `std::strtoull` port. Returns (value, end-index, errno/ERANGE flag). With no
/// digits, C sets `endptr = nptr` (the passed pointer) — modelled as `end = start`.
fn strtoull(s: &[u8], start: usize, base: u32) -> (u64, usize, bool) {
    let mut p = start;
    while p < s.len() && s[p].is_ascii_whitespace() {
        p += 1;
    }
    let mut neg = false;
    if p < s.len() && (s[p] == b'+' || s[p] == b'-') {
        neg = s[p] == b'-';
        p += 1;
    }
    let mut v: u64 = 0;
    let mut any = false;
    while p < s.len() {
        match (s[p] as char).to_digit(base) {
            Some(d) => {
                let r = v.checked_mul(base as u64).and_then(|x| x.checked_add(d as u64));
                match r {
                    Some(x) => v = x,
                    None => return (u64::MAX, s.len(), true),
                }
                any = true;
                p += 1;
            }
            None => break,
        }
    }
    if !any {
        return (0, start, false);
    }
    (if neg { 0u64.wrapping_sub(v) } else { v }, p, false)
}

/// `static bool parse_iterations(const char* s, std::vector<uint64_t>& out)`
/// — `1,3-5` lists, sort + unique.
fn parse_iterations(s: &[u8], out: &mut Vec<u64>) -> bool {
    out.clear();
    let mut p: usize = 0;
    loop {
        if p >= s.len() {
            break;
        }
        let (a, mut e, overflow) = strtoull(s, p, 10);
        if overflow || e == p || a == 0 {
            return false;
        }
        let mut b = a;
        if e < s.len() && s[e] == b'-' {
            p = e + 1;
            let (b2, e2, overflow2) = strtoull(s, p, 10);
            if overflow2 || e2 == p {
                return false;
            }
            b = b2;
            e = e2;
            if b < a {
                return false;
            }
        }
        let mut x = a;
        loop {
            out.push(x);
            if x == b {
                break;
            }
            if x == u64::MAX {
                return false;
            }
            x += 1;
        }
        if e >= s.len() {
            break;
        }
        if s[e] != b',' {
            return false;
        }
        p = e + 1;
        if p >= s.len() {
            return false;
        }
    }
    out.sort_unstable();
    out.dedup();
    !out.is_empty()
}

/// `static bool add_algorithm(Config& c, const hasher_algorithm* a)`
fn add_algorithm(c: &mut Config, h: &'static Algorithm) -> bool {
    if c.algorithms.iter().any(|x| x.id == h.id) {
        return true;
    }
    c.algorithms.push(h);
    true
}

/// `static int parse_args(int argc, char** argv, Config& c)` — exact branch order.
fn parse_args(argv: &[OsString], c: &mut Config) -> i32 {
    let argc = argv.len();
    let mut i = 1usize;
    while i < argc {
        let a_os = &argv[i];
        let a_cow = a_os.to_string_lossy();
        let a: &str = &a_cow;
        if a == "-h" || a == "-help" {
            let mut out = std::io::stdout().lock();
            let _ = out.write_all(K_HELP.as_bytes());
            return 10;
        }
        if a == "-i" {
            i += 1;
            if i >= argc {
                return fail("Missing file after -i");
            }
            c.files.push(argv[i].clone());
            i += 1;
            continue;
        }
        if a == "-hex" {
            c.hex = true;
            // C: flag consumes only its own token (`continue` → loop `++i`).
            i += 1;
            continue;
        }
        if a == "-iter" {
            i += 1;
            // C: `if(++i>=argc||!parse_iterations(argv[i],c.iterations))`.
            let ok = i < argc && parse_iterations(arg_bytes(&argv[i]).as_slice(), &mut c.iterations);
            if !ok {
                return fail("Invalid -iter list");
            }
            i += 1;
            continue;
        }
        if a == "-t" || a == "-threads" {
            i += 1;
            let v = if i >= argc {
                None
            } else {
                parse_u64(arg_bytes(&argv[i]).as_slice(), 10)
            };
            match v {
                Some(v) if v <= 8 => {
                    c.threads = v as u32;
                    c.threads_set = true;
                }
                _ => return fail("-t must be 0..8"),
            }
            i += 1;
            continue;
        }
        // `bytes_arg`: consumes argv[i], utf8-assigns or hex-decodes.
        {
            let hex_opt = a.contains("-hex");
            let is_key = a == "-key" || a == "-key-utf8" || a == "-key-hex";
            let is_func = a == "-func"
                || a == "-func-hex"
                || a == "-function-name-utf8"
                || a == "-function-name-hex";
            let is_custom = a == "-custom" || a == "-custom-utf8" || a == "-custom-hex";
            let is_salt = a == "-salt" || a == "-salt-hex";
            if is_key {
                if c.key_set {
                    return fail("Specify exactly one key option");
                }
                i += 1;
                if i >= argc || !bytes_arg(argv, i, hex_opt, &mut c.key) {
                    return fail("Invalid key");
                }
                c.key_set = true;
                i += 1;
            continue;
            }
            if is_func {
                i += 1;
                let mut tmp = Vec::new();
                if i >= argc || !bytes_arg(argv, i, hex_opt, &mut tmp) {
                    return fail("Invalid function name");
                }
                c.function_name = tmp;
                i += 1;
            continue;
            }
            if is_custom {
                i += 1;
                let mut tmp = Vec::new();
                if i >= argc || !bytes_arg(argv, i, hex_opt, &mut tmp) {
                    return fail("Invalid customization");
                }
                c.custom = tmp;
                i += 1;
            continue;
            }
            if is_salt {
                if c.salt_set {
                    return fail("Specify one salt option");
                }
                i += 1;
                if i >= argc || !bytes_arg(argv, i, hex_opt, &mut c.salt) {
                    return fail("Invalid salt");
                }
                c.salt_set = true;
                i += 1;
            continue;
            }
        }
        if a == "-kiter" {
            i += 1;
            let v = if i >= argc {
                None
            } else {
                parse_u64(arg_bytes(&argv[i]).as_slice(), 10)
            };
            match v {
                Some(v) if v != 0 => c.kdf_iterations = v,
                _ => return fail("-kiter must be positive"),
            }
            i += 1;
            continue;
        }
        if a == "-len" || a == "-out-len" {
            i += 1;
            let v = if i >= argc {
                None
            } else {
                parse_u64(arg_bytes(&argv[i]).as_slice(), 10)
            };
            match v {
                Some(v) if (1..=1048576).contains(&v) => {
                    c.output_size_ = v as usize;
                    c.out_len_set = true;
                }
                _ => return fail("-len must be 1..1048576"),
            }
            i += 1;
            continue;
        }
        if a == "-bsize" || a == "-block-size" {
            i += 1;
            let v = if i >= argc {
                None
            } else {
                parse_u64(arg_bytes(&argv[i]).as_slice(), 10)
            };
            match v {
                Some(v) if (1..=1048576).contains(&v) => c.parallel_block_size_ = v as usize,
                _ => return fail("-bsize must be 1..1048576"),
            }
            i += 1;
            continue;
        }
        if a == "-seed" || a == "-seed-hex" {
            i += 1;
            let v = if i >= argc {
                None
            } else {
                parse_u64(arg_bytes(&argv[i]).as_slice(), 16)
            };
            match v {
                Some(v) => c.seed = v,
                None => return fail("Invalid -seed"),
            }
            i += 1;
            continue;
        }
        if a.starts_with("-snake") || a.starts_with("-csnake") {
            return fail("Unknown option; use -shake128/-shake256 or -cshake128/-cshake256");
        }
        if let Some(h) = find_algorithm(a) {
            add_algorithm(c, h);
            i += 1;
            continue;
        }
        return fail(&format!("Unknown option: {a}"));
    }
    if c.algorithms.is_empty() {
        add_algorithm(c, find_algorithm("sha256").unwrap());
    }
    // `if (!c.params.parallel_block_size) c.params.parallel_block_size = 1024;`
    if c.parallel_block_size_ == 0 {
        c.parallel_block_size_ = 1024;
    }
    {
        let has_kdf = c
            .algorithms
            .iter()
            .any(|h| h.flags.0 & Flags::KDF != 0);
        if !has_kdf && (c.salt_set || c.kdf_iterations != 0) {
            return fail("-salt and -kiter require a KDF algorithm");
        }
    }
    let algs = c.algorithms.clone();
    // C: `c.params.key = ...` pointer normalisation — build the `hasher_params`
    // bag from the vector fields (disjoint from `c.prep`, mutated below).
    let params = Params {
        key: Some(&c.key),
        function_name: Some(&c.function_name),
        customization: Some(&c.custom),
        output_size: c.output_size_,
        parallel_block_size: c.parallel_block_size_,
        seed: c.seed,
        salt: Some(&c.salt),
        kdf_iterations: c.kdf_iterations,
    };
    for h in algs.iter() {
        if c.out_len_set && h.flags.0 & Flags::FIXED_OUTPUT != 0 {
            return fail_code(&format!("-out-len is not valid for -{}", h.name), 1);
        }
        if h.id >= AlgorithmId::PBKDF_MD5
            && h.id <= AlgorithmId::PBKDF_KECCAK512
            && output_size(h, &params) > h.default_output_size
        {
            return fail_code(&format!("-len exceeds digest size for -{}", h.name), 1);
        }
        if h.id >= AlgorithmId::HMAC_MD5 && h.id <= AlgorithmId::HMAC_SHA512 {
            let idx = h.id as usize;
            if hmac_prepare(h, &params, &mut c.prep.hmac[idx]) != CRYPT_OK {
                return fail_code(&format!("Cannot prepare -{}", h.name), 3);
            }
            c.prep.hmac_ready[idx] = true;
        }
        if (h.id >= AlgorithmId::CSHAKE128 && h.id <= AlgorithmId::CSHAKE256)
            || (h.id >= AlgorithmId::KMAC128 && h.id <= AlgorithmId::PARALLELHASHXOF256)
        {
            let idx = h.id as usize;
            if sp800185_prepare(h, &params, &mut c.prep.sp800185[idx]) != CRYPT_OK {
                return fail_code(&format!("Cannot prepare -{}", h.name), 3);
            }
            c.prep.sp800185_ready[idx] = true;
        }
    }
    0
}

/// `bytes_arg` lambda body: `++i` then assign/hex-decode `argv[i]`.
fn bytes_arg(argv: &[OsString], i: usize, hex: bool, dst: &mut Vec<u8>) -> bool {
    let p = arg_bytes(&argv[i]);
    if hex {
        decode_hex(&p, dst)
    } else {
        dst.clear();
        dst.extend_from_slice(&p);
        true
    }
}

/// Unix argv bytes verbatim; lossy UTF-8 elsewhere (C `char*` semantics).
fn arg_bytes(s: &OsStr) -> Vec<u8> {
    #[cfg(unix)]
    {
        std::os::unix::ffi::OsStrExt::as_bytes(s).to_vec()
    }
    #[cfg(not(unix))]
    {
        s.to_string_lossy().into_owned().into_bytes()
    }
}

/// `class Reader` — 1 MiB buffered line reader; up to 1024 bytes/line,
/// discarded-tail flag suppresses the trailing CR strip, ferror → ioerr.
struct Reader {
    f: Box<dyn Read + Send>,
    b: Vec<u8>,
    p: usize,
    n: usize,
    eof: bool,
}

impl Reader {
    fn new(f: Box<dyn Read + Send>) -> Self {
        Reader { f, b: vec![0u8; 1 << 20], p: 0, n: 0, eof: false }
    }
    fn line(&mut self, rec: &mut Record, len: &mut usize, ioerr: &mut bool) -> bool {
        let out: &mut [u8; 1024] = &mut rec.data;
        *len = 0;
        let mut any = false;
        let mut discarded = false;
        *ioerr = false;
        loop {
            if self.p == self.n {
                match self.f.read(&mut self.b) {
                    Ok(0) => {
                        self.eof = true;
                        *ioerr = false;
                        return any;
                    }
                    Ok(nread) => {
                        self.n = nread;
                        self.p = 0;
                    }
                    Err(_) => {
                        self.n = 0;
                        self.p = 0;
                        self.eof = true;
                        *ioerr = true;
                        return any;
                    }
                }
            }
            let nl = self.b[self.p..self.n].iter().position(|&c| c == b'\n');
            let end = match nl {
                Some(off) => self.p + off,
                None => self.n,
            };
            let available = end - self.p;
            any = any || available != 0;
            let room = 1024 - *len;
            let take = room.min(available);
            if take != 0 {
                out[*len..*len + take].copy_from_slice(&self.b[self.p..self.p + take]);
                *len += take;
            }
            if take < available {
                discarded = true;
            }
            self.p = end;
            if nl.is_some() {
                self.p += 1;
                if !discarded && *len != 0 && out[*len - 1] == b'\r' {
                    *len -= 1;
                }
                return true;
            }
        }
    }
}

/// `struct Record`
#[derive(Clone)]
struct Record {
    data: [u8; 1024],
    len: usize,
    output: String,
    error: String,
}

impl Default for Record {
    fn default() -> Self {
        Record { data: [0u8; 1024], len: 0, output: String::new(), error: String::new() }
    }
}

/// `static void append_digest(std::string& result, const uint8_t* digest, size_t size)`
/// — lowercase hex + '\n'. NEON aarch64 vzip pair path + 16-bit table fallback.
fn append_digest(result: &mut String, digest: *const u8, size: usize) {
    // C++ `resize(old + size*2 + 1)` pads with '\0' characters, then overwrites.
    let old = result.len();
    result.extend(std::iter::repeat('\0').take(size * 2 + 1));
    let destination: *mut u8 = unsafe { result.as_mut_ptr().add(old) };
    let mut j = 0usize;
    #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
    unsafe {
        use std::arch::aarch64::*;
        let nine = vdupq_n_u8(9);
        let zero = vdupq_n_u8(b'0');
        let alpha = vdupq_n_u8(39);
        let low_mask = vdupq_n_u8(15);
        while j + 16 <= size {
            let bytes = vld1q_u8(digest.add(j));
            let mut hi = vshrq_n_u8(bytes, 4);
            let mut lo = vandq_u8(bytes, low_mask);
            hi = vaddq_u8(vaddq_u8(hi, zero), vandq_u8(vcgtq_u8(hi, nine), alpha));
            lo = vaddq_u8(vaddq_u8(lo, zero), vandq_u8(vcgtq_u8(lo, nine), alpha));
            vst1q_u8(
                destination.add(j * 2).cast::<u8>(),
                vzip1q_u8(hi, lo),
            );
            vst1q_u8(
                destination.add(j * 2 + 16).cast::<u8>(),
                vzip2q_u8(hi, lo),
            );
            j += 16;
        }
    }
    while j < size {
        let pair = K_HEX_PAIRS[unsafe { *digest.add(j) } as usize];
        unsafe {
            core::ptr::copy_nonoverlapping(
                pair.to_le_bytes().as_ptr(),
                destination.add(j * 2),
                2,
            );
        }
        j += 1;
    }
    unsafe { *destination.add(size * 2) = b'\n' };
}

/// `static void decode_hex_line(const uint8_t* input, size_t size, uint8_t* output)`
/// — permissive nibble map `(c&15)+(c>>6)*9`, odd length pads one nibble left.
fn decode_hex_line(input: &[u8; 1024], size: usize, output: &mut [u8; 512]) {
    let mut i = 0usize;
    let mut o = 0usize;
    if size & 1 == 1 {
        output[o] = (input[0] & 15u8) + (input[0] >> 6) * 9u8;
        o += 1;
        i = 1;
    }
    #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
    unsafe {
        use std::arch::aarch64::*;
        let low_mask = vdupq_n_u8(0x0f);
        let nine = vdupq_n_u8(9);
        while i + 32 <= size {
            let c0 = vld1q_u8(input.as_ptr().add(i));
            let c1 = vld1q_u8(input.as_ptr().add(i + 16));
            let n0 = vaddq_u8(
                vandq_u8(c0, low_mask),
                vmulq_u8(vshrq_n_u8(c0, 6), nine),
            );
            let n1 = vaddq_u8(
                vandq_u8(c1, low_mask),
                vmulq_u8(vshrq_n_u8(c1, 6), nine),
            );
            let hi = vuzp1q_u8(n0, n1);
            let lo = vuzp2q_u8(n0, n1);
            vst1q_u8(output.as_mut_ptr().add(o), vorrq_u8(vshlq_n_u8(hi, 4), lo));
            o += 16;
            i += 32;
        }
    }
    while i < size {
        let a = (input[i] & 15u8) + (input[i] >> 6) * 9u8;
        // C tail reads input[i + 1] unconditionally (uninit slot beyond `size`).
        let b = input.get(i + 1).copied().unwrap_or(0);
        let b = (b & 15u8) + (b >> 6) * 9u8;
        output[o] = (a << 4) | b;
        o += 1;
        i += 2;
    }
}

/// `static bool compute_batch4_lines(const Config& c, Record* records)`
fn compute_batch4_lines(c: &Config, records: *mut Record) -> bool {
    if c.hex || c.algorithms.len() != 1 || c.iterations.len() != 1 || c.iterations[0] != 1 {
        return false;
    }
    let a = c.algorithms[0];
    let params = c.params();
    let outn = output_size(a, &params);
    if outn > 200 {
        return false;
    }
    let mut digest: [[u8; 200]; 4] = [[0u8; 200]; 4];
    let mut input: [*const u8; 4] = [core::ptr::null(); 4];
    let mut sizes: [usize; 4] = [0; 4];
    for k in 0..4 {
        let r = unsafe { &*records.add(k) };
        input[k] = r.data.as_ptr();
        sizes[k] = r.len;
    }
    let mut outputs: [*mut u8; 4] = [
        digest[0].as_mut_ptr(),
        digest[1].as_mut_ptr(),
        digest[2].as_mut_ptr(),
        digest[3].as_mut_ptr(),
    ];
    if compute_batch4(
        a,
        Some(&params),
        input.as_ptr(),
        sizes.as_ptr(),
        outputs.as_mut_ptr(),
        outn,
    ) != CRYPT_OK
    {
        return false;
    }
    for k in 0..4 {
        let r = unsafe { &mut *records.add(k) };
        append_digest(&mut r.output, digest[k].as_ptr(), outn);
    }
    true
}

/// `static size_t batch4_rate(const Config& c)`
fn batch4_rate(c: &Config) -> usize {
    if c.hex || c.algorithms.len() != 1 || c.iterations.len() != 1 || c.iterations[0] != 1 {
        return 0;
    }
    let a = c.algorithms[0];
    if !selected_backend(a.id).contains("+x4") {
        return 0;
    }
    let params = c.params();
    match a.id {
        AlgorithmId::SHA3_224 | AlgorithmId::KECCAK_224 => 144,
        AlgorithmId::SHA3_256 | AlgorithmId::KECCAK_256 => 136,
        AlgorithmId::SHA3_384 | AlgorithmId::KECCAK_384 => 104,
        AlgorithmId::SHA3_512 | AlgorithmId::KECCAK_512 => 72,
        AlgorithmId::SHAKE128 => {
            if params.output_size <= 168 {
                168
            } else {
                0
            }
        }
        AlgorithmId::SHAKE256 => {
            if params.output_size <= 136 {
                136
            } else {
                0
            }
        }
        AlgorithmId::CSHAKE128 => {
            if params.function_name_bytes().is_empty()
                && params.customization_bytes().is_empty()
                && params.output_size <= 168
            {
                168
            } else {
                0
            }
        }
        AlgorithmId::CSHAKE256 => {
            if params.function_name_bytes().is_empty()
                && params.customization_bytes().is_empty()
                && params.output_size <= 136
            {
                136
            } else {
                0
            }
        }
        _ => 0,
    }
}

/// `static bool compute_line(const Config& c, const uint8_t* data, size_t size,
///                          std::string& result, std::string& error)`
fn compute_line(c: &Config, r: &mut Record) {
    let mut decoded: [u8; 512] = [0u8; 512];
    let (data, size): (*const u8, usize) = if c.hex {
        decode_hex_line(&r.data, r.len, &mut decoded);
        (decoded.as_ptr(), (r.len + 1) / 2)
    } else {
        (r.data.as_ptr(), r.len)
    };
    let params = c.params();
    let max_it = *c.iterations.last().unwrap();
    for a in c.algorithms.iter() {
        let outn = output_size(a, &params);
        // C: stack [u8;128] arrays, heap vectors when outn > 128.
        let mut prev_local: [u8; 128] = [0u8; 128];
        let mut next_local: [u8; 128] = [0u8; 128];
        let mut prev_heap: Vec<u8> = Vec::new();
        let mut next_heap: Vec<u8> = Vec::new();
        let mut prev: *mut u8;
        let mut next: *mut u8;
        if outn > 128 {
            prev_heap.resize(outn, 0);
            next_heap.resize(outn, 0);
            prev = prev_heap.as_mut_ptr();
            next = next_heap.as_mut_ptr();
        } else {
            prev = prev_local.as_mut_ptr();
            next = next_local.as_mut_ptr();
        }
        let mut checkpoint = 0usize;
        let mut it: u64 = 1;
        while it <= max_it {
            let (in_, inlen): (*const u8, usize) =
                if it == 1 { (data, size) } else { (prev, outn) };
            let e: ErrorCode = if c.prep.hmac_ready[a.id as usize] {
                hmac_compute_prepared(&c.prep.hmac[a.id as usize], in_, inlen, next, outn)
            } else if c.prep.sp800185_ready[a.id as usize] {
                sp800185_compute_prepared(&c.prep.sp800185[a.id as usize], in_, inlen, next, outn)
            } else {
                compute(a, Some(&params), in_, inlen, next, outn)
            };
            if e != CRYPT_OK {
                r.error = format!("{}: {}", a.name, error_string(e));
                return;
            }
            std::mem::swap(&mut prev, &mut next);
            if checkpoint < c.iterations.len() && c.iterations[checkpoint] == it {
                append_digest(&mut r.output, prev, outn);
                checkpoint += 1;
            }
            it += 1;
        }
    }
}

/// `class Pool` — mutex/condvar generation handshake, chunk of 16, atomic cursor.
struct Inner {
    batch: *mut Record,
    batch_count: usize,
    generation: usize,
    finished: usize,
    stop: bool,
}
unsafe impl Send for Inner {}

struct Shared {
    m: Mutex<Inner>,
    start: Condvar,
    done: Condvar,
    next: AtomicUsize,
    nworkers: usize,
}

struct Pool {
    shared: Arc<Shared>,
    w: Vec<std::thread::JoinHandle<()>>,
}

impl Pool {
    fn new(c: &Arc<Config>, n: usize) -> Pool {
        let shared = Arc::new(Shared {
            m: Mutex::new(Inner {
                batch: core::ptr::null_mut(),
                batch_count: 0,
                generation: 0,
                finished: 0,
                stop: false,
            }),
            start: Condvar::new(),
            done: Condvar::new(),
            next: AtomicUsize::new(0),
            nworkers: n,
        });
        let mut w = Vec::new();
        for _ in 0..n {
            let sh = shared.clone();
            let cc = c.clone();
            w.push(std::thread::spawn(move || worker(sh, cc)));
        }
        Pool { shared, w }
    }
    fn size(&self) -> usize {
        self.w.len()
    }
    fn start(&self, b: &mut Vec<Record>, count: usize) {
        {
            let mut g = self.shared.m.lock().unwrap();
            g.batch = b.as_mut_ptr();
            g.batch_count = count;
            self.shared.next.store(0, Ordering::Relaxed);
            g.finished = 0;
            g.generation += 1;
        }
        self.shared.start.notify_all();
    }
    fn wait_done(&self) {
        let mut g = self.shared.m.lock().unwrap();
        while g.finished != self.shared.nworkers {
            g = self.shared.done.wait(g).unwrap();
        }
        g.batch = core::ptr::null_mut();
        g.batch_count = 0;
    }
    fn run(&self, b: &mut Vec<Record>, count: usize) {
        self.start(b, count);
        self.wait_done();
    }
}

impl Drop for Pool {
    /// `~Pool() { lock; stop_ = true; ++generation_; notify_all; join all }`
    fn drop(&mut self) {
        {
            let mut g = self.shared.m.lock().unwrap();
            g.stop = true;
            g.generation += 1;
        }
        self.shared.start.notify_all();
        for t in self.w.drain(..) {
            let _ = t.join();
        }
    }
}

fn worker(shared: Arc<Shared>, c: Arc<Config>) {
    let mut seen: usize = 0;
    loop {
        {
            let mut g = shared.m.lock().unwrap();
            while !g.stop && g.generation == seen {
                g = shared.start.wait(g).unwrap();
            }
            if g.stop {
                return;
            }
            seen = g.generation;
        }
        loop {
            let first = shared.next.fetch_add(16, Ordering::Relaxed);
            let batch: *mut Record;
            let end: usize;
            {
                let g = shared.m.lock().unwrap();
                if g.batch.is_null() || first >= g.batch_count {
                    break;
                }
                end = (first + 16).min(g.batch_count);
                batch = g.batch;
            }
            let mut i = first;
            loop {
                if i + 4 > end {
                    break;
                }
                if !compute_batch4_lines(&c, unsafe { batch.add(i) }) {
                    break;
                }
                i += 4;
            }
            while i < end {
                compute_line(&c, unsafe { &mut *batch.add(i) });
                i += 1;
            }
        }
        {
            let mut g = shared.m.lock().unwrap();
            g.finished += 1;
            if g.finished == shared.nworkers {
                shared.done.notify_one();
            }
        }
    }
}

/// `class Writer` — 1 MiB stdout buffer; short write (broken pipe) latches `bad_`.
struct Writer {
    b: Vec<u8>,
    n: usize,
    bad_: bool,
}

impl Writer {
    fn new() -> Self {
        Writer { b: vec![0u8; 1 << 20], n: 0, bad_: false }
    }
    fn flush(&mut self) {
        if self.n != 0 && !self.bad_ {
            let mut out = std::io::stdout().lock();
            self.bad_ = out.write_all(&self.b[..self.n]).is_err();
            self.n = 0;
        }
    }
    fn put(&mut self, s: &str) {
        if self.bad_ {
            return;
        }
        let bytes = s.as_bytes();
        let mut p = 0usize;
        while p < bytes.len() {
            let mut room = self.b.len() - self.n;
            if room == 0 {
                self.flush();
                if self.bad_ {
                    return;
                }
                room = self.b.len();
            }
            let x = room.min(bytes.len() - p);
            self.b[self.n..self.n + x].copy_from_slice(&bytes[p..p + x]);
            self.n += x;
            p += x;
        }
    }
    fn bad(&self) -> bool {
        self.bad_
    }
}

/// `static int process_stream(FILE* f, const std::string& name, const Config& c,
///                            Pool*& pool, unsigned threads, Writer& writer,
///                            uint64_t& line_no)`
fn process_stream(
    f: Box<dyn Read + Send>,
    name: &str,
    c: &Arc<Config>,
    pool: &mut Option<Pool>,
    mut threads: u32,
    writer: &mut Writer,
    line_no: &mut u64,
) -> i32 {
    // capacity formula (verbatim, usize::MAX sentinel for per_line overflow)
    let mut per_line: usize = 0;
    for a in c.algorithms.iter() {
        let n = output_size(a, &c.params());
        if n > (usize::MAX - 1) / 2 {
            per_line = usize::MAX;
            break;
        }
        let unit = n * 2 + 1;
        if c.iterations.len() > usize::MAX / unit {
            per_line = usize::MAX;
            break;
        }
        let total = unit * c.iterations.len();
        if per_line > usize::MAX - total {
            per_line = usize::MAX;
            break;
        }
        per_line += total;
    }
    let mut capacity =
        if per_line != 0 && per_line != usize::MAX { (64usize << 20) / per_line } else { 4096 };
    if capacity < 1 {
        capacity = 1;
    }
    if capacity > 4096 {
        capacity = 4096;
    }
    let mut b: [Vec<Record>; 2] = [Vec::new(), Vec::new()];
    for v in b.iter_mut() {
        v.resize(capacity, Record::default());
    }
    if per_line != usize::MAX {
        for batch in b.iter_mut() {
            for record in batch.iter_mut() {
                record.output.reserve(per_line);
            }
        }
    }
    let mut r = Reader::new(f);
    let mut read_batch = |batch: &mut Vec<Record>,
                          used: &mut usize,
                          io: &mut bool,
                          first: &mut u64| {
        *used = 0;
        *io = false;
        *first = *line_no + 1;
        while *used < batch.len() {
            batch[*used].output.clear();
            batch[*used].error.clear();
            let mut local_len = 0usize;
            let mut local_io = false;
            if !r.line(&mut batch[*used], &mut local_len, &mut local_io) {
                *io = local_io;
                break;
            }
            batch[*used].len = local_len;
            *io = local_io;
            *used += 1;
            *line_no += 1;
        }
    };
    let mut write_batch = |batch: &mut Vec<Record>, used: usize, first: u64| -> i32 {
        for i in 0..used {
            if !batch[i].error.is_empty() {
                return fail(&format!("{}:{}: {}", name, first + i as u64, batch[i].error));
            }
            writer.put(&batch[i].output);
            if writer.bad() {
                return fail_code("Output write error", 2);
            }
        }
        0
    };
    let mut used = 0usize;
    let mut io = false;
    let mut first: u64 = 0;
    read_batch(&mut b[0], &mut used, &mut io, &mut first);
    if used == 0 {
        return if io { fail_code(&format!("Read error: {name}"), 2) } else { 0 };
    }
    if !c.threads_set && threads > 4 {
        let rate = batch4_rate(c);
        let backend: &str =
            if c.algorithms.len() == 1 { selected_backend(c.algorithms[0].id) } else { "" };
        if rate != 0 && backend.contains("avx") {
            let mut eligible = 0usize;
            for i in 0..used {
                if b[0][i].len < rate {
                    eligible += 1;
                }
            }
            if eligible * 4 >= used * 3 {
                threads = 4;
            }
        }
    }
    let parallel =
        threads > 1 && ((c.threads_set && c.threads > 0) || used >= 256);
    if !parallel {
        loop {
            for i in 0..used {
                compute_line(c, &mut b[0][i]);
            }
            let rc = write_batch(&mut b[0], used, first);
            if rc != 0 {
                return rc;
            }
            if io {
                return fail_code(&format!("Read error: {name}"), 2);
            }
            read_batch(&mut b[0], &mut used, &mut io, &mut first);
            if used == 0 {
                return if io { fail_code(&format!("Read error: {name}"), 2) } else { 0 };
            }
        }
    }
    if let Some(p) = pool.as_ref() {
        if p.size() != threads as usize {
            *pool = None;
        }
    }
    if pool.is_none() {
        *pool = Some(Pool::new(c, threads as usize));
    }
    let p = pool.as_ref().unwrap();
    let mut current = 0usize;
    p.start(&mut b[current], used);
    loop {
        let next = current ^ 1;
        let mut next_used = 0usize;
        let mut next_io = false;
        let mut next_first: u64 = 0;
        read_batch(&mut b[next], &mut next_used, &mut next_io, &mut next_first);
        p.wait_done();
        if next_used != 0 {
            p.start(&mut b[next], next_used);
        }
        let rc = write_batch(&mut b[current], used, first);
        if rc != 0 {
            if next_used != 0 {
                p.wait_done();
            }
            return rc;
        }
        if next_used == 0 {
            return if next_io { fail_code(&format!("Read error: {name}"), 2) } else { 0 };
        }
        current = next;
        used = next_used;
        io = next_io;
        first = next_first;
        if io {
            p.wait_done();
            let rc = write_batch(&mut b[current], used, first);
            return if rc != 0 { rc } else { fail_code(&format!("Read error: {name}"), 2) };
        }
    }
}

/// `static unsigned auto_threads(const Config& c, unsigned available)` — all C
/// branches kept behind the same cfg gates.
fn auto_threads(c: &Config, available: u32) -> u32 {
    if available < 2 {
        return 1;
    }
    if c.algorithms.len() > 1 || *c.iterations.last().unwrap() > 1 {
        return 8u32.min(available);
    }
    let id = c.algorithms[0].id;
    if id == AlgorithmId::XXH128 {
        #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
        let want: u32 = 2;
        #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
        let want: u32 = 4;
        #[cfg(not(any(
            target_arch = "x86_64",
            target_arch = "x86",
            all(target_arch = "aarch64", target_os = "macos")
        )))]
        let want: u32 = 1;
        return want.min(available);
    }
    if id >= AlgorithmId::EVP_KDF_MD5 && id <= AlgorithmId::PBKDF2_SHA512 {
        let mut rounds = c.kdf_iterations;
        if rounds == 0 && id >= AlgorithmId::PBKDF2_DIRECT_MD5 {
            rounds = 10000;
        }
        if rounds >= 32 {
            return 8u32.min(available);
        }
    }
    #[cfg(all(target_arch = "aarch64", target_os = "android"))]
    {
        if id == AlgorithmId::PBKDF2_DIRECT_SHA224 || id == AlgorithmId::PBKDF2_DIRECT_SHA256 {
            return 4u32.min(available);
        }
        return 8u32.min(available);
    }
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    {
        return 8u32.min(available);
    }
    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    {
        return (if id == AlgorithmId::BLAKE3 { 4u32 } else { 8u32 }).min(available);
    }
    #[cfg(all(any(target_arch = "x86_64", target_arch = "x86"), target_os = "windows"))]
    {
        return x86_threads(c, id, available, true);
    }
    #[cfg(all(any(target_arch = "x86_64", target_arch = "x86"), not(target_os = "windows")))]
    {
        return x86_threads(c, id, available, false);
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "x86",
        all(target_arch = "aarch64", any(target_os = "android", target_os = "linux", target_os = "macos")),
        all(target_arch = "x86_64", target_os = "windows")
    )))]
    {
        let _ = c;
        let heavy = id == AlgorithmId::MD2
            || id == AlgorithmId::KMAC128
            || id == AlgorithmId::KMAC256
            || id == AlgorithmId::KMACXOF128
            || id == AlgorithmId::KMACXOF256
            || id == AlgorithmId::TUPLEHASH128
            || id == AlgorithmId::TUPLEHASH256
            || id == AlgorithmId::TUPLEHASHXOF128
            || id == AlgorithmId::TUPLEHASHXOF256
            || id == AlgorithmId::PARALLELHASH128
            || id == AlgorithmId::PARALLELHASH256
            || id == AlgorithmId::PARALLELHASHXOF128
            || id == AlgorithmId::PARALLELHASHXOF256
            || id == AlgorithmId::HMAC_SHA512;
        (if heavy { 8u32 } else { 4u32 }).min(available)
    }
}

/// Shared tail of the x86_64 / Windows-x64 `auto_threads` branches (they differ
/// only in the `PBKDF2_DIRECT_SHA224` entry of the 4-thread switch).
#[allow(dead_code)]
fn x86_threads(_c: &Config, id: AlgorithmId, available: u32, windows: bool) -> u32 {
    let light4 = id == AlgorithmId::HMAC_SHA1
        || id == AlgorithmId::HMAC_SHA256
        || id == AlgorithmId::PBKDF_SHA1
        || id == AlgorithmId::PBKDF_SHA224
        || id == AlgorithmId::PBKDF_SHA256
        || id == AlgorithmId::PBKDF2_DIRECT_SHA1
        || id == AlgorithmId::PBKDF2_DIRECT_SHA256
        || id == AlgorithmId::EVP_KDF_SHA256
        || (!windows && id == AlgorithmId::PBKDF2_DIRECT_SHA224);
    if light4 {
        return 4u32.min(available);
    }
    if (id >= AlgorithmId::HMAC_MD5 && id <= AlgorithmId::HMAC_SHA512)
        || (id >= AlgorithmId::EVP_KDF_MD5 && id <= AlgorithmId::PBKDF2_SHA512)
    {
        return 8u32.min(available);
    }
    let light = id == AlgorithmId::BLAKE2S
        || id == AlgorithmId::BLAKE3
        || id == AlgorithmId::MD4
        || id == AlgorithmId::SHA1
        || id == AlgorithmId::SHA224
        || id == AlgorithmId::SHA256;
    (if light { 4u32 } else { 8u32 }).min(available)
}

/// `int main(int argc, char** argv)`
fn main() {
    let argv: Vec<OsString> = std::env::args_os().collect();
    std::process::exit(rc_main(&argv));
}

fn rc_main(argv: &[OsString]) -> i32 {
    #[cfg(not(target_os = "windows"))]
    unsafe {
        // C: `std::signal(SIGPIPE, SIG_IGN)`; libc alpha exposes SIG_IGN as usize.
        libc::signal(libc::SIGPIPE, core::mem::transmute::<usize, libc::sig_t>(libc::SIG_IGN));
    }
    // C: `_setmode(_fileno(stdin), _O_BINARY)` — libc's Windows surface has
    // `fileno` (gated branch kept 1:1; compiles on Windows targets).
    #[cfg(target_os = "windows")]
    unsafe {
        libc::setmode(libc::fileno(libc::stdin()), libc::O_BINARY);
        libc::setmode(libc::fileno(libc::stdout()), libc::O_BINARY);
    }
    #[cfg(target_os = "linux")]
    unsafe {
        let mut st: libc::stat = core::mem::zeroed();
        if libc::fstat(libc::STDIN_FILENO, &mut st) == 0
            && (st.st_mode & libc::S_IFMT) == libc::S_IFIFO
        {
            libc::fcntl(libc::STDIN_FILENO, libc::F_SETPIPE_SZ, 1 << 20);
        }
        if libc::fstat(libc::STDOUT_FILENO, &mut st) == 0
            && (st.st_mode & libc::S_IFMT) == libc::S_IFIFO
        {
            libc::fcntl(libc::STDOUT_FILENO, libc::F_SETPIPE_SZ, 1 << 20);
        }
    }
    // `init_hex_decode()` is a compile-time constant in Rust.
    if library_init() != 0 {
        return fail_code("Hash library initialization failed", 3);
    }
    let mut c = Config::default();
    let pr = parse_args(argv, &mut c);
    if pr == 10 {
        return 0;
    }
    if pr != 0 {
        return pr;
    }
    let hc = std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(1);
    let threads =
        if c.threads_set && c.threads != 0 { c.threads } else { auto_threads(&c, hc.min(8)) };
    let car = Arc::new(c);
    let mut pool: Option<Pool> = None;
    let mut writer = Writer::new();
    let mut rc: i32 = 0;
    let mut line: u64 = 0;
    if car.files.is_empty() {
        rc = process_stream(
            Box::new(std::io::stdin()),
            "STDIN",
            &car,
            &mut pool,
            threads,
            &mut writer,
            &mut line,
        );
    } else {
        let mut stdin_used = false;
        for path in car.files.iter() {
            let f: Box<dyn Read + Send> = if path == "-" {
                if stdin_used {
                    rc = fail("STDIN specified more than once");
                    break;
                }
                stdin_used = true;
                Box::new(std::io::stdin())
            } else {
                match File::open(path) {
                    Ok(f) => Box::new(f),
                    Err(_) => {
                        rc = fail_code(&format!("Cannot open: {}", path.to_string_lossy()), 2);
                        break;
                    }
                }
            };
            line = 0;
            rc = process_stream(f, &path.to_string_lossy(), &car, &mut pool, threads, &mut writer, &mut line);
            if rc != 0 {
                break;
            }
        }
    }
    drop(pool); // C: `delete pool`
    writer.flush(); // C: `~Writer`
    if writer.bad() && rc == 0 {
        rc = 2;
    }
    rc
}
