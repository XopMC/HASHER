//! Backend parity tests ported 1:1 from HASHER/tests/backend_parity.cmake.
//!
//! Three stages:
//! 1. 49 non-KDF algorithms run in a single command; automatic backend must
//!    match the portable (HASHER_FORCE_IMPL=portable) backend.
//! 2. 12 keccak-family algorithms run individually with -t 4 (batch-4 path).
//! 3. 33 KDF algorithms run individually with -salt/-kiter/-t 2.

use std::fs;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn exe() -> &'static str {
    env!("CARGO_BIN_EXE_HASHER")
}

/// Builds the 16-line parity input: one empty line, then 15 lines of
/// 'x' repeated N times for N in {1,55,56,63,64,65,127,128,129,255,256,511,512,1023,1024}.
fn build_parity_input() -> std::path::PathBuf {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = std::env::temp_dir().join(format!(
        "hasher-parity-{}-{}.txt",
        std::process::id(),
        n
    ));
    let sizes = [1usize, 55, 56, 63, 64, 65, 127, 128, 129, 255, 256, 511, 512, 1023, 1024];
    let mut data = Vec::new();
    data.push(b'\n'); // first line: empty
    for &sz in &sizes {
        data.extend(std::iter::repeat(b'x').take(sz));
        data.push(b'\n');
    }
    fs::write(&path, &data).expect("write parity input");
    path
}

struct RunResult {
    stdout: String,
    code: i32,
}

fn run_parity(args: &[&str], input: &std::path::Path, force_impl: Option<&str>) -> RunResult {
    let mut cmd = Command::new(exe());
    cmd.args(args)
        .stdin(Stdio::from(fs::File::open(input).expect("open parity input")))
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(v) = force_impl {
        cmd.env("HASHER_FORCE_IMPL", v);
    }
    let out = cmd.output().expect("spawn HASHER");
    RunResult {
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        code: out.status.code().unwrap_or(-1),
    }
}

fn newline_count(s: &str) -> usize {
    s.chars().filter(|&c| c == '\n').count()
}

const STAGE1_ALGOS: &[&str] = &[
    "sha1",
    "sha224",
    "sha256",
    "sha384",
    "sha512",
    "sha512/224",
    "sha512/256",
    "sha3-224",
    "sha3-256",
    "sha3-384",
    "sha3-512",
    "keccak-224",
    "keccak-256",
    "keccak-384",
    "keccak-512",
    "shake128",
    "shake256",
    "cshake128",
    "cshake256",
    "md2",
    "md4",
    "md5",
    "rmd-128",
    "rmd-160",
    "rmd-256",
    "rmd-320",
    "blake2b",
    "blake2s",
    "blake3",
    "xxh128",
    "sm3",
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
    "hmac-md5",
    "hmac-sha1",
    "hmac-sha224",
    "hmac-sha256",
    "hmac-sha384",
    "hmac-sha512",
];

const STAGE2_ALGOS: &[&str] = &[
    "sha3-224",
    "sha3-256",
    "sha3-384",
    "sha3-512",
    "keccak-224",
    "keccak-256",
    "keccak-384",
    "keccak-512",
    "shake128",
    "shake256",
    "cshake128",
    "cshake256",
];

const STAGE3_KDFS: &[&str] = &[
    "pbkdf-md5",
    "pbkdf-sha1",
    "pbkdf-sha224",
    "pbkdf-sha256",
    "pbkdf-sha384",
    "pbkdf-sha512",
    "pbkdf-rmd160",
    "pbkdf-keccak256",
    "pbkdf-keccak512",
    "pbkdf2-md5",
    "pbkdf2-sha1",
    "pbkdf2-sha224",
    "pbkdf2-sha256",
    "pbkdf2-sha384",
    "pbkdf2-sha512",
    "pbkdf2-rmd160",
    "pbkdf2-keccak256",
    "pbkdf2-keccak512",
    "pbkdf2-hmac-md5",
    "pbkdf2-hmac-sha1",
    "pbkdf2-hmac-sha224",
    "pbkdf2-hmac-sha256",
    "pbkdf2-hmac-sha384",
    "pbkdf2-hmac-sha512",
    "evpkdf-md5",
    "evpkdf-sha1",
    "evpkdf-sha224",
    "evpkdf-sha256",
    "evpkdf-sha384",
    "evpkdf-sha512",
    "evpkdf-rmd160",
    "evpkdf-keccak256",
    "evpkdf-keccak512",
];

// Stage 1: 49 non-KDF algorithms in one command; auto must equal portable.
#[test]
fn stage1_non_kdf_backend_parity() {
    let input = build_parity_input();
    let mut args: Vec<String> = STAGE1_ALGOS.iter().map(|a| format!("-{}", a)).collect();
    args.push("-key".to_string());
    args.push("backend-parity-key".to_string());
    args.push("-t".to_string());
    args.push("1".to_string());
    let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();

    let auto = run_parity(&arg_refs, &input, None);
    let portable = run_parity(&arg_refs, &input, Some("portable"));
    let _ = fs::remove_file(&input);

    assert_eq!(auto.code, 0, "stage1 auto run failed");
    assert_eq!(portable.code, 0, "stage1 portable run failed");
    assert_eq!(auto.stdout, portable.stdout, "stage1 auto != portable");
    assert_eq!(
        newline_count(&auto.stdout),
        16 * 49,
        "stage1 expected {} lines",
        16 * 49
    );
}

// Stage 2: 12 keccak-family algorithms individually with -t 4.
#[test]
fn stage2_keccak_x4_backend_parity() {
    let input = build_parity_input();
    for algo in STAGE2_ALGOS {
        let arg = format!("-{}", algo);
        let args = [arg.as_str(), "-t", "4"];
        let auto = run_parity(&args, &input, None);
        let portable = run_parity(&args, &input, Some("portable"));
        assert_eq!(auto.code, 0, "stage2 auto failed for {}", algo);
        assert_eq!(portable.code, 0, "stage2 portable failed for {}", algo);
        assert_eq!(
            auto.stdout, portable.stdout,
            "stage2 x4/scalar parity failed for {}",
            algo
        );
    }
    let _ = fs::remove_file(&input);
}

// Stage 3: 33 KDF algorithms individually with -salt/-kiter/-t 2.
#[test]
fn stage3_kdf_backend_parity() {
    let input = build_parity_input();
    for algo in STAGE3_KDFS {
        let arg = format!("-{}", algo);
        let args = [arg.as_str(), "-salt", "backend-salt", "-kiter", "2", "-t", "2"];
        let auto = run_parity(&args, &input, None);
        let portable = run_parity(&args, &input, Some("portable"));
        assert_eq!(auto.code, 0, "stage3 auto failed for {}", algo);
        assert_eq!(portable.code, 0, "stage3 portable failed for {}", algo);
        assert_eq!(
            auto.stdout, portable.stdout,
            "stage3 KDF backend parity failed for {}",
            algo
        );
    }
    let _ = fs::remove_file(&input);
}