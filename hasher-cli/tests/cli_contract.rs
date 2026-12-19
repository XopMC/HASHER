//! CLI contract tests ported 1:1 from HASHER/tests/cli_test.cmake.
//!
//! Each `#[test]` mirrors one logical section of the CMake script.
//! CMake's `INPUT_FILE` keyword is a stdin redirection — in Rust we feed
//! stdin via `Stdio::from(File)` (never as an argv element).

use std::fs;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn exe() -> &'static str {
    env!("CARGO_BIN_EXE_HASHER")
}

fn write_temp(data: &[u8]) -> std::path::PathBuf {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = std::env::temp_dir().join(format!(
        "hasher-cli-{}-{}.txt",
        std::process::id(),
        n
    ));
    fs::write(&path, data).expect("write temp input");
    path
}

struct RunResult {
    stdout: String,
    code: i32,
}

/// Runs HASHER with stdin redirected from a temp file (CMake INPUT_FILE).
fn run_stdin(args: &[&str], stdin_data: &[u8]) -> RunResult {
    let path = write_temp(stdin_data);
    let file = fs::File::open(&path).expect("open stdin file");
    let out = Command::new(exe())
        .args(args)
        .stdin(Stdio::from(file))
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .expect("spawn HASHER");
    let _ = fs::remove_file(&path);
    RunResult {
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        code: out.status.code().unwrap_or(-1),
    }
}

/// Runs HASHER without stdin redirection (CMake execute_process without INPUT_FILE).
fn run_no_stdin(args: &[&str]) -> RunResult {
    let out = Command::new(exe())
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .expect("spawn HASHER");
    RunResult {
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        code: out.status.code().unwrap_or(-1),
    }
}

fn newline_count(s: &str) -> usize {
    s.chars().filter(|&c| c == '\n').count()
}

const SHA256_ABC: &str =
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n";

// C: file(WRITE tmp "abc\n"); run(got rc -sha256 -t 1)
#[test]
fn default_sha256_contract() {
    let r = run_stdin(&["-sha256", "-t", "1"], b"abc\n");
    assert_eq!(r.code, 0, "default SHA-256 contract failed");
    assert_eq!(r.stdout, SHA256_ABC);
}

// C: serial vs parallel, 12 lines, no tab/space
#[test]
fn thread_determinism_and_line_format() {
    let serial = run_stdin(
        &["-sha256", "-sha512", "-md5", "-iter", "1,3-5", "-t", "1"],
        b"abc\n",
    );
    let parallel = run_stdin(
        &["-sha256", "-sha512", "-md5", "-iter", "1,3-5", "-t", "8"],
        b"abc\n",
    );
    assert_eq!(serial.code, 0);
    assert_eq!(parallel.code, 0);
    assert_eq!(serial.stdout, parallel.stdout, "thread determinism failed");
    assert_eq!(
        newline_count(&serial.stdout),
        12,
        "one-digest-per-line contract failed"
    );
    assert!(
        !serial.stdout.contains('\t') && !serial.stdout.contains(' '),
        "unexpected tab/space in output"
    );
}

// C: -sha256 -iter 2
#[test]
fn binary_iteration_chain() {
    let r = run_stdin(&["-sha256", "-iter", "2"], b"abc\n");
    assert_eq!(r.code, 0);
    assert_eq!(
        r.stdout,
        "4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358\n"
    );
}

// C: -sha256 -sha256 (dedup)
#[test]
fn duplicate_algorithm_canonicalized() {
    let r = run_stdin(&["-sha256", "-sha256"], b"abc\n");
    assert_eq!(r.code, 0);
    assert_eq!(r.stdout, SHA256_ABC);
}

// C: -sha1 (explicit algorithm disables default)
#[test]
fn explicit_algorithm_disables_default() {
    let r = run_stdin(&["-sha1"], b"abc\n");
    assert_eq!(r.code, 0);
    assert_eq!(r.stdout, "a9993e364706816aba3e25717850c26c9cd0d89d\n");
}

// C: alias pairs
#[test]
fn alias_pairs_match_canonical() {
    let pairs = [
        ("keccak256", "keccak-256"),
        ("rmd160", "rmd-160"),
        ("rmd256", "rmd-256"),
        ("rmd260", "rmd-256"),
        ("turplehash128", "tuplehash128"),
    ];
    for (alias, canonical) in &pairs {
        let alias_arg = format!("-{}", alias);
        let canonical_arg = format!("-{}", canonical);
        let a = run_stdin(&[alias_arg.as_str()], b"abc\n");
        let c = run_stdin(&[canonical_arg.as_str()], b"abc\n");
        assert_eq!(a.code, 0, "alias -{} failed", alias);
        assert_eq!(c.code, 0, "canonical -{} failed", canonical);
        assert_eq!(a.stdout, c.stdout, "alias -{} != -{}", alias, canonical);
    }
}

// C: multi-file input (no INPUT_FILE — uses -i flags, stdin not redirected)
#[test]
fn multi_file_input() {
    let p1 = write_temp(b"abc\n");
    let p2 = write_temp(b"def\n");
    let p1s = p1.to_str().unwrap().to_owned();
    let p2s = p2.to_str().unwrap().to_owned();
    let r = run_no_stdin(&["-sha256", "-i", &p1s, "-i", &p2s]);
    let _ = fs::remove_file(&p1);
    let _ = fs::remove_file(&p2);
    assert_eq!(r.code, 0, "multi-file input failed");
    assert_eq!(newline_count(&r.stdout), 2);
}

// C: hex input "616263\n" == "abc\n"
#[test]
fn hex_input() {
    let r = run_stdin(&["-sha256", "-hex"], b"616263\n");
    assert_eq!(r.code, 0);
    assert_eq!(r.stdout, SHA256_ABC);
}

// C: odd hex "123\n" left-padded
#[test]
fn odd_hex_padding() {
    let r = run_stdin(&["-sha256", "-hex"], b"123\n");
    assert_eq!(r.code, 0);
    assert_eq!(
        r.stdout,
        "b71de80778f2783383f5d5a3028af84eab2f18a4eb38968172ca41724dd4b3f4\n"
    );
}

// C: 1024-byte truncation
#[test]
fn line_truncation_at_1024() {
    let first = "a".repeat(1024);
    let long_input = format!("{}CR-is-past-limit\n", first);
    let truncated_input = format!("{}\n", first);
    let long_out = run_stdin(&["-sha256", "-t", "1"], long_input.as_bytes());
    let trunc_out = run_stdin(&["-sha256", "-t", "1"], truncated_input.as_bytes());
    assert_eq!(long_out.code, 0);
    assert_eq!(trunc_out.code, 0);
    assert_eq!(
        long_out.stdout, trunc_out.stdout,
        "1024-byte truncation failed"
    );
}

// C: CR at truncation boundary (1023 a's + \r + discarded-tail)
#[test]
fn cr_at_truncation_boundary() {
    let prefix = "a".repeat(1023);
    let input = format!("{}\rdiscarded-tail\n", prefix);
    let r = run_stdin(&["-sha256", "-t", "1"], input.as_bytes());
    assert_eq!(r.code, 0);
    assert_eq!(
        r.stdout,
        "0e9d2f73e97662c9a156111ea556fc536782043f2a1cd69fecbe3b69cab64c9d\n"
    );
}

// C: empty source produces no records
#[test]
fn empty_source_no_records() {
    let r = run_stdin(&["-sha256"], b"");
    assert_eq!(r.code, 0);
    assert_eq!(r.stdout, "", "empty source must produce no records");
}

// C: final line without LF
#[test]
fn final_line_without_lf() {
    let r = run_stdin(&["-sha256"], b"abc");
    assert_eq!(r.code, 0);
    assert_eq!(r.stdout, SHA256_ABC);
}

// C: empty input line ("\n") hashes the empty string
#[test]
fn empty_input_line() {
    let r = run_stdin(&["-sha256"], b"\n");
    assert_eq!(r.code, 0);
    assert_eq!(
        r.stdout,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n"
    );
}

// C: permissive hex "abg\n"
#[test]
fn permissive_hex_input() {
    let r = run_stdin(&["-sha256", "-hex"], b"abg\n");
    assert_eq!(r.code, 0);
    assert_eq!(
        r.stdout,
        "184f7ab2b2c219b5e7bb0492c91a02f88274d93d1ae8467fcb9ae775bec2f5ee\n"
    );
}

// C: invalid CLI inputs must all fail
#[test]
fn invalid_cli_inputs_rejected() {
    let cases: &[(&str, &[&str])] = &[
        ("out-len 16", &["-sha256", "-out-len", "16"]),
        ("threads 9", &["-sha256", "-t", "9"]),
        (
            "dual key",
            &["-hmac-sha256", "-key-utf8", "a", "-key-hex", "62"],
        ),
        ("typo -snake128", &["-snake128"]),
        ("kdf param on non-KDF", &["-sha256", "-kiter", "2"]),
    ];
    for (desc, args) in cases {
        let r = run_stdin(args, b"abc\n");
        assert_ne!(r.code, 0, "invalid input accepted: {}", desc);
    }
}

// C: -h vs -help must be identical
#[test]
fn help_aliases_identical() {
    let h = run_no_stdin(&["-h"]);
    let help = run_no_stdin(&["-help"]);
    assert_eq!(h.code, 0);
    assert_eq!(help.code, 0);
    assert_eq!(h.stdout, help.stdout, "help aliases differ");
}

// C: help must contain all 107 documented options
#[test]
fn help_option_coverage() {
    let h = run_no_stdin(&["-h"]);
    assert_eq!(h.code, 0);
    const HELP_OPTIONS: &[&str] = &[
        "-h",
        "-help",
        "-i",
        "-hex",
        "-iter",
        "-t",
        "-key",
        "-key-utf8",
        "-key-hex",
        "-func",
        "-func-hex",
        "-custom",
        "-len",
        "-bsize",
        "-seed",
        "-function-name-utf8",
        "-function-name-hex",
        "-custom-utf8",
        "-custom-hex",
        "-out-len",
        "-block-size",
        "-seed-hex",
        "-sha1",
        "-sha224",
        "-sha256",
        "-sha384",
        "-sha512",
        "-sha512/224",
        "-sha512/256",
        "-sha3-224",
        "-sha3-256",
        "-sha3-384",
        "-sha3-512",
        "-keccak-224",
        "-keccak-256",
        "-keccak-384",
        "-keccak-512",
        "-shake128",
        "-shake256",
        "-cshake128",
        "-cshake256",
        "-md2",
        "-md4",
        "-md5",
        "-rmd-128",
        "-rmd-160",
        "-rmd-256",
        "-rmd-320",
        "-blake2b",
        "-blake2s",
        "-blake3",
        "-xxh128",
        "-sm3",
        "-kmac128",
        "-kmac256",
        "-kmacxof128",
        "-kmacxof256",
        "-tuplehash128",
        "-tuplehash256",
        "-tuplehashxof128",
        "-tuplehashxof256",
        "-parallelhash128",
        "-parallelhash256",
        "-parallelhashxof128",
        "-parallelhashxof256",
        "-hmac-md5",
        "-hmac-sha1",
        "-hmac-sha224",
        "-hmac-sha256",
        "-hmac-sha384",
        "-hmac-sha512",
        "-salt",
        "-salt-hex",
        "-kiter",
        "-pbkdf-md5",
        "-pbkdf-sha1",
        "-pbkdf-sha224",
        "-pbkdf-sha256",
        "-pbkdf-sha384",
        "-pbkdf-sha512",
        "-pbkdf-rmd160",
        "-pbkdf-keccak256",
        "-pbkdf-keccak512",
        "-pbkdf2-md5",
        "-pbkdf2-sha1",
        "-pbkdf2-sha224",
        "-pbkdf2-sha256",
        "-pbkdf2-sha384",
        "-pbkdf2-sha512",
        "-pbkdf2-rmd160",
        "-pbkdf2-keccak256",
        "-pbkdf2-keccak512",
        "-pbkdf2-hmac-md5",
        "-pbkdf2-hmac-sha1",
        "-pbkdf2-hmac-sha224",
        "-pbkdf2-hmac-sha256",
        "-pbkdf2-hmac-sha384",
        "-pbkdf2-hmac-sha512",
        "-evpkdf-md5",
        "-evpkdf-sha1",
        "-evpkdf-sha224",
        "-evpkdf-sha256",
        "-evpkdf-sha384",
        "-evpkdf-sha512",
        "-evpkdf-rmd160",
        "-evpkdf-keccak256",
        "-evpkdf-keccak512",
    ];
    for option in HELP_OPTIONS {
        assert!(
            h.stdout.contains(option),
            "help is missing {}",
            option
        );
    }
}

// C: short parameter aliases must match long forms
#[test]
fn short_parameter_aliases() {
    // HMAC key aliases
    let short_key = run_stdin(&["-hmac-sha256", "-key", "secret"], b"abc\n");
    let long_key = run_stdin(&["-hmac-sha256", "-key-utf8", "secret"], b"abc\n");
    assert_eq!(short_key.code, 0);
    assert_eq!(long_key.code, 0);
    assert_eq!(short_key.stdout, long_key.stdout);

    // Empty key (no -key flag at all)
    let empty_key = run_stdin(&["-hmac-sha256"], b"abc\n");
    assert_eq!(empty_key.code, 0);
    assert_eq!(
        empty_key.stdout,
        "fd7adb152c05ef80dccf50a1fa4c05d5a3ec6da95575fc312ae7c5d091836351\n"
    );

    // Empty KMAC output length must be 65 chars (32 bytes hex + newline)
    let empty_kmac = run_stdin(&["-kmac128"], b"abc\n");
    assert_eq!(empty_kmac.code, 0);
    assert_eq!(empty_kmac.stdout.len(), 65);

    // cSHAKE: -func/-custom/-len vs -function-name-utf8/-custom-utf8/-out-len
    let short_cshake = run_stdin(
        &["-cshake128", "-func", "App", "-custom", "Test", "-len", "48"],
        b"abc\n",
    );
    let long_cshake = run_stdin(
        &[
            "-cshake128",
            "-function-name-utf8",
            "App",
            "-custom-utf8",
            "Test",
            "-out-len",
            "48",
        ],
        b"abc\n",
    );
    assert_eq!(short_cshake.code, 0);
    assert_eq!(long_cshake.code, 0);
    assert_eq!(short_cshake.stdout, long_cshake.stdout);

    // parallelhash: -bsize/-len vs -block-size/-out-len
    let short_parallel = run_stdin(
        &["-parallelhash128", "-bsize", "64", "-len", "48"],
        b"abc\n",
    );
    let long_parallel = run_stdin(
        &[
            "-parallelhash128",
            "-block-size",
            "64",
            "-out-len",
            "48",
        ],
        b"abc\n",
    );
    assert_eq!(short_parallel.code, 0);
    assert_eq!(long_parallel.code, 0);
    assert_eq!(short_parallel.stdout, long_parallel.stdout);

    // xxh128 seed: -seed vs -seed-hex (shared parse branch)
    let short_seed = run_stdin(&["-xxh128", "-seed", "1234"], b"abc\n");
    let long_seed = run_stdin(&["-xxh128", "-seed-hex", "1234"], b"abc\n");
    assert_eq!(short_seed.code, 0);
    assert_eq!(long_seed.code, 0);
    assert_eq!(short_seed.stdout, long_seed.stdout);
}

// C: KDF CLI contract
#[test]
fn kdf_cli_contract() {
    let pbkdf1 = run_stdin(
        &["-pbkdf-sha256", "-salt", "salt", "-kiter", "2"],
        b"password\n",
    );
    assert_eq!(pbkdf1.code, 0);
    assert_eq!(
        pbkdf1.stdout,
        "a6b9d96cc74d52749372886896349c07e2137fe8788b496d76f6d56e49a9bd52\n"
    );

    let pbkdf2_direct = run_stdin(
        &["-pbkdf2-sha256", "-salt", "salt", "-kiter", "2", "-len", "32"],
        b"password\n",
    );
    assert_eq!(pbkdf2_direct.code, 0);
    assert_eq!(
        pbkdf2_direct.stdout,
        "eb81bb537eb16b0b73d0ad1ed9fb8727a6138a8c7c4b69496028e39d2ea0375a\n"
    );

    let pbkdf2 = run_stdin(
        &["-pbkdf2-hmac-sha256", "-salt", "salt", "-kiter", "2", "-len", "32"],
        b"password\n",
    );
    assert_eq!(pbkdf2.code, 0);
    assert_eq!(
        pbkdf2.stdout,
        "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43\n"
    );

    let evpkdf = run_stdin(
        &["-evpkdf-md5", "-salt", "saltsalt", "-kiter", "1", "-len", "32"],
        b"password\n",
    );
    assert_eq!(evpkdf.code, 0);
    assert_eq!(
        evpkdf.stdout,
        "fdbdf3419fff98bdb0241390f62a9db35f4aba29d77566377997314ebfc709f2\n"
    );

    // -pbkdf-hmac-sha256 is an alias for -pbkdf2-hmac-sha256
    let pbkdf2_alias = run_stdin(
        &["-pbkdf-hmac-sha256", "-salt", "salt", "-kiter", "2", "-len", "32"],
        b"password\n",
    );
    assert_eq!(pbkdf2_alias.code, 0);
    assert_eq!(pbkdf2_alias.stdout, pbkdf2.stdout);
}