//! Broken-pipe test ported 1:1 from HASHER/tests/broken_pipe_test.sh.
//!
//! The C script creates a 20000-line file, pipes HASHER's output to
//! `head -n 1`, and asserts HASHER exits with code 2 (EPIPE).
//! The Rust port additionally captures head's stdout and verifies it
//! equals the sha256 of "abc" (the first line).

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

const SHA256_ABC: &str =
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n";

#[test]
fn broken_pipe_exits_with_code_2() {
    let exe = env!("CARGO_BIN_EXE_HASHER");

    // Create temp file with 20000 lines of "abc\n" (C: for loop + printf).
    let tmp_path = std::env::temp_dir().join(format!(
        "hasher-broken-pipe-{}.txt",
        std::process::id()
    ));
    {
        let mut f = fs::File::create(&tmp_path).expect("create temp file");
        let chunk = b"abc\n";
        for _ in 0..20000 {
            f.write_all(chunk).expect("write chunk");
        }
    }

    // Spawn HASHER with stdout piped.
    let mut hasher = Command::new(exe)
        .args(["-sha256", "-i", tmp_path.to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn HASHER");

    let stdout_pipe = hasher.stdout.take().expect("take HASHER stdout");

    // Spawn head -n 1 reading from HASHER's stdout pipe.
    let mut head = Command::new("head")
        .args(["-n", "1"])
        .stdin(Stdio::from(stdout_pipe))
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn head");

    // Read head's output and wait for it to exit.
    let head_output = head.wait_with_output().expect("wait for head");
    let head_stdout = String::from_utf8_lossy(&head_output.stdout).to_string();

    // Wait for HASHER (should have exited with code 2 after EPIPE).
    let hasher_status = hasher.wait().expect("wait for HASHER");

    // Cleanup temp file.
    let _ = fs::remove_file(&tmp_path);

    // Assert head captured exactly the first digest line.
    assert_eq!(head_stdout, SHA256_ABC, "head stdout mismatch");

    // Assert HASHER exited with code 2 (broken pipe).
    assert_eq!(
        hasher_status.code(),
        Some(2),
        "HASHER should exit 2 on broken pipe, got {:?}",
        hasher_status.code()
    );
}