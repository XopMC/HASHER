//! Micro-benchmark binary — 1:1 port of `HASHER/benchmarks/bench_hash.cpp`.
//!
//! argv: `hasher_bench [name] [size] [rounds]` with defaults `sha256`/1024/1e6.
//! The CSV line mirrors `"%s,%s,%zu,%zu,%.6f,%.3f,%.0f,%u\n"`.

use std::io::Write;

use hasher_core::api::{find_algorithm, output_size};
use hasher_core::dispatch::{compute, library_init, selected_backend};
use hasher_core::params::Params;

fn main() {
    let argv: Vec<std::ffi::OsString> = std::env::args_os().collect();
    // `argc > 1 ? argv[1] : "sha256"`; size/rounds via strtoull base 10 (invalid → 0).
    let name_os: std::ffi::OsString =
        argv.get(1).cloned().unwrap_or_else(|| "sha256".into());
    let size: usize = argv
        .get(2)
        .map(|s| parse_u64_base10(s))
        .unwrap_or(1024)
        .try_into()
        .unwrap_or(usize::MAX);
    let rounds: usize = argv
        .get(3)
        .map(|s| parse_u64_base10(s))
        .unwrap_or(1_000_000)
        .try_into()
        .unwrap_or(usize::MAX);

    if library_init() != 0 {
        std::process::exit(2);
    }
    let name = name_os.to_string_lossy();
    let a = match find_algorithm(&name) {
        Some(a) => a,
        None => std::process::exit(1),
    };
    if size > 1048576 || rounds == 0 {
        std::process::exit(1);
    }

    // C: `hasher_params p{}; p.key = key (16 bytes); p.output_size = default; p.pbs = 1024;`
    let key: &[u8] = b"0123456789abcdef";
    let mut p = Params::default();
    p.key = Some(key);
    p.output_size = a.default_output_size;
    p.parallel_block_size = 1024;

    let out_size = output_size(a, &p);
    let mut out: Vec<u8> = vec![0u8; out_size];
    let mut input: Vec<u8> = vec![0u8; size];
    for (i, slot) in input.iter_mut().enumerate() {
        *slot = ((i as u64).wrapping_mul(131).wrapping_add(17)) as u8;
    }

    let mut sink: u32 = 0;
    let begin = std::time::Instant::now();
    for i in 0..rounds {
        let e = compute(a, Some(&p), input.as_ptr(), size, out.as_mut_ptr(), out_size);
        if e != 0 {
            std::process::exit(3);
        }
        sink ^= out[i % out_size] as u32;
    }
    let seconds: f64 = begin.elapsed().as_secs_f64();
    let mib = (size as f64) * (rounds as f64) / (1024.0 * 1024.0) / seconds;

    // C: snprintf("%s,%s,%zu,%zu,%.6f,%.3f,%.0f,%u\n", a->name, backend, size,
    //      rounds, seconds, mib, (double)rounds / seconds, (unsigned)sink)
    let line = format!(
        "{},{},{},{},{:.6},{:.3},{:.0},{}\n",
        a.name,
        selected_backend(a.id),
        size,
        rounds,
        seconds,
        mib,
        (rounds as f64) / seconds,
        sink
    );
    let mut stdout = std::io::stdout().lock();
    let _ = stdout.write_all(line.as_bytes());
    std::process::exit(0);
}

/// `std::strtoull(s, nullptr, 10)` (whitespace/sign tolerant; digits stop early).
fn parse_u64_base10(s: &std::ffi::OsStr) -> usize {
    let bytes: Vec<u8> = {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            s.as_bytes().to_vec()
        }
        #[cfg(not(unix))]
        {
            s.to_string_lossy().into_owned().into_bytes()
        }
    };
    let mut p = 0usize;
    while p < bytes.len() && bytes[p].is_ascii_whitespace() {
        p += 1;
    }
    let neg = p < bytes.len() && bytes[p] == b'-';
    if p < bytes.len() && (bytes[p] == b'+' || bytes[p] == b'-') {
        p += 1;
    }
    let mut v: u64 = 0;
    while p < bytes.len() {
        match (bytes[p] as char).to_digit(10) {
            Some(d) => v = v.saturating_mul(10).saturating_add(d as u64),
            None => break,
        }
        p += 1;
    }
    let v = if neg { 0u64.wrapping_sub(v) } else { v };
    v as usize
}
