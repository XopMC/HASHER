//! SM3 KAT tests ported 1:1 from HASHER/tests/test_sm3_ni.c.
//!
//! Verifies the SM3 implementation against:
//! - The three published KAT vectors ("abc", repeated "abcd" x64, zeros table)
//! - A length sweep (0..=1025) comparing the library against a direct Rust
//!   transcription of the C reference SM3 (reference_sm3 / reference_block).

mod kat_data;

use hasher_core::{compute, find_algorithm, library_init, output_size, CRYPT_OK, Params};
use kat_data::{sm3_random_input, sm3_repeat64, ABC, SM3_REPEAT64_HEX, SM3_ZEROS};

fn rol32(x: u32, n: u32) -> u32 {
    if n == 0 {
        x
    } else {
        (x << n) | (x >> (32 - n))
    }
}

fn load_be32(p: &[u8]) -> u32 {
    ((p[0] as u32) << 24) | ((p[1] as u32) << 16) | ((p[2] as u32) << 8) | (p[3] as u32)
}

fn store_be32(p: &mut [u8], x: u32) {
    p[0] = (x >> 24) as u8;
    p[1] = (x >> 16) as u8;
    p[2] = (x >> 8) as u8;
    p[3] = x as u8;
}

/// C: `reference_block(uint32_t s[8], const uint8_t b[64])`
/// 68-word message expansion, 64 rounds, wrapping u32 arithmetic.
fn reference_block(s: &mut [u32; 8], b: &[u8; 64]) {
    let mut w = [0u32; 68];
    let (mut a, mut bb, mut c, mut d, mut e, mut f, mut g, mut h) =
        (s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]);
    for j in 0..16usize {
        w[j] = load_be32(&b[j * 4..j * 4 + 4]);
    }
    for j in 16..68usize {
        let x = w[j - 16] ^ w[j - 9] ^ rol32(w[j - 3], 15);
        w[j] = x ^ rol32(x, 15) ^ rol32(x, 23) ^ rol32(w[j - 13], 7) ^ w[j - 6];
    }
    for j in 0..64usize {
        let k = if j < 16 { 0x79cc4519u32 } else { 0x7a879d8au32 };
        let s1 = rol32(
            rol32(a, 12)
                .wrapping_add(e)
                .wrapping_add(rol32(k, j as u32 & 31)),
            7,
        );
        let s2 = s1 ^ rol32(a, 12);
        let ff = if j < 16 {
            a ^ bb ^ c
        } else {
            (a & bb) | (a & c) | (bb & c)
        };
        let gg = if j < 16 {
            e ^ f ^ g
        } else {
            (e & f) | ((!e) & g)
        };
        let t1 = ff.wrapping_add(d).wrapping_add(s2).wrapping_add(w[j] ^ w[j + 4]);
        let t2 = gg.wrapping_add(h).wrapping_add(s1).wrapping_add(w[j]);
        d = c;
        c = rol32(bb, 9);
        bb = a;
        a = t1;
        h = g;
        g = rol32(f, 19);
        f = e;
        e = t2 ^ rol32(t2, 9) ^ rol32(t2, 17);
    }
    s[0] ^= a;
    s[1] ^= bb;
    s[2] ^= c;
    s[3] ^= d;
    s[4] ^= e;
    s[5] ^= f;
    s[6] ^= g;
    s[7] ^= h;
}

/// C: `reference_sm3(const uint8_t *in, size_t size, uint8_t out[32])`
/// IV, padding (0x80 + LE64 bitlen), block hashing, big-endian digest.
fn reference_sm3(input: &[u8]) -> [u8; 32] {
    let mut s = [
        0x7380166fu32,
        0x4914b2b9,
        0x172442d7,
        0xda8a0600,
        0xa96f30bc,
        0x163138aa,
        0xe38dee4d,
        0xb0fb0e4e,
    ];
    let mut tail = [0u8; 128];
    let blocks = input.len() / 64;
    let rem = input.len() & 63;
    let bits = (input.len() as u64) << 3;
    for i in 0..blocks {
        let mut b = [0u8; 64];
        b.copy_from_slice(&input[i * 64..i * 64 + 64]);
        reference_block(&mut s, &b);
    }
    // C: `if(rem)memcpy(tail,in+blocks*64,rem); tail[rem]=0x80;`
    // The 0x80 is written even when rem==0 (tail[0]=0x80).
    if rem != 0 {
        tail[..rem].copy_from_slice(&input[blocks * 64..]);
    }
    tail[rem] = 0x80;
    let pads = if rem < 56 { 1 } else { 2 };
    for i in 0..8 {
        tail[pads * 64 - 1 - i] = (bits >> (i * 8)) as u8;
    }
    for i in 0..pads {
        let mut b = [0u8; 64];
        b.copy_from_slice(&tail[i * 64..i * 64 + 64]);
        reference_block(&mut s, &b);
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        store_be32(&mut out[i * 4..i * 4 + 4], s[i]);
    }
    out
}

fn sm3_via_library(input: &[u8]) -> [u8; 32] {
    let a = find_algorithm("sm3").expect("sm3");
    let p = Params::default();
    let n = output_size(a, &p);
    assert_eq!(n, 32);
    let mut out = [0u8; 32];
    let code =
        unsafe { compute(a, Some(&p), input.as_ptr(), input.len(), out.as_mut_ptr(), n) };
    assert_eq!(code, CRYPT_OK, "sm3 compute failed (len {})", input.len());
    out
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// C: `main()` checks "abc", repeated[64], and the zeros table.
#[test]
fn sm3_known_answers() {
    assert_eq!(library_init(), 0, "library_init failed");
    assert_eq!(
        to_hex(&sm3_via_library(ABC)),
        "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
    );
    let rep = sm3_repeat64();
    assert_eq!(rep.len(), 64);
    assert_eq!(to_hex(&sm3_via_library(&rep)), SM3_REPEAT64_HEX);
    let zero = [0u8; 1024];
    for (len, expected) in SM3_ZEROS {
        assert_eq!(
            to_hex(&sm3_via_library(&zero[..*len])),
            *expected,
            "sm3 zeros len={}",
            len
        );
    }
}

/// C: `main()` sweeps i in 0..=1025 comparing backend vs reference_sm3.
#[test]
fn sm3_sweep_matches_reference() {
    assert_eq!(library_init(), 0, "library_init failed");
    let input = sm3_random_input();
    assert_eq!(input.len(), 1025);
    for i in 0..=1025usize {
        let got = sm3_via_library(&input[..i]);
        let want = reference_sm3(&input[..i]);
        assert_eq!(got, want, "sm3 library != reference at length {}", i);
    }
}