#!/usr/bin/env python3
"""End-to-end сравнение CLI HASHER (C) против HASHER (Rust).

Вход: 256000 строк "abc" (файл benchmarks/e2e_input.txt).
Режим: 8 алгоритмов за один запуск (как в прошлом e2e):
  -sha1 -sha256 -sha512 -blake2b -md5 -sha3-256 -xxh128 -hmac-sha256
Сначала проверяется побайтовая идентичность stdout (file mode), затем
замеряется время в file mode и pipe mode (3 прогона, медиана и минимум).

usage: run_e2e.py [runs]
"""
import os
import statistics
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
# C-версия по умолчанию ищется рядом (../HASHER); путь можно переопределить C_BIN.
C_BIN = os.environ.get(
    "C_BIN",
    os.path.normpath(os.path.join(HERE, "..", "..", "HASHER", "tests", "build", "macos-arm64-release", "HASHER")),
)
R_BIN = os.environ.get("R_BIN", os.path.normpath(os.path.join(HERE, "..", "target", "release", "HASHER")))
INPUT = os.path.join(HERE, "e2e_input.txt")
OUT_C = os.path.join(HERE, "e2e_c.out")
OUT_R = os.path.join(HERE, "e2e_r.out")
CSV = os.path.join(HERE, "e2e.csv")

ALGS = ["sha1", "sha256", "sha512", "blake2b", "md5", "sha3-256", "xxh128", "hmac-sha256"]
ARGS = ["-" + a for a in ALGS]
LINES = 256000
RUNS = int(sys.argv[1]) if len(sys.argv) > 1 else 3


def ensure_input():
    if os.path.exists(INPUT) and os.path.getsize(INPUT) == LINES * 4:
        return
    with open(INPUT, "wb") as f:
        f.write(b"abc\n" * LINES)


def run_file(binary, out_path):
    with open(out_path, "wb") as f:
        t0 = time.perf_counter()
        rc = subprocess.run([binary] + ARGS + ["-i", INPUT], stdout=f).returncode
        dt = time.perf_counter() - t0
    return rc, dt


def run_pipe(binary):
    cmd = f'cat "{INPUT}" | "{binary}" ' + " ".join(ARGS) + " >/dev/null"
    t0 = time.perf_counter()
    rc = subprocess.run(["bash", "-c", cmd]).returncode
    dt = time.perf_counter() - t0
    return rc, dt


def main():
    ensure_input()
    rc_c, _ = run_file(C_BIN, OUT_C)
    rc_r, _ = run_file(R_BIN, OUT_R)
    if rc_c != 0 or rc_r != 0:
        print(f"non-zero exit: C={rc_c} R={rc_r}")
        return 1
    with open(OUT_C, "rb") as f:
        c_bytes = f.read()
    with open(OUT_R, "rb") as f:
        r_bytes = f.read()
    identical = c_bytes == r_bytes
    print(f"output identical: {identical} (C={len(c_bytes)} B, R={len(r_bytes)} B)")
    if not identical:
        return 1

    rows = []
    for mode, fn in (("file", None), ("pipe", None)):
        for name, binary in (("C", C_BIN), ("Rust", R_BIN)):
            times = []
            for _ in range(RUNS):
                if mode == "file":
                    rc, dt = run_file(binary, OUT_C if name == "C" else OUT_R)
                else:
                    rc, dt = run_pipe(binary)
                if rc != 0:
                    print(f"{name} {mode}: exit {rc}")
                    return 1
                times.append(dt)
            med = statistics.median(times)
            mn = min(times)
            rows.append((mode, name, med, mn, LINES / med))
            print(f"{mode:4s} {name:4s} median={med:.4f}s min={mn:.4f}s lines/s={LINES / med:.0f}")

    with open(CSV, "w") as f:
        f.write("mode,binary,median_seconds,min_seconds,lines_per_second\n")
        for mode, name, med, mn, lps in rows:
            f.write(f"{mode},{name},{med:.6f},{mn:.6f},{lps:.0f}\n")
    for mode in ("file", "pipe"):
        c = next(r for r in rows if r[0] == mode and r[1] == "C")
        r = next(r for r in rows if r[0] == mode and r[1] == "Rust")
        print(f"{mode}: speedup C/Rust (median) = {c[2] / r[2]:.3f}")
    print(f"csv -> {CSV}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
