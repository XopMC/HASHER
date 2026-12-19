#!/usr/bin/env python3
"""Строит markdown-таблицу по benchmarks/compare-micro.csv (+ e2e.csv)."""
import csv
import math
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MICRO = os.path.join(HERE, "compare-micro.csv")
E2E = os.path.join(HERE, "e2e.csv")


def main():
    rows = []
    with open(MICRO) as f:
        for r in csv.DictReader(f):
            c = float(r["c_seconds"])
            rs = float(r["rust_seconds"])
            rows.append((r["algorithm"], int(r["size"]), int(r["rounds"]), c, rs, c / rs))
    rows.sort(key=lambda x: x[5])
    ratios = [x[5] for x in rows]
    faster = sum(1 for x in ratios if x > 1.0)
    gmean = math.exp(sum(math.log(x) for x in ratios) / len(ratios))
    print(f"algorithms: {len(rows)}, Rust faster: {faster}/{len(rows)}, "
          f"min C/R: {min(ratios):.3f}, max C/R: {max(ratios):.3f}, "
          f"geomean C/R: {gmean:.3f}")
    print()
    print("| algorithm | C, s | Rust, s | C/Rust |")
    print("|---|---:|---:|---:|")
    for alg, size, rounds, c, rs, sp in rows:
        print(f"| {alg} | {c:.4f} | {rs:.4f} | {sp:.3f} |")
    if os.path.exists(E2E):
        print()
        print("### End-to-end")
        print()
        with open(E2E) as f:
            erows = list(csv.DictReader(f))
        for mode in ("file", "pipe"):
            c = next(x for x in erows if x["mode"] == mode and x["binary"] == "C")
            r = next(x for x in erows if x["mode"] == mode and x["binary"] == "Rust")
            print(f"- {mode}: C {float(c['median_seconds']):.4f}s, "
                  f"Rust {float(r['median_seconds']):.4f}s, "
                  f"C/Rust {float(c['median_seconds']) / float(r['median_seconds']):.3f}, "
                  f"lines/s C {c['lines_per_second']}, Rust {r['lines_per_second']}")


if __name__ == "__main__":
    sys.exit(main())
