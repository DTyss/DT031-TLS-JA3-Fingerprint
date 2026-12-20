"""Chạy lại toàn bộ pipeline phân tích (sau khi đã có data/raw) và ghi log có thời gian.

Dùng: python scripts/run_all.py [--with-references] [--with-benchmark]
  mặc định: trích xuất 3 bộ dữ liệu -> hợp nhất -> manifest check -> E1–E5 -> F1–F5 -> hình
            -> tổng hợp số liệu -> docs/06 -> pytest
  --with-references : thêm đối chiếu tshark/pyja3 và so khớp lại log Zeek đã có (--reparse)
  --with-benchmark  : thêm đo chi phí trích xuất (3 lần)
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY = sys.executable


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONWARNINGS="ignore", MSYS_NO_PATHCONV="1")
    steps = [
        ["-m", "ja3lab.extract", "--dataset", "zeek", "--root", "data/raw/zeek/testing/btest/Traces",
         "--out", "data/processed/zeek_clienthellos.csv"],
        ["-m", "ja3lab.extract", "--dataset", "ja4", "--root", "data/raw/ja4/pcap",
         "--out", "data/processed/ja4_clienthellos.csv"],
        ["-m", "ja3lab.extract", "--dataset", "lab", "--root", "data/raw/lab",
         "--out", "data/processed/lab_clienthellos.csv"],
        ["scripts/build_manifest.py", "--check"],
        ["scripts/build_dataset.py"],
    ]
    if "--with-references" in sys.argv:
        steps += [["scripts/crosscheck_references.py"],
                  ["scripts/run_zeek_reference.py", "zeek", "ja4", "lab", "--reparse"]]
    if "--with-benchmark" in sys.argv:
        steps += [["scripts/benchmark_extraction.py"]]
    steps += [["experiments/run_experiments.py"], ["experiments/run_final.py"], ["experiments/make_figures.py"],
              ["experiments/make_figures_final.py"], ["scripts/export_summary.py"], ["scripts/make_results_md.py"],
              ["-m", "pytest"]]
    log = ROOT / "experiments/logs" / f"run_all_{time.strftime('%Y%m%d_%H%M%S')}.log"
    with open(log, "w", encoding="utf-8") as lf:
        for s in steps:
            t0 = time.perf_counter()
            lf.write(f"\n$ python {' '.join(s)}\n")
            lf.flush()
            p = subprocess.run([PY, *s], cwd=ROOT, env=env, stdout=lf, stderr=subprocess.STDOUT)
            dt = time.perf_counter() - t0
            msg = f"[{'OK' if p.returncode == 0 else 'LỖI'}] {' '.join(s)[:80]}  ({dt:.1f}s)"
            print(msg)
            lf.write(msg + "\n")
            if p.returncode != 0:
                print("Dừng. Xem log:", log)
                return p.returncode
    print("Log:", log)
    return 0


if __name__ == "__main__":
    sys.exit(main())
