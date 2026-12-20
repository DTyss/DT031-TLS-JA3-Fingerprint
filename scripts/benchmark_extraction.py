"""Đo chi phí trích xuất (>= 3 lần chạy): thời gian, bộ nhớ đỉnh, gói/giây, ClientHello/giây.

So sánh ja3lab (có ghép TCP) với pyja3 (Salesforce, từng gói). tshark/Zeek được đo
riêng trong crosscheck_references.py / run_zeek_reference.py (chi phí khởi động tiến trình).
Ra: experiments/results/perf/extraction_benchmark.csv
"""
from __future__ import annotations

import gc
import platform
import sys
import time
import tracemalloc
from pathlib import Path

import pandas as pd
import psutil

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))
from ja3lab.extract import extract_tree, is_capture  # noqa: E402
from crosscheck_references import run_pyja3  # noqa: E402

DATASETS = {"zeek": ROOT / "data/raw/zeek/testing/btest/Traces",
            "ja4": ROOT / "data/raw/ja4/pcap",
            "lab": ROOT / "data/raw/lab"}
RUNS = 3


def measure(fn):
    gc.collect()
    tracemalloc.start()
    t0 = time.perf_counter()
    out = fn()
    dt = time.perf_counter() - t0
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    return out, dt, peak


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    import warnings
    warnings.filterwarnings("ignore")
    rows = []
    hw = {"cpu": platform.processor(), "cores": psutil.cpu_count(logical=True),
          "ram_gb": round(psutil.virtual_memory().total / 2**30, 1),
          "python": platform.python_version(), "os": platform.platform()}
    for name, root in DATASETS.items():
        if not root.exists():
            continue
        files = sorted(p for p in root.rglob("*") if is_capture(p))
        for run in range(RUNS):
            (recs, errs, stats), dt, peak = measure(lambda: extract_tree(root, name, files=files))
            pk = sum(s.get("packets", 0) for s in stats)
            rows.append({"dataset": name, "tool": "ja3lab", "run": run, "files": len(files),
                         "packets": pk, "clienthellos": len(recs), "seconds": dt,
                         "pkts_per_s": pk / dt, "hellos_per_s": len(recs) / dt,
                         "peak_mib": peak / 2**20})
            res, dt, peak = measure(lambda: [r for p in files for r in run_pyja3(p)])
            n = sum(1 for r in res if "sf_ja3" in r)
            rows.append({"dataset": name, "tool": "pyja3", "run": run, "files": len(files),
                         "packets": pk, "clienthellos": n, "seconds": dt,
                         "pkts_per_s": pk / dt, "hellos_per_s": n / dt, "peak_mib": peak / 2**20})
            print(name, run, f"ja3lab {rows[-2]['seconds']:.2f}s  pyja3 {rows[-1]['seconds']:.2f}s")
    out = ROOT / "experiments/results/perf"
    out.mkdir(parents=True, exist_ok=True)
    df = pd.DataFrame(rows)
    for k, v in hw.items():
        df[k] = v
    df.to_csv(out / "extraction_benchmark.csv", index=False)
    print(df.groupby(["dataset", "tool"])[["seconds", "pkts_per_s", "hellos_per_s", "peak_mib"]]
          .agg(["mean", "std"]).round(2).to_string())
    return 0


if __name__ == "__main__":
    sys.exit(main())
