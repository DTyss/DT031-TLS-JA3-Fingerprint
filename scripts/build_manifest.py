"""Sinh data/manifest.csv: SHA-256, kích thước, nguồn, commit cho mọi tệp capture thô.

Dùng: python scripts/build_manifest.py        (tạo mới)
      python scripts/build_manifest.py --check (xác minh lại, báo tệp sai lệch)
"""
from __future__ import annotations

import csv
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from ja3lab.extract import is_capture  # noqa: E402

RAW = ROOT / "data" / "raw"
MANIFEST = ROOT / "data" / "manifest.csv"


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def rows():
    log = json.loads((RAW / "download_log.json").read_text(encoding="utf-8"))
    commits = {k: v.get("commit", "") for k, v in log["sources"].items()}
    for ds, sub in (("zeek", "zeek/testing/btest/Traces"), ("ja4", "ja4/pcap"), ("lab", "lab")):
        base = RAW / sub
        if not base.exists():
            continue
        for p in sorted(x for x in base.rglob("*") if is_capture(x) and not x.name.startswith("_")):
            yield {"dataset": ds, "path": p.relative_to(RAW).as_posix(), "bytes": p.stat().st_size,
                   "sha256": sha256(p), "source_commit": commits.get(ds, "self-generated")}
    for p in sorted((RAW / "cti").glob("*")):
        yield {"dataset": "cti", "path": p.relative_to(RAW).as_posix(), "bytes": p.stat().st_size,
               "sha256": sha256(p), "source_commit": log["downloaded_at_utc"]}


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    if "--check" in sys.argv:
        with open(MANIFEST, encoding="utf-8") as f:
            ref = {r["path"]: r["sha256"] for r in csv.DictReader(f)}
        bad = [p for p, h in ref.items() if not (RAW / p).exists() or sha256(RAW / p) != h]
        print(f"{len(ref) - len(bad)}/{len(ref)} tệp khớp manifest")
        for p in bad:
            print("  SAI LỆCH:", p)
        return 1 if bad else 0
    data = list(rows())
    with open(MANIFEST, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(data[0]))
        w.writeheader()
        w.writerows(data)
    by = {}
    for r in data:
        by.setdefault(r["dataset"], [0, 0])
        by[r["dataset"]][0] += 1
        by[r["dataset"]][1] += r["bytes"]
    for k, (n, b) in by.items():
        print(f"{k:5s} {n:4d} tệp {b / 2**20:8.2f} MiB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
