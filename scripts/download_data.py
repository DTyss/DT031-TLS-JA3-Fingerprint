"""Tải và ghim phiên bản dữ liệu công khai cho DT031.

Nguồn (xem docs/02_data_card.md):
  1. zeek/zeek  testing/btest/Traces  (Zeek sample PCAP resources, BSD-3-Clause)
  2. FoxIO-LLC/ja4  pcap/ + snapshot kết quả chuẩn + ja4plus-mapping.csv
  3. abuse.ch SSLBL  ja3_fingerprints.csv  (CTI, CC0)

Mỗi repo được lấy bằng shallow + sparse fetch ở đúng commit SHA ghim trong
config/experiment.yaml nên chạy lại ở ngày khác vẫn ra cùng tập tệp.
Sau khi tải, gọi build_manifest.py để sinh data/manifest.csv (SHA-256).

Chạy:  python scripts/download_data.py
"""
from __future__ import annotations

import datetime as dt
import json
import subprocess
import sys
import urllib.request
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data" / "raw"


def run(cmd: list[str], cwd: Path | None = None) -> None:
    print("  $", " ".join(cmd))
    subprocess.run(cmd, cwd=cwd, check=True)


def sparse_fetch(url: str, sha: str, paths: list[str], dest: Path) -> None:
    """Lấy đúng các đường dẫn `paths` của repo `url` tại commit `sha`."""
    if (dest / ".git").exists():
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=dest,
                              capture_output=True, text=True).stdout.strip()
        if head == sha:
            print(f"[skip] {dest.name} đã ở commit {sha[:12]}")
            return
    dest.mkdir(parents=True, exist_ok=True)
    if not (dest / ".git").exists():
        run(["git", "init", "-q"], cwd=dest)
        run(["git", "remote", "add", "origin", url], cwd=dest)
    run(["git", "sparse-checkout", "init", "--no-cone"], cwd=dest)
    run(["git", "sparse-checkout", "set", "--no-cone", *paths], cwd=dest)
    run(["git", "fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", sha], cwd=dest)
    run(["git", "checkout", "-q", "FETCH_HEAD"], cwd=dest)


def fetch_file(url: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": "DT031-research/1.0"})
    with urllib.request.urlopen(req, timeout=60) as r:
        dest.write_bytes(r.read())
    print(f"  saved {dest.relative_to(ROOT)} ({dest.stat().st_size} B)")


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    cfg = yaml.safe_load((ROOT / "config" / "experiment.yaml").read_text(encoding="utf-8"))
    src = cfg["data_sources"]
    log = {"downloaded_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
           "sources": {}}

    z = src["zeek"]
    print(f"[1/3] Zeek traces @ {z['commit'][:12]}")
    sparse_fetch(z["repo"], z["commit"], z["paths"], RAW / "zeek")
    log["sources"]["zeek"] = z

    j = src["ja4"]
    print(f"[2/3] FoxIO JA4 @ {j['commit'][:12]}")
    sparse_fetch(j["repo"], j["commit"], j["paths"], RAW / "ja4")
    log["sources"]["ja4"] = j

    s = src["sslbl"]
    print("[3/3] abuse.ch SSLBL JA3 blacklist")
    fetch_file(s["url"], RAW / "cti" / "sslbl_ja3_fingerprints.csv")
    log["sources"]["sslbl"] = s

    (RAW / "download_log.json").write_text(json.dumps(log, indent=2, ensure_ascii=False),
                                           encoding="utf-8")
    print("Xong. Tiếp theo: python scripts/build_manifest.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
