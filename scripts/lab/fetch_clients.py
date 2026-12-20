"""Tải các client TLS nhiều phiên bản (nguồn chính thức) vào tools/ của project và ghi checksum.

Dùng:  python scripts/lab/fetch_clients.py
Ra:    tools/<kind>/<version>/...   và   tools/tools_manifest.csv (sha256 của zip)
"""
from __future__ import annotations

import csv
import hashlib
import sys
import urllib.request
import zipfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def node_shasums(version: str) -> dict[str, str]:
    url = f"https://nodejs.org/dist/v{version}/SHASUMS256.txt"
    txt = urllib.request.urlopen(url, timeout=60).read().decode()
    return {line.split()[1]: line.split()[0] for line in txt.splitlines() if line.strip()}


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    cfg = yaml.safe_load((ROOT / "config" / "lab_clients.yaml").read_text(encoding="utf-8"))
    rows = []
    for kind, versions in cfg["downloads"].items():
        for version, url in versions.items():
            dest = TOOLS / kind / version
            zpath = TOOLS / "_zips" / f"{kind}-{version}.zip"
            zpath.parent.mkdir(parents=True, exist_ok=True)
            if not zpath.exists():
                print(f"[get] {kind} {version} <- {url}")
                urllib.request.urlretrieve(url, zpath)
            digest = sha256(zpath)
            verified = "n/a"
            if kind == "node":
                expected = node_shasums(version).get(Path(url).name)
                verified = "ok" if expected == digest else f"MISMATCH (expected {expected})"
                if expected != digest:
                    print(f"  !! checksum mismatch for {zpath.name}")
                    return 1
            if not dest.exists():
                with zipfile.ZipFile(zpath) as z:
                    z.extractall(dest)
            rows.append({"kind": kind, "version": version, "url": url, "zip": zpath.name,
                         "bytes": zpath.stat().st_size, "sha256": digest,
                         "vendor_checksum": verified})
            print(f"  {kind:22s} {version:16s} {zpath.stat().st_size / 2**20:7.1f} MiB  {digest[:16]}  {verified}")
    with open(TOOLS / "tools_manifest.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    return 0


if __name__ == "__main__":
    sys.exit(main())
