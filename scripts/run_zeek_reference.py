"""Chạy Zeek 9 (Docker, gói ja3 + FoxIO ja4) trên toàn bộ PCAP và so với ja3lab.

Yêu cầu: docker build -t dt031-zeek:1.0 docker/zeek
Ra: experiments/results/crosscheck/zeek_ssl_<dataset>.csv, zeek_summary.json
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "experiments" / "results" / "crosscheck"
IMAGE = "dt031-zeek:1.0"
DATASETS = {"zeek": ROOT / "data/raw/zeek/testing/btest/Traces",
            "ja4": ROOT / "data/raw/ja4/pcap",
            "lab": ROOT / "data/raw/lab"}

# Chạy bên trong container: mỗi pcap -> một thư mục log JSON
INNER = r"""
set -u
cd /out
find /pcaps -type f ! -name '_*' \( -name '*.pcap' -o -name '*.pcapng' -o -name '*.trace' -o -name '*.cap' -o -name '*.pcap.gz' -o -name '*.pcapng.gz' \) | sort | while read -r f; do
  rel="${f#/pcaps/}"
  d="/out/logs/$(echo "$rel" | tr '/' '__')"
  mkdir -p "$d"; cd "$d"
  src="$f"
  case "$f" in *.gz) zcat "$f" > /tmp/in.pcap; src=/tmp/in.pcap;; esac
  zeek -C -r "$src" local packages LogAscii::use_json=T >/dev/null 2>zeek.err || true
  echo "$rel" > source.txt
  cd /out
done
"""


def run(name: str, root: Path, reparse: bool = False) -> pd.DataFrame:
    out = OUT / f"zeek_{name}"
    out.mkdir(parents=True, exist_ok=True)
    if not reparse:
        env = dict(os.environ, MSYS_NO_PATHCONV="1")
        subprocess.run(["docker", "run", "--rm", "-v", f"{root.resolve()}:/pcaps:ro",
                        "-v", f"{out.resolve()}:/out", IMAGE, "bash", "-c", INNER],
                       check=True, env=env)
    rows = []
    for d in sorted((out / "logs").iterdir()):
        rel = (d / "source.txt").read_text().strip()
        ssl = d / "ssl.log"
        if not ssl.exists():
            continue
        proto = {}
        if (d / "conn.log").exists():
            for line in (d / "conn.log").read_text(encoding="utf-8", errors="replace").splitlines():
                c = json.loads(line)
                proto[c["uid"]] = c.get("proto", "")
        for line in ssl.read_text(encoding="utf-8", errors="replace").splitlines():
            r = json.loads(line)
            rows.append({"pcap": rel, "proto": proto.get(r["uid"], "?"), "zts": r.get("ts", 0.0),
                         "client_ip": r["id.orig_h"], "client_port": r["id.orig_p"],
                         "server_ip": r["id.resp_h"], "server_port": r["id.resp_p"],
                         "zk_version": r.get("version", ""), "zk_ja3": r.get("ja3", ""),
                         "zk_ja4": r.get("ja4", ""), "zk_ja3s": r.get("ja3s", ""),
                         "zk_ja4s": r.get("ja4s", "")})
    return pd.DataFrame(rows)


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    reparse = "--reparse" in sys.argv
    only = [a for a in sys.argv[1:] if not a.startswith("--")] or list(DATASETS)
    summary_path = OUT / "zeek_summary.json"
    summary = json.loads(summary_path.read_text(encoding="utf-8")) if summary_path.exists() else {}
    img = subprocess.run(["docker", "image", "inspect", IMAGE, "--format", "{{.Id}}"],
                         capture_output=True, text=True).stdout.strip()
    for name in only:
        root = DATASETS[name]
        if not root.exists():
            continue
        t0 = time.perf_counter()
        zk = run(name, root, reparse)
        elapsed = time.perf_counter() - t0 if not reparse else summary.get(name, {}).get("seconds_wall_docker")
        zk.to_csv(OUT / f"zeek_ssl_{name}.csv", index=False)
        ours = pd.read_csv(ROOT / f"data/processed/{name}_clienthellos.csv")
        key = ["pcap", "client_ip", "client_port", "server_ip", "server_port"]
        # Zeek ghi 1 dòng/kết nối (ja3 tính trên ClientHello của kết nối); "occ" tách các kết nối
        # tái sử dụng cùng 4-tuple theo thứ tự thời gian
        o = (ours.sort_values(["pcap", "stream", "hello_index"])
                 .drop_duplicates(["pcap", "stream"], keep="last").copy())
        o["occ"] = o.groupby(key).cumcount()
        zk_hello = zk[(zk.zk_ja3.fillna("").astype(str).str.len() == 32) & (zk.proto == "tcp")].copy()
        zk_hello = zk_hello.sort_values(["pcap", "zts"])
        zk_hello["occ"] = zk_hello.groupby(key).cumcount()
        m = o.merge(zk_hello, on=key + ["occ"], how="outer", indicator=True)
        both = m[m._merge == "both"]
        summary[name] = {
            "image_id": img,
            "seconds_wall_docker": round(elapsed, 2) if elapsed else None,
            "zeek_ssl_rows": int(len(zk)),
            "zeek_rows_with_ja3": int((zk.zk_ja3.fillna("").astype(str).str.len() == 32).sum()),
            "zeek_tcp_rows_with_ja3": int(len(zk_hello)),
            "zeek_udp_rows_with_ja3_out_of_scope": int(((zk.zk_ja3.fillna("").astype(str).str.len() == 32)
                                                        & (zk.proto == "udp")).sum()),
            "ours_streams": int(len(o)),
            "matched": int(len(both)),
            "only_ours": int((m._merge == "left_only").sum()),
            "only_zeek": int((m._merge == "right_only").sum()),
            "ja3_agree": int((both.ja3 == both.zk_ja3).sum()),
            "ja4_agree": int((both.ja4 == both.zk_ja4).sum()),
            "ja3s_agree_where_both": int(((both.ja3s == both.zk_ja3s) & both.ja3s.notna()).sum()),
        }
        m.to_csv(OUT / f"merge_zeek_{name}.csv", index=False)
        print(name, json.dumps(summary[name]))
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
