"""Đối chiếu bộ trích xuất ja3lab với hai cài đặt tham chiếu độc lập.

  * tshark (Wireshark >= 4.2 tự tính tls.handshake.ja3 / ja4)
  * pyja3 = ja3.py gốc của Salesforce (baseline trích xuất, không ghép TCP)

Ra: experiments/results/crosscheck/{tshark,pyja3}_*.csv và summary.json
Dùng: python scripts/crosscheck_references.py
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from ja3lab.extract import is_capture  # noqa: E402

OUT = ROOT / "experiments" / "results" / "crosscheck"
TSHARK = shutil.which("tshark") or r"C:\Program Files\Wireshark\tshark.exe"
DATASETS = {
    "zeek": ROOT / "data/raw/zeek/testing/btest/Traces",
    "ja4": ROOT / "data/raw/ja4/pcap",
    "lab": ROOT / "data/raw/lab",
}
TS_FIELDS = ["frame.protocols", "tcp.stream", "ip.src", "ipv6.src", "tcp.srcport", "ip.dst", "ipv6.dst",
             "tcp.dstport", "tls.handshake.ja3", "tls.handshake.ja3_full",
             "tls.handshake.ja4", "tls.handshake.ja4_r"]


def tshark_version() -> str:
    out = subprocess.run([TSHARK, "--version"], capture_output=True, text=True).stdout
    return out.splitlines()[0] if out else "unknown"


def run_tshark(pcap: Path) -> list[dict]:
    cmd = [TSHARK, "-r", str(pcap), "-n", "-Y", "tls.handshake.type == 1", "-T", "fields",
           "-E", "separator=\t", "-E", "occurrence=a", "-E", "aggregator=|"]
    for f in TS_FIELDS:
        cmd += ["-e", f]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    rows = []
    for line in p.stdout.splitlines():
        v = line.split("\t")
        v += [""] * (len(TS_FIELDS) - len(v))
        d = dict(zip(TS_FIELDS, v))
        src = (d["ip.src"] or d["ipv6.src"]).split("|")[-1]   # lớp trong cùng nếu tunnel
        dst = (d["ip.dst"] or d["ipv6.dst"]).split("|")[-1]
        ja3s = d["tls.handshake.ja3"].split("|")
        ja4s = d["tls.handshake.ja4"].split("|")
        for i, (a, b) in enumerate(zip(ja3s, ja4s)):
            rows.append({"transport": "udp" if ":udp:" in d["frame.protocols"] else "tcp",
                         "tstream": int(d["tcp.stream"].split("|")[-1] or -1) if d["tcp.stream"] else -1,
                         "client_ip": src, "client_port": int(d["tcp.srcport"].split("|")[-1] or 0),
                         "server_ip": dst, "server_port": int(d["tcp.dstport"].split("|")[-1] or 0),
                         "ts_ja3": a, "ts_ja4": b})
    return rows


def run_pyja3(pcap: Path) -> list[dict]:
    import ja3.ja3 as sf
    import dpkt
    opener = __import__("gzip").open if pcap.suffix == ".gz" else open
    try:
        with opener(pcap, "rb") as fh:
            try:
                cap = dpkt.pcap.Reader(fh)
            except ValueError:
                fh.seek(0)
                cap = dpkt.pcapng.Reader(fh)
            res = sf.process_pcap(cap, any_port=True)
    except Exception as exc:                    # pyja3 dừng hẳn khi gặp gói lạ
        return [{"error": repr(exc)[:200]}]
    return [{"client_ip": r["source_ip"], "client_port": r["source_port"],
             "server_ip": r["destination_ip"], "server_port": r["destination_port"],
             "sf_ja3": r["ja3_digest"]} for r in res]


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    OUT.mkdir(parents=True, exist_ok=True)
    sp = OUT / "summary.json"
    summary = json.loads(sp.read_text(encoding="utf-8")) if sp.exists() else {"datasets": {}}
    summary["tshark"] = tshark_version()
    only = [a for a in sys.argv[1:] if not a.startswith("--")] or list(DATASETS)
    for name, root in DATASETS.items():
        if name not in only:
            continue
        ours = pd.read_csv(ROOT / f"data/processed/{name}_clienthellos.csv")
        ts_rows, sf_rows = [], []
        t_ts = t_sf = 0.0
        files = sorted(p for p in root.rglob("*") if is_capture(p))
        for p in files:
            rel = p.relative_to(root).as_posix()
            t0 = time.perf_counter()
            for r in run_tshark(p):
                ts_rows.append({"pcap": rel, **r})
            t_ts += time.perf_counter() - t0
            t0 = time.perf_counter()
            for r in run_pyja3(p):
                sf_rows.append({"pcap": rel, **r})
            t_sf += time.perf_counter() - t0
        key = ["pcap", "client_ip", "client_port", "server_ip", "server_port"]
        ts = pd.DataFrame(ts_rows, columns=["pcap", "transport", *key[1:], "ts_ja3", "ts_ja4"])             if not ts_rows else pd.DataFrame(ts_rows)
        sf = pd.DataFrame(sf_rows) if sf_rows else pd.DataFrame(columns=[*key, "sf_ja3"])
        ts.to_csv(OUT / f"tshark_{name}.csv", index=False)
        sf.to_csv(OUT / f"pyja3_{name}.csv", index=False)

        # "occ" = thứ tự kết nối trên cùng 4-tuple (tái sử dụng cổng) để so khớp 1-1
        o1 = ours[ours.hello_index == 0].sort_values(["pcap", "stream"])[key + ["ja3", "ja4"]].copy()
        o1["occ"] = o1.groupby(key).cumcount()
        ts_udp = ts[ts.transport == "udp"] if len(ts) else ts
        ts = ts[ts.transport == "tcp"] if len(ts) else ts      # QUIC/DTLS ngoài phạm vi
        ts1 = ts.drop_duplicates(["pcap", "tstream"]).copy() if len(ts) else ts.assign(occ=[])
        if len(ts1):
            ts1["occ"] = ts1.groupby(key).cumcount()
        m = o1.merge(ts1, on=key + ["occ"], how="outer", indicator=True)
        both = m[m._merge == "both"]
        sf_ok = sf[sf["sf_ja3"].notna()].copy() if "sf_ja3" in sf else sf.iloc[0:0].copy()
        sf1 = sf_ok.drop_duplicates(key + ["sf_ja3"]).copy()
        sf1["occ"] = sf1.groupby(key).cumcount() if len(sf1) else []
        m2 = o1.merge(sf1, on=key + ["occ"], how="outer", indicator=True)
        both2 = m2[m2._merge == "both"]
        d = {
            "files": len(files),
            "ours_streams_with_clienthello": int(len(o1)),
            "tshark_tcp_streams_with_clienthello": int(len(ts1)),
            "tshark_udp_quic_clienthellos_out_of_scope": int(len(ts_udp)),
            "pyja3_streams_with_clienthello": int(len(sf1)),
            "pyja3_files_aborted": int(sf["error"].notna().sum()) if "error" in sf else 0,
            "matched_ours_tshark": int(len(both)),
            "only_ours_vs_tshark": int((m._merge == "left_only").sum()),
            "only_tshark": int((m._merge == "right_only").sum()),
            "ja3_agree_tshark": int((both.ja3 == both.ts_ja3).sum()),
            "ja4_agree_tshark": int((both.ja4 == both.ts_ja4).sum()),
            "matched_ours_pyja3": int(len(both2)),
            "ja3_agree_pyja3": int((both2.ja3 == both2.sf_ja3).sum()),
            "only_ours_vs_pyja3": int((m2._merge == "left_only").sum()),
            "only_pyja3": int((m2._merge == "right_only").sum()),
            "seconds_tshark": round(t_ts, 2), "seconds_pyja3": round(t_sf, 2),
        }
        summary["datasets"][name] = d
        m.to_csv(OUT / f"merge_tshark_{name}.csv", index=False)
        m2.to_csv(OUT / f"merge_pyja3_{name}.csv", index=False)
        print(name, json.dumps(d, ensure_ascii=False))
    (OUT / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False),
                                      encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
