"""Hợp nhất 3 bộ dữ liệu, gán nhãn, khử trùng lặp và thống kê chất lượng dữ liệu (EDA).

Vào : data/processed/{zeek,ja4,lab}_clienthellos.csv, data/raw/lab/jobs.csv,
      data/labels/public_labels.csv
Ra  : data/processed/clienthellos_all.csv   (bảng phân tích chính)
      data/processed/dedup_log.csv
      experiments/results/eda/*.csv, data_quality.json
"""
from __future__ import annotations

import fnmatch
import json
import re
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
PROC = ROOT / "data" / "processed"
EDA = ROOT / "experiments" / "results" / "eda"
ORDER = ["zeek", "ja4", "lab"]
LABEL_COLS = ["family", "app", "version", "stack", "role", "label_source", "confidence"]


def label_public(df: pd.DataFrame) -> pd.DataFrame:
    rules = pd.read_csv(ROOT / "data/labels/public_labels.csv", dtype=str).fillna("")
    out = []
    for r in df.itertuples(index=False):
        lab = {"family": "unknown", "app": "", "version": "", "stack": "", "role": "unknown",
               "label_source": "none", "confidence": "none", "label_rule": -1}
        for i, rule in rules.iterrows():
            if rule.dataset != r.dataset or not fnmatch.fnmatch(r.pcap, rule.pcap_glob):
                continue
            if rule.ja4_regex and not re.match(rule.ja4_regex, r.ja4):
                continue
            lab = {"family": rule.family, "app": rule.app, "version": rule.version,
                   "stack": rule.stack, "role": rule.role, "label_source": rule.source,
                   "confidence": rule.confidence, "label_rule": i}
            break
        out.append(lab)
    return pd.concat([df.reset_index(drop=True), pd.DataFrame(out)], axis=1)


def label_lab(df: pd.DataFrame) -> pd.DataFrame:
    jobs = pd.read_csv(ROOT / "data/raw/lab/jobs.csv", dtype={"version": str})
    jobs["pcap"] = jobs.job_id + ".pcap"
    j = jobs.rename(columns={"tls_library": "stack"})[
        ["pcap", "job_id", "family", "app", "version", "stack", "role", "lib_detail"]]
    df = df.merge(j, on="pcap", how="left")
    df["label_source"] = "lab-ground-truth"
    df["confidence"] = "exact"
    return df


def dedup(df: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Trùng lặp = cùng 4-tuple, cùng thời điểm (ms), cùng JA3 và chỉ số hello.

    Bắt được các trace Zeek/FoxIO được sinh lại từ cùng một bản bắt gói
    (ví dụ tls-sni.pcapng ≡ tls-handshake.pcapng, tls1.2*.pcap)."""
    df = df.copy()
    df["_ord"] = df.dataset.map({d: i for i, d in enumerate(ORDER)})
    df = df.sort_values(["_ord", "pcap", "stream", "hello_index"]).reset_index(drop=True)
    key = ["client_ip", "client_port", "server_ip", "server_port", "ts_ms", "ja3", "hello_index"]
    df["ts_ms"] = (df.ts * 1000).round().astype("int64")
    dup = df.duplicated(key, keep="first")
    first = df[~dup].set_index(key)
    log = df[dup][["dataset", "pcap", "stream", *key]].copy()
    log["kept_pcap"] = [first.loc[tuple(r)].pcap if tuple(r) in first.index else ""
                        for r in df[dup][key].itertuples(index=False)]
    return df[~dup].drop(columns=["_ord"]), log


def quality(df_all: pd.DataFrame, df: pd.DataFrame, dups: pd.DataFrame) -> dict:
    q = {}
    for ds in ORDER:
        a, d = df_all[df_all.dataset == ds], df[df.dataset == ds]
        fs = pd.read_csv(PROC / f"{ds}_clienthellos_filestats.csv")
        er = pd.read_csv(PROC / f"{ds}_clienthellos_errors.csv")
        q[ds] = {
            "files": int(len(fs)), "packets": int(fs.get("packets", pd.Series([0])).sum()),
            "tcp_streams": int(fs.get("streams", pd.Series([0])).sum()),
            "files_with_clienthello": int(d.pcap.nunique()),
            "clienthellos_raw": int(len(a)), "duplicates_removed": int((dups.dataset == ds).sum()),
            "clienthellos": int(len(d)), "parse_errors": int(len(er)),
            "sslv2_hellos": int(fs.get("sslv2_hellos", pd.Series([0])).sum()),
            "unique_ja3": int(d.ja3.nunique()), "unique_ja3n": int(d.ja3n.nunique()),
            "unique_ja4": int(d.ja4.nunique()),
            "with_grease_pct": round(100 * d.has_grease.mean(), 1) if len(d) else 0,
            "with_sni_pct": round(100 * (d.sni.fillna("") != "").mean(), 1) if len(d) else 0,
            "multi_segment_pct": round(100 * (d.ch_segments > 1).mean(), 1) if len(d) else 0,
            "tls_version_dist": d.tls_version.astype(str).value_counts().to_dict(),
            "role_dist": d.role.value_counts().to_dict(),
            "confidence_dist": d.confidence.value_counts().to_dict(),
            "year_min": int(pd.to_datetime(d.ts, unit="s").dt.year.min()) if len(d) else None,
            "year_max": int(pd.to_datetime(d.ts, unit="s").dt.year.max()) if len(d) else None,
        }
    lab = df[df.dataset == "lab"]
    if len(lab):
        vc = lab.role.value_counts()
        q["lab"]["imbalance_benign_to_anomalous"] = round(vc.get("benign", 0) / max(vc.get("anomalous", 1), 1), 2)
    q["all"] = {"clienthellos": int(len(df)), "unique_ja3": int(df.ja3.nunique()),
                "unique_ja4": int(df.ja4.nunique()),
                "labelled_known_role": int(df.role.isin(["benign", "anomalous"]).sum())}
    return q


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    parts = []
    for ds in ORDER:
        p = PROC / f"{ds}_clienthellos.csv"
        if not p.exists():
            print("thiếu", p)
            continue
        d = pd.read_csv(p, dtype={"sni": str, "alpn": str, "ciphers": str, "extensions": str,
                                  "groups": str, "sig_algs": str, "supported_versions": str,
                                  "ec_point_formats": str, "key_share_groups": str,
                                  "tls_version": str})
        d = label_lab(d) if ds == "lab" else label_public(d)
        parts.append(d)
    df_all = pd.concat(parts, ignore_index=True)
    for c in ("ciphers", "extensions", "groups", "sig_algs", "supported_versions",
              "ec_point_formats", "key_share_groups", "sni", "alpn"):
        df_all[c] = df_all[c].fillna("")
    df, dups = dedup(df_all)
    df["session_id"] = df.dataset + ":" + df.pcap + ":" + df.stream.astype(str) + ":" + df.hello_index.astype(str)
    df["source_id"] = df.dataset + ":" + np.where(df.dataset == "lab", df.get("job_id", df.pcap), df.pcap)
    df["year"] = pd.to_datetime(df.ts, unit="s").dt.year
    df["ja4_ab"] = df.ja4.str.rsplit("_", n=1).str[0]
    df.to_csv(PROC / "clienthellos_all.csv", index=False)
    dups.to_csv(PROC / "dedup_log.csv", index=False)

    EDA.mkdir(parents=True, exist_ok=True)
    q = quality(df_all, df, dups)
    (EDA / "data_quality.json").write_text(json.dumps(q, indent=2, ensure_ascii=False), encoding="utf-8")
    fam = (df.groupby(["dataset", "role", "family"]).agg(sessions=("ja3", "size"),
           ja3=("ja3", "nunique"), ja3n=("ja3n", "nunique"), ja4=("ja4", "nunique"))
           .reset_index().sort_values(["dataset", "role", "sessions"], ascending=[True, True, False]))
    fam.to_csv(EDA / "family_summary.csv", index=False)
    for ds, v in q.items():
        print(ds, json.dumps(v, ensure_ascii=False)[:400])
    return 0


if __name__ == "__main__":
    sys.exit(main())
