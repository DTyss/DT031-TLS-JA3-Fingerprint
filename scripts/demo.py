"""Demo: phân tích một pcap bất kỳ và phân loại từng ClientHello.

Hồ sơ nền = các job LAB huấn luyện của kịch bản S1 (client "đã biết" của tổ chức).
Dùng:  python scripts/demo.py <tệp.pcap> [--tau 0.25]
Ví dụ: python scripts/demo.py data/raw/lab/anom_raw_randomized.pcap
       python scripts/demo.py data/raw/lab/chromium_hs_153.pcap
       python scripts/demo.py data/raw/zeek/testing/btest/Traces/tls/heartbleed.pcap
"""
from __future__ import annotations

import argparse
import sys
import warnings
from pathlib import Path

import pandas as pd
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from ja3lab.detection import HashNovelty, SimilarityTwoTier  # noqa: E402
from ja3lab.extract import extract_pcap  # noqa: E402

warnings.filterwarnings("ignore")


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap", type=Path)
    ap.add_argument("--tau", type=float)
    a = ap.parse_args()
    cfg = yaml.safe_load((ROOT / "config/experiment.yaml").read_text(encoding="utf-8"))
    tau = a.tau if a.tau is not None else cfg["detection"]["novel_threshold"]
    df = pd.read_csv(ROOT / "data/processed/clienthellos_all.csv", dtype=str, keep_default_na=False)
    train = df[df.job_id.isin(cfg["scenarios"]["S1_temporal"]["train_jobs"])].to_dict("records")
    sim = SimilarityTwoTier(tau, cfg["clustering"]["feature_weights"]).fit(train)
    j3 = HashNovelty("ja3").fit(train)
    j4 = HashNovelty("ja4").fit(train)

    recs, errs, st = extract_pcap(a.pcap, "demo", a.pcap.name)
    print(f"{a.pcap.name}: {st['packets']} gói, {st['streams']} luồng, {len(recs)} ClientHello, "
          f"{len(errs)} lỗi. Hồ sơ nền: {len(train)} phiên / {len(sim.profiles)} profile (τ = {tau})\n")
    if not recs:
        return 0
    rows = []
    for r in recs:
        r = {k: ("" if v is None else str(v)) for k, v in r.items()}
        d = sim.decide(r)
        rows.append({"#": f"{r['stream']}.{r['hello_index']}", "SNI": r["sni"][:24],
                     "JA3": r["ja3"][:12], "JA4": r["ja4"],
                     "JA3-mới": "CẢNH BÁO" if j3.decide(r).alert else "-",
                     "JA4-mới": "CẢNH BÁO" if j4.decide(r).alert else "-",
                     "2-tầng": d.status + (" → CẢNH BÁO" if d.alert else ""),
                     "d": f"{d.score:.3f}", "giống nhất": d.nearest_family})
    pd.set_option("display.width", 250)
    print(pd.DataFrame(rows).to_string(index=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
