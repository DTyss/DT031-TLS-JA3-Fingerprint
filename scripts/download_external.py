"""Tải dữ liệu ngoài để kiểm tra khả năng tổng quát hoá (việc 4) vào data/raw/external/<tập>/.

CTU-13 (D012, Stratosphere): chỉ tải pcap lưu lượng botnet (công khai) của các kịch bản và pcap lưu lượng
bình thường của kịch bản 10; KHÔNG tải tệp thực thi mã độc (*.exe.zip) và bỏ 3 pcap quá lớn
(kịch bản 4 bản 4,8 GB, kịch bản 10 bản 66 GB, kịch bản 11 bản 4,0 GB).
CIC-IDS2017 (D004) và CIRA-CIC-DoHBrw-2020 (D008) bắt buộc điền form đăng ký nên người dùng tự tải,
rồi đặt tệp vào data/raw/external/cicids2017/ và data/raw/external/dohbrw2020/.

Dùng:  python scripts/download_external.py ctu13
Ra:    data/raw/external/ctu13/*.pcap + MANIFEST.sha256
"""
from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "raw" / "external"
BASE = "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-{}/{}"
CTU13 = [  # (số thư mục, tệp pcap, kịch bản CTU-13, họ botnet)
    (42, "botnet-capture-20110810-neris.pcap", 1, "Neris"),
    (43, "botnet-capture-20110811-neris.pcap", 2, "Neris"),
    (44, "botnet-capture-20110812-rbot.pcap", 3, "Rbot"),
    (45, "botnet-capture-20110815-rbot-dos.pcap", 4, "Rbot"),
    (45, "botnet-capture-20110815-rbot-dos-icmp.pcap", 4, "Rbot"),
    (46, "botnet-capture-20110815-fast-flux.pcap", 5, "Virut"),
    (47, "botnet-capture-20110816-donbot.pcap", 6, "DonBot"),
    (48, "botnet-capture-20110816-sogou.pcap", 7, "Sogou"),
    (49, "botnet-capture-20110816-qvod.pcap", 8, "Murlo"),
    (50, "botnet-capture-20110817-bot.pcap", 9, "Neris"),
    (50, "normal-capture-20110817.pcap", 9, "normal"),
    (53, "botnet-capture-20110819-bot.pcap", 12, "NSIS.ay"),
    (54, "botnet-capture-20110815-fast-flux-2.pcap", 13, "Virut"),
]


def fetch(url: str, dst: Path) -> str:
    h = hashlib.sha256()
    tmp = dst.with_suffix(dst.suffix + ".part")
    with requests.get(url, stream=True, timeout=120, headers={"User-Agent": "dataset-download"}) as r:
        r.raise_for_status()
        with open(tmp, "wb") as f:
            for chunk in r.iter_content(1 << 20):
                f.write(chunk)
                h.update(chunk)
    tmp.replace(dst)
    return h.hexdigest()


def ctu13() -> None:
    d = OUT / "ctu13"
    d.mkdir(parents=True, exist_ok=True)
    lines = []
    for num, name, sc, fam in CTU13:
        dst = d / f"s{sc:02d}_{name}"
        if dst.exists():
            digest = hashlib.sha256(dst.read_bytes()).hexdigest()
        else:
            print("tải", name, flush=True)
            digest = fetch(BASE.format(num, name), dst)
        lines.append(f"{digest}  {dst.name}  scenario={sc} family={fam} source={BASE.format(num, name)}")
        print(f"  {dst.name}: {dst.stat().st_size / 2**20:.1f} MiB", flush=True)
    (d / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    for what in sys.argv[1:] or ["ctu13"]:
        {"ctu13": ctu13}[what]()
