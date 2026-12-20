"""Integration test trên PCAP thật: đối chiếu với kết quả chuẩn của FoxIO, Zeek, tshark."""
import json
import re
from pathlib import Path

import pytest

from conftest import JA4_REPO, LAB, ROOT, ZEEK_TRACES, need
from ja3lab.extract import extract_pcap


def _one(path: Path):
    recs, errs, stats = extract_pcap(path, "t", path.name)
    return recs, errs, stats


@need(ZEEK_TRACES)
def test_chrome_kyber_hello_matches_zeek_reference():
    # Zeek 9.0.0 + gói ja3/ja4 cho đúng hai giá trị này trên cùng trace
    recs, errs, _ = _one(ZEEK_TRACES / "tls/chrome-1250-tls-x25519-kyber.pcap")
    assert not errs and len(recs) == 1
    assert recs[0]["ja3"] == "9d33d8206d4fec4c8b1423c728f4cd3c"
    assert recs[0]["ja4"] == "t13d1516h2_8daaf6152771_02713d6af862"
    assert recs[0]["ja4s"] == "t130200_1301_234ea6891581"
    assert "25497" in recs[0]["groups"].split("-")          # X25519Kyber768Draft00 = 0x6399


@need(ZEEK_TRACES)
def test_fragmented_handshake_and_hrr():
    recs, _, _ = _one(ZEEK_TRACES / "tls/tls-fragmented-handshake.pcap.gz")
    assert len(recs) == 1 and recs[0]["sni"] == "104.236.167.107"
    recs, _, _ = _one(ZEEK_TRACES / "tls/hrr.pcap")
    assert [r["hello_index"] for r in recs] == [0, 1]       # ClientHello thứ 2 sau HelloRetryRequest


@need(ZEEK_TRACES)
def test_non_tls_pcap_yields_no_hello():
    recs, errs, stats = _one(ZEEK_TRACES / "http/get.trace") if (ZEEK_TRACES / "http/get.trace").exists() \
        else _one(ZEEK_TRACES / "web.pcap")
    assert recs == [] and stats["tcp_segments"] > 0


def _snapshot_entries(path: Path):
    """Đọc snapshot insta (YAML) của FoxIO: lấy (src, src_port, dst, dst_port, ja4) cho TCP."""
    txt = path.read_text(encoding="utf-8").split("---", 2)[-1]
    out, cur = [], {}
    for line in txt.splitlines():
        m = re.match(r"^(- |  )(\w+): (.*)$", line)
        if not m:
            continue
        if m.group(1) == "- ":
            if cur:
                out.append(cur)
            cur = {}
        cur[m.group(2)] = m.group(3).strip()
    if cur:
        out.append(cur)
    return [e for e in out if e.get("transport") == "tcp" and "ja4" in e]


@need(JA4_REPO)
def test_ja4_matches_foxio_reference_snapshots():
    snaps = sorted((JA4_REPO / "rust/ja4/src/snapshots").glob("*.snap"))
    checked = mismatched = 0
    for snap in snaps:
        pcap = JA4_REPO / "pcap" / snap.name.split("@", 1)[1].removesuffix(".snap")
        if not pcap.exists():
            continue
        entries = _snapshot_entries(snap)
        if not entries:
            continue
        recs, _, _ = _one(pcap)
        ours = {(r["client_ip"], str(r["client_port"]), r["server_ip"], str(r["server_port"])): r["ja4"]
                for r in recs if r["hello_index"] == 0}
        for e in entries:
            k = (e["src"], e["src_port"], e["dst"], e["dst_port"])
            if k in ours:
                checked += 1
                mismatched += ours[k] != e["ja4"]
    assert checked >= 100
    assert mismatched == 0


def test_crosscheck_summary_full_agreement_if_available():
    p = ROOT / "experiments/results/crosscheck/summary.json"
    if not p.exists():
        pytest.skip("chưa chạy scripts/crosscheck_references.py")
    s = json.loads(p.read_text(encoding="utf-8"))
    for name, d in s["datasets"].items():
        assert d["ja3_agree_tshark"] == d["matched_ours_tshark"], name
        assert d["ja3_agree_pyja3"] == d["matched_ours_pyja3"], name


@need(LAB / "anom_raw_randomized.pcap")
def test_lab_randomized_client_breaks_ja3_but_not_ja4():
    recs, _, _ = _one(LAB / "anom_raw_randomized.pcap")
    assert len(recs) >= 3
    assert len({r["ja3"] for r in recs}) == len(recs)
    assert len({r["ja4"] for r in recs}) == 1
