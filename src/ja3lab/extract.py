"""PCAP -> bảng bản ghi ClientHello có fingerprint (CSV).

Dùng:  python -m ja3lab.extract --dataset zeek --root data/raw/zeek/testing/btest/Traces \
           --out data/processed/zeek_clienthellos.csv
"""
from __future__ import annotations

import argparse
import csv
import sys
import time
import tracemalloc
from dataclasses import asdict
from pathlib import Path

from . import fingerprints as fp
from .netio import ReadStats, iter_tcp_segments
from .tls import (GREASE, SSL2_CLIENT_HELLO_RE, StreamBuffer, TLSParseError,
                  handshake_messages, parse_client_hello, parse_server_hello)

CAPTURE_SUFFIXES = (".pcap", ".pcapng", ".cap", ".trace", ".pcap.gz", ".pcapng.gz", ".trace.gz")

FIELDS = [
    "dataset", "pcap", "stream", "hello_index", "ts", "client_ip", "client_port",
    "server_ip", "server_port", "sni", "alpn", "record_version", "legacy_version",
    "tls_version", "n_ciphers", "n_extensions", "ciphers", "extensions", "groups",
    "ec_point_formats", "sig_algs", "supported_versions", "key_share_groups", "alpn_all",
    "has_grease", "ch_len", "ch_records", "ch_segments",
    "ja3", "ja3_str", "ja3n", "ja3n_str", "ja4", "ja4_r", "ja4_o", "ja3s", "ja3s_str", "ja4s",
]


def is_capture(p: Path) -> bool:
    """Tệp capture hợp lệ; bỏ qua tệp bắt thô "_session*" (đã được tách theo job)."""
    name = p.name.lower()
    return p.is_file() and name.endswith(CAPTURE_SUFFIXES) and not name.startswith("_")


def _dash(v) -> str:
    return "-".join(str(x) for x in v if x not in GREASE)


def _segments_spanned(buf: StreamBuffer, start: int, length: int) -> int:
    end = start + length
    return sum(1 for rel, data in buf.chunks.items() if rel < end and rel + len(data) > start)


def _tls_only(segments):
    """Chỉ giữ dữ liệu của các chiều luồng TCP mà đoạn có dữ liệu đầu tiên là bản ghi TLS handshake
    (hoặc SSLv2); đoạn chỉ mang cờ (SYN, FIN, ...) vẫn được giữ. Dùng cho tệp rất lớn để tiết kiệm bộ nhớ;
    đổi lại có thể bỏ sót luồng mà đoạn đầu tiên đến sai thứ tự."""
    keep: dict[tuple, bool] = {}
    for seg in segments:
        k = (seg.src, seg.sport, seg.dst, seg.dport)
        if seg.flags & 0x02:
            keep.pop(k, None)
        if not seg.payload:
            yield seg
            continue
        ok = keep.get(k)
        if ok is None:
            p = seg.payload
            ok = keep[k] = (p[:1] == b"\x16" and p[1:2] == b"\x03") or p[:1] == b"\x80"
        if ok:
            yield seg


def extract_pcap(path: Path, dataset: str, rel_name: str, max_stream_bytes: int = 65536, tls_only: bool = False):
    """Trả về (records, errors, stats_dict) cho một tệp capture."""
    stats = ReadStats()
    streams: dict[tuple, StreamBuffer] = {}
    order: list[tuple] = []
    gen: dict[tuple, int] = {}          # "thế hệ" kết nối của mỗi 4-tuple (tái sử dụng cổng)
    t0 = time.perf_counter()
    segments = iter_tcp_segments(path, stats)
    for seg in (_tls_only(segments) if tls_only else segments):
        t4 = (seg.src, seg.sport, seg.dst, seg.dport)
        g = gen.get(t4, 0)
        buf = streams.get((*t4, g))
        if seg.flags & 0x02 and buf is not None:
            # SYN / SYN-ACK mới (ISN khác) trên 4-tuple đã có dữ liệu -> kết nối mới
            same_syn = buf.isn is not None and buf.isn == (seg.seq + 1) & 0xFFFFFFFF
            if not same_syn and (buf.chunks or buf.isn is not None):
                g = gen[t4] = g + 1
                buf = None
        if buf is None:
            key = (*t4, g)
            buf = streams[key] = StreamBuffer(max_stream_bytes)
            order.append(key)
        buf.add(seg.seq, seg.flags, seg.payload, seg.ts, seg.index)

    records, errors = [], []
    sslv2 = 0
    stream_ids = {k: i for i, k in enumerate(order)}
    for key in order:
        buf = streams[key]
        data = buf.assemble()
        if not data:
            continue
        if SSL2_CLIENT_HELLO_RE.match(data):
            sslv2 += 1
        msgs = handshake_messages(data, want=1)
        if not msgs:
            continue
        # ServerHello ở chiều ngược lại (nếu có)
        sh = None
        rev = streams.get((key[2], key[3], key[0], key[1], key[4]))
        if rev is not None:
            smsgs = handshake_messages(rev.assemble(), want=2, limit=1)
            if smsgs:
                try:
                    sh = parse_server_hello(smsgs[0].body)
                except TLSParseError as e:
                    errors.append({"pcap": rel_name, "stream": stream_ids[key],
                                   "stage": "server_hello", "error": str(e)})
        for i, m in enumerate(msgs):
            try:
                h = parse_client_hello(m.body)
            except TLSParseError as e:
                errors.append({"pcap": rel_name, "stream": stream_ids[key],
                               "stage": "client_hello", "error": str(e)})
                continue
            j3, j3s = fp.ja3(h)
            j3n, j3ns = fp.ja3n(h)
            parts = fp.ja4_parts(h)
            wire_len = 5 * m.records + 4 + len(m.body)
            rec = {
                "dataset": dataset, "pcap": rel_name, "stream": stream_ids[key],
                "hello_index": i, "ts": buf.first_ts,
                "client_ip": key[0], "client_port": key[1],
                "server_ip": key[2], "server_port": key[3],
                "sni": h.sni or "", "alpn": (h.alpn[0].decode("latin-1") if h.alpn else ""),
                "record_version": m.record_version, "legacy_version": h.legacy_version,
                "tls_version": fp.tls_version_code(h),
                "n_ciphers": len([c for c in h.ciphers if c not in GREASE]),
                "n_extensions": len([e for e in h.extensions if e not in GREASE]),
                "ciphers": _dash(h.ciphers), "extensions": _dash(h.extensions),
                "groups": _dash(h.groups), "ec_point_formats": _dash(h.ec_point_formats),
                "sig_algs": _dash(h.sig_algs), "supported_versions": _dash(h.supported_versions),
                "key_share_groups": _dash(h.key_share_groups),
                "alpn_all": "|".join(a.decode("latin-1") for a in h.alpn),
                "has_grease": int(any(v in GREASE for v in h.ciphers + h.extensions)),
                "ch_len": len(m.body), "ch_records": m.records,
                "ch_segments": _segments_spanned(buf, m.offset, wire_len),
                "ja3": j3, "ja3_str": j3s, "ja3n": j3n, "ja3n_str": j3ns,
                "ja4": parts["ja4"], "ja4_r": parts["ja4_r"], "ja4_o": parts["ja4_o"],
                "ja3s": "", "ja3s_str": "", "ja4s": "",
            }
            if sh is not None and i == len(msgs) - 1:
                rec["ja3s"], rec["ja3s_str"] = fp.ja3s(sh)
                rec["ja4s"] = fp.ja4s(sh)
            records.append(rec)
    st = asdict(stats)
    st.update({"pcap": rel_name, "dataset": dataset, "streams": len(order),
               "client_hellos": len(records), "sslv2_hellos": sslv2,
               "parse_errors": len(errors), "seconds": round(time.perf_counter() - t0, 4)})
    return records, errors, st


def extract_tree(root: Path, dataset: str, max_stream_bytes: int = 65536, files=None, tls_only: bool = False):
    records, errors, stats = [], [], []
    paths = files if files is not None else sorted(p for p in root.rglob("*") if is_capture(p))
    for p in paths:
        rel = p.relative_to(root).as_posix()
        try:
            r, e, s = extract_pcap(p, dataset, rel, max_stream_bytes, tls_only)
        except (ValueError, OSError, EOFError) as exc:     # không phải pcap hợp lệ
            errors.append({"pcap": rel, "stream": -1, "stage": "read", "error": repr(exc)})
            stats.append({"pcap": rel, "dataset": dataset, "read_error": repr(exc)})
            continue
        records += r
        errors += e
        stats.append(s)
    return records, errors, stats


def write_csv(rows: list[dict], path: Path, fields: list[str] | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if fields is None:
        fields = sorted({k for r in rows for k in r}) if rows else ["empty"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def main(argv=None) -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dataset", required=True)
    ap.add_argument("--root", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--max-stream-bytes", type=int, default=65536)
    args = ap.parse_args(argv)

    tracemalloc.start()
    t0 = time.perf_counter()
    records, errors, stats = extract_tree(args.root, args.dataset, args.max_stream_bytes)
    elapsed = time.perf_counter() - t0
    peak = tracemalloc.get_traced_memory()[1]
    write_csv(records, args.out, FIELDS)
    stem = args.out.with_suffix("")
    write_csv(errors, Path(f"{stem}_errors.csv"), ["pcap", "stream", "stage", "error"])
    write_csv(stats, Path(f"{stem}_filestats.csv"))
    n_pkts = sum(s.get("packets", 0) for s in stats)
    print(f"{args.dataset}: {len(stats)} tệp, {n_pkts} gói, {len(records)} ClientHello, "
          f"{len(errors)} lỗi, {elapsed:.2f}s, peak {peak / 2**20:.1f} MiB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
