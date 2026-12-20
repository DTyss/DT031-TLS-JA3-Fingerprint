import struct
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

ZEEK_TRACES = ROOT / "data/raw/zeek/testing/btest/Traces"
JA4_REPO = ROOT / "data/raw/ja4"
LAB = ROOT / "data/raw/lab"


def ext(t: int, body: bytes) -> bytes:
    return struct.pack("!HH", t, len(body)) + body


def u16list(vals) -> bytes:
    b = b"".join(struct.pack("!H", v) for v in vals)
    return struct.pack("!H", len(b)) + b


def build_client_hello(version=0x0303, ciphers=(0x1301, 0xC02F), exts=None, sid=b"") -> bytes:
    """Dựng thân ClientHello (không header handshake) để kiểm thử."""
    body = struct.pack("!H", version) + b"\x11" * 32 + bytes([len(sid)]) + sid
    body += u16list(ciphers) + b"\x01\x00"
    if exts is not None:
        e = b"".join(exts)
        body += struct.pack("!H", len(e)) + e
    return body


def wrap_record(body: bytes, msg_type: int = 1, record_split: int | None = None) -> bytes:
    hs = bytes([msg_type]) + struct.pack("!I", len(body))[1:] + body
    if record_split is None:
        return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs
    a, b = hs[:record_split], hs[record_split:]
    return (b"\x16\x03\x01" + struct.pack("!H", len(a)) + a +
            b"\x16\x03\x01" + struct.pack("!H", len(b)) + b)


def sni_ext(host: bytes = b"example.com") -> bytes:
    return ext(0, struct.pack("!H", len(host) + 3) + b"\x00" + struct.pack("!H", len(host)) + host)


def need(path: Path):
    return pytest.mark.skipif(not path.exists(), reason=f"thiếu dữ liệu {path} – chạy scripts/download_data.py")
