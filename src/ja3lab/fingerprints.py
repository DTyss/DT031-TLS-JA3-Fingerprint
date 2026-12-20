"""Tính fingerprint JA3 / JA3N / JA3S (Salesforce, 2017) và JA4 / JA4S (FoxIO, 2023).

JA3  = md5("SSLVersion,Ciphers,Extensions,EllipticCurves,EcPointFormats")
       – số thập phân, nối bằng '-', bỏ giá trị GREASE (RFC 8701).
JA3N = JA3 nhưng danh sách Extensions được sắp xếp tăng dần (chống hoán vị
       thứ tự extension mà Chrome >= 110 / Firefox áp dụng).
JA4  = a_b_c theo đặc tả FoxIO: a = t|q + version + d|i + #cipher + #ext + ALPN,
       b = sha256(cipher đã sắp xếp)[:12], c = sha256(ext đã sắp xếp trừ SNI/ALPN
       + '_' + sig_algs theo thứ tự gốc)[:12].
"""
from __future__ import annotations

import hashlib

from .tls import GREASE, Hello

_JA4_VERSION = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10",
                0x0300: "s3", 0x0002: "s2", 0xFEFF: "d1", 0xFEFD: "d2", 0xFEFC: "d3"}


def _dash(values) -> str:
    return "-".join(str(v) for v in values)


def _nogrease(values) -> list[int]:
    return [v for v in values if v not in GREASE]


def _md5(s: str) -> str:
    return hashlib.md5(s.encode()).hexdigest()


def _sha12(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()[:12]


def ja3_string(h: Hello, sort_extensions: bool = False) -> str:
    exts = _nogrease(h.extensions)
    if sort_extensions:
        exts = sorted(exts)
    return ",".join([str(h.legacy_version), _dash(_nogrease(h.ciphers)), _dash(exts),
                     _dash(_nogrease(h.groups)), _dash(h.ec_point_formats)])


def ja3(h: Hello) -> tuple[str, str]:
    s = ja3_string(h)
    return _md5(s), s


def ja3n(h: Hello) -> tuple[str, str]:
    s = ja3_string(h, sort_extensions=True)
    return _md5(s), s


def ja3s(h: Hello) -> tuple[str, str]:
    s = ",".join([str(h.legacy_version), str(h.ciphers[0]), _dash(h.extensions)])
    return _md5(s), s


def _alpn_chars(alpn: list[bytes]) -> str:
    if not alpn or not alpn[0]:
        return "00"
    v = alpn[0]

    def ch(b: int) -> str:
        return chr(b) if b < 128 else "9"

    return ch(v[0]) + ch(v[-1])


def tls_version_code(h: Hello) -> str:
    sv = _nogrease(h.supported_versions)
    ver = max(sv) if sv else h.legacy_version
    return _JA4_VERSION.get(ver, "00")


def _hex4(values) -> list[str]:
    return [f"{v:04x}" for v in values]


def ja4_parts(h: Hello, transport: str = "t") -> dict[str, str]:
    ciphers = _nogrease(h.ciphers)
    exts = _nogrease(h.extensions)
    sigs = _nogrease(h.sig_algs)
    a = (f"{transport}{tls_version_code(h)}{'d' if h.sni else 'i'}"
         f"{min(len(ciphers), 99):02d}{min(len(exts), 99):02d}{_alpn_chars(h.alpn)}")

    c_sorted = ",".join(sorted(_hex4(ciphers)))
    c_orig = ",".join(_hex4(ciphers))
    e_sorted = ",".join(sorted(x for x in _hex4(exts) if x not in ("0000", "0010")))
    e_orig = ",".join(_hex4(exts))
    if 13 in exts:
        tail = "_" + ",".join(_hex4(sigs))
        e_sorted += tail
        e_orig += tail
    b = _sha12(c_sorted) if ciphers else "000000000000"
    b_o = _sha12(c_orig) if ciphers else "000000000000"
    c = _sha12(e_sorted) if e_sorted else "000000000000"
    c_o = _sha12(e_orig) if e_orig else "000000000000"
    return {
        "ja4": f"{a}_{b}_{c}",
        "ja4_r": f"{a}_{c_sorted}_{e_sorted}",
        "ja4_o": f"{a}_{b_o}_{c_o}",
        "ja4_a": a,
    }


def ja4(h: Hello, transport: str = "t") -> str:
    return ja4_parts(h, transport)["ja4"]


def ja4s(h: Hello, transport: str = "t") -> str:
    a = (f"{transport}{tls_version_code(h)}{min(len(h.extensions), 99):02d}"
         f"{_alpn_chars(h.alpn)}")
    exts = ",".join(_hex4(h.extensions))
    return f"{a}_{h.ciphers[0]:04x}_{_sha12(exts) if exts else '000000000000'}"
