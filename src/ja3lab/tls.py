"""Ghép luồng TCP và phân tích TLS ClientHello / ServerHello từ byte thô.

Không phụ thuộc thư viện TLS: mọi trường được đọc theo RFC 8446 §4.1.2 /
RFC 5246 §7.4.1.2 với kiểm tra độ dài chặt; dữ liệu hỏng -> TLSParseError.
"""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field

GREASE = frozenset(0x0A0A + 0x1010 * i for i in range(16))   # RFC 8701

EXT_SNI = 0
EXT_SUPPORTED_GROUPS = 10
EXT_EC_POINT_FORMATS = 11
EXT_SIG_ALGS = 13
EXT_ALPN = 16
EXT_SUPPORTED_VERSIONS = 43
EXT_KEY_SHARE = 51


class TLSParseError(ValueError):
    pass


@dataclass(slots=True)
class Hello:
    """Các trường của ClientHello (hoặc ServerHello khi is_server=True)."""
    is_server: bool
    legacy_version: int
    ciphers: list[int]
    compression: list[int]
    extensions: list[int]                     # theo thứ tự xuất hiện, gồm cả GREASE
    groups: list[int] = field(default_factory=list)
    ec_point_formats: list[int] = field(default_factory=list)
    sig_algs: list[int] = field(default_factory=list)
    supported_versions: list[int] = field(default_factory=list)
    alpn: list[bytes] = field(default_factory=list)
    sni: str | None = None
    key_share_groups: list[int] = field(default_factory=list)
    session_id_len: int = 0
    length: int = 0                           # độ dài thông điệp handshake


class _Reader:
    __slots__ = ("buf", "pos", "end")

    def __init__(self, buf: bytes, start: int = 0, end: int | None = None):
        self.buf, self.pos = buf, start
        self.end = len(buf) if end is None else end

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > self.end:
            raise TLSParseError(f"truncated: need {n} at {self.pos}, end {self.end}")
        out = self.buf[self.pos:self.pos + n]
        self.pos += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack("!H", self.take(2))[0]

    def u24(self) -> int:
        b = self.take(3)
        return (b[0] << 16) | (b[1] << 8) | b[2]

    def vec(self, len_bytes: int) -> bytes:
        n = {1: self.u8, 2: self.u16, 3: self.u24}[len_bytes]()
        return self.take(n)

    def remaining(self) -> int:
        return self.end - self.pos


def _u16_list(b: bytes) -> list[int]:
    if len(b) % 2:
        raise TLSParseError("odd-length u16 vector")
    return list(struct.unpack(f"!{len(b) // 2}H", b))


def _parse_extensions(r: _Reader, h: Hello) -> None:
    if r.remaining() == 0:                    # SSLv3/TLS cũ: không có extensions
        return
    ext_block = r.vec(2)
    er = _Reader(ext_block)
    while er.remaining():
        etype = er.u16()
        edata = er.vec(2)
        h.extensions.append(etype)
        x = _Reader(edata)
        if h.is_server:
            if etype == EXT_SUPPORTED_VERSIONS and len(edata) == 2:
                h.supported_versions = [x.u16()]
            elif etype == EXT_ALPN and edata:
                lst = _Reader(x.vec(2))
                while lst.remaining():
                    h.alpn.append(lst.vec(1))
            continue
        if etype == EXT_SNI and edata:
            names = _Reader(x.vec(2))
            while names.remaining():
                ntype, name = names.u8(), names.vec(2)
                if ntype == 0 and h.sni is None:
                    h.sni = name.decode("ascii", "replace")
        elif etype == EXT_SUPPORTED_GROUPS and edata:
            h.groups = _u16_list(x.vec(2))
        elif etype == EXT_EC_POINT_FORMATS and edata:
            h.ec_point_formats = list(x.vec(1))
        elif etype == EXT_SIG_ALGS and edata:
            h.sig_algs = _u16_list(x.vec(2))
        elif etype == EXT_ALPN and edata:
            lst = _Reader(x.vec(2))
            while lst.remaining():
                h.alpn.append(lst.vec(1))
        elif etype == EXT_SUPPORTED_VERSIONS and edata:
            h.supported_versions = _u16_list(x.vec(1))
        elif etype == EXT_KEY_SHARE and edata:
            ks = _Reader(x.vec(2))
            while ks.remaining():
                h.key_share_groups.append(ks.u16())
                ks.vec(2)


def parse_client_hello(body: bytes) -> Hello:
    """`body` = phần thân thông điệp handshake type 1 (không gồm 4 byte header)."""
    r = _Reader(body)
    version = r.u16()
    r.take(32)                                 # random
    sid = r.vec(1)
    if len(sid) > 32:
        raise TLSParseError("session_id > 32")
    ciphers = _u16_list(r.vec(2))
    if not ciphers:
        raise TLSParseError("empty cipher_suites")
    compression = list(r.vec(1))
    h = Hello(False, version, ciphers, compression, [], session_id_len=len(sid),
              length=len(body))
    _parse_extensions(r, h)
    return h


def parse_server_hello(body: bytes) -> Hello:
    r = _Reader(body)
    version = r.u16()
    r.take(32)
    if version >> 8 == 0x7F and (version & 0xFF) < 22:
        # TLS 1.3 draft <= 21: ServerHello không có session_id / compression
        sid, cipher, comp = b"", r.u16(), 0
    else:
        sid = r.vec(1)
        cipher = r.u16()
        comp = r.u8()
    h = Hello(True, version, [cipher], [comp], [], session_id_len=len(sid), length=len(body))
    _parse_extensions(r, h)
    return h


# ---------------------------------------------------------------- stream scan
# Header record TLS handshake: 0x16, version 0x03{00..04} (hoặc 0x0301 trong
# ClientHello), length; ngay sau là handshake type (1 hoặc 2) + length 24 bit.
_REC_RE = re.compile(rb"\x16\x03[\x00-\x04]..[\x01\x02]", re.DOTALL)
SSL2_CLIENT_HELLO_RE = re.compile(rb"[\x80-\xff].\x01(?:\x00\x02|\x03[\x00-\x03])", re.DOTALL)


@dataclass(slots=True)
class HandshakeMsg:
    msg_type: int
    body: bytes
    offset: int            # vị trí record chứa byte đầu của thông điệp trong luồng
    record_version: int
    records: int           # số record TLS mà thông điệp trải qua


def handshake_messages(stream: bytes, want: int, limit: int = 4) -> list[HandshakeMsg]:
    """Tìm các thông điệp handshake loại `want` (1=ClientHello, 2=ServerHello).

    Ghép nội dung các record handshake liên tiếp (một thông điệp có thể bị chia
    qua nhiều record và nhiều đoạn TCP). Bắt đầu quét tại vị trí đầu tiên khớp
    mẫu header, nên xử lý được STARTTLS / HTTP CONNECT / SOCKS.
    """
    out: list[HandshakeMsg] = []
    pos = 0
    while len(out) < limit:
        m = _REC_RE.search(stream, pos)
        if m is None:
            break
        start = m.start()
        rec_version = struct.unpack("!H", stream[start + 1:start + 3])[0]
        # gom các record handshake liên tiếp
        hs = bytearray()
        p = start
        records = 0
        while p + 5 <= len(stream) and stream[p] == 0x16 and stream[p + 1] == 0x03:
            rlen = struct.unpack("!H", stream[p + 3:p + 5])[0]
            if rlen == 0 or rlen > 16384 + 2048:
                break
            chunk = stream[p + 5:p + 5 + rlen]
            hs += chunk
            records += 1
            p += 5 + rlen
            if len(chunk) < rlen:
                break                          # luồng bị cắt giữa record
            if len(hs) >= 4 and len(hs) >= 4 + int.from_bytes(hs[1:4], "big"):
                # đã đủ thông điệp đầu; các record sau (nếu là handshake) cũng
                # gom để lấy được ClientHello thứ hai sau HelloRetryRequest
                if hs[0] == want:
                    break
        # tách các thông điệp handshake trong hs
        q = 0
        while q + 4 <= len(hs) and len(out) < limit:
            mtype = hs[q]
            mlen = int.from_bytes(hs[q + 1:q + 4], "big")
            body = bytes(hs[q + 4:q + 4 + mlen])
            if mtype == want:
                out.append(HandshakeMsg(mtype, body, start, rec_version, records))
            if len(body) < mlen:
                break
            q += 4 + mlen
        pos = max(p, start + 1)
    return out


# --------------------------------------------------------------- reassembly
class StreamBuffer:
    """Ghép payload một chiều TCP theo số thứ tự (seq), bỏ qua retransmission."""

    __slots__ = ("isn", "first_seq", "chunks", "limit", "syn_seen", "first_ts",
                 "first_index", "overlaps", "gaps")

    def __init__(self, limit: int):
        self.isn: int | None = None
        self.first_seq: int | None = None
        self.chunks: dict[int, bytes] = {}
        self.limit = limit
        self.syn_seen = False
        self.first_ts: float | None = None
        self.first_index: int | None = None
        self.overlaps = 0
        self.gaps = 0

    def add(self, seq: int, flags: int, payload: bytes, ts: float, index: int) -> None:
        if flags & 0x02:                       # SYN
            self.syn_seen = True
            self.isn = (seq + 1) & 0xFFFFFFFF
            return
        if not payload:
            return
        if self.first_ts is None:
            self.first_ts, self.first_index = ts, index
        if self.first_seq is None:
            self.first_seq = seq
        base = self.isn if self.isn is not None else self.first_seq
        rel = (seq - base) & 0xFFFFFFFF
        if rel > self.limit:
            # có thể là đoạn đến trước đoạn đầu tiên (out-of-order, không thấy SYN)
            back = (base - seq) & 0xFFFFFFFF
            if self.isn is None and back < self.limit:
                self.first_seq = seq
                self.chunks = {k + back: v for k, v in self.chunks.items()}
                rel = 0
            else:
                return
        if rel in self.chunks:
            self.overlaps += 1
            if len(payload) <= len(self.chunks[rel]):
                return
        self.chunks[rel] = payload

    def assemble(self) -> bytes:
        out = bytearray()
        for rel in sorted(self.chunks):
            data = self.chunks[rel]
            if rel > len(out):
                self.gaps += 1
                break                          # mất gói: dừng ở phần liên tục
            if rel + len(data) <= len(out):
                continue
            out += data[len(out) - rel:]
            if len(out) >= self.limit:
                break
        return bytes(out)
