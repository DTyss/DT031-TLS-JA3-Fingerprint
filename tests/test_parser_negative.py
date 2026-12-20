"""Negative / robustness test: dữ liệu hỏng, bị cắt, phân mảnh, không phải TLS."""
import struct

import pytest

from conftest import build_client_hello, ext, sni_ext, u16list, wrap_record
from ja3lab.tls import (SSL2_CLIENT_HELLO_RE, StreamBuffer, TLSParseError,
                        handshake_messages, parse_client_hello)

GOOD = build_client_hello(exts=[sni_ext(), ext(10, u16list([29, 23])), ext(11, b"\x01\x00")])


def test_good_hello_parses():
    h = parse_client_hello(GOOD)
    assert h.sni == "example.com" and h.groups == [29, 23] and h.ec_point_formats == [0]


@pytest.mark.parametrize("cut", [1, 10, 34, 40, len(GOOD) - 3])
def test_truncated_hello_raises(cut):
    with pytest.raises(TLSParseError):
        parse_client_hello(GOOD[:cut])


def test_session_id_too_long_raises():
    with pytest.raises(TLSParseError):
        parse_client_hello(build_client_hello(sid=b"\x00" * 33))


def test_empty_cipher_list_raises():
    with pytest.raises(TLSParseError):
        parse_client_hello(build_client_hello(ciphers=[]))


def test_odd_length_cipher_vector_raises():
    body = bytearray(build_client_hello(ciphers=[0x1301]))
    # sửa độ dài vector cipher thành 3 (lẻ)
    off = 2 + 32 + 1
    body[off:off + 2] = struct.pack("!H", 3)
    with pytest.raises(TLSParseError):
        parse_client_hello(bytes(body))


def test_extension_length_overflow_raises():
    body = build_client_hello(exts=[struct.pack("!HH", 10, 500) + b"\x00\x02\x00\x1d"])
    with pytest.raises(TLSParseError):
        parse_client_hello(body)


def test_non_tls_stream_yields_nothing():
    http = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n" * 20
    assert handshake_messages(http, want=1) == []


def test_starttls_prefix_is_skipped():
    stream = b"220 smtp ready\r\nEHLO a\r\nSTARTTLS\r\n" + wrap_record(GOOD)
    msgs = handshake_messages(stream, want=1)
    assert len(msgs) == 1 and msgs[0].body == GOOD


def test_hello_split_across_two_tls_records():
    msgs = handshake_messages(wrap_record(GOOD, record_split=20), want=1)
    assert len(msgs) == 1 and msgs[0].body == GOOD and msgs[0].records == 2


def test_tcp_reassembly_out_of_order_and_retransmission():
    wire = wrap_record(GOOD)
    isn = 1000
    buf = StreamBuffer(65536)
    buf.add(isn - 1, 0x02, b"", 0.0, 0)                    # SYN
    segs = [(isn + 0, wire[:30]), (isn + 60, wire[60:]), (isn + 30, wire[30:60]),
            (isn + 30, wire[30:60])]                      # đảo thứ tự + truyền lại
    for i, (seq, data) in enumerate(segs):
        buf.add(seq, 0x18, data, float(i), i)
    assert buf.assemble() == wire
    assert buf.overlaps == 1


def test_missing_segment_stops_at_gap():
    wire = wrap_record(GOOD)
    buf = StreamBuffer(65536)
    buf.add(0, 0x02, b"", 0.0, 0)
    buf.add(1, 0x18, wire[:20], 0.0, 1)
    buf.add(1 + 40, 0x18, wire[40:], 0.0, 2)               # thiếu [20:40]
    data = buf.assemble()
    assert data == wire[:20]
    msgs = handshake_messages(data, want=1)
    assert msgs == [] or len(msgs[0].body) < len(GOOD)


def test_sslv2_compatible_hello_is_detected():
    assert SSL2_CLIENT_HELLO_RE.match(b"\x80\x2e\x01\x03\x01\x00\x15")
    assert SSL2_CLIENT_HELLO_RE.match(b"\x80\x2e\x01\x00\x02\x00\x15")
    assert not SSL2_CLIENT_HELLO_RE.match(b"\x16\x03\x01\x00\x10\x01")
