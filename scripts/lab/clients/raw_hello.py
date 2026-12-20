"""Client "TLS stack tự viết" – dựng ClientHello bằng tay (mô phỏng công cụ/mã độc
tự cài TLS). CHỈ gửi tới server LAB trên loopback.

mode=minimal    : TLS 1.2, 4 cipher, chỉ SNI + renegotiation_info
mode=legacy     : TLS 1.0, danh sách cipher EXPORT/DES cũ, không extension
mode=randomized : danh sách cipher/extension kiểu trình duyệt nhưng XÁO TRỘN thứ tự
                  mỗi phiên (kỹ thuật né JA3 đã được ghi nhận ngoài thực tế)
Tham số thứ 2 = seed (để tái lập đúng chuỗi xáo trộn).
"""
import os
import random
import socket
import struct
import sys

mode = sys.argv[1] if len(sys.argv) > 1 else "minimal"
seed = int(sys.argv[2]) if len(sys.argv) > 2 else 0
rng = random.Random(seed)
HOST = b"localhost"
print(f"LIB=handcrafted-{mode} | seed={seed}")


def ext(t: int, body: bytes) -> bytes:
    return struct.pack("!HH", t, len(body)) + body


def u16list(vals) -> bytes:
    b = b"".join(struct.pack("!H", v) for v in vals)
    return struct.pack("!H", len(b)) + b


sni = ext(0, struct.pack("!H", len(HOST) + 3) + b"\x00" + struct.pack("!H", len(HOST)) + HOST)

if mode == "minimal":
    version, ciphers = 0x0303, [0x002F, 0x0035, 0xC013, 0xC014]
    exts = [sni, ext(0xFF01, b"\x00")]
elif mode == "legacy":
    version, ciphers = 0x0301, [0x0003, 0x0006, 0x0008, 0x0014, 0x0011, 0x0019, 0x000A, 0x0009, 0x002F]
    exts = []
elif mode == "randomized":
    version = 0x0303
    ciphers = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8,
               0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035]
    groups = [0x001D, 0x0017, 0x0018]
    sigs = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]
    key = os.urandom(32)
    exts = [sni, ext(23, b""), ext(0xFF01, b"\x00"), ext(10, u16list(groups)),
            ext(11, b"\x01\x00"), ext(35, b""), ext(16, struct.pack("!H", 9) + b"\x08http/1.1"),
            ext(5, b"\x01\x00\x00\x00\x00"), ext(13, u16list(sigs)),
            ext(51, struct.pack("!HHH", 2 + 2 + 32, 0x001D, 32) + key),
            ext(45, b"\x01\x01"), ext(43, b"\x04\x03\x04\x03\x03")]
    rng.shuffle(ciphers)
    rng.shuffle(exts)
else:
    raise SystemExit("unknown mode")

body = (struct.pack("!H", version) + os.urandom(32) + b"\x20" + os.urandom(32)
        + u16list(ciphers) + b"\x01\x00")
if exts:
    e = b"".join(exts)
    body += struct.pack("!H", len(e)) + e
hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
record = b"\x16" + struct.pack("!HH", 0x0301, len(hs)) + hs

try:
    with socket.create_connection(("127.0.0.1", 8443), timeout=5) as s:
        s.sendall(record)
        s.recv(4096)
except OSError as exc:
    print("ERR=" + type(exc).__name__)
