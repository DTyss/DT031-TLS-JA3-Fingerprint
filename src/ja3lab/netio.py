"""Đọc pcap/pcapng (kể cả .gz) và sinh các đoạn TCP có payload.

Hỗ trợ lớp liên kết: Ethernet (VLAN/QinQ/MPLS/PPPoE do dpkt xử lý), DLT_NULL /
DLT_LOOP (Npcap loopback), raw IP, Linux SLL/SLL2. Bóc tunnel: GRE (kể cả
ERSPAN I/II/III, TEB), VXLAN, Geneve, Teredo, IP-in-IP. Không ghép phân mảnh IP.
"""
from __future__ import annotations

import gzip
import ipaddress
import socket
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator

import dpkt


@dataclass(frozen=True, slots=True)
class TCPSegment:
    index: int          # số thứ tự gói trong tệp (bắt đầu từ 0)
    ts: float
    src: str
    dst: str
    sport: int
    dport: int
    seq: int
    flags: int
    payload: bytes


@dataclass
class ReadStats:
    packets: int = 0
    tcp_segments: int = 0
    udp_datagrams: int = 0
    undecodable: int = 0
    unsupported_link: int = 0
    ip_fragments: int = 0
    linktype: int = -1
    truncated: int = 0          # 1 nếu bản ghi cuối của tệp bị cắt cụt (máy bắt gói dừng ngang)


def open_capture(path: Path) -> BinaryIO:
    return gzip.open(path, "rb") if path.suffix == ".gz" else open(path, "rb")


def _ip_to_str(raw: bytes) -> str:
    return socket.inet_ntop(socket.AF_INET6 if len(raw) == 16 else socket.AF_INET, raw)


_VXLAN_PORTS = {4789, 8472}
_GENEVE_PORT = 6081
_TEREDO_PORT = 3544


def _from_ethertype(ethertype: int, buf: bytes):
    if ethertype == 0x0800:
        return dpkt.ip.IP(buf)
    if ethertype == 0x86DD:
        return dpkt.ip6.IP6(buf)
    if ethertype == 0x6558:
        return dpkt.ethernet.Ethernet(buf)
    return None


def _raw_ip(buf: bytes):
    if not buf:
        return None
    v = buf[0] >> 4
    if v == 4:
        return dpkt.ip.IP(buf)
    if v == 6:
        return dpkt.ip6.IP6(buf)
    return None


def _decode_link(dlt: int, buf: bytes):
    if dlt == dpkt.pcap.DLT_EN10MB:
        return dpkt.ethernet.Ethernet(buf)
    if dlt in (dpkt.pcap.DLT_NULL, dpkt.pcap.DLT_LOOP):
        # 4 byte họ địa chỉ (AF_INET6 = 23 trên Windows, 24/28/30 trên BSD) -> đọc theo nibble
        return _raw_ip(buf[4:])
    if dlt in (12, 14, 101, 228, 229):          # các biến thể DLT_RAW
        return _raw_ip(buf)
    if dlt == 113:                              # DLT_LINUX_SLL
        return dpkt.sll.SLL(buf).data
    if dlt == 276:                              # DLT_LINUX_SLL2
        return dpkt.sll2.SLL2(buf).data
    raise NotImplementedError(dlt)


def _gre_inner(ip_payload: bytes):
    """Giải GRE thủ công (RFC 2784/2890) để hỗ trợ cả ERSPAN."""
    if len(ip_payload) < 4:
        return None
    flags, proto = struct.unpack("!HH", ip_payload[:4])
    off = 4
    if flags & 0x8000:
        off += 4            # checksum + reserved
    if flags & 0x2000:
        off += 4            # key
    if flags & 0x1000:
        off += 4            # sequence
    inner = ip_payload[off:]
    if proto == 0x88BE:     # ERSPAN I (không seq) / II
        return dpkt.ethernet.Ethernet(inner if not (flags & 0x1000) else inner[8:])
    if proto == 0x22EB:     # ERSPAN III: 12 byte header (+8 nếu có subheader)
        hdr = 12 + (8 if len(inner) > 11 and inner[11] & 0x01 else 0)
        return dpkt.ethernet.Ethernet(inner[hdr:])
    return _from_ethertype(proto, inner)


def _udp_inner(udp):
    data = bytes(udp.data)
    if udp.dport in _VXLAN_PORTS and len(data) > 8:
        return dpkt.ethernet.Ethernet(data[8:])
    if udp.dport == _GENEVE_PORT and len(data) > 8:
        opt_len = (data[0] & 0x3F) * 4
        proto = struct.unpack("!H", data[2:4])[0]
        return _from_ethertype(proto, data[8 + opt_len:])
    if _TEREDO_PORT in (udp.sport, udp.dport) and data[:1] and data[0] >> 4 == 6:
        return dpkt.ip6.IP6(data)
    return None


def _walk(layer, stats: ReadStats, depth: int = 0):
    """Đi xuống các lớp cho tới khi gặp TCP; trả về (ip, tcp) hoặc None."""
    while isinstance(layer, dpkt.ethernet.Ethernet):
        layer = layer.data
    if depth > 4 or not isinstance(layer, (dpkt.ip.IP, dpkt.ip6.IP6)):
        return None
    if isinstance(layer, dpkt.ip.IP) and (layer.mf or layer.offset):
        stats.ip_fragments += 1
        return None
    proto = layer.p if isinstance(layer, dpkt.ip.IP) else layer.nxt
    payload = layer.data
    if isinstance(payload, dpkt.tcp.TCP):
        return layer, payload
    if isinstance(payload, dpkt.udp.UDP):
        stats.udp_datagrams += 1
        inner = _udp_inner(payload)
        return _walk(inner, stats, depth + 1) if inner is not None else None
    raw = bytes(payload)
    if proto == 47:
        return _walk(_gre_inner(raw), stats, depth + 1)
    if proto in (4, 41):                         # IP-in-IP, IPv6-in-IPv4
        return _walk(_raw_ip(raw), stats, depth + 1)
    return None


def _records(reader, stats: ReadStats) -> Iterator[tuple[float, bytes]]:
    """Đọc lần lượt các bản ghi; dừng êm nếu bản ghi cuối bị cắt cụt thay vì bỏ cả tệp."""
    it = iter(reader)
    while True:
        try:
            yield next(it)
        except StopIteration:
            return
        except (dpkt.NeedData, struct.error):
            stats.truncated = 1
            return


def iter_tcp_segments(path: Path, stats: ReadStats | None = None) -> Iterator[TCPSegment]:
    """Sinh mọi đoạn TCP (kể cả SYN không payload – cần để biết ISN)."""
    stats = stats if stats is not None else ReadStats()
    with open_capture(path) as fh:
        reader = dpkt.pcap.UniversalReader(fh)
        dlt = reader.datalink()
        stats.linktype = dlt
        for idx, (ts, buf) in enumerate(_records(reader, stats)):
            stats.packets += 1
            try:
                layer = _decode_link(dlt, buf)
            except NotImplementedError:
                stats.unsupported_link += 1
                continue
            except (dpkt.UnpackError, struct.error, ValueError, IndexError):
                stats.undecodable += 1
                continue
            try:
                hit = _walk(layer, stats)
            except (dpkt.UnpackError, struct.error, ValueError, IndexError):
                stats.undecodable += 1
                continue
            if hit is None:
                continue
            ip, tcp = hit
            stats.tcp_segments += 1
            yield TCPSegment(idx, float(ts), _ip_to_str(ip.src), _ip_to_str(ip.dst),
                             tcp.sport, tcp.dport, tcp.seq, tcp.flags, bytes(tcp.data))


def is_private(addr: str) -> bool:
    try:
        return ipaddress.ip_address(addr).is_private
    except ValueError:
        return False
