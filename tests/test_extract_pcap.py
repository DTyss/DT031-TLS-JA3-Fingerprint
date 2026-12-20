"""Test trích xuất trên pcap dựng tay: tái sử dụng 4-tuple, ClientHello chia nhiều đoạn, loopback."""
import socket

import dpkt

from conftest import build_client_hello, sni_ext, wrap_record
from ja3lab.extract import extract_pcap

CLI, SRV = "10.0.0.1", "10.0.0.2"


def _pkt(src, dst, sport, dport, seq, flags, payload=b"", ack=0):
    tcp = dpkt.tcp.TCP(sport=sport, dport=dport, seq=seq, ack=ack, flags=flags, data=payload)
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=6, data=tcp)
    ip.len = len(ip)
    return dpkt.ethernet.Ethernet(src=b"\x00" * 6, dst=b"\x11" * 6, type=0x0800, data=ip)


def _connection(isn, hello_wire, sport=50000, split=None):
    pkts = [_pkt(CLI, SRV, sport, 443, isn, dpkt.tcp.TH_SYN)]
    if split:
        pkts.append(_pkt(CLI, SRV, sport, 443, isn + 1, dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH, hello_wire[:split]))
        pkts.append(_pkt(CLI, SRV, sport, 443, isn + 1 + split, dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH,
                         hello_wire[split:]))
    else:
        pkts.append(_pkt(CLI, SRV, sport, 443, isn + 1, dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH, hello_wire))
    pkts.append(_pkt(CLI, SRV, sport, 443, isn + 1 + len(hello_wire), dpkt.tcp.TH_FIN | dpkt.tcp.TH_ACK))
    return pkts


def _write(path, pkts, linktype=dpkt.pcap.DLT_EN10MB):
    with open(path, "wb") as f:
        w = dpkt.pcap.Writer(f, snaplen=262144, linktype=linktype)
        for i, p in enumerate(pkts):
            w.writepkt(bytes(p), ts=1_700_000_000 + i * 0.01)


def test_port_reuse_yields_two_connections(tmp_path):
    h1 = wrap_record(build_client_hello(ciphers=[0x1301, 0xC02F], exts=[sni_ext()]))
    h2 = wrap_record(build_client_hello(ciphers=[0x1302, 0xC030, 0x009C], exts=[sni_ext()]))
    p = tmp_path / "reuse.pcap"
    _write(p, _connection(1000, h1) + _connection(900_000, h2))      # cùng 4-tuple, ISN khác
    recs, errs, _ = extract_pcap(p, "t", p.name)
    assert not errs and len(recs) == 2
    assert recs[0]["ciphers"] == "4865-49199" and recs[1]["ciphers"] == "4866-49200-156"


def test_hello_split_across_tcp_segments(tmp_path):
    body = build_client_hello(ciphers=list(range(0x0001, 0x0200)), exts=[sni_ext(b"a" * 200)])
    wire = wrap_record(body)
    assert len(wire) > 1200
    p = tmp_path / "split.pcap"
    _write(p, _connection(5000, wire, split=700))
    recs, _, _ = extract_pcap(p, "t", p.name)
    assert len(recs) == 1 and recs[0]["ch_segments"] == 2 and recs[0]["sni"] == "a" * 200


def test_loopback_dlt_null_ipv6(tmp_path):
    hello = wrap_record(build_client_hello(exts=[sni_ext(b"localhost")]))
    tcp = dpkt.tcp.TCP(sport=51000, dport=8443, seq=1, flags=dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH, data=hello)
    ip6 = dpkt.ip6.IP6(src=socket.inet_pton(socket.AF_INET6, "::1"), dst=socket.inet_pton(socket.AF_INET6, "::1"),
                       nxt=6, hlim=64, data=tcp)
    ip6.plen = len(tcp)
    p = tmp_path / "lo.pcap"
    with open(p, "wb") as f:
        w = dpkt.pcap.Writer(f, snaplen=262144, linktype=dpkt.pcap.DLT_NULL)
        w.writepkt((23).to_bytes(4, "little") + bytes(ip6), ts=1_700_000_000)   # AF_INET6 của Windows
    recs, _, _ = extract_pcap(p, "t", p.name)
    assert len(recs) == 1 and recs[0]["client_ip"] == "::1" and recs[0]["sni"] == "localhost"


def test_truncated_last_record_keeps_earlier_hellos(tmp_path):
    """Tệp bắt gói bị dừng ngang (bản ghi cuối cụt) vẫn trích được các ClientHello trước đó, không bỏ cả tệp."""
    h1 = wrap_record(build_client_hello(ciphers=[0x1301, 0xC02F], exts=[sni_ext()]))
    p = tmp_path / "cut.pcap"
    _write(p, _connection(1000, h1) + _connection(900_000, h1, sport=50001))
    with open(p, "ab") as f:
        f.write(b"\x00" * 5)                                   # header bản ghi chỉ còn 5 trong 16 byte
    recs, errs, st = extract_pcap(p, "t", p.name)
    assert not errs and len(recs) == 2 and st["truncated"] == 1
