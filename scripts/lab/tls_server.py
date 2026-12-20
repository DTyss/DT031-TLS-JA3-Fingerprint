"""Server HTTPS tối giản cho LAB: dual-stack (127.0.0.1 và ::1), cert tự ký cho localhost.

Mục đích duy nhất: nhận ClientHello từ các client thử nghiệm. Không phục vụ
nội dung thật, không mở ra ngoài máy (chỉ bind loopback).
Dùng:  python scripts/lab/tls_server.py --port 8443
"""
from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import socket
import ssl
import threading
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

HERE = Path(__file__).resolve().parent
CERT_DIR = HERE.parents[1] / "tools" / "lab_cert"


def ensure_cert() -> tuple[Path, Path]:
    CERT_DIR.mkdir(parents=True, exist_ok=True)
    crt, key = CERT_DIR / "localhost.crt", CERT_DIR / "localhost.key"
    if crt.exists() and key.exists():
        return crt, key
    k = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(k.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                x509.IPAddress(ipaddress.ip_address("::1"))]), critical=False)
            .sign(k, hashes.SHA256()))
    crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key.write_bytes(k.private_bytes(serialization.Encoding.PEM,
                                    serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))
    return crt, key


def make_context() -> ssl.SSLContext:
    crt, key = ensure_cert()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(crt, key)
    ctx.set_alpn_protocols(["http/1.1"])
    return ctx


BODY = b"<html><body>DT031 lab</body></html>"
RESP = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n"
        b"Content-Length: " + str(len(BODY)).encode() + b"\r\n\r\n" + BODY)


def handle(conn: socket.socket, ctx: ssl.SSLContext) -> None:
    conn.settimeout(10)
    try:
        with ctx.wrap_socket(conn, server_side=True) as tls:
            tls.recv(4096)
            tls.sendall(RESP)
    except (OSError, ssl.SSLError):
        pass                                  # client lạ/cũ bắt tay thất bại là bình thường
    finally:
        try:
            conn.close()
        except OSError:
            pass


def _listen(family: int, addr: str, port: int, ctx: ssl.SSLContext,
            stop: threading.Event | None) -> None:
    srv = socket.socket(family, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        srv.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    srv.bind((addr, port))                     # chỉ loopback, không lộ ra LAN
    srv.listen(64)
    srv.settimeout(0.5)
    while stop is None or not stop.is_set():
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            continue
        threading.Thread(target=handle, args=(conn, ctx), daemon=True).start()
    srv.close()


def serve(port: int, stop: threading.Event | None = None) -> list[threading.Thread]:
    ctx = make_context()
    threads = [threading.Thread(target=_listen, args=(fam, addr, port, ctx, stop), daemon=True)
               for fam, addr in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1"))]
    for t in threads:
        t.start()
    return threads


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8443)
    for t in serve(ap.parse_args().port):
        t.join()
