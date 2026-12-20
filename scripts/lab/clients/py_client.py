"""Client Python cho LAB – chạy được trên CPython 3.8 → 3.14 (chỉ dùng stdlib, trừ mode requests).

mode=urllib   : urllib.request.urlopen mặc định (có kiểm tra cert -> thất bại sau ClientHello, vẫn ghi được CH thật)
mode=requests : thư viện requests/urllib3 (verify=False)
mode=custom   : ngữ cảnh SSL tự cấu hình kiểu script "lạ": TLS<=1.2, cipher cũ, không SNI (client BẤT THƯỜNG)
In ra dòng "LIB=<phiên bản OpenSSL>" để ghi metadata.
"""
import socket
import ssl
import sys

url = sys.argv[1] if len(sys.argv) > 1 else "https://localhost:8443/"
mode = sys.argv[2] if len(sys.argv) > 2 else "urllib"
print("LIB=" + ssl.OPENSSL_VERSION + " | PY=" + sys.version.split()[0])

try:
    if mode == "urllib":
        import urllib.request
        urllib.request.urlopen(url, timeout=10).read()
    elif mode == "requests":
        import requests
        import urllib3
        urllib3.disable_warnings()
        requests.get(url, verify=False, timeout=10)
    elif mode == "custom":
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers("AES128-SHA:AES256-SHA:ECDHE-RSA-AES128-SHA:DES-CBC3-SHA:@SECLEVEL=0")
        with socket.create_connection(("127.0.0.1", 8443), timeout=10) as s:
            with ctx.wrap_socket(s) as t:          # không server_hostname -> không SNI
                t.sendall(b"GET / HTTP/1.0\r\n\r\n")
                t.recv(1024)
except Exception as exc:  # noqa: BLE001 – lỗi bắt tay là chấp nhận được
    print("ERR=" + type(exc).__name__)
