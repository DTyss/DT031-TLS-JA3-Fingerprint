"""Sinh bộ dữ liệu LAB có nhãn chính xác (client, phiên bản, thư viện TLS, vai trò).

Quy trình: server TLS loopback -> dumpcap bắt Npcap Loopback (tcp port 8443) ->
chạy tuần tự từng job (mỗi phiên = 1 tiến trình client mới) -> ghi cửa sổ thời
gian của job -> dừng dumpcap -> tách pcap theo cửa sổ -> data/raw/lab/<job>.pcap
và data/raw/lab/jobs.csv.

Dùng:  python scripts/lab/generate_lab.py [--only <tiền tố job>] [--sessions N]
"""
from __future__ import annotations

import argparse
import csv
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

import dpkt
import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import tls_server  # noqa: E402

TOOLS = ROOT / "tools"
OUT = ROOT / "data" / "raw" / "lab"
DUMPCAP = r"C:\Program Files\Wireshark\dumpcap.exe"
URL = "https://localhost:8443/"
CLIENTS = HERE / "clients"


@dataclass
class Job:
    job_id: str
    family: str          # họ client (nhãn gom cụm): chromium, python, node, schannel, openssl-cli, anomaly-*
    app: str
    version: str
    tls_library: str
    role: str            # benign | anomalous
    argv_for_session: callable
    sessions: int
    notes: str = ""
    lib_detail: str = ""
    errors: list = field(default_factory=list)


def chromium_argv(exe: Path, headless_flag: str | None):
    def build(i: int, tmp: Path) -> list[str]:
        a = [str(exe)]
        if headless_flag:
            a.append(headless_flag)
        a += ["--disable-gpu", "--no-first-run", "--no-default-browser-check",
              "--disable-extensions", "--disable-background-networking",
              "--disable-component-update", "--disable-sync", "--ignore-certificate-errors",
              f"--user-data-dir={tmp / f'profile{i}'}", "--dump-dom", f"{URL}?s={i}"]
        return a
    return build


def simple(argv: list[str]):
    return lambda i, tmp: argv


def discover_jobs(cfg: dict) -> list[Job]:
    n = cfg["sessions_per_job"]
    nc = cfg["chromium_sessions_per_job"]
    py = sys.executable
    jobs: list[Job] = []

    # --- Chromium --------------------------------------------------------
    for d in sorted((TOOLS / "chrome_headless_shell").glob("*"), key=lambda p: int(p.name.split(".")[0])):
        exe = next(d.rglob("chrome-headless-shell.exe"), None)
        if exe:
            jobs.append(Job(f"chromium_hs_{d.name.split('.')[0]}", "chromium", "chrome-headless-shell",
                            d.name, "BoringSSL", "benign", chromium_argv(exe, None), nc))
    chrome = Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe")
    if chrome.exists():
        ver = next(p.name for p in chrome.parent.iterdir() if p.name[0].isdigit())
        jobs.append(Job("chromium_chrome_153", "chromium", "chrome", ver, "BoringSSL", "benign",
                        chromium_argv(chrome, "--headless=new"), nc))
    edge = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
    if edge.exists():
        ver = next(p.name for p in edge.parent.iterdir() if p.name[0].isdigit())
        jobs.append(Job("chromium_edge_153", "chromium", "msedge", ver, "BoringSSL", "benign",
                        chromium_argv(edge, "--headless=new"), nc))

    # --- Python (CPython ssl -> OpenSSL) ------------------------------------
    pys = [(d.name, next(d.glob("python.exe"))) for d in sorted((TOOLS / "python_embed").glob("*"),
                                                                 key=lambda p: [int(x) for x in p.name.split(".")])]
    py_user = Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Python"   # Python cài cho người dùng hiện tại
    pys += [("3.11", py_user / "Python311" / "python.exe"),
            ("3.12", py_user / "Python312" / "python.exe"),
            ("3.13", Path(r"C:\Python313\python.exe")),
            ("3.14", Path(r"C:\Python314\python.exe"))]
    for ver, exe in pys:
        if exe.exists():
            jobs.append(Job(f"python_urllib_{ver}", "python", "urllib", ver, "OpenSSL", "benign",
                            simple([str(exe), str(CLIENTS / "py_client.py"), URL, "urllib"]), n))
    jobs.append(Job("python_requests_3.14", "python", "requests", "3.14", "OpenSSL", "benign",
                    simple([py, str(CLIENTS / "py_client.py"), URL, "requests"]), n))

    # --- Node.js -----------------------------------------------------------
    nodes = [(d.name, next(d.rglob("node.exe"), None)) for d in
             sorted((TOOLS / "node").glob("*"), key=lambda p: int(p.name.split(".")[0]))]
    nodes.append(("24", Path(shutil.which("node") or "")))
    for ver, exe in nodes:
        if exe and exe.exists():
            jobs.append(Job(f"node_https_{ver.split('.')[0]}", "node", "https", ver, "OpenSSL", "benign",
                            simple([str(exe), str(CLIENTS / "node_client.js"), "default"]), n))

    # --- Windows Schannel ----------------------------------------------------
    git_curl = Path(r"C:\Program Files\Git\mingw64\bin\curl.exe")
    sys_curl = Path(r"C:\Windows\System32\curl.exe")
    for tag, exe in (("curl_mingw", git_curl), ("curl_windows", sys_curl)):
        if exe.exists():
            ver = subprocess.run([str(exe), "--version"], capture_output=True, text=True).stdout.split()[1]
            jobs.append(Job(f"schannel_{tag}", "schannel", tag, ver, "Schannel", "benign",
                            simple([str(exe), "-sk", "-o", os.devnull, URL]), n))
    ps_cmd = ("[Net.ServicePointManager]::ServerCertificateValidationCallback={$true};"
              f"try{{Invoke-WebRequest -UseBasicParsing '{URL}' | Out-Null}}catch{{}}")
    jobs.append(Job("schannel_powershell_5.1", "schannel", "powershell", "5.1", "Schannel", "benign",
                    simple(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd]), n))
    pwsh = shutil.which("pwsh")
    if pwsh:
        jobs.append(Job("schannel_pwsh_7", "schannel", "pwsh", "7.6", "Schannel", "benign",
                        simple([pwsh, "-NoProfile", "-NonInteractive", "-Command",
                                f"try{{Invoke-WebRequest -SkipCertificateCheck '{URL}' | Out-Null}}catch{{}}"]), n))

    # --- OpenSSL CLI -----------------------------------------------------------
    ossl = shutil.which("openssl") or r"C:\Program Files\Git\mingw64\bin\openssl.exe"
    sclient = [ossl, "s_client", "-connect", "localhost:8443", "-servername", "localhost"]
    jobs.append(Job("opensslcli_default", "openssl-cli", "s_client", "3.2.3", "OpenSSL", "benign",
                    simple(sclient), n))

    # --- Client BẤT THƯỜNG (chỉ tới server LAB) -----------------------------------
    jobs += [
        Job("anom_scanner_openssl", "anomaly-scanner", "s_client ALL:COMPLEMENTOFALL", "3.2.3",
            "OpenSSL", "anomalous", simple(sclient + ["-tls1_2", "-cipher", "ALL:COMPLEMENTOFALL:@SECLEVEL=0"]), n,
            "liệt kê toàn bộ cipher kiểu công cụ quét"),
        Job("anom_legacy_tls10", "anomaly-legacy", "s_client -tls1", "3.2.3", "OpenSSL", "anomalous",
            simple(sclient + ["-tls1", "-cipher", "DEFAULT:@SECLEVEL=0"]), n, "thăm dò hạ cấp TLS 1.0"),
        Job("anom_python_custom", "anomaly-script", "python custom ctx", "3.14", "OpenSSL", "anomalous",
            simple([py, str(CLIENTS / "py_client.py"), URL, "custom"]), n, "không SNI, cipher cũ"),
        Job("anom_node_custom", "anomaly-script", "node custom ctx", "24", "OpenSSL", "anomalous",
            simple([str(Path(shutil.which("node") or "node")), str(CLIENTS / "node_client.js"), "custom"]), n),
        Job("anom_raw_minimal", "anomaly-customstack", "handcrafted minimal", "1", "none", "anomalous",
            simple([py, str(CLIENTS / "raw_hello.py"), "minimal"]), n, "TLS stack tự viết tối giản"),
        Job("anom_raw_legacy", "anomaly-customstack", "handcrafted legacy-export", "1", "none", "anomalous",
            simple([py, str(CLIENTS / "raw_hello.py"), "legacy"]), n),
        Job("anom_raw_randomized", "anomaly-ja3evasion", "handcrafted randomized", "1", "none", "anomalous",
            lambda i, tmp: [py, str(CLIENTS / "raw_hello.py"), "randomized", str(1000 + i)], n,
            "xáo trộn thứ tự cipher/extension mỗi phiên để né JA3"),
    ]
    return jobs


def run_session(argv: list[str], timeout: int = 45) -> tuple[int, str]:
    try:
        p = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                           timeout=timeout, encoding="utf-8", errors="replace")
        return p.returncode, p.stdout
    except subprocess.TimeoutExpired:
        return -1, "TIMEOUT"


def split_capture(session: Path, jobs_meta: list[dict]) -> None:
    """Tách bản ghi chung thành 1 pcap / job theo cửa sổ thời gian [t_start, t_end]."""
    with open(session, "rb") as fh:
        rd = dpkt.pcap.UniversalReader(fh)
        dlt = rd.datalink()
        pkts = [(float(ts), buf) for ts, buf in rd]
    for m in jobs_meta:
        out = OUT / f"{m['job_id']}.pcap"
        with open(out, "wb") as f:
            # snaplen mặc định của dpkt là 1500 -> Zeek coi gói loopback lớn là bị cắt cụt
            w = dpkt.pcap.Writer(f, snaplen=262144, linktype=dlt, nano=False)
            k = 0
            for ts, buf in pkts:
                if m["t_start"] <= ts <= m["t_end"]:
                    w.writepkt(buf, ts=ts)
                    k += 1
        m["packets"] = k


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="")
    ap.add_argument("--sessions", type=int, default=0)
    ap.add_argument("--resplit", action="store_true",
                    help="chỉ tách lại pcap theo job từ bản bắt _session_*.pcapng và jobs.csv có sẵn")
    args = ap.parse_args()
    if args.resplit:
        session = sorted(OUT.glob("_session_*.pcapng"))[-1]
        with open(OUT / "jobs.csv", encoding="utf-8") as f:
            meta = [dict(r, t_start=float(r["t_start"]), t_end=float(r["t_end"])) for r in csv.DictReader(f)]
        split_capture(session, meta)
        print(f"tách lại {len(meta)} job từ {session.name}")
        return 0
    cfg = yaml.safe_load((ROOT / "config" / "lab_clients.yaml").read_text(encoding="utf-8"))
    jobs = [j for j in discover_jobs(cfg) if j.job_id.startswith(args.only)]
    if args.sessions:
        for j in jobs:
            j.sessions = args.sessions
    OUT.mkdir(parents=True, exist_ok=True)
    print(f"{len(jobs)} job, {sum(j.sessions for j in jobs)} phiên")

    stop = threading.Event()
    tls_server.serve(8443, stop)
    time.sleep(1)
    session = OUT / "_session.pcapng"
    cap = subprocess.Popen([DUMPCAP, "-q", "-i", r"\Device\NPF_Loopback", "-f", "tcp port 8443",
                            "-w", str(session)],
                           creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
    time.sleep(3)
    meta = []
    with tempfile.TemporaryDirectory(prefix="dt031_") as tmpd:
        tmp = Path(tmpd)
        for j in jobs:
            t0 = time.time()
            libs, errs = set(), 0
            for i in range(j.sessions):
                rc, out = run_session(j.argv_for_session(i, tmp))
                for line in out.splitlines():
                    if line.startswith("LIB="):
                        libs.add(line[4:].strip())
                    if line.startswith("ERR=") or rc not in (0, 1):
                        errs += 1
                time.sleep(0.15)
            time.sleep(0.6)
            t1 = time.time()
            meta.append({"job_id": j.job_id, "family": j.family, "app": j.app, "version": j.version,
                         "tls_library": j.tls_library, "lib_detail": "; ".join(sorted(libs)),
                         "role": j.role, "sessions": j.sessions, "client_errors": errs,
                         "t_start": round(t0, 6), "t_end": round(t1, 6), "notes": j.notes})
            print(f"  {j.job_id:28s} {t1 - t0:6.1f}s  lib={'; '.join(sorted(libs))[:60]}")
            time.sleep(0.4)
    time.sleep(2)
    cap.send_signal(signal.CTRL_BREAK_EVENT)
    try:
        cap.wait(timeout=15)
    except subprocess.TimeoutExpired:
        cap.kill()
    stop.set()
    split_capture(session, meta)
    fields = list(meta[0])
    mode = "a" if args.only and (OUT / "jobs.csv").exists() else "w"
    with open(OUT / "jobs.csv", mode, newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        if mode == "w":
            w.writeheader()
        w.writerows(meta)
    session.rename(OUT / f"_session_{int(time.time())}.pcapng")
    print("Xong:", OUT)
    return 0


if __name__ == "__main__":
    sys.exit(main())
