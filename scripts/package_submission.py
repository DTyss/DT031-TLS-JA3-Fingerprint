"""Đóng gói bài nộp: dist/DT031_NguyenThanhDanh_1150080046.zip

Loại trừ: môi trường ảo, bộ cài client (tools/), dữ liệu công khai tải lại được
(data/raw/zeek, data/raw/ja4), log thô của Zeek, cache. Giữ: dữ liệu LAB tự sinh
(không tái tạo y hệt được) + manifest. Trước khi nén, quét secret / khoá riêng /
đường dẫn cá nhân; gặp phát hiện nghiêm trọng thì dừng.
"""
from __future__ import annotations

import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
NAME = "DT031_NguyenThanhDanh_1150080046"
EXCLUDE_DIRS = {".venv", "tools", "dist", "__pycache__", ".pytest_cache", ".git", "_backup", ".ipynb_checkpoints", ".secrets"}
EXCLUDE_PREFIX = ("data/raw/zeek/", "data/raw/external/", "data/processed/external/", "data/raw/ja4/", "data/raw/circl_osint/", "data/raw/tranco/", "data/raw/abusech/", "data/raw/abusech_2023/", "experiments/results/crosscheck/zeek_zeek/logs/",
                  "experiments/results/crosscheck/zeek_ja4/logs/", "experiments/results/crosscheck/zeek_lab/logs/")
SECRET_PATTERNS = {
    "private_key": re.compile(rb"-----BEGIN (?:EC |RSA |ENCRYPTED )?PRIVATE KEY-----"),
    "aws_key": re.compile(rb"AKIA[0-9A-Z]{16}"),
    "github_token": re.compile(rb"gh[pousr]_[A-Za-z0-9]{36}"),
    "generic_secret": re.compile(rb"(?i)(api[_-]?key|secret|password)\s*[:=]\s*['\"][^'\"]{8,}"),
}
TEXT_SUFFIX = {".py", ".md", ".yaml", ".yml", ".txt", ".csv", ".json", ".toml", ".js", ".cfg", ".ipynb", ""}


def files():
    for p in sorted(ROOT.rglob("*")):
        rel = p.relative_to(ROOT).as_posix()
        if p.is_dir() or any(part in EXCLUDE_DIRS for part in p.relative_to(ROOT).parts):
            continue
        if (rel.startswith(EXCLUDE_PREFIX) or rel.startswith("data/raw/lab/_session")
                or "HuongDanTrinhBay" in rel):          # tài liệu tự dùng, không nộp
            continue
        yield p, rel


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    findings = []
    chosen = list(files())
    for p, rel in chosen:
        if p.suffix.lower() in {".key", ".pem", ".p12", ".pfx"}:
            findings.append((rel, "tệp khoá"))
            continue
        if p.suffix.lower() in TEXT_SUFFIX and p.stat().st_size < 20 * 2**20:
            data = p.read_bytes()
            for name, rx in SECRET_PATTERNS.items():
                if rx.search(data):
                    findings.append((rel, name))
    if findings:
        print("DỪNG – phát hiện nội dung nghi là bí mật (khoá, token, mật khẩu):")
        for f in findings:
            print("  ", *f)
        return 1
    DIST.mkdir(exist_ok=True)
    out = DIST / f"{NAME}.zip"
    total = 0
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for p, rel in chosen:
            z.write(p, f"{NAME}/{rel}")
            total += p.stat().st_size
    print(f"{len(chosen)} tệp, {total / 2**20:.1f} MiB -> {out} ({out.stat().st_size / 2**20:.1f} MiB)")
    print("Quét secret: không phát hiện khoá riêng/token/mật khẩu.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
