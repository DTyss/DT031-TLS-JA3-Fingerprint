# 08 – Đóng gói, demo, đạo đức và làm sạch dữ liệu (Bước 8)

## 1. Sản phẩm nộp

| Sản phẩm | Vị trí |
|---|---|
| Báo cáo cuối kỳ (.docx + .pdf; 40 trang tính từ phần mở đầu, không kể bìa, mục lục và danh mục viết tắt; theo 7 mục của hướng dẫn cuối kỳ; 32 tài liệu tham khảo đều có DOI) | nộp riêng, không nằm trong project |
| Slide trình bày cuối kỳ (.pptx, 13 slide) | nộp riêng, không nằm trong project |
| Hình dùng trong báo cáo | `experiments/figures/` |
| Mã nguồn + test | `src/ja3lab/`, `scripts/`, `experiments/`, `tests/` |
| Dữ liệu dẫn xuất hợp pháp | `data/processed/*.csv`, `data/labels/`, `data/manifest.csv`; pcap LAB tự sinh `data/raw/lab/` |
| Kết quả thô + tổng hợp | `experiments/results/**` (CSV/JSON), `run_manifest.json` |
| Hướng dẫn tái lập | `README.md`, `docs/03_moi_truong.md` |
| Gói nộp | `python scripts/package_submission.py` → `dist/DT031_NguyenThanhDanh_1150080046.zip` |

Không đóng gói, vì tải lại được bằng script với commit ghim:
- Pcap Zeek/FoxIO: `scripts/download_data.py`.
- Bộ cài client: `scripts/lab/fetch_clients.py`.
- `.venv`: `requirements.lock.txt`.

## 2. Demo (2–3 phút)

```bash
.venv/Scripts/python scripts/demo.py data/raw/lab/chromium_hs_153.pcap                 # Chrome mới: CHANGED, không cảnh báo
.venv/Scripts/python scripts/demo.py data/raw/zeek/testing/btest/Traces/tls/heartbleed.pcap   # công cụ khai thác: NOVEL → cảnh báo
.venv/Scripts/python scripts/demo.py data/raw/lab/anom_raw_randomized.pcap             # giả dạng Chrome: lọt (giới hạn)
```

## 3. Kịch bản video ngắn (≈ 4 phút)

| Thời điểm | Nội dung | Màn hình |
|---|---|---|
| 0:00–0:30 | Bài toán: HTTPS khiến blocklist domain/URL mất tác dụng (bài báo *Web of shadows*), nên cần nhận diện **client** qua ClientHello | slide 2–3 |
| 0:30–1:15 | Pipeline + đối chiếu tshark/Zeek/FoxIO (JA3 trùng 100%) | slide pipeline, `pytest` chạy 40 test |
| 1:15–2:15 | Drift: Chrome 12 phiên → 12 JA3 khác nhau; Kyber → ML-KEM; Python 3.10 đổi cipher | Hình 3–5 |
| 2:15–3:15 | Demo 3 pcap bằng `scripts/demo.py` | terminal |
| 3:15–4:00 | Kết quả phát hiện (Hình 7), giới hạn (mimicry, va chạm Schannel ↔ IcedID), hướng phát triển | slide kết luận |

## 4. Ràng buộc an toàn / đạo đức (đối chiếu yêu cầu đề)

| Yêu cầu | Cách tuân thủ |
|---|---|
| Chỉ dùng dữ liệu công khai | Zeek (BSD-3), FoxIO JA4 (BSD-3 / FoxIO 1.1, dùng học thuật), abuse.ch SSLBL (CC0). Không dùng dữ liệu của người khác |
| Chỉ thao tác trên máy/hệ thống do nhóm sở hữu | Bộ LAB chạy trên máy cá nhân của sinh viên. Server TLS **chỉ bind loopback** (127.0.0.1, ::1). Mọi client (kể cả client "bất thường") chỉ kết nối `localhost:8443` |
| Không quét/tấn công mục tiêu thật | Client "scanner" chỉ liệt kê cipher tới server LAB. Không chạy mẫu malware nào; hành vi né JA3 được mô phỏng bằng script tự viết (`raw_hello.py`) |
| Không thu dữ liệu cá nhân | dumpcap dùng bộ lọc `tcp port 8443` trên adapter loopback, không bắt lưu lượng Wi-Fi/Ethernet thật. Trình duyệt headless chạy với profile tạm, tắt đồng bộ/background networking |
| Làm sạch secret | Khoá riêng của chứng chỉ LAB nằm trong `tools/lab_cert/` (không nộp). `package_submission.py` quét khoá riêng/token/mật khẩu và **dừng** nếu phát hiện |
| Giấy phép phần mềm tải về | Chrome for Testing, Node.js, Python embeddable từ nguồn chính thức, ghi SHA-256; Node đã xác minh với SHASUMS256.txt |

## 5. Checklist trước khi nộp

- [x] `pytest`: 39/39 passed
- [x] `python scripts/build_manifest.py --check`: mọi tệp khớp SHA-256
- [x] `experiments/results/run_manifest.json`: SHA-256 của cấu hình và dữ liệu tại lần chạy cuối
- [x] Báo cáo nêu rõ đóng góp riêng và không tuyên bố vượt bài báo
- [x] Quét secret trong gói nộp
