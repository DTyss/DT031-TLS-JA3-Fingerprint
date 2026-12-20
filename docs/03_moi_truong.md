# 03 – Môi trường tái lập (Bước 3)

## 1. Phần cứng / hệ điều hành đã chạy

| Thành phần | Giá trị |
|---|---|
| CPU | Intel Core i7-12700H (14 nhân, 20 luồng) |
| RAM | 15,7 GB |
| OS | Windows 11 Home Single Language, build 26200 |
| Docker | Docker Desktop, engine 29.3.1 (WSL2) |
| Git | 2.47.1.windows.1 |

## 2. Phần mềm và phiên bản khoá

| Thành phần | Phiên bản | Ghi chú |
|---|---|---|
| Python (venv `.venv`) | 3.14.4 | tạo bằng `uv 0.11.7` |
| Thư viện Python | `requirements.txt` (trực tiếp) + `requirements.lock.txt` (41 gói, `uv pip freeze`) | dpkt 1.9.8, numpy 2.5.3, pandas 3.0.6, scipy 1.18.1, scikit-learn 1.9.1, matplotlib 3.11.2, pyja3 1.0.0 |
| tshark / dumpcap | Wireshark 4.6.8 (v4.6.8-0-ge677bf052328) | tham chiếu JA3/JA4 + bắt gói loopback qua Npcap |
| Zeek | 9.0.0, image `zeek/zeek@sha256:70733f4e…16de5` | build lại thành `dt031-zeek:1.0` với `zkg`: `zeek/salesforce/ja3` (master) và `zeek/foxio/ja4` v1.0.1 (`docker/zeek/Dockerfile`) |
| ja3 (Salesforce) | pyja3 1.0.0 | baseline trích xuất, xử lý từng gói |

## 3. Cấu trúc thư mục `DT031_Project/`

```
DT031_Project/
├── README.md                     hướng dẫn chạy từ đầu
├── config/experiment.yaml        MỌI tham số: nguồn+commit, seed, trọng số, τ, kịch bản
├── config/lab_clients.yaml       client/phiên bản cho bộ LAB
├── docs/00..08_*.md              tài liệu theo 8 bước của đề
├── references/                   bài báo gốc (PDF + text)
├── data/
│   ├── raw/        (không nộp)   pcap Zeek, FoxIO, LAB, CTI  ← scripts/download_data.py
│   ├── labels/public_labels.csv  luật gán nhãn yếu cho dữ liệu công khai
│   ├── manifest.csv              SHA-256 từng tệp thô
│   └── processed/                bảng ClientHello (từng dataset + hợp nhất), dedup log
├── src/ja3lab/                   thư viện: netio, tls, fingerprints, extract, similarity,
│                                 clustering, detection, metrics, names
├── scripts/                      run_all.py (chạy lại toàn pipeline), tải dữ liệu, manifest, đối chiếu tshark/pyja3/Zeek,
│   └── lab/                      benchmark, dựng dataset; sinh bộ LAB (server + client)
├── experiments/
│   ├── run_experiments.py        E1–E5
│   ├── run_final.py              F1–F5: khử trùng lặp, 10 mô hình đối chứng, Shapley, độ bền
│   ├── make_figures.py, make_figures_final.py   vẽ hình
│   ├── figures/                  hình (PNG)
│   ├── results/                  kết quả thô + tổng hợp (CSV/JSON), run_manifest.json, so_lieu_tong_hop.json
│   └── logs/                     log mỗi lần chạy
├── tests/                        unit / integration / negative (pytest)
└── docker/zeek/Dockerfile        môi trường Zeek tham chiếu
```

Báo cáo và slide không nằm trong project; chúng được nộp riêng.

## 4. Seed và tính tất định

- `seeds: [0, 1, 2, 3, 4]` (5 lần chạy, đề yêu cầu tối thiểu 3). Seed điều khiển: lấy mẫu 80% phiên ở E2; gán job vào train ở S2; giữ lại 50% phiên và lấy mẫu 80% phiên bất thường ở E3.
- Client "randomized" trong LAB dùng seed `1000 + i` cho từng phiên, nên thứ tự xáo trộn tái lập được.
- Các khâu còn lại (trích xuất, fingerprint, gom cụm phân cấp) là tất định.
- `experiments/results/run_manifest.json` ghi SHA-256 của cấu hình và của bảng dữ liệu hợp nhất tại lần chạy, cùng phiên bản Python/nền tảng.

## 5. Lưu ý khi tái lập trên máy khác

- Bộ LAB phụ thuộc vào phần mềm trên máy (Chrome/Edge/Schannel của Windows). Chạy lại ở máy khác sẽ ra fingerprint khác, và đây chính là hiện tượng drift mà đề tài đo. Vì vậy các pcap LAB gốc được giữ kèm manifest SHA-256 để phân tích lại **đúng dữ liệu đã dùng**.
- Bắt loopback trên Windows cần Npcap có "Adapter for loopback traffic capture". Trên Linux thay `-i \Device\NPF_Loopback` bằng `-i lo`.
- Phân tích (E1–E5) chỉ cần Python + `data/processed/clienthellos_all.csv`, không cần Docker/tshark.
