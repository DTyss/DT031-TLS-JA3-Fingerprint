# DT031 - Phân tích fingerprint TLS/JA3 trong phát hiện client bất thường

Đề tài bài tập lớn cuối kỳ học phần An toàn bảo mật hệ thống thông tin, Trường Đại học Tài nguyên và Môi trường TP.HCM.

- Sinh viên: Nguyễn Thành Danh, MSSV 1150080046, lớp 11_ĐH_THMT
- Giảng viên hướng dẫn: ThS. Phạm Trọng Huynh
- Bài báo gốc: Allegretta và cộng sự, "Web of shadows: Investigating malware abuse of internet services", Computers & Security 149 (2025) 104182, DOI [10.1016/j.cose.2024.104182](https://doi.org/10.1016/j.cose.2024.104182)
- Dataset của đề: Zeek sample PCAP resources (mã D043)

Repository này chứa toàn bộ mã nguồn, cấu hình, dữ liệu LAB tự sinh, kết quả, hình và bảng dùng trong báo cáo cuối kỳ. Báo cáo Word được nộp riêng theo yêu cầu của học phần.

## Nội dung

Project gồm hai phần.

1. Dựng lại bài báo gốc. Dữ liệu CTA của bài báo không công khai nên phần này dùng ThreatFox của abuse.ch (bản đầy đủ được Internet Archive lưu ngày 9/1/2024, giai đoạn 2020-2023, khoảng 1,15 triệu chỉ dấu), giữ đúng bản Tranco 827JV và bước lọc VirusTotal như bài báo, rồi so từng kết luận của RQ1 đến RQ3 với bài báo.
2. Phát triển: phát hiện client TLS bất thường từ ClientHello. Thư viện `ja3lab` trích ClientHello từ pcap, tính JA3, JA3N, JA4 và profile tập; bộ phát hiện hai tầng đo khoảng cách giữa các tập đặc trưng để tách bản nâng cấp lành tính khỏi client lạ. Mô hình được so với 10 mô hình đối chứng trên cùng cách chia, ngưỡng chọn trên validation, có bootstrap ghép cặp, McNemar, giá trị Shapley và kiểm tra trên ba tập dữ liệu ngoài (CTU-13, CIC-IDS2017, CIRA-CIC-DoHBrw-2020).

## Cấu trúc thư mục

| Thư mục | Nội dung |
|---|---|
| `src/ja3lab/` | thư viện chính: đọc pcap, phân tích ClientHello, tính fingerprint, khoảng cách, gom cụm, phát hiện, chỉ số |
| `tests/` | 40 test (unit, negative, integration) |
| `config/` | `experiment.yaml` (seed, trọng số, cách chia, lưới ngưỡng, kịch bản) và `lab_clients.yaml` |
| `notebooks/` | `01_dung_lai_bai_bao.ipynb` (dựng lại bài báo trên ThreatFox), `02_ja3_tren_zeek.ipynb` (JA3/JA4 trên dữ liệu Zeek) |
| `experiments/` | các thí nghiệm E1 đến E5, đánh giá cuối kỳ (`run_final.py`), tập ngoài (`run_external.py`) và script vẽ hình |
| `experiments/results/` | kết quả dạng CSV/JSON, mỗi thư mục con ứng với một thí nghiệm |
| `experiments/figures/` | toàn bộ hình dùng trong báo cáo |
| `experiments/logs/` | nhật ký các lần chạy |
| `scripts/` | tải dữ liệu, dựng tập dữ liệu, đối chiếu với tshark/pyja3/Zeek, sinh LAB (`scripts/lab/`), tổng hợp số liệu |
| `data/raw/lab/` | pcap của bộ LAB tự sinh (33 client có nhãn) |
| `data/processed/` | ClientHello đã trích ra dạng CSV |
| `data/raw/virustotal/` | kết quả tra VirusTotal đã lưu (không chứa khoá) |
| `references/` | bài báo gốc (bản truy cập mở CC BY-NC) và bảng số liệu của hình xu hướng |
| `docs/` | tài liệu theo 8 bước của đề, kết quả thực nghiệm và danh sách tài liệu tham khảo có DOI |
| `docker/zeek/` | Dockerfile chạy Zeek để đối chiếu |

## Cài đặt

Cần Python 3.14 (đã chạy trên Windows 11). Muốn đối chiếu với tshark thì cần Wireshark, muốn chạy Zeek thì cần Docker.

```bash
python -m pip install uv
python -m uv venv .venv --python 3.14
python -m uv pip install --python .venv/Scripts/python.exe -r requirements.lock.txt
```

Chạy bộ kiểm thử:

```bash
.venv/Scripts/python -m pytest -q
```

## Chạy lại

Tải dữ liệu công khai (Zeek sample PCAP và bộ pcap JA4 của FoxIO, đúng commit đã ghi trong cấu hình) rồi chạy toàn bộ thí nghiệm E1 đến E5 và phần đánh giá cuối kỳ:

```bash
.venv/Scripts/python scripts/download_data.py
.venv/Scripts/python scripts/run_all.py
```

Chạy riêng phần đánh giá cuối kỳ và vẽ lại hình:

```bash
.venv/Scripts/python experiments/run_final.py
.venv/Scripts/python experiments/make_figures_final.py
.venv/Scripts/python scripts/export_summary.py
.venv/Scripts/python scripts/make_results_md.py
```

Dựng lại bài báo và phần JA3 trên dữ liệu Zeek bằng hai notebook:

```bash
.venv/Scripts/jupyter nbconvert --to notebook --execute --inplace notebooks/01_dung_lai_bai_bao.ipynb
.venv/Scripts/jupyter nbconvert --to notebook --execute --inplace notebooks/02_ja3_tren_zeek.ipynb
```

Notebook 01 tự tải ThreatFox và Tranco nếu chưa có (khoảng 65 MB). Kết quả tra VirusTotal đã được lưu sẵn trong `data/raw/virustotal/domains.jsonl`, nên chạy lại không cần khoá API. Notebook không truy cập URL độc.

Kiểm tra trên ba tập dữ liệu ngoài:

```bash
.venv/Scripts/python scripts/download_external.py ctu13
.venv/Scripts/python experiments/run_external.py
```

Hai tập CIC-IDS2017 (ngày thứ Tư) và CIRA-CIC-DoHBrw-2020 phải đăng ký trên trang của CIC rồi tự tải vào `data/raw/external/cicids2017/` và `data/raw/external/dohbrw2020/`. Kết quả nằm ở `experiments/results/G_external/`.

## Dữ liệu và bảo mật

- Dữ liệu công khai tải lại được (Zeek, FoxIO, ThreatFox, Tranco, các tập ngoài) không đưa lên repository vì dung lượng lớn; các script trong `scripts/` tải lại đúng phiên bản và `data/manifest.csv` lưu SHA-256 để đối chiếu.
- Bộ LAB được sinh trên loopback bằng `scripts/lab/generate_lab.py`, chỉ dùng chứng chỉ tự ký của LAB; pcap của LAB có sẵn trong `data/raw/lab/`.
- Repository không chứa khoá API. Muốn tra thêm VirusTotal thì tự tạo tệp `.secrets/virustotal_api_key.txt` (thư mục `.secrets/` đã nằm trong `.gitignore`) và tăng biến `TRA_THEM` trong cell [6] của notebook 01.

## Đối chiếu hình và bảng trong báo cáo

| Báo cáo | Tệp trong repository |
|---|---|
| Hình 1 | `experiments/figures/fig19_xu_huong.png`, số liệu `references/xu_huong_hieu_nang.csv` |
| Hình 2 | `experiments/figures/fig11_baibao_hinh5.png` (Hình 5 của bài báo gốc, giấy phép CC BY-NC 4.0) |
| Hình 3, Bảng 9, Bảng 10 | `experiments/figures/fig13_du_lieu.png`, `experiments/results/F_final/data_stats.csv`, `experiments/results/F_final/dedup_thresholds.csv` |
| Hình 4 | `experiments/figures/fig01_pipeline.png` |
| Hình 5, Bảng 14 đến Bảng 20 | `experiments/figures/fig12_dunglai_hinh5.png`, `experiments/results/dung_lai_bai_bao/so_sanh_bai_bao.csv`, output của `notebooks/01_dung_lai_bai_bao.ipynb`, `data/raw/virustotal/domains.jsonl` |
| Hình 6 | `experiments/figures/fig03_session_stability.png`, `experiments/results/E1_drift/session_stability_lab.csv` |
| Hình 7, Hình 8, Bảng 23 | `experiments/figures/fig05_version_step_change.png`, `experiments/figures/fig04_chrome_timeline.png`, `experiments/results/E1_drift/` |
| Bảng 8 | `experiments/results/F_final/lab_families.csv` |
| Bảng 11 | `experiments/results/F_final/leakage_summary.csv`, `experiments/results/F_final/leakage_val_test.csv` |
| Bảng 21, Bảng 22 | `experiments/results/crosscheck/` |
| Bảng 24, Bảng 25 | `experiments/results/E2_clustering/clustering_summary.csv` |
| Hình 9, Bảng 26 | `experiments/figures/fig08_tau_sweep.png`, `experiments/results/E3_detection/tau_sweep_summary.csv`, `experiments/results/F_final/tau_star.csv` |
| Hình 10, Hình 12, Bảng 27 | `experiments/figures/fig14_so_sanh_mo_hinh.png`, `experiments/figures/fig15_ma_tran_nham_lan.png`, `experiments/results/F_final/baselines_summary.csv` |
| Hình 11, Bảng 28 | `experiments/figures/fig18_bootstrap.png`, `experiments/results/F_final/bootstrap_paired.csv`, `experiments/results/F_final/baselines_mcnemar.csv` |
| Hình 13 | `experiments/figures/fig09_ablation.png`, `experiments/results/E3_detection/ablation_summary.csv` |
| Hình 14 | `experiments/figures/fig17_do_ben.png`, `experiments/results/F_final/robust_learning_curve.csv`, `experiments/results/F_final/robust_gap.csv` |
| Hình 15 | `experiments/figures/fig16_shap.png`, `experiments/results/F_final/shap_values.csv` |
| Hình 16, Bảng 30 | `experiments/figures/fig10_popularity_visibility.png`, `experiments/results/E4_paper_analogs/popularity_visibility_heatmap.csv`, `experiments/results/E4_paper_analogs/ja4db_coverage_lab.csv` |
| Bảng 29 | `experiments/results/G_external/*_transfer_summary.csv`, `experiments/results/G_external/*_adapt_summary.csv` |
| Bảng 31 | `experiments/results/perf/extraction_benchmark.csv` |
| Bảng 33 | output cell [13] của `notebooks/01_dung_lai_bai_bao.ipynb` |

Số liệu tổng hợp mà báo cáo đọc vào nằm ở `experiments/results/so_lieu_tong_hop.json`; bảng kết quả dạng văn bản ở `docs/06_ket_qua_thuc_nghiem.md`.
