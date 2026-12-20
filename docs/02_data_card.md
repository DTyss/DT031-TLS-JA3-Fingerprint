# 02 – Data card: nguồn, giấy phép, phiên bản, checksum, schema, chất lượng (Bước 2)

## 1. Nguồn dữ liệu

| ID | Nguồn | Vai trò | Phiên bản ghim | Ngày tải (UTC) | Giấy phép / điều khoản |
|---|---|---|---|---|---|
| **DS-Z** | Zeek sample PCAP resources = thư mục `testing/btest/Traces` của repo `zeek/zeek` (dataset D043 trong đề; trang docs.zeek.org/examples dùng các trace này) | Nguồn **chính** theo đề: trích xuất, EDA, drift lịch sử (Chrome 34→125), client tấn công (Heartbleed) | commit `138eb412a27035d3a7af6c65222e9347ba389295` (master 24/09/2026) | 2026-09-24 11:41 | BSD-3-Clause (tệp `COPYING`, © Regents of Univ. of California/LBNL/ICSI) |
| **DS-J** | Repo `FoxIO-LLC/ja4`: `pcap/`, snapshot kết quả chuẩn `rust/ja4/src/snapshots/`, `ja4plus-mapping.csv` | Kiểm chứng cài đặt JA4 (ground truth), dữ liệu trình duyệt thực, CSDL JA4+ làm CTI | commit `16b96d95c220762cf658f67d678cda2aac95c81e` (main 22/09/2026) | 2026-09-24 11:41 | JA4 (TLS client): BSD-3-Clause (`LICENSE-JA4`). JA4+ khác: FoxIO License 1.1, cho phép dùng học thuật/nội bộ, cấm thương mại hoá |
| **DS-L** | LAB tự sinh: 33 job client trên máy cá nhân, bắt loopback | Nhãn **chính xác** cho gom cụm, drift phiên bản, phát hiện | `data/raw/lab/jobs.csv`, bắt gói 24/09/2026 | – | Dữ liệu do nhóm tạo, chỉ chứa lưu lượng tới `localhost:8443` |
| **CTI** | abuse.ch SSLBL – *JA3 Fingerprint Blacklist* (`ja3_fingerprints.csv`) | Baseline blocklist, phân tích độ cũ của CTI | bản cập nhật cuối 2021-08-03 14:33 UTC (97 dòng) | 2026-09-24 | abuse.ch Terms of Use (CC0) |
| **TF** | ThreatFox của abuse.ch, bản đầy đủ do Internet Archive lưu ngày 9/1/2024 (`http://web.archive.org/web/20240109113213/https://threatfox.abuse.ch/export/csv/full`) | Thay cho dữ liệu CTA khi dựng lại bài báo (notebook 01) | 1.149.001 chỉ dấu từ 14/12/2020 đến 9/1/2024, dùng 1.146.184 chỉ dấu năm 2020-2023; sha256 `85296c23e1387ad8b1597ae0be0de5e442dda750ceb24623c74d21496e2319ca` | 2026-10-27 | CC0 (abuse.ch) |
| **VT** | VirusTotal API v3, báo cáo domain (`last_analysis_stats`) | Bước lọc domain độc như bài báo (loại domain có từ 4 công cụ báo độc) | kết quả lưu ở `data/raw/virustotal/domains.jsonl`, tra theo thứ tự số báo cáo giảm dần | 2026-10-27 | Điều khoản VirusTotal, key cá nhân không nộp |
| **TR** | Danh sách Tranco ID `827JV` (ngày 22/3/2023, đúng bản bài báo dùng) | Xác định dịch vụ phổ biến | sha256 `f7943c34f685c986b5be47d3c2ab9a8d61b7e9138e98f5bf6df69e96593fcb3f` | 2026-10-27 | Dùng cho nghiên cứu, trích dẫn Le Pochat và cộng sự (NDSS 2019) |

Phần mềm client dùng để sinh DS-L được tải từ nguồn chính thức và ghi checksum trong `tools/tools_manifest.csv`:
- Chrome for Testing headless-shell 120/124/131/138/145/153 (Google).
- Node.js 16/18/20/22 (nodejs.org, **đã khớp SHASUMS256.txt**).
- Python 3.8.10/3.9.13/3.10.11 embeddable (python.org).

Ngoài ra dùng các bản đã cài trên máy: Chrome 153, Edge 153, Python 3.11–3.14, Node 24, curl 8.11/8.21, PowerShell 5.1/7.6, OpenSSL 3.2.3.

Tái lập: `python scripts/download_data.py` (sparse + shallow fetch **đúng commit**), sau đó `python scripts/build_manifest.py --check`.

## 2. Manifest và checksum

`data/manifest.csv` có 882 dòng, mỗi dòng gồm `dataset, path, bytes, sha256, source_commit`.

| Dataset | Số tệp capture | Dung lượng |
|---|---|---|
| DS-Z | 809 | 40,11 MiB |
| DS-J | 39 | 5,54 MiB |
| DS-L | 33 | 1,13 MiB |
| CTI | 1 | 0,01 MiB |

## 3. Schema bảng phân tích chính `data/processed/clienthellos_all.csv`

Mỗi dòng là **một ClientHello** (một kết nối có thể có 2 ClientHello khi gặp HelloRetryRequest).

| Nhóm | Trường |
|---|---|
| Định danh | `dataset, pcap, stream, hello_index, session_id, source_id, ts, year` |
| 4-tuple | `client_ip, client_port, server_ip, server_port` |
| Trường TLS thô (đã bỏ GREASE, nối '-') | `legacy_version, record_version, tls_version, ciphers, extensions, groups, ec_point_formats, sig_algs, supported_versions, key_share_groups, sni, alpn, alpn_all, has_grease, n_ciphers, n_extensions` |
| Hình thái trên dây | `ch_len` (byte), `ch_records` (số record TLS), `ch_segments` (số đoạn TCP) |
| Fingerprint | `ja3, ja3_str, ja3n, ja3n_str, ja4, ja4_r, ja4_o, ja4_ab, ja3s, ja3s_str, ja4s` |
| Nhãn | `family, app, version, stack, role (benign/anomalous/unknown), label_source, confidence, job_id, lib_detail` |

## 4. Thống kê chất lượng dữ liệu (`experiments/results/eda/data_quality.json`)

| Chỉ số | DS-Z | DS-J | DS-L |
|---|---|---|---|
| Tệp / gói tin | 809 / 299.163 | 39 / 9.099 | 33 / 5.552 |
| Luồng TCP (một chiều) | 3.199 | 479 | 654 |
| Tệp có ClientHello | 74 | 15 | 33 |
| ClientHello thô → sau khử trùng | 98 → **94** | 162 → **96** | 326 → **326** |
| Lỗi phân tích | 1 (dương tính giả trong luồng SSH `putty-upload`) | 0 | 0 |
| SSLv2 ClientHello (không lấy fingerprint) | 2 | 0 | 0 |
| JA3 / JA3N / JA4 duy nhất | 62 / 60 / 62 | 90 / 14 / 15 | 142 / 32 / 23 |
| Có GREASE / có SNI | 11,7% / 39,4% | 86,5% / 99,0% | 36,2% / 95,1% |
| Phiên bản TLS | 1.2: 45, 1.3: 20, 1.0: 14, draft: 13, 1.1: 2 | 1.3: 85, 1.2: 7, 1.0: 4 | 1.3: 278, 1.2: 32, 1.0: 16 |
| Vai trò (benign/anomalous/unknown) | 46 / 5 / 43 | 89 / 0 / 7 | 270 / 56 / 0 |
| Năm bắt gói | 2007–2026 | 2013–2026 | 2026 |

Các quan sát khác:
- **Link-layer của DS-Z**: Ethernet 734 tệp, DLT_NULL 31, raw IPv4/IPv6 21, Linux SLL/SLL2 5, 802.11/radiotap 4… Có 1.538 gói thuộc link-layer không hỗ trợ và 272 phân mảnh IP (không ghép).
- **Kích thước ClientHello**: trung vị 508 byte, tối đa 2.259 byte. Có ClientHello trải qua nhiều đoạn TCP (`sigalg-grease.pcapng` – Chrome trên mạng thật). Trên loopback của LAB, ClientHello luôn nằm trong một đoạn.
- **Mất cân bằng lớp** trong DS-L: benign/anomalous = 4,8 : 1. Vì vậy không dùng Accuracy mà báo cáo precision, recall, FPR, F1.

## 5. Khử trùng lặp

Hai bản ghi được coi là trùng khi cùng `(client_ip, client_port, server_ip, server_port, ts làm tròn ms, ja3, hello_index)`. Ưu tiên giữ bản trong DS-Z, rồi DS-J, rồi DS-L. Tổng cộng loại **70 bản ghi** (`data/processed/dedup_log.csv`):
- 66 trong DS-J: `tls-sni.pcapng` là bản sao của `tls-handshake.pcapng`.
- 4 trong DS-Z: cặp `globus-url-copy*`, `tls-1.2-protocol-error` ≡ `tls-1.2-handshake-failure`, v.v.

## 6. Gán nhãn

- **DS-L**: nhãn **chính xác** theo job (client, phiên bản, thư viện TLS lấy từ chính tiến trình client, ví dụ "OpenSSL 1.1.1k | PY=3.8.10").
- **DS-Z/DS-J**: nhãn **yếu** theo bảng luật `data/labels/public_labels.csv` (35 luật, luật đầu tiên khớp được áp dụng). Mỗi nhãn ghi rõ nguồn (`filename`, `ja4db`, `sni`, `inference`) và mức tin cậy (`high/medium/low`). Chỉ nhãn `high/medium` được dùng để đánh giá gom cụm trên dữ liệu công khai.
- Client **bất thường** công khai: chỉ các trace Heartbleed (client là bên tấn công). `CVE-2015-3194.pcap` được gán `unknown` vì client trong đó là nạn nhân.

## 7. Ngăn rò rỉ train/test

- Đơn vị chia là **job** (client × phiên bản), không phải từng phiên. Toàn bộ phiên của một phiên bản mới chỉ nằm trong test.
- Khi giữ lại 50% phiên của job huấn luyện để làm test ("phiên mới của client đã biết"), mỗi phiên chỉ thuộc một phía. Hàm `make_split` có `assert` kiểm tra giao `session_id` rỗng.
- Khử trùng lặp làm **trước** khi chia, để một ClientHello không thể xuất hiện ở cả hai phía qua hai tệp pcap trùng nhau.
- Tham số (τ, trọng số, kịch bản) được **chốt trong `config/experiment.yaml` trước khi chạy**. Quét τ chỉ báo cáo như phân tích độ nhạy, không dùng để chọn lại τ.
