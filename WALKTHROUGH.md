# WALKTHROUGH – Học lại project DT031 từng bước

> Tài liệu này dẫn bạn đi qua toàn bộ project **theo đúng thứ tự 8 bước của đề** (file xlsx, dòng STT 31). Mỗi bước có cùng cấu trúc:
>
> - 🎯 **Đề yêu cầu gì**
> - 🧠 **Khái niệm cần hiểu**
> - 🛠 **Đã làm gì** (có link tới file/dòng code)
> - ▶️ **Tự chạy để quan sát**
> - 📊 **Đọc kết quả**
> - ✅ **Tự kiểm tra**: câu hỏi kèm đáp án thu gọn, bấm để mở
>
> Nên mở song song: tài liệu này bên trái, file code/kết quả bên phải (VS Code: `Ctrl+Shift+V` để xem Markdown, bấm vào link để nhảy tới file).

---

## Mục lục

- [0. Chuẩn bị và bức tranh tổng thể](#0-chuẩn-bị-và-bức-tranh-tổng-thể)
- [Phần A – Kiến thức nền (đọc trước)](#phần-a--kiến-thức-nền-đọc-trước)
  - [A1. ClientHello là gì](#a1-clienthello-là-gì)
  - [A2. JA3, JA3N, JA4 – tính bằng tay](#a2-ja3-ja3n-ja4--tính-bằng-tay)
  - [A3. Bài toán "client bất thường" và vì sao drift là vấn đề](#a3-bài-toán-client-bất-thường-và-vì-sao-drift-là-vấn-đề)
- [Phần B – 8 bước của đề](#phần-b--8-bước-của-đề)
  - [Bước 1 – Đọc bài báo, lập phiếu tái lập](#bước-1--đọc-bài-báo-lập-phiếu-tái-lập)
  - [Bước 2 – Chuẩn bị dữ liệu](#bước-2--chuẩn-bị-dữ-liệu)
  - [Bước 3 – Môi trường tái lập](#bước-3--môi-trường-tái-lập)
  - [Bước 4 – EDA và threat model](#bước-4--eda-và-threat-model)
  - [Bước 5 – Baseline, biến thể và kiểm thử](#bước-5--baseline-biến-thể-và-kiểm-thử)
  - [Bước 6 – Ma trận thí nghiệm](#bước-6--ma-trận-thí-nghiệm)
  - [Bước 7 – Đánh giá và phân tích](#bước-7--đánh-giá-và-phân-tích)
  - [Bước 8 – Đóng gói](#bước-8--đóng-gói)
- [Phần C – Ôn tập để bảo vệ](#phần-c--ôn-tập-để-bảo-vệ)

---

## 0. Chuẩn bị và bức tranh tổng thể

### 0.1. Tóm tắt project trong 30 giây

> Khi malware dùng dịch vụ hợp pháp qua HTTPS (bài báo *Web of shadows*), chặn theo domain/URL không còn hiệu quả. Tín hiệu còn lại mà không cần giải mã là **ClientHello** – gói đầu tiên của TLS, gửi ở dạng rõ, cho biết *phần mềm nào* đang kết nối.
>
> Project làm 4 việc:
> 1. Viết bộ trích xuất fingerprint (JA3/JA4) từ PCAP và kiểm chứng với tshark/Zeek.
> 2. Đo xem fingerprint **đổi thế nào theo phiên và theo phiên bản phần mềm**: Chrome đổi JA3 mỗi kết nối; Kyber → ML-KEM làm đổi fingerprint.
> 3. Gom cụm client.
> 4. Phát hiện client lạ bằng detector **2 tầng**: thay đổi nhỏ = nâng cấp (không báo), thay đổi lớn = client lạ (báo).
>
> Kết quả: độ chính xác cảnh báo 1,00 so với 0,26 của JA3. Giới hạn: không bắt được client giả dạng Chrome.

### 0.2. Bản đồ thư mục – cái gì nằm ở đâu

| Thư mục/tệp | Vai trò | Đọc khi học bước |
|---|---|---|
| [config/experiment.yaml](config/experiment.yaml) | **Mọi tham số**: commit dữ liệu, seed, trọng số, τ, kịch bản | 3, 6 |
| [config/lab_clients.yaml](config/lab_clients.yaml) | Danh sách client/phiên bản tải về cho LAB | 2 |
| [docs/](docs/) | Tài liệu chính thức theo 8 bước (`00`…`08`) | mọi bước |
| [src/ja3lab/](src/ja3lab/) | Thư viện chính (9 module) | 5 |
| [scripts/](scripts/) | Tải dữ liệu, manifest, đối chiếu tham chiếu, dựng dataset, demo | 2, 3, 8 |
| [scripts/lab/](scripts/lab/) | Sinh bộ dữ liệu LAB (server TLS + client) | 2 |
| [experiments/run_experiments.py](experiments/run_experiments.py) | Thí nghiệm E1–E5 | 6, 7 |
| [experiments/run_final.py](experiments/run_final.py) | Đánh giá bổ sung F1–F5 cho bản cuối kỳ | 6, 7 |
| [experiments/run_external.py](experiments/run_external.py) | Kiểm tra trên CTU-13, CIC-IDS2017, CIRA-CIC-DoHBrw-2020 (G) | 6, 7 |
| [experiments/results/](experiments/results/) | Kết quả thô + tổng hợp (CSV/JSON) | 7 |
| [experiments/figures/](experiments/figures/) | Hình (PNG) | 7 |
| [tests/](tests/) | 40 test (unit / integration / negative) | 5 |

Báo cáo và slide không nằm trong project; chúng được nộp riêng.

### 0.3. Quy ước chạy lệnh

Mọi lệnh chạy **từ thư mục gốc của project** (`DT031_Project/`). Trong Git Bash:

```bash
cd /e/DDisk/AnToanThongTin/DT031_Project
export PYTHONPATH=src
```

Trong PowerShell dùng `$env:PYTHONPATH = "src"` thay cho dòng `export`. Python của project là `.venv/Scripts/python`.

Kiểm tra nhanh môi trường còn chạy tốt:

```bash
.venv/Scripts/python -m pytest
```

Kết quả mong đợi: `39 passed`.

### 0.4. Luồng dữ liệu của cả project (nhìn một lần cho nhớ)

```
             Bước 2                       Bước 5                          Bước 6–7
PCAP ──► download_data.py ──► data/raw ──► ja3lab.extract ──► *_clienthellos.csv
(Zeek, FoxIO)                 (+ LAB tự sinh)                    │
                                                                 ▼
                                               build_dataset.py (gán nhãn, khử trùng)
                                                                 │
                                                  data/processed/clienthellos_all.csv
                                                                 │
                                          run_experiments.py (E1 drift, E2 cụm, E3 phát hiện,
                                                              E4 bài báo, E5 chi phí)
                                                                 │
                                   experiments/results/*  ──►  make_figures.py ──► experiments/figures/
```

Hình tổng quan: [experiments/figures/fig01_pipeline.png](experiments/figures/fig01_pipeline.png)

---

## Phần A – Kiến thức nền (đọc trước)

### A1. ClientHello là gì

🧠 Mỗi kết nối HTTPS bắt đầu bằng bắt tay TLS. Gói đầu tiên client gửi là **ClientHello**, ở dạng **chưa mã hoá**. Nó chứa:

| Trường | Ý nghĩa | Ví dụ |
|---|---|---|
| `legacy_version` | phiên bản TLS "cũ" (TLS 1.3 vẫn ghi 0x0303 = 771) | 771 |
| `cipher_suites` | danh sách thuật toán mã hoá client hỗ trợ, **theo thứ tự ưu tiên** | 4865 (TLS_AES_128_GCM_SHA256)… |
| `extensions` | danh sách phần mở rộng, **theo thứ tự client viết** | 0 = SNI, 10 = supported_groups, 16 = ALPN, 43 = supported_versions… |
| `supported_groups` | nhóm trao đổi khoá | 29 = x25519, 4588 = X25519MLKEM768 (hậu lượng tử) |
| `signature_algorithms` | thuật toán chữ ký chấp nhận | 1027 = ecdsa_secp256r1_sha256 |
| `server_name` (SNI) | tên máy chủ muốn tới | `localhost`, `www.google.com` |
| `ALPN` | giao thức tầng trên | `h2`, `http/1.1` |

Mỗi thư viện TLS (BoringSSL của Chrome, OpenSSL, Schannel của Windows…) và mỗi cấu hình tạo ra một ClientHello khác nhau. Đó là cơ sở của "fingerprint".

▶️ **Tự xem bằng Wireshark**
1. Mở [data/raw/lab/python_urllib_3.14.pcap](data/raw/lab/python_urllib_3.14.pcap) bằng Wireshark.
2. Gõ bộ lọc `tls.handshake.type == 1` để chỉ hiện ClientHello.
3. Mở rộng *Transport Layer Security → Handshake Protocol: Client Hello* và xem Cipher Suites, Extensions.
4. Kéo xuống cuối: Wireshark tự tính sẵn `JA3`, `JA3 Fullstring`, `JA4`.

**GREASE (RFC 8701).** Chrome chèn giá trị rác ngẫu nhiên dạng `0x?A?A` (0x0a0a, 0x1a1a, … 0xfafa) vào danh sách cipher/extension/group, để máy chủ không "cứng nhắc". Mọi fingerprint đều phải **bỏ GREASE**, nếu không Chrome sẽ ra fingerprint khác nhau mỗi lần. Xem cách project định nghĩa GREASE: [tls.py:12](src/ja3lab/tls.py#L12).

### A2. JA3, JA3N, JA4 – tính bằng tay

Dùng bản ghi **thật** của Python 3.14 (urllib) trong LAB:

```
legacy_version     = 771
ciphers            = 4866-4867-4865-49196-49200-49195-49199-52393-52392-49188-49192-49187-49191-159-158-107-103-255
extensions         = 0-11-10-35-16-22-23-49-13-43-45-51-21
groups             = 29-23-30-25-24-256-257-258-259-260
ec_point_formats   = 0-1-2
```

**JA3 (Salesforce, 2017).** Nối 5 trường bằng dấu phẩy, bên trong nối bằng `-`, rồi băm MD5:

```
JA3 string = 771,4866-4867-...-255,0-11-10-35-16-22-23-49-13-43-45-51-21,29-23-30-25-24-256-257-258-259-260,0-1-2
JA3        = md5(JA3 string) = 331a436afb23d4e31134c11b301bdcb5
```

Điểm mấu chốt: JA3 **giữ thứ tự**. Đổi thứ tự một extension thì MD5 thay đổi hoàn toàn. Code: [fingerprints.py:37](src/ja3lab/fingerprints.py#L37).

**JA3N.** Giống JA3 nhưng **sắp xếp** danh sách extension trước khi băm, nên chống được việc xáo trộn thứ tự.

**JA4 (FoxIO, 2023)** có dạng `a_b_c`. Với bản ghi trên, JA4 = `t13d1813h1_85036bcba153_d339722ba4af`:

| Phần | Giá trị | Giải mã |
|---|---|---|
| `a` | `t13d1813h1` | `t` = TCP · `13` = TLS 1.3 (lấy từ supported_versions) · `d` = có SNI (`i` nếu không) · `18` = 18 cipher · `13` = 13 extension · `h1` = ký tự đầu + cuối của ALPN "http/1.1" |
| `b` | `85036bcba153` | 12 ký tự đầu SHA-256 của danh sách cipher **đã sắp xếp** (dạng hex) |
| `c` | `d339722ba4af` | 12 ký tự đầu SHA-256 của (extension **đã sắp xếp**, bỏ SNI và ALPN) + `_` + signature_algorithms theo thứ tự gốc |

⚠️ JA4 **không chứa** `supported_groups` và `ec_point_formats`. Chi tiết này rất quan trọng ở Bước 7: JA4 "không thấy" chuyển đổi hậu lượng tử. Code: [fingerprints.py:81](src/ja3lab/fingerprints.py#L81).

▶️ **Tự tính lại bằng code**

```bash
.venv/Scripts/python -c "
import sys; sys.path.insert(0, 'src')
from pathlib import Path
from ja3lab.extract import extract_pcap
recs, errs, st = extract_pcap(Path('data/raw/lab/python_urllib_3.14.pcap'), 'demo', 'x')
r = recs[0]
print(r['ja3_str']); print(r['ja3']); print(r['ja4']); print(r['ja4_r'])
import hashlib; print(hashlib.md5(r['ja3_str'].encode()).hexdigest() == r['ja3'])
"
```

**Hiện tượng hoán vị extension.** Từ Chrome 110, trình duyệt xáo trộn thứ tự extension ở mỗi kết nối. Hai phiên **cùng** Chrome 131 trong LAB:

| Phiên | Thứ tự extension | JA3 | JA3N | JA4 |
|---|---|---|---|---|
| 1 | `65281-11-51-23-65037-5-16-10-0-35-45-17513-13-43-18-27` | `d0ba12bae58f…` | `dee19b855b65…` | `t13d1516h2_8daaf6152771_02713d6af862` |
| 2 | `13-0-16-5-27-17513-18-45-23-43-65037-51-35-11-10-65281` | `a3a4899ab2fa…` | `dee19b855b65…` | `t13d1516h2_8daaf6152771_02713d6af862` |

JA3 khác nhau, còn JA3N và JA4 giống hệt. Đây là lý do cả project.

✅ **Tự kiểm tra**

<details><summary>1. Vì sao JA3 của Chrome đời mới khác nhau ở mỗi kết nối?</summary>
Vì Chrome ≥ 110 xáo trộn thứ tự extension, mà JA3 băm danh sách extension <b>theo thứ tự</b>.
</details>
<details><summary>2. JA4 gồm những phần nào và phần nào đọc được bằng mắt?</summary>
a_b_c. Phần a đọc được: giao thức, phiên bản, SNI, số cipher, số extension, ALPN. b và c là hash của cipher và extension đã sắp xếp.
</details>
<details><summary>3. Trường nào có trong JA3 nhưng không có trong JA4?</summary>
supported_groups (EllipticCurves) và ec_point_formats.
</details>

### A3. Bài toán "client bất thường" và vì sao drift là vấn đề

🧠 Một SOC (trung tâm giám sát an ninh) ghi lại fingerprint của các phần mềm "quen" trong tổ chức. Khi xuất hiện fingerprint **lạ**, hệ thống cảnh báo, vì có thể đó là mã độc hoặc công cụ tấn công. Có hai vấn đề:

1. **Drift (trôi) lành tính.** Phần mềm cập nhật (Chrome 145 → 153, Python 3.9 → 3.10) làm fingerprint đổi. Nếu cứ "lạ là báo" thì SOC ngập trong cảnh báo giả.
2. **Va chạm.** Mã độc dùng thư viện của hệ điều hành (ví dụ WinHTTP/Schannel) có fingerprint **giống hệt** ứng dụng lành tính, nên không phân biệt được.

Ý tưởng của project: thay vì hỏi "fingerprint có **trùng khớp chính xác** không", ta đo "fingerprint **khác bao nhiêu** so với client quen gần nhất". Khác ít thì là nâng cấp, khác nhiều thì là client lạ.

---

## Phần B – 8 bước của đề

### Bước 1 – Đọc bài báo, lập phiếu tái lập

🎯 **Đề yêu cầu:** đọc bài báo DOI 10.1016/j.cose.2024.104182; lập phiếu tái lập gồm bài toán, giả định, pipeline, dữ liệu, metric, kết quả mục tiêu và ≥ 5 hạn chế.

🧠 **Bài báo nói gì:** Allegretta et al. (Computers & Security 149, 2025) dùng dữ liệu chia sẻ của 36 hãng bảo mật (Cyber Threat Alliance, 2020–2023) và tìm ra:
- ≥ 22.480 domain **dịch vụ hợp pháp** (CloudFront, Discord, GitHub, DNS động…) bị malware lạm dụng;
- nội dung độc trên đó **sống lâu hơn** (91,9% URL còn sống sau ~3 tháng, so với 60,1%);
- chặn theo domain gây tác dụng phụ, chặn theo URL cần giải mã HTTPS.

**Liên hệ với DT031:** bài báo không dùng JA3. Nhưng nó cho thấy khi domain/URL thất bại thì cần một tín hiệu khác không cần giải mã. Đó chính là fingerprint ClientHello.

🛠 **Đã làm**
- Bài báo gốc: [references/Allegretta2025_WebOfShadows_COSE104182.pdf](references/Allegretta2025_WebOfShadows_COSE104182.pdf) (open access, tải từ Zenodo)
- Phiếu tái lập: [docs/01_phieu_tai_lap_paper.md](docs/01_phieu_tai_lap_paper.md) – RQ1–RQ4, pipeline, bảng kết quả mục tiêu, **11 hạn chế**
- Phát hiện đáng nhớ: **Bảng 7 của bài báo có lỗi.** Cột tổng ghi HTTP = 19.370, nhưng hai cột con cộng lại 5.189 + 9.317 = 14.506, tức cột tổng bị đảo HTTP/HTTPS.
- Vì dữ liệu CTA **không công khai**, project chỉ tái lập **phương pháp** trên miền fingerprint, không tái lập **con số**. Bảng ánh xạ ở Bước 7.

✅ **Tự kiểm tra**

<details><summary>Vì sao không tái lập được con số của bài báo?</summary>
Dữ liệu CTA là dữ liệu riêng của các thành viên; tác giả ghi rõ "do not have permission to share data".
</details>
<details><summary>Kể 5 hạn chế do tác giả tự nêu.</summary>
Thiên lệch một nguồn; crawler bị cloaking; nhận dạng nội dung qua đuôi tệp/MIME dễ giả; bỏ sót domain ngoài Tranco; không chia sẻ được dữ liệu.
</details>

---

### Bước 2 – Chuẩn bị dữ liệu

🎯 **Đề yêu cầu:** dùng *Zeek sample PCAP resources*; ghi nguồn, giấy phép, phiên bản, checksum; thống kê chất lượng; loại trùng lặp; chống rò rỉ train/test.

#### 2.1. Ba nguồn dữ liệu + 1 nguồn CTI

| ID | Nguồn | Vì sao cần |
|---|---|---|
| **DS-Z** | 809 tệp trace trong repo Zeek (`testing/btest/Traces`), commit `138eb412` | Nguồn **chính** theo đề; có trace Chrome 34 → 125, Firefox 52, Heartbleed… |
| **DS-J** | Repo FoxIO JA4: 39 pcap + **snapshot kết quả chuẩn** | Kiểm chứng cài đặt JA4 có đúng không |
| **DS-L** | LAB tự sinh trên máy: 33 cấu hình client, 326 ClientHello | Trace công khai không ghi rõ phiên bản; LAB cho **nhãn chính xác** |
| **CTI** | abuse.ch SSLBL (97 JA3 độc hại, cập nhật cuối 2021) | Làm baseline "blocklist" giống bài báo |

🛠 **Tải đúng phiên bản** – [scripts/download_data.py](scripts/download_data.py): dùng `git fetch --depth 1` **đúng commit ghim** trong config ([sparse_fetch, dòng 34](scripts/download_data.py#L34)), nên chạy lại năm sau vẫn ra cùng dữ liệu.

🛠 **Checksum** – [scripts/build_manifest.py](scripts/build_manifest.py) ghi SHA-256 của 882 tệp vào [data/manifest.csv](data/manifest.csv).

▶️ **Kiểm tra dữ liệu không bị sửa**

```bash
.venv/Scripts/python scripts/build_manifest.py --check
```

Kết quả mong đợi: `882/882 tệp khớp manifest`.

#### 2.2. Bộ LAB được sinh thế nào (đọc kỹ – hay bị hỏi)

```
tls_server.py (127.0.0.1 / ::1 : 8443)  ◄── client 1 phiên = 1 tiến trình mới ── generate_lab.py
         ▲                                                                            │
         └──── dumpcap bắt trên "Npcap Loopback", lọc tcp port 8443 ◄────────────────┘
                    │
                    ▼  tách theo cửa sổ thời gian của từng job
           data/raw/lab/<job>.pcap  +  data/raw/lab/jobs.csv (nhãn)
```

- Server: [scripts/lab/tls_server.py](scripts/lab/tls_server.py). Chỉ bind **loopback** ([serve, dòng 97](scripts/lab/tls_server.py#L97)), không mở ra mạng.
- Client: danh sách job trong [discover_jobs, dòng 72](scripts/lab/generate_lab.py#L72):
  - **Lành tính:** Chrome headless-shell 120/124/131/138/145/153, Chrome 153, Edge 153; Python 3.8 → 3.14; Node 16 → 24; curl/PowerShell (Schannel); openssl s_client.
  - **Bất thường (7 loại):** scanner, TLS 1.0, script không SNI, TLS stack tự viết, và client **xáo trộn thứ tự để né JA3** ([raw_hello.py](scripts/lab/clients/raw_hello.py)).
- Nhãn: mỗi job biết chính xác client/phiên bản; thư viện TLS do chính client in ra (ví dụ `OpenSSL 1.1.1k | PY=3.8.10`). Xem [data/raw/lab/jobs.csv](data/raw/lab/jobs.csv).
- Các client tải thêm (Chrome for Testing, Node, Python embeddable) đều lấy từ nguồn chính thức, có checksum: `tools/tools_manifest.csv`.

#### 2.3. Gán nhãn dữ liệu công khai

Trace công khai không có nhãn nên dùng **luật** trong [data/labels/public_labels.csv](data/labels/public_labels.csv). Mỗi luật ghi:
- **nguồn**: tên tệp (`chrome-34-google.pcap` → Chrome 34), CSDL JA4+ của FoxIO, SNI, hoặc suy luận;
- **mức tin cậy**: high/medium/low.

Chỉ nhãn high/medium được dùng để đánh giá. Code: [build_dataset.py:27](scripts/build_dataset.py#L27).

#### 2.4. Khử trùng lặp và chống rò rỉ

- Trùng lặp = cùng 4-tuple + cùng thời điểm (ms) + cùng JA3 ([dedup, dòng 57](scripts/build_dataset.py#L57)). Loại được **70 bản ghi**; 66 trong số đó vì `tls-sni.pcapng` là bản sao của `tls-handshake.pcapng`. Log: [data/processed/dedup_log.csv](data/processed/dedup_log.csv).
- Chống rò rỉ: chia train/test **theo job** (client × phiên bản), khử trùng **trước** khi chia, có `assert` kiểm tra không phiên nào nằm ở cả hai phía ([run_experiments.py:327](experiments/run_experiments.py#L327)).

▶️ **Xem bảng dữ liệu cuối cùng**

```bash
.venv/Scripts/python -c "
import pandas as pd
d = pd.read_csv('data/processed/clienthellos_all.csv')
print(len(d)); print(d.groupby(['dataset','role']).size())
print(d[['dataset','pcap','family','version','ja4']].sample(8, random_state=1).to_string())
"
```

📊 Tài liệu chính thức của bước này: [docs/02_data_card.md](docs/02_data_card.md). Số liệu chất lượng: [experiments/results/eda/data_quality.json](experiments/results/eda/data_quality.json).

✅ **Tự kiểm tra**

<details><summary>Vì sao phải tự sinh bộ LAB khi đã có dữ liệu Zeek?</summary>
Trace công khai hiếm khi ghi rõ phiên bản client, trong khi đề yêu cầu đánh giá độ ổn định <b>theo phiên bản</b>. LAB cho nhãn chính xác tới từng phiên bản và cho phép tạo client bất thường một cách an toàn.
</details>
<details><summary>Client "bất thường" có tấn công gì không?</summary>
Không. Chúng chỉ gửi ClientHello tới server của chính mình trên localhost:8443. Không chạy mẫu mã độc nào.
</details>
<details><summary>Vì sao phải khử trùng lặp trước khi chia train/test?</summary>
Nếu hai tệp pcap là bản sao của nhau, cùng một ClientHello có thể rơi vào cả train lẫn test, làm kết quả đẹp giả tạo.
</details>

---

### Bước 3 – Môi trường tái lập

🎯 **Đề yêu cầu:** Zeek, Python, ja3; khoá phiên bản, cấu trúc thư mục, seed, cấu hình phần cứng.

🛠 **Đã làm**

| Thành phần | Ở đâu |
|---|---|
| Python 3.14 + thư viện khoá phiên bản | `.venv/`, [requirements.txt](requirements.txt), [requirements.lock.txt](requirements.lock.txt) (41 gói) |
| Zeek 9.0.0 + gói ja3 (Salesforce) + ja4 (FoxIO) | [docker/zeek/Dockerfile](docker/zeek/Dockerfile) – image ghim digest |
| ja3 gốc | thư viện `pyja3` (chính là `ja3.py` của Salesforce) – dùng làm **baseline trích xuất** |
| tshark 4.6.8 | cài sẵn cùng Wireshark – tham chiếu độc lập |
| Tham số + seed | [config/experiment.yaml](config/experiment.yaml): `seeds: [0,1,2,3,4]`, trọng số, kịch bản S1/S2, cách tách validation (`scenarios.validation`) |
| Phần cứng | i7-12700H, 15,7 GB RAM, Windows 11 – ghi trong [docs/03_moi_truong.md](docs/03_moi_truong.md) |

🧠 **Vì sao cần 3 công cụ tham chiếu (tshark, Zeek, pyja3)?** Để chứng minh code tự viết tính **đúng**. Nếu nhiều công cụ độc lập cho cùng kết quả thì ta tin được. Khi chúng lệch nhau, ta điều tra xem **ai sai** (xem Bước 5 và 7: cả công cụ tham chiếu lẫn code của mình đều từng sai).

▶️ **Mở file cấu hình và đọc từng khối**

```bash
cat config/experiment.yaml
```

Chú ý khối `scenarios`: danh sách job dùng để huấn luyện ở S1 được **chốt trước khi chạy**, không chọn lại theo kết quả.

✅ **Tự kiểm tra**

<details><summary>Seed điều khiển những gì?</summary>
Việc lấy mẫu 80% phiên khi gom cụm (E2); việc gán ngẫu nhiên job vào train ở kịch bản S2; việc giữ lại 50% phiên huấn luyện và lấy mẫu 80% phiên bất thường ở E3. Trích xuất và gom cụm là tất định.
</details>

---

### Bước 4 – EDA và threat model

🎯 **Đề yêu cầu:** EDA, threat model, leakage, class imbalance, privacy, trust boundary, tiêu chí thành công.

📊 **5 quan sát EDA cần nhớ** (chi tiết: [docs/04_eda_threat_model.md](docs/04_eda_threat_model.md))
1. Chỉ **74/809** trace Zeek chứa TLS, nhưng chúng phủ 2007–2026: SSLv3 → TLS 1.3, các bản draft, STARTTLS, RDP, MySQL…
2. **GREASE = dấu hiệu Chromium:** 86,5% ClientHello trong DS-J có GREASE.
3. **JA3 bùng nổ:** `tls-handshake.pcapng` có 64 phiên Chrome → 64 JA3 nhưng chỉ 5 JA4.
4. **ClientHello lớn dần:** key share hậu lượng tử làm ClientHello Chrome ~1,8 KB, vượt MSS Ethernet (1.460 B), nên trên mạng thật bị chia 2 đoạn TCP.
5. **Va chạm:** Schannel (curl, PowerShell) có cipher-hash trùng **IcedID**; Sliver trùng thư viện Go. Tức là fingerprint nhận diện **thư viện**, không nhận diện **ứng dụng**.

🧠 **Threat model – 6 kiểu đối thủ** (thuộc lòng bảng này):

| ID | Đối thủ | Fingerprint có bắt được không? |
|---|---|---|
| A1 | Malware dùng thư viện hệ điều hành | ❌ Trùng ứng dụng lành tính |
| A2 | Công cụ có TLS stack riêng / cấu hình lạ | ✅ Mục tiêu chính |
| A3 | Xáo trộn thứ tự để né JA3 | JA3 thua; JA4/profile tập chống được |
| A4 | Bắt chước trình duyệt (uTLS) | ❌ Rất khó – giới hạn của project |
| A5 | Lạm dụng dịch vụ hợp pháp (bài báo) | Fingerprint là tín hiệu **bổ sung** cho domain |
| A6 | Đầu độc baseline | Cần duyệt và giới hạn tuổi của baseline |

**Ranh giới tin cậy:** cảm biến chỉ thấy phần không mã hoá. ECH giấu SNI nhưng không giấu ClientHello ngoài; QUIC nằm ngoài phạm vi; proxy chặn TLS làm ta thấy fingerprint của proxy.

**Mất cân bằng lớp:** LAB có tỉ lệ lành tính : bất thường = 4,8 : 1, nên **không dùng Accuracy** mà dùng precision/recall/F1/FPR.

✅ **Tự kiểm tra**

<details><summary>Vì sao Accuracy là metric tồi ở đây?</summary>
Với 80% lành tính, một detector "không bao giờ cảnh báo" vẫn đạt Accuracy ~80% nhưng vô dụng. Precision/recall mới phản ánh đúng.
</details>
<details><summary>Fingerprint có phân biệt được curl với PowerShell trên Windows không?</summary>
Hầu như không – cả hai dùng Schannel nên ClientHello gần như giống hệt (chỉ khác ALPN ở curl Windows). Đây là giới hạn "fingerprint = thư viện".
</details>

---

### Bước 5 – Baseline, biến thể và kiểm thử

🎯 **Đề yêu cầu:** extract fingerprints, cluster clients, detect rare/changed signatures; có baseline rõ ràng và ≥ 1 biến thể; viết unit/integration/negative test.

Đây là bước dài nhất. Hãy đọc code **theo đường đi của một gói tin**:

#### 5.1. Đường đi của một gói tin qua code

```
pcap ──► netio.iter_tcp_segments ──► extract_pcap: gom theo 4-tuple ──► StreamBuffer.assemble
        (bóc Ethernet/VLAN/tunnel)    (+ tách kết nối tái sử dụng cổng)    (ghép theo số thứ tự TCP)
                                                                                  │
    fingerprints.ja3 / ja4_parts ◄── tls.parse_client_hello ◄── tls.handshake_messages
                                                                (tìm header TLS ở bất kỳ đâu)
```

| Bước | Hàm | Điều cần hiểu |
|---|---|---|
| 1. Đọc gói | [netio.py:152 `iter_tcp_segments`](src/ja3lab/netio.py#L152) | Đọc pcap/pcapng/.gz; bóc lớp liên kết ([`_decode_link`, dòng 78](src/ja3lab/netio.py#L78)) gồm cả loopback Windows (DLT_NULL); đi xuống tunnel GRE/VXLAN/Geneve ([`_walk`, dòng 127](src/ja3lab/netio.py#L127)) |
| 2. Gom luồng | [extract.py:48 `extract_pcap`](src/ja3lab/extract.py#L48) | Mỗi chiều TCP (4-tuple) là một luồng. **Dòng 53–69**: nếu gặp SYN mới với ISN khác trên cùng 4-tuple thì coi là kết nối mới (sửa lỗi "tái sử dụng cổng") |
| 3. Ghép TCP | [tls.py:227 `StreamBuffer`](src/ja3lab/tls.py#L227) | Sắp xếp các đoạn theo `seq`, bỏ gói truyền lại, dừng ở chỗ mất gói ([`assemble`, dòng 272](src/ja3lab/tls.py#L272)) |
| 4. Tìm ClientHello | [tls.py:177 `handshake_messages`](src/ja3lab/tls.py#L177) | Quét mẫu header record TLS (`0x16 0x03 ..`, [dòng 164](src/ja3lab/tls.py#L164)) ở **bất kỳ vị trí nào**, nên xử lý được STARTTLS, HTTP CONNECT; gộp ClientHello bị chia nhiều record |
| 5. Phân tích | [tls.py:127 `parse_client_hello`](src/ja3lab/tls.py#L127) | Đọc từng trường theo RFC với kiểm tra độ dài chặt; dữ liệu hỏng sinh `TLSParseError` thay vì làm sập chương trình |
| 6. Fingerprint | [fingerprints.py](src/ja3lab/fingerprints.py) | JA3/JA3N/JA3S/JA4/JA4S như Phần A2 |

🧠 **Baseline trích xuất vs cải tiến.** `pyja3` (ja3.py gốc) chỉ đọc **byte đầu của từng gói Ethernet/IPv4**, không ghép TCP. Vì vậy nó bỏ sót:
- IPv6;
- loopback: 0/326 luồng LAB;
- STARTTLS;
- ClientHello bị chia nhiều gói;
- tunnel.

Bảng so sánh đầy đủ: [docs/05_thiet_ke_he_thong.md](docs/05_thiet_ke_he_thong.md) §2.

▶️ **Chạy trích xuất cho một bộ dữ liệu**

```bash
.venv/Scripts/python -m ja3lab.extract --dataset lab --root data/raw/lab --out experiments/logs/thu_lab.csv
```

Kết quả mong đợi: `33 tệp, 5552 gói, 326 ClientHello, 0 lỗi`. Mở `experiments/logs/thu_lab.csv` để xem từng dòng (xoá sau khi xem).

#### 5.2. Biến thể đề xuất: profile tập + khoảng cách

🧠 Mỗi ClientHello được biểu diễn bằng **6 tập** (bỏ GREASE, bỏ thứ tự): cipher, extension, group, sig_alg, version, point_format. Khoảng cách giữa hai client là trung bình có trọng số của **khoảng cách Jaccard** trên từng tập:

```
J(A,B) = |A ∩ B| / |A ∪ B|              (1 = giống hệt, 0 = không chung phần tử nào)
d(x,y) = Σ w_f · (1 − J(x_f, y_f)) / Σ w_f

trọng số w: cipher 0.30 · extension 0.30 · group 0.15 · sig_alg 0.15 · version 0.05 · point_fmt 0.05
```

Code: [similarity.py:41 `distance`](src/ja3lab/similarity.py#L41). Trọng số lấy từ config.

**Vì sao trọng số như vậy?** Cipher và extension là "chữ ký" của thư viện TLS. Group và sig_alg đổi theo **chính sách** (thêm hậu lượng tử, thêm ML-DSA) nên cho trọng số thấp hơn, để nâng cấp chỉ tạo khoảng cách nhỏ.

▶️ **Tự đo khoảng cách Chrome 124 → 131** (Kyber → ML-KEM):

```bash
.venv/Scripts/python -c "
import sys; sys.path.insert(0,'src'); import pandas as pd
from ja3lab.similarity import profile_from_row, distance
d = pd.read_csv('data/processed/clienthellos_all.csv', dtype=str, keep_default_na=False)
g = lambda j: profile_from_row(d[d.job_id == j].iloc[0])
print('Chrome 124 -> 131 :', round(distance(g('chromium_hs_124'), g('chromium_hs_131')), 3))
print('Chrome 153 -> python 3.14 :', round(distance(g('chromium_hs_153'), g('python_urllib_3.14')), 3))
print('Chrome 153 -> TLS stack tu viet :', round(distance(g('chromium_hs_153'), g('anom_raw_legacy')), 3))
"
```

Bạn sẽ thấy: nâng cấp cùng họ cho khoảng cách ~0,06; khác họ cho khoảng cách lớn hơn nhiều.

#### 5.3. Gom cụm client

- **Baseline:** mỗi giá trị hash là một cụm (JA3 / JA3N / JA4 / JA4_ab) – [clustering.py:26](src/ja3lab/clustering.py#L26).
- **Biến thể:** gom cụm phân cấp (average linkage) trên khoảng cách `d`, cắt tại ngưỡng τ – [clustering.py:31](src/ja3lab/clustering.py#L31).

#### 5.4. Phát hiện chữ ký hiếm / mới / thay đổi

| Detector | Loại | Cảnh báo khi |
|---|---|---|
| `ja3_novel` | baseline | JA3 chưa từng thấy trong hồ sơ nền |
| `ja3_rare` | baseline (giống lọc "độ phổ biến" của bài báo) | JA3 xuất hiện < 2 lần |
| `ja3n_novel`, `ja4_novel` | baseline mạnh | JA3N / JA4 chưa từng thấy |
| `cti_sslbl` | baseline CTI (giống blocklist của bài báo) | JA3 nằm trong SSLBL |
| **`sim_twotier`** | **biến thể đề xuất** | xem sơ đồ dưới |

```
ClientHello mới
   │
   ├─ JA4 hoặc profile đã có trong hồ sơ nền? ── có ──► KNOWN   (không báo)
   │
   └─ khoảng cách d tới client quen gần nhất
          ├─ d ≤ τ (0,25) ──► CHANGED (không báo, ghi "drift" + họ gần nhất)
          └─ d > τ         ──► NOVEL   (CẢNH BÁO)
```

Code: [detection.py:64 `SimilarityTwoTier`](src/ja3lab/detection.py#L64), logic chính ở [`decide_many`, dòng 80](src/ja3lab/detection.py#L80).

▶️ **Demo 3 tình huống** (hồ sơ nền = các job huấn luyện của S1):

```bash
.venv/Scripts/python scripts/demo.py data/raw/lab/chromium_hs_153.pcap
.venv/Scripts/python scripts/demo.py data/raw/zeek/testing/btest/Traces/tls/heartbleed.pcap
.venv/Scripts/python scripts/demo.py data/raw/lab/anom_raw_randomized.pcap
.venv/Scripts/python scripts/demo.py data/raw/lab/chromium_hs_153.pcap --tau 0.05
```

Quan sát:
- **Lệnh 1:** Chrome mới cho JA3-mới và JA4-mới đều CẢNH BÁO, nhưng 2 tầng xếp **CHANGED** (không báo).
- **Lệnh 2:** Heartbleed được xếp **NOVEL**, có cảnh báo.
- **Lệnh 3:** client né JA3 bị xếp **CHANGED**, tức **lọt**. Đây là giới hạn.
- **Lệnh 4:** hạ τ xuống 0,05 thì Chrome 153 thành NOVEL. Đây chính là đánh đổi của ngưỡng.

#### 5.5. Kiểm thử (40 test)

| Tệp | Loại | Kiểm tra gì |
|---|---|---|
| [test_fingerprints.py](tests/test_fingerprints.py) | unit | Vector chuẩn JA3 của Salesforce (`ada70206…`); bỏ GREASE; JA3N/JA4 bất biến hoán vị |
| [test_parser_negative.py](tests/test_parser_negative.py) | negative | ClientHello bị cắt, độ dài sai, không phải TLS, TCP đảo thứ tự/mất gói, SSLv2 |
| [test_integration.py](tests/test_integration.py) | integration | Trace Chrome Kyber khớp Zeek; **JA4 khớp 100% snapshot FoxIO**; client né JA3: 8 JA3 / 1 JA4 |
| [test_extract_pcap.py](tests/test_extract_pcap.py) | integration/negative | pcap dựng tay: tái sử dụng 4-tuple, ClientHello 2 đoạn TCP, loopback IPv6 |
| [test_analysis.py](tests/test_analysis.py) | unit | Jaccard, gom cụm, 3 trạng thái detector, metric, khoảng tin cậy |

▶️ **Chạy test và đọc một test mẫu**

```bash
.venv/Scripts/python -m pytest -v tests/test_fingerprints.py
```

Rồi mở [test_fingerprints.py](tests/test_fingerprints.py) và đối chiếu với Phần A2.

#### 5.6. Bài học: các lỗi đã phát hiện nhờ đối chiếu (rất đáng kể khi bảo vệ)

| Lỗi | Ai sai | Phát hiện thế nào | Đã xử lý |
|---|---|---|---|
| Gói `ja3` của Zeek tính sai JA3 khi có HelloRetryRequest (cộng dồn extension của 2 ClientHello) | Zeek | JA3 lệch ở `tls/hrr.pcap`, trong khi tshark và pyja3 khớp với mình | Ghi nhận, đọc mã nguồn gói zkg để xác nhận |
| tshark không bỏ GREASE trong sig_alg khi tính JA4 → Chrome 153 cho **11 JA4 / 12 phiên** | tshark 4.6.8 | JA4 lệch 58/326 luồng LAB, trùng đúng các bản Chrome 153 | Ghi nhận: code của mình khớp FoxIO và Zeek |
| pcap LAB ghi `snaplen = 1500` → Zeek coi gói loopback lớn là bị cắt | **Mình** (script tách pcap) | Zeek bỏ sót đúng các ClientHello hậu lượng tử lớn | Tách lại với snaplen 262144 |
| Gộp 2 kết nối dùng lại cùng cổng nguồn → mất 1 ClientHello | **Mình** (bộ trích xuất) | Zeek đếm 26 kết nối Chrome 153, mình đếm 25 | Thêm "thế hệ" kết nối ([extract.py:53](src/ja3lab/extract.py#L53)) + test |

Bài học: **đối chiếu nhiều nguồn độc lập** tìm ra lỗi ở mọi phía, kể cả lỗi của chính mình.

✅ **Tự kiểm tra**

<details><summary>Vì sao phải ghép luồng TCP thay vì đọc từng gói?</summary>
ClientHello có thể bị chia qua nhiều đoạn TCP (ClientHello hậu lượng tử ~1,8 KB &gt; MSS 1.460 B) hoặc không nằm ở đầu gói (STARTTLS). Đọc từng gói sẽ bỏ sót.
</details>
<details><summary>CHANGED khác KNOWN và NOVEL thế nào?</summary>
KNOWN: đã thấy y hệt. CHANGED: chưa thấy y hệt nhưng rất gần một client quen (d ≤ τ), nên coi là nâng cấp, chỉ ghi log. NOVEL: xa mọi client quen, nên cảnh báo.
</details>
<details><summary>Vì sao client "né JA3" lọt qua detector 2 tầng?</summary>
Nó dùng đúng tập cipher của Chrome, chỉ khác vài extension, nên d = 0,075 &lt; τ và bị coi là "Chrome đổi phiên bản". Đây là đối thủ A4 (bắt chước trình duyệt).
</details>

---

### Bước 6 – Ma trận thí nghiệm

🎯 **Đề yêu cầu:** chạy ma trận thí nghiệm có kiểm soát, ≥ 3 lần chạy, cố định seed, lưu raw results, thời gian, tài nguyên và tham số.

🛠 **5 thí nghiệm** trong [experiments/run_experiments.py](experiments/run_experiments.py):

| Mã | Hàm | Trả lời câu hỏi | Kết quả lưu ở |
|---|---|---|---|
| E0 | [scripts/crosscheck_references.py](scripts/crosscheck_references.py), [run_zeek_reference.py](scripts/run_zeek_reference.py), [benchmark_extraction.py](scripts/benchmark_extraction.py) | Trích xuất đúng, đủ, nhanh? | `experiments/results/crosscheck/`, `perf/` |
| E1 | [`e1`, dòng 109](experiments/run_experiments.py#L109) | Fingerprint ổn định theo phiên / phiên bản? | `E1_drift/` |
| E2 | [`e2`, dòng 237](experiments/run_experiments.py#L237) | Gom cụm có đúng họ client? | `E2_clustering/` |
| E3 | [`e3`, dòng 331](experiments/run_experiments.py#L331) | Phát hiện có ít cảnh báo giả? | `E3_detection/` |
| E4 | [`e4`, dòng 451](experiments/run_experiments.py#L451) | Kết luận bài báo có lặp lại trên fingerprint? | `E4_paper_analogs/` |
| E5 | [`e5`, dòng 513](experiments/run_experiments.py#L513) | Tốn bao nhiêu tài nguyên? | `E5_cost/` |

🧠 **Hai kịch bản phát hiện** ([`make_split`, dòng 302](experiments/run_experiments.py#L302)):
- **S1 – theo thời gian:** huấn luyện trên **phiên bản cũ** (Chrome 120–131, Python 3.8–3.11, Node 16–20…), kiểm thử trên **phiên bản mới**. Đây là tình huống thật: SOC xây baseline hôm nay, phần mềm cập nhật ngày mai.
- **S2 – ngẫu nhiên:** mỗi seed gán ngẫu nhiên 60% job của mỗi họ vào train.
- Cả hai kịch bản: giữ lại 50% phiên của job huấn luyện cho test ("phiên mới của client quen"), lấy 80% phiên của mỗi job bất thường, tiêm thêm 5 trace Heartbleed.
- **5 seed × 2 kịch bản = 10 lần chạy** cho mỗi detector.

▶️ **Chạy lại toàn bộ** (mất vài giây vì chỉ dùng bảng CSV đã có):

```bash
.venv/Scripts/python experiments/run_experiments.py
```

Muốn chạy **toàn bộ pipeline từ PCAP** (trích xuất → đối chiếu → benchmark → E1–E5 → hình → test):

```bash
.venv/Scripts/python scripts/run_all.py --with-references --with-benchmark
```

Lệnh này mất khoảng 10 phút, chủ yếu do tshark. Log lưu ở `experiments/logs/run_all_*.log`; dấu vân tay của lần chạy nằm trong [experiments/results/run_manifest.json](experiments/results/run_manifest.json) (SHA-256 của cấu hình và dữ liệu).

✅ **Tự kiểm tra**

<details><summary>Vì sao khoảng tin cậy của S1 có độ rộng bằng 0?</summary>
Ở S1 cách chia job là cố định, seed chỉ đổi mẫu phiên. Nhưng quyết định được đưa ra ở cấp fingerprint (các phiên cùng fingerprint cho cùng quyết định), nên 5 seed ra cùng kết quả. Biến động thật nằm ở S2.
</details>
<details><summary>Ngưỡng τ được chọn thế nào?</summary>
Trên tập validation, không bao giờ trên tập test. Mỗi seed chia train / validation / test; validation lấy một nửa phiên giữ lại của client đã học, khoảng 40% job lành tính chưa học và 3/7 job bất thường LAB (Heartbleed chỉ ở test). τ* = điểm giữa của khoảng ngưỡng cho F1 lớn nhất trên validation, rồi khoá lại khi test. 5 mô hình học máy cũng chọn ngưỡng theo đúng quy tắc này (`R.tune_threshold`). Giá trị 0,25 trong config chỉ còn là mức tham khảo (dòng `sim_fixed`).
</details>

---

### Bước 7 – Đánh giá và phân tích

🎯 **Đề yêu cầu:** cluster purity, drift, alert precision; so sánh baseline/paper; kiểm định hoặc CI; phân tích lỗi và ablation.

#### 7.1. Các metric – định nghĩa bằng lời

| Metric | Nghĩa | Cảnh giác |
|---|---|---|
| **Purity** | Trong mỗi cụm, tỉ lệ mẫu thuộc nhãn chiếm đa số ([metrics.py:12](src/ja3lab/metrics.py#L12)) | Mỗi mẫu một cụm thì purity = 1, nên purity cao chưa chắc tốt |
| **Inverse purity** | Mỗi nhãn bị xé ra bao nhiêu cụm (purity khi đổi vai trò) | Phạt việc tách vụn |
| **F-purity** | Trung bình điều hoà của purity và inverse purity | Metric chính của E2 |
| NMI, ARI | Mức thông tin chung / mức trùng khớp đã hiệu chỉnh ngẫu nhiên | Tham khảo thêm |
| **Alert precision** | Trong các cảnh báo, bao nhiêu % là client bất thường thật ([metrics.py:42](src/ja3lab/metrics.py#L42)) | Metric chính của đề |
| Recall | Trong các client bất thường, bao nhiêu % bị cảnh báo | Đánh đổi với precision |
| FPR | Tỉ lệ sự kiện lành tính bị báo nhầm | |
| Cảnh báo duy nhất | Số fingerprint khác nhau gây cảnh báo – số việc SOC phải xem | Gần với vận hành thực tế |
| Bootstrap CI / Wilson CI | Khoảng tin cậy 95% ([dòng 74](src/ja3lab/metrics.py#L74), [dòng 87](src/ja3lab/metrics.py#L87)) | |
| **McNemar** | Kiểm định: hai detector có khác nhau thật trên cùng tập sự kiện không | p < 0,05 là khác biệt có ý nghĩa |
| **Drift** | Tỉ lệ bước nâng cấp làm đổi fingerprint; khoảng cách giữa các phiên bản | |

#### 7.2. Kết quả E0 – trích xuất (mở [crosscheck/summary.json](experiments/results/crosscheck/summary.json))

| | Zeek traces | FoxIO | LAB |
|---|---|---|---|
| JA3 = tshark | 92/92 | 152/152 | 326/326 |
| JA3 = Zeek | 96/97 (lỗi HRR của Zeek) | 30/30 | 326/326 |
| JA4 = Zeek + FoxIO ja4 | 97/97 | 30/30 | 326/326 |
| JA4 = tshark | 92/92 | 150/152 (tshark lệch chuẩn) | 268/326 (Chrome 153, tshark lệch chuẩn) |
| pyja3 tìm được | 90/97 | 148/152 | **0/326** |

Ngoài ra JA4 của ja3lab trùng **100%** snapshot chuẩn FoxIO (≥ 100 luồng, kiểm tra bằng `tests/test_integration.py`). Cột FoxIO của Zeek chỉ 30/152 vì Zeek không phân tích các kết nối bị bắt thiếu gói SYN.

#### 7.3. Kết quả E1 – drift (mở [E1_drift/version_steps_lab.csv](experiments/results/E1_drift/version_steps_lab.csv))

- **Theo phiên:** 118/118 ClientHello Chromium cho 118 JA3 khác nhau, trong khi JA4 chỉ 1–2 giá trị cho mỗi phiên bản. Hình: [fig03](experiments/figures/fig03_session_stability.png).
- **Theo phiên bản (15 bước nâng cấp):** JA3 đổi 60%, JA3N 47%, JA4 33%, JA4_ab 13%. Hình: [fig05](experiments/figures/fig05_version_step_change.png).
- **Bảng diff tự động** cho biết *vì sao* đổi:

| Bước | Thay đổi | JA4 |
|---|---|---|
| Chrome 120 → 124 | + X25519Kyber768Draft00 | giữ nguyên ⚠️ |
| Chrome 124 → 131 | Kyber → X25519MLKEM768 | giữ nguyên ⚠️ |
| Chrome 131 → 138 | ALPS 17513 → 17613 | đổi |
| Chrome 145 → 153 | + ML-DSA-44/65/87 (+ GREASE trong sig_alg) | đổi |
| Python 3.9 → 3.10 | −13 cipher cũ, −TLS 1.0/1.1, +ALPN (do **chính sách Python**, không do OpenSSL) | đổi |
| Node 20 → 22 | + ML-KEM, −7 cipher | đổi |

⚠️ JA4 **không thấy** chuyển đổi hậu lượng tử vì không băm `supported_groups` (xem lại Phần A2).

- **Dòng thời gian Chrome 2014 → 2026:** [fig04](experiments/figures/fig04_chrome_timeline.png). Khoảng cách tới bản trước giảm từ 0,48 (34 → 55) xuống ≤ 0,06 (từ Chrome 118): đổi thường xuyên nhưng mỗi lần một chút. Đây là tiền đề của detector 2 tầng.

#### 7.4. Kết quả E2 – gom cụm (mở [E2_clustering/clustering_summary.csv](experiments/results/E2_clustering/clustering_summary.csv))

| Phương pháp | Purity | Inv. purity | **F-purity** |
|---|---|---|---|
| JA3 | 1,000 | 0,413 | 0,585 |
| JA4 | 1,000 | 0,555 | 0,714 |
| JA4_ab | 1,000 | 0,756 | 0,861 |
| **Phân cấp τ = 0,25** | 0,953 | 0,953 | **0,953** |

Hai cụm trộn nhãn tại τ = 0,25 đều là **va chạm thật**: client né JA3 ↔ Chromium; s_client ↔ Python 3.8/3.9 (cùng OpenSSL, 31 cipher mặc định). Hình: [fig06](experiments/figures/fig06_clustering.png).

#### 7.5. Kết quả E3 – phát hiện (mở [E3_detection/detection_summary.csv](experiments/results/E3_detection/detection_summary.csv))

Kịch bản S1:

Kịch bản S1, ngưỡng mọi mô hình chọn trên validation (bảng đầy đủ: [F_final/baselines_summary.csv](experiments/results/F_final/baselines_summary.csv)):

| Mô hình | F1 | AUROC | AUPRC | FPR |
|---|---|---|---|---|
| JA4 mới | 0,461 | 0,704 | 0,300 | 0,591 |
| Blocklist SSLBL | 0 | 0,500 | 0,201 | 0 |
| k-NN | 0,885 | 0,929 | 0,898 | 0 |
| PCA tái tạo | 0,826 | 0,929 | 0,898 | 0 |
| **2 tầng (τ\* trên validation)** | 0,820 | 0,929 | 0,898 | **0** |
| 2 tầng, τ = 0,25 chốt tay (tham khảo) | 0,908 | 0,929 | 0,898 | 0 |

- **τ\*** ([F_final/tau_star.csv](experiments/results/F_final/tau_star.csv), [fig08](experiments/figures/fig08_tau_sweep.png)): dao động 0,056–0,406 giữa các seed vì validation chỉ có 3 loại client bất thường. Khi scanner (d = 0,2517) nằm trong validation thì τ\* ≈ 0,20; khi không thì τ\* > 0,25 và scanner bị bỏ sót ở test. Giá trị 0,25 chốt tay trước đây nằm sát ngay dưới 0,2517, tức là có phần may mắn.
- **Bootstrap ghép cặp 2000 vòng** ([F_final/bootstrap_paired.csv](experiments/results/F_final/bootstrap_paired.csv), [fig18](experiments/figures/fig18_bootstrap.png)): 2 tầng hơn rõ các cách so khớp, SSLBL, IF, LOF; thua k-NN về F1 ở S1 (−0,064 [−0,112; −0,025]); ngang PCA, OC-SVM; ở S2 AUPRC cao nhất có ý nghĩa.
- **Phân tích lỗi** ([errors_sim_twotier.csv](experiments/results/E3_detection/errors_sim_twotier.csv)): bỏ sót chỉ đến từ client né JA3 giả dạng Chrome (d = 0,075) và scanner (ở các seed τ\* > 0,2517).
- **Ablation** ([fig09](experiments/figures/fig09_ablation.png)), τ\* chọn lại cho từng biến thể: trọng số bằng nhau giảm F1 nhiều nhất (−0,076), rồi bỏ cipher (−0,047), bỏ extension (−0,038).

▶️ **Tự xem sự kiện nào bị xếp CHANGED/NOVEL**

```bash
.venv/Scripts/python -c "
import pandas as pd
e = pd.read_csv('experiments/results/E3_detection/events_sim_twotier.csv')
e = e[(e.scenario == 'S1_temporal') & (e.seed == 0)]
print(e.groupby(['role','family','status']).agg(n=('alert','size'), d=('distance','mean')).round(3))
"
```

#### 7.6. Kết quả E4 – tái lập có chọn lọc bài báo (mở [docs/07_bang_anh_xa_paper.md](docs/07_bang_anh_xa_paper.md))

| Bài báo | Tương đương trên fingerprint | Có lặp lại không? |
|---|---|---|
| Phổ biến + hiện diện rộng → lành tính (Hình 4) | #phiên × #nguồn của JA4 ([fig10](experiments/figures/fig10_popularity_visibility.png)) | **Một phần** (xu hướng đúng, không có ý nghĩa thống kê) |
| Lọc Tranco + VT ≥ 4 | `ja3_rare` + blocklist SSLBL | **Không** – thất bại trên JA3 |
| Chia sẻ CTI phủ thấp | CSDL JA4+ chỉ nhận ra 13,3% phiên lành tính mới; SSLBL 0 khớp | **Có** |
| Độ mịn blocklist URL/FQDN/eSLD | Độ mịn JA3 → JA4 → JA4_ab → profile | **Có** |
| Lạm dụng dịch vụ hợp pháp | Va chạm Schannel ↔ IcedID, Go ↔ Sliver | **Có** (tương tự) |

Thêm một điểm: SSLBL chỉ khớp **1** ClientHello, là trace kiểm thử của Zeek, bị gắn nhãn *Tofsee*. Nhiều khả năng đây là dương tính giả.

#### 7.7. E5 – chi phí (mở [perf/extraction_benchmark.csv](experiments/results/perf/extraction_benchmark.csv))

- Trích xuất ~14.000 gói/s (Python thuần), chậm hơn pyja3 ~1,3 lần nhưng tìm được nhiều hơn.
- Detector 2 tầng ~30 µs/sự kiện.
- Tiêu chí ≥ 10.000 gói/s **chỉ đạt một phần**: LAB đạt 9.957 gói/s vì toàn tệp nhỏ.

📊 Toàn bộ bảng số chi tiết được sinh tự động: [docs/06_ket_qua_thuc_nghiem.md](docs/06_ket_qua_thuc_nghiem.md).

✅ **Tự kiểm tra**

<details><summary>Vì sao JA3-mới có recall 1,00 mà vẫn bị coi là tệ?</summary>
Vì nó báo gần như <b>mọi thứ</b>: precision 0,26 nghĩa là cứ 4 cảnh báo thì 3 là giả, và SOC phải xem 118 fingerprint khác nhau.
</details>
<details><summary>Vì sao purity 1,0 của JA3 không có nghĩa JA3 gom cụm tốt?</summary>
JA3 tạo 119 cụm cho 12 nhãn: mỗi cụm "thuần" nhưng mỗi họ bị xé vụn (inverse purity 0,413).
</details>
<details><summary>Kết luận nào của bài báo KHÔNG lặp lại?</summary>
Tiêu chí "phổ biến thì lành tính" (kiểu Tranco) thất bại trên JA3, vì JA3 của Chrome mỗi phiên một khác nên không phiên nào "phổ biến".
</details>

---

### Bước 8 – Đóng gói

🎯 **Đề yêu cầu:** đóng gói demo, mã nguồn, dữ liệu dẫn xuất hợp pháp, báo cáo, slide/video, hướng dẫn tái lập; làm sạch secret và dữ liệu cá nhân.

| Sản phẩm | Tệp | Cách dựng lại |
|---|---|---|
| Báo cáo và slide | nộp riêng, không nằm trong project | – |
| Số liệu tổng hợp | [experiments/results/so_lieu_tong_hop.json](experiments/results/so_lieu_tong_hop.json) | `scripts/export_summary.py` |
| Hình | [experiments/figures/](experiments/figures/) | `experiments/make_figures.py`, `experiments/make_figures_final.py` |
| Gói nộp | `dist/DT031_NguyenThanhDanh_1150080046.zip` | `scripts/package_submission.py` (có quét khoá/token/mật khẩu) |
| Kịch bản video + checklist đạo đức | [docs/08_dong_goi_dao_duc.md](docs/08_dong_goi_dao_duc.md) | – |

🧠 **Vì sao số trong báo cáo luôn khớp kết quả?** Các bảng **không gõ tay**. `scripts/export_summary.py` đọc `experiments/results/` và ghi `experiments/results/so_lieu_tong_hop.json`; `scripts/make_results_md.py` sinh `docs/06` từ file đó, và các bảng trong báo cáo cũng lấy số từ đây.

---

## Phần C – Ôn tập để bảo vệ

### C1. Các con số cần nhớ

| Con số | Ý nghĩa |
|---|---|
| 809 / 39 / 33 | tệp pcap Zeek / FoxIO / LAB |
| 516 | ClientHello duy nhất sau khi loại 70 bản trùng |
| 118/118 | phiên Chromium có JA3 khác nhau |
| 60% vs 33% | tỉ lệ bước nâng cấp làm đổi JA3 vs JA4 |
| 0,953 vs 0,585 | F-purity: phân cấp τ = 0,25 vs JA3 |
| 1,00 vs 0,26 | alert precision (S1): 2 tầng vs JA3-mới |
| 0,872 | recall của 2 tầng (chỉ lọt client giả dạng Chrome) |
| 9 vs 118 | số cảnh báo duy nhất SOC phải xem |
| 11/12 | số JA4 khác nhau mà tshark tính cho 12 phiên Chrome 153 (lệch chuẩn) |
| 13,3% | độ phủ của CSDL JA4+ trên client lành tính đời mới |

### C2. Câu hỏi thường gặp khi bảo vệ

<details><summary>Bài báo không nói về JA3, sao lại chọn làm nền?</summary>
Đề bài chỉ định bài báo này. Liên hệ: bài báo chứng minh blocklist domain/URL thất bại khi malware dùng dịch vụ hợp pháp qua HTTPS, còn đề tài nghiên cứu tín hiệu thay thế không cần giải mã là fingerprint ClientHello. Dữ liệu bài báo không công khai nên tái lập phương pháp, không tái lập số liệu (docs/07).
</details>
<details><summary>Đóng góp riêng của em là gì?</summary>
(1) Bộ trích xuất ghép luồng TCP, phủ rộng hơn và được kiểm chứng với 4 công cụ; (2) bộ LAB có nhãn phiên bản chính xác, đo drift hậu lượng tử; (3) biểu diễn profile tập và detector 2 tầng; (4) phát hiện lỗi ở gói ja3 của Zeek và cách tshark tính JA4.
</details>
<details><summary>Kết quả precision 1,00 có quá đẹp không?</summary>
Có lý do để thận trọng: client bất thường trong LAB do nhóm thiết kế, nên có thể dễ phân biệt hơn mã độc thật. Báo cáo ghi rõ giới hạn: client giả dạng Chrome lọt qua, scanner chỉ vượt ngưỡng với biên 0,0017, và malware dùng thư viện hệ điều hành thì không phân biệt được.
</details>
<details><summary>Làm sao biết code tự viết tính JA3/JA4 đúng?</summary>
JA3 trùng 100% với tshark và pyja3 trên mọi luồng; JA4 trùng 100% snapshot chuẩn của FoxIO và Zeek + FoxIO ja4. Các ca lệch đều truy được nguyên nhân (lỗi ở công cụ tham chiếu). Có test tự động kiểm tra (tests/test_integration.py).
</details>
<details><summary>Nếu attacker dùng uTLS sao chép hệt Chrome thì sao?</summary>
Mọi phương pháp chỉ dựa trên ClientHello đều khó phát hiện. Hướng phát triển: kiểm tra nhất quán (ví dụ "giống Chrome nhưng thiếu GREASE"), kết hợp HTTP/2 fingerprint, JA4S/chứng chỉ máy chủ, ngữ cảnh SNI.
</details>
<details><summary>Vì sao mô hình đề xuất không còn F1 cao nhất?</summary>
Vì giờ mọi mô hình đều được chọn ngưỡng trên validation như nhau. Ngưỡng phân vị 95 trước đây làm k-NN chỉ đạt F1 0,53 ở S1; chọn trên validation thì lên 0,885. Mô hình đề xuất vẫn hơn rõ các cách so khớp JA3/JA4/SSLBL, có AUROC/AUPRC cao nhất hoặc ngang, ổn định nhất khi ít dữ liệu (đường cong học), giải thích được (CHANGED + Shapley). Điểm yếu: τ\* phụ thuộc loại client bất thường rơi vào validation.
</details>
<details><summary>Có vi phạm đạo đức/pháp lý không?</summary>
Không: chỉ dữ liệu công khai (BSD/CC0), LAB trên máy của mình, server chỉ lắng nghe loopback, không chạy mẫu mã độc, không quét hệ thống thật, không bắt lưu lượng thật của người dùng.
</details>
<details><summary>Hạn chế lớn nhất của đề tài?</summary>
(1) Không phát hiện client bắt chước trình duyệt; (2) va chạm thư viện; (3) LAB chỉ trên Windows 11; (4) nhãn dữ liệu công khai là nhãn yếu; (5) QUIC nằm ngoài phạm vi.
</details>

### C3. Lộ trình học gợi ý

| Buổi | Học | Làm thử |
|---|---|---|
| 1 | Phần A + Bước 1 | Mở pcap trong Wireshark, tính JA3/JA4 bằng code |
| 2 | Bước 2–4 | Chạy `build_manifest --check`, xem `jobs.csv`, đọc `docs/02`, `docs/04` |
| 3 | Bước 5 | Đọc code theo bảng 5.1; chạy demo 4 lệnh; chạy pytest |
| 4 | Bước 6–7 | Chạy `run_experiments.py`; mở các CSV kết quả; xem 10 hình |
| 5 | Bước 8 + Phần C | Đọc báo cáo + slide; tự trả lời C2 không nhìn đáp án |

### C4. Bảng thuật ngữ

| Thuật ngữ | Giải thích ngắn |
|---|---|
| ClientHello | Gói đầu tiên của bắt tay TLS, gửi dạng rõ |
| Fingerprint | Chuỗi/hash đại diện cho cấu hình TLS của client |
| GREASE | Giá trị giả ngẫu nhiên Chrome chèn vào; phải bỏ khi tính fingerprint |
| Hoán vị extension | Chrome ≥ 110 đổi thứ tự extension mỗi kết nối |
| Drift | Fingerprint thay đổi theo thời gian/phiên bản |
| Va chạm (collision) | Hai phần mềm khác nhau có cùng fingerprint |
| Profile tập | 6 tập đặc trưng không thứ tự của một ClientHello |
| Jaccard | Độ giống giữa hai tập = giao / hợp |
| τ (tau) | Ngưỡng khoảng cách phân biệt CHANGED và NOVEL |
| Purity / inverse purity | Độ thuần của cụm / mức nhãn bị xé vụn |
| Alert precision | Tỉ lệ cảnh báo đúng |
| McNemar | Kiểm định so sánh hai bộ phân loại trên cùng dữ liệu |
| CTI / IOC | Tri thức mối đe doạ / dấu hiệu xâm nhập |
| SSLBL | Danh sách đen JA3 của abuse.ch |
| ML-KEM / ML-DSA | Trao đổi khoá / chữ ký hậu lượng tử (NIST) |
| STARTTLS | Nâng cấp kết nối văn bản (SMTP, IMAP…) lên TLS giữa chừng |
| HelloRetryRequest (HRR) | Server yêu cầu client gửi ClientHello thứ hai |
