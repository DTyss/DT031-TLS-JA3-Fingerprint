# 05 – Thiết kế và cài đặt: baseline, biến thể, kiểm thử (Bước 5)

## 1. Tổng quan kiến trúc

```
pcap/pcapng(.gz) ─► netio ─► TCPSegment ─► tls.StreamBuffer (ghép theo seq) ─► tls.handshake_messages
                    (link-layer, tunnel)                                        (quét header TLS, gộp record)
                                                   ─► parse_client_hello / parse_server_hello
                                                   ─► fingerprints: JA3, JA3N, JA3S, JA4(_r,_o), JA4S
                                                   ─► extract: bảng CSV mỗi ClientHello
bảng hợp nhất ─► similarity (profile tập + Jaccard có trọng số)
              ─► clustering (baseline băm / biến thể phân cấp)
              ─► detection  (baseline novelty/rare/blocklist / biến thể 2 tầng)
              ─► metrics    (purity, alert precision, drift, CI)
```

Mã nguồn: `src/ja3lab/` (~1.100 dòng). Chỉ phụ thuộc `dpkt` (đọc pcap), numpy/scipy/scikit-learn (tính toán). TLS được phân tích thủ công theo RFC 8446/5246 để kiểm soát được mọi trường hợp lỗi.

## 2. Trích xuất (RQ1)

| Bước | Baseline: `ja3.py` Salesforce (pyja3) | Cải tiến: `ja3lab` |
|---|---|---|
| Lớp liên kết | Ethernet | Ethernet (+VLAN/QinQ/MPLS/PPPoE qua dpkt), DLT_NULL/LOOP (Npcap), raw IP, Linux SLL/SLL2 |
| Lớp mạng | IPv4 | IPv4 + **IPv6** |
| Tunnel | không | GRE (ERSPAN I/II/III, TEB), VXLAN, Geneve, Teredo, IP-in-IP |
| Vị trí ClientHello | byte đầu payload **của một gói** | **ghép luồng TCP** theo số thứ tự (bỏ retransmission, xử lý đảo thứ tự, dừng ở lỗ hổng), sau đó **quét header record TLS** ở bất kỳ vị trí nào → hỗ trợ STARTTLS, HTTP CONNECT, SOCKS |
| ClientHello nhiều record/nhiều đoạn TCP | không | gộp các record handshake liên tiếp |
| HelloRetryRequest | 1 bản ghi | ghi cả ClientHello thứ 2 (`hello_index = 1`) |
| Tái sử dụng 4-tuple | – | SYN mới với ISN khác trên cùng 4-tuple → tách thành kết nối mới ("thế hệ" của luồng) |
| JA3S/JA4S | không | ghép ServerHello ở chiều ngược lại (kể cả định dạng draft TLS 1.3 ≤ 21) |
| Dữ liệu hỏng | có thể ném ngoại lệ, dừng xử lý tệp | `TLSParseError` có lý do → ghi vào `*_errors.csv`, tiếp tục |

## 3. Fingerprint

- **JA3** (Salesforce, 2017): `md5("SSLVersion,Ciphers,Extensions,EllipticCurves,EcPointFormats")`. Dùng số thập phân nối bằng '-', bỏ GREASE (RFC 8701).
- **JA3N**: như JA3 nhưng **sắp xếp** danh sách extension. Đây là biến thể chuẩn hoá chống hoán vị extension của Chromium ≥ 110.
- **JA4** (FoxIO, 2023): `a_b_c`.
  - `a` = giao thức, phiên bản TLS cao nhất (supported_versions), `d`/`i` (có SNI hay không), số cipher, số extension, ký tự đầu và cuối của ALPN đầu tiên.
  - `b` = `sha256(cipher đã sắp xếp)[:12]`.
  - `c` = `sha256(extension đã sắp xếp, bỏ SNI/ALPN + '_' + sig_algs theo thứ tự gốc)[:12]`.
  - **JA4 không chứa supported_groups**.
- **JA4_ab**: bỏ phần `c`, là mức thô nhất.
- **JA3S / JA4S**: fingerprint phía server.

## 4. Biểu diễn profile tập và khoảng cách (đóng góp riêng)

Mỗi ClientHello được biểu diễn thành 6 tập (đã bỏ GREASE, bỏ thứ tự):
C (cipher), E (extension), G (group), S (sig_alg), V (phiên bản hỗ trợ; nếu thiếu dùng legacy_version), P (ec_point_format).

$$ d(x,y)=\frac{\sum_{f} w_f\,\bigl(1-J(x_f,y_f)\bigr)}{\sum_f w_f},\qquad J(A,B)=\frac{|A\cap B|}{|A\cup B|},\; J(\emptyset,\emptyset)=1 $$

Trọng số chốt trong config: w = {C: 0,30, E: 0,30, G: 0,15, S: 0,15, V: 0,05, P: 0,05}.

Lý do chọn: cipher và extension là "chữ ký" của TLS stack, còn group/sig_alg thay đổi thường xuyên theo chính sách (hậu lượng tử, ML-DSA). Khác với băm, d(x,y) cho biết **mức** khác nhau: nâng cấp Chrome 124 → 131 (đổi Kyber → ML-KEM) chỉ có d = 0,06, trong khi client TLS tự viết cách mọi client đã biết d ≥ 0,85.

## 5. Gom cụm client

- **Baseline**: mỗi giá trị băm là một cụm (JA3, JA3N, JA4, JA4_ab).
- **Biến thể**: gom cụm phân cấp average linkage trên d(x,y) giữa các profile duy nhất, cắt dendrogram tại τ (chốt τ = 0,25; quét 0,05–0,5 để phân tích độ nhạy).

## 6. Phát hiện chữ ký hiếm / mới / thay đổi

| Detector | Loại | Quy tắc cảnh báo |
|---|---|---|
| `ja3_novel` | baseline | JA3 chưa có trong hồ sơ nền |
| `ja3_rare` | baseline (tương tự lọc độ phổ biến "Tranco" của bài báo) | JA3 xuất hiện < k = 2 lần trong nền |
| `ja3n_novel`, `ja4_novel` | baseline mạnh | JA3N / JA4 chưa có trong nền |
| `cti_sslbl` | baseline CTI (tương tự blocklist của bài báo) | JA3 thuộc blocklist SSLBL |
| **`sim_twotier`** | **biến thể đề xuất** | **KNOWN** nếu JA4 hoặc profile đã biết; **CHANGED** (không cảnh báo, ghi nhận drift + gán họ gần nhất) nếu khoảng cách tới profile gần nhất ≤ τ; **NOVEL** (cảnh báo) nếu > τ |

Ngưỡng τ không chốt tay: mỗi seed chia train / validation / test (`R.make_split3`), τ\* chọn trên validation (điểm giữa khoảng ngưỡng cho F1 lớn nhất, `R.tune_threshold`) rồi khoá lại khi test. Ngưỡng của 5 mô hình học máy đối chứng được chọn theo đúng quy tắc đó.

Ý tưởng: nâng cấp phần mềm lành tính thường chỉ thêm/bớt vài phần tử (một group PQ, một sig_alg, đổi codepoint ALPS), nên là thay đổi **nhỏ**. Công cụ lạ thì có TLS stack/cấu hình khác hẳn, là thay đổi **lớn**. Trạng thái CHANGED vẫn cho SOC biết có drift mà không tạo cảnh báo.

## 7. Kiểm thử (`tests/`, pytest – 40 test)

| Tệp | Loại | Nội dung chính |
|---|---|---|
| `test_fingerprints.py` | unit | Vector chuẩn JA3 trong README Salesforce (`ada70206e40642a3e4461f35503241d5`); bỏ GREASE ở mọi trường; JA3N/JA4 bất biến theo hoán vị, JA3 thì không; các trường phần `a` của JA4; ClientHello không extension; ALPN không phải ASCII |
| `test_parser_negative.py` | negative | ClientHello bị cắt ở 5 vị trí; session_id > 32; danh sách cipher rỗng/độ dài lẻ; tràn độ dài extension; luồng không phải TLS; tiền tố STARTTLS; ClientHello chia 2 record; đảo thứ tự + retransmission TCP; mất đoạn TCP; nhận diện SSLv2 |
| `test_integration.py` | integration | Trace Chrome Kyber khớp Zeek (JA3/JA4/JA4S); handshake phân mảnh; HelloRetryRequest; pcap không có TLS; **JA4 khớp 100% snapshot FoxIO (≥ 100 luồng)**; tổng hợp đối chiếu tshark/pyja3; client LAB xáo trộn: JA3 khác nhau mỗi phiên, JA4 duy nhất |
| `test_extract_pcap.py` | integration/negative | pcap dựng tay: **tái sử dụng 4-tuple** (2 kết nối cùng cổng nguồn → 2 bản ghi); ClientHello chia 2 đoạn TCP; loopback DLT_NULL + IPv6 (AF_INET6 = 23 của Windows) |
| `test_analysis.py` | unit | Jaccard, tính chất khoảng cách, gom cụm, 3 trạng thái của detector, novelty/rare, metric và khoảng tin cậy |

Chạy: `.venv/Scripts/python -m pytest` → **39 passed**.
