# 04 – EDA và threat model (Bước 4)

## 1. Phạm vi, câu hỏi nghiên cứu, giả thuyết

**Đối tượng đánh giá.** Một cảm biến mạng thụ động (Zeek hoặc bộ trích xuất `ja3lab`) đặt ở lối ra của mạng tổ chức. Cảm biến đọc ClientHello TLS **không giải mã**, xây hồ sơ các client "đã biết" và cảnh báo khi xuất hiện client lạ.

| RQ | Câu hỏi | Giả thuyết |
|---|---|---|
| RQ1 | Có trích xuất fingerprint từ PCAP công khai một cách chính xác và đầy đủ hơn công cụ JA3 gốc không? | H1: ghép luồng TCP + quét header TLS giúp phủ ≥ tshark và > pyja3; JA3/JA4 trùng 100% với cài đặt tham chiếu |
| RQ2 | Fingerprint ổn định đến đâu theo **phiên** và theo **phiên bản phần mềm**? | H2: JA3 không ổn định theo phiên với Chromium ≥ 110 (hoán vị extension); JA4/JA3N ổn định theo phiên nhưng vẫn đổi theo phiên bản |
| RQ3 | Gom cụm theo fingerprint có tách đúng họ client (purity) không? | H3: gom cụm theo độ tương đồng tập đặc trưng có F-purity cao hơn băm chính xác |
| RQ4 | Phát hiện "chữ ký hiếm/mới/thay đổi" đạt alert precision ra sao khi phần mềm nâng cấp? | H4: detector 2 tầng (KNOWN/CHANGED/NOVEL) giảm cảnh báo giả do nâng cấp so với novelty theo JA3/JA4, trong khi recall ≥ 0,8 |
| RQ5 | Các phát hiện của bài báo (popularity/visibility, độ bền, giới hạn blocklist) có tương tự trên miền fingerprint không? | H5: fingerprint phổ biến + hiện diện rộng thường lành tính; CTI dạng blocklist nhanh lỗi thời |

## 2. EDA – các quan sát chính

Số liệu chi tiết ở `docs/02_data_card.md` §4 và `experiments/results/eda/`.

1. **Rất ít trace của Zeek chứa TLS.** Chỉ 74/809 tệp có ClientHello. Tuy vậy các trace này phủ 19 năm (2007–2026), đủ các phiên bản TLS (SSLv3, 1.0–1.3, các draft 14–23, "TLS 1.3 experiment" 0x7e01), STARTTLS (SMTP/IMAP/POP3/XMPP/IRC/LDAP/FTP), PostgreSQL/MySQL, RDP, SOCKS, HTTP CONNECT, tunnel Geneve.
2. **GREASE là dấu hiệu của Chromium.** 86,5% ClientHello trong DS-J (chủ yếu là Chrome) có GREASE, so với 11,7% trong DS-Z (nhiều trace cũ trước 2016).
3. **JA3 bùng nổ với Chromium.** Trong `tls-handshake.pcapng` có 64 phiên Chrome cho **64 JA3 khác nhau** nhưng chỉ 5 JA4 (và 4 JA3N). DS-J có 90 JA3 duy nhất so với 15 JA4.
4. **Kích thước ClientHello tăng theo thời gian.** Trung vị 508 byte, tối đa 2.259 byte. Key share hậu lượng tử (X25519MLKEM768, riêng phần này ~1,2 KB) đẩy ClientHello của Chrome lên ~1,8 KB, vượt MSS 1.460 byte của mạng Ethernet thông thường. Khi đó ClientHello bị chia qua nhiều đoạn TCP, như trong trace thật `sigalg-grease.pcapng`, và công cụ không ghép TCP sẽ bỏ sót. Trên loopback (MTU 64 KB) ClientHello vẫn nằm trong một đoạn.
5. **SNI không phải lúc nào cũng có.** Chỉ 39,4% ClientHello trong DS-Z có SNI (trace cũ, client dòng lệnh, kết nối tới IP). Điều này làm đổi cờ `d/i` của JA4 dù client giống nhau.
6. **Va chạm fingerprint giữa lành tính và độc hại.**
   - JA4 của Sliver agent trùng hệt thư viện Go chuẩn (CSDL JA4+).
   - Phần cipher-hash `2b729b4bf6f3` của mọi client Schannel trong LAB (curl, PowerShell) trùng với **IcedID**.
   - RDP client Windows có cipher-hash `76e208dd3e22` trùng Cobalt Strike (WinHTTP).
   - JA3 `fd80fa9c…` của một trace kiểm thử SCT (Zeek) bị SSLBL gắn nhãn *Tofsee*.

   Tức là fingerprint nhận diện **thư viện TLS**, không nhận diện **ứng dụng**.

## 3. Threat model

**Tài sản.** Các máy trạm/máy chủ trong tổ chức, độ tin cậy của cảnh báo (tránh alert fatigue cho SOC), và tính toàn vẹn của hồ sơ baseline.

**Ranh giới tin cậy.** Cảm biến chỉ thấy phần handshake không mã hoá:
- **TLS 1.3 + ECH**: SNI thật bị ẩn trong inner ClientHello, nhưng outer ClientHello vẫn lấy fingerprint được.
- **QUIC**: ClientHello nằm trong gói Initial mã hoá bằng khoá suy ra từ DCID. Nằm ngoài phạm vi (xem giới hạn).
- **Proxy chặn TLS của doanh nghiệp**: fingerprint quan sát được là của proxy, không phải của client.

**Đối thủ và khả năng.**

| ID | Đối thủ | Hành vi | Hệ quả với phát hiện dựa trên fingerprint |
|---|---|---|---|
| A1 | Malware dùng thư viện hệ điều hành (WinHTTP/Schannel, Go net/http, Python) | ClientHello giống hệt ứng dụng lành tính cùng thư viện | **Không phân biệt được** (va chạm) → false negative bất khả kháng |
| A2 | Công cụ/malware có TLS stack riêng, cấu hình lạ (cipher cũ, không SNI, TLS 1.0) | Fingerprint khác xa mọi client đã biết | Phát hiện được (mục tiêu chính của đề tài) |
| A3 | Né JA3 bằng cách xáo trộn thứ tự cipher/extension mỗi phiên | JA3 mới mỗi phiên | Blocklist JA3 vô hiệu; JA4/JA3N và biểu diễn tập bất biến theo thứ tự |
| A4 | Bắt chước trình duyệt (uTLS, curl-impersonate) | Sao chép tập cipher/extension của Chrome | Mọi phương pháp chỉ dựa trên ClientHello đều khó phát hiện. Detector tương đồng sẽ xếp vào CHANGED |
| A5 | "Living off trusted services" (bài báo) | Dùng Discord/GitHub/CloudFront qua HTTPS | Blocklist domain gây tác dụng phụ. Fingerprint client là tín hiệu bổ sung |
| A6 | Đầu độc baseline | Có mặt từ cửa sổ huấn luyện | Fingerprint của attacker thành "KNOWN" → cần duyệt baseline, giới hạn tuổi |

**Ngoài phạm vi (đạo đức).** Không tấn công hay quét mục tiêu thật. Mọi client "bất thường" trong LAB chỉ gửi ClientHello tới `localhost:8443`. Không chạy mẫu malware; hành vi A3 được mô phỏng bằng script tự viết.

## 4. Rò rỉ dữ liệu, mất cân bằng, quyền riêng tư

- **Rò rỉ train/test**: chia theo job, khử trùng lặp trước khi chia, có assert kiểm tra (xem `docs/02` §7). Đặc trưng **không** chứa IP, cổng, tên tệp hay dataset, nên detector không học được đường tắt theo nguồn.
- **Rò rỉ thời gian**: ở S1, train chỉ có phiên bản cũ hơn test, mô phỏng đúng tình huống triển khai thực tế.
- **Mất cân bằng lớp**: LAB có tỉ lệ 4,8 : 1; tập test mỗi seed ~18–25% bất thường. Báo cáo precision, recall, F1, FPR và precision sau khi gộp theo fingerprint (unique alert precision), không dùng Accuracy.
- **Quyền riêng tư**:
  - Trace công khai chứa IP/SNI do tác giả gốc công bố, nhóm không bổ sung dữ liệu cá nhân.
  - Bộ LAB dùng bộ lọc `tcp port 8443` trên adapter loopback, nên **không** thu lưu lượng thật của người dùng.
  - Chứng chỉ LAB tự ký, khoá nằm trong `tools/` (không nộp).

## 5. Tiêu chí thành công

Tham số τ = 0,25, trọng số đặc trưng và định nghĩa kịch bản S1/S2 được cố định trong `config/experiment.yaml` trước khi chạy E2/E3. Các tiêu chí dưới đây là ngưỡng hợp lý với yêu cầu vận hành; kết quả đạt/không đạt được báo cáo trung thực ở `docs/06`.

| ID | Tiêu chí |
|---|---|
| C1 | JA3 trùng tshark/pyja3/Zeek trên 100% luồng cùng phân tích được; JA4 trùng snapshot FoxIO 100% |
| C2 | Độ phủ luồng TCP có ClientHello ≥ tshark và > pyja3 |
| C3 | Biến thể phát hiện có alert precision cao hơn baseline novelty JA3 **và** JA4 ở cả S1/S2, recall ≥ 0,8, khác biệt có ý nghĩa (McNemar p < 0,05) ở ≥ 3/5 seed |
| C4 | Gom cụm biến thể tại τ đã chốt có F-purity ≥ baseline băm tốt nhất trên LAB |
| C5 | Chi phí: trích xuất ≥ 10.000 gói/s bằng Python thuần; quyết định phát hiện < 1 ms/sự kiện |
