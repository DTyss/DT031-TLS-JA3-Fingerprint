# 07 – Bảng ánh xạ kết quả với bài báo (tái lập có chọn lọc)

Bài báo: Allegretta et al., *Computers & Security* 149 (2025) 104182. Dữ liệu CTA **không công khai**, nên con số của bài báo **không thể** tái lập. Bảng dưới ánh xạ từng phương pháp/kết luận sang phân tích tương đương trên miền fingerprint TLS với dữ liệu công khai (Zeek, FoxIO) và dữ liệu LAB. Cột "Mức tương ứng" cho biết kết luận có lặp lại hay không.

| # | Phương pháp / kết quả trong bài báo | Phân tích tương đương trong DT031 | Kết quả DT031 | Mức tương ứng |
|---|---|---|---|---|
| M1 | Lọc IOC liên kết Malware; khử trùng lặp hash (lấy SHA-256 làm cận dưới) | Khử trùng lặp ClientHello qua nhiều trace; nhãn vai trò theo luật có ghi nguồn/tin cậy | 70/586 bản ghi trùng bị loại (12%), 66 trong số đó do `tls-sni.pcapng` ≡ `tls-handshake.pcapng` | Tương đồng về phương pháp |
| M2 | Phân loại "abused service" = phổ biến (Tranco top-1M) **và** VT < 4 phát hiện; cận dưới 22.480 domain | `ja3_rare` (ngưỡng độ phổ biến k = 2) + `cti_sslbl` (blocklist) làm baseline phát hiện | `ja3_rare` ≡ `ja3_novel` (precision 0,26/0,32) vì JA3 của Chromium mỗi phiên một khác; blocklist 0 cảnh báo | **Không tương ứng**: tiêu chí "độ phổ biến" thất bại trên fingerprint JA3 |
| M3 | Hình 4: domain phổ biến (#report) và hiện diện rộng (#vendor) có xác suất là dịch vụ lành tính cao hơn | Hình 10: #phiên × #nguồn của mỗi JA4 → tỉ lệ lành tính | Ô "phổ biến > 10 phiên" và "≥ 2 nguồn" đều 100% lành tính; ô (4–10 phiên, 1 nguồn) chỉ 46%. Spearman ρ(visibility, lành tính) = 0,175 (p = 0,17), ρ(popularity, lành tính) = −0,201 (p = 0,11) | **Một phần**: xu hướng theo visibility cùng chiều nhưng không có ý nghĩa thống kê (n = 63 JA4) |
| M4 | Trung vị reporting period 27 ngày (abused) vs 1 ngày; 84,6% URL còn sống sau ~3 tháng (RQ4) | "Tuổi thọ" fingerprint = số phiên bản liên tiếp giữ nguyên | Tuổi thọ JA4 TB: Chromium 2,0, Python 3,5, Node 1,67 phiên bản. JA3 của Chromium: tuổi thọ **1 phiên** | Tương đồng định tính: fingerprint lành tính "sống" qua nhiều phiên bản; JA3 Chromium thì không |
| M5 | 97,1% domain chỉ một vendor báo cáo → chia sẻ CTI cho độ phủ thấp | Độ phủ CSDL JA4+ (FoxIO) và SSLBL trên client đời mới | CSDL JA4+ khớp chính xác **13,3%** phiên LAB lành tính (chỉ Chrome 120/124/131); SSLBL cập nhật lần cuối 08/2021, **0/326** ClientHello LAB khớp | **Tương ứng**: tri thức chia sẻ phủ thấp và nhanh lỗi thời |
| M6 | Blocklist cần chọn độ mịn (URL vs FQDN vs eSLD): chặn `github.com` ≠ chặn một URL | Độ mịn fingerprint: JA3 (quá mịn) → JA3N/JA4 → JA4_ab → profile tập | Gom cụm LAB: F-purity JA3 0,585, JA4 0,714, JA4_ab 0,861, phân cấp τ = 0,25: 0,953 | **Tương ứng**: độ mịn quyết định tác dụng phụ; mịn quá gây cảnh báo giả, thô quá gây va chạm |
| M7 | Blocklist domain không chặn được nội dung độc trên Discord/GitHub; URL blocklist cần MITM do HTTPS | SNI trong dữ liệu thuộc danh sách "abused services" của bài báo; đánh giá tín hiệu fingerprint không cần giải mã | 4 phiên có SNI thuộc `amazonaws.com` (psql tới RDS) và `github.com` – đều từ client lành tính. Chặn theo eSLD sẽ chặn nhầm | Minh hoạ (không định lượng) |
| M8 | Kết luận: nội dung độc trên dịch vụ lành tính sống lâu hơn và khó chặn | Kết luận: client độc dùng thư viện hệ điều hành (A1) **trùng** fingerprint với ứng dụng lành tính (Schannel ↔ IcedID, Go ↔ Sliver) | Va chạm quan sát được trong CSDL JA4+ và trong LAB | Tương ứng: "trốn trong đám đông lành tính" xảy ra ở cả tầng domain lẫn tầng TLS |
| M9 | Không có kiểm định thống kê | 5 seed, bootstrap CI 95%, Wilson CI, McNemar | Xem `docs/06` | DT031 bổ sung |
| M10 | Hạn chế: dữ liệu không chia sẻ được | Toàn bộ dữ liệu công khai + LAB kèm manifest SHA-256, commit ghim, script tải | Chạy lại được từ đầu (`README`) | DT031 khắc phục |

**Đóng góp riêng so với bài báo.**
1. Chuyển câu hỏi "tín hiệu nào còn lại khi domain/URL blocklist thất bại" sang tầng TLS và đo định lượng.
2. Biểu diễn profile tập + detector 2 tầng giảm cảnh báo giả do nâng cấp phần mềm.
3. Bộ dữ liệu LAB có nhãn chính xác về phiên bản (Chrome 120 → 153, Python 3.8 → 3.14, Node 16 → 24) và đo drift hậu lượng tử (Kyber → ML-KEM, ML-DSA).

Nhóm **không** tuyên bố vượt bài báo vì hai công trình đo hai đối tượng khác nhau.

## Dựng lại trên dữ liệu công khai (giữa kỳ, 27/10/2026)

Phần này dựng lại đúng các bước của bài báo bằng `notebooks/01_dung_lai_bai_bao.ipynb`. CTA được thay bằng ThreatFox của abuse.ch (bản đầy đủ do Internet Archive lưu ngày 9/1/2024, giữ giai đoạn 2020-2023: 1.146.184 chỉ dấu, 240 người báo cáo).
Danh sách Tranco giữ đúng bản ngày 22/3/2023 (ID 827JV), tách eSLD bằng tldextract như bài báo. Bước lọc VirusTotal làm bằng API: đã tra 491/1.389 domain, phủ 96,1% số báo cáo; domain chưa tra được giữ hay loại theo đa số của nhóm hạng Tranco tương ứng. Phần đo chủ động (RQ4) không chạy vì phải truy cập URL độc.

| Chỉ số | Bài báo (CTA) | Dựng lại (ThreatFox) |
|---|---|---|
| Giữ lại sau khi lọc theo mã độc | 77% | 99,2% |
| eSLD nằm trong Tranco (trước VirusTotal) | 1,6% | 1,7% |
| Dịch vụ bị lạm dụng / toàn bộ eSLD | 2,2% | 1,6% |
| Báo cáo có domain bị lạm dụng | 33,1% | 11,6% |
| URL nằm trên dịch vụ bị lạm dụng | 20,9% | 5,2% |
| Trung vị số báo cáo (bị lạm dụng / toàn bộ) | 3 / 1 | 2 / 1 |
| Trung vị số ngày được báo cáo | 27 / 1 | 0 / 0 |
| Domain chỉ một nguồn báo cáo | 97,1% | 96,6% |
| C&C ở dịch vụ bị lạm dụng | 58,2% | 61,6% |
| Tải nội dung ở dịch vụ bị lạm dụng | 25,7% | 38,4% |
| C&C ở toàn bộ domain | 84,6% | 38,9% |
| Top 20 tên miền con: bị lạm dụng / DNS động | 11 / 6 | 16 / 12 |
| Trùng tên với Bảng 3 của bài báo | 11 domain | 6 domain |
| URL còn hoạt động sau gần 3 tháng (RQ4) | 91,9% / 60,1% | Không chạy (phải truy cập URL độc) |

Khá sát bài báo: tỉ lệ eSLD nằm trong Tranco, tỉ lệ dịch vụ bị lạm dụng, tỉ lệ domain chỉ một nguồn báo cáo, trung vị số báo cáo, tỉ lệ C&C ở dịch vụ bị lạm dụng, và các nhà cung cấp DNS động đứng đầu nhóm có nhiều tên miền con (trùng 6 tên với Bảng 3). Còn lệch: tỉ lệ báo cáo và URL trên dịch vụ bị lạm dụng, số ngày được báo cáo, vì ThreatFox chỉ ghi mỗi chỉ dấu một lần còn CTA nhận báo cáo lặp lại; tỉ lệ C&C trên toàn bộ domain thấp hơn vì ThreatFox giai đoạn 2021-2022 có nhiều URL phát tán mã độc trên website bị chiếm quyền; tỉ lệ giữ lại sau khi lọc theo mã độc cao hơn vì ThreatFox chỉ nhận chỉ dấu có gắn họ mã độc.
