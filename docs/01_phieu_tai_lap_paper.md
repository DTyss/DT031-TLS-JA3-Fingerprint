# 01 – Phiếu tái lập bài báo (Bước 1)

## 1. Thông tin thư mục

| Mục | Nội dung |
|---|---|
| Tiêu đề chính thức | *Web of shadows: Investigating malware abuse of internet services* |
| Tiêu đề ghi trong đề (xlsx) | “Web of shadows: How malware abuses internet services” – khác tiêu đề xuất bản; DOI trùng khớp nên xác định đúng bài |
| Tác giả | M. Allegretta, G. Siracusano, R. González, M. Gramaglia, J. Caballero (UC3M, NEC Labs Europe, IMDEA Software) |
| Tạp chí | *Computers & Security*, tập 149 (2025), bài 104182 – Elsevier, xếp hạng Q1 |
| DOI | 10.1016/j.cose.2024.104182 (nhận 12/07/2024, online 04/11/2024) |
| Giấy phép | Open access CC BY-NC 4.0; bản PDF lưu tại `references/Allegretta2025_WebOfShadows_COSE104182.pdf` (tải từ Zenodo 17229021) |

## 2. Bài toán và giả định

**Bài toán.** Malware lạm dụng dịch vụ web/cloud hợp pháp (lưu trữ tệp, CDN, DNS động, kho mã nguồn…) để phát tán và điều khiển (C&C). Trước đó chưa có nghiên cứu đo *mức độ phổ biến* của hiện tượng này. Công trình gần nhất (Yao et al., 2023) chỉ chạy 10K mẫu và thấy 29 ứng dụng web bị lạm dụng.

**Giả định chính.**
1. Dữ liệu chia sẻ trong Cyber Threat Alliance (CTA) đại diện đủ tốt cho bức tranh mối đe doạ.
2. Một domain được coi là *dịch vụ bị lạm dụng* nếu phổ biến (thuộc Tranco top-1M) **và** không bị coi là độc (< 4 engine VirusTotal báo).
3. eSLD (tính bằng Public Suffix List) là đơn vị đại diện cho một dịch vụ.

**Câu hỏi nghiên cứu.**
- RQ1: Kho CTA nắm bắt được việc lạm dụng dịch vụ Internet tốt đến đâu?
- RQ2: Domain của dịch vụ bị lạm dụng khác domain độc ra sao?
- RQ3: Dịch vụ bị lạm dụng để làm gì?
- RQ4: Tài nguyên độc tồn tại bao lâu?

## 3. Pipeline của bài báo

```
CTA STIX 2.0 (01/2020–12/2023, >1 tỉ object: 486M SDO + 615M SRO, 36 vendor)
  → regex trích IOC từ trường pattern (hash, URL, FQDN, IP)          146M giá trị IOC
  → lọc IOC liên kết Indicator→Malware                               112M IOC "malware-related"
  → eSLD bằng tldextract/Mozilla PSL                                 7,7M URL, 1,8M eSLD
  → Tranco top-1M (bản 22/03/2023) ∩ eSLD                            27.028 domain
  → VirusTotal, loại domain có ≥ 4 phát hiện                        22.480 "abused services"
  → phân tích: popularity (#report), visibility (#vendor), reporting period,
    subdomain, attack pattern (30 mẫu thủ công → C&C/Download/Other),
    danh mục VT (11 nhà cung cấp → 63 nhóm), phần mở rộng URL
  → đo chủ động: tải 33.876 URL trong 10 phút sau khi xuất hiện (11/05–11/07/2023),
    105.309 lần tải (TB 3,1/URL, Splash headless), tải lại tháng 10/2023
```

## 4. Dữ liệu, metric và kết quả mục tiêu

| Nhóm | Metric trong bài | Kết quả mục tiêu (bài báo) |
|---|---|---|
| RQ1 | số domain dịch vụ bị lạm dụng | ≥ 22K domain = 2,2% domain nhưng chiếm 33,1% số report có domain, 20,9% URL |
| RQ2 | trung vị #report; trung vị reporting period; #vendor | 3 vs 1 report; 27 ngày vs 1 ngày; 97,1% domain chỉ 1 vendor báo, không domain nào > 16 vendor |
| RQ2 | heatmap P(abused \| popularity × visibility) (Hình 4) | domain phổ biến và hiện diện rộng có xác suất là dịch vụ bị lạm dụng cao hơn |
| RQ3 | tỉ lệ attack pattern | abused: C&C 58,2%, Download 25,7%, Other 15,9%; toàn bộ: C&C 84,6%, Download 7,2% |
| RQ3 | phần mở rộng URL | exe+dll 30,0%, html 16,4%, doc/docx 8,3%, lưu trữ 3,6%, pdf 2,9%, ảnh 2,1% |
| RQ4 | tỉ lệ URL còn hoạt động | 14,7% hoạt động lúc được báo; 77% trong số đó thuộc dịch vụ Internet; 84,6% vẫn hoạt động sau ~3 tháng (91,9% với abused vs 60,1%) |

## 5. Hạn chế và điểm cần tái lập (≥ 5)

Tác giả tự nêu (mục 5 của bài):
1. **Thiên lệch chọn mẫu.** Chỉ có một nguồn dữ liệu (CTA) và vendor chủ yếu ở phương Tây.
2. **Crawler có thể bị né.** Crawler chỉ chạy từ một subnet đại học, nên có thể bị cloaking theo IP hoặc bị chặn khi thiếu Referer.
3. **Nhận dạng nội dung dựa trên phần mở rộng/MIME.** Hai trường này attacker giả mạo được.
4. **Bỏ sót domain không phổ biến.** Chỉ xét Tranco top-1M. Trong 10K domain ngoài Tranco lấy mẫu thử, 32% có 0 phát hiện VT, tức số dịch vụ bị lạm dụng bị ước lượng thấp.
5. **Không tái lập được.** Dữ liệu CTA không công khai ("the authors do not have permission to share data").

Nhóm nhận thấy thêm khi đọc để tái lập:

6. **Ngưỡng VT ≥ 4 chọn tay**, không có phân tích độ nhạy. Kết quả 22.480 có thể thay đổi mạnh theo ngưỡng.
7. **Lệch thời gian.** Chỉ dùng một bản Tranco (22/03/2023) cho dữ liệu trải 2020–2023. Độ phổ biến của domain thay đổi theo thời gian.
8. **Không có ground truth.** Không có đánh giá precision cho bước phân loại "abused vs malicious". Ánh xạ 30 attack pattern là thủ công, chỉ phủ 35,8% domain và không có độ đồng thuận giữa người gán nhãn.
9. **Mâu thuẫn số liệu nội bộ.** Cột tổng của Bảng 7 ghi HTTP = 19.370 (57,2%), nhưng hai cột con của chính dòng HTTP cộng lại là 5.189 + 9.317 = 14.506. Tức cột tổng bị đảo HTTP/HTTPS; phần chữ ("14.506 (42,8%) URL dùng HTTP") khớp với các cột con. Tính lại tỉ lệ HTTP của abused services được 5.189/18.368 = 28,2%, trong khi chữ ghi 27,7%. Ngoài ra còn lỗi định dạng số ở Bảng 4 ("12,3125") và Bảng 5 ("24,84").
10. **Không có kiểm định thống kê / khoảng tin cậy** cho các so sánh như 91,9% vs 60,1% hay 27 ngày vs 1 ngày.
11. **Không dùng đặc trưng tầng mạng/TLS.** Bài kết luận URL blocklist "cần MITM vì HTTPS phổ biến" nhưng không đề xuất tín hiệu thay thế. Đây chính là khoảng trống mà fingerprint TLS phía client (JA3/JA4) lấp vào.

## 6. Liên hệ với đề DT031 và phạm vi "tái lập có chọn lọc"

Bài báo **không** trực tiếp dùng JA3. Liên hệ với DT031 nằm ở chỗ: bài báo chứng minh rằng khi malware đi qua dịch vụ hợp pháp dùng HTTPS (Discord, GitHub, CloudFront, AWS…) thì blocklist domain/URL mất tác dụng hoặc gây tác dụng phụ lớn. Tín hiệu còn lại mà không cần giải mã là **client nào** đang nói chuyện, tức fingerprint ClientHello. Vì dữ liệu CTA không công khai, nhóm tái lập **phương pháp phân tích** trên miền fingerprint với dữ liệu công khai theo đề (Zeek PCAP):

| Phương pháp trong bài | Bản tái lập trên miền fingerprint (thí nghiệm) |
|---|---|
| Popularity (#report) × visibility (#vendor) → P(abused) – Hình 4 | #phiên × #nguồn của mỗi JA4 → tỉ lệ lành tính (E4a, Hình 10) |
| Reporting period / độ bền URL (RQ4, Hình 3) | "Tuổi thọ" fingerprint qua các phiên bản (E1d) và độ cũ của CTI: SSLBL, CSDL JA4+ (E4b-c) |
| Lọc "phổ biến + ít phát hiện" (Tranco + VT ≥ 4) | Detector `ja3_rare` (ngưỡng độ phổ biến) và `cti_sslbl` (blocklist) làm baseline (E3) |
| Độ mịn của blocklist (URL vs FQDN vs eSLD) | Độ mịn của fingerprint (JA3 vs JA3N vs JA4 vs JA4_ab vs profile tập) (E2, E3) |
| Danh sách dịch vụ bị lạm dụng (Bảng 2, 3, 5, Hình 9) | Đối chiếu SNI trong dữ liệu với danh sách eSLD đó (E4d) |
| Mức phủ của chia sẻ CTI (97% domain chỉ 1 vendor báo) | Mức phủ của CSDL JA4+ và SSLBL trên client đời mới (E4b-c) |

Nhóm **không** tuyên bố tái lập được con số của bài báo. Bảng ánh xạ kết quả nằm ở `docs/07_bang_anh_xa_paper.md`.
