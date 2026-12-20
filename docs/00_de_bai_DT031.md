# 00 – Đề bài DT031 (trích nguyên văn từ tệp xlsx)

> Nguồn: `TaiLieu/160_De_tai_Bai_tap_lon_An_toan_Bao_mat_HTTT_2026_2027.xlsx`, sheet `160_DE_TAI`, dòng Excel 32 (STT 31) và sheet `DATASET`, dòng `D043`.

**Sinh viên:** Nguyễn Thành Danh – MSSV 1150080046 – Lớp 11THMT  
**Mã đề tài:** DT031

## STT

31

## Mã đề tài

DT031

## Tên đề tài

Phân tích fingerprint TLS/JA3 trong phát hiện client bất thường

## Mục tiêu

Xây dựng và đánh giá một nguyên mẫu/khung thực nghiệm về xây bộ fingerprint từ PCAP được phép và đánh giá độ ổn định theo phiên bản phần mềm; tái lập có chọn lọc bài báo Q1 gần đây, sau đó bổ sung ít nhất một phân tích hoặc biến thể phù hợp với điều kiện môn học.

## Yêu cầu chi tiết

• Phạm vi: xây bộ fingerprint từ PCAP được phép và đánh giá độ ổn định theo phiên bản phần mềm. Nêu rõ câu hỏi nghiên cứu, giả thuyết và đối tượng đánh giá.  
• Tài liệu nền: đọc bài báo chính “Web of shadows: How malware abuses internet services”, trích phương pháp, dữ liệu, metric và ít nhất 5 hạn chế/điểm cần tái lập.  
• Dữ liệu: sử dụng Zeek sample PCAP resources. Ghi phiên bản/ngày tải, điều khoản sử dụng, checksum hoặc manifest; loại bỏ trùng lặp và ngăn rò rỉ train-test.  
• Triển khai cốt lõi: extract fingerprints, cluster clients và detect rare/changed signatures. Phải có baseline rõ ràng và ít nhất một biến thể/cải tiến hợp lý.  
• Thực nghiệm: tối thiểu 3 lần chạy hoặc cross-validation phù hợp; cố định seed; lưu cấu hình, log và artifact. Không chỉ báo cáo Accuracy.  
• Đánh giá: cluster purity, drift, alert precision. Bắt buộc có phân tích lỗi, độ ổn định, giới hạn và chi phí tính toán/triển khai.  
• Tái lập: mã nguồn sạch, requirements/environment lock, README chạy từ đầu, script tải/chuẩn bị dữ liệu và bảng ánh xạ kết quả với paper.  
• Báo cáo: 20-30 trang hoặc theo quy định giảng viên; mô tả đóng góp riêng, không tuyên bố vượt paper nếu chưa có kiểm định phù hợp.  
• Ràng buộc an toàn/đạo đức: chỉ thao tác trên dữ liệu công khai, máy ảo/container và hệ thống do nhóm sở hữu hoặc được cho phép; không quét/tấn công mục tiêu thật.

## Các bước thực hiện

1. Đọc và lập phiếu tái lập bài báo DOI 10.1016/j.cose.2024.104182: bài toán, giả định, pipeline, dữ liệu, metric và kết quả mục tiêu.  
2. Tải/chuẩn bị Zeek sample PCAP resources; ghi nguồn, giấy phép, phiên bản, checksum, schema và thống kê chất lượng dữ liệu.  
3. Tạo môi trường tái lập bằng Zeek, Python, ja3; khóa phiên bản, cấu trúc thư mục, seed và cấu hình phần cứng.  
4. Thực hiện EDA/threat model; xác định leakage, class imbalance, privacy, trust boundary và tiêu chí thành công trước khi huấn luyện/triển khai.  
5. Xây baseline và sau đó extract fingerprints, cluster clients và detect rare/changed signatures; viết unit/integration/negative tests cho các trường hợp lỗi hoặc tấn công được phép.  
6. Chạy ma trận thí nghiệm có kiểm soát, lưu raw results, thời gian, tài nguyên và tất cả tham số; không chọn kết quả tốt nhất một cách tùy tiện.  
7. Tính cluster purity, drift, alert precision; so sánh baseline/paper khi có thể, kiểm định hoặc confidence interval, phân tích lỗi và ablation.  
8. Đóng gói demo, mã nguồn, dữ liệu dẫn xuất hợp pháp, báo cáo, slide/video ngắn và hướng dẫn tái lập; làm sạch secret và dữ liệu cá nhân trước khi nộp.

## Link dataset

https://docs.zeek.org/en/current/examples/index.html

## Dataset tương ứng (sheet DATASET)

| Dataset ID | Tên dataset/nguồn | Mô tả | Link tải/trang chính thức | Truy cập | Giấy phép/ghi chú | Nhóm bài toán phù hợp |
|---|---|---|---|---|---|---|
| D043 | Zeek sample PCAP resources | Network captures and Zeek examples. | https://docs.zeek.org/en/current/examples/index.html | Open/public |  | Network monitoring pipelines |
