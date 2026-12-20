"""ja3lab – bộ công cụ nghiên cứu fingerprint TLS (JA3/JA3S/JA4/JA4S) cho đề tài DT031.

Các module:
  netio        đọc pcap/pcapng(.gz), bóc lớp liên kết/tunnel, sinh đoạn TCP
  tls          tìm và phân tích ClientHello/ServerHello trong luồng TCP đã ghép
  fingerprints tính JA3, JA3N, JA3S, JA4, JA4_r, JA4S
  extract      pcap -> bảng bản ghi ClientHello (CSV)
  similarity   biểu diễn tập đặc trưng + khoảng cách Jaccard có trọng số
  clustering   gom cụm client (baseline băm chính xác / biến thể phân cấp)
  detection    phát hiện chữ ký hiếm / mới / thay đổi
  metrics      purity, drift, alert precision, bootstrap CI
"""

__version__ = "1.0.0"
