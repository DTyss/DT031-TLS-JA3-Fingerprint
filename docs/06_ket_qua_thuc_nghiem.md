# 06 – Kết quả thực nghiệm (Bước 6–7)

> Tệp này được **sinh tự động** bởi `scripts/make_results_md.py` từ `experiments/results/`. Số liệu chi tiết: `experiments/results/E*/`. Hình: `experiments/figures/`.

Lần chạy: `2026-12-06T13:19:39Z` · seed [0, 1, 2, 3, 4] · SHA-256 cấu hình `ebf3f74c5a93ad03…` · SHA-256 dữ liệu `49add8fcceefd0e2…`

## E0 – Tính đúng đắn, độ phủ và chi phí trích xuất

Số luồng trùng / số luồng cùng tìm thấy:

| Bộ dữ liệu | Luồng có CH (ja3lab) | JA3=tshark | JA4=tshark | JA3=pyja3 | JA3=Zeek | JA4=Zeek |
|---|---|---|---|---|---|---|
| Zeek traces | 97 | 92/92 | 92/92 | 90/90 | 96/97 | 97/97 |
| FoxIO JA4 | 152 | 152/152 | 150/152 | 148/148 | 30/30 | 30/30 |
| LAB | 326 | 326/326 | 268/326 | 0/0 | 326/326 | 326/326 |

Hai ca JA4 lệch tshark (`sigalg-grease.pcapng`, `tls-non-ascii-alpn.pcapng`) là do tshark lệch chuẩn; ja3lab khớp snapshot FoxIO. Ca JA3 lệch Zeek (`tls/hrr.pcap`) do gói zkg `ja3` cộng dồn extension của 2 ClientHello trong cùng kết nối (HelloRetryRequest).

Độ phủ (luồng TCP có ClientHello):

| Bộ dữ liệu | ja3lab | tshark | pyja3 | Zeek+ja3 (TCP) | QUIC/UDP (ngoài phạm vi) |
|---|---|---|---|---|---|
| Zeek traces (809 tệp) | 97 | 93 | 90 | 103 | 23 |
| FoxIO JA4 (39 tệp) | 152 | 152 | 148 | 30 | 51 |

Chi phí trích xuất (3 lần chạy):

| Bộ dữ liệu | Công cụ | #lần | Thời gian (s) | Gói/s | CH/s | Bộ nhớ đỉnh (MiB) | #CH |
|---|---|---|---|---|---|---|---|
| ja4 | ja3lab | 3 | 0,82 ± 0,03 | 11.059 | 196,9 | 0,8 | 162 |
| ja4 | pyja3 | 3 | 0,62 ± 0,04 | 14.780 | 240,4 | 0,3 | 148 |
| lab | ja3lab | 3 | 0,56 ± 0,04 | 9.957 | 584,7 | 1,1 | 326 |
| lab | pyja3 | 3 | 0,18 ± 0,00 | 30.397 | 0,0 | 0,2 | 0 |
| zeek | ja3lab | 3 | 21,28 ± 0,27 | 14.060 | 4,6 | 3,4 | 98 |
| zeek | pyja3 | 3 | 16,06 ± 0,10 | 18.627 | 5,7 | 1,5 | 91 |

## E1 – Drift và độ ổn định

- Chromium LAB: tỉ lệ phiên có JA3 duy nhất = 1.0; JA4 khác nhau TB/phiên bản = 1.38.
- Họ không phải Chromium: JA3 khác nhau TB/phiên bản = 1.0.
- Tỉ lệ bước nâng cấp làm đổi fingerprint: {'ja3_changed': 0.6, 'ja3n_changed': 0.467, 'ja4_changed': 0.333, 'ja4_ab_changed': 0.133, 'profile_changed': 0.533}.

| Chuỗi | Bước | JA3 | JA3N | JA4 | d | Khác biệt |
|---|---|---|---|---|---|---|
| chromium | hs 120.0.6099.109 → hs 124.0.6367.207 | đổi | đổi | giữ | 0,037 | +groups[X25519Kyber768Draft00] |
| chromium | hs 124.0.6367.207 → hs 131.0.6778.264 | đổi | đổi | giữ | 0,060 | +groups[X25519MLKEM768]; -groups[X25519Kyber768Draft00] |
| chromium | hs 131.0.6778.264 → hs 138.0.7204.183 | đổi | đổi | đổi | 0,035 | +extensions[application_settings]; -extensions[application_settings(old)] |
| chromium | hs 138.0.7204.183 → hs 145.0.7632.117 | đổi | giữ | giữ | 0,000 | (chỉ khác thứ tự) |
| chromium | hs 145.0.7632.117 → hs 153.0.8010.52 | đổi | giữ | đổi | 0,041 | +sig_algs[mldsa44, mldsa65, mldsa87] |
| chromium-apps@153 | hs 153.0.8010.52 → chrome 153.0.8010.53 | đổi | đổi | đổi | 0,018 | +extensions[0xca34] |
| chromium-apps@153 | chrome 153.0.8010.53 → msedge 153.0.4234.48 | đổi | đổi | đổi | 0,018 | -extensions[0xca34] |
| python | urllib 3.8.10 → urllib 3.9.13 | giữ | giữ | giữ | 0,000 | (chỉ khác thứ tự) |
| python | urllib 3.9.13 → urllib 3.10.11 | đổi | đổi | đổi | 0,193 | -ciphers[0x002f, 0x0033, 0x0035, 0x0039, 0x003c, 0x003d, 0x009c, 0x009d, 0xc009, 0xc00a, 0xc013, 0xc014, 0xccaa]; +extensions[alpn]; -sig_algs[rsa_pkcs1_sha1, dsa_sha1, ecdsa_sha1]; -versions[TLS1.0, TLS1.1] |
| python | urllib 3.10.11 → urllib 3.11 | đổi | đổi | giữ | 0,075 | +groups[ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192] |
| python | urllib 3.11 → urllib 3.12 | giữ | giữ | giữ | 0,000 | (chỉ khác thứ tự) |
| python | urllib 3.12 → urllib 3.13 | giữ | giữ | giữ | 0,000 | (chỉ khác thứ tự) |
| python | urllib 3.13 → urllib 3.14 | giữ | giữ | giữ | 0,000 | (chỉ khác thứ tự) |
| python-apps@3.14 | urllib 3.14 → requests 3.14 | đổi | đổi | đổi | 0,023 | -extensions[session_ticket] |
| node | https 16.20.2 → https 18.20.8 | đổi | đổi | đổi | 0,095 | +groups[ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192]; -sig_algs[rsa_pkcs1_sha1, dsa_sha1, ecdsa_sha1] |
| node | https 18.20.8 → https 20.20.2 | giữ | giữ | giữ | 0,000 | (chỉ khác thứ tự) |
| node | https 20.20.2 → https 22.23.3 | đổi | đổi | đổi | 0,152 | -ciphers[0x00ff, 0xc0a0, 0xc0a1, 0xc0a2, 0xc0a3, 0xc0ae, 0xc0af]; +extensions[renegotiation_info]; +groups[X25519MLKEM768]; -groups[ffdhe4096, ffdhe6144, ffdhe8192]; +sig_algs[ecdsa_brainpoolP256r1tls13_sha256, ecdsa_brainpoolP384r1tls13_sha384, ecdsa_brainpoolP512r1tls13_sha512, mldsa44, mldsa65, mldsa87] |
| node | https 22.23.3 → https 24 | giữ | giữ | giữ | 0,000 | (chỉ khác thứ tự) |
| schannel-apps | curl_mingw 8.11.0 → curl_windows 8.21.0 | đổi | đổi | đổi | 0,050 | +extensions[alpn]; -versions[TLS1.0, TLS1.1] |
| schannel-apps | curl_windows 8.21.0 → powershell 5.1 | đổi | đổi | đổi | 0,050 | -extensions[alpn]; +versions[TLS1.0, TLS1.1] |
| schannel-apps | powershell 5.1 → pwsh 7.6 | giữ | giữ | giữ | 0,000 | (chỉ khác thứ tự) |

Dòng thời gian Chrome:

| Phiên bản | Nguồn | JA4 | #C | #E | d(trước) | Thay đổi |
|---|---|---|---|---|---|---|
| Chrome 34 | zeek 2014 | t12d2011s3_8dd61975155f_06a4338d0495 | 20 | 11 | – |  |
| Chrome 55 | zeek 2016 | t00i1714h2_67e6df579eba_1c40c51c0bfd | 17 | 14 | 0,480 | +ciphers[0x009d, 0xc02c, 0xc030, 0xcca8, 0xcca9]; -ciphers[0x0004, 0x0005, 0x0032, 0x0033, 0x0039, 0x009e, 0xc007, 0xc011]; +extensions[padding, extended_master_secret, token_binding, key_share(draft), supported_versions]; -extensions[server_name, next_protocol_negotiation]; +groups[x25519]; -groups[secp521r1]; +sig_algs[rsa_pkcs1_sha512, ecdsa_secp521r1_sha512, rsa_pss_rsae_sha256, rsa_pss_rsae_sha384, rsa_pss_rsae_sha512]; -sig_algs[dsa_sha1, dsa_sha256]; +versions[TLS1.0, TLS1.1, TLS1.3-draft14] |
| Chrome ~60 | zeek 2017 | t00d1616h2_46e7e9700bed_8cbc9340e09a | 16 | 16 | 0,190 | +ciphers[0x1301, 0x1302, 0x1303]; -ciphers[0xc009, 0xc00a, 0xcc13, 0xcc14]; +extensions[server_name, psk_key_exchange_modes]; -sig_algs[ecdsa_sha1, ecdsa_secp521r1_sha512]; +versions[TLS1.3-draft18]; -versions[TLS1.3-draft14] |
| Chrome 63 | zeek 2017 | t00d1616h2_46e7e9700bed_8cbc9340e09a | 16 | 16 | 0,020 | +versions[TLS1.3-experiment(0x7e01)]; -versions[TLS1.3-draft18] |
| Chrome 67 | zeek 2018 | t00d1616h2_46e7e9700bed_420f9a5d0665 | 16 | 16 | 0,055 | +extensions[key_share]; -extensions[key_share(draft)]; +versions[TLS1.3-draft23]; -versions[TLS1.3-experiment(0x7e01)] |
| Chrome ~79 | ja4 2020 | t13d1615h2_46e7e9700bed_45f260be83e2 | 16 | 15 | 0,073 | +extensions[compress_certificate]; -extensions[token_binding, channel_id]; +versions[TLS1.3]; -versions[TLS1.3-draft23] |
| Chrome ~118 | zeek 2023 | t13d1517h2_8daaf6152771_b1ff8ab2d16f | 15 | 17 | 0,096 | -ciphers[0x000a]; +extensions[application_settings(old), encrypted_client_hello]; -sig_algs[rsa_pkcs1_sha1]; -versions[TLS1.0, TLS1.1] |
| Chrome 120 | LAB | t13d1516h2_8daaf6152771_02713d6af862 | 15 | 16 | 0,018 | -extensions[padding] |
| Chrome 124 | LAB | t13d1516h2_8daaf6152771_02713d6af862 | 15 | 16 | 0,037 | +groups[X25519Kyber768Draft00] |
| Chrome 125 | zeek 2024 | t13d1516h2_8daaf6152771_02713d6af862 | 15 | 16 | 0,000 | (chỉ khác thứ tự) |
| Chrome 131 | LAB | t13d1516h2_8daaf6152771_02713d6af862 | 15 | 16 | 0,060 | +groups[X25519MLKEM768]; -groups[X25519Kyber768Draft00] |
| Chrome 138 | LAB | t13d1516h2_8daaf6152771_d8a2da3f94cd | 15 | 16 | 0,035 | +extensions[application_settings]; -extensions[application_settings(old)] |
| Chrome 145 | LAB | t13d1516h2_8daaf6152771_d8a2da3f94cd | 15 | 16 | 0,000 | (chỉ khác thứ tự) |
| Chrome 153 | LAB | t13d1516h2_8daaf6152771_806a8c22fdea | 15 | 16 | 0,041 | +sig_algs[mldsa44, mldsa65, mldsa87] |

| Chuỗi | Khoá | #phiên bản | #giá trị | Tuổi thọ TB |
|---|---|---|---|---|
| chromium | ja3n | 6 | 4 | 1,50 |
| chromium | ja4 | 6 | 3 | 2,00 |
| chromium | profile_key | 6 | 5 | 1,20 |
| python | ja3n | 7 | 3 | 2,33 |
| python | ja4 | 7 | 2 | 3,50 |
| python | profile_key | 7 | 3 | 2,33 |
| node | ja3n | 5 | 3 | 1,67 |
| node | ja4 | 5 | 3 | 1,67 |
| node | profile_key | 5 | 3 | 1,67 |

## E2 – Gom cụm

LAB – nhãn họ client:

| Phương pháp | Purity | Inv. purity | F-purity | NMI | ARI | #cụm |
|---|---|---|---|---|---|---|
| ja3 | 1,000 | 0,413 | 0,585 | 0,633 | 0,202 | 119,0 |
| ja3n | 1,000 | 0,587 | 0,740 | 0,781 | 0,430 | 29,8 |
| ja4 | 1,000 | 0,555 | 0,714 | 0,796 | 0,408 | 22,8 |
| ja4_ab | 1,000 | 0,756 | 0,861 | 0,869 | 0,680 | 18,0 |
| phân cấp τ=0.1 | 1,000 | 0,721 | 0,838 | 0,894 | 0,667 | 15,0 |
| phân cấp τ=0.15 | 0,976 | 0,905 | 0,940 | 0,929 | 0,885 | 13,0 |
| phân cấp τ=0.2 | 0,976 | 0,953 | 0,964 | 0,949 | 0,906 | 12,0 |
| phân cấp τ=0.25 | 0,953 | 0,953 | 0,953 | 0,936 | 0,900 | 11,0 |
| phân cấp τ=0.3 | 0,953 | 1,000 | 0,976 | 0,955 | 0,922 | 10,0 |
| phân cấp τ=0.4 | 0,689 | 1,000 | 0,816 | 0,775 | 0,592 | 7,0 |

LAB – nhãn thư viện TLS:

| Phương pháp | Purity | Inv. purity | F-purity | NMI | ARI | #cụm |
|---|---|---|---|---|---|---|
| ja3 | 1,000 | 0,221 | 0,361 | 0,445 | 0,109 | 119,0 |
| ja3n | 1,000 | 0,395 | 0,566 | 0,568 | 0,246 | 29,8 |
| ja4 | 1,000 | 0,343 | 0,510 | 0,580 | 0,232 | 22,8 |
| ja4_ab | 1,000 | 0,520 | 0,684 | 0,645 | 0,417 | 18,0 |
| phân cấp τ=0.1 | 1,000 | 0,484 | 0,652 | 0,667 | 0,408 | 15,0 |
| phân cấp τ=0.15 | 0,976 | 0,669 | 0,794 | 0,685 | 0,584 | 13,0 |
| phân cấp τ=0.2 | 0,976 | 0,669 | 0,794 | 0,702 | 0,602 | 12,0 |
| phân cấp τ=0.25 | 0,976 | 0,669 | 0,794 | 0,713 | 0,608 | 11,0 |
| phân cấp τ=0.3 | 0,976 | 0,740 | 0,842 | 0,746 | 0,662 | 10,0 |
| phân cấp τ=0.4 | 0,854 | 0,858 | 0,856 | 0,673 | 0,594 | 7,0 |

Công khai – nhãn yếu (high/medium):

| Phương pháp | Purity | Inv. purity | F-purity | NMI | ARI | #cụm |
|---|---|---|---|---|---|---|
| ja3 | 1,000 | 0,170 | 0,290 | 0,427 | 0,010 | 98,4 |
| ja3n | 1,000 | 0,632 | 0,775 | 0,662 | 0,515 | 36,6 |
| ja4 | 1,000 | 0,592 | 0,743 | 0,639 | 0,467 | 39,6 |
| ja4_ab | 1,000 | 0,641 | 0,781 | 0,677 | 0,550 | 34,6 |
| phân cấp τ=0.1 | 1,000 | 0,763 | 0,865 | 0,782 | 0,742 | 24,0 |
| phân cấp τ=0.15 | 1,000 | 0,778 | 0,875 | 0,797 | 0,760 | 22,0 |
| phân cấp τ=0.2 | 1,000 | 0,803 | 0,891 | 0,833 | 0,806 | 19,0 |
| phân cấp τ=0.25 | 1,000 | 0,854 | 0,921 | 0,863 | 0,817 | 16,0 |
| phân cấp τ=0.3 | 0,975 | 0,915 | 0,944 | 0,882 | 0,899 | 14,0 |
| phân cấp τ=0.4 | 0,907 | 0,941 | 0,923 | 0,812 | 0,805 | 10,0 |

Cụm trộn nhãn tại τ = 0,25 (LAB):

| Cụm | Nhãn | # |
|---|---|---|
| 2 | {'anom_raw_randomized': 8, 'chromium': 118} | 126 |
| 5 | {'openssl-cli': 8, 'python': 16} | 24 |

## E3 – Phát hiện chữ ký mới / hiếm / thay đổi

Quy mô TB: S1 train 62 / validation 111 / test 144 (29 bất thường); S2 train 81 / validation 95 / test 141 (29 bất thường). τ* của bộ hai tầng chọn trên validation ở từng seed.

S1 – học bản cũ, thử bản mới:

| Detector | Alert precision [CI95] | Recall | F1 | FPR [CI95] | #cảnh báo | #duy nhất | Prec. duy nhất | µs/sự kiện |
|---|---|---|---|---|---|---|---|---|
| JA3 mới | 0,274 [0,256; 0,292] | 1,000 | 0,430 | 0,669 [0,633; 0,709] | 106,4 | 74,4 | 0,149 | 0,8 |
| JA3 hiếm (k=2) | 0,274 [0,256; 0,292] | 1,000 | 0,430 | 0,669 [0,633; 0,709] | 106,4 | 74,4 | 0,149 | 0,4 |
| JA3N mới | 0,300 [0,278; 0,322] | 1,000 | 0,461 | 0,591 [0,555; 0,631] | 97,4 | 16,2 | 0,674 | 0,3 |
| JA4 mới | 0,300 [0,278; 0,322] | 1,000 | 0,461 | 0,591 [0,555; 0,631] | 97,4 | 12,8 | 0,551 | 0,3 |
| Blocklist SSLBL | n/a [n/a; n/a] | 0,000 | 0,000 | 0,000 [0,000; 0,000] | 0,0 | 0,0 | n/a | 0,3 |
| Tương đồng 2 tầng (đề xuất) | 1,000 [1,000; 1,000] | 0,710 | 0,820 | 0,000 [0,000; 0,000] | 20,6 | 5,6 | 1,000 | 28,5 |

S2 – chia job ngẫu nhiên:

| Detector | Alert precision [CI95] | Recall | F1 | FPR [CI95] | #cảnh báo | #duy nhất | Prec. duy nhất | µs/sự kiện |
|---|---|---|---|---|---|---|---|---|
| JA3 mới | 0,321 [0,280; 0,350] | 1,000 | 0,485 | 0,557 [0,484; 0,649] | 91,8 | 59,8 | 0,185 | 0,7 |
| JA3 hiếm (k=2) | 0,321 [0,280; 0,350] | 1,000 | 0,485 | 0,557 [0,484; 0,649] | 91,8 | 59,8 | 0,185 | 0,4 |
| JA3N mới | 0,499 [0,393; 0,602] | 1,000 | 0,656 | 0,295 [0,184; 0,432] | 62,4 | 14,8 | 0,743 | 0,3 |
| JA4 mới | 0,649 [0,475; 0,816] | 1,000 | 0,768 | 0,183 [0,071; 0,325] | 49,8 | 9,6 | 0,747 | 0,3 |
| Blocklist SSLBL | n/a [n/a; n/a] | 0,000 | 0,000 | 0,000 [0,000; 0,000] | 0,0 | 0,0 | n/a | 0,3 |
| Tương đồng 2 tầng (đề xuất) | 0,957 [0,870; 1,000] | 0,793 | 0,854 | 0,015 [0,000; 0,044] | 24,6 | 6,2 | 0,975 | 31,4 |

McNemar (biến thể vs baseline, TB mỗi seed):

| Kịch bản | So với | 2 tầng đúng/baseline sai | 2 tầng sai/baseline đúng | #seed p<0,05 | p lớn nhất |
|---|---|---|---|---|---|
| S1_temporal | JA3 mới | 77,4 | 8,4 | 5/5 | 7.03e-11 |
| S1_temporal | JA3N mới | 68,4 | 8,4 | 5/5 | 8.06e-09 |
| S1_temporal | JA4 mới | 68,4 | 8,4 | 5/5 | 8.06e-09 |
| S2_random | JA3 mới | 61,2 | 6,0 | 5/5 | 2.79e-07 |
| S2_random | JA3N mới | 31,8 | 6,0 | 3/5 | 2.15e-01 |
| S2_random | JA4 mới | 19,2 | 6,0 | 3/5 | 5.03e-01 |

Trạng thái CHANGED: 510 sự kiện, 0.8588 là lành tính, gán đúng họ gần nhất 0.8588.

Lỗi của biến thể (gộp seed):

| Kịch bản | Loại | Job | Trạng thái | Họ gần nhất | #sự kiện | d TB |
|---|---|---|---|---|---|---|
| S1_temporal | FN | anom_raw_randomized | CHANGED | chromium | 24 | 0,075 |
| S1_temporal | FN | anom_scanner_openssl | CHANGED | node | 18 | 0,252 |
| S2_random | FN | anom_raw_randomized | CHANGED | chromium | 24 | 0,094 |
| S2_random | FN | anom_scanner_openssl | CHANGED | node | 6 | 0,252 |
| S2_random | FP | node_https_16 | NOVEL | node | 8 | 0,095 |

Trạng thái theo job (S1, seed 0):

| Vai trò | Job | Trạng thái | # | d TB | Họ gần nhất |
|---|---|---|---|---|---|
| anomalous | anom_legacy_tls10 | NOVEL | 6 | 0,550 | python |
| anomalous | anom_python_custom | NOVEL | 6 | 0,425 | node |
| anomalous | anom_raw_randomized | CHANGED | 6 | 0,075 | chromium |
| anomalous | anom_scanner_openssl | CHANGED | 6 | 0,252 | node |
| anomalous | heartbleed (Zeek) | NOVEL | 5 | 0,717 | python |
| benign | chromium_chrome_153 | CHANGED | 26 | 0,093 | chromium |
| benign | chromium_edge_153 | CHANGED | 20 | 0,077 | chromium |
| benign | chromium_hs_120 | KNOWN | 3 | 0,000 | chromium |
| benign | chromium_hs_124 | KNOWN | 3 | 0,000 | chromium |
| benign | chromium_hs_131 | KNOWN | 3 | 0,000 | chromium |
| benign | chromium_hs_153 | CHANGED | 12 | 0,076 | chromium |
| benign | node_https_16 | KNOWN | 2 | 0,000 | node |
| benign | node_https_18 | KNOWN | 2 | 0,000 | node |
| benign | node_https_20 | KNOWN | 2 | 0,000 | node |
| benign | node_https_22 | CHANGED | 8 | 0,152 | node |
| benign | opensslcli_default | KNOWN | 2 | 0,000 | openssl-cli |
| benign | python_urllib_3.10.11 | KNOWN | 2 | 0,000 | python |
| benign | python_urllib_3.11 | KNOWN | 2 | 0,000 | python |
| benign | python_urllib_3.13 | KNOWN | 8 | 0,000 | python |
| benign | python_urllib_3.14 | KNOWN | 8 | 0,000 | python |
| benign | python_urllib_3.8.10 | KNOWN | 2 | 0,000 | python |
| benign | python_urllib_3.9.13 | KNOWN | 2 | 0,000 | python |
| benign | schannel_curl_mingw | KNOWN | 2 | 0,000 | schannel |
| benign | schannel_powershell_5.1 | KNOWN | 4 | 0,000 | schannel |
| benign | schannel_pwsh_7 | KNOWN | 8 | 0,000 | schannel |

Quét τ trên test (chỉ để xem độ nhạy, không dùng để chọn τ*):

| Kịch bản | τ | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|
| S1_temporal | 0,05 | 0,363 | 1,000 | 0,528 | 0,463 |
| S1_temporal | 0,10 | 0,701 | 0,835 | 0,760 | 0,089 |
| S1_temporal | 0,15 | 0,750 | 0,835 | 0,789 | 0,070 |
| S1_temporal | 0,20 | 1,000 | 0,835 | 0,908 | 0,000 |
| S1_temporal | 0,25 | 1,000 | 0,835 | 0,908 | 0,000 |
| S1_temporal | 0,30 | 1,000 | 0,710 | 0,820 | 0,000 |
| S1_temporal | 0,40 | 1,000 | 0,710 | 0,820 | 0,000 |
| S1_temporal | 0,50 | 1,000 | 0,586 | 0,722 | 0,000 |
| S2_random | 0,05 | 0,753 | 1,000 | 0,853 | 0,095 |
| S2_random | 0,10 | 0,957 | 0,917 | 0,930 | 0,015 |
| S2_random | 0,15 | 0,948 | 0,835 | 0,884 | 0,015 |
| S2_random | 0,20 | 1,000 | 0,835 | 0,908 | 0,000 |
| S2_random | 0,25 | 1,000 | 0,835 | 0,908 | 0,000 |
| S2_random | 0,30 | 1,000 | 0,793 | 0,879 | 0,000 |
| S2_random | 0,40 | 1,000 | 0,752 | 0,850 | 0,000 |
| S2_random | 0,50 | 1,000 | 0,586 | 0,730 | 0,000 |

Ablation nhóm đặc trưng (τ* chọn lại trên validation cho từng biến thể):

| Kịch bản | Biến thể | Precision | Recall | F1 |
|---|---|---|---|---|
| S1_temporal | configured | 1,000 | 0,710 | 0,820 |
| S1_temporal | uniform | 1,000 | 0,628 | 0,745 |
| S1_temporal | drop_ciphers | 1,000 | 0,669 | 0,774 |
| S1_temporal | drop_extensions | 1,000 | 0,669 | 0,783 |
| S1_temporal | drop_groups | 1,000 | 0,710 | 0,820 |
| S1_temporal | drop_sig_algs | 0,942 | 0,710 | 0,786 |
| S1_temporal | drop_versions | 1,000 | 0,710 | 0,820 |
| S1_temporal | drop_ec_point_formats | 1,000 | 0,710 | 0,820 |
| S2_random | configured | 0,957 | 0,793 | 0,854 |
| S2_random | uniform | 0,938 | 0,793 | 0,842 |
| S2_random | drop_ciphers | 0,938 | 0,752 | 0,804 |
| S2_random | drop_extensions | 0,938 | 0,793 | 0,842 |
| S2_random | drop_groups | 1,000 | 0,752 | 0,850 |
| S2_random | drop_sig_algs | 0,957 | 0,793 | 0,854 |
| S2_random | drop_versions | 0,957 | 0,793 | 0,854 |
| S2_random | drop_ec_point_formats | 0,957 | 0,793 | 0,854 |

## E4 – Phân tích tương đương bài báo

- Spearman(popularity, lành tính) = [-0.201, 0.11434716473015849]; Spearman(visibility, lành tính) = [0.175, 0.17012355417904151].
- SSLBL: 97 JA3, năm thấy cuối {'2018': 9, '2019': 15, '2020': 19, '2021': 54}; khớp 1 ClientHello ({'unknown': 1}).
- CSDL JA4+ khớp chính xác 0.133 phiên lành tính LAB.
- SNI thuộc dịch vụ bị lạm dụng trong bài báo: 4 phiên {'amazonaws.com': 3, 'github.com': 1}.

| Họ | #phiên | JA4 khớp chính xác | Cipher-hash có trong CSDL |
|---|---|---|---|
| chromium | 118 | 30,5% | 100,0% |
| node | 40 | 0,0% | 0,0% |
| openssl-cli | 8 | 0,0% | 0,0% |
| python | 64 | 0,0% | 75,0% |
| schannel | 40 | 0,0% | 100,0% |

| Dataset | pcap | JA3 | Lý do SSLBL | Thấy cuối |
|---|---|---|---|---|
| zeek | tls/certificate-with-sct.pcap | fd80fa9c6120cdeea8520510f3c644ac | Tofsee | 2021-08-11 |

## E5 – Chi phí phân tích

| Tác vụ | Số phần tử | ms |
|---|---|---|
| pairwise_distance | 25 | 2,79 |
| pairwise_distance | 50 | 11,19 |
| pairwise_distance | 75 | 22,90 |
| pairwise_distance | 98 | 38,97 |
| cluster_ja3 | 516 | 0,13 |
| cluster_ja4 | 516 | 0,11 |
| cluster_hier | 516 | 48,21 |

## F – Đánh giá bổ sung cho bản cuối kỳ (`experiments/run_final.py`)

F2. Khử trùng lặp theo ngưỡng tương đồng (cách làm của CD-HIT):

| Dataset | Ngưỡng | Đại diện | Cụm trộn nhãn |
|---|---|---|---|
| ja4 | 1,0 | 14 | 0 |
| lab | 1,0 | 26 | 0 |
| zeek | 1,0 | 62 | 0 |
| tất cả | 1,0 | 98 | 0 |
| ja4 | 0,9 | 9 | 0 |
| lab | 0,9 | 15 | 0 |
| zeek | 0,9 | 45 | 0 |
| tất cả | 0,9 | 63 | 0 |
| ja4 | 0,8 | 8 | 0 |
| lab | 0,8 | 12 | 0 |
| zeek | 0,8 | 38 | 0 |
| tất cả | 0,8 | 49 | 1 |
| ja4 | 0,7 | 7 | 0 |
| lab | 0,7 | 11 | 0 |
| zeek | 0,7 | 28 | 0 |
| tất cả | 0,7 | 36 | 2 |

F3. Ngưỡng τ* của bộ hai tầng chọn trên validation (F1 lớn nhất, điểm giữa khoảng tối ưu) rồi khoá lại khi test:

| Kịch bản | Seed | τ* | F1 validation | F1 test | Số mẫu validation | Số mẫu test |
|---|---|---|---|---|---|---|
| S1_temporal | 0 | 0,4058 | 1,0 | 0,739 | 105 | 150 |
| S1_temporal | 1 | 0,2018 | 0,8 | 1,0 | 105 | 150 |
| S1_temporal | 2 | 0,3512 | 1,0 | 0,739 | 119 | 136 |
| S1_temporal | 3 | 0,2018 | 1,0 | 0,884 | 105 | 150 |
| S1_temporal | 4 | 0,2883 | 1,0 | 0,739 | 119 | 136 |
| S2_random | 0 | 0,1731 | 1,0 | 0,884 | 105 | 150 |
| S2_random | 1 | 0,1508 | 1,0 | 0,884 | 82 | 146 |
| S2_random | 2 | 0,3027 | 1,0 | 0,739 | 90 | 138 |
| S2_random | 3 | 0,0562 | 1,0 | 0,878 | 82 | 138 |
| S2_random | 4 | 0,3426 | 1,0 | 0,884 | 114 | 135 |

F3. So sánh các mô hình trên cùng cách chia train / validation / test; ngưỡng của mô hình học máy cũng chọn trên validation (trung bình 5 seed; TP/FP/FN/TN cộng dồn; cột cuối: số seed McNemar p < 0,05):

| Kịch bản | Mô hình | Accuracy | Precision | Recall | F1 | FPR | AUROC | AUPRC | TP | FP | FN | TN | #seed |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| S1_temporal | ja3_novel | 0,465 | 0,274 | 1,0 | 0,43 | 0,67 | 0,665 | 0,274 | 145 | 387 | 0 | 190 | 5 |
| S1_temporal | ja3_rare | 0,465 | 0,274 | 1,0 | 0,43 | 0,67 | 0,665 | 0,274 | 145 | 387 | 0 | 190 | 5 |
| S1_temporal | ja3n_novel | 0,528 | 0,3 | 1,0 | 0,461 | 0,591 | 0,704 | 0,3 | 145 | 342 | 0 | 235 | 5 |
| S1_temporal | ja4_novel | 0,528 | 0,3 | 1,0 | 0,461 | 0,591 | 0,704 | 0,3 | 145 | 342 | 0 | 235 | 5 |
| S1_temporal | cti_sslbl | 0,799 |  | 0,0 | 0,0 | 0,0 | 0,5 | 0,201 | 0 | 0 | 145 | 577 | 5 |
| S1_temporal | iforest | 0,702 | 0,34 | 0,524 | 0,357 | 0,256 | 0,702 | 0,405 | 76 | 145 | 69 | 432 | 5 |
| S1_temporal | ocsvm | 0,936 | 0,97 | 0,71 | 0,814 | 0,007 | 0,834 | 0,857 | 103 | 4 | 42 | 573 | 2 |
| S1_temporal | lof | 0,817 | 0,695 | 0,669 | 0,629 | 0,144 | 0,849 | 0,738 | 97 | 86 | 48 | 491 | 2 |
| S1_temporal | knn | 0,958 | 1,0 | 0,793 | 0,885 | 0,0 | 0,929 | 0,898 | 115 | 0 | 30 | 577 | 4 |
| S1_temporal | pca | 0,942 | 1,0 | 0,71 | 0,826 | 0,0 | 0,929 | 0,898 | 103 | 0 | 42 | 577 | 2 |
| S1_temporal | sim_twotier | 0,941 | 1,0 | 0,71 | 0,82 | 0,0 | 0,929 | 0,898 | 103 | 0 | 42 | 577 | - |
| S1_temporal | sim_fixed | 0,966 | 1,0 | 0,834 | 0,908 | 0,0 | 0,929 | 0,898 | 121 | 0 | 24 | 577 | - |
| S2_random | ja3_novel | 0,557 | 0,321 | 1,0 | 0,485 | 0,558 | 0,721 | 0,321 | 145 | 314 | 0 | 248 | 5 |
| S2_random | ja3_rare | 0,557 | 0,321 | 1,0 | 0,485 | 0,558 | 0,721 | 0,321 | 145 | 314 | 0 | 248 | 5 |
| S2_random | ja3n_novel | 0,765 | 0,499 | 1,0 | 0,656 | 0,295 | 0,852 | 0,499 | 145 | 167 | 0 | 395 | 3 |
| S2_random | ja4_novel | 0,854 | 0,649 | 1,0 | 0,768 | 0,183 | 0,909 | 0,649 | 145 | 104 | 0 | 458 | 3 |
| S2_random | cti_sslbl | 0,795 |  | 0,0 | 0,0 | 0,0 | 0,5 | 0,205 | 0 | 0 | 145 | 562 | 5 |
| S2_random | iforest | 0,639 | 0,277 | 0,469 | 0,297 | 0,315 | 0,623 | 0,308 | 68 | 178 | 77 | 384 | 5 |
| S2_random | ocsvm | 0,958 | 1,0 | 0,793 | 0,885 | 0,0 | 0,834 | 0,868 | 115 | 0 | 30 | 562 | 1 |
| S2_random | lof | 0,872 | 0,687 | 0,703 | 0,681 | 0,086 | 0,908 | 0,716 | 102 | 48 | 43 | 514 | 4 |
| S2_random | knn | 0,943 | 0,929 | 0,834 | 0,864 | 0,029 | 0,988 | 0,971 | 121 | 16 | 24 | 546 | 2 |
| S2_random | pca | 0,943 | 0,929 | 0,834 | 0,864 | 0,029 | 0,991 | 0,976 | 121 | 16 | 24 | 546 | 2 |
| S2_random | sim_twotier | 0,946 | 0,957 | 0,793 | 0,854 | 0,015 | 0,994 | 0,982 | 115 | 8 | 30 | 554 | - |
| S2_random | sim_fixed | 0,966 | 1,0 | 0,834 | 0,908 | 0,0 | 0,994 | 0,982 | 121 | 0 | 24 | 562 | - |

F3. Bootstrap ghép cặp 2000 vòng, chênh lệch (hai tầng trừ mô hình đối chứng) của giá trị trung bình 5 seed:

| Kịch bản | So với | Chỉ số | Chênh lệch | KTC 95% | KTC không chứa 0 |
|---|---|---|---|---|---|
| S1_temporal | ja3_novel | f1 | 0,3904 | [0,3315; 0,4362] | True |
| S1_temporal | ja3_novel | accuracy | 0,4756 | [0,442; 0,5075] | True |
| S1_temporal | ja3_novel | auroc | 0,2633 | [0,2323; 0,291] | True |
| S1_temporal | ja3_novel | auprc | 0,6239 | [0,5863; 0,6579] | True |
| S1_temporal | ja3_rare | f1 | 0,3904 | [0,3315; 0,4362] | True |
| S1_temporal | ja3_rare | accuracy | 0,4756 | [0,442; 0,5075] | True |
| S1_temporal | ja3_rare | auroc | 0,2633 | [0,2323; 0,291] | True |
| S1_temporal | ja3_rare | auprc | 0,6239 | [0,5863; 0,6579] | True |
| S1_temporal | ja3n_novel | f1 | 0,3595 | [0,2988; 0,4072] | True |
| S1_temporal | ja3n_novel | accuracy | 0,4132 | [0,3787; 0,4482] | True |
| S1_temporal | ja3n_novel | auroc | 0,2242 | [0,1921; 0,2539] | True |
| S1_temporal | ja3n_novel | auprc | 0,5982 | [0,5584; 0,6329] | True |
| S1_temporal | ja4_novel | f1 | 0,3595 | [0,2988; 0,4072] | True |
| S1_temporal | ja4_novel | accuracy | 0,4132 | [0,3787; 0,4482] | True |
| S1_temporal | ja4_novel | auroc | 0,2242 | [0,1921; 0,2539] | True |
| S1_temporal | ja4_novel | auprc | 0,5982 | [0,5584; 0,6329] | True |
| S1_temporal | cti_sslbl | f1 | 0,8204 | [0,763; 0,8661] | True |
| S1_temporal | cti_sslbl | accuracy | 0,142 | [0,128; 0,1551] | True |
| S1_temporal | cti_sslbl | auroc | 0,4286 | [0,4008; 0,4532] | True |
| S1_temporal | cti_sslbl | auprc | 0,6969 | [0,6602; 0,7307] | True |
| S1_temporal | iforest | f1 | 0,4631 | [0,4063; 0,5149] | True |
| S1_temporal | iforest | accuracy | 0,2389 | [0,209; 0,2693] | True |
| S1_temporal | iforest | auroc | 0,2261 | [0,1846; 0,268] | True |
| S1_temporal | iforest | auprc | 0,4936 | [0,4375; 0,5364] | True |
| S1_temporal | ocsvm | f1 | 0,0066 | [-0,0545; 0,0681] | False |
| S1_temporal | ocsvm | accuracy | 0,0045 | [-0,0122; 0,0212] | False |
| S1_temporal | ocsvm | auroc | 0,0943 | [0,0633; 0,1291] | True |
| S1_temporal | ocsvm | auprc | 0,0408 | [0,0271; 0,0564] | True |
| S1_temporal | lof | f1 | 0,1912 | [0,1138; 0,2627] | True |
| S1_temporal | lof | accuracy | 0,1238 | [0,0981; 0,1499] | True |
| S1_temporal | lof | auroc | 0,0798 | [0,0548; 0,1067] | True |
| S1_temporal | lof | auprc | 0,1607 | [0,1152; 0,2025] | True |
| S1_temporal | knn | f1 | -0,0642 | [-0,1115; -0,0247] | True |
| S1_temporal | knn | accuracy | -0,0176 | [-0,0302; -0,0064] | True |
| S1_temporal | knn | auroc | 0,0 | [0,0; 0,0] | False |
| S1_temporal | knn | auprc | 0,0 | [-0,0; 0,0] | False |
| S1_temporal | pca | f1 | -0,006 | [-0,0662; 0,0547] | False |
| S1_temporal | pca | accuracy | -0,0008 | [-0,0165; 0,0148] | False |
| S1_temporal | pca | auroc | 0,0 | [0,0; 0,0] | False |
| S1_temporal | pca | auprc | 0,0 | [-0,0; 0,0] | False |
| S1_temporal | sim_fixed | f1 | -0,0873 | [-0,1315; -0,0534] | True |
| S1_temporal | sim_fixed | accuracy | -0,0256 | [-0,037; -0,0158] | True |
| S1_temporal | sim_fixed | auroc | 0,0 | [0,0; 0,0] | False |
| S1_temporal | sim_fixed | auprc | 0,0 | [0,0; 0,0] | False |
| S2_random | ja3_novel | f1 | 0,3698 | [0,3172; 0,414] | True |
| S2_random | ja3_novel | accuracy | 0,3891 | [0,3529; 0,4219] | True |
| S2_random | ja3_novel | auroc | 0,2729 | [0,2517; 0,2927] | True |
| S2_random | ja3_novel | auprc | 0,6612 | [0,6397; 0,6791] | True |
| S2_random | ja3_rare | f1 | 0,3698 | [0,3172; 0,414] | True |
| S2_random | ja3_rare | accuracy | 0,3891 | [0,3529; 0,4219] | True |
| S2_random | ja3_rare | auroc | 0,2729 | [0,2517; 0,2927] | True |
| S2_random | ja3_rare | auprc | 0,6612 | [0,6397; 0,6791] | True |
| S2_random | ja3n_novel | f1 | 0,1988 | [0,1433; 0,2459] | True |
| S2_random | ja3n_novel | accuracy | 0,1809 | [0,1509; 0,2117] | True |
| S2_random | ja3n_novel | auroc | 0,1418 | [0,1241; 0,1591] | True |
| S2_random | ja3n_novel | auprc | 0,4834 | [0,4436; 0,5138] | True |
| S2_random | ja4_novel | f1 | 0,0863 | [0,0316; 0,1324] | True |
| S2_random | ja4_novel | accuracy | 0,0915 | [0,0647; 0,1173] | True |
| S2_random | ja4_novel | auroc | 0,0856 | [0,0702; 0,1] | True |
| S2_random | ja4_novel | auprc | 0,3332 | [0,2899; 0,3676] | True |
| S2_random | cti_sslbl | f1 | 0,8544 | [0,8053; 0,8948] | True |
| S2_random | cti_sslbl | accuracy | 0,1513 | [0,1368; 0,1655] | True |
| S2_random | cti_sslbl | auroc | 0,4941 | [0,4894; 0,4975] | True |
| S2_random | cti_sslbl | auprc | 0,7767 | [0,7644; 0,7867] | True |
| S2_random | iforest | f1 | 0,5569 | [0,5011; 0,6076] | True |
| S2_random | iforest | accuracy | 0,3066 | [0,2742; 0,3382] | True |
| S2_random | iforest | auroc | 0,3712 | [0,3309; 0,4104] | True |
| S2_random | iforest | auprc | 0,6737 | [0,6288; 0,7014] | True |
| S2_random | ocsvm | f1 | -0,0303 | [-0,0643; 0,0038] | False |
| S2_random | ocsvm | accuracy | -0,0116 | [-0,0232; 0,0] | False |
| S2_random | ocsvm | auroc | 0,1597 | [0,1013; 0,2164] | True |
| S2_random | ocsvm | auprc | 0,1138 | [0,0727; 0,1573] | True |
| S2_random | lof | f1 | 0,1734 | [0,1164; 0,2273] | True |
| S2_random | lof | accuracy | 0,074 | [0,0507; 0,0962] | True |
| S2_random | lof | auroc | 0,0858 | [0,0646; 0,1072] | True |
| S2_random | lof | auprc | 0,266 | [0,2115; 0,3047] | True |
| S2_random | knn | f1 | -0,0101 | [-0,0391; 0,0131] | False |
| S2_random | knn | accuracy | 0,0029 | [-0,0072; 0,013] | False |
| S2_random | knn | auroc | 0,0059 | [0,0025; 0,0103] | True |
| S2_random | knn | auprc | 0,0115 | [0,005; 0,0199] | True |
| S2_random | pca | f1 | -0,0101 | [-0,0391; 0,0131] | False |
| S2_random | pca | accuracy | 0,0029 | [-0,0072; 0,013] | False |
| S2_random | pca | auroc | 0,0031 | [0,0008; 0,0068] | True |
| S2_random | pca | auprc | 0,0058 | [0,0014; 0,0124] | True |
| S2_random | sim_fixed | f1 | -0,0533 | [-0,083; -0,028] | True |
| S2_random | sim_fixed | accuracy | -0,0203 | [-0,0304; -0,0116] | True |
| S2_random | sim_fixed | auroc | 0,0 | [0,0; 0,0] | False |
| S2_random | sim_fixed | auprc | 0,0 | [0,0; 0,0] | False |

F3. Đánh giá nghiêm ngặt (chỉ client mới, mỗi profile một lần):

| Kịch bản | Mô hình | F1 | AUROC | Số mẫu TB |
|---|---|---|---|---|
| S1_temporal | ja3_novel | 0,709 | 0,61 | 14,4 |
| S1_temporal | ja3_rare | 0,709 | 0,61 | 14,4 |
| S1_temporal | ja3n_novel | 0,709 | 0,61 | 14,4 |
| S1_temporal | ja4_novel | 0,709 | 0,61 | 14,4 |
| S1_temporal | cti_sslbl | 0,0 | 0,5 | 14,4 |
| S1_temporal | iforest | 0,527 | 0,658 | 14,4 |
| S1_temporal | ocsvm | 0,874 | 0,878 | 14,4 |
| S1_temporal | lof | 0,776 | 0,853 | 14,4 |
| S1_temporal | knn | 0,923 | 0,935 | 14,4 |
| S1_temporal | pca | 0,887 | 0,935 | 14,4 |
| S1_temporal | sim_twotier | 0,885 | 0,935 | 14,4 |
| S1_temporal | sim_fixed | 0,938 | 0,935 | 14,4 |
| S2_random | ja3_novel | 0,757 | 0,679 | 14,0 |
| S2_random | ja3_rare | 0,757 | 0,679 | 14,0 |
| S2_random | ja3n_novel | 0,793 | 0,738 | 14,0 |
| S2_random | ja4_novel | 0,85 | 0,825 | 14,0 |
| S2_random | cti_sslbl | 0,0 | 0,5 | 14,0 |
| S2_random | iforest | 0,515 | 0,55 | 14,0 |
| S2_random | ocsvm | 0,923 | 0,886 | 14,0 |
| S2_random | lof | 0,817 | 0,915 | 14,0 |
| S2_random | knn | 0,913 | 0,985 | 14,0 |
| S2_random | pca | 0,913 | 0,989 | 14,0 |
| S2_random | sim_twotier | 0,907 | 0,993 | 14,0 |
| S2_random | sim_fixed | 0,938 | 0,993 | 14,0 |

F4. Giá trị Shapley trung bình theo trạng thái:

| Kịch bản | Trạng thái | cipher | extension | group | sig_algs | versions | ec_point |
|---|---|---|---|---|---|---|---|
| S1_temporal | CHANGED | 0,0226 | 0,056 | 0,0078 | 0,03 | 0,0036 | 0,0 |
| S1_temporal | NOVEL | 0,2365 | 0,1775 | 0,069 | 0,0926 | 0,0352 | 0,0017 |
| S2_random | CHANGED | 0,0057 | 0,0276 | 0,007 | 0,0026 | 0,0032 | 0,0 |
| S2_random | NOVEL | 0,2452 | 0,1978 | 0,0826 | 0,1022 | 0,0357 | 0,0098 |

F5. Đường cong học ở S2 (tỉ lệ job lành tính dùng để huấn luyện):

| Tỉ lệ | Mô hình | F1 | Độ lệch chuẩn F1 | FPR | AUROC |
|---|---|---|---|---|---|
| 0,2 | ja4_novel | 0,437 | 0,088 | 0,557 | 0,721 |
| 0,2 | iforest | 0,205 | 0,299 | 0,122 | 0,54 |
| 0,2 | ocsvm | 0,804 | 0,135 | 0,041 | 0,828 |
| 0,2 | lof | 0,651 | 0,096 | 0,023 | 0,825 |
| 0,2 | knn | 0,817 | 0,172 | 0,062 | 0,901 |
| 0,2 | pca | 0,842 | 0,124 | 0,036 | 0,916 |
| 0,2 | sim_twotier | 0,879 | 0,093 | 0,0 | 0,944 |
| 0,4 | ja4_novel | 0,62 | 0,134 | 0,306 | 0,847 |
| 0,4 | iforest | 0,212 | 0,207 | 0,293 | 0,552 |
| 0,4 | ocsvm | 0,75 | 0,299 | 0,0 | 0,827 |
| 0,4 | lof | 0,535 | 0,22 | 0,108 | 0,857 |
| 0,4 | knn | 0,779 | 0,304 | 0,0 | 0,967 |
| 0,4 | pca | 0,779 | 0,304 | 0,0 | 0,972 |
| 0,4 | sim_twotier | 0,908 | 0,052 | 0,0 | 0,989 |
| 0,6 | ja4_novel | 0,768 | 0,171 | 0,183 | 0,909 |
| 0,6 | iforest | 0,297 | 0,176 | 0,315 | 0,623 |
| 0,6 | ocsvm | 0,885 | 0,0 | 0,0 | 0,834 |
| 0,6 | lof | 0,681 | 0,202 | 0,086 | 0,908 |
| 0,6 | knn | 0,864 | 0,045 | 0,029 | 0,988 |
| 0,6 | pca | 0,864 | 0,045 | 0,029 | 0,991 |
| 0,6 | sim_twotier | 0,854 | 0,064 | 0,015 | 0,994 |
| 0,8 | ja4_novel | 0,901 | 0,063 | 0,073 | 0,964 |
| 0,8 | iforest | 0,418 | 0,255 | 0,271 | 0,768 |
| 0,8 | ocsvm | 0,954 | 0,063 | 0,0 | 0,917 |
| 0,8 | lof | 0,795 | 0,145 | 0,101 | 0,941 |
| 0,8 | knn | 0,905 | 0,053 | 0,035 | 1,0 |
| 0,8 | pca | 0,905 | 0,053 | 0,035 | 1,0 |
| 0,8 | sim_twotier | 0,905 | 0,053 | 0,035 | 1,0 |

F5. FPR trên phiên mới của client đã học và trên phiên bản chưa từng học:

| Kịch bản | Mô hình | FPR client đã học | FPR client mới |
|---|---|---|---|
| S1_temporal | ja4_novel | 0,0 | 0,809 |
| S1_temporal | iforest | 0,316 | 0,233 |
| S1_temporal | ocsvm | 0,0 | 0,009 |
| S1_temporal | lof | 0,0 | 0,194 |
| S1_temporal | knn | 0,0 | 0,0 |
| S1_temporal | pca | 0,0 | 0,0 |
| S1_temporal | sim_twotier | 0,0 | 0,0 |
| S2_random | ja4_novel | 0,0 | 0,276 |
| S2_random | iforest | 0,245 | 0,352 |
| S2_random | ocsvm | 0,0 | 0,0 |
| S2_random | lof | 0,082 | 0,089 |
| S2_random | knn | 0,0 | 0,053 |
| S2_random | pca | 0,0 | 0,053 |
| S2_random | sim_twotier | 0,0 | 0,027 |

F5. Ngưỡng của mô hình học máy: phân vị điểm huấn luyện so với chọn trên validation:

| Kịch bản | Mô hình | Phân vị | F1 | FPR |
|---|---|---|---|---|
| S1_temporal | iforest | 0,9 | 0,181 | 0,034 |
| S1_temporal | iforest | 0,95 | 0,195 | 0,017 |
| S1_temporal | iforest | 0,99 | 0,206 | 0,0 |
| S1_temporal | iforest | validation | 0,357 | 0,256 |
| S1_temporal | ocsvm | 0,9 | 0,393 | 0,604 |
| S1_temporal | ocsvm | 0,95 | 0,394 | 0,602 |
| S1_temporal | ocsvm | 0,99 | 0,398 | 0,591 |
| S1_temporal | ocsvm | validation | 0,814 | 0,007 |
| S1_temporal | lof | 0,9 | 0,417 | 0,706 |
| S1_temporal | lof | 0,95 | 0,417 | 0,706 |
| S1_temporal | lof | 0,99 | 0,461 | 0,591 |
| S1_temporal | lof | validation | 0,629 | 0,144 |
| S1_temporal | knn | 0,9 | 0,461 | 0,591 |
| S1_temporal | knn | 0,95 | 0,528 | 0,463 |
| S1_temporal | knn | 0,99 | 0,528 | 0,463 |
| S1_temporal | knn | validation | 0,885 | 0,0 |
| S1_temporal | pca | 0,9 | 0,451 | 0,614 |
| S1_temporal | pca | 0,95 | 0,457 | 0,6 |
| S1_temporal | pca | 0,99 | 0,461 | 0,591 |
| S1_temporal | pca | validation | 0,826 | 0,0 |
| S2_random | iforest | 0,9 | 0,118 | 0,149 |
| S2_random | iforest | 0,95 | 0,079 | 0,101 |
| S2_random | iforest | 0,99 | 0,069 | 0,02 |
| S2_random | iforest | validation | 0,297 | 0,315 |
| S2_random | ocsvm | 0,9 | 0,593 | 0,284 |
| S2_random | ocsvm | 0,95 | 0,62 | 0,244 |
| S2_random | ocsvm | 0,99 | 0,673 | 0,188 |
| S2_random | ocsvm | validation | 0,885 | 0,0 |
| S2_random | lof | 0,9 | 0,587 | 0,106 |
| S2_random | lof | 0,95 | 0,373 | 0,058 |
| S2_random | lof | 0,99 | 0,247 | 0,0 |
| S2_random | lof | validation | 0,681 | 0,086 |
| S2_random | knn | 0,9 | 0,772 | 0,181 |
| S2_random | knn | 0,95 | 0,819 | 0,123 |
| S2_random | knn | 0,99 | 0,846 | 0,101 |
| S2_random | knn | validation | 0,864 | 0,029 |
| S2_random | pca | 0,9 | 0,65 | 0,291 |
| S2_random | pca | 0,95 | 0,791 | 0,138 |
| S2_random | pca | 0,99 | 0,804 | 0,128 |
| S2_random | pca | validation | 0,864 | 0,029 |

## G – Kiểm tra trên tập dữ liệu ngoài (`experiments/run_external.py`)

Không tham số nào được chỉnh theo nhãn tấn công của tập ngoài. Chế độ A: mô hình và ngưỡng học trên dữ liệu đề tài (hồ sơ nền LAB hoặc LAB + trace công khai), trung bình 5 seed. Chế độ B: hồ sơ nền học trên 60% nhóm lành tính của tập ngoài.

| Tập | ClientHello | Lành tính | Bất thường | Profile lành tính | Profile bất thường | Nhóm lành tính |
|---|---|---|---|---|---|---|
| ctu13 | 2561 | 0 | 2561 | 0 | 6 | 0 |
| dohbrw2020 | 247695 | 243986 | 3709 | 24 | 2 | 4 |
| cicids2017 | 66305 | 66300 | 5 | 38 | 1 | 13 |

ctu13, chế độ A:

| Hồ sơ nền | Kịch bản | Mô hình | Recall | FPR | AUROC | AUPRC |
|---|---|---|---|---|---|---|
| lab | S1_temporal | ja3_novel | 1,0 | 0,67 | 0,665 | 0,971 |
| lab | S1_temporal | ja4_novel | 1,0 | 0,591 | 0,704 | 0,974 |
| lab | S1_temporal | cti_sslbl | 0,0 | 0,0 | 0,5 | 0,957 |
| lab | S1_temporal | iforest | 0,799 | 0,256 | 0,698 | 0,975 |
| lab | S1_temporal | ocsvm | 1,0 | 0,007 | 1,0 | 1,0 |
| lab | S1_temporal | lof | 1,0 | 0,144 | 0,973 | 0,999 |
| lab | S1_temporal | knn | 1,0 | 0,0 | 1,0 | 1,0 |
| lab | S1_temporal | pca | 1,0 | 0,0 | 1,0 | 1,0 |
| lab | S1_temporal | sim_twotier | 1,0 | 0,0 | 1,0 | 1,0 |
| lab | S2_random | ja3_novel | 1,0 | 0,558 | 0,721 | 0,976 |
| lab | S2_random | ja4_novel | 1,0 | 0,183 | 0,909 | 0,992 |
| lab | S2_random | cti_sslbl | 0,0 | 0,0 | 0,5 | 0,958 |
| lab | S2_random | iforest | 0,794 | 0,315 | 0,6 | 0,972 |
| lab | S2_random | ocsvm | 1,0 | 0,0 | 1,0 | 1,0 |
| lab | S2_random | lof | 0,999 | 0,086 | 0,915 | 0,995 |
| lab | S2_random | knn | 1,0 | 0,029 | 1,0 | 1,0 |
| lab | S2_random | pca | 1,0 | 0,029 | 1,0 | 1,0 |
| lab | S2_random | sim_twotier | 1,0 | 0,015 | 1,0 | 1,0 |
| lab+public | S1_temporal | ja3_novel | 1,0 | 0,67 | 0,665 | 0,971 |
| lab+public | S1_temporal | ja4_novel | 1,0 | 0,482 | 0,759 | 0,979 |
| lab+public | S1_temporal | cti_sslbl | 0,0 | 0,0 | 0,5 | 0,957 |
| lab+public | S1_temporal | iforest | 0,999 | 0,068 | 0,999 | 1,0 |
| lab+public | S1_temporal | ocsvm | 0,099 | 0,114 | 0,591 | 0,982 |
| lab+public | S1_temporal | lof | 0,579 | 0,427 | 0,525 | 0,958 |
| lab+public | S1_temporal | knn | 0,994 | 0,0 | 1,0 | 1,0 |
| lab+public | S1_temporal | pca | 0,638 | 0,152 | 0,937 | 0,997 |
| lab+public | S1_temporal | sim_twotier | 0,1 | 0,026 | 0,789 | 0,991 |
| lab+public | S2_random | ja3_novel | 1,0 | 0,558 | 0,721 | 0,976 |
| lab+public | S2_random | ja4_novel | 1,0 | 0,137 | 0,931 | 0,994 |
| lab+public | S2_random | cti_sslbl | 0,0 | 0,0 | 0,5 | 0,958 |
| lab+public | S2_random | iforest | 0,996 | 0,07 | 0,998 | 1,0 |
| lab+public | S2_random | ocsvm | 0,278 | 0,03 | 0,806 | 0,992 |
| lab+public | S2_random | lof | 0,775 | 0,137 | 0,854 | 0,986 |
| lab+public | S2_random | knn | 0,998 | 0,029 | 1,0 | 1,0 |
| lab+public | S2_random | pca | 0,819 | 0,029 | 1,0 | 1,0 |
| lab+public | S2_random | sim_twotier | 0,1 | 0,015 | 0,885 | 0,995 |

dohbrw2020, chế độ A:

| Hồ sơ nền | Kịch bản | Mô hình | Recall | FPR | AUROC | AUPRC |
|---|---|---|---|---|---|---|
| lab | S1_temporal | ja3_novel | 1,0 | 1,0 | 0,5 | 0,015 |
| lab | S1_temporal | ja4_novel | 1,0 | 1,0 | 0,5 | 0,015 |
| lab | S1_temporal | cti_sslbl | 0,0 | 0,0 | 0,5 | 0,015 |
| lab | S1_temporal | iforest | 0,0 | 0,744 | 0,022 | 0,015 |
| lab | S1_temporal | ocsvm | 0,0 | 0,002 | 0,921 | 0,215 |
| lab | S1_temporal | lof | 0,4 | 0,316 | 0,422 | 0,021 |
| lab | S1_temporal | knn | 0,0 | 0,002 | 0,422 | 0,021 |
| lab | S1_temporal | pca | 0,0 | 0,002 | 0,756 | 0,049 |
| lab | S1_temporal | sim_twotier | 0,558 | 0,396 | 0,422 | 0,021 |
| lab | S2_random | ja3_novel | 1,0 | 1,0 | 0,5 | 0,015 |
| lab | S2_random | ja4_novel | 1,0 | 1,0 | 0,5 | 0,015 |
| lab | S2_random | cti_sslbl | 0,0 | 0,0 | 0,5 | 0,015 |
| lab | S2_random | iforest | 0,2 | 0,477 | 0,255 | 0,021 |
| lab | S2_random | ocsvm | 0,317 | 0,045 | 0,952 | 0,598 |
| lab | S2_random | lof | 0,6 | 0,516 | 0,422 | 0,021 |
| lab | S2_random | knn | 0,558 | 0,523 | 0,422 | 0,021 |
| lab | S2_random | pca | 0,2 | 0,287 | 0,73 | 0,047 |
| lab | S2_random | sim_twotier | 0,758 | 0,657 | 0,422 | 0,021 |
| lab+public | S1_temporal | ja3_novel | 1,0 | 0,637 | 0,682 | 0,023 |
| lab+public | S1_temporal | ja4_novel | 1,0 | 0,637 | 0,682 | 0,023 |
| lab+public | S1_temporal | cti_sslbl | 0,0 | 0,0 | 0,5 | 0,015 |
| lab+public | S1_temporal | iforest | 0,0 | 0,0 | 0,475 | 0,026 |
| lab+public | S1_temporal | ocsvm | 0,0 | 0,0 | 0,918 | 0,202 |
| lab+public | S1_temporal | lof | 1,0 | 0,46 | 0,608 | 0,031 |
| lab+public | S1_temporal | knn | 0,0 | 0,0 | 1,0 | 0,962 |
| lab+public | S1_temporal | pca | 0,8 | 0,208 | 1,0 | 0,982 |
| lab+public | S1_temporal | sim_twotier | 0,917 | 0,116 | 1,0 | 1,0 |
| lab+public | S2_random | ja3_novel | 1,0 | 0,637 | 0,682 | 0,023 |
| lab+public | S2_random | ja4_novel | 1,0 | 0,637 | 0,682 | 0,023 |
| lab+public | S2_random | cti_sslbl | 0,0 | 0,0 | 0,5 | 0,015 |
| lab+public | S2_random | iforest | 0,0 | 0,0 | 0,422 | 0,021 |
| lab+public | S2_random | ocsvm | 0,0 | 0,0 | 0,862 | 0,154 |
| lab+public | S2_random | lof | 1,0 | 0,472 | 0,609 | 0,031 |
| lab+public | S2_random | knn | 0,6 | 0,202 | 1,0 | 0,962 |
| lab+public | S2_random | pca | 0,958 | 0,208 | 1,0 | 0,982 |
| lab+public | S2_random | sim_twotier | 1,0 | 0,185 | 1,0 | 1,0 |

dohbrw2020, chế độ B:

| Mô hình | Recall | FPR | AUROC | AUPRC |
|---|---|---|---|---|
| ja3_novel | 1,0 | 0,385 | 0,807 | 0,373 |
| ja4_novel | 1,0 | 0,385 | 0,807 | 0,373 |
| cti_sslbl | 0,0 | 0,0 | 0,5 | 0,02 |
| iforest | 0,675 | 0,067 | 0,939 | 0,398 |
| ocsvm | 1,0 | 0,403 | 0,853 | 0,782 |
| lof | 1,0 | 0,385 | 0,854 | 0,797 |
| knn | 1,0 | 0,385 | 0,853 | 0,797 |
| pca | 1,0 | 0,408 | 0,853 | 0,79 |
| sim_twotier | 0,6 | 0,265 | 0,923 | 0,747 |

cicids2017, chế độ A:

| Hồ sơ nền | Kịch bản | Mô hình | Recall | FPR | AUROC | AUPRC |
|---|---|---|---|---|---|---|
| lab | S1_temporal | ja3_novel | 1,0 | 1,0 | 0,5 | 0,0 |
| lab | S1_temporal | ja4_novel | 1,0 | 1,0 | 0,5 | 0,0 |
| lab | S1_temporal | cti_sslbl | 0,0 | 0,0 | 0,5 | 0,0 |
| lab | S1_temporal | iforest | 0,6 | 0,556 | 0,714 | 0,0 |
| lab | S1_temporal | ocsvm | 1,0 | 0,316 | 1,0 | 0,714 |
| lab | S1_temporal | lof | 1,0 | 0,592 | 0,985 | 0,005 |
| lab | S1_temporal | knn | 1,0 | 0,312 | 1,0 | 1,0 |
| lab | S1_temporal | pca | 1,0 | 0,315 | 1,0 | 1,0 |
| lab | S1_temporal | sim_twotier | 1,0 | 0,862 | 0,923 | 0,001 |
| lab | S2_random | ja3_novel | 1,0 | 1,0 | 0,5 | 0,0 |
| lab | S2_random | ja4_novel | 1,0 | 1,0 | 0,5 | 0,0 |
| lab | S2_random | cti_sslbl | 0,0 | 0,0 | 0,5 | 0,0 |
| lab | S2_random | iforest | 0,8 | 0,543 | 0,924 | 0,013 |
| lab | S2_random | ocsvm | 1,0 | 0,639 | 1,0 | 0,714 |
| lab | S2_random | lof | 1,0 | 0,741 | 1,0 | 0,829 |
| lab | S2_random | knn | 1,0 | 0,894 | 1,0 | 1,0 |
| lab | S2_random | pca | 1,0 | 0,777 | 1,0 | 1,0 |
| lab | S2_random | sim_twotier | 1,0 | 0,999 | 0,923 | 0,001 |
| lab+public | S1_temporal | ja3_novel | 1,0 | 1,0 | 0,5 | 0,0 |
| lab+public | S1_temporal | ja4_novel | 1,0 | 1,0 | 0,5 | 0,0 |
| lab+public | S1_temporal | cti_sslbl | 0,0 | 0,0 | 0,5 | 0,0 |
| lab+public | S1_temporal | iforest | 1,0 | 0,264 | 1,0 | 1,0 |
| lab+public | S1_temporal | ocsvm | 1,0 | 0,077 | 0,999 | 0,114 |
| lab+public | S1_temporal | lof | 0,0 | 0,164 | 0,0 | 0,0 |
| lab+public | S1_temporal | knn | 1,0 | 0,118 | 0,983 | 0,004 |
| lab+public | S1_temporal | pca | 1,0 | 0,421 | 0,983 | 0,004 |
| lab+public | S1_temporal | sim_twotier | 0,2 | 0,338 | 0,68 | 0,0 |
| lab+public | S2_random | ja3_novel | 1,0 | 1,0 | 0,5 | 0,0 |
| lab+public | S2_random | ja4_novel | 1,0 | 1,0 | 0,5 | 0,0 |
| lab+public | S2_random | cti_sslbl | 0,0 | 0,0 | 0,5 | 0,0 |
| lab+public | S2_random | iforest | 1,0 | 0,17 | 1,0 | 1,0 |
| lab+public | S2_random | ocsvm | 1,0 | 0,038 | 0,999 | 0,114 |
| lab+public | S2_random | lof | 0,0 | 0,238 | 0,242 | 0,0 |
| lab+public | S2_random | knn | 1,0 | 0,454 | 0,983 | 0,004 |
| lab+public | S2_random | pca | 1,0 | 0,433 | 0,994 | 0,019 |
| lab+public | S2_random | sim_twotier | 0,2 | 0,453 | 0,68 | 0,0 |

cicids2017, chế độ B:

| Mô hình | Recall | FPR | AUROC | AUPRC |
|---|---|---|---|---|
| ja3_novel | 1,0 | 0,158 | 0,921 | 0,008 |
| ja4_novel | 1,0 | 0,157 | 0,922 | 0,015 |
| cti_sslbl | 0,0 | 0,0 | 0,5 | 0,0 |
| iforest | 1,0 | 0,087 | 0,998 | 0,245 |
| ocsvm | 1,0 | 0,173 | 1,0 | 1,0 |
| lof | 1,0 | 0,159 | 1,0 | 0,886 |
| knn | 1,0 | 0,158 | 1,0 | 1,0 |
| pca | 1,0 | 0,147 | 1,0 | 1,0 |
| sim_twotier | 1,0 | 0,067 | 0,935 | 0,201 |

## Đối chiếu tiêu chí thành công

Xem mục 4.11 trong báo cáo cuối kỳ (nộp riêng, không nằm trong thư mục project).
