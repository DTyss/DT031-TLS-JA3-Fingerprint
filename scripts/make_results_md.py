"""Sinh docs/06_ket_qua_thuc_nghiem.md từ experiments/results/so_lieu_tong_hop.json và experiments/results/F_final (số liệu luôn khớp kết quả chạy)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
D = json.loads((ROOT / "experiments/results/so_lieu_tong_hop.json").read_text(encoding="utf-8"))


def table(headers, rows):
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out += ["| " + " | ".join(str(c).replace("|", "\\|") for c in r) + " |" for r in rows]
    return "\n".join(out) + "\n"


def final_section() -> list[str]:
    """Phần đánh giá bổ sung cho bản cuối kỳ (experiments/run_final.py)."""
    import csv
    F = ROOT / "experiments/results/F_final"
    rd = lambda n: list(csv.DictReader(open(F / n, encoding="utf-8")))
    c = lambda x: x.replace(".", ",")
    bs = rd("baselines_summary.csv")
    rows = [[r["scenario"], r["model"], c(r["accuracy"]), c(r["precision"]), c(r["recall"]), c(r["f1"]), c(r["fpr"]),
             c(r["auroc"]), c(r["auprc"]), r["tp"], r["fp"], r["fn"], r["tn"], str(int(float(r["mcnemar_seed_p_lt_0_05"]))) if r["mcnemar_seed_p_lt_0_05"] else "-"] for r in bs]
    st = [[r["scenario"], r["model"], c(r["f1"]), c(r["auroc"]), c(r["n_test"])] for r in rd("baselines_strict_summary.csv")]
    dd = [[r["dataset"], c(r["nguong"]), r["dai_dien"], str(int(float(r["cum_tron_nhan"] or 0)))] for r in rd("dedup_thresholds.csv")]
    lc = [[c(r["train_fraction"]), r["model"], c(r["f1"]), c(r["f1_std"]), c(r["fpr"]), c(r["auroc"])] for r in rd("robust_learning_curve.csv")]
    gp = [[r["scenario"], r["model"], c(r["fpr_client_da_hoc"]), c(r["fpr_client_moi"])] for r in rd("robust_gap.csv")]
    qs = [[r["scenario"], r["model"], c(r["quantile"]), c(r["f1"]), c(r["fpr"])] for r in rd("robust_quantile.csv")]
    ts = [[r["scenario"], r["seed"], c(r["tau_star"][:6]), c(r["val_f1"][:5]), c(r["test_f1"][:5]), r["n_val"], r["n_test"]]
          for r in rd("tau_star.csv")]
    bp = [[r["scenario"], r["vs"], r["metric"], c(r["diff"]), f"[{c(r['lo'])}; {c(r['hi'])}]", r["ci_excludes_0"]]
          for r in rd("bootstrap_paired.csv")]
    sh = [[r["scenario"], r["status"], *[c(r[k]) for k in ("ciphers", "extensions", "groups", "sig_algs", "versions", "ec_point_formats")]]
          for r in rd("shap_summary.csv")]
    return ["## F – Đánh giá bổ sung cho bản cuối kỳ (`experiments/run_final.py`)", "",
            "F2. Khử trùng lặp theo ngưỡng tương đồng (cách làm của CD-HIT):", "",
            table(["Dataset", "Ngưỡng", "Đại diện", "Cụm trộn nhãn"], dd),
            "F3. Ngưỡng τ* của bộ hai tầng chọn trên validation (F1 lớn nhất, điểm giữa khoảng tối ưu) rồi khoá lại khi test:", "",
            table(["Kịch bản", "Seed", "τ*", "F1 validation", "F1 test", "Số mẫu validation", "Số mẫu test"], ts),
            "F3. So sánh các mô hình trên cùng cách chia train / validation / test; ngưỡng của mô hình học máy cũng chọn trên "
            "validation (trung bình 5 seed; TP/FP/FN/TN cộng dồn; cột cuối: số seed McNemar p < 0,05):", "",
            table(["Kịch bản", "Mô hình", "Accuracy", "Precision", "Recall", "F1", "FPR", "AUROC", "AUPRC", "TP", "FP", "FN", "TN", "#seed"], rows),
            "F3. Bootstrap ghép cặp 2000 vòng, chênh lệch (hai tầng trừ mô hình đối chứng) của giá trị trung bình 5 seed:", "",
            table(["Kịch bản", "So với", "Chỉ số", "Chênh lệch", "KTC 95%", "KTC không chứa 0"], bp),
            "F3. Đánh giá nghiêm ngặt (chỉ client mới, mỗi profile một lần):", "",
            table(["Kịch bản", "Mô hình", "F1", "AUROC", "Số mẫu TB"], st),
            "F4. Giá trị Shapley trung bình theo trạng thái:", "",
            table(["Kịch bản", "Trạng thái", "cipher", "extension", "group", "sig_algs", "versions", "ec_point"], sh),
            "F5. Đường cong học ở S2 (tỉ lệ job lành tính dùng để huấn luyện):", "",
            table(["Tỉ lệ", "Mô hình", "F1", "Độ lệch chuẩn F1", "FPR", "AUROC"], lc),
            "F5. FPR trên phiên mới của client đã học và trên phiên bản chưa từng học:", "",
            table(["Kịch bản", "Mô hình", "FPR client đã học", "FPR client mới"], gp),
            "F5. Ngưỡng của mô hình học máy: phân vị điểm huấn luyện so với chọn trên validation:", "",
            table(["Kịch bản", "Mô hình", "Phân vị", "F1", "FPR"], qs)]


def external_section() -> list[str]:
    """Kiểm tra trên tập dữ liệu ngoài (experiments/run_external.py)."""
    import csv
    G = ROOT / "experiments/results/G_external"
    if not (G / "summary.json").exists():
        return []
    c = lambda x: x.replace(".", ",")
    stats = json.loads((G / "summary.json").read_text(encoding="utf-8"))
    st = [[ds, *[str(v["stats"][k]) for k in ("clienthello", "lanh_tinh", "bat_thuong", "profile_lanh_tinh", "profile_bat_thuong", "nhom_lanh_tinh")]]
          for ds, v in stats.items()]
    keep = ("sim_twotier", "knn", "pca", "ocsvm", "lof", "iforest", "ja4_novel", "ja3_novel", "cti_sslbl")
    out = ["## G – Kiểm tra trên tập dữ liệu ngoài (`experiments/run_external.py`)", "",
           "Không tham số nào được chỉnh theo nhãn tấn công của tập ngoài. Chế độ A: mô hình và ngưỡng học trên dữ liệu đề tài "
           "(hồ sơ nền LAB hoặc LAB + trace công khai), trung bình 5 seed. Chế độ B: hồ sơ nền học trên 60% nhóm lành tính của tập ngoài.", "",
           table(["Tập", "ClientHello", "Lành tính", "Bất thường", "Profile lành tính", "Profile bất thường", "Nhóm lành tính"], st)]
    for ds in stats:
        f = G / f"{ds}_transfer_summary.csv"
        if f.exists():
            rows = [[r["baseline"], r["scenario"], r["model"], c(r["recall"]), c(r["fpr"]), c(r["auroc"]), c(r["auprc"])]
                    for r in csv.DictReader(open(f, encoding="utf-8")) if r["model"] in keep]
            out += [f"{ds}, chế độ A:", "", table(["Hồ sơ nền", "Kịch bản", "Mô hình", "Recall", "FPR", "AUROC", "AUPRC"], rows)]
        f = G / f"{ds}_adapt_summary.csv"
        if f.exists():
            rows = [[r["model"], c(r["recall"]), c(r["fpr"]), c(r["auroc"]), c(r["auprc"])]
                    for r in csv.DictReader(open(f, encoding="utf-8")) if r["model"] in keep]
            out += [f"{ds}, chế độ B:", "", table(["Mô hình", "Recall", "FPR", "AUROC", "AUPRC"], rows)]
    return out


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    q, e1, e4, ch = D["quality"], D["e1"], D["e4"], D["changed"]
    L = ["# 06 – Kết quả thực nghiệm (Bước 6–7)", "",
         "> Tệp này được **sinh tự động** bởi `scripts/make_results_md.py` từ `experiments/results/`. "
         "Số liệu chi tiết: `experiments/results/E*/`. Hình: `experiments/figures/`.", "",
         f"Lần chạy: `{D['manifest'].get('finished_utc', '')}` · seed {D['manifest'].get('seeds')} · "
         f"SHA-256 cấu hình `{D['manifest'].get('config_sha256', '')[:16]}…` · "
         f"SHA-256 dữ liệu `{D['manifest'].get('dataset_sha256', '')[:16]}…`", "",
         "## E0 – Tính đúng đắn, độ phủ và chi phí trích xuất", "",
         "Số luồng trùng / số luồng cùng tìm thấy:", "",
         table(["Bộ dữ liệu", "Luồng có CH (ja3lab)", "JA3=tshark", "JA4=tshark", "JA3=pyja3", "JA3=Zeek", "JA4=Zeek"],
               D["crosscheck"]),
         "Hai ca JA4 lệch tshark (`sigalg-grease.pcapng`, `tls-non-ascii-alpn.pcapng`) là do tshark lệch chuẩn; "
         "ja3lab khớp snapshot FoxIO. Ca JA3 lệch Zeek (`tls/hrr.pcap`) do gói zkg `ja3` cộng dồn extension của "
         "2 ClientHello trong cùng kết nối (HelloRetryRequest).", "",
         "Độ phủ (luồng TCP có ClientHello):", "",
         table(["Bộ dữ liệu", "ja3lab", "tshark", "pyja3", "Zeek+ja3 (TCP)", "QUIC/UDP (ngoài phạm vi)"], D["coverage"])]
    if "bench" in D:
        L += ["Chi phí trích xuất (3 lần chạy):", "",
              table(["Bộ dữ liệu", "Công cụ", "#lần", "Thời gian (s)", "Gói/s", "CH/s", "Bộ nhớ đỉnh (MiB)", "#CH"], D["bench"])]
    L += ["## E1 – Drift và độ ổn định", "",
          f"- Chromium LAB: tỉ lệ phiên có JA3 duy nhất = {e1['lab_chromium_sessions_unique_ja3_share']}; "
          f"JA4 khác nhau TB/phiên bản = {e1['lab_chromium_unique_ja4_per_job_mean']}.",
          f"- Họ không phải Chromium: JA3 khác nhau TB/phiên bản = {e1['nonchromium_benign_unique_ja3_per_job_mean']}.",
          f"- Tỉ lệ bước nâng cấp làm đổi fingerprint: {e1['version_step_change_rate']}.", "",
          table(["Chuỗi", "Bước", "JA3", "JA3N", "JA4", "d", "Khác biệt"], D["steps"]),
          "Dòng thời gian Chrome:", "",
          table(["Phiên bản", "Nguồn", "JA4", "#C", "#E", "d(trước)", "Thay đổi"], D["timeline"]),
          table(["Chuỗi", "Khoá", "#phiên bản", "#giá trị", "Tuổi thọ TB"], D["lifetime"]),
          "## E2 – Gom cụm", "", "LAB – nhãn họ client:", "",
          table(["Phương pháp", "Purity", "Inv. purity", "F-purity", "NMI", "ARI", "#cụm"], D["cluster"]["lab_family"]),
          "LAB – nhãn thư viện TLS:", "",
          table(["Phương pháp", "Purity", "Inv. purity", "F-purity", "NMI", "ARI", "#cụm"], D["cluster"]["lab_stack"]),
          "Công khai – nhãn yếu (high/medium):", "",
          table(["Phương pháp", "Purity", "Inv. purity", "F-purity", "NMI", "ARI", "#cụm"], D["cluster"]["public_family"]),
          "Cụm trộn nhãn tại τ = 0,25 (LAB):", "", table(["Cụm", "Nhãn", "#"], D["mixed"]),
          "## E3 – Phát hiện chữ ký mới / hiếm / thay đổi", "",
          f"Quy mô TB: S1 train {D['det_n']['S1_temporal']['n_train']} / validation {D['det_n']['S1_temporal']['n_val']} / "
          f"test {D['det_n']['S1_temporal']['n_test']} ({D['det_n']['S1_temporal']['n_anom']} bất thường); "
          f"S2 train {D['det_n']['S2_random']['n_train']} / validation {D['det_n']['S2_random']['n_val']} / "
          f"test {D['det_n']['S2_random']['n_test']} ({D['det_n']['S2_random']['n_anom']} bất thường). "
          "τ* của bộ hai tầng chọn trên validation ở từng seed.", ""]
    hdr = ["Detector", "Alert precision [CI95]", "Recall", "F1", "FPR [CI95]", "#cảnh báo", "#duy nhất",
           "Prec. duy nhất", "µs/sự kiện"]
    L += ["S1 – học bản cũ, thử bản mới:", "", table(hdr, D["det"]["S1_temporal"]),
          "S2 – chia job ngẫu nhiên:", "", table(hdr, D["det"]["S2_random"]),
          "McNemar (biến thể vs baseline, TB mỗi seed):", "",
          table(["Kịch bản", "So với", "2 tầng đúng/baseline sai", "2 tầng sai/baseline đúng", "#seed p<0,05", "p lớn nhất"],
                D["mcnemar"]),
          f"Trạng thái CHANGED: {ch['changed_events']} sự kiện, {ch['changed_benign_share']} là lành tính, "
          f"gán đúng họ gần nhất {ch['changed_attribution_accuracy']}.", "",
          "Lỗi của biến thể (gộp seed):", "",
          table(["Kịch bản", "Loại", "Job", "Trạng thái", "Họ gần nhất", "#sự kiện", "d TB"], D["errors"]),
          "Trạng thái theo job (S1, seed 0):", "",
          table(["Vai trò", "Job", "Trạng thái", "#", "d TB", "Họ gần nhất"], D["status_s1"]),
          "Quét τ trên test (chỉ để xem độ nhạy, không dùng để chọn τ*):", "", table(["Kịch bản", "τ", "Precision", "Recall", "F1", "FPR"], D["tau"]),
          "Ablation nhóm đặc trưng (τ* chọn lại trên validation cho từng biến thể):", "",
          table(["Kịch bản", "Biến thể", "Precision", "Recall", "F1"], D["ablation"]),
          "## E4 – Phân tích tương đương bài báo", "",
          f"- Spearman(popularity, lành tính) = {e4['spearman_popularity_benign']}; "
          f"Spearman(visibility, lành tính) = {e4['spearman_visibility_benign']}.",
          f"- SSLBL: {e4['cti']['sslbl_entries']} JA3, năm thấy cuối {e4['cti']['sslbl_lastseen_year_dist']}; "
          f"khớp {e4['cti']['hits_total']} ClientHello ({e4['cti']['hits_by_role']}).",
          f"- CSDL JA4+ khớp chính xác {e4['ja4db_exact_coverage_lab_benign']} phiên lành tính LAB.",
          f"- SNI thuộc dịch vụ bị lạm dụng trong bài báo: {e4['abused_service_sessions']} phiên {e4['abused_service_esld']}.", "",
          table(["Họ", "#phiên", "JA4 khớp chính xác", "Cipher-hash có trong CSDL"], D["ja4db"]),
          table(["Dataset", "pcap", "JA3", "Lý do SSLBL", "Thấy cuối"], D["sslbl_hits"]),
          "## E5 – Chi phí phân tích", "", table(["Tác vụ", "Số phần tử", "ms"], D["cost"]),
          *final_section(),
          *external_section(),
          "## Đối chiếu tiêu chí thành công", "",
          "Xem mục 4.11 trong báo cáo cuối kỳ (nộp riêng, không nằm trong thư mục project).", ""]
    (ROOT / "docs/06_ket_qua_thuc_nghiem.md").write_text("\n".join(L), encoding="utf-8", newline="\n")
    print("docs/06 written", sum(len(x) for x in L))
    return 0


if __name__ == "__main__":
    sys.exit(main())
