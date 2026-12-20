"""Vẽ hình cho phần đánh giá bổ sung (experiments/results/F_final) -> experiments/figures/fig13..fig19.

Dùng cùng bảng màu và kiểu trình bày với experiments/make_figures.py.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "experiments"))
import make_figures as M  # noqa: E402
import run_experiments as R  # noqa: E402

plt = M.plt
F = M.RES / "F_final"
ORDER = ["ja3_novel", "ja3_rare", "ja3n_novel", "ja4_novel", "cti_sslbl", "iforest", "ocsvm", "lof", "knn", "pca",
         "sim_twotier"]
LABEL = {"ja3_novel": "JA3\nmới", "ja3_rare": "JA3\nhiếm", "ja3n_novel": "JA3N\nmới", "ja4_novel": "JA4\nmới",
         "cti_sslbl": "SSLBL", "iforest": "Isolation\nForest", "ocsvm": "One-Class\nSVM", "lof": "LOF",
         "knn": "k-NN", "pca": "PCA", "sim_twotier": "Hai tầng\n(đề xuất)"}
DS = {"zeek": "Zeek (DS-Z)", "ja4": "FoxIO (DS-J)", "lab": "LAB (DS-L)"}


def fig_data():
    df = R.load()
    rep = json.load(open(F / "rep_0_9.json"))
    df["rep"] = df.profile_key.map(rep)
    fig, axs = plt.subplots(1, 3, figsize=(11.5, 3.3), gridspec_kw={"width_ratios": [1.15, 1, 1.25]})
    ax = axs[0]
    bins = np.arange(0, 2400, 100)
    for i, k in enumerate(["zeek", "ja4", "lab"]):
        ax.hist(df[df.dataset == k].ch_len, bins=bins, histtype="step", linewidth=1.6, color=M.S[i], label=DS[k])
    ax.set_title("Độ dài ClientHello")
    ax.set_xlabel("số byte")
    ax.set_ylabel("số ClientHello")
    ax.legend()
    ax = axs[1]
    tab = pd.read_csv(F / "dedup_thresholds.csv")
    for i, k in enumerate(["zeek", "ja4", "lab"]):
        t = tab[tab.dataset == k].sort_values("nguong", ascending=False)
        ax.plot(t.nguong.astype(str).str.replace(".", ","), t.dai_dien, marker="o", color=M.S[i], label=DS[k])
    ax.set_title("Số đại diện theo ngưỡng tương đồng")
    ax.set_xlabel("ngưỡng (1,0 = chỉ bỏ trùng hoàn toàn)")
    ax.set_ylabel("số profile đại diện")
    ax.legend()
    ax = axs[2]
    lab = df[df.dataset == "lab"]
    fam = sorted(lab.family.unique(), key=lambda f: -len(lab[lab.family == f]))
    x = np.arange(len(fam))
    before = [len(lab[lab.family == f]) for f in fam]
    after = [lab[lab.family == f].rep.nunique() for f in fam]
    M.bars(ax, x - 0.2, before, 0.4, M.S[0], "trước (ClientHello)")
    M.bars(ax, x + 0.2, after, 0.4, M.S[1], "sau (đại diện, ngưỡng 0,9)")
    ax.set_xticks(x)
    ax.set_xticklabels([f.replace("anomalous_", "bất thường ") for f in fam], rotation=30, ha="right")
    ax.set_yscale("log")
    ax.set_title("LAB trước và sau khi khử trùng lặp")
    ax.legend()
    fig.tight_layout()
    M.save(fig, "fig13_du_lieu.png")


def fig_baselines():
    s = pd.read_csv(F / "baselines_summary.csv")
    fig, axs = plt.subplots(1, 2, figsize=(11.5, 3.4), sharey=True)
    for ax, sc, title in zip(axs, ["S1_temporal", "S2_random"], ["S1: học bản cũ, thử bản mới", "S2: chia ngẫu nhiên"]):
        t = s[s.scenario == sc].set_index("model").reindex(ORDER)
        x = np.arange(len(ORDER))
        M.bars(ax, x - 0.27, t.f1.fillna(0), 0.27, M.S[0], "F1")
        M.bars(ax, x, t.auroc.fillna(0), 0.27, M.S[1], "AUROC")
        M.bars(ax, x + 0.27, t.auprc.fillna(0), 0.27, M.S[2], "AUPRC")
        ax.set_xticks(x)
        ax.set_xticklabels([LABEL[m] for m in ORDER], rotation=0, fontsize=6.3)
        ax.set_ylim(0, 1.08)
        ax.set_title(title)
        ax.axvspan(len(ORDER) - 1.5, len(ORDER) - 0.5, color=M.GRID, alpha=0.6, zorder=0)
    axs[0].set_ylabel("giá trị (trung bình 5 seed)")
    axs[0].legend(loc="upper left")
    fig.tight_layout()
    M.save(fig, "fig14_so_sanh_mo_hinh.png")


def fig_confusion():
    s = pd.read_csv(F / "baselines_summary.csv")
    t = s[s.scenario == "S1_temporal"].set_index("model")
    hashes = ["ja3_novel", "ja3_rare", "ja3n_novel", "ja4_novel", "cti_sslbl"]
    ml = ["iforest", "ocsvm", "lof", "knn", "pca"]
    pick = [t.loc[hashes].f1.idxmax(), t.loc[ml].f1.idxmax(), "sim_twotier"]
    fig, axs = plt.subplots(1, 3, figsize=(9.5, 2.9))
    for ax, m in zip(axs, pick):
        r = t.loc[m]
        mat = np.array([[r.tn, r.fp], [r.fn, r.tp]])
        ax.imshow(mat, cmap=plt.matplotlib.colors.ListedColormap(M.SEQ[:5]), vmin=0, vmax=mat.max())
        for (i, j), v in np.ndenumerate(mat):
            ax.text(j, i, str(int(v)), ha="center", va="center", fontsize=11,
                    color="white" if v > mat.max() * 0.6 else M.INK)
        ax.set_xticks([0, 1])
        ax.set_xticklabels(["không cảnh báo", "cảnh báo"])
        ax.set_yticks([0, 1])
        ax.set_yticklabels(["lành tính", "bất thường"])
        ax.grid(False)
        ax.set_title(LABEL[m].replace("\n", " "))
    fig.tight_layout()
    M.save(fig, "fig15_ma_tran_nham_lan.png")


def fig_shap():
    sh = pd.read_csv(F / "shap_values.csv")
    feats = ["ciphers", "extensions", "groups", "sig_algs", "versions", "ec_point_formats"]
    name = {"ciphers": "cipher", "extensions": "extension", "groups": "group", "sig_algs": "thuật toán\nchữ ký",
            "versions": "phiên bản", "ec_point_formats": "ec_point\nformat"}
    s1 = sh[sh.scenario == "S1_temporal"]
    fig, axs = plt.subplots(1, 2, figsize=(11.5, 3.3), gridspec_kw={"width_ratios": [1, 1.5]})
    ax = axs[0]
    x = np.arange(len(feats))
    for i, (st, lab) in enumerate([("CHANGED", "khác ít (không cảnh báo)"), ("NOVEL", "khác nhiều (cảnh báo)")]):
        g = s1[s1.status == st][feats].mean()
        M.bars(ax, x + (i - 0.5) * 0.4, g.values, 0.4, M.S[i], lab)
    ax.set_xticks(x)
    ax.set_xticklabels([name[f] for f in feats], fontsize=7.5)
    ax.set_ylabel("đóng góp trung bình vào d")
    ax.set_title("Giá trị Shapley trung bình (S1)")
    ax.legend()
    ax = axs[1]
    nov = s1[s1.status == "NOVEL"].sort_values("distance")
    nov = nov.drop_duplicates("client").tail(7)
    left = np.zeros(len(nov))
    for i, f in enumerate(feats):
        ax.barh(np.arange(len(nov)), nov[f], left=left, color=(M.S + [M.INK2])[i], label=name[f].replace("\n", " "))
        left += nov[f].to_numpy()
    ax.set_yticks(np.arange(len(nov)))
    ax.set_yticklabels([str(c).replace("anom_", "").replace(".pcap", "")[:28] for c in nov.client], fontsize=7.5)
    ax.axvline(float(s1.tau_star.iloc[0]), color=M.INK2, linestyle="--", linewidth=1)
    ax.set_xlabel("khoảng cách d tới client đã biết (đường đứt: τ* chọn trên validation, seed 0)")
    ax.set_title("Phân rã điểm bất thường của các client bị cảnh báo")
    ax.legend(ncol=6, fontsize=7, loc="upper center", bbox_to_anchor=(0.5, -0.22))
    fig.tight_layout()
    M.save(fig, "fig16_shap.png")


def fig_robust():
    lc = pd.read_csv(F / "robust_learning_curve.csv")
    gp = pd.read_csv(F / "robust_gap.csv")
    fig, axs = plt.subplots(1, 2, figsize=(11.5, 3.4), gridspec_kw={"width_ratios": [1, 1.2]})
    ax = axs[0]
    lines = [("ja4_novel", M.S[0]), ("ocsvm", M.S[3]), ("lof", M.S[4]), ("knn", M.S[2]), ("pca", M.S[1]),
             ("sim_twotier", M.INK)]
    for m, c in lines:
        t = lc[lc.model == m].sort_values("train_fraction")
        ax.errorbar(t.train_fraction * 100, t.f1, yerr=t.f1_std, marker="o", color=c, capsize=2,
                    linewidth=2.2 if m == "sim_twotier" else 1.4, label=LABEL[m].replace("\n", " "))
    ax.set_xticks([20, 40, 60, 80])
    ax.set_xlabel("tỉ lệ job lành tính dùng để huấn luyện (%)")
    ax.set_ylabel("F1 (trung bình và độ lệch chuẩn 5 seed)")
    ax.set_ylim(0, 1.05)
    ax.set_title("Đường cong học ở kịch bản S2")
    ax.legend(fontsize=7, ncol=2, loc="lower right")
    ax = axs[1]
    order = ["ja4_novel", "iforest", "ocsvm", "lof", "knn", "pca", "sim_twotier"]
    t = gp[gp.scenario == "S1_temporal"].set_index("model").reindex(order)
    x = np.arange(len(order))
    M.bars(ax, x - 0.2, t.fpr_client_da_hoc, 0.4, M.S[0], "phiên mới của client đã học")
    M.bars(ax, x + 0.2, t.fpr_client_moi, 0.4, M.S[1], "phiên bản mới chưa từng học")
    ax.set_xticks(x)
    ax.set_xticklabels([LABEL[m] for m in order], fontsize=7)
    ax.set_ylim(0, 1.05)
    ax.set_ylabel("FPR")
    ax.set_title("Báo nhầm trên client đã học và client mới (S1)")
    ax.legend(loc="upper right", fontsize=7.5)
    fig.tight_layout()
    M.save(fig, "fig17_do_ben.png")


def fig_bootstrap():
    d = pd.read_csv(F / "bootstrap_paired.csv")
    order = [m for m in ORDER if m != "sim_twotier"]
    fig, axs = plt.subplots(1, 2, figsize=(11.5, 3.6), sharey=True)
    for ax, sc, title in zip(axs, ["S1_temporal", "S2_random"], ["S1: học bản cũ, thử bản mới", "S2: chia ngẫu nhiên"]):
        y = np.arange(len(order))
        for i, (k, lab) in enumerate([("f1", "ΔF1"), ("auroc", "ΔAUROC"), ("auprc", "ΔAUPRC")]):
            t = d[(d.scenario == sc) & (d.metric == k)].set_index("vs").reindex(order)
            yy = y + (i - 1) * 0.24
            ax.errorbar(t["diff"], yy, xerr=[t["diff"] - t.lo, t.hi - t["diff"]], fmt="o", ms=4.5, color=M.S[i],
                        mec=M.SURF, mew=1.0, elinewidth=1.4, capsize=2, label=lab)
        ax.axvline(0, color=M.INK2, lw=1)
        ax.set_yticks(y)
        ax.set_yticklabels([LABEL[m].replace(chr(10), " ") for m in order], fontsize=7.5)
        ax.invert_yaxis()
        ax.set_xlabel("chênh lệch: hai tầng trừ mô hình đối chứng (KTC 95%)")
        ax.set_title(title)
        ax.grid(axis="y", visible=False)
    axs[0].legend(loc="lower right", fontsize=7.5)
    fig.tight_layout()
    M.save(fig, "fig18_bootstrap.png")


def fig_trend():
    """Kết quả do các công trình khảo sát tự công bố (references/xu_huong_hieu_nang.csv) và kết quả của đề tài."""
    t = pd.read_csv(ROOT / "references" / "xu_huong_hieu_nang.csv")
    s = pd.read_csv(F / "baselines_summary.csv")
    ours = float(s[(s.scenario == "S1_temporal") & (s.model == "sim_twotier")].f1.iloc[0]) * 100
    short = lambda c: c.split(" và")[0].split(" (")[0] if "(" not in c else c.split("(")[1].rstrip(")")
    fig, ax = plt.subplots(figsize=(6.6, 2.9))
    for grp, mk, col, lab in [("da_biet", "o", M.S[0], "nhận diện lớp đã biết"),
                              ("chua_thay", "^", M.S[1], "lớp chưa thấy hoặc sau khi dữ liệu thay đổi")]:
        g = t[t.nhom == grp]
        ax.scatter(g.nam, g.gia_tri, marker=mk, s=60, color=col, edgecolor=M.SURF, linewidth=1.2, label=lab, zorder=3)
        for r in g.itertuples():
            key = (short(r.cong_trinh), grp)
            off, ha = {("Husák", "da_biet"): ((-40, 8), "left"), ("ET-BERT", "da_biet"): ((-6, 7), "left"),
                       ("Sirinam", "chua_thay"): ((-7, -3), "right")}.get(key, ((7, -3), "left"))   # tránh đè nhãn
            ax.annotate(f"{short(r.cong_trinh)}: {r.chi_so} {r.gia_tri:g}%".replace(".", ","), (r.nam, r.gia_tri),
                        xytext=off, textcoords="offset points", fontsize=7.0, color=M.INK2, ha=ha)
    ax.scatter([2026], [ours], marker="*", s=150, color=M.INK, label="đề tài này: F1 trên phiên bản mới (S1)", zorder=4)
    ax.annotate(f"đề tài này: F1 {ours:.1f}%".replace(".", ","), (2026, ours), xytext=(-8, 9), textcoords="offset points",
                fontsize=6.8, color=M.INK, ha="right")
    ax.set_xlim(2014.7, 2027.8)
    ax.set_ylim(78, 101)
    ax.set_xticks(range(2016, 2027, 2))
    ax.set_xlabel("năm công bố")
    ax.set_ylabel("giá trị công bố (%)")
    ax.legend(loc="lower left", fontsize=7)
    fig.tight_layout()
    M.save(fig, "fig19_xu_huong.png")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    fig_data()
    fig_baselines()
    fig_confusion()
    fig_shap()
    fig_robust()
    fig_bootstrap()
    fig_trend()
