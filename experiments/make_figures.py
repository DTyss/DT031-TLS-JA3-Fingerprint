"""Vẽ hình cho báo cáo từ experiments/results -> experiments/figures/*.png (in trắng, 200 dpi).

Quy ước (dataviz): màu phân loại theo thứ tự cố định, một trục y, lưới mảnh,
chữ dùng màu mực (không dùng màu series), nhãn trực tiếp có chọn lọc.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from matplotlib.patches import FancyBboxPatch  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "experiments" / "results"
FIG = ROOT / "experiments" / "figures"
S = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4", "#008300"]   # đã kiểm bằng validator
INK, INK2, GRID, SURF = "#0b0b0b", "#52514e", "#e4e3df", "#fcfcfb"
SEQ = ["#cde2fb", "#9ec5f4", "#6da7ec", "#3987e5", "#256abf", "#184f95", "#0d366b"]

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 9, "axes.edgecolor": GRID, "axes.labelcolor": INK2,
    "xtick.color": INK2, "ytick.color": INK2, "axes.titlecolor": INK, "axes.titlesize": 10,
    "axes.titleweight": "bold", "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.8,
    "axes.axisbelow": True, "axes.spines.top": False, "axes.spines.right": False,
    "figure.facecolor": SURF, "axes.facecolor": SURF, "savefig.facecolor": SURF,
    "legend.frameon": False, "legend.fontsize": 8.5,
})


def save(fig, name: str) -> None:
    # bỏ tiền tố "Hình N." – báo cáo Word tự đánh số theo chương
    import re
    for ax in fig.axes:
        ax.set_title(re.sub(r"^Hình \d+\.\s*", "", ax.get_title()))
    if fig._suptitle is not None:
        fig._suptitle.set_text(re.sub(r"^Hình \d+\.\s*", "", fig._suptitle.get_text()))
    FIG.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIG / name, dpi=200, bbox_inches="tight")
    plt.close(fig)
    print("  ", name)


def bars(ax, x, heights, width, color, label=None, err=None):
    b = ax.bar(x, heights, width=width, color=color, label=label, edgecolor=SURF, linewidth=1.0,
               yerr=err, error_kw={"ecolor": INK2, "elinewidth": 0.8, "capsize": 2})
    return b


# ------------------------------------------------------------------ Hình 1 pipeline
def fig_pipeline():
    fig, ax = plt.subplots(figsize=(10, 3.0))
    ax.set_axis_off()
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 3)
    boxes = [
        (0.1, "Nguồn PCAP\nZeek traces (809)\nFoxIO JA4 (39)\nLAB tự sinh (33)"),
        (2.05, "Trích xuất\nđọc pcap/pcapng/gz\nbóc VLAN/GRE/VXLAN\nghép luồng TCP"),
        (4.0, "Phân tích TLS\nClientHello/ServerHello\nJA3·JA3N·JA3S\nJA4·JA4S·profile"),
        (5.95, "Hợp nhất\ngán nhãn + khử trùng\nmanifest SHA-256\nEDA/threat model"),
        (7.9, "Đánh giá\nE1 drift · E2 cụm\nE3 phát hiện\nE4 CTI · E5 chi phí"),
    ]
    for i, (x, t) in enumerate(boxes):
        ax.add_patch(FancyBboxPatch((x, 0.55), 1.8, 1.9, boxstyle="round,pad=0.02,rounding_size=0.08",
                                    fc="#eef4fc" if i % 2 == 0 else "#f6f5f2", ec="#9ec5f4", lw=1.0))
        title, *rest = t.split("\n")
        ax.text(x + 0.9, 2.15, title, ha="center", va="center", fontsize=9.5, weight="bold", color=INK)
        ax.text(x + 0.9, 1.3, "\n".join(rest), ha="center", va="center", fontsize=8, color=INK2,
                linespacing=1.5)
        if i < len(boxes) - 1:
            ax.annotate("", xy=(x + 1.95, 1.5), xytext=(x + 1.82, 1.5),
                        arrowprops={"arrowstyle": "-|>", "color": INK2, "lw": 1.2})
    ax.text(5, 0.2, "Đối chiếu độc lập: tshark 4.6.8 · Zeek 9.0.0 (+ja3, +FoxIO ja4) · pyja3 (Salesforce) · snapshot FoxIO",
            ha="center", fontsize=8, color=INK2, style="italic")
    save(fig, "fig01_pipeline.png")


# ------------------------------------------------------------------ Hình 2 phủ trích xuất
def fig_coverage():
    s = json.loads((RES / "crosscheck/summary.json").read_text(encoding="utf-8"))["datasets"]
    zk = json.loads((RES / "crosscheck/zeek_summary.json").read_text(encoding="utf-8")) \
        if (RES / "crosscheck/zeek_summary.json").exists() else {}
    names = ["zeek", "ja4"]
    tools = [("ja3lab (đề xuất)", [s[n]["ours_streams_with_clienthello"] for n in names]),
             ("tshark 4.6.8", [s[n]["tshark_tcp_streams_with_clienthello"] for n in names]),
             ("pyja3 (Salesforce)", [s[n]["pyja3_streams_with_clienthello"] for n in names]),
             ("Zeek 9 + ja3", [zk.get(n, {}).get("zeek_tcp_rows_with_ja3", np.nan) for n in names])]
    fig, ax = plt.subplots(figsize=(7, 3.2))
    x = np.arange(len(names))
    w = 0.18
    for i, (lab, vals) in enumerate(tools):
        b = bars(ax, x + (i - 1.5) * w, vals, w * 0.92, S[i], lab)
        for rect, v in zip(b, vals):
            if not np.isnan(v):
                ax.text(rect.get_x() + rect.get_width() / 2, v + 2, f"{int(v)}", ha="center",
                        fontsize=7.5, color=INK2)
    ax.set_xticks(x, ["Zeek traces (809 tệp)", "FoxIO JA4 pcap (39 tệp)"])
    ax.set_ylabel("Số luồng TCP có ClientHello")
    ax.set_title("Hình 2. Độ phủ trích xuất ClientHello (TCP) theo công cụ")
    ax.legend(ncol=4, loc="upper center", bbox_to_anchor=(0.5, -0.12))
    save(fig, "fig02_extraction_coverage.png")


# ------------------------------------------------------------------ Hình 3 ổn định theo phiên
def fig_session_stability():
    d = pd.read_csv(RES / "E1_drift/session_stability_lab.csv")
    d = d.sort_values(["role", "family", "job_id"])
    fam = {"chromium": "", "python": "python ", "node": "node ", "schannel": "", "openssl-cli": "openssl "}
    d["label"] = [f"{fam.get(f, '')}{a} {'.'.join(str(v).split('.')[:2])}" for f, a, v in
                  zip(d.family, d.app, d.version)]
    fig, ax = plt.subplots(figsize=(7.5, 8))
    y = np.arange(len(d))
    h = 0.38
    ax.barh(y - h / 2, d.unique_ja3, height=h * 0.92, color=S[0], label="JA3 khác nhau", edgecolor=SURF)
    ax.barh(y + h / 2, d.unique_ja4, height=h * 0.92, color=S[1], label="JA4 khác nhau", edgecolor=SURF)
    for yi, (a, b, n) in enumerate(zip(d.unique_ja3, d.unique_ja4, d.sessions)):
        ax.text(max(a, b) + 0.4, yi, f"{a}/{b} · {n} phiên", va="center", fontsize=7, color=INK2)
    ax.set_yticks(y, [f"{'⚠ ' if r == 'anomalous' else ''}{l}" for l, r in zip(d.label, d.role)], fontsize=7.5)
    ax.invert_yaxis()
    ax.set_xlabel("Số fingerprint khác nhau trong cùng một client/phiên bản")
    ax.set_xlim(0, d.unique_ja3.max() + 8)
    ax.grid(axis="y", visible=False)
    ax.set_title("Hình 3. Độ ổn định theo phiên (LAB): JA3 vs JA4")
    ax.legend(loc="lower right")
    save(fig, "fig03_session_stability.png")


# ------------------------------------------------------------------ Hình 4 dòng thời gian Chrome
def fig_chrome_timeline():
    dm = pd.read_csv(RES / "E1_drift/chrome_timeline_distance.csv").set_index("version")
    t = pd.read_csv(RES / "E1_drift/chrome_timeline.csv")
    fig, ax = plt.subplots(figsize=(7.2, 6))
    from matplotlib.colors import LinearSegmentedColormap
    cmap = LinearSegmentedColormap.from_list("seq", SEQ)
    im = ax.imshow(dm.values, cmap=cmap, vmin=0, vmax=max(0.6, float(dm.values.max())))
    labels = [f"{v} ({'LAB' if ds == 'lab' else y})" for v, y, ds in zip(dm.index, t.year, t.dataset)]
    ax.set_xticks(range(len(dm)), labels, rotation=60, ha="right", fontsize=7.5)
    ax.set_yticks(range(len(dm)), labels, fontsize=7.5)
    ax.grid(False)
    for i in range(len(dm)):
        for j in range(len(dm)):
            v = dm.values[i, j]
            ax.text(j, i, f"{v:.2f}".lstrip("0") if v else "0", ha="center", va="center", fontsize=5.8,
                    color="white" if v > 0.3 else INK)
    cb = fig.colorbar(im, ax=ax, fraction=0.04, pad=0.02)
    cb.set_label("Khoảng cách Jaccard có trọng số")
    cb.outline.set_visible(False)
    ax.set_title("Hình 4. Drift fingerprint Chrome 34 → 153\n"
                 "(năm = năm bắt gói của trace công khai; LAB = bắt năm 2026)")
    save(fig, "fig04_chrome_timeline.png")


# ------------------------------------------------------------------ Hình 5 tỉ lệ đổi theo bước phiên bản
def fig_version_steps():
    s = json.loads((RES / "E1_drift/summary.json").read_text(encoding="utf-8"))["version_step_change_rate"]
    keys = [("ja3_changed", "JA3"), ("ja3n_changed", "JA3N"), ("ja4_changed", "JA4"),
            ("ja4_ab_changed", "JA4 (a_b)"), ("profile_changed", "Profile tập")]
    vals = [s[k] for k, _ in keys]
    fig, ax = plt.subplots(figsize=(6, 3))
    b = bars(ax, range(len(keys)), vals, 0.5, S[0])
    for r, v in zip(b, vals):
        ax.text(r.get_x() + r.get_width() / 2, v + 0.02, f"{v:.0%}", ha="center", fontsize=8.5, color=INK)
    ax.set_xticks(range(len(keys)), [k for _, k in keys])
    ax.set_ylim(0, 1)
    ax.yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0))
    ax.set_ylabel("Tỉ lệ bước nâng cấp làm đổi fingerprint")
    ax.set_title("Hình 5. Fingerprint đổi sau mỗi lần nâng cấp (15 bước, Chromium/Python/Node)")
    save(fig, "fig05_version_step_change.png")


# ------------------------------------------------------------------ Hình 6 gom cụm
def fig_clustering():
    d = pd.read_csv(RES / "E2_clustering/clustering_summary.csv")
    fig, axes = plt.subplots(1, 2, figsize=(10, 3.4), sharey=True)
    for ax, sname, title in zip(axes, ["lab_family", "public_family"], ["LAB (nhãn chính xác)", "Công khai (nhãn yếu)"]):
        g = d[d.set == sname].reset_index(drop=True)
        x = np.arange(len(g))
        w = 0.38
        for i, (k, lab) in enumerate([("purity", "Purity"), ("inverse_purity", "Inverse purity")]):
            err = np.vstack([g[k] - g[f"{k}_lo"], g[f"{k}_hi"] - g[k]])
            bars(ax, x + (i - 0.5) * w, g[k], w * 0.92, S[i], lab, err)
        ax.set_xticks(x, [m.replace("hier@", "τ=") for m in g.method], rotation=45, ha="right", fontsize=7.5)
        ax.set_title(title, fontsize=9.5)
        ax.set_ylim(0, 1.05)
        ax.axvspan(3.5, len(g) - 0.5, color="#f1f0ec", zorder=0)
        ax.text(len(g) - 0.6, 1.0, "gom cụm phân cấp", ha="right", fontsize=7.5, color=INK2)
    axes[0].set_ylabel("Giá trị (TB 5 seed, CI 95%)")
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, loc="lower center", ncol=2, bbox_to_anchor=(0.5, -0.1))
    fig.suptitle("Hình 6. Purity và inverse purity theo phương pháp gom cụm", fontsize=10, weight="bold",
                 color=INK, y=1.02)
    save(fig, "fig06_clustering.png")


# ------------------------------------------------------------------ Hình 7 phát hiện
def fig_detection():
    d = pd.read_csv(RES / "E3_detection/detection_summary.csv")
    order = ["ja3_novel", "ja3_rare", "ja3n_novel", "ja4_novel", "cti_sslbl", "sim_twotier"]
    names = ["JA3\nmới", "JA3\nhiếm", "JA3N\nmới", "JA4\nmới", "CTI\nSSLBL", "Tương đồng\n2 tầng*"]
    fig, axes = plt.subplots(1, 2, figsize=(10.5, 3.6), sharey=True)
    for ax, sc, title in zip(axes, ["S1_temporal", "S2_random"],
                             ["S1 – học bản cũ, thử bản mới", "S2 – chia job ngẫu nhiên"]):
        g = d[d.scenario == sc].set_index("detector").loc[order].reset_index()
        x = np.arange(len(g))
        w = 0.38
        for i, (k, lab) in enumerate([("alert_precision", "Alert precision"), ("recall", "Recall")]):
            v = g[k].fillna(0)
            err = np.vstack([(g[k] - g[f"{k}_lo"]).fillna(0), (g[f"{k}_hi"] - g[k]).fillna(0)])
            b = bars(ax, x + (i - 0.5) * w, v, w * 0.92, S[i], lab, err)
            for r, val, raw in zip(b, v, g[k]):
                ax.text(r.get_x() + r.get_width() / 2, val + 0.03, "n/a" if pd.isna(raw) else f"{val:.2f}",
                        ha="center", fontsize=6.5, color=INK2)
        ax.set_xticks(x, names, fontsize=7.5)
        ax.set_ylim(0, 1.12)
        ax.set_title(title, fontsize=9.5, pad=10)
    axes[0].set_ylabel("TB 5 seed (CI 95%)")
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, l, loc="lower center", ncol=2, bbox_to_anchor=(0.5, -0.12))
    fig.text(0.99, -0.12, "* biến thể đề xuất; n/a = không có cảnh báo nào", ha="right", fontsize=7.5, color=INK2)
    fig.suptitle("Hình 7. Alert precision và recall của các detector", fontsize=10, weight="bold", color=INK, y=1.02)
    save(fig, "fig07_detection.png")


# ------------------------------------------------------------------ Hình 8 quét τ
def fig_tau():
    d = pd.read_csv(RES / "E3_detection/tau_sweep_summary.csv")
    ts = pd.read_csv(RES / "E3_detection/tau_star.csv")
    fig, axes = plt.subplots(1, 2, figsize=(10, 3.2), sharey=True)
    for ax, sc, title in zip(axes, ["S1_temporal", "S2_random"], ["S1: học bản cũ, thử bản mới", "S2: chia ngẫu nhiên"]):
        for i, (part, lab, ls) in enumerate([("validation", "F1 trên validation", "--"), ("test", "F1 trên test", "-")]):
            g = d[(d.scenario == sc) & (d.split == part)].sort_values("tau")
            ax.plot(g.tau, g.f1, color=S[i], lw=2, ls=ls, label=lab)
        t = ts[ts.scenario == sc].tau_star
        ax.axvspan(t.min(), t.max(), color=GRID, alpha=0.7, zorder=0, label="khoảng τ* của 5 seed")
        for v in t:
            ax.plot([v, v], [0, 0.06], color=INK, lw=1.4)
        ax.set_xlabel("ngưỡng khoảng cách τ (vạch đen: τ* chọn trên validation ở từng seed)")
        ax.set_title(title, fontsize=9.5)
        ax.set_ylim(0, 1.05)
    axes[0].set_ylabel("F1 (trung bình 5 seed)")
    axes[0].legend(loc="lower right", fontsize=7.5)
    fig.tight_layout()
    save(fig, "fig08_tau_sweep.png")


# ------------------------------------------------------------------ Hình 9 ablation
def fig_ablation():
    d = pd.read_csv(RES / "E3_detection/ablation_summary.csv")
    g = d[d.scenario == "S1_temporal"].set_index("variant")
    base = g.loc["configured", "f1"]
    g = g.drop("configured")
    delta = (g.f1 - base).sort_values()
    fig, ax = plt.subplots(figsize=(6.5, 3))
    ax.barh(range(len(delta)), delta.values, color=S[0], height=0.5, edgecolor=SURF)
    for i, v in enumerate(delta.values):
        ax.text(v + (0.005 if v >= 0 else -0.005), i, f"{v:+.3f}", va="center",
                ha="left" if v >= 0 else "right", fontsize=8, color=INK)
    ax.set_yticks(range(len(delta)), [n.replace("drop_", "bỏ ") for n in delta.index])
    ax.axvline(0, color=INK2, lw=1)
    ax.set_xlabel(f"ΔF1 so với trọng số chốt (F1 = {base:.3f}), kịch bản S1, τ* chọn lại trên validation")
    ax.grid(axis="y", visible=False)
    lim = max(0.05, float(np.abs(delta).max()) * 1.4)
    ax.set_xlim(-lim, lim)
    ax.set_title("Hình 9. Ablation nhóm đặc trưng của detector tương đồng")
    save(fig, "fig09_ablation.png")


# ------------------------------------------------------------------ Hình 10 popularity × visibility
def fig_heat():
    h = pd.read_csv(RES / "E4_paper_analogs/popularity_visibility_heatmap.csv")
    pops = ["1", "2-3", "4-10", ">10"]
    viss = ["1", "2", "3-5", ">5"]
    m = np.full((4, 4), np.nan)
    n = np.zeros((4, 4), dtype=int)
    for r in h.itertuples():
        i, j = pops.index(str(r.pop_bin)), viss.index(str(r.vis_bin))
        m[i, j] = r.benign_share
        n[i, j] = r.fingerprints
    from matplotlib.colors import LinearSegmentedColormap
    cmap = LinearSegmentedColormap.from_list("seq", SEQ)
    cmap.set_bad("#f1f0ec")
    fig, ax = plt.subplots(figsize=(5, 4))
    im = ax.imshow(np.ma.masked_invalid(m), cmap=cmap, vmin=0, vmax=1, origin="lower")
    for i in range(4):
        for j in range(4):
            if n[i, j]:
                ax.text(j, i, f"{m[i, j]:.0%}\n(n={n[i, j]})", ha="center", va="center", fontsize=8,
                        color="white" if m[i, j] > 0.55 else INK)
    ax.set_xticks(range(4), viss)
    ax.set_yticks(range(4), pops)
    ax.set_xlabel("Visibility – số nguồn (pcap/job) khác nhau")
    ax.set_ylabel("Popularity – số phiên")
    ax.grid(False)
    cb = fig.colorbar(im, ax=ax, fraction=0.045)
    cb.set_label("Tỉ lệ fingerprint JA4 lành tính")
    cb.outline.set_visible(False)
    ax.set_title("Hình 10. Tương tự Hình 4 của bài báo:\npopularity × visibility → lành tính")
    save(fig, "fig10_popularity_visibility.png")


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    for f in (fig_pipeline, fig_coverage, fig_session_stability, fig_chrome_timeline, fig_version_steps,
              fig_clustering, fig_detection, fig_tau, fig_ablation, fig_heat):
        try:
            f()
        except FileNotFoundError as e:
            print("  bỏ qua", f.__name__, e)
    return 0


if __name__ == "__main__":
    sys.exit(main())
