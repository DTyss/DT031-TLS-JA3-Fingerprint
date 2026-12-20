"""Tổng hợp số liệu/bảng từ experiments/results -> experiments/results/so_lieu_tong_hop.json.

Các bảng trong docs/06 và trong báo cáo đều lấy từ tệp này để luôn khớp với kết quả thí nghiệm.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
R = ROOT / "experiments" / "results"


def f(x, n=3):
    if x is None or (isinstance(x, float) and np.isnan(x)):
        return "n/a"
    return f"{x:.{n}f}".replace(".", ",")


def pct(x, n=1):
    return f"{100 * x:.{n}f}%".replace(".", ",")


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    out = {}
    q = json.loads((R / "eda/data_quality.json").read_text(encoding="utf-8"))
    out["quality"] = q
    cc = json.loads((R / "crosscheck/summary.json").read_text(encoding="utf-8"))
    zk = json.loads((R / "crosscheck/zeek_summary.json").read_text(encoding="utf-8")) \
        if (R / "crosscheck/zeek_summary.json").exists() else {}
    rows = []
    for ds, name in (("zeek", "Zeek traces"), ("ja4", "FoxIO JA4"), ("lab", "LAB")):
        c = cc["datasets"].get(ds, {})
        z = zk.get(ds, {})
        rows.append([name,
                     str(c.get("ours_streams_with_clienthello", q[ds]["clienthellos_raw"])),
                     f"{c.get('ja3_agree_tshark', '–')}/{c.get('matched_ours_tshark', '–')}" if c else "–",
                     f"{c.get('ja4_agree_tshark', '–')}/{c.get('matched_ours_tshark', '–')}" if c else "–",
                     f"{c.get('ja3_agree_pyja3', '–')}/{c.get('matched_ours_pyja3', '–')}" if c else "–",
                     f"{z.get('ja3_agree', '–')}/{z.get('matched', '–')}" if z else "–",
                     f"{z.get('ja4_agree', '–')}/{z.get('matched', '–')}" if z else "–"])
    out["crosscheck"] = rows
    cov = []
    for ds, name in (("zeek", "Zeek traces (809 tệp)"), ("ja4", "FoxIO JA4 (39 tệp)")):
        c = cc["datasets"][ds]
        z = zk.get(ds, {})
        cov.append([name, str(c["ours_streams_with_clienthello"]), str(c["tshark_tcp_streams_with_clienthello"]),
                    str(c["pyja3_streams_with_clienthello"]), str(z.get("zeek_tcp_rows_with_ja3", "–")),
                    str(c["tshark_udp_quic_clienthellos_out_of_scope"])])
    out["coverage"] = cov
    out["crosscheck_raw"] = cc
    out["zeek_raw"] = zk

    b = R / "perf/extraction_benchmark.csv"
    if b.exists():
        d = pd.read_csv(b)
        g = d.groupby(["dataset", "tool"]).agg(s=("seconds", "mean"), sd=("seconds", "std"),
                                               pps=("pkts_per_s", "mean"), hps=("hellos_per_s", "mean"),
                                               mem=("peak_mib", "mean"), n=("clienthellos", "first"),
                                               runs=("run", "nunique")).reset_index()
        out["bench"] = [[r.dataset, r.tool, str(r.runs), f"{f(r.s, 2)} ± {f(r.sd, 2)}", f"{r.pps:,.0f}".replace(",", "."),
                         f(r.hps, 1), f(r.mem, 1), str(int(r.n))] for r in g.itertuples()]
        out["bench_hw"] = {k: str(d[k].iloc[0]) for k in ("cpu", "cores", "ram_gb", "python", "os")}

    s = pd.read_csv(R / "E1_drift/version_steps_lab.csv")
    yn = lambda v: "đổi" if v else "giữ"  # noqa: E731
    out["steps"] = [[r.chain, f"{r._2} → {r.to}".replace("chrome-headless-shell", "hs"), yn(r.ja3_changed),
                     yn(r.ja3n_changed), yn(r.ja4_changed), f(r.distance, 3), str(r.diff)]
                    for r in s.itertuples()]
    e1 = json.loads((R / "E1_drift/summary.json").read_text(encoding="utf-8"))
    out["e1"] = e1
    t = pd.read_csv(R / "E1_drift/chrome_timeline.csv")
    out["timeline"] = [[f"Chrome {r.version.split('.')[0] if isinstance(r.version, str) else r.version}",
                        "LAB" if r.dataset == "lab" else f"{r.dataset} {r.year}", r.ja4, str(r.n_ciphers),
                        str(r.n_extensions), "–" if pd.isna(r.dist_prev) else f(r.dist_prev, 3),
                        "" if pd.isna(r.diff_prev) else str(r.diff_prev)] for r in t.itertuples()]
    ss = pd.read_csv(R / "E1_drift/session_stability_lab.csv")
    out["sess"] = [[r.job_id, r.role, str(r.sessions), str(r.unique_ja3), str(r.unique_ja3n), str(r.unique_ja4),
                    str(r.lib_detail if isinstance(r.lib_detail, str) else "")] for r in ss.itertuples()]
    lf = pd.read_csv(R / "E1_drift/fingerprint_lifetime.csv")
    out["lifetime"] = [[r.chain, r.key, str(r.versions), str(r.distinct), f(r.mean_lifetime_versions, 2)]
                       for r in lf.itertuples()]

    c = pd.read_csv(R / "E2_clustering/clustering_summary.csv")
    keep = ["ja3", "ja3n", "ja4", "ja4_ab", "hier@0.1", "hier@0.15", "hier@0.2", "hier@0.25", "hier@0.3", "hier@0.4"]
    out["cluster"] = {}
    for sname in ("lab_family", "lab_stack", "public_family"):
        g = c[(c.set == sname) & c.method.isin(keep)]
        out["cluster"][sname] = [[r.method.replace("hier@", "phân cấp τ="), f(r.purity), f(r.inverse_purity),
                                  f(r.f_purity), f(r.nmi), f(r.ari), f(r.n_clusters, 1)] for r in g.itertuples()]
    mixed = pd.read_csv(R / "E2_clustering/mixed_clusters_lab_tau.csv")
    out["mixed"] = [[str(r.cluster), str(r.labels), str(r.n)] for r in mixed.itertuples()]

    d = pd.read_csv(R / "E3_detection/detection_summary.csv")
    names = {"ja3_novel": "JA3 mới", "ja3_rare": "JA3 hiếm (k=2)", "ja3n_novel": "JA3N mới",
             "ja4_novel": "JA4 mới", "cti_sslbl": "Blocklist SSLBL", "sim_twotier": "Tương đồng 2 tầng (đề xuất)"}
    out["det"] = {}
    for sc in ("S1_temporal", "S2_random"):
        g = d[d.scenario == sc]
        out["det"][sc] = [[names[r.detector],
                           f"{f(r.alert_precision)} [{f(r.alert_precision_lo)}; {f(r.alert_precision_hi)}]",
                           f(r.recall), f(r.f1), f"{f(r.fpr)} [{f(r.fpr_lo)}; {f(r.fpr_hi)}]",
                           f(r.alerts_mean, 1), f(r.unique_alerts_mean, 1), f(r.unique_alert_precision),
                           f(r.us_per_event, 1)] for r in g.itertuples()]
    raw = pd.read_csv(R / "E3_detection/detection_raw.csv")
    out["det_n"] = {sc: {"n_train": int(round(g.n_train.mean())), "n_val": int(round(g.n_val.mean())),
                         "n_test": int(round(g.n_test.mean())), "n_anom": int(round(g.n_test_anomalous.mean()))}
                    for sc, g in raw.groupby("scenario")}
    ts = pd.read_csv(R / "E3_detection/tau_star.csv")
    out["tau_star"] = ts.to_dict("records")
    m = pd.read_csv(R / "E3_detection/mcnemar.csv")
    out["mcnemar"] = []
    for (sc, vs), g in m.groupby(["scenario", "vs"]):
        out["mcnemar"].append([sc, names[vs], f(g.sim_right_other_wrong.mean(), 1), f(g.sim_wrong_other_right.mean(), 1),
                               f"{int((g.p_value < 0.05).sum())}/{len(g)}", f"{g.p_value.max():.2e}"])
    err = pd.read_csv(R / "E3_detection/errors_sim_twotier.csv")
    out["errors"] = [[r.scenario, r.kind, str(r.job_id), r.status, str(r.nearest_family), str(r.events),
                      f(r.mean_distance, 3)] for r in err.itertuples()]
    ev = pd.read_csv(R / "E3_detection/events_sim_twotier.csv")
    s1 = ev[(ev.scenario == "S1_temporal") & (ev.seed == 0)]
    g = (s1.groupby(["role", "job_id", "status"], dropna=False).agg(n=("alert", "size"), d=("distance", "mean"),
                                                                   nf=("nearest_family", "first")).reset_index())
    g["job_id"] = g.job_id.fillna("heartbleed (Zeek)")
    out["status_s1"] = [[r.role, r.job_id, r.status, str(r.n), f(r.d, 3), str(r.nf)] for r in g.itertuples()]
    s1 = s1.assign(grp=[(j if r == "anomalous" else f"họ {fam}") if isinstance(j, str) else "heartbleed (Zeek)"
                        for j, r, fam in zip(s1.job_id, s1.role, s1.family)])
    gg = (s1.groupby(["role", "grp", "status"]).agg(n=("alert", "size"), d=("distance", "mean"),
                                                     nf=("nearest_family", lambda x: ",".join(sorted(set(map(str, x))))))
          .reset_index().sort_values(["role", "grp"]))
    out["status_s1_grouped"] = [[r.role, r.grp, r.status, str(r.n), f(r.d, 3), r.nf] for r in gg.itertuples()]
    out["changed"] = json.loads((R / "E3_detection/changed_status_analysis.json").read_text(encoding="utf-8"))
    ab = pd.read_csv(R / "E3_detection/ablation_summary.csv")
    out["ablation"] = [[r.scenario, r.variant, f(r.alert_precision), f(r.recall), f(r.f1)] for r in ab.itertuples()]
    tw = pd.read_csv(R / "E3_detection/tau_sweep_summary.csv")
    tw = tw[(tw.split == "test") & tw.tau.round(2).isin([0.05, 0.1, 0.15, 0.2, 0.25, 0.3, 0.4, 0.5])]
    out["tau"] = [[r.scenario, f(r.tau, 2), f(r.alert_precision), f(r.recall), f(r.f1), f(r.fpr)] for r in tw.itertuples()]

    e4 = json.loads((R / "E4_paper_analogs/summary.json").read_text(encoding="utf-8"))
    out["e4"] = e4
    cov = pd.read_csv(R / "E4_paper_analogs/ja4db_coverage_lab.csv")
    cf = cov[cov.role == "benign"].groupby("family").apply(
        lambda g: pd.Series({"s": g.sessions.sum(), "exact": (g.exact_ja4db * g.sessions).sum() / g.sessions.sum(),
                             "b": (g.cipherhash_in_db * g.sessions).sum() / g.sessions.sum()}), include_groups=False)
    out["ja4db"] = [[fam, str(int(r.s)), pct(r.exact), pct(r.b)] for fam, r in cf.iterrows()]
    hits = pd.read_csv(R / "E4_paper_analogs/sslbl_hits.csv")
    out["sslbl_hits"] = [[r.dataset, r.pcap, r.ja3, r.reason, str(r.lastseen)[:10]] for r in hits.itertuples()]
    e5 = pd.read_csv(R / "E5_cost/cost.csv")
    out["cost"] = [[r.op, str(r.n_profiles), f(1000 * r.seconds_mean, 2)] for r in e5.itertuples()]
    jobs = pd.read_csv(ROOT / "data/raw/lab/jobs.csv", dtype=str)
    out["jobs"] = [[r.job_id, r.family, r.app, r.version, r.tls_library, r.role, r.sessions,
                    (r.lib_detail if isinstance(r.lib_detail, str) else "")[:48]] for r in jobs.itertuples()]
    out["manifest"] = json.loads((R / "run_manifest.json").read_text(encoding="utf-8"))
    (ROOT / "experiments/results/so_lieu_tong_hop.json").write_text(json.dumps(out, ensure_ascii=False, indent=1, default=str),
                                            encoding="utf-8")
    print("ok", len(json.dumps(out)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
