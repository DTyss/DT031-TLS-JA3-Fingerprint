"""Chạy toàn bộ ma trận thí nghiệm DT031 và lưu kết quả thô + tổng hợp.

  E1  Drift / độ ổn định fingerprint theo phiên bản và theo phiên
  E2  Gom cụm client – purity, inverse purity, NMI, ARI (5 seed, lấy mẫu 80%)
  E3  Phát hiện chữ ký hiếm/mới/thay đổi – alert precision, recall, FPR (2 kịch bản × 5 seed)
      chia train / validation / test; τ* của bộ hai tầng chọn trên validation rồi khoá lại khi test
      + quét ngưỡng τ, ablation đặc trưng (chọn lại τ* cho từng biến thể), kiểm định McNemar
  E4  Phân tích tái lập phương pháp bài báo (popularity×visibility, CTI blocklist, abused services)
  E5  Chi phí tính toán của gom cụm / phát hiện

Dùng:  python experiments/run_experiments.py [E1 E2 ...]
Ra:    experiments/results/E*/..., experiments/results/run_manifest.json
"""
from __future__ import annotations

import hashlib
import json
import platform
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd
import yaml
from scipy.stats import binomtest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from ja3lab import __version__  # noqa: E402
from ja3lab.clustering import cluster  # noqa: E402
from ja3lab.detection import (HashNovelty, SimilarityTwoTier, build_detectors,  # noqa: E402
                              run_detector)
from ja3lab.metrics import (alert_report, bootstrap_ci, cluster_report,  # noqa: E402
                            session_stability, wilson_ci)
from ja3lab.names import name as tls_name  # noqa: E402
from ja3lab.similarity import FEATURES, distance, pairwise, profile_from_row, unique_profiles  # noqa: E402

RES = ROOT / "experiments" / "results"
CFG = yaml.safe_load((ROOT / "config" / "experiment.yaml").read_text(encoding="utf-8"))
SEEDS = CFG["seeds"]
WEIGHTS = CFG["clustering"]["feature_weights"]
TAU = CFG["detection"]["novel_threshold"]


# ============================================================== tiện ích
def load() -> pd.DataFrame:
    df = pd.read_csv(ROOT / "data/processed/clienthellos_all.csv", dtype=str, keep_default_na=False)
    for c in ("ts", ):
        df[c] = df[c].astype(float)
    for c in ("hello_index", "legacy_version", "n_ciphers", "n_extensions", "has_grease",
              "ch_segments", "ch_len", "year"):
        df[c] = pd.to_numeric(df[c], errors="coerce").fillna(0).astype(int)
    df["profile_key"] = [profile_key(r) for r in df.to_dict("records")]
    df["eval_label"] = np.where(df.role == "anomalous",
                                np.where(df.dataset == "lab", df.get("job_id", ""), df.family),
                                df.family)
    return df


def profile_key(r: dict) -> str:
    p = profile_from_row(r)
    return "|".join(",".join(str(x) for x in sorted(s)) for s in p)


def vkey(v: str):
    out = []
    for part in str(v).replace("~", "").split("."):
        try:
            out.append(int(part))
        except ValueError:
            out.append(0)
    return tuple(out) or (0,)


def records(df: pd.DataFrame) -> list[dict]:
    return df.to_dict("records")


def save(df: pd.DataFrame | dict, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(df, pd.DataFrame):
        df.to_csv(path, index=False)
    else:
        path.write_text(json.dumps(df, indent=2, ensure_ascii=False, default=str), encoding="utf-8")


def mode_of(s: pd.Series) -> str:
    return Counter(s).most_common(1)[0][0]


def diff_sets(a: dict, b: dict) -> str:
    """Mô tả khác biệt giữa hai profile (dạng hàng) – dùng cho bảng drift."""
    pa, pb = profile_from_row(a), profile_from_row(b)
    parts = []
    for f, x, y in zip(FEATURES, pa, pb):
        kind = f
        add = sorted(y - x)
        rem = sorted(x - y)
        if add:
            parts.append(f"+{f}[{', '.join(tls_name(kind, v) for v in add)}]")
        if rem:
            parts.append(f"-{f}[{', '.join(tls_name(kind, v) for v in rem)}]")
    return "; ".join(parts) if parts else "(chỉ khác thứ tự)"


# ============================================================== E1 drift
def e1(df: pd.DataFrame) -> dict:
    out = RES / "E1_drift"
    lab = df[df.dataset == "lab"]
    # (a) ổn định theo phiên trong cùng một client/phiên bản
    rows = []
    for (job, fam, app, ver, role), g in lab.groupby(["job_id", "family", "app", "version", "role"]):
        r = {"job_id": job, "family": fam, "app": app, "version": ver, "role": role,
             "sessions": len(g), "lib_detail": g.lib_detail.iloc[0]}
        for k in ("ja3", "ja3n", "ja4", "ja4_ab", "profile_key"):
            n, share = session_stability(list(g[k]))
            r[f"unique_{k}"] = n
            r[f"modal_share_{k}"] = round(share, 3)
        r["modal_ja4"] = mode_of(g.ja4)
        r["multi_segment_hellos"] = int((g.ch_segments > 1).sum())
        rows.append(r)
    sess = pd.DataFrame(rows)
    # thêm nguồn công khai có >= 5 phiên từ cùng client
    pub = []
    for (ds, pcap, fam), g in df[(df.dataset != "lab") & (df.role == "benign")].groupby(["dataset", "pcap", "family"]):
        if len(g) >= 5:
            pub.append({"job_id": f"{ds}:{pcap}", "family": fam, "sessions": len(g),
                        "unique_ja3": g.ja3.nunique(), "unique_ja3n": g.ja3n.nunique(),
                        "unique_ja4": g.ja4.nunique()})
    save(sess, out / "session_stability_lab.csv")
    save(pd.DataFrame(pub), out / "session_stability_public.csv")

    # (b) drift qua các phiên bản trong cùng họ (LAB)
    chains = {
        "chromium": [f"chromium_hs_{v}" for v in (120, 124, 131, 138, 145, 153)],
        "chromium-apps@153": ["chromium_hs_153", "chromium_chrome_153", "chromium_edge_153"],
        "python": ["python_urllib_3.8.10", "python_urllib_3.9.13", "python_urllib_3.10.11",
                   "python_urllib_3.11", "python_urllib_3.12", "python_urllib_3.13", "python_urllib_3.14"],
        "python-apps@3.14": ["python_urllib_3.14", "python_requests_3.14"],
        "node": [f"node_https_{v}" for v in (16, 18, 20, 22, 24)],
        "schannel-apps": ["schannel_curl_mingw", "schannel_curl_windows", "schannel_powershell_5.1",
                          "schannel_pwsh_7"],
    }
    modal = {}
    for job, g in lab.groupby("job_id"):
        m = g.profile_key.value_counts().index[0]
        modal[job] = g[g.profile_key == m].iloc[0].to_dict()
    steps = []
    for chain, jobs in chains.items():
        for a, b in zip(jobs, jobs[1:]):
            if a not in modal or b not in modal:
                continue
            ra, rb = modal[a], modal[b]
            steps.append({
                "chain": chain, "from": f"{ra['app']} {ra['version']}", "to": f"{rb['app']} {rb['version']}",
                "ja3_changed": int(set(lab[lab.job_id == a].ja3).isdisjoint(set(lab[lab.job_id == b].ja3))),
                "ja3n_changed": int(ra["ja3n"] != rb["ja3n"]),
                "ja4_changed": int(ra["ja4"] != rb["ja4"]),
                "ja4_ab_changed": int(ra["ja4_ab"] != rb["ja4_ab"]),
                "profile_changed": int(ra["profile_key"] != rb["profile_key"]),
                "distance": round(distance(profile_from_row(ra), profile_from_row(rb), WEIGHTS), 4),
                "diff": diff_sets(ra, rb),
                "ja4_from": ra["ja4"], "ja4_to": rb["ja4"],
            })
    steps = pd.DataFrame(steps)
    save(steps, out / "version_steps_lab.csv")
    rate = (steps[steps.chain.isin(["chromium", "python", "node"])]
            [["ja3_changed", "ja3n_changed", "ja4_changed", "ja4_ab_changed", "profile_changed"]].mean())

    # (c) dòng thời gian Chrome 34 -> 153 (công khai + LAB)
    chrome = df[(df.family == "chromium") & (df.version != "") & df.confidence.isin(["high", "medium", "exact"])
                & df.app.isin(["chrome", "chrome-headless-shell"])]
    tl = []
    for ver, g in sorted(chrome.groupby("version"), key=lambda kv: vkey(kv[0])):
        m = g.profile_key.value_counts().index[0]
        r = g[g.profile_key == m].iloc[0].to_dict()
        tl.append({"version": ver, "major": vkey(ver)[0], "year": int(g.year.min()), "dataset": r["dataset"],
                   "sessions": len(g), "ja3": r["ja3"], "ja4": r["ja4"], "n_ciphers": r["n_ciphers"],
                   "n_extensions": r["n_extensions"], "groups": r["groups"], "tls_version": r["tls_version"],
                   "_row": r})
    tl = sorted(tl, key=lambda x: (x["major"], x["dataset"] != "lab"))
    # gộp theo major (ưu tiên bản LAB nếu trùng major)
    seen, timeline = set(), []
    for t in tl:
        if t["major"] not in seen:
            seen.add(t["major"])
            timeline.append(t)
    prof = [profile_from_row(t["_row"]) for t in timeline]
    dm = pairwise(prof, WEIGHTS)
    labels = [f"Chrome {t['major']}" for t in timeline]
    save(pd.DataFrame(dm, index=labels, columns=labels).round(4).reset_index(names="version"),
         out / "chrome_timeline_distance.csv")
    tdf = pd.DataFrame([{k: v for k, v in t.items() if k != "_row"} for t in timeline])
    tdf["dist_prev"] = [np.nan] + [round(dm[i, i - 1], 4) for i in range(1, len(timeline))]
    tdf["diff_prev"] = [""] + [diff_sets(timeline[i - 1]["_row"], timeline[i]["_row"]) for i in range(1, len(timeline))]
    save(tdf, out / "chrome_timeline.csv")

    # (d) "tuổi thọ" fingerprint: số phiên bản liên tiếp một JA4/JA3 tồn tại (tương tự reporting period)
    life = []
    for chain in ("chromium", "python", "node"):
        jobs = [j for j in chains[chain] if j in modal]
        for key in ("ja3n", "ja4", "profile_key"):
            vals = [modal[j][key] for j in jobs]
            runs, cur = [], 1
            for a, b in zip(vals, vals[1:]):
                if a == b:
                    cur += 1
                else:
                    runs.append(cur)
                    cur = 1
            runs.append(cur)
            life.append({"chain": chain, "key": key, "versions": len(vals), "distinct": len(set(vals)),
                         "mean_lifetime_versions": round(float(np.mean(runs)), 2), "max_lifetime": max(runs)})
    save(pd.DataFrame(life), out / "fingerprint_lifetime.csv")

    summary = {
        "lab_chromium_sessions_unique_ja3_share": round(float(
            sess[sess.family == "chromium"].unique_ja3.sum() / sess[sess.family == "chromium"].sessions.sum()), 3),
        "lab_chromium_unique_ja4_per_job_mean": round(float(sess[sess.family == "chromium"].unique_ja4.mean()), 2),
        "nonchromium_benign_unique_ja3_per_job_mean": round(float(
            sess[(sess.family != "chromium") & (sess.role == "benign")].unique_ja3.mean()), 2),
        "version_step_change_rate": rate.round(3).to_dict(),
        "chrome_timeline_versions": [t["version"] for t in timeline],
    }
    save(summary, out / "summary.json")
    return summary


# ============================================================== E2 gom cụm
def stratified_sample(df: pd.DataFrame, by: str, frac: float, seed: int) -> pd.DataFrame:
    # pandas làm tròn round(frac * n) -> nhóm 1 phần tử vẫn giữ 1 mẫu
    return df.groupby(by, group_keys=False).sample(frac=frac, random_state=seed)


def e2(df: pd.DataFrame) -> dict:
    out = RES / "E2_clustering"
    frac = CFG["evaluation"]["cluster_subsample"]
    sets = {
        "lab_family": (df[df.dataset == "lab"], "eval_label", "job_id"),
        "lab_stack": (df[df.dataset == "lab"], "stack", "job_id"),
        "public_family": (df[(df.dataset != "lab") & (df.family != "unknown") &
                             df.confidence.isin(["high", "medium"])], "eval_label", "source_id"),
    }
    methods = ["ja3", "ja3n", "ja4", "ja4_ab"] + [f"hier@{t}" for t in CFG["detection"]["sweep"]]
    rows = []
    for sname, (d, label, strat) in sets.items():
        for seed in SEEDS:
            s = stratified_sample(d, strat, frac, seed)
            recs = records(s)
            y = list(s[label])
            for m in methods:
                t0 = time.perf_counter()
                if m.startswith("hier@"):
                    c = cluster(recs, "hier", threshold=float(m.split("@")[1]), weights=WEIGHTS)
                else:
                    c = cluster(recs, m)
                rep = cluster_report(y, c)
                rep.update({"set": sname, "seed": seed, "method": m, "n": len(s),
                            "seconds": time.perf_counter() - t0})
                rows.append(rep)
    raw = pd.DataFrame(rows)
    save(raw, out / "clustering_raw.csv")
    agg = []
    for (sname, m), g in raw.groupby(["set", "method"], sort=False):
        r = {"set": sname, "method": m, "n": int(g.n.mean())}
        for k in ("purity", "inverse_purity", "f_purity", "nmi", "ari", "homogeneity", "completeness",
                  "n_clusters"):
            mean, lo, hi = bootstrap_ci(list(g[k]), CFG["evaluation"]["bootstrap_iterations"])
            r[k], r[f"{k}_lo"], r[f"{k}_hi"] = round(mean, 4), round(lo, 4), round(hi, 4)
        agg.append(r)
    agg = pd.DataFrame(agg)
    save(agg, out / "clustering_summary.csv")
    # lỗi gom cụm tại τ đã chốt: cụm nào trộn nhiều nhãn
    d = df[df.dataset == "lab"]
    c = cluster(records(d), "hier", threshold=TAU, weights=WEIGHTS)
    d = d.assign(cluster=c)
    mixed = (d.groupby("cluster").agg(labels=("eval_label", lambda s: dict(Counter(s))),
                                      n=("eval_label", "size"), nlab=("eval_label", "nunique"))
               .reset_index())
    save(mixed[mixed.nlab > 1], out / "mixed_clusters_lab_tau.csv")
    split = (d.groupby("eval_label").agg(clusters=("cluster", "nunique"), n=("cluster", "size")).reset_index())
    save(split, out / "label_split_lab_tau.csv")
    return {"best_f_purity": agg.sort_values("f_purity", ascending=False).groupby("set").head(1)
            [["set", "method", "purity", "inverse_purity", "f_purity", "nmi"]].to_dict("records")}


# ============================================================== E3 phát hiện
DET_KEY = {"ja3_novel": "ja3", "ja3_rare": "ja3", "ja3n_novel": "ja3n", "ja4_novel": "ja4",
           "cti_sslbl": "ja3", "sim_twotier": "profile_key"}


def load_sslbl() -> tuple[set[str], pd.DataFrame]:
    p = ROOT / "data/raw/cti/sslbl_ja3_fingerprints.csv"
    rows = [l.split(",") for l in p.read_text(encoding="utf-8").splitlines()
            if l and not l.startswith("#")]
    bl = pd.DataFrame(rows, columns=["ja3_md5", "firstseen", "lastseen", "reason"])
    return set(bl.ja3_md5), bl


def make_split(df: pd.DataFrame, scenario: str, seed: int) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Tập huấn luyện và tập kiểm thử (đã bỏ phần validation)."""
    train, _, test = make_split3(df, scenario, seed)
    return train, test


def make_split3(df: pd.DataFrame, scenario: str, seed: int) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Chia train / validation / test. Validation được tách khỏi phần kiểm thử theo nhóm, giữ nguyên nhóm:
    job lành tính chưa học (theo từng họ) và job bất thường của LAB đi trọn vào một phía; phiên giữ lại của
    client đã học chia theo phiên. Trace công khai (Heartbleed) chỉ nằm ở test."""
    train, test = _split_train_test(df, scenario, seed)
    vc = CFG["scenarios"]["validation"]
    rng = np.random.default_rng(vc["seed_offset"] + seed)
    train_jobs = set(train.job_id)
    lab = test[test.dataset == "lab"]
    known = lab[(lab.role == "benign") & lab.job_id.isin(train_jobs)]
    val_idx = list(known.groupby("job_id", group_keys=False)
                   .sample(frac=vc["session_fraction"], random_state=vc["seed_offset"] + seed).index)
    new = lab[(lab.role == "benign") & ~lab.job_id.isin(train_jobs)]
    val_jobs = set()
    for fam, g in new.groupby("family"):
        fj = sorted(g.job_id.unique())
        k = min(int(np.floor(vc["job_fraction"] * len(fj) + 0.5)), len(fj) - 1)
        val_jobs |= set(rng.permutation(fj)[:k])
    aj = sorted(lab[lab.role == "anomalous"].job_id.unique())
    k = min(max(int(np.floor(vc["job_fraction"] * len(aj) + 0.5)), 1), len(aj) - 1)
    val_jobs |= set(rng.permutation(aj)[:k])
    val_idx += list(lab[lab.job_id.isin(val_jobs) & ~lab.job_id.isin(train_jobs)].index)
    val = test.loc[val_idx]
    test = test.drop(val_idx)
    assert not set(val.session_id) & set(test.session_id), "rò rỉ validation/test"
    assert not set(val[val.role == "anomalous"].job_id) & set(test[test.role == "anomalous"].job_id)
    return train, val, test


def tune_threshold(score: np.ndarray, y: np.ndarray) -> tuple[float, float]:
    """Chọn ngưỡng cảnh báo (cảnh báo khi điểm > ngưỡng) cho F1 lớn nhất trên validation.
    Mọi ngưỡng nằm giữa hai điểm liền nhau cho cùng một kết quả; khi nhiều khoảng cùng tối ưu,
    lấy khoảng liền nhau chứa trung vị rồi lấy điểm giữa của khoảng đó."""
    score, y = np.asarray(score, float), np.asarray(y, int)
    s = np.unique(score)
    pos = y.sum()
    f1s = []
    for i in range(len(s) + 1):                     # i: số giá trị phân biệt không bị cảnh báo
        alert = score > (s[i - 1] if i else -np.inf)
        tp = int((alert & (y == 1)).sum())
        f1s.append(2 * tp / (alert.sum() + pos) if tp else 0.0)
    f1s = np.array(f1s)
    best = np.flatnonzero(f1s >= f1s.max() - 1e-12)
    blocks = np.split(best, np.flatnonzero(np.diff(best) > 1) + 1)
    mid = best[len(best) // 2]
    blk = next(b for b in blocks if b[0] <= mid <= b[-1])
    span = (s[-1] - s[0]) if len(s) > 1 else 1.0
    lo = s[blk[0] - 1] if blk[0] > 0 else s[0] - 0.05 * span
    hi = s[blk[-1]] if blk[-1] < len(s) else s[-1] + 0.05 * span
    return float((lo + hi) / 2), float(f1s.max())


def twotier_score(train: pd.DataFrame, rows: pd.DataFrame, weights=None) -> np.ndarray:
    """Điểm của bộ hai tầng: 0 nếu KNOWN, ngược lại là khoảng cách d tới profile gần nhất."""
    dec = SimilarityTwoTier(1.0, weights or WEIGHTS).fit(records(train)).decide_many(records(rows))
    return np.array([0.0 if d.status == "KNOWN" else d.score for d in dec])


def tau_star(train: pd.DataFrame, val: pd.DataFrame, weights=None) -> tuple[float, float]:
    """τ* của bộ hai tầng, chọn trên validation."""
    return tune_threshold(twotier_score(train, val, weights), (val.role == "anomalous").astype(int).to_numpy())


def _split_train_test(df: pd.DataFrame, scenario: str, seed: int) -> tuple[pd.DataFrame, pd.DataFrame]:
    sc = CFG["scenarios"]
    rng = np.random.default_rng(seed)
    lab = df[df.dataset == "lab"]
    benign, anom = lab[lab.role == "benign"], lab[lab.role == "anomalous"]
    jobs = sorted(benign.job_id.unique())
    if scenario == "S1_temporal":
        train_jobs = set(sc["S1_temporal"]["train_jobs"])
    else:
        train_jobs = set()
        for fam, g in benign.groupby("family"):
            fj = sorted(g.job_id.unique())
            pick = [j for j in fj if rng.random() < sc["S2_random"]["train_fraction"]]
            if not pick:
                pick = [fj[int(rng.integers(len(fj)))]]
            train_jobs |= set(pick)
    tr = benign[benign.job_id.isin(train_jobs)]
    hold = tr.groupby("job_id", group_keys=False).sample(frac=sc["session_holdout"], random_state=seed)
    train = tr.drop(hold.index)
    test_b = pd.concat([benign[~benign.job_id.isin(train_jobs)], hold])
    test_a = anom.groupby("job_id", group_keys=False).sample(frac=sc["anomaly_sample"], random_state=seed)
    parts = [test_b, test_a]
    if sc["include_public_anomalies"]:
        parts.append(df[(df.dataset != "lab") & (df.role == "anomalous")])
    test = pd.concat(parts)
    assert not set(train.session_id) & set(test.session_id), "rò rỉ train/test"
    return train, test


def e3(df: pd.DataFrame) -> dict:
    out = RES / "E3_detection"
    sslbl, _ = load_sslbl()
    dets = build_detectors(CFG, sslbl)
    rows, events, mcn, taus = [], [], [], []
    for scenario in ("S1_temporal", "S2_random"):
        for seed in SEEDS:
            train, val, test = make_split3(df, scenario, seed)
            tr, te = records(train), records(test)
            y = (test.role == "anomalous").astype(int).tolist()
            tau, vf1 = tau_star(train, val)
            taus.append({"scenario": scenario, "seed": seed, "tau_star": round(tau, 4), "val_f1": round(vf1, 4),
                         "n_train": len(train), "n_val": len(val), "n_val_anomalous": int((val.role == "anomalous").sum()),
                         "val_anomalous_jobs": ",".join(sorted(val[val.role == "anomalous"].job_id.unique())),
                         "n_test": len(test), "n_test_anomalous": sum(y)})
            dets_s = dict(dets, sim_twotier=lambda t=tau: SimilarityTwoTier(t, WEIGHTS))
            decisions = {}
            for name, fac in dets_s.items():
                t0 = time.perf_counter()
                dec = run_detector(fac, tr, te)
                dt = time.perf_counter() - t0
                decisions[name] = dec
                rep = alert_report(y, [d.alert for d in dec], list(test[DET_KEY[name]]))
                rep.update({"scenario": scenario, "seed": seed, "detector": name,
                            "n_train": len(train), "n_val": len(val), "n_test": len(test), "n_test_anomalous": sum(y),
                            "tau_star": tau if name == "sim_twotier" else float("nan"),
                            "us_per_event": 1e6 * dt / max(len(test), 1)})
                rows.append(rep)
            # nhật ký sự kiện của biến thể + trạng thái
            for r, d, dj3 in zip(te, decisions["sim_twotier"], decisions["ja3_novel"]):
                events.append({"scenario": scenario, "seed": seed, "session_id": r["session_id"],
                               "dataset": r["dataset"], "job_id": r.get("job_id", ""),
                               "family": r["family"], "app": r["app"], "version": r["version"],
                               "role": r["role"], "status": d.status, "alert": d.alert,
                               "distance": round(d.score, 4), "nearest_family": d.nearest_family,
                               "ja3_novel_alert": dj3.alert, "ja4": r["ja4"]})
            # McNemar: đúng/sai theo từng sự kiện
            for other in ("ja3_novel", "ja4_novel", "ja3n_novel"):
                a = np.array([d.alert for d in decisions["sim_twotier"]]) == np.array(y, dtype=bool)
                b = np.array([d.alert for d in decisions[other]]) == np.array(y, dtype=bool)
                n01, n10 = int((a & ~b).sum()), int((~a & b).sum())
                p = binomtest(n01, n01 + n10, 0.5).pvalue if n01 + n10 else 1.0
                mcn.append({"scenario": scenario, "seed": seed, "vs": other,
                            "sim_right_other_wrong": n01, "sim_wrong_other_right": n10, "p_value": p})
    raw = pd.DataFrame(rows)
    save(raw, out / "detection_raw.csv")
    save(pd.DataFrame(taus), out / "tau_star.csv")
    ev = pd.DataFrame(events)
    save(ev, out / "events_sim_twotier.csv")
    save(pd.DataFrame(mcn), out / "mcnemar.csv")

    agg = []
    for (sc, det), g in raw.groupby(["scenario", "detector"], sort=False):
        r = {"scenario": sc, "detector": det}
        for k in ("alert_precision", "recall", "f1", "fpr", "unique_alert_precision"):
            m, lo, hi = bootstrap_ci(list(g[k]), CFG["evaluation"]["bootstrap_iterations"])
            r[k], r[f"{k}_lo"], r[f"{k}_hi"] = round(m, 4), round(lo, 4), round(hi, 4)
        tp, fp = int(g.tp.sum()), int(g.fp.sum())
        r["pooled_precision_wilson"] = [round(x, 4) for x in wilson_ci(tp, tp + fp)]
        r["alerts_mean"] = round(g.alerts.mean(), 1)
        r["unique_alerts_mean"] = round(g.unique_alerts.mean(), 1)
        r["fp_mean"] = round(g.fp.mean(), 1)
        r["us_per_event"] = round(g.us_per_event.mean(), 1)
        agg.append(r)
    agg = pd.DataFrame(agg)
    save(agg, out / "detection_summary.csv")

    # Phân tích lỗi của biến thể (gộp mọi seed, đếm theo job)
    err = (ev.assign(kind=np.select([(ev.role == "anomalous") & ~ev.alert, (ev.role == "benign") & ev.alert],
                                    ["FN", "FP"], "ok"))
             .query("kind != 'ok'")
             .groupby(["scenario", "kind", "dataset", "job_id", "family", "status", "nearest_family"])
             .agg(events=("alert", "size"), mean_distance=("distance", "mean")).reset_index())
    save(err, out / "errors_sim_twotier.csv")
    ch = ev[ev.status == "CHANGED"]
    changed = {"changed_events": int(len(ch)),
               "changed_benign_share": round(float((ch.role == "benign").mean()), 4) if len(ch) else None,
               "changed_attribution_accuracy": round(float((ch.nearest_family == ch.family).mean()), 4) if len(ch) else None,
               "benign_new_version_events": int(((ev.role == "benign")).sum())}
    save(changed, out / "changed_status_analysis.json")

    # Quét ngưỡng τ trên validation và test (chỉ để vẽ; τ* chỉ dựa vào validation)
    # + ablation đặc trưng: mỗi biến thể trọng số được chọn lại τ* trên validation
    sweep, abl = [], []
    variants = {"configured": WEIGHTS, "uniform": {f: 1.0 for f in FEATURES}}
    for f in FEATURES:
        variants[f"drop_{f}"] = {k: (0.0 if k == f else v) for k, v in WEIGHTS.items()}
    a, b, st = CFG["detection"]["tune_grid"]
    grid = np.round(np.arange(a, b + st / 2, st), 4)
    for scenario in ("S1_temporal", "S2_random"):
        for seed in SEEDS:
            train, val, test = make_split3(df, scenario, seed)
            tr, te = records(train), records(test)
            y = (test.role == "anomalous").astype(int).tolist()
            for part, rows_ in (("validation", val), ("test", test)):
                sc_ = twotier_score(train, rows_)
                yy = (rows_.role == "anomalous").astype(int).tolist()
                for tau in grid:
                    rep = alert_report(yy, list(sc_ > tau))
                    rep.update({"scenario": scenario, "seed": seed, "tau": float(tau), "split": part})
                    sweep.append(rep)
            for vname, w in variants.items():
                t_v, _ = tau_star(train, val, w)
                dec = SimilarityTwoTier(t_v, w).fit(tr).decide_many(te)
                rep = alert_report(y, [d.alert for d in dec])
                rep.update({"scenario": scenario, "seed": seed, "variant": vname, "tau_star": t_v})
                abl.append(rep)
    sweep = pd.DataFrame(sweep)
    save(sweep, out / "tau_sweep_raw.csv")
    save(sweep.groupby(["scenario", "split", "tau"])[["alert_precision", "recall", "f1", "fpr"]].mean().round(4)
         .reset_index(), out / "tau_sweep_summary.csv")
    abl = pd.DataFrame(abl)
    save(abl, out / "ablation_raw.csv")
    save(abl.groupby(["scenario", "variant"], sort=False)[["alert_precision", "recall", "f1", "fpr", "tau_star"]]
         .mean().round(4).reset_index(), out / "ablation_summary.csv")
    return {"summary": agg[["scenario", "detector", "alert_precision", "recall", "f1", "fpr"]].to_dict("records"),
            "changed": changed}


# ============================================================== E4 phân tích theo bài báo
ABUSED_ESLD = {  # trích Bảng 2, 3, 5 và Hình 9 của Allegretta et al. (2025)
    "cloudfront.net", "amazonaws.com", "discordapp.com", "mediafire.com", "ddns.net", "weebly.com",
    "duckdns.org", "no-ip.biz", "no-ip.org", "hopto.org", "eu.org", "bitbucket.com", "bitbucket.org",
    "readme.io", "aliyuncs.com", "github.com", "githubusercontent.com", "sourceforge.net",
    "mail.ru", "netai.net", "hol.es", "comuf.com", "comxa.com", "userdrive.me", "anonfiles.com",
    "filen.io", "nirsoft.net", "winfuture.de", "flingtrainer.com", "gamedl.ru", "sharemods.com",
    "ggmania.com", "soft98.ir", "diakov.net", "zol.com.cn", "05cg.com", "glzip.com"}


def esld(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def e4(df: pd.DataFrame) -> dict:
    out = RES / "E4_paper_analogs"
    known = df[df.role.isin(["benign", "anomalous"])]
    # (a) popularity × visibility -> xác suất lành tính (tương tự Hình 4 của bài báo)
    fp_stats = (known.groupby("ja4").agg(popularity=("ja4", "size"), visibility=("source_id", "nunique"),
                                         benign=("role", lambda s: (s == "benign").mean()),
                                         datasets=("dataset", lambda s: ",".join(sorted(set(s)))))
                .reset_index())
    bins_p = [0, 1, 3, 10, np.inf]
    bins_v = [0, 1, 2, 5, np.inf]
    fp_stats["pop_bin"] = pd.cut(fp_stats.popularity, bins_p, labels=["1", "2-3", "4-10", ">10"])
    fp_stats["vis_bin"] = pd.cut(fp_stats.visibility, bins_v, labels=["1", "2", "3-5", ">5"])
    heat = (fp_stats.groupby(["pop_bin", "vis_bin"], observed=False)
            .agg(fingerprints=("ja4", "size"), benign_share=("benign", "mean")).reset_index())
    save(fp_stats, out / "fingerprint_popularity_visibility.csv")
    save(heat, out / "popularity_visibility_heatmap.csv")
    # tương quan thứ hạng giữa độ phổ biến/độ hiện diện và tính lành tính
    from scipy.stats import spearmanr
    rho_p = spearmanr(fp_stats.popularity, fp_stats.benign)
    rho_v = spearmanr(fp_stats.visibility, fp_stats.benign)
    # (b) CTI: blocklist SSLBL JA3
    sslbl, bl = load_sslbl()
    bl["first_year"] = bl.firstseen.str[:4]
    bl["last_year"] = bl.lastseen.str[:4]
    hits = df[df.ja3.isin(sslbl)][["dataset", "pcap", "family", "app", "version", "role", "ja3"]]
    hits = hits.merge(bl[["ja3_md5", "reason", "firstseen", "lastseen"]], left_on="ja3", right_on="ja3_md5")
    save(hits, out / "sslbl_hits.csv")
    cti = {"sslbl_entries": int(len(bl)), "sslbl_reasons": bl.reason.value_counts().head(10).to_dict(),
           "sslbl_lastseen_year_dist": bl.last_year.value_counts().sort_index().to_dict(),
           "hits_total": int(len(hits)), "hits_by_role": hits.role.value_counts().to_dict(),
           "hits_by_family": hits.family.value_counts().to_dict()}
    # (c) CSDL JA4+ (FoxIO) còn nhận diện được client LAB mới không (CTI "lão hoá")
    j4 = pd.read_csv(ROOT / "data/raw/ja4/ja4plus-mapping.csv", dtype=str).fillna("")
    j4 = j4[j4.ja4 != ""]
    j4["label"] = (j4.Application + " " + j4.Library).str.strip()
    j4map = dict(zip(j4.ja4, j4.label))
    lab = df[df.dataset == "lab"].copy()
    lab["ja4db"] = lab.ja4.map(j4map).fillna("")
    lab["ja4db_b_match"] = lab.ja4_ab.str.split("_").str[1].isin(set(j4.ja4.str.split("_").str[1]))
    cov = (lab.groupby(["job_id", "family", "version", "role"])
              .agg(sessions=("ja4", "size"), exact_ja4db=("ja4db", lambda s: (s != "").mean()),
                   ja4db_label=("ja4db", lambda s: ";".join(sorted(set(x for x in s if x)))),
                   cipherhash_in_db=("ja4db_b_match", "mean")).reset_index())
    save(cov, out / "ja4db_coverage_lab.csv")
    # (d) SNI thuộc "abused services" trong bài báo
    s = df[df.sni != ""].copy()
    s["esld"] = s.sni.map(esld)
    ab = s[s.esld.isin(ABUSED_ESLD)][["dataset", "pcap", "sni", "esld", "family", "app", "role", "ja4"]]
    save(ab, out / "abused_service_sni.csv")
    summary = {"spearman_popularity_benign": [round(rho_p.statistic, 3), float(rho_p.pvalue)],
               "spearman_visibility_benign": [round(rho_v.statistic, 3), float(rho_v.pvalue)],
               "cti": cti,
               "ja4db_exact_coverage_lab_benign": round(float(
                   cov[cov.role == "benign"].eval("exact_ja4db * sessions").sum() /
                   cov[cov.role == "benign"].sessions.sum()), 3),
               "abused_service_sessions": int(len(ab)),
               "abused_service_esld": ab.esld.value_counts().to_dict()}
    save(summary, out / "summary.json")
    return summary


# ============================================================== E5 chi phí
def e5(df: pd.DataFrame) -> dict:
    out = RES / "E5_cost"
    rows = []
    recs = records(df)
    profiles, _ = unique_profiles(recs)
    for n in (25, 50, 75, len(profiles)):
        n = min(n, len(profiles))
        times = []
        for seed in SEEDS[:3]:
            rng = np.random.default_rng(seed)
            idx = rng.choice(len(profiles), n, replace=False)
            sub = [profiles[i] for i in idx]
            t0 = time.perf_counter()
            pairwise(sub, WEIGHTS)
            times.append(time.perf_counter() - t0)
        rows.append({"op": "pairwise_distance", "n_profiles": n, "seconds_mean": float(np.mean(times)),
                     "seconds_std": float(np.std(times))})
    for m in ("ja3", "ja4", "hier"):
        times = []
        for _ in range(3):
            t0 = time.perf_counter()
            cluster(recs, m, threshold=TAU, weights=WEIGHTS)
            times.append(time.perf_counter() - t0)
        rows.append({"op": f"cluster_{m}", "n_profiles": len(recs), "seconds_mean": float(np.mean(times)),
                     "seconds_std": float(np.std(times))})
    res = pd.DataFrame(rows)
    save(res, out / "cost.csv")
    return {"unique_profiles": len(profiles), "rows": res.round(5).to_dict("records")}


# ============================================================== main
def manifest(done: dict) -> dict:
    data = (ROOT / "data/processed/clienthellos_all.csv").read_bytes()
    try:
        pkgs = subprocess.run([sys.executable, "-m", "pip", "freeze"], capture_output=True, text=True).stdout
    except Exception:  # noqa: BLE001
        pkgs = ""
    return {"ja3lab_version": __version__, "python": platform.python_version(),
            "platform": platform.platform(), "processor": platform.processor(),
            "config_sha256": hashlib.sha256((ROOT / "config/experiment.yaml").read_bytes()).hexdigest(),
            "dataset_sha256": hashlib.sha256(data).hexdigest(), "seeds": SEEDS,
            "finished_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "experiments": list(done), "pip_freeze_lines": len(pkgs.splitlines())}


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    import warnings
    warnings.filterwarnings("ignore")
    want = [a.upper() for a in sys.argv[1:]] or ["E1", "E2", "E3", "E4", "E5"]
    df = load()
    done = {}
    for name, fn in (("E1", e1), ("E2", e2), ("E3", e3), ("E4", e4), ("E5", e5)):
        if name in want:
            t0 = time.perf_counter()
            done[name] = fn(df)
            print(f"== {name} ({time.perf_counter() - t0:.1f}s)")
            print(json.dumps(done[name], ensure_ascii=False, default=str)[:1500])
    save(manifest(done), RES / "run_manifest.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
