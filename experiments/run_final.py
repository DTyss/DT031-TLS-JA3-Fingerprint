"""Đánh giá bổ sung theo hướng dẫn báo cáo cuối kỳ.

  F1  Thống kê dữ liệu: nguồn, kích thước, độ dài ClientHello, phân bố theo họ client
  F2  Khử trùng lặp theo ngưỡng tương đồng (cách làm của CD-HIT, ngưỡng 0,9 / 0,8 / 0,7)
      + kiểm tra rò rỉ giữa tập huấn luyện và tập kiểm thử
  F3  So sánh với 10 mô hình đối chứng trên cùng cách chia train / validation / test (2 kịch bản x 5 seed).
      Ngưỡng của bộ hai tầng và của 5 mô hình học máy được chọn trên validation theo cùng một quy tắc
      rồi khoá lại khi test. Accuracy, Precision, Recall, F1, FPR, AUROC, AUPRC, ma trận nhầm lẫn, McNemar,
      bootstrap ghép cặp 2000 lần (khoảng tin cậy 95% của chênh lệch); thêm đánh giá nghiêm ngặt chỉ trên
      profile duy nhất của client mới
  F4  Giải thích mô hình bằng giá trị Shapley (SHAP) theo 6 nhóm đặc trưng
  F5  Phân tích quá khớp và độ bền: đường cong học theo tỉ lệ huấn luyện, ngưỡng của mô hình học máy chọn
      trên validation so với ngưỡng phân vị điểm huấn luyện, FPR trên client đã học so với client mới,
      độ dao động giữa các seed

Dùng:  python experiments/run_final.py          (chạy tất cả)
       python experiments/run_final.py F5       (chỉ chạy một bước)
Ra:    experiments/results/F_final/...
"""
from __future__ import annotations

import itertools
import json
import sys
import time
import warnings
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.stats import binomtest, rankdata
from sklearn.decomposition import PCA
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.neighbors import LocalOutlierFactor, NearestNeighbors
from sklearn.svm import OneClassSVM

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "experiments"))
import run_experiments as R  # noqa: E402
from ja3lab.detection import SimilarityTwoTier, build_detectors, run_detector  # noqa: E402
from ja3lab.similarity import FEATURES, cross, jaccard, profile_from_row  # noqa: E402

OUT = R.RES / "F_final"
SIM_THRESHOLDS = (1.0, 0.9, 0.8, 0.7)
ML = ("iforest", "ocsvm", "lof", "knn", "pca")
NAMES = {"ja3_novel": "JA3 mới", "ja3_rare": "JA3 hiếm", "ja3n_novel": "JA3N mới", "ja4_novel": "JA4 mới",
         "cti_sslbl": "Danh sách chặn SSLBL", "iforest": "Isolation Forest", "ocsvm": "One-Class SVM",
         "lof": "LOF", "knn": "k-NN (k = 5)", "pca": "PCA tái tạo", "sim_twotier": "Hai tầng (đề xuất)",
         "sim_fixed": "Hai tầng, τ = 0,25 chốt trước (tham khảo)"}
BASELINES = [k for k in NAMES if k not in ("sim_twotier", "sim_fixed")]
BOOT = R.CFG["evaluation"]["bootstrap_iterations"]


# ============================================================== F1 thống kê dữ liệu
def f1(df: pd.DataFrame) -> dict:
    g = df.groupby("dataset")
    stats = pd.DataFrame({
        "clienthello": g.size(), "profile_duy_nhat": g.profile_key.nunique(),
        "lanh_tinh": g.apply(lambda x: int((x.role == "benign").sum())),
        "bat_thuong": g.apply(lambda x: int((x.role == "anomalous").sum())),
        "chua_ro": g.apply(lambda x: int((x.role == "unknown").sum())),
        "ch_len_min": g.ch_len.min(), "ch_len_trung_vi": g.ch_len.median(), "ch_len_max": g.ch_len.max(),
        "cipher_trung_vi": g.n_ciphers.median(), "extension_trung_vi": g.n_extensions.median()}).reset_index()
    R.save(stats, OUT / "data_stats.csv")
    lab = df[df.dataset == "lab"]
    fam = lab.groupby(["family", "role"]).agg(phien=("session_id", "nunique"), clienthello=("ja3", "size"),
                                              profile=("profile_key", "nunique")).reset_index()
    R.save(fam, OUT / "lab_families.csv")
    return {"datasets": stats.to_dict("records")}


# ============================================================== F2 khử trùng lặp kiểu CD-HIT
def greedy_cluster(profiles: list, sim_thr: float) -> list[int]:
    """Gom profile theo cách của CD-HIT: xét profile dài trước, gán vào đại diện đầu tiên có
    độ tương đồng >= ngưỡng, nếu không thì profile đó thành đại diện mới."""
    size = [sum(len(s) for s in p) for p in profiles]
    order = sorted(range(len(profiles)), key=lambda i: -size[i])
    reps: list[int] = []
    assign = [-1] * len(profiles)
    for i in order:
        if reps:
            d = cross([profiles[i]], [profiles[r] for r in reps], R.WEIGHTS)[0]
            j = int(np.argmin(d))
            if 1.0 - d[j] >= sim_thr - 1e-12:
                assign[i] = reps[j]
                continue
        reps.append(i)
        assign[i] = i
    return assign


def f2(df: pd.DataFrame) -> dict:
    keys = list(dict.fromkeys(df.profile_key))
    prof = {k: profile_from_row(r) for k, r in zip(df.profile_key, R.records(df)) if True}
    plist = [prof[k] for k in keys]
    rows, member = [], {}
    for thr in SIM_THRESHOLDS:
        assign = greedy_cluster(plist, thr)
        rep_of = dict(zip(keys, (keys[a] for a in assign)))
        member[thr] = rep_of
        d = df.assign(rep=df.profile_key.map(rep_of))
        roles = d[d.role != "unknown"].groupby("rep").role.nunique()
        for ds, g in list(d.groupby("dataset")) + [("tất cả", d)]:
            rows.append({"nguong": thr, "dataset": ds, "clienthello": len(g), "dai_dien": g.rep.nunique(),
                         "dai_dien_lanh_tinh": g[g.role == "benign"].rep.nunique(),
                         "dai_dien_bat_thuong": g[g.role == "anomalous"].rep.nunique()})
        rows[-1]["cum_tron_nhan"] = int((roles > 1).sum())
    tab = pd.DataFrame(rows)
    R.save(tab, OUT / "dedup_thresholds.csv")

    # rò rỉ: phiên kiểm thử có profile giống hệt / gần giống (>= 0,9) một profile huấn luyện
    leak, vleak = [], []
    for scenario in ("S1_temporal", "S2_random"):
        for seed in R.SEEDS:
            train, val, test = R.make_split3(df, scenario, seed)
            # kiểm tra sau khi chia: phiên bất thường của test có trùng hay gần giống phiên bất thường của validation
            va = [profile_from_row(r) for r in R.records(val[val.role == "anomalous"])]
            ta = [profile_from_row(r) for r in R.records(test[test.role == "anomalous"])]
            dv = cross(list(dict.fromkeys(ta)), list(dict.fromkeys(va)), R.WEIGHTS).min(axis=1)
            m = dict(zip(dict.fromkeys(ta), dv))
            dd = np.array([m[p] for p in ta])
            vleak.append({"scenario": scenario, "seed": seed, "n_test_anom": len(ta), "n_val_anom": len(va),
                          "trung_hoan_toan": float((dd == 0).mean()), "gan_giong_0_9": float((dd <= 0.1).mean()),
                          "d_min": float(dd.min())})
            tp = list(dict.fromkeys(profile_from_row(r) for r in R.records(train)))
            for role, g in test.groupby("role"):
                gp = [profile_from_row(r) for r in R.records(g)]
                uq = list(dict.fromkeys(gp))
                dmin = cross(uq, tp, R.WEIGHTS).min(axis=1) if tp else np.ones(len(uq))
                m = dict(zip(uq, dmin))
                dd = np.array([m[p] for p in gp])
                leak.append({"scenario": scenario, "seed": seed, "role": role, "n": len(gp),
                             "trung_hoan_toan": float((dd == 0).mean()), "gan_giong_0_9": float((dd <= 0.1).mean())})
    leak = pd.DataFrame(leak)
    R.save(leak, OUT / "leakage_raw.csv")
    ls = leak.groupby(["scenario", "role"])[["trung_hoan_toan", "gan_giong_0_9"]].mean().round(3).reset_index()
    R.save(ls, OUT / "leakage_summary.csv")
    vleak = pd.DataFrame(vleak)
    R.save(vleak, OUT / "leakage_val_test.csv")
    json.dump({str(k): v for k, v in member[0.9].items()}, open(OUT / "rep_0_9.json", "w"), indent=0)
    return {"dedup": tab[tab.dataset == "tất cả"].to_dict("records"), "leakage": ls.to_dict("records"),
            "val_test_anomaly_leak": vleak.groupby("scenario").agg(
                trung_hoan_toan_max=("trung_hoan_toan", "max"), gan_giong_0_9_max=("gan_giong_0_9", "max"),
                d_min=("d_min", "min")).round(3).reset_index().to_dict("records")}


# ============================================================== F3 mô hình đối chứng
def onehot(train: list[dict], test: list[dict]) -> tuple[np.ndarray, np.ndarray]:
    """Vector nhị phân theo từ vựng của tập huấn luyện + số giá trị chưa từng thấy ở mỗi nhóm."""
    tp = [profile_from_row(r) for r in train]
    vocab = [sorted(set().union(*[p[i] for p in tp])) for i in range(len(FEATURES))]
    index = [{v: j for j, v in enumerate(vs)} for vs in vocab]
    width = sum(len(v) for v in vocab) + len(FEATURES)

    def vec(p):
        x = np.zeros(width)
        off = 0
        for i, s in enumerate(p):
            for v in s:
                if v in index[i]:
                    x[off + index[i][v]] = 1.0
            off += len(vocab[i])
        for i, s in enumerate(p):
            x[off + i] = len([v for v in s if v not in index[i]])
        return x
    return np.array([vec(p) for p in tp]), np.array([vec(profile_from_row(r)) for r in test])


def ml_scores(name: str, xtr: np.ndarray, xte: np.ndarray, seed: int) -> tuple[np.ndarray, np.ndarray]:
    """Điểm bất thường (càng lớn càng lạ) trên tập huấn luyện và tập kiểm thử."""
    if name == "iforest":
        m = IsolationForest(n_estimators=200, random_state=seed).fit(xtr)
        return -m.score_samples(xtr), -m.score_samples(xte)
    if name == "ocsvm":
        m = OneClassSVM(kernel="rbf", gamma="scale", nu=0.05).fit(xtr)
        return -m.decision_function(xtr), -m.decision_function(xte)
    if name == "lof":
        m = LocalOutlierFactor(n_neighbors=min(10, len(xtr) - 1), novelty=True).fit(xtr)
        return -m.score_samples(xtr), -m.score_samples(xte)
    if name == "knn":
        m = NearestNeighbors(n_neighbors=min(6, len(xtr))).fit(xtr)
        dtr = m.kneighbors(xtr)[0][:, 1:].mean(axis=1)          # bỏ chính nó
        dte = m.kneighbors(xte, n_neighbors=min(5, len(xtr)))[0].mean(axis=1)
        return dtr, dte
    if name == "pca":
        m = PCA(n_components=0.95, random_state=seed).fit(xtr)
        rec = lambda x: ((x - m.inverse_transform(m.transform(x))) ** 2).sum(axis=1)
        return rec(xtr), rec(xte)
    raise ValueError(name)


def metrics(y: np.ndarray, alert: np.ndarray, score: np.ndarray) -> dict:
    tp, fp = int((alert & (y == 1)).sum()), int((alert & (y == 0)).sum())
    fn, tn = int((~alert & (y == 1)).sum()), int((~alert & (y == 0)).sum())
    prec = tp / (tp + fp) if tp + fp else float("nan")
    rec = tp / (tp + fn) if tp + fn else float("nan")
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "accuracy": (tp + tn) / len(y), "precision": prec,
            "recall": rec, "f1": 2 * prec * rec / (prec + rec) if tp else 0.0, "fpr": fp / (fp + tn) if fp + tn else float("nan"),
            "auroc": roc_auc_score(y, score) if 0 < y.sum() < len(y) else float("nan"),
            "auprc": average_precision_score(y, score) if 0 < y.sum() < len(y) else float("nan")}


def run_all(train: pd.DataFrame, val: pd.DataFrame, test: pd.DataFrame, seed: int, dets: dict,
            quantiles: tuple = ()) -> tuple[dict, dict, dict]:
    """Chạy mọi mô hình. Mô hình có ngưỡng được chọn ngưỡng trên validation (R.tune_threshold) rồi áp
    nguyên ngưỡng đó lên test. Trả về cảnh báo và điểm trên test, cùng thông tin ngưỡng."""
    tr, te = R.records(train), R.records(test)
    yv = (val.role == "anomalous").astype(int).to_numpy()
    alerts, scores, info = {}, {}, {}
    for name, fac in dets.items():
        if name == "sim_twotier":
            continue
        dec = run_detector(fac, tr, te)
        alerts[name] = np.array([d.alert for d in dec])
        scores[name] = alerts[name].astype(float)
    sv, st = R.twotier_score(train, val), R.twotier_score(train, test)
    tau, vf1 = R.tune_threshold(sv, yv)
    scores["sim_twotier"], alerts["sim_twotier"] = st, st > tau
    info["sim_twotier"] = {"threshold": tau, "val_f1": vf1}
    scores["sim_fixed"], alerts["sim_fixed"] = st, st > R.TAU
    info["sim_fixed"] = {"threshold": R.TAU, "val_f1": float("nan")}
    xtr, xv = onehot(tr, R.records(val))
    _, xte = onehot(tr, te)
    for name in ML:
        s_tr, s_v = ml_scores(name, xtr, xv, seed)
        _, s_te = ml_scores(name, xtr, xte, seed)
        thr, f = R.tune_threshold(s_v, yv)
        scores[name], alerts[name] = s_te, s_te > thr
        info[name] = {"threshold": thr, "val_f1": f}
        for q in quantiles:                       # ngưỡng theo phân vị điểm huấn luyện, chỉ để so sánh
            alerts[f"{name}@q{q}"] = s_te > np.quantile(s_tr, q)
    return alerts, scores, info


def fast_auroc(y: np.ndarray, s: np.ndarray) -> float:
    n1 = int(y.sum())
    n0 = len(y) - n1
    r = rankdata(s)
    return float((r[y == 1].sum() - n1 * (n1 + 1) / 2) / (n1 * n0))


def fast_auprc(y: np.ndarray, s: np.ndarray) -> float:
    """Average precision, cùng cách tính với sklearn (gộp các điểm bằng nhau)."""
    o = np.argsort(-s, kind="mergesort")
    ss, yy = s[o], y[o]
    last = np.r_[np.flatnonzero(np.diff(ss)), len(ss) - 1]
    tps = np.cumsum(yy)[last]
    prec = tps / (last + 1)
    rec = tps / tps[-1]
    return float(np.sum(np.diff(np.r_[0.0, rec]) * prec))


def boot_metrics(y: np.ndarray, a: np.ndarray, s: np.ndarray) -> np.ndarray:
    tp = int((a & (y == 1)).sum())
    f1 = 2 * tp / (a.sum() + y.sum()) if tp else 0.0
    return np.array([f1, float((a == y.astype(bool)).mean()), fast_auroc(y, s), fast_auprc(y, s)])


BOOT_METRICS = ("f1", "accuracy", "auroc", "auprc")


def paired_bootstrap(keep: list, models: list, ref: str = "sim_twotier") -> tuple[pd.DataFrame, pd.DataFrame]:
    """Bootstrap ghép cặp, lấy mẫu lại có phân tầng theo nhãn trên tập test của từng seed; mọi mô hình
    dùng chung một mẫu lại. Mỗi vòng lấy trung bình 5 seed, nên khoảng tin cậy là của giá trị trung bình 5 seed."""
    rng = np.random.default_rng(20261206)
    ci_rows, diff_rows = [], []
    for scenario in ("S1_temporal", "S2_random"):
        runs = [k for k in keep if k[0] == scenario]
        obs = np.zeros((len(models), len(BOOT_METRICS)))
        dist = np.zeros((BOOT, len(models), len(BOOT_METRICS)))
        for _, _, y, alerts, scores in runs:
            obs += np.array([boot_metrics(y, alerts[m], scores[m]) for m in models]) / len(runs)
            pos, neg = np.flatnonzero(y == 1), np.flatnonzero(y == 0)
            for b in range(BOOT):
                idx = np.r_[rng.choice(pos, len(pos)), rng.choice(neg, len(neg))]
                yb = y[idx]
                dist[b] += np.array([boot_metrics(yb, alerts[m][idx], scores[m][idx]) for m in models]) / len(runs)
        ir = models.index(ref)
        for i, m in enumerate(models):
            for j, k in enumerate(BOOT_METRICS):
                lo, hi = np.percentile(dist[:, i, j], [2.5, 97.5])
                ci_rows.append({"scenario": scenario, "model": m, "metric": k, "value": obs[i, j], "lo": lo, "hi": hi})
                if m == ref:
                    continue
                d = dist[:, ir, j] - dist[:, i, j]
                lo, hi = np.percentile(d, [2.5, 97.5])
                diff_rows.append({"scenario": scenario, "vs": m, "metric": k, "diff": obs[ir, j] - obs[i, j],
                                  "lo": lo, "hi": hi, "p_le_0": float((d <= 0).mean()), "ci_excludes_0": bool(lo > 0 or hi < 0)})
    return pd.DataFrame(ci_rows).round(4), pd.DataFrame(diff_rows).round(4)


def f3(df: pd.DataFrame) -> dict:
    sslbl, _ = R.load_sslbl()
    dets = build_detectors(R.CFG, sslbl)
    rows, mcn, strict, keep = [], [], [], []
    for scenario in ("S1_temporal", "S2_random"):
        for seed in R.SEEDS:
            train, val, test = R.make_split3(df, scenario, seed)
            y = (test.role == "anomalous").astype(int).to_numpy()
            alerts, scores, info = run_all(train, val, test, seed, dets)
            keep.append((scenario, seed, y, alerts, scores))
            for name in NAMES:
                m = metrics(y, alerts[name], scores[name])
                m.update({"scenario": scenario, "seed": seed, "model": name, "n_val": len(val), "n_test": len(test),
                          "threshold": info.get(name, {}).get("threshold", float("nan")),
                          "val_f1": info.get(name, {}).get("val_f1", float("nan"))})
                rows.append(m)
            right = alerts["sim_twotier"] == y.astype(bool)
            for name in BASELINES:
                other = alerts[name] == y.astype(bool)
                n01, n10 = int((right & ~other).sum()), int((~right & other).sum())
                p = binomtest(n01, n01 + n10, 0.5).pvalue if n01 + n10 else 1.0
                mcn.append({"scenario": scenario, "seed": seed, "vs": name, "n01": n01, "n10": n10, "p": p})
            # Đánh giá nghiêm ngặt: bỏ phiên giữ lại của client đã học, mỗi profile chỉ tính một lần
            train_jobs = set(train.job_id)
            t2 = test[~test.job_id.isin(train_jobs) | (test.role == "anomalous") | (test.dataset != "lab")]
            t2 = t2.drop_duplicates(subset=["profile_key", "role"])
            y2 = (t2.role == "anomalous").astype(int).to_numpy()
            a2, s2, _ = run_all(train, val, t2, seed, dets)
            for name in NAMES:
                m = metrics(y2, a2[name], s2[name])
                m.update({"scenario": scenario, "seed": seed, "model": name, "n_test": len(t2)})
                strict.append(m)
    raw, mcn, strict = pd.DataFrame(rows), pd.DataFrame(mcn), pd.DataFrame(strict)
    R.save(raw, OUT / "baselines_raw.csv")
    R.save(mcn, OUT / "baselines_mcnemar.csv")
    R.save(strict, OUT / "baselines_strict_raw.csv")
    cols = ["accuracy", "precision", "recall", "f1", "fpr", "auroc", "auprc", "val_f1", "threshold"]
    summ = raw.groupby(["scenario", "model"], sort=False)[cols].mean().round(3).reset_index()
    cm = raw.groupby(["scenario", "model"], sort=False)[["tp", "fp", "fn", "tn"]].sum().reset_index()
    summ = summ.merge(cm, on=["scenario", "model"])
    sig = (mcn.assign(sig=mcn.p < 0.05).groupby(["scenario", "vs"]).sig.sum().astype(int)
           .reset_index().rename(columns={"vs": "model", "sig": "mcnemar_seed_p_lt_0_05"}))
    summ = summ.merge(sig, on=["scenario", "model"], how="left")
    R.save(summ, OUT / "baselines_summary.csv")
    ssum = strict.groupby(["scenario", "model"], sort=False)[cols[:7] + ["n_test"]].mean().round(3).reset_index()
    R.save(ssum, OUT / "baselines_strict_summary.csv")
    tau = raw[raw.model == "sim_twotier"][["scenario", "seed", "threshold", "val_f1", "f1", "recall", "fpr", "n_val", "n_test"]]
    R.save(tau.rename(columns={"threshold": "tau_star", "f1": "test_f1", "recall": "test_recall", "fpr": "test_fpr"}),
           OUT / "tau_star.csv")
    t0 = time.perf_counter()
    ci, diff = paired_bootstrap(keep, list(NAMES))
    R.save(ci, OUT / "bootstrap_ci.csv")
    R.save(diff, OUT / "bootstrap_paired.csv")
    print(f"   bootstrap {BOOT} vòng: {time.perf_counter() - t0:.1f}s")
    return {"summary": summ.to_dict("records"), "strict": ssum.to_dict("records"),
            "tau_star": tau.to_dict("records"), "bootstrap_paired": diff.to_dict("records")}


# ============================================================== F4 giải thích bằng giá trị Shapley
def shapley(p, train_profiles: list) -> np.ndarray:
    """Giá trị Shapley chính xác của điểm bất thường d(x) theo 6 nhóm đặc trưng.
    v(S) = khoảng cách nhỏ nhất tới hồ sơ nền khi chỉ các nhóm trong S được so sánh."""
    tot = sum(R.WEIGHTS[f] for f in FEATURES)
    per = np.array([[R.WEIGHTS[f] * (1 - jaccard(a, b)) / tot for f, a, b in zip(FEATURES, p, q)]
                    for q in train_profiles])                      # (số hồ sơ, 6)
    n = len(FEATURES)
    v = {}
    for k in range(n + 1):
        for S in itertools.combinations(range(n), k):
            v[S] = float(per[:, list(S)].sum(axis=1).min()) if S else 0.0
    phi = np.zeros(n)
    fact = [1, 1, 2, 6, 24, 120, 720]
    for i in range(n):
        for k in range(n):
            for S in itertools.combinations([j for j in range(n) if j != i], k):
                w = fact[k] * fact[n - k - 1] / fact[n]
                phi[i] += w * (v[tuple(sorted(S + (i,)))] - v[S])
    return phi


def f4(df: pd.DataFrame) -> dict:
    rows = []
    for scenario in ("S1_temporal", "S2_random"):
        train, val, test = R.make_split3(df, scenario, 0)
        tau, _ = R.tau_star(train, val)
        tprof = list(dict.fromkeys(profile_from_row(r) for r in R.records(train)))
        dec = run_detector(lambda: SimilarityTwoTier(tau, R.WEIGHTS), R.records(train), R.records(test))
        seen = set()
        for r, d in zip(R.records(test), dec):
            key = (r["profile_key"], r["role"])
            if d.status == "KNOWN" or key in seen:
                continue
            seen.add(key)
            phi = shapley(profile_from_row(r), tprof)
            rows.append({"scenario": scenario, "tau_star": round(tau, 4), "status": d.status, "role": r["role"],
                         "client": r.get("job_id") or r["pcap"], "family": r["family"], "distance": round(d.score, 4),
                         **{f: round(x, 4) for f, x in zip(FEATURES, phi)}})
    sh = pd.DataFrame(rows)
    R.save(sh, OUT / "shap_values.csv")
    summ = sh.groupby(["scenario", "status"])[list(FEATURES)].mean().round(4).reset_index()
    R.save(summ, OUT / "shap_summary.csv")
    return {"summary": summ.to_dict("records")}


# ============================================================== F5 độ bền của kết luận
ROBUST = ("ja4_novel", "iforest", "ocsvm", "lof", "knn", "pca", "sim_twotier")


def f5(df: pd.DataFrame) -> dict:
    """Phân tích quá khớp và độ bền: đường cong học theo tỉ lệ huấn luyện (S2), độ nhạy theo ngưỡng
    phân vị của mô hình học máy, khoảng cách giữa FPR trên phiên mới của client đã học và trên client mới,
    độ lệch chuẩn giữa các seed."""
    sslbl, _ = R.load_sslbl()
    dets = build_detectors(R.CFG, sslbl)
    s2cfg = R.CFG["scenarios"]["S2_random"]
    old = s2cfg["train_fraction"]
    lc = []
    try:
        for frac in (0.2, 0.4, 0.6, 0.8):
            s2cfg["train_fraction"] = frac
            for seed in R.SEEDS:
                train, val, test = R.make_split3(df, "S2_random", seed)
                y = (test.role == "anomalous").astype(int).to_numpy()
                alerts, scores, _ = run_all(train, val, test, seed, dets)
                for name in ROBUST:
                    m = metrics(y, alerts[name], scores[name])
                    m.update({"train_fraction": frac, "seed": seed, "model": name,
                              "train_jobs": train.job_id.nunique(), "n_train": len(train)})
                    lc.append(m)
    finally:
        s2cfg["train_fraction"] = old
    lc = pd.DataFrame(lc)
    R.save(lc, OUT / "robust_learning_curve_raw.csv")
    lcs = (lc.groupby(["train_fraction", "model"], sort=False)
           .agg(f1=("f1", "mean"), f1_std=("f1", "std"), fpr=("fpr", "mean"), recall=("recall", "mean"),
                auroc=("auroc", "mean"), train_jobs=("train_jobs", "mean")).round(3).reset_index())
    R.save(lcs, OUT / "robust_learning_curve.csv")

    qs, gap = [], []
    for scenario in ("S1_temporal", "S2_random"):
        for seed in R.SEEDS:
            train, val, test = R.make_split3(df, scenario, seed)
            y = (test.role == "anomalous").astype(int).to_numpy()
            alerts, scores, _ = run_all(train, val, test, seed, dets, quantiles=(0.90, 0.95, 0.99))
            for name in ML:
                for q, a in [(0.90, alerts[f"{name}@q0.9"]), (0.95, alerts[f"{name}@q0.95"]),
                             (0.99, alerts[f"{name}@q0.99"]), ("validation", alerts[name])]:
                    m = metrics(y, a, scores[name])
                    m.update({"scenario": scenario, "seed": seed, "model": name, "quantile": q})
                    qs.append(m)
            known = (test.role == "benign").to_numpy() & test.job_id.isin(set(train.job_id)).to_numpy()
            new = (test.role == "benign").to_numpy() & ~test.job_id.isin(set(train.job_id)).to_numpy()
            for name in ROBUST:
                a = alerts[name]
                gap.append({"scenario": scenario, "seed": seed, "model": name,
                            "fpr_client_da_hoc": a[known].mean() if known.any() else float("nan"),
                            "fpr_client_moi": a[new].mean() if new.any() else float("nan"),
                            "n_da_hoc": int(known.sum()), "n_moi": int(new.sum())})
    qs, gap = pd.DataFrame(qs), pd.DataFrame(gap)
    qss = qs.groupby(["scenario", "model", "quantile"], sort=False)[["precision", "recall", "f1", "fpr"]].mean().round(3).reset_index()
    gps = gap.groupby(["scenario", "model"], sort=False)[["fpr_client_da_hoc", "fpr_client_moi", "n_da_hoc", "n_moi"]].mean().round(3).reset_index()
    R.save(qss, OUT / "robust_quantile.csv")
    R.save(gps, OUT / "robust_gap.csv")

    raw = pd.read_csv(OUT / "baselines_raw.csv")
    sd = raw.groupby(["scenario", "model"], sort=False)[["accuracy", "f1", "auroc", "auprc"]].agg(["mean", "std", "min", "max"]).round(3)
    sd.columns = ["_".join(c) for c in sd.columns]
    sd = sd.reset_index()
    R.save(sd, OUT / "baselines_seed_spread.csv")
    return {"learning_curve": lcs.to_dict("records"), "quantile": qss.to_dict("records"), "gap": gps.to_dict("records")}


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    warnings.filterwarnings("ignore")
    OUT.mkdir(parents=True, exist_ok=True)
    df = R.load()
    steps = (("F1", f1), ("F2", f2), ("F3", f3), ("F4", f4), ("F5", f5))
    only = set(sys.argv[1:])                      # vd: python experiments/run_final.py F5
    summary = OUT / "summary.json"
    done = json.loads(summary.read_text(encoding="utf-8")) if only and summary.exists() else {}
    for name, fn in steps:
        if only and name not in only:
            continue
        t0 = time.perf_counter()
        done[name] = fn(df)
        print(f"== {name} ({time.perf_counter() - t0:.1f}s)")
        print(json.dumps(done[name], ensure_ascii=False, default=str)[:1800])
    R.save(done, summary)
    return 0


if __name__ == "__main__":
    sys.exit(main())
