"""Metric đánh giá: purity gom cụm, drift fingerprint, alert precision, khoảng tin cậy."""
from __future__ import annotations

from collections import Counter, defaultdict
from typing import Sequence

import numpy as np
from sklearn import metrics as skm


# ------------------------------------------------------------------ gom cụm
def purity(labels_true: Sequence, clusters: Sequence) -> float:
    """Tỉ lệ mẫu thuộc nhãn chiếm đa số trong cụm của nó (Manning et al., 2008)."""
    by_c: dict = defaultdict(Counter)
    for t, c in zip(labels_true, clusters):
        by_c[c][t] += 1
    return sum(cnt.most_common(1)[0][1] for cnt in by_c.values()) / len(labels_true)


def inverse_purity(labels_true: Sequence, clusters: Sequence) -> float:
    """Purity khi đổi vai trò: mỗi nhãn bị xé ra bao nhiêu cụm (phạt tách vụn)."""
    return purity(clusters, labels_true)


def cluster_report(labels_true: Sequence, clusters: Sequence) -> dict:
    p, ip = purity(labels_true, clusters), inverse_purity(labels_true, clusters)
    return {
        "purity": p,
        "inverse_purity": ip,
        "f_purity": 2 * p * ip / (p + ip) if p + ip else 0.0,
        "homogeneity": skm.homogeneity_score(labels_true, clusters),
        "completeness": skm.completeness_score(labels_true, clusters),
        "v_measure": skm.v_measure_score(labels_true, clusters),
        "ari": skm.adjusted_rand_score(labels_true, clusters),
        "nmi": skm.normalized_mutual_info_score(labels_true, clusters),
        "n_clusters": int(len(set(clusters))),
        "n_labels": int(len(set(labels_true))),
    }


# ------------------------------------------------------------------ phát hiện
def alert_report(y_true: Sequence[int], alerts: Sequence[bool],
                 keys: Sequence[str] | None = None) -> dict:
    y = np.asarray(y_true, dtype=int)
    a = np.asarray(alerts, dtype=bool)
    tp = int((a & (y == 1)).sum())
    fp = int((a & (y == 0)).sum())
    fn = int((~a & (y == 1)).sum())
    tn = int((~a & (y == 0)).sum())
    prec = tp / (tp + fp) if tp + fp else float("nan")
    rec = tp / (tp + fn) if tp + fn else float("nan")
    out = {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "alert_precision": prec, "recall": rec,
           "f1": 2 * prec * rec / (prec + rec) if tp else 0.0,
           "fpr": fp / (fp + tn) if fp + tn else float("nan"),
           "alerts": int(a.sum())}
    if keys is not None:                       # cảnh báo sau khi gộp theo fingerprint
        uk = {}
        for k, yy, aa in zip(keys, y, a):
            if aa:
                uk.setdefault(k, yy)
        out["unique_alerts"] = len(uk)
        out["unique_alert_precision"] = (sum(uk.values()) / len(uk)) if uk else float("nan")
    return out


# ------------------------------------------------------------------ drift
def session_stability(values: Sequence[str]) -> tuple[int, float]:
    """(số fingerprint khác nhau, tỉ lệ phiên mang fingerprint phổ biến nhất)."""
    c = Counter(values)
    return len(c), c.most_common(1)[0][1] / len(values)


# ------------------------------------------------------------------ thống kê
def bootstrap_ci(values: Sequence[float], iters: int = 2000, level: float = 0.95,
                 seed: int = 0) -> tuple[float, float, float]:
    v = np.asarray([x for x in values if not np.isnan(x)], dtype=float)
    if v.size == 0:
        return float("nan"), float("nan"), float("nan")
    if v.size == 1:
        return float(v[0]), float(v[0]), float(v[0])
    rng = np.random.default_rng(seed)
    means = rng.choice(v, size=(iters, v.size), replace=True).mean(axis=1)
    lo, hi = np.quantile(means, [(1 - level) / 2, 1 - (1 - level) / 2])
    return float(v.mean()), float(lo), float(hi)


def wilson_ci(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """Khoảng tin cậy Wilson cho tỉ lệ k/n (dùng cho precision/recall gộp)."""
    if n == 0:
        return float("nan"), float("nan")
    p = k / n
    den = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / den
    half = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return float(centre - half), float(centre + half)
