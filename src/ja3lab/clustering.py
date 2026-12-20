"""Gom cụm client từ bản ghi ClientHello.

Baseline : mỗi giá trị fingerprint băm (JA3 / JA3N / JA4 / JA4_ab) là một cụm.
Biến thể : gom cụm phân cấp (average linkage) trên khoảng cách Jaccard có trọng số
           giữa các profile, cắt dendrogram tại ngưỡng khoảng cách τ.
"""
from __future__ import annotations

from typing import Mapping, Sequence

import numpy as np
from scipy.cluster.hierarchy import fcluster, linkage
from scipy.spatial.distance import squareform

from .similarity import DEFAULT_WEIGHTS, pairwise, unique_profiles

HASH_METHODS = ("ja3", "ja3n", "ja4", "ja4_ab")


def hash_key(row: Mapping, method: str) -> str:
    if method == "ja4_ab":                     # bỏ phần c (extension+sig_alg) của JA4
        return row["ja4"].rsplit("_", 1)[0]
    return row[method]


def exact_clusters(rows: Sequence[Mapping], method: str) -> np.ndarray:
    ids: dict[str, int] = {}
    return np.array([ids.setdefault(hash_key(r, method), len(ids)) for r in rows])


def hierarchical_clusters(rows: Sequence[Mapping], threshold: float,
                          weights: Mapping[str, float] = DEFAULT_WEIGHTS,
                          method: str = "average") -> np.ndarray:
    profiles, pid = unique_profiles(rows)
    if len(profiles) == 1:
        return np.zeros(len(rows), dtype=int)
    d = pairwise(profiles, weights)
    z = linkage(squareform(d, checks=False), method=method)
    plabels = fcluster(z, t=threshold, criterion="distance")
    return np.array([plabels[i] for i in pid])


def cluster(rows: Sequence[Mapping], method: str, threshold: float = 0.25,
            weights: Mapping[str, float] = DEFAULT_WEIGHTS) -> np.ndarray:
    if method in HASH_METHODS:
        return exact_clusters(rows, method)
    if method.startswith("hier"):
        return hierarchical_clusters(rows, threshold, weights)
    raise ValueError(method)
