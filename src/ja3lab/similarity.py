"""Biểu diễn ClientHello dạng họ các tập đặc trưng + khoảng cách Jaccard có trọng số.

Khác JA3 (băm chuỗi có thứ tự) và JA4 (băm tập đã sắp xếp), biểu diễn tập cho
phép đo *mức độ* khác nhau giữa hai client: một bản nâng cấp nhỏ (thêm 1 group
hậu lượng tử, bỏ 1 cipher) cho khoảng cách nhỏ, còn một TLS stack khác hẳn cho
khoảng cách lớn. GREASE đã bị loại ở bước trích xuất.
"""
from __future__ import annotations

from typing import Iterable, Mapping

import numpy as np

FEATURES = ("ciphers", "extensions", "groups", "sig_algs", "versions", "ec_point_formats")
DEFAULT_WEIGHTS = {"ciphers": 0.30, "extensions": 0.30, "groups": 0.15, "sig_algs": 0.15,
                   "versions": 0.05, "ec_point_formats": 0.05}

Profile = tuple  # tuple[frozenset[int], ...] theo thứ tự FEATURES


def _parse(v) -> frozenset[int]:
    if v is None or (isinstance(v, float) and np.isnan(v)) or v == "":
        return frozenset()
    return frozenset(int(x) for x in str(v).split("-") if x != "")


def profile_from_row(row: Mapping) -> Profile:
    versions = _parse(row.get("supported_versions"))
    if not versions:
        versions = frozenset({int(row["legacy_version"])})
    return (_parse(row["ciphers"]), _parse(row["extensions"]), _parse(row["groups"]),
            _parse(row["sig_algs"]), versions, _parse(row["ec_point_formats"]))


def jaccard(a: frozenset, b: frozenset) -> float:
    if not a and not b:
        return 1.0
    return len(a & b) / len(a | b)


def distance(p: Profile, q: Profile, weights: Mapping[str, float] = DEFAULT_WEIGHTS) -> float:
    tot = sum(weights.get(f, 0.0) for f in FEATURES)
    s = sum(weights.get(f, 0.0) * (1.0 - jaccard(a, b)) for f, a, b in zip(FEATURES, p, q))
    return s / tot if tot else 0.0


def pairwise(profiles: list[Profile], weights: Mapping[str, float] = DEFAULT_WEIGHTS) -> np.ndarray:
    n = len(profiles)
    d = np.zeros((n, n))
    for i in range(n):
        for j in range(i + 1, n):
            d[i, j] = d[j, i] = distance(profiles[i], profiles[j], weights)
    return d


def cross(a: list[Profile], b: list[Profile],
          weights: Mapping[str, float] = DEFAULT_WEIGHTS) -> np.ndarray:
    return np.array([[distance(p, q, weights) for q in b] for p in a]).reshape(len(a), len(b))


def unique_profiles(rows: Iterable[Mapping]) -> tuple[list[Profile], list[int]]:
    """Trả về (danh sách profile duy nhất, chỉ số profile của từng hàng)."""
    index: dict[Profile, int] = {}
    ids = []
    for r in rows:
        p = profile_from_row(r)
        ids.append(index.setdefault(p, len(index)))
    return list(index), ids
