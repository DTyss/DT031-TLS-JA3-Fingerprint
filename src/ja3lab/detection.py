"""Phát hiện chữ ký TLS hiếm / mới / thay đổi so với hồ sơ nền (baseline profile).

Hồ sơ nền được học từ cửa sổ huấn luyện (các client "đã biết" của tổ chức).
Mỗi sự kiện kiểm thử (một ClientHello) được gán một trong các nhãn:
  KNOWN   – khớp chính xác fingerprint đã biết         -> không cảnh báo
  CHANGED – khác fingerprint nhưng gần một client đã biết -> ghi nhận drift, không cảnh báo
  NOVEL   – khác xa mọi client đã biết                  -> CẢNH BÁO

Các detector:
  ja3_novel / ja3n_novel / ja4_novel : cảnh báo khi fingerprint chưa từng thấy (baseline)
  ja3_rare                           : cảnh báo khi fingerprint xuất hiện < k lần trong nền
                                        (tương tự lọc "độ phổ biến" kiểu Tranco trong bài báo)
  cti_sslbl                          : cảnh báo khi JA3 nằm trong blocklist SSLBL (CTI)
  sim_twotier                        : biến thể đề xuất – KNOWN/CHANGED/NOVEL theo khoảng
                                        cách Jaccard có trọng số tới profile gần nhất
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Mapping, Sequence

import numpy as np

from .similarity import DEFAULT_WEIGHTS, cross, profile_from_row


@dataclass
class Decision:
    alert: bool
    status: str               # KNOWN | CHANGED | NOVEL
    score: float              # khoảng cách tới hồ sơ gần nhất (0 nếu khớp chính xác)
    nearest_family: str = ""


class HashNovelty:
    def __init__(self, key: str, min_count: int = 1):
        self.key, self.min_count = key, min_count
        self.counts: Counter = Counter()

    def fit(self, rows: Sequence[Mapping]) -> "HashNovelty":
        self.counts = Counter(r[self.key] for r in rows)
        return self

    def decide(self, row: Mapping) -> Decision:
        c = self.counts.get(row[self.key], 0)
        if c >= self.min_count:
            return Decision(False, "KNOWN", 0.0)
        return Decision(True, "NOVEL", 1.0)


class Blocklist:
    def __init__(self, ja3_set: set[str]):
        self.ja3_set = ja3_set

    def fit(self, rows):
        return self

    def decide(self, row: Mapping) -> Decision:
        hit = row["ja3"] in self.ja3_set
        return Decision(hit, "NOVEL" if hit else "KNOWN", float(hit))


class SimilarityTwoTier:
    def __init__(self, threshold: float = 0.25, weights: Mapping[str, float] = DEFAULT_WEIGHTS):
        self.threshold, self.weights = threshold, weights
        self.profiles: list = []
        self.families: list[str] = []
        self.known_ja4: set[str] = set()

    def fit(self, rows: Sequence[Mapping]) -> "SimilarityTwoTier":
        seen: dict = {}
        for r in rows:
            seen.setdefault(profile_from_row(r), r.get("family", ""))
        self.profiles = list(seen)
        self.families = list(seen.values())
        self.known_ja4 = {r["ja4"] for r in rows}
        return self

    def decide_many(self, rows: Sequence[Mapping]) -> list[Decision]:
        test_p = [profile_from_row(r) for r in rows]
        uniq = {p: i for i, p in enumerate(dict.fromkeys(test_p))}
        d = cross(list(uniq), self.profiles, self.weights)
        out = []
        for r, p in zip(rows, test_p):
            row_d = d[uniq[p]]
            j = int(np.argmin(row_d)) if row_d.size else -1
            dist = float(row_d[j]) if j >= 0 else 1.0
            fam = self.families[j] if j >= 0 else ""
            if r["ja4"] in self.known_ja4 or dist == 0.0:
                out.append(Decision(False, "KNOWN", dist, fam))
            elif dist <= self.threshold:
                out.append(Decision(False, "CHANGED", dist, fam))
            else:
                out.append(Decision(True, "NOVEL", dist, fam))
        return out

    def decide(self, row: Mapping) -> Decision:
        return self.decide_many([row])[0]


def build_detectors(cfg: Mapping, sslbl: set[str]) -> dict:
    det = cfg["detection"]
    w = cfg["clustering"]["feature_weights"]
    return {
        "ja3_novel": lambda: HashNovelty("ja3"),
        "ja3_rare": lambda: HashNovelty("ja3", det["rare_min_sessions"]),
        "ja3n_novel": lambda: HashNovelty("ja3n"),
        "ja4_novel": lambda: HashNovelty("ja4"),
        "cti_sslbl": lambda: Blocklist(sslbl),
        "sim_twotier": lambda: SimilarityTwoTier(det["novel_threshold"], w),
    }


def run_detector(factory, train: Sequence[Mapping], test: Sequence[Mapping]) -> list[Decision]:
    d = factory().fit(train)
    if hasattr(d, "decide_many"):
        return d.decide_many(test)
    return [d.decide(r) for r in test]
