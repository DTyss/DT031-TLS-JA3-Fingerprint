"""Unit test cho độ tương đồng, gom cụm, phát hiện và metric."""
import math

from ja3lab.clustering import cluster
from ja3lab.detection import HashNovelty, SimilarityTwoTier
from ja3lab.metrics import alert_report, bootstrap_ci, cluster_report, purity, wilson_ci
from ja3lab.similarity import distance, jaccard, profile_from_row


def row(ciphers, exts, groups="29-23", fam="x", ja4=None, sv="772-771"):
    r = {"ciphers": ciphers, "extensions": exts, "groups": groups, "sig_algs": "1027-2052",
         "supported_versions": sv, "legacy_version": 771, "ec_point_formats": "0", "family": fam}
    r["ja4"] = ja4 or f"{ciphers}|{exts}|{groups}"
    r["ja3"] = r["ja4"]
    r["ja3n"] = r["ja4"]
    return r


def test_jaccard_basics():
    assert jaccard(frozenset(), frozenset()) == 1.0
    assert jaccard(frozenset({1, 2}), frozenset({2, 3})) == 1 / 3


def test_distance_is_metric_like():
    a = profile_from_row(row("1-2-3", "0-10-11"))
    b = profile_from_row(row("1-2-3", "0-10-11-43"))
    c = profile_from_row(row("7-8", "5"))
    assert distance(a, a) == 0.0
    assert 0 < distance(a, b) < distance(a, c) <= 1.0
    assert distance(a, b) == distance(b, a)


def test_hierarchical_groups_small_changes_and_separates_stacks():
    rows = [row("1-2-3", "0-10-11", fam="A"), row("1-2-3", "0-10-11-43", fam="A"),
            row("7-8", "5", groups="23", fam="B")]
    labels = cluster(rows, "hier", threshold=0.25)
    assert labels[0] == labels[1] != labels[2]
    assert purity([r["family"] for r in rows], labels) == 1.0


def test_two_tier_detector_statuses():
    train = [row("1-2-3", "0-10-11", fam="A")]
    det = SimilarityTwoTier(threshold=0.25).fit(train)
    known, changed, novel = det.decide_many([row("1-2-3", "0-10-11"),
                                             row("1-2-3", "0-10-11-43"),
                                             row("7-8", "5", groups="23")])
    assert (known.status, changed.status, novel.status) == ("KNOWN", "CHANGED", "NOVEL")
    assert not known.alert and not changed.alert and novel.alert


def test_hash_novelty_and_rare():
    train = [{"ja3": "a"}, {"ja3": "a"}, {"ja3": "b"}]
    assert not HashNovelty("ja3").fit(train).decide({"ja3": "b"}).alert
    assert HashNovelty("ja3", 2).fit(train).decide({"ja3": "b"}).alert
    assert HashNovelty("ja3").fit(train).decide({"ja3": "c"}).alert


def test_alert_report_and_cis():
    r = alert_report([1, 1, 0, 0], [True, False, True, False], keys=["x", "y", "z", "z"])
    assert r["tp"] == 1 and r["fp"] == 1 and r["alert_precision"] == 0.5 and r["recall"] == 0.5
    assert r["unique_alerts"] == 2
    lo, hi = wilson_ci(8, 10)
    assert 0.4 < lo < 0.8 < hi < 1.0
    m, lo, hi = bootstrap_ci([0.5, 0.6, 0.7])
    assert lo <= m <= hi and math.isclose(m, 0.6)


def test_cluster_report_singletons_have_perfect_purity_but_low_inverse():
    y = ["A", "A", "A", "B"]
    rep = cluster_report(y, [0, 1, 2, 3])
    assert rep["purity"] == 1.0 and rep["inverse_purity"] < 1.0
