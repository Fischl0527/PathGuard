"""Unit and cross-library precision tests for offline statistical rigor primitives."""

from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "experiments") not in sys.path:
    sys.path.insert(0, str(ROOT / "experiments"))

import eval_stats  # noqa: E402
from pathguard.evaluation import FaultMeta  # noqa: E402


def test_clopper_pearson_and_mcnemar_and_wilcoxon_accuracy():
    cp_40 = eval_stats.clopper_pearson_ci(40, 40)
    assert abs(cp_40["ci_low"] - 0.911898) < 1e-4 and cp_40["ci_high"] == 1.0
    cp_08 = eval_stats.clopper_pearson_ci(0, 8)
    assert cp_08["ci_low"] == 0.0 and abs(cp_08["ci_high"] - 0.369417) < 1e-4
    cp_18 = eval_stats.clopper_pearson_ci(18, 18)
    assert abs(cp_18["ci_low"] - 0.814698) < 1e-4

    # Cross-check against scipy.stats when installed in local environment
    try:
        from scipy import stats as sp_stats
    except ImportError:
        sp_stats = None

    x = [4.0, 2.0, 1.0, 3.0, 6.0, 5.0, 8.0, 7.0]
    y = [2.0, 2.0, 1.0, 1.0, 3.0, 3.0, 4.0, 4.0]
    w_res = eval_stats.exact_wilcoxon_signed_rank(x, y)
    assert w_res["n_nonzero"] == 6 and w_res["w_stat"] == 0.0
    assert abs(w_res["p_exact"] - (2.0 / 64.0)) < 1e-6

    mc = eval_stats.exact_mcnemar([True, True, True, False, False], [False, False, True, False, True])
    assert mc["only_a"] == 2 and mc["only_b"] == 1 and mc["discordant"] == 3
    assert abs(mc["p_exact"] - 1.0) < 1e-6

    if sp_stats is not None:
        ci_sp = sp_stats.binomtest(80, 110).proportion_ci(confidence_level=0.95, method="exact")
        cp_80 = eval_stats.clopper_pearson_ci(80, 110)
        assert abs(cp_80["ci_low"] - ci_sp.low) < 1e-5
        assert abs(cp_80["ci_high"] - ci_sp.high) < 1e-5
        sp_w = sp_stats.wilcoxon(x, y, method="exact")
        assert abs(w_res["p_exact"] - float(sp_w.pvalue)) < 1e-5


def test_apfdc_formula_exactness():
    faults = {
        "m1": FaultMeta("m1", "c1", "critical", 5.0, True),
        "m2": FaultMeta("m2", "c2", "medium", 1.0, True),
    }
    cov = {"t1": {"m1"}, "t2": {"m2"}}
    costs = {"t1": 1.0, "t2": 3.0}
    # Order [t1, t2]: m1 found at idx 0 -> suffix=4, -0.5*1 = 3.5; m2 found at idx 1 -> suffix=3, -0.5*3 = 1.5
    # APFDc = (5*3.5 + 1*1.5) / (4 * 6) = 19 / 24
    val = eval_stats.compute_apfdc(["t1", "t2"], faults, cov, costs)
    assert abs(val - (19.0 / 24.0)) < 1e-9
    # Reversed order [t2, t1] puts expensive low-risk test first -> strictly lower APFDc
    val_rev = eval_stats.compute_apfdc(["t2", "t1"], faults, cov, costs)
    assert val > val_rev


def test_archived_stats_rigor_matches_recomputation():
    out = ROOT / "results" / "processed" / "stats_rigor.json"
    if not out.exists():
        return
    saved = json.loads(out.read_text(encoding="utf-8"))
    recomp = eval_stats.build_stats_report(include_scalability=False)
    for key in ("rq2_rigor", "serial_adaptive_stats", "order_ablation_stats", "exact_confidence_intervals"):
        assert saved[key] == recomp[key]
    cs = saved["rq2_rigor"]["cost_function_sensitivity"]
    assert cs["log_ms_B50_a1.0"]["strict_135_monotone_iso"] is False
    assert cs["log_ms_damped_B50_a0.5"]["strict_135_monotone_iso"] is True
    assert cs["log_ms_damped_B50_a0.5"]["strict_135_monotone_pub"] is True


def test_nonparametric_median_ci_exact_order_coverage():
    assert abs(eval_stats.exact_median_order_coverage(10, 1) - 0.998046875) < 1e-12
    assert abs(eval_stats.exact_median_order_coverage(10, 2) - 0.978515625) < 1e-12
    vals = [float(i) for i in range(1, 11)]
    ci = eval_stats.nonparametric_median_ci(vals, alpha=0.05)
    assert ci["order_k_1based"] == 2 and ci["order_bounds_1based"] == [2, 9]
    assert ci["nonparam_ci_low_ms"] == 2.0 and ci["nonparam_ci_high_ms"] == 9.0
    assert abs(ci["exact_ci_coverage"] - 0.978515625) < 1e-9
    assert ci["exact_ci_coverage_pct"] == 97.85
    assert ci["minmax_ci_low_ms"] == 1.0 and ci["minmax_ci_high_ms"] == 10.0
    assert abs(ci["minmax_exact_coverage"] - 0.998046875) < 1e-9
    assert ci["minmax_exact_coverage_pct"] == 99.8


def test_order_peak_sampling_intervals_and_39_40_audit():
    peak_path = ROOT / "results" / "processed" / "order_peak_20261225.json"
    if not peak_path.exists():
        return
    data = json.loads(peak_path.read_text(encoding="utf-8"))
    st = data["continuous_docker_stats"]
    assert st["complete_6container_snapshots"] == 203
    assert st["configured_sleep_sec"] == 2
    assert st["observed_elapsed_sec"] == 819.0
    assert st["gap_histogram_sec"] == {"4.0": 191, "5.0": 11}
    assert abs(st["observed_mean_gap_sec"] - (819.0 / 202.0)) < 1e-3
    assert data["second_pair_detected_by_run"]["forward_main"]["detected"] == 39
    assert data["second_pair_detected_by_run"]["forward_main"]["controls"] == 0
    audit = data.get("forward_main_39_40_audit")
    assert audit is not None and audit["detected_faults"] == 39 and audit["undetected_faults"] == ["M17"]
    assert audit["total_diff_rows"] == 16 and audit["total_diff_fields"] == 80
