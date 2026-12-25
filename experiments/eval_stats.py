#!/usr/bin/env python3
"""Offline top-venue statistical rigor, APFDc, damped cost sensitivity, and scalability evaluator.

Zero external scientific dependencies (pure Python standard library) so it runs identically on
Windows, headless Ubuntu lab servers, and GitHub Actions CI.

Reads frozen archives:
  - results/raw/isolated_main/
  - results/processed/metrics.json
  - results/processed/order_ablation.json
  - results/processed/serial_adaptive_cmp.json
  - results/raw/public_main/

Writes:
  - results/processed/stats_rigor.json (supports --check verification mode)
"""

from __future__ import annotations

import json
import math
from pathlib import Path
import random
from statistics import median
import sys
import time
import tracemalloc
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from pathguard.config_model import (  # noqa: E402
    detect_rule_anomalies,
    parse_nft_ruleset,
)
from pathguard.diff_engine import evaluate_record, is_deviation  # noqa: E402
from pathguard.evaluation import FaultMeta, loco_splits, score_selection_on_eval, stratified_k_folds  # noqa: E402
from pathguard.intent import load_intent  # noqa: E402
from pathguard.models import ProbeRecord, TestCase  # noqa: E402
from pathguard.planner import active_cases, build_test_plan  # noqa: E402
from pathguard.public_eval import read_public_archive  # noqa: E402
from pathguard.selector import (  # noqa: E402
    compute_costs,
    select_fixed,
    select_orig_wg,
    select_orig_wg_risk_fill,
    select_random,
    select_wg_2phase,
)

RAW_ISO = ROOT / "results" / "raw" / "isolated_main"
RAW_PUB = ROOT / "results" / "raw" / "public_main"
RAW_PUB_V6_NEG = ROOT / "results" / "raw" / "public_ipv6_neg_20261225"
PROC_DIR = ROOT / "results" / "processed"
OUT_PATH = PROC_DIR / "stats_rigor.json"
BOOT_SEED = 20261225
BOOT_REPS = 10000


def exact_median_order_coverage(n: int, k_1based: int) -> float:
    """Exact i.i.d. continuous coverage P(X_(k) <= M <= X_(n+1-k)) = 1 - 2*P(Bin(n,0.5) < k)."""
    if n <= 0 or k_1based < 1 or 2 * k_1based > n:
        raise ValueError(f"Invalid order statistic k={k_1based} for n={n}")
    tail = sum(math.comb(n, i) for i in range(k_1based)) / (2 ** n)
    return 1.0 - 2.0 * tail


def nonparametric_median_ci(sorted_vals: list[float], alpha: float = 0.05) -> dict[str, Any]:
    """Compute exact 1-indexed binomial order-statistic CI for the median (Maricq et al., OSDI'18)."""
    n = len(sorted_vals)
    if n == 0:
        raise ValueError("Empty sample")
    best_k = 1
    for k in range(1, n // 2 + 1):
        if exact_median_order_coverage(n, k) >= 1.0 - alpha:
            best_k = k
    cov_best = exact_median_order_coverage(n, best_k)
    cov_minmax = exact_median_order_coverage(n, 1)
    return {
        "n": n,
        "median_ms": round(median(sorted_vals), 2),
        "order_k_1based": best_k,
        "order_bounds_1based": [best_k, n + 1 - best_k],
        "nonparam_ci_low_ms": round(sorted_vals[best_k - 1], 2),
        "nonparam_ci_high_ms": round(sorted_vals[n - best_k], 2),
        "exact_ci_coverage": round(cov_best, 9),
        "exact_ci_coverage_pct": round(100.0 * cov_best, 2),
        "minmax_ci_low_ms": round(sorted_vals[0], 2),
        "minmax_ci_high_ms": round(sorted_vals[-1], 2),
        "minmax_exact_coverage": round(cov_minmax, 9),
        "minmax_exact_coverage_pct": round(100.0 * cov_minmax, 2),
    }


# ==================== Pure-Stdlib Exact Statistical Primitives ====================

def _betacf(a: float, b: float, x: float) -> float:
    """Lentz's continued fraction for regularized incomplete beta I_x(a, b)."""
    max_iter = 200
    eps = 3.0e-12
    fpmin = 1.0e-300
    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < fpmin:
        d = fpmin
    d = 1.0 / d
    h = d
    for m in range(1, max_iter + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < eps:
            break
    return h


def betainc(a: float, b: float, x: float) -> float:
    """Regularized incomplete beta function I_x(a, b)."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    bt = math.exp(
        math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b)
        + a * math.log(x) + b * math.log(1.0 - x)
    )
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def beta_ppf(q: float, a: float, b: float) -> float:
    """Inverse regularized incomplete beta via bisection (precision < 1e-10)."""
    if q <= 0.0:
        return 0.0
    if q >= 1.0:
        return 1.0
    lo, hi = 0.0, 1.0
    for _ in range(80):
        mid = 0.5 * (lo + hi)
        if betainc(a, b, mid) < q:
            lo = mid
        else:
            hi = mid
    return 0.5 * (lo + hi)


def clopper_pearson_ci(k: int, n: int, alpha: float = 0.05) -> dict[str, Any]:
    """Exact two-sided Clopper-Pearson (1-alpha) binomial confidence interval."""
    if n <= 0:
        return {"k": k, "n": n, "rate": None, "ci_low": None, "ci_high": None}
    lo = 0.0 if k == 0 else beta_ppf(alpha / 2.0, float(k), float(n - k + 1))
    hi = 1.0 if k == n else beta_ppf(1.0 - alpha / 2.0, float(k + 1), float(n - k))
    return {
        "k": k,
        "n": n,
        "rate": round(k / n, 6),
        "ci_low": round(lo, 6),
        "ci_high": round(hi, 6),
    }


def _average_ranks(values: list[float]) -> list[float]:
    order = sorted(range(len(values)), key=lambda i: values[i])
    ranks = [0.0] * len(values)
    i = 0
    while i < len(values):
        j = i
        while j + 1 < len(values) and abs(values[order[j + 1]] - values[order[i]]) <= 1e-12:
            j += 1
        avg_r = 0.5 * (i + j) + 1.0
        for idx in range(i, j + 1):
            ranks[order[idx]] = avg_r
        i = j + 1
    return ranks


def exact_wilcoxon_signed_rank(x: list[float], y: list[float]) -> dict[str, Any]:
    """Exact two-sided Wilcoxon signed-rank test via DP over scaled integer ranks."""
    assert len(x) == len(y)
    diffs = [a - b for a, b in zip(x, y) if abs(a - b) > 1e-12]
    nz = len(diffs)
    if nz == 0:
        return {"n_pairs": len(x), "n_nonzero": 0, "w_pos": 0.0, "w_neg": 0.0, "w_stat": 0.0, "p_exact": 1.0}
    abs_d = [abs(d) for d in diffs]
    ranks = _average_ranks(abs_d)
    w_pos = sum(r for d, r in zip(diffs, ranks) if d > 0.0)
    w_neg = sum(r for d, r in zip(diffs, ranks) if d < 0.0)
    w_stat = min(w_pos, w_neg)

    # Exact distribution of sum_{i=1..nz} B_i * (2*r_i), B_i ~ Bernoulli(0.5)
    scaled = [int(round(2.0 * r)) for r in ranks]
    total_s = sum(scaled)
    dp = [0] * (total_s + 1)
    dp[0] = 1
    for r2 in scaled:
        for s in range(total_s, r2 - 1, -1):
            dp[s] += dp[s - r2]
    target = int(round(2.0 * w_stat))
    tail_count = sum(dp[: target + 1])
    p_exact = min(1.0, 2.0 * tail_count / (1 << nz))
    return {
        "n_pairs": len(x),
        "n_nonzero": nz,
        "w_pos": round(w_pos, 4),
        "w_neg": round(w_neg, 4),
        "w_stat": round(w_stat, 4),
        "p_exact": round(p_exact, 6),
    }


def exact_mcnemar(a_detected: list[bool], b_detected: list[bool]) -> dict[str, Any]:
    """Exact two-sided McNemar test on paired binary detection vectors."""
    assert len(a_detected) == len(b_detected)
    b_only_a = sum(1 for a, b in zip(a_detected, b_detected) if a and not b)
    c_only_b = sum(1 for a, b in zip(a_detected, b_detected) if b and not a)
    n_disc = b_only_a + c_only_b
    if n_disc == 0:
        p_val = 1.0
    else:
        k = min(b_only_a, c_only_b)
        tail = sum(math.comb(n_disc, i) for i in range(k + 1)) / (2 ** n_disc)
        p_val = min(1.0, 2.0 * tail)
    return {
        "n_items": len(a_detected),
        "only_a": b_only_a,
        "only_b": c_only_b,
        "discordant": n_disc,
        "p_exact": round(p_val, 6),
    }


def vargha_delaney_a12_and_cliffs_delta(x: list[float], y: list[float]) -> tuple[float, float]:
    """Compute Vargha-Delaney A12 and Cliff's delta (delta = 2*A12 - 1)."""
    gt = 0
    eq = 0
    lt = 0
    for a in x:
        for b in y:
            if a > b + 1e-12:
                gt += 1
            elif b > a + 1e-12:
                lt += 1
            else:
                eq += 1
    total = len(x) * len(y)
    a12 = (gt + 0.5 * eq) / total
    delta = (gt - lt) / total
    return round(a12, 4), round(delta, 4)


def paired_bootstrap_ci(
    x: list[float],
    y: list[float],
    *,
    seed: int = BOOT_SEED,
    reps: int = BOOT_REPS,
    ratio_mode: bool = False,
) -> dict[str, float]:
    """Paired percentile 95% bootstrap CI for mean(x-y) or aggregate reduction 1 - sum(y)/sum(x)."""
    n = len(x)
    rng = random.Random(seed)
    diffs = [a - b for a, b in zip(x, y)]
    if ratio_mode:
        point = 1.0 - (sum(y) / sum(x)) if sum(x) > 0 else 0.0
    else:
        point = sum(diffs) / n
    samples: list[float] = []
    for _ in range(reps):
        idxs = [rng.randrange(n) for _ in range(n)]
        if ratio_mode:
            sx = sum(x[i] for i in idxs)
            sy = sum(y[i] for i in idxs)
            samples.append(1.0 - (sy / sx) if sx > 0 else 0.0)
        else:
            samples.append(sum(diffs[i] for i in idxs) / n)
    samples.sort()
    lo = samples[int(0.025 * reps)]
    hi = samples[int(0.975 * reps)]
    return {"point": round(point, 6), "ci_low": round(lo, 6), "ci_high": round(hi, 6)}


def compute_apfdc(
    ordered_cases: list[str],
    eval_faults: dict[str, FaultMeta],
    eval_coverage: dict[str, set[str]],
    case_costs: dict[str, float],
) -> float:
    """Cost-cognizant Average Percentage of Faults Detected (Elbaum et al., ICSE 2001)."""
    detectable = {mid: meta for mid, meta in eval_faults.items() if meta.detectable}
    total_f = sum(meta.weight for meta in detectable.values())
    total_c = sum(case_costs[cid] for cid in ordered_cases)
    if total_f <= 0.0 or total_c <= 0.0:
        return 0.0

    # Suffix cost sums: suffix[idx] = sum_{j=idx}^{n-1} c_j
    n = len(ordered_cases)
    suffix = [0.0] * n
    acc = 0.0
    for idx in range(n - 1, -1, -1):
        acc += case_costs[ordered_cases[idx]]
        suffix[idx] = acc

    first_pos: dict[str, int] = {}
    for idx, cid in enumerate(ordered_cases):
        for mid in eval_coverage.get(cid, set()):
            if mid in detectable and mid not in first_pos:
                first_pos[mid] = idx

    num = 0.0
    for mid, meta in detectable.items():
        if mid in first_pos:
            idx = first_pos[mid]
            num += meta.weight * (suffix[idx] - 0.5 * case_costs[ordered_cases[idx]])
    return num / (total_c * total_f)


# ==================== RQ2 Statistical Rigor, APFDc & Damped Cost ====================

def _load_isolated_archive():
    spec = load_intent(ROOT / "config" / "intent.yaml")
    cases = active_cases(build_test_plan(spec))
    eval_labels = json.loads((RAW_ISO / "eval_labels.json").read_text(encoding="utf-8"))

    records_by_sr: dict[tuple[str, int], list[ProbeRecord]] = {}
    lat_buckets: dict[str, list[float]] = {c.case_id: [] for c in cases}
    with (RAW_ISO / "records.jsonl").open("r", encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            d = json.loads(line)
            r_idx = int(d.pop("round", 1))
            rec = ProbeRecord(**d)
            evaluate_record(rec)
            records_by_sr.setdefault((rec.scenario_id, r_idx), []).append(rec)
            lat_buckets[rec.case_id].append(rec.duration_ms)

    median_lat = {cid: round(median(v), 2) if v else 15.0 for cid, v in lat_buckets.items()}
    mutation_ids = sorted(sid for sid, meta in eval_labels.items() if not meta["is_control"])
    coverage: dict[str, set[str]] = {c.case_id: set() for c in cases}
    for mid in mutation_ids:
        for r in records_by_sr[(mid, 1)]:
            if is_deviation(r):
                coverage[r.case_id].add(mid)
    faults = {
        mid: FaultMeta(mid, eval_labels[mid]["fault_class"], eval_labels[mid]["severity"], float(eval_labels[mid]["weight"]), True)
        for mid in mutation_ids
    }
    return cases, faults, coverage, records_by_sr, median_lat


def _lat_for_ids(records_by_sr, scenario_ids: set[str], cases: list[TestCase]) -> dict[str, float]:
    buckets: dict[str, list[float]] = {c.case_id: [] for c in cases}
    for (sid, _), recs in records_by_sr.items():
        if sid not in scenario_ids:
            continue
        for r in recs:
            if r.case_id in buckets:
                buckets[r.case_id].append(r.duration_ms)
    return {cid: round(median(v), 2) if v else 15.0 for cid, v in buckets.items()}


def _full_ordering(
    algo: str,
    cases: list[TestCase],
    dev_cov: dict[str, set[str]],
    dev_w: dict[str, float],
    costs: dict[str, float],
    seed: int = 100,
) -> list[str]:
    """Generate complete ordering over all 36 candidate tests for APFDc."""
    total_budget = sum(costs.values()) + 1.0
    if algo == "Fixed":
        return select_fixed(cases, costs, total_budget)
    if algo == "Orig-WG":
        sel = select_orig_wg(cases, dev_cov, dev_w, costs, total_budget)
        rest = [c.case_id for c in sorted(cases, key=lambda c: c.case_id) if c.case_id not in set(sel)]
        return sel + rest
    if algo == "Orig-WG+RiskFill":
        return select_orig_wg_risk_fill(cases, dev_cov, dev_w, costs, total_budget)
    if algo == "WG-2Phase":
        return select_wg_2phase(cases, dev_cov, dev_w, costs, total_budget)
    if algo == "Random":
        return select_random(cases, costs, total_budget, seed=seed)
    raise ValueError(algo)


def analyze_rq2_rigor(
    cases: list[TestCase],
    faults: dict[str, FaultMeta],
    coverage: dict[str, set[str]],
    records_by_sr: dict[tuple[str, int], list[ProbeRecord]],
    metrics: dict[str, Any],
) -> dict[str, Any]:
    loco_m = metrics["rq2_selection"]["loco_unseen_unit_135"]
    strat_m = metrics["rq2_selection"]["strat_4fold_unit_135"]
    budgets = ("20%", "40%", "60%", "80%", "100%")
    methods_cmp = ("Orig-WG+RiskFill", "WG-2Phase", "Orig-WG", "Fixed", "Random")

    # 1. LOCO (n=10) normalized AUC across 20%..100% and 80% budget paired tests
    loco_auc_per_class: dict[str, list[float]] = {}
    for m in methods_cmp:
        per_cls = []
        for idx in range(10):
            vals = [loco_m[b][m]["per_fold_wr"][idx] for b in budgets]
            # Trapezoidal AUC over equal steps 0.2 -> 1.0 normalized by 0.8
            auc = (0.5 * vals[0] + sum(vals[1:-1]) + 0.5 * vals[-1]) / (len(vals) - 1)
            per_cls.append(round(auc, 6))
        loco_auc_per_class[m] = per_cls

    loco_tests = {"auc_normalized_20_100": {}, "budget_80pct": {}}
    ref_auc = loco_auc_per_class["Orig-WG+RiskFill"]
    ref_80 = loco_m["80%"]["Orig-WG+RiskFill"]["per_fold_wr"]
    for baseline in ("Orig-WG", "WG-2Phase", "Fixed", "Random"):
        b_auc = loco_auc_per_class[baseline]
        a12, delta = vargha_delaney_a12_and_cliffs_delta(ref_auc, b_auc)
        loco_tests["auc_normalized_20_100"][f"RiskFill_vs_{baseline}"] = {
            "riskfill_mean": round(sum(ref_auc) / len(ref_auc), 4),
            "baseline_mean": round(sum(b_auc) / len(b_auc), 4),
            "wilcoxon": exact_wilcoxon_signed_rank(ref_auc, b_auc),
            "bootstrap_diff_95ci": paired_bootstrap_ci(ref_auc, b_auc),
            "vargha_delaney_a12": a12,
            "cliffs_delta": delta,
        }
        b_80 = loco_m["80%"][baseline]["per_fold_wr"]
        a12_80, delta_80 = vargha_delaney_a12_and_cliffs_delta(ref_80, b_80)
        loco_tests["budget_80pct"][f"RiskFill_vs_{baseline}"] = {
            "riskfill_mean": round(sum(ref_80) / len(ref_80), 4),
            "baseline_mean": round(sum(b_80) / len(b_80), 4),
            "wilcoxon": exact_wilcoxon_signed_rank(ref_80, b_80),
            "bootstrap_diff_95ci": paired_bootstrap_ci(ref_80, b_80),
            "vargha_delaney_a12": a12_80,
            "cliffs_delta": delta_80,
        }

    # 2. Stratified 4-fold Out-of-Fold per-fault McNemar test (n=40) at 80% unit budget
    strat_splits = stratified_k_folds(faults, k=4)
    unit_costs = compute_costs(cases, cost_mode="unit")
    budget_80 = math.floor(36.0 * 0.8 + 1e-9)
    oof_det: dict[str, dict[str, bool]] = {m: {} for m in ("Orig-WG+RiskFill", "WG-2Phase", "Orig-WG", "Fixed")}
    for dev_ids, eval_ids in strat_splits:
        dev_cov = {cid: fs & dev_ids for cid, fs in coverage.items()}
        dev_w = {m: faults[m].weight for m in dev_ids}
        sels = {
            "Orig-WG+RiskFill": select_orig_wg_risk_fill(cases, dev_cov, dev_w, unit_costs, budget_80),
            "WG-2Phase": select_wg_2phase(cases, dev_cov, dev_w, unit_costs, budget_80),
            "Orig-WG": select_orig_wg(cases, dev_cov, dev_w, unit_costs, budget_80),
            "Fixed": select_fixed(cases, unit_costs, budget_80),
        }
        for m, sel in sels.items():
            found = set().union(*(coverage[cid] for cid in sel)) if sel else set()
            for fid in eval_ids:
                oof_det[m][fid] = fid in found

    ordered_fids = sorted(faults.keys())
    mcnemar_80 = {}
    for base in ("Orig-WG", "WG-2Phase", "Fixed"):
        mcnemar_80[f"RiskFill_vs_{base}"] = exact_mcnemar(
            [oof_det["Orig-WG+RiskFill"][f] for f in ordered_fids],
            [oof_det[base][f] for f in ordered_fids],
        )

    # 3. Standard APFDc under unit cost and measured eval latency (ms) on 4-fold & LOCO
    apfdc_summary: dict[str, Any] = {}
    for split_name, split_pairs in [
        ("strat_4fold", strat_splits),
        ("loco_10class", [(d, e) for _, d, e in loco_splits(faults)]),
    ]:
        for cost_label in ("unit", "eval_ms"):
            bucket: dict[str, list[float]] = {m: [] for m in methods_cmp}
            for dev_ids, eval_ids in split_pairs:
                dev_cov = {cid: fs & dev_ids for cid, fs in coverage.items()}
                eval_cov = {cid: fs & eval_ids for cid, fs in coverage.items()}
                dev_w = {m: faults[m].weight for m in dev_ids}
                eval_meta = {m: faults[m] for m in eval_ids}
                dev_lat = _lat_for_ids(records_by_sr, dev_ids, cases)
                eval_lat = _lat_for_ids(records_by_sr, eval_ids, cases)
                sel_costs = unit_costs if cost_label == "unit" else compute_costs(cases, latencies_ms=dev_lat, cost_mode="log_ms_damped", base_ms=50.0, alpha=0.5)
                eval_costs = unit_costs if cost_label == "unit" else eval_lat
                for m in methods_cmp:
                    if m == "Random":
                        vals = [
                            compute_apfdc(_full_ordering(m, cases, dev_cov, dev_w, sel_costs, seed=s), eval_meta, eval_cov, eval_costs)
                            for s in range(100, 130)
                        ]
                        bucket[m].append(sum(vals) / len(vals))
                    else:
                        order = _full_ordering(m, cases, dev_cov, dev_w, sel_costs)
                        bucket[m].append(compute_apfdc(order, eval_meta, eval_cov, eval_costs))
            apfdc_summary[f"{split_name}_{cost_label}"] = {
                m: {
                    "mean": round(sum(v) / len(v), 4),
                    "per_fold": [round(x, 4) for x in v],
                }
                for m, v in bucket.items()
            }

    # 4. Cost function sensitivity (B & alpha) eliminating backend < public residual inversion
    med_allow = float(metrics["rq2_selection"]["timeout_inversion"]["median_allow_ms"])
    med_deny = float(metrics["rq2_selection"]["timeout_inversion"]["median_direct_deny_drop_ms"])
    cost_configs = [
        ("raw_ms", "raw_ms", 50.0, 1.0),
        ("log_ms_B50_a1.0", "log_ms", 50.0, 1.0),
        ("log_ms_B100_a1.0", "log_ms", 100.0, 1.0),
        ("log_ms_damped_B50_a0.5", "log_ms_damped", 50.0, 0.5),
    ]
    cost_sensitivity: dict[str, Any] = {}
    for label, cmode, b_ms, alp in cost_configs:
        if cmode == "raw_ms":
            c_allow, c_deny, c_pub_to = med_allow, med_deny, 3000.0
        elif cmode == "log_ms":
            c_allow = 1.0 + math.log(1.0 + med_allow / b_ms)
            c_deny = 1.0 + math.log(1.0 + med_deny / b_ms)
            c_pub_to = 1.0 + math.log(1.0 + 3000.0 / b_ms)
        else:
            c_allow = 1.0 + alp * math.log(1.0 + med_allow / b_ms)
            c_deny = 1.0 + alp * math.log(1.0 + med_deny / b_ms)
            c_pub_to = 1.0 + alp * math.log(1.0 + 3000.0 / b_ms)
        r_pub, r_back, r_adm = 1.0 / c_allow, 3.0 / c_deny, 5.0 / c_deny
        ratio_iso = c_deny / c_allow
        ratio_pub = c_pub_to / c_allow

        # Evaluate 80% budget under 4-fold and LOCO for RiskFill & WG-2Phase
        eval_res: dict[str, Any] = {}
        for sp_name, sp_pairs in [("strat_4fold", strat_splits), ("loco_10class", [(d, e) for _, d, e in loco_splits(faults)])]:
            for algo in ("Orig-WG+RiskFill", "WG-2Phase"):
                wrs, nts, mss, apfds = [], [], [], []
                for dev_ids, eval_ids in sp_pairs:
                    dev_cov = {cid: fs & dev_ids for cid, fs in coverage.items()}
                    eval_cov = {cid: fs & eval_ids for cid, fs in coverage.items()}
                    dev_w = {m: faults[m].weight for m in dev_ids}
                    eval_meta = {m: faults[m] for m in eval_ids}
                    dev_lat = _lat_for_ids(records_by_sr, dev_ids, cases)
                    eval_lat = _lat_for_ids(records_by_sr, eval_ids, cases)
                    c_dev = compute_costs(cases, latencies_ms=dev_lat, cost_mode=cmode, base_ms=b_ms, alpha=alp)
                    b80 = 0.8 * sum(c_dev.values())
                    sel = (
                        select_orig_wg_risk_fill(cases, dev_cov, dev_w, c_dev, b80)
                        if algo == "Orig-WG+RiskFill"
                        else select_wg_2phase(cases, dev_cov, dev_w, c_dev, b80)
                    )
                    sc = score_selection_on_eval(sel, eval_meta, eval_cov, c_dev, eval_lat)
                    wrs.append(sc["weighted_recall"])
                    nts.append(sc["n_tests"])
                    mss.append(sc["actual_ms"])
                    # Full ordering for APFDc under eval_lat
                    sel_all = (
                        select_orig_wg_risk_fill(cases, dev_cov, dev_w, c_dev, sum(c_dev.values()) + 1.0)
                        if algo == "Orig-WG+RiskFill"
                        else select_wg_2phase(cases, dev_cov, dev_w, c_dev, sum(c_dev.values()) + 1.0)
                    )
                    apfds.append(compute_apfdc(sel_all, eval_meta, eval_cov, eval_lat))
                eval_res[f"{sp_name}_{algo}"] = {
                    "weighted_recall_80": round(sum(wrs) / len(wrs), 4),
                    "mean_n_tests_80": round(sum(nts) / len(nts), 2),
                    "mean_eval_ms_80": round(sum(mss) / len(mss), 2),
                    "apfdc_eval_ms": round(sum(apfds) / len(apfds), 4),
                }

        cost_sensitivity[label] = {
            "cost_mode": cmode,
            "base_ms": b_ms,
            "alpha": alp,
            "compression_ratio_iso": round(ratio_iso, 4),
            "compression_ratio_pub_3000ms": round(ratio_pub, 4),
            "score_pub": round(r_pub, 4),
            "score_back": round(r_back, 4),
            "score_adm": round(r_adm, 4),
            "strict_135_monotone_iso": bool(r_adm > r_back > r_pub),
            "strict_135_monotone_pub": bool(5.0 / c_pub_to > 3.0 / c_pub_to > 1.0 / c_allow),
            "eval_80pct": eval_res,
        }

    return {
        "strat_4fold_power_note": "With k=4 folds, minimum achievable two-sided exact Wilcoxon p is 2*(0.5^4)=0.125 > 0.05; per-fault OOF McNemar (n=40) and LOCO (n=10) are reported alongside.",
        "loco_10class_paired_tests": loco_tests,
        "strat_4fold_oof_mcnemar_80pct": mcnemar_80,
        "apfdc": apfdc_summary,
        "cost_function_sensitivity": cost_sensitivity,
        "strat_4fold_80_means": {m: strat_m["80%"][m]["weighted_recall"] for m in methods_cmp},
    }


# ==================== Adaptive Serial, Order Ablation & Binomial CIs ====================

def analyze_serial_and_order() -> tuple[dict[str, Any], dict[str, Any]]:
    serial = json.loads((PROC_DIR / "serial_adaptive_cmp.json").read_text(encoding="utf-8"))
    order = json.loads((PROC_DIR / "order_ablation.json").read_text(encoding="utf-8"))

    scens = serial["scenarios"]
    ex_p = [float(s["exhaustive"]["probes"]) for s in scens]
    ad_p = [float(s["adaptive"]["probes"]) for s in scens]
    ex_s = [float(s["exhaustive"]["seconds"]) for s in scens]
    ad_s = [float(s["adaptive"]["seconds"]) for s in scens]

    a12_p, d_p = vargha_delaney_a12_and_cliffs_delta(ex_p, ad_p)
    a12_s, d_s = vargha_delaney_a12_and_cliffs_delta(ex_s, ad_s)

    ex_first = [s for s in scens if s["order"][0] == "exhaustive"]
    ad_first = [s for s in scens if s["order"][0] == "adaptive"]

    def _subset_red(items):
        ep = sum(s["exhaustive"]["probes"] for s in items)
        ap = sum(s["adaptive"]["probes"] for s in items)
        es = sum(s["exhaustive"]["seconds"] for s in items)
        as_ = sum(s["adaptive"]["seconds"] for s in items)
        return {
            "n": len(items),
            "probe_reduction_pct": round(100.0 * (1.0 - ap / ep), 2),
            "time_reduction_pct": round(100.0 * (1.0 - as_ / es), 2),
        }

    serial_stats = {
        "n_scenarios": len(scens),
        "probes_saved_per_scenario": {
            "wilcoxon": exact_wilcoxon_signed_rank(ex_p, ad_p),
            "paired_bootstrap_diff_95ci": paired_bootstrap_ci(ex_p, ad_p),
            "aggregate_reduction_95ci": paired_bootstrap_ci(ex_p, ad_p, ratio_mode=True),
            "vargha_delaney_a12": a12_p,
            "cliffs_delta": d_p,
        },
        "seconds_saved_per_scenario": {
            "wilcoxon": exact_wilcoxon_signed_rank(ex_s, ad_s),
            "paired_bootstrap_diff_95ci": paired_bootstrap_ci(ex_s, ad_s),
            "aggregate_reduction_95ci": paired_bootstrap_ci(ex_s, ad_s, ratio_mode=True),
            "vargha_delaney_a12": a12_s,
            "cliffs_delta": d_s,
        },
        "alternating_order_split": {
            "exhaustive_first": _subset_red(ex_first),
            "adaptive_first": _subset_red(ad_first),
        },
    }

    rev, fwd = order["reverse"], order["forward"]
    mean_main_e = 0.5 * (rev["main"]["elapsed_sec"] + fwd["main"]["elapsed_sec"])
    mean_short_e = 0.5 * (rev["short"]["elapsed_sec"] + fwd["short"]["elapsed_sec"])
    mean_bal_e = 0.5 * (rev["balanced"]["elapsed_sec"] + fwd["balanced"]["elapsed_sec"])
    mean_main_p = 0.5 * (rev["main"]["probe_wall_sec"] + fwd["main"]["probe_wall_sec"])
    mean_short_p = 0.5 * (rev["short"]["probe_wall_sec"] + fwd["short"]["probe_wall_sec"])
    mean_bal_p = 0.5 * (rev["balanced"]["probe_wall_sec"] + fwd["balanced"]["probe_wall_sec"])

    non_probe_shares = []
    for g in (rev, fwd):
        for p in ("main", "short", "balanced"):
            row = g[p]
            non_probe_shares.append((row["apply_And_health_sec"] + row["other_sec"]) / row["elapsed_sec"])
    mean_non_probe_main = 0.5 * (
        (rev["main"]["apply_And_health_sec"] + rev["main"]["other_sec"]) / rev["main"]["elapsed_sec"]
        + (fwd["main"]["apply_And_health_sec"] + fwd["main"]["other_sec"]) / fwd["main"]["elapsed_sec"]
    )

    order_stats = {
        "symmetric_mean_elapsed_sec": {
            "main": round(mean_main_e, 2),
            "short": round(mean_short_e, 2),
            "balanced": round(mean_bal_e, 2),
        },
        "symmetric_mean_probe_wall_sec": {
            "main": round(mean_main_p, 2),
            "short": round(mean_short_p, 2),
            "balanced": round(mean_bal_p, 2),
        },
        "symmetric_saving_pct": {
            "balanced_vs_main_elapsed": round(100.0 * (1.0 - mean_bal_e / mean_main_e), 2),
            "balanced_vs_short_elapsed": round(100.0 * (1.0 - mean_bal_e / mean_short_e), 2),
            "balanced_vs_main_probe_wall": round(100.0 * (1.0 - mean_bal_p / mean_main_p), 2),
            "balanced_vs_short_probe_wall": round(100.0 * (1.0 - mean_bal_p / mean_short_p), 2),
            "short_vs_main_elapsed_slowdown_pct": round(100.0 * (mean_short_e / mean_main_e - 1.0), 2),
        },
        "amdahl_ceiling": {
            "non_probe_share_min_pct": round(100.0 * min(non_probe_shares), 2),
            "non_probe_share_max_pct": round(100.0 * max(non_probe_shares), 2),
            "main_non_probe_share_pct": round(100.0 * mean_non_probe_main, 2),
            "theoretical_max_total_reduction_pct": round(100.0 * (1.0 - mean_non_probe_main), 2),
        },
        "cross_run_drift_balanced_pct": round(100.0 * (fwd["balanced"]["elapsed_sec"] / rev["balanced"]["elapsed_sec"] - 1.0), 2),
    }
    return serial_stats, order_stats


def analyze_exact_cis_and_public() -> dict[str, Any]:
    pub = read_public_archive(RAW_PUB)
    raw_rows = [json.loads(line) for line in (RAW_PUB / "records.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]

    pub_medians = {}
    for exp in pub.get("experiments", []):
        eid = exp["exp_id"]
        vals = sorted(float(r["duration_ms"]) for r in raw_rows if r["exp_id"] == eid)
        if not vals:
            continue
        pub_medians[eid] = nonparametric_median_ci(vals, alpha=0.05)

    # Also summarize independent 2026-12-25 IPv6 negative-control archive separately (without mutating public_main)
    v6_neg_medians = {}
    batch_stats: dict[str, dict[str, Any]] = {}
    for archive_tag, rows_src in [("2026-12-16_public_main", raw_rows)]:
        by_b: dict[int, list[dict[str, Any]]] = {}
        for r in rows_src:
            by_b.setdefault(int(r.get("batch", 0)), []).append(r)
        batch_stats[archive_tag] = {
            f"batch_{b}": {
                "n": len(items),
                "median_ms": round(median(float(x["duration_ms"]) for x in items), 2),
                "origin_log_hits": sum(bool(x.get("origin_log_hit")) for x in items),
            }
            for b, items in sorted(by_b.items())
        }

    if (RAW_PUB_V6_NEG / "records.jsonl").is_file():
        neg_rows = [
            json.loads(line)
            for line in (RAW_PUB_V6_NEG / "records.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        for eid in sorted({r["exp_id"] for r in neg_rows}):
            vals = sorted(float(r["duration_ms"]) for r in neg_rows if r["exp_id"] == eid)
            v6_neg_medians[eid] = nonparametric_median_ci(vals, alpha=0.05)
        by_b_neg: dict[int, list[dict[str, Any]]] = {}
        for r in neg_rows:
            by_b_neg.setdefault(int(r.get("batch", 0)), []).append(r)
        batch_stats["2026-12-25_public_ipv6_neg"] = {
            f"batch_{b}": {
                "n": len(items),
                "known": sum(x.get("observed") != "UNKNOWN" for x in items),
                "unknown": sum(x.get("observed") == "UNKNOWN" for x in items),
                "median_ms": round(median(float(x["duration_ms"]) for x in items), 2),
                "origin_log_hits": sum(bool(x.get("origin_log_hit")) for x in items),
            }
            for b, items in sorted(by_b_neg.items())
        }

    return {
        "clopper_pearson_95ci": {
            "main_single_fault_top1_40_40": clopper_pearson_ci(40, 40),
            "ext_exact_match_18_18": clopper_pearson_ci(18, 18),
            "holdout_e15_e18_4_4": clopper_pearson_ci(4, 4),
            "control_false_positive_0_8": clopper_pearson_ci(0, 8),
            "public_known_conformant_80_80": clopper_pearson_ci(80, 80),
            "public_conservative_lower_80_110": clopper_pearson_ci(80, 110),
            "public_combined_known_97_97": clopper_pearson_ci(97, 97),
            "public_combined_conservative_97_130": clopper_pearson_ci(97, 130),
        },
        "public_latency_nonparam_median_ci": pub_medians,
        "public_ipv6_neg_20261225_median_ci": v6_neg_medians,
        "public_batch_descriptive_stats": batch_stats,
    }


# ==================== Synthetic Scalability Microbenchmark ====================

def run_scalability_benchmark() -> dict[str, Any]:
    """Measure CPU time and peak memory on synthetic nftables rulesets (100-5000) and selection matrices (36-1000)."""
    nft_results = []
    for n_rules in (100, 500, 1000, 5000):
        lines = [
            "table inet pg_scale {",
            "  chain input {",
            "    type filter hook input priority 0; policy drop;",
        ]
        for i in range(n_rules):
            octet2 = (i // 250) % 250
            octet3 = i % 250
            port = 8000 + (i % 50)
            act = "accept" if i % 2 == 0 else "drop"
            lines.append(f"    ip saddr 10.{octet2}.{octet3}.0/24 tcp dport {port} counter packets 0 bytes 0 {act}")
        lines.extend(["  }", "}"])
        ruleset = "\n".join(lines)

        tracemalloc.start()
        t0 = time.perf_counter()
        chains = parse_nft_ruleset(ruleset)
        parse_ms = (time.perf_counter() - t0) * 1000.0

        t1 = time.perf_counter()
        anomalies = detect_rule_anomalies(chains)
        anom_ms = (time.perf_counter() - t1) * 1000.0
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        nft_results.append({
            "rules": n_rules,
            "anomalies_found": len(anomalies),
            "parse_ms": round(parse_ms, 2),
            "anomaly_detect_ms": round(anom_ms, 2),
            "peak_mem_kib": round(peak_bytes / 1024.0, 1),
        })

    sel_results = []
    rng = random.Random(BOOT_SEED)
    for n_cases, n_faults in ((36, 40), (100, 80), (300, 150), (1000, 200)):
        syn_cases = [
            TestCase(
                f"syn_{i:04d}", f"R{i:04d}", f"P{i:04d}",
                ("public_client", "internal_client", "authorized_admin")[i % 3],
                ("direct_ip", "proxy_overlay")[i % 2],
                ("ipv4", "ipv6")[(i // 2) % 2],
                ("public", "backend", "admin")[i % 3],
                "http",
                "DENY" if i % 2 else "ALLOW",
                ("medium", "high", "critical")[i % 3],
                (1.0, 3.0, 5.0)[i % 3],
            )
            for i in range(n_cases)
        ]
        fault_ids = [f"F{j:04d}" for j in range(n_faults)]
        f_weights = {fid: (1.0, 3.0, 5.0)[j % 3] for j, fid in enumerate(fault_ids)}
        cov = {
            c.case_id: set(rng.sample(fault_ids, k=min(n_faults, 3 + (idx % 6))))
            for idx, c in enumerate(syn_cases)
        }
        costs = compute_costs(syn_cases, cost_mode="unit")
        budget = math.floor(0.8 * n_cases)

        tracemalloc.start()
        t0 = time.perf_counter()
        s_rf = select_orig_wg_risk_fill(syn_cases, cov, f_weights, costs, budget)
        rf_ms = (time.perf_counter() - t0) * 1000.0

        t1 = time.perf_counter()
        s_wg2 = select_wg_2phase(syn_cases, cov, f_weights, costs, budget)
        wg2_ms = (time.perf_counter() - t1) * 1000.0
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        sel_results.append({
            "cases": n_cases,
            "faults": n_faults,
            "budget_80": budget,
            "selected_rf": len(s_rf),
            "selected_wg2": len(s_wg2),
            "risk_fill_ms": round(rf_ms, 2),
            "wg_2phase_ms": round(wg2_ms, 2),
            "peak_mem_kib": round(peak_bytes / 1024.0, 1),
        })

    return {"nftables_ruleset": nft_results, "budgeted_selection": sel_results}


def build_stats_report(*, include_scalability: bool = True) -> dict[str, Any]:
    metrics = json.loads((PROC_DIR / "metrics.json").read_text(encoding="utf-8"))
    cases, faults, coverage, records_by_sr, _ = _load_isolated_archive()
    rq2_rigor = analyze_rq2_rigor(cases, faults, coverage, records_by_sr, metrics)
    serial_stats, order_stats = analyze_serial_and_order()
    exact_cis = analyze_exact_cis_and_public()

    report: dict[str, Any] = {
        "bootstrap_seed": BOOT_SEED,
        "bootstrap_reps": BOOT_REPS,
        "rq2_rigor": rq2_rigor,
        "serial_adaptive_stats": serial_stats,
        "order_ablation_stats": order_stats,
        "exact_confidence_intervals": exact_cis,
    }
    if include_scalability:
        report["scalability"] = run_scalability_benchmark()
    return report


def main() -> None:
    PROC_DIR.mkdir(parents=True, exist_ok=True)
    if "--check" in sys.argv:
        saved = json.loads(OUT_PATH.read_text(encoding="utf-8"))
        recomputed = build_stats_report(include_scalability=False)
        for key in ("bootstrap_seed", "bootstrap_reps", "rq2_rigor", "serial_adaptive_stats", "order_ablation_stats", "exact_confidence_intervals"):
            assert saved[key] == recomputed[key], f"stats_rigor.json mismatch in section {key}"
        sc = saved.get("scalability", {})
        assert len(sc.get("nftables_ruleset", [])) == 4 and len(sc.get("budgeted_selection", [])) == 4
        assert all(row["parse_ms"] >= 0 and row["anomaly_detect_ms"] >= 0 for row in sc["nftables_ruleset"])
        assert all(row["risk_fill_ms"] >= 0 and row["wg_2phase_ms"] >= 0 for row in sc["budgeted_selection"])
        print("[stats] All deterministic statistical rigor metrics matched archived stats_rigor.json")
        return

    report = build_stats_report(include_scalability=True)
    OUT_PATH.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[stats] Wrote -> {OUT_PATH}")
    loco_auc = report["rq2_rigor"]["loco_10class_paired_tests"]["auc_normalized_20_100"]
    print(f"  LOCO AUC RiskFill vs Orig-WG: p={loco_auc['RiskFill_vs_Orig-WG']['wilcoxon']['p_exact']} A12={loco_auc['RiskFill_vs_Orig-WG']['vargha_delaney_a12']}")
    ser = report["serial_adaptive_stats"]
    print(f"  Serial probes p={ser['probes_saved_per_scenario']['wilcoxon']['p_exact']}, time p={ser['seconds_saved_per_scenario']['wilcoxon']['p_exact']}")
    print("  Scalability nftables:", [(r["rules"], r["parse_ms"], r["anomaly_detect_ms"]) for r in report["scalability"]["nftables_ruleset"]])
    print("  Scalability selection:", [(r["cases"], r["risk_fill_ms"], r["wg_2phase_ms"]) for r in report["scalability"]["budgeted_selection"]])


if __name__ == "__main__":
    main()
