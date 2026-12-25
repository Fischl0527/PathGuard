"""Unit tests for WG-2Phase budgeted selection, timeout cost inversion, and zero-leakage splits."""

from __future__ import annotations

from itertools import combinations

from pathguard.models import TestCase
from pathguard.evaluation import FaultMeta, evaluate_all_methods, loco_splits, stratified_k_folds
from pathguard.selector import (
    compute_costs,
    select_orig_wg,
    select_orig_wg_rand_fill,
    select_orig_wg_risk_fill,
    select_wg_2phase,
)


def _toy_cases() -> list[TestCase]:
    return [
        TestCase("t_pub_allow", "I04", "p1", "public_client", "proxy_overlay", "ipv4", "public", "http", "ALLOW", "medium", 1.0),
        TestCase("t_back_deny", "I02", "p2", "public_client", "direct_ip", "ipv4", "backend", "http", "DENY", "high", 3.0),
        TestCase("t_adm_deny_v4", "I03", "p3", "public_client", "direct_ip", "ipv4", "admin", "http", "DENY", "critical", 5.0),
        TestCase("t_adm_deny_v6", "I03", "p3", "public_client", "direct_ip", "ipv6", "admin", "http", "DENY", "critical", 5.0),
    ]


def test_wg2phase_matches_exhaustive_and_breaks_1cover_saturation():
    cases = _toy_cases()
    faults = {
        "m1": FaultMeta("m1", "c1", "medium", 1.0),
        "m2": FaultMeta("m2", "c2", "high", 3.0),
        "m3": FaultMeta("m3", "c3", "critical", 5.0),
    }
    cov = {
        "t_pub_allow": {"m1"},
        "t_back_deny": {"m2"},
        "t_adm_deny_v4": {"m3"},
        "t_adm_deny_v6": set(),  # unseen fault on eval, high static risk prior
    }
    weights = {k: v.weight for k, v in faults.items()}
    costs = compute_costs(cases, cost_mode="unit")

    # At budget=2, optimal 1-cover selects t_adm_deny_v4 (5) + t_back_deny (3) = 8
    sel_2 = select_wg_2phase(cases, cov, weights, costs, budget=2.0)
    best_opt = max(
        (
            sum(weights[m] for m in set().union(*(cov[c.case_id] for c in comb)))
            for comb in combinations(cases, 2)
        )
    )
    got = sum(weights[m] for m in set().union(*(cov[cid] for cid in sel_2)))
    assert got == best_opt == 8.0

    # At budget=4, Orig-WG stops at 3 tests (m1,m2,m3 covered -> saturation); WG-2Phase uses budget=4 to include t_adm_deny_v6
    orig_4 = select_orig_wg(cases, cov, weights, costs, budget=4.0)
    wg2_4 = select_wg_2phase(cases, cov, weights, costs, budget=4.0)
    assert len(orig_4) == 3
    assert len(wg2_4) == 4
    assert "t_adm_deny_v6" in wg2_4


def test_timeout_cost_inversion_and_log_cost_recovery():
    cases = _toy_cases()
    latencies = {
        "t_pub_allow": 15.0,
        "t_back_deny": 500.0,
        "t_adm_deny_v4": 500.0,
        "t_adm_deny_v6": 500.0,
    }
    raw_costs = compute_costs(cases, latencies_ms=latencies, cost_mode="raw_ms")
    log_costs = compute_costs(cases, latencies_ms=latencies, cost_mode="log_ms")

    # Under raw_ms, low-risk ALLOW ratio (1/15=0.0667) beats critical DENY (5/500=0.0100) by 6.67x
    assert (1.0 / raw_costs["t_pub_allow"]) > 6.0 * (5.0 / raw_costs["t_adm_deny_v4"])

    # Under log_ms, critical DENY > high DENY > low ALLOW is restored
    r_adm = 5.0 / log_costs["t_adm_deny_v4"]
    r_back = 3.0 / log_costs["t_back_deny"]
    r_pub = 1.0 / log_costs["t_pub_allow"]
    assert r_adm > r_back > r_pub


def test_cv_and_loco_splits_disjoint():
    faults = {
        f"M{i:02d}": FaultMeta(f"M{i:02d}", f"cls_{i // 4}", "high", 3.0)
        for i in range(16)
    }
    for dev, ev in stratified_k_folds(faults, k=4):
        assert dev.isdisjoint(ev)
        assert len(ev) == 4
    for cls_name, dev, ev in loco_splits(faults):
        assert dev.isdisjoint(ev)
        assert all(faults[m].fault_class == cls_name for m in ev)
        assert all(faults[m].fault_class != cls_name for m in dev)

    cases = _toy_cases()
    cov = {c.case_id: set(faults.keys()) if c.risk_weight >= 3 else {"M00"} for c in cases}
    res = evaluate_all_methods(
        cases,
        faults,
        cov,
        dev_fault_ids=set(list(faults.keys())[:12]),
        eval_fault_ids=set(list(faults.keys())[12:]),
        budget_fractions=(0.5, 1.0),
    )
    assert "WG-2Phase" in res["50%"]
    assert "Orig-WG+RiskFill" in res["50%"]
    assert "Orig-WG+RandFill" in res["50%"]
    assert "WG-NoPrior" in res["50%"]
    assert "WG-NoDecay" in res["50%"]
    assert "Random" in res["100%"]

    # Verify Fill baselines consume remaining budget beyond Orig-WG saturation
    costs = compute_costs(cases, cost_mode="unit")
    dev_cov = {c.case_id: {"m1"} if c.case_id == "t_pub_allow" else set() for c in cases}
    w = {"m1": 1.0}
    rfill = select_orig_wg_risk_fill(cases, dev_cov, w, costs, budget=4.0)
    randfill = select_orig_wg_rand_fill(cases, dev_cov, w, costs, budget=4.0, seed=7)
    assert len(rfill) == 4 and len(randfill) == 4


def test_damped_log_cost_eliminates_residual_inversion_and_tie_break():
    cases = _toy_cases()
    # Real isolated median latencies (6.90 ms vs 503.36 ms) and public timeout (3000 ms)
    for timeout_ms in (503.36, 3000.0):
        lat = {
            "t_pub_allow": 6.90,
            "t_back_deny": timeout_ms,
            "t_adm_deny_v4": timeout_ms,
            "t_adm_deny_v6": timeout_ms,
        }
        damped = compute_costs(cases, latencies_ms=lat, cost_mode="log_ms_damped", base_ms=50.0, alpha=0.5)
        r_adm = 5.0 / damped["t_adm_deny_v4"]
        r_back = 3.0 / damped["t_back_deny"]
        r_pub = 1.0 / damped["t_pub_allow"]
        assert r_adm > r_back > r_pub

    # Full lexicographic tie-break: same initial letter 't_', exact gain & weight -> 't_a' beats 't_b'
    c_b = TestCase("t_b", "I01", "p", "public_client", "direct_ip", "ipv4", "public", "http", "DENY", "medium", 1.0)
    c_a = TestCase("t_a", "I01", "p", "public_client", "direct_ip", "ipv4", "public", "http", "DENY", "medium", 1.0)
    sel = select_orig_wg([c_b, c_a], {"t_b": {"m1"}, "t_a": {"m1"}}, {"m1": 1.0}, {"t_b": 1.0, "t_a": 1.0}, budget=1.0)
    assert sel == ["t_a"]

    # Latency-aware worker allocator concentrates budget on timeout-heavy role
    import sys
    from pathlib import Path

    exp_dir = str(Path(__file__).resolve().parents[1] / "experiments")
    if exp_dir not in sys.path:
        sys.path.insert(0, exp_dir)
    from run_iso import allocate_workers_latency_aware

    role_cases = [
        TestCase(f"pub_{i}", "I01", "p", "public_client", "direct_ip", "ipv4", "admin", "http", "DENY", "critical", 5.0)
        for i in range(6)
    ] + [
        TestCase(f"int_{i}", "I02", "p", "internal_client", "proxy_overlay", "ipv4", "public", "http", "ALLOW", "medium", 1.0)
        for i in range(6)
    ] + [
        TestCase(f"adm_{i}", "I03", "p", "authorized_admin", "proxy_overlay", "ipv4", "admin", "http", "ALLOW", "critical", 5.0)
        for i in range(6)
    ]
    lats = {c.case_id: (503.0 if c.role == "public_client" else 7.0) for c in role_cases}
    w_alloc = allocate_workers_latency_aware(role_cases, lats, total_budget=12)
    assert sum(w_alloc.values()) == 12
    assert w_alloc["public_client"] == 6 and w_alloc["internal_client"] == 3 and w_alloc["authorized_admin"] == 3
