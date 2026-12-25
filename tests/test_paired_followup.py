"""Unit tests for dual-stack paired planning and adaptive follow-up selection."""

from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "experiments") not in sys.path:
    sys.path.insert(0, str(ROOT / "experiments"))

from pathguard.followup import select_followup_cases, summarize_post_followup
from pathguard.intent import load_intent
from pathguard.models import ProbeRecord, TestCase
from pathguard.paired_plan import (
    auth_control_cases,
    build_dual_stack_paired_plan,
    enumerate_paired_minimal_plans,
    verify_paired_lower_bound,
)
from pathguard.planner import active_cases, build_test_plan, with_auth_controls
from pathguard.serial_sampling import collect
from verify_regression import solve


def _load_plans():
    base = active_cases(build_test_plan(load_intent(ROOT / "config" / "intent.yaml")))
    full = with_auth_controls(base)
    return base, full


def _make_record(c: TestCase, *, observed: str = "ALLOW", health_ok: bool = True, run_id: str = "r1") -> ProbeRecord:
    return ProbeRecord(
        run_id=run_id,
        case_id=c.case_id,
        scenario_id="",
        source_id=c.role,
        ingress=c.ingress,
        ip_family=c.ip_family,
        service_id=c.service_id,
        protocol=c.protocol,
        expected=c.expected,
        predicted=c.expected,
        observed=observed,
        tcp_status="ok" if observed != "UNKNOWN" else "timeout",
        tls_status="na",
        http_status=200 if observed == "ALLOW" else (403 if observed == "DENY_EVIDENCED" else None),
        response_service_id=c.service_id if observed == "ALLOW" else None,
        duration_ms=5.0,
        timestamp_utc="2026-12-25T00:00:00.000Z",
        request_id=f"req-{c.case_id}",
        evidence_ref="",
        error_class="none" if observed != "UNKNOWN" else "tcp_timeout_unconfirmed",
        health_ok=health_ok,
    )


def test_paired_plan_dedup_and_lower_bound_32_unique():
    base, _full = _load_plans()
    pos, neg = auth_control_cases(base)
    assert len(pos) == 2 and len(neg) == 4

    rows = [
        json.loads(line)
        for line in (ROOT / "results/raw/isolated_main/records.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    r1 = [r for r in rows if r["round"] == 1]
    required, _witnesses, extras, hits = solve(r1)
    suites64 = [frozenset(required) | frozenset(ex) for ex in extras]
    assert len(suites64) == 64

    enum_res = enumerate_paired_minimal_plans(base, suites64)
    lb = verify_paired_lower_bound(base, required, hits)
    assert enum_res["distinct_paired_count"] == 32
    assert lb["minimum_total_size"] == 21
    assert lb["distinct_solutions"] == 32
    assert set(tuple(v) for v in enum_res["paired_plans"].values()) == set(tuple(v) for v in lb["solutions"])

    # Invalid case_id rejected cleanly
    with pytest.raises(ValueError, match="Unknown case_ids"):
        build_dual_stack_paired_plan(base, ["nonexistent:case:id"])


def test_followup_order_invariance_unhealthy_skip_and_isolation():
    base, full = _load_plans()
    reg16 = json.loads((ROOT / "config/regression16.json").read_text(encoding="utf-8"))
    paired21 = set(build_dual_stack_paired_plan(base, reg16))
    catalog = {c.case_id: c for c in full}
    primary_cases = [catalog[cid] for cid in sorted(paired21)]

    # 1. Clean run -> no follow-up triggered
    clean_recs = [_make_record(c, observed="ALLOW") for c in primary_cases]
    dec_clean = select_followup_cases(clean_recs, full, policy="ingress_service")
    assert dec_clean.followup_cases == ()
    assert "no_healthy_unknown_observations" in dec_clean.reasons

    # 2. Service unhealthy (health_ok=False) -> no follow-up triggered even when all UNKNOWN
    down_recs = [_make_record(c, observed="UNKNOWN", health_ok=False) for c in primary_cases]
    dec_down = select_followup_cases(down_recs, full, policy="ingress_service")
    assert dec_down.followup_cases == ()
    assert "service_unhealthy_no_followup" in dec_down.reasons
    assert len(dec_down.skipped_unhealthy) == 21

    # 3. Single healthy UNKNOWN on proxy_overlay + public -> expands ONLY proxy_overlay + public (not backend/admin, not direct_ip)
    target_cid = next(c.case_id for c in primary_cases if c.ingress == "proxy_overlay" and c.service_id == "public")
    mixed_recs = [
        _make_record(c, observed="UNKNOWN" if c.case_id == target_cid else "ALLOW", health_ok=True)
        for c in primary_cases
    ]
    dec_fwd = select_followup_cases(mixed_recs, full, policy="ingress_service", expected_run_id="r1")
    dec_rev = select_followup_cases(list(reversed(mixed_recs)), full, policy="ingress_service", expected_run_id="r1")
    assert dec_fwd == dec_rev  # permutation invariance
    assert len(dec_fwd.followup_cases) > 0
    for cid in dec_fwd.followup_cases:
        c = catalog[cid]
        assert c.ingress == "proxy_overlay" and c.service_id == "public"

    # 4. Run-ID mismatch rejected
    with pytest.raises(ValueError, match="Run ID mismatch"):
        select_followup_cases(mixed_recs, full, policy="ingress_service", expected_run_id="r2")

    # 5. Multiple unknowns across two (ingress, service) groups merge cleanly without duplicates
    other_cid = next(c.case_id for c in primary_cases if c.ingress == "direct_ip" and c.service_id == "backend")
    multi_recs = [
        _make_record(c, observed="UNKNOWN" if c.case_id in (target_cid, other_cid) else "ALLOW", health_ok=True)
        for c in primary_cases
    ]
    dec_multi = select_followup_cases(multi_recs, full, policy="ingress_service")
    assert len(dec_multi.selected_cases) == len(set(dec_multi.selected_cases))
    groups_added = {(catalog[cid].ingress, catalog[cid].service_id) for cid in dec_multi.followup_cases}
    assert groups_added <= {("proxy_overlay", "public"), ("direct_ip", "backend")}

    # 6. Post-followup summary separates UNOBSERVED vs UNKNOWN vs DENY_EVIDENCED
    all_obs = list(mixed_recs) + [
        _make_record(catalog[cid], observed="UNKNOWN" if i == 0 else "DENY_EVIDENCED")
        for i, cid in enumerate(dec_fwd.followup_cases)
    ]
    post = summarize_post_followup(all_obs, full, dec_fwd)
    assert post["status_counts"]["UNOBSERVED"] == 40 - len(dec_fwd.selected_cases)
    assert len(post["still_unknown_after_followup"]) == 1
    assert any(r.startswith("followup_still_unknown:1") for r in post["reasons"])


def test_unselected_masking_invariance_and_serial_provenance_subset():
    base, full = _load_plans()
    reg16 = json.loads((ROOT / "config/regression16.json").read_text(encoding="utf-8"))
    paired21 = set(build_dual_stack_paired_plan(base, reg16))

    clip = json.loads((ROOT / "results/raw/serial-20261220/E06.json").read_text(encoding="utf-8"))
    all_rows = [replace(ProbeRecord(**r), scenario_id="", run_id="", request_id="", evidence_ref="", counter_hits=[]) for r in clip["rows"]]
    unselected_cid = next(r.case_id for r in all_rows if r.case_id not in paired21)

    # Masking an unselected record cannot affect round-1 primary decision
    prim_orig = [r for r in all_rows if r.case_id in paired21]
    prim_after = [
        replace(r, observed="UNKNOWN") if r.case_id == unselected_cid else r
        for r in all_rows
        if r.case_id in paired21
    ]
    d1 = select_followup_cases(prim_orig, full, policy="ingress_service")
    d2 = select_followup_cases(prim_after, full, policy="ingress_service")
    assert d1 == d2

    # Serial evidence sources must stay strictly inside selected visible cases
    selected_rows = [r for r in all_rows if r.case_id in set(d1.selected_cases)]
    samples = collect(selected_rows, lambda r: clip["exhaustive"]["samples"][r.case_id], True)
    assert set(samples["sources"].values()) <= set(d1.selected_cases)


def test_indep_scenarios_dedup_unified_fields_and_catches_cross_group_copy():
    if str(ROOT / "lab") not in sys.path:
        sys.path.insert(0, str(ROOT / "lab"))
    from ext_mutations import build_ext_scenarios
    from indep_scenarios import (
        IndepScenario,
        assert_no_duplicate_scenarios,
        build_indep_scenarios,
        existing_scenario_fingerprints,
    )
    from mutations import build_scenarios

    # 1. All 24 F01-F24 pass strict unified-field deduplication against all 66 existing configs
    assert len(build_scenarios()) + len(build_ext_scenarios()) == 66
    existing_fps = existing_scenario_fingerprints()
    assert len(existing_fps) == 65  # 66 existing configs (C01 and C04 share the clean reference config)
    indep = build_indep_scenarios()
    assert len(indep) == 24

    # 2. Copying an existing main scenario (M01) with default off interventions MUST be rejected
    m01 = build_scenarios()["M01"]
    dup_m01 = IndepScenario(
        "DUP_M01", "unseen_single", "copy of M01",
        m01.origin_nft, m01.edge_nft, m01.nginx_conf,
        service_binds=dict(m01.service_binds),
        true_layers=("firewall_ipv6_policy",),
    )
    with pytest.raises(AssertionError, match="duplicates existing M01"):
        assert_no_duplicate_scenarios([dup_m01], existing_fps)

    # 3. Copying an existing extended scenario (E06) MUST also be rejected
    e06 = build_ext_scenarios()["E06"]
    dup_e06 = IndepScenario(
        "DUP_E06", "compound", "copy of E06",
        e06.origin_nft, e06.edge_nft, e06.nginx_conf,
        service_binds=dict(e06.service_binds),
        stop_origin_svc=e06.stop_origin_svc,
        stop_nginx=e06.stop_nginx,
        true_layers=("firewall_ipv6_policy", "reverse_proxy_config"),
    )
    with pytest.raises(AssertionError, match="duplicates existing E06"):
        assert_no_duplicate_scenarios([dup_e06], existing_fps)

    # 4. Copying within the new F01-F24 suite MUST also be rejected
    f01 = indep["F01"]
    dup_f01 = replace(f01, scenario_id="DUP_F01")
    with pytest.raises(AssertionError, match="duplicates new F01"):
        assert_no_duplicate_scenarios([f01, dup_f01], existing_fps)
