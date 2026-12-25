"""Regression tests for prediction-set comparison, masking audits, and raw archive integrity."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import sys

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "experiments") not in sys.path:
    sys.path.insert(0, str(ROOT / "experiments"))

from eval_paired_replay import AUDIT_OUT_PATH, compare_masking_outcomes  # noqa: E402
from verify_followup import verify_followup_archive  # noqa: E402
from verify_monitor import (  # noqa: E402
    verify_abba_archive,
    verify_order_peak_archive,
    verify_public_archives,
)


# ==================== 3.1 Prediction-Set & Top-1 Comparison ====================

def test_compare_masking_outcomes_all_cases():
    truth = {"firewall_ipv4_policy", "reverse_proxy_config"}

    # 1. Both exact & identical layer sets (order-independent!)
    c1 = compare_masking_outcomes(
        ["reverse_proxy_config", "firewall_ipv4_policy"], "firewall_ipv4_policy", False,
        ["firewall_ipv4_policy", "reverse_proxy_config"], "firewall_ipv4_policy", False,
        truth,
    )
    assert c1["a_exact"] and c1["b_exact"]
    assert not c1["exact_disagree"]
    assert not c1["layer_set_disagree"]
    assert not c1["top1_order_disagree"]
    assert not c1["top1_hit_disagree"]
    assert not c1["abstain_disagree"]

    # 2. Both WRONG with DIFFERENT wrong sets -> exact_disagree=False, layer_set_disagree=True!
    c2 = compare_masking_outcomes(
        ["firewall_ipv6_policy"], "firewall_ipv6_policy", False,
        ["service_binding"], "service_binding", False,
        truth,
    )
    assert not c2["a_exact"] and not c2["b_exact"]
    assert not c2["exact_disagree"]
    assert c2["layer_set_disagree"]
    assert c2["top1_order_disagree"]
    assert not c2["top1_hit_disagree"]  # neither hit
    assert not c2["top1_order_both_hit"]

    # 3. Same layer set, different Top-1 order, BOTH hit truth (E09 pattern)
    c3 = compare_masking_outcomes(
        ["firewall_ipv4_policy", "reverse_proxy_config"], "firewall_ipv4_policy", False,
        ["reverse_proxy_config", "firewall_ipv4_policy"], "reverse_proxy_config", False,
        truth,
    )
    assert not c3["layer_set_disagree"]
    assert c3["top1_order_disagree"]
    assert not c3["top1_hit_disagree"]
    assert c3["top1_order_both_hit"]

    # 4. Different Top-1 where only one hits truth
    c4 = compare_masking_outcomes(
        ["firewall_ipv4_policy"], "firewall_ipv4_policy", False,
        ["service_binding"], "service_binding", False,
        truth,
    )
    assert c4["layer_set_disagree"]
    assert c4["top1_order_disagree"]
    assert c4["top1_hit_disagree"]
    assert not c4["top1_order_both_hit"]

    # 5. One abstained, one predicted
    c5 = compare_masking_outcomes(
        ["firewall_ipv4_policy"], "firewall_ipv4_policy", True,
        ["firewall_ipv4_policy"], "firewall_ipv4_policy", False,
        truth,
    )
    assert c5["abstain_disagree"]
    assert c5["layer_set_disagree"]
    assert c5["top1_order_disagree"]
    assert c5["top1_hit_disagree"]
    assert c5["a_layers"] == [] and c5["a_top1"] is None

    # 6. Both abstained
    c6 = compare_masking_outcomes(
        ["firewall_ipv4_policy"], "firewall_ipv4_policy", True,
        [], None, True,
        truth,
    )
    assert not c6["abstain_disagree"]
    assert not c6["layer_set_disagree"]
    assert not c6["top1_order_disagree"]
    assert not c6["top1_hit_disagree"]


def test_paired_recovery_audit_artifact_structure_and_e09_e11_invariants():
    assert AUDIT_OUT_PATH.is_file()
    audit = json.loads(AUDIT_OUT_PATH.read_text(encoding="utf-8"))

    m1 = audit["masking_single_loss"]
    m2 = audit["masking_double_loss"]
    comb = audit["combined_masking"]

    # E11 cleanly excluded without inflating denominators (17 valid scenarios)
    assert m1["evaluated_scenario_count"] == 17 and "E11" not in m1["evaluated_scenarios"]
    assert m1["excluded_scenarios"] == [{"scenario_id": "E11", "reason": "no_non_unknown_observations", "valid_positions": 0}]
    assert m2["evaluated_scenario_count"] == 17 and m2["excluded_scenarios"] == m1["excluded_scenarios"]

    # Single-loss (680) and double-loss (13,260) verified counts
    assert m1["trials"] == 680 and m2["trials"] == 13260 and comb["total_trials"] == 13940
    assert m1["strategies"]["ingress_service"]["exact"] == 674
    assert m1["strategies"]["full40"]["exact"] == 674
    assert m2["strategies"]["ingress_service"]["exact"] == 13024
    assert m2["strategies"]["full40"]["exact"] == 13024

    c1 = m1["ingress_service_vs_full40"]
    c2 = m2["ingress_service_vs_full40"]
    assert c1["predicted_layer_set_disagreements"] == 0 and c2["predicted_layer_set_disagreements"] == 0
    assert c1["top1_order_disagreements"] == 1 and c2["top1_order_disagreements"] == 35
    assert c1["top1_hit_disagreements"] == 0 and c2["top1_hit_disagreements"] == 0
    assert c1["top1_order_disagreements_both_hit"] == 1 and c2["top1_order_disagreements_both_hit"] == 35
    assert list(comb["by_scenario"].keys()) == ["E09"]
    assert comb["by_scenario"]["E09"]["top1_order_disagreements"] == 36
    assert comb["by_scenario"]["E09"]["top1_hit_disagreements"] == 0


# ==================== 3.2 Archive Integrity & Tamper Detection ====================

def _copy_followup_fixture(tmp_path: Path) -> tuple[Path, Path]:
    raw_src = ROOT / "results" / "raw" / "followup_20261225T032611Z"
    proc_src = ROOT / "results" / "processed" / "followup_bench_20261225.json"
    raw_dst = tmp_path / "followup_raw"
    shutil.copytree(raw_src, raw_dst)
    proc_dst = tmp_path / "followup_proc.json"
    shutil.copy2(proc_src, proc_dst)
    return raw_dst, proc_dst


def test_followup_archive_integrity_detects_tampering(tmp_path: Path):
    # Clean copy passes
    raw_dir, proc_path = _copy_followup_fixture(tmp_path / "clean")
    res = verify_followup_archive(raw_dir, proc_path, check_dedup=False)
    assert res["total_runs"] == 288

    # 1. Duplicate record detected
    r_dup, p_dup = _copy_followup_fixture(tmp_path / "dup")
    lines = (r_dup / "runs.jsonl").read_text(encoding="utf-8").splitlines()
    (r_dup / "runs.jsonl").write_text("\n".join(lines[:-1] + [lines[0]]) + "\n", encoding="utf-8")
    with pytest.raises(AssertionError, match="Run key design mismatch"):
        verify_followup_archive(r_dup, p_dup, check_dedup=False)

    # 2. Missing round detected
    r_miss, p_miss = _copy_followup_fixture(tmp_path / "miss_round")
    rows = [json.loads(l) for l in (r_miss / "runs.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    rows_r12 = [r for r in rows if r["round"] != 3]
    (r_miss / "runs.jsonl").write_text("\n".join(json.dumps(r) for r in rows_r12) + "\n", encoding="utf-8")
    with pytest.raises(AssertionError, match="Expected 288 rows"):
        verify_followup_archive(r_miss, p_miss, check_dedup=False)

    # 3. Missing strategy detected
    r_st, p_st = _copy_followup_fixture(tmp_path / "miss_strat")
    rows_ns = [r for r in rows if r["strategy"] != "full40"]
    (r_st / "runs.jsonl").write_text("\n".join(json.dumps(r) for r in rows_ns) + "\n", encoding="utf-8")
    with pytest.raises(AssertionError, match="Expected 288 rows"):
        verify_followup_archive(r_st, p_st, check_dedup=False)

    # 4. Wrong scenario group detected
    r_grp, p_grp = _copy_followup_fixture(tmp_path / "bad_grp")
    bad_rows = [dict(r) for r in rows]
    bad_rows[0]["group"] = "compound"
    (r_grp / "runs.jsonl").write_text("\n".join(json.dumps(r) for r in bad_rows) + "\n", encoding="utf-8")
    with pytest.raises(AssertionError, match="group mismatch"):
        verify_followup_archive(r_grp, p_grp, check_dedup=False)

    # 5. Summary mismatch against raw runs detected
    r_sum, p_sum = _copy_followup_fixture(tmp_path / "bad_sum")
    s_obj = json.loads(p_sum.read_text(encoding="utf-8"))
    s_obj["by_strategy"]["adaptive_followup"]["fault_exact_matches"] += 1
    p_sum.write_text(json.dumps(s_obj), encoding="utf-8")
    (r_sum / "summary.json").write_text(json.dumps(s_obj), encoding="utf-8")
    with pytest.raises(AssertionError, match="by_strategy differs"):
        verify_followup_archive(r_sum, p_sum, check_dedup=False)


def test_abba_archive_integrity_detects_order_and_summary_errors(tmp_path: Path):
    abba_src = ROOT / "results" / "raw" / "monitor_abba_20261225T034716Z"
    proc_src = ROOT / "results" / "processed" / "monitor_abba_20261225.json"

    # 1. Wrong ABBA sequence order detected
    abba_bad_seq = tmp_path / "abba_seq"
    shutil.copytree(abba_src, abba_bad_seq)
    p_seq = tmp_path / "abba_seq_proc.json"
    obj = json.loads(proc_src.read_text(encoding="utf-8"))
    obj["sequence"] = ["OFF_1", "ON_1", "OFF_2", "ON_2"]
    p_seq.write_text(json.dumps(obj), encoding="utf-8")
    (abba_bad_seq / "summary.json").write_text(json.dumps(obj), encoding="utf-8")
    with pytest.raises(AssertionError, match="ABBA sequence mismatch"):
        verify_abba_archive(abba_bad_seq, p_seq)

    # 2. Tampered overhead summary detected
    abba_bad_ov = tmp_path / "abba_ov"
    shutil.copytree(abba_src, abba_bad_ov)
    p_ov = tmp_path / "abba_ov_proc.json"
    obj2 = json.loads(proc_src.read_text(encoding="utf-8"))
    obj2["comparison"]["elapsed_overhead_sec"] = 9.99
    p_ov.write_text(json.dumps(obj2), encoding="utf-8")
    (abba_bad_ov / "summary.json").write_text(json.dumps(obj2), encoding="utf-8")
    with pytest.raises(AssertionError, match="ABBA comparison mismatch"):
        verify_abba_archive(abba_bad_ov, p_ov)


def test_order_peak_and_public_archive_integrity_checks(tmp_path: Path):
    # 1. Falsifying forward_main 39/40 -> 40/40 is caught
    ord_src = ROOT / "results" / "raw" / "order-20261225T020507243227Z"
    peak_src = ROOT / "results" / "processed" / "order_peak_20261225.json"
    ord_copy = tmp_path / "ord_copy"
    shutil.copytree(ord_src, ord_copy)
    peak_copy = tmp_path / "peak_copy.json"
    raw_oa = json.loads((ord_copy / "order_ablation.json").read_text(encoding="utf-8"))
    raw_oa["forward"]["main"]["detected"] = 40
    (ord_copy / "order_ablation.json").write_text(json.dumps(raw_oa), encoding="utf-8")
    shutil.copy2(peak_src, peak_copy)
    with pytest.raises(AssertionError, match="forward_main detected mismatch"):
        verify_order_peak_archive(ord_copy, peak_copy)

    # 2. Public archive UNKNOWN must NEVER be counted as conformant
    pub_main = tmp_path / "pub_main"
    pub_neg = tmp_path / "pub_neg"
    shutil.copytree(ROOT / "results" / "raw" / "public_main", pub_main)
    shutil.copytree(ROOT / "results" / "raw" / "public_ipv6_neg_20261225", pub_neg)
    neg_proc = tmp_path / "pub_neg.json"
    neg_obj = json.loads((ROOT / "results" / "processed" / "public_ipv6_neg.json").read_text(encoding="utf-8"))
    # Tamper P3d to count all 3 UNKNOWNs as known
    neg_obj["experiments"][0]["known_samples"] = 10
    neg_obj["experiments"][0]["unknown_samples"] = 0
    neg_proc.write_text(json.dumps(neg_obj), encoding="utf-8")
    with pytest.raises(AssertionError, match="public_ipv6_neg.json tally mismatch"):
        verify_public_archives(pub_main, pub_neg, neg_proc)
