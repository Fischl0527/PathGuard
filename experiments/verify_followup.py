#!/usr/bin/env python3
"""Pure offline verification of the 288-run independent 5-node confirmatory benchmark (F01-F24).

Reads frozen raw JSONL & summary archives only — never invokes Docker, SSH, fault injection,
or live network probes.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
from statistics import mean, median
import sys
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "lab")]

from indep_scenarios import build_indep_scenarios  # noqa: E402

STRATEGIES = ("fixed20_g41", "paired21", "adaptive_followup", "full40")
GROUPS = ("control", "unseen_single", "compound", "incomplete_obs")
ROUNDS = (1, 2, 3)

DEFAULT_RAW_DIR = ROOT / "results" / "raw" / "followup_20261225T032611Z"
DEFAULT_PROC_PATH = ROOT / "results" / "processed" / "followup_bench_20261225.json"


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _agg_runs(rs: list[dict[str, Any]]) -> dict[str, Any]:
    n = len(rs)
    fault_rs = [x for x in rs if x["group"] != "control"]
    ctrl_rs = [x for x in rs if x["group"] == "control"]
    return {
        "runs": n,
        "exact_matches": sum(x["exact_match"] for x in rs),
        "exact_rate": round(sum(x["exact_match"] for x in rs) / n, 4) if n else 0.0,
        "fault_exact_matches": sum(x["exact_match"] for x in fault_rs),
        "fault_runs": len(fault_rs),
        "fault_exact_rate": round(sum(x["exact_match"] for x in fault_rs) / len(fault_rs), 4) if fault_rs else None,
        "fault_top1_hits": sum(x["top1_hit"] for x in fault_rs),
        "control_false_positives": sum(x["control_false_positive"] for x in ctrl_rs),
        "control_runs": len(ctrl_rs),
        "abstained_fault_runs": sum(x["abstained"] for x in fault_rs),
        "mean_primary_probes": round(mean(x["primary_probes"] for x in rs), 2),
        "mean_followup_probes": round(mean(x["followup_probes"] for x in rs), 2),
        "mean_serial_probes": round(mean(x["serial_probes"] for x in rs), 2),
        "mean_total_probes": round(mean(x["total_probes"] for x in rs), 2),
        "mean_apply_sec": round(mean(x["apply_and_health_sec"] for x in rs), 3),
        "mean_primary_sec": round(mean(x["primary_probe_sec"] for x in rs), 3),
        "mean_followup_sec": round(mean(x["followup_probe_sec"] for x in rs), 3),
        "mean_serial_sec": round(mean(x["serial_replay_sec"] for x in rs), 3),
        "mean_active_verify_sec": round(mean(x["active_verify_sec"] for x in rs), 3),
        "median_active_verify_sec": round(median(x["active_verify_sec"] for x in rs), 3),
        "mean_end_to_end_sec": round(mean(x["end_to_end_sec"] for x in rs), 3),
        "median_end_to_end_sec": round(median(x["end_to_end_sec"] for x in rs), 3),
    }


def verify_followup_archive(
    raw_dir: Path = DEFAULT_RAW_DIR,
    proc_summary_path: Path = DEFAULT_PROC_PATH,
    *,
    check_dedup: bool = True,
) -> dict[str, Any]:
    """Independently verify all 288 run-level records and cross-check raw/processed summaries."""
    runs_path = raw_dir / "runs.jsonl"
    raw_summary_path = raw_dir / "summary.json"
    rows = _read_jsonl(runs_path)
    raw_summary = _read_json(raw_summary_path)
    proc_summary = _read_json(proc_summary_path)

    # 1. Verify scenario catalog & unified-field deduplication against all 66 existing configs
    expected_scenarios = [f"F{i:02d}" for i in range(1, 25)]
    if check_dedup:
        indep = build_indep_scenarios()
        assert sorted(indep.keys()) == expected_scenarios, "Independent scenario IDs mismatch"
        truth_by_sid = {sid: sorted(sc.true_layers) for sid, sc in indep.items()}
        group_by_sid = {sid: sc.group for sid, sc in indep.items()}
    else:
        truth_by_sid = None
        group_by_sid = dict(
            zip(expected_scenarios, ["control"] * 6 + ["unseen_single"] * 8 + ["compound"] * 6 + ["incomplete_obs"] * 4)
        )

    # 2. Verify complete 24 x 4 x 3 = 288 unique Cartesian design
    expected_keys = Counter(product(expected_scenarios, STRATEGIES, ROUNDS))
    actual_keys = Counter((r["scenario_id"], r["strategy"], r["round"]) for r in rows)
    if len(rows) != 288:
        raise AssertionError(f"Expected 288 rows, got {len(rows)}")
    if actual_keys != expected_keys:
        missing = list((expected_keys - actual_keys).elements())[:5]
        extra = list((actual_keys - expected_keys).elements())[:5]
        raise AssertionError(f"Run key design mismatch: missing={missing}, extra/dup={extra}")

    # 3. Row-level recomputation of exact match, Top-1 hit, control FP, probe sums, and timing consistency
    by_strat: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_grp_strat: dict[str, dict[str, list[dict[str, Any]]]] = defaultdict(lambda: defaultdict(list))
    by_sc_strat: dict[str, dict[str, list[dict[str, Any]]]] = defaultdict(lambda: defaultdict(list))

    for r in rows:
        sid = r["scenario_id"]
        strat = r["strategy"]
        grp = r["group"]
        if grp != group_by_sid[sid]:
            raise AssertionError(f"{sid} group mismatch: got {grp}, expected {group_by_sid[sid]}")
        if truth_by_sid is not None and sorted(r["true_layers"]) != truth_by_sid[sid]:
            raise AssertionError(f"{sid} true_layers mismatch: {r['true_layers']} vs {truth_by_sid[sid]}")

        true_set = set(r["true_layers"])
        pred_set = set() if r["abstained"] else set(r["predicted_layers"])
        if r["abstained"] and r["predicted_layers"]:
            raise AssertionError(f"{sid}/{strat}/r{r['round']}: abstained=True with non-empty predicted_layers")

        is_ctrl = grp == "control"
        if is_ctrl:
            calc_exact = len(pred_set) == 0
            calc_top1_hit = calc_exact
            calc_fp = not calc_exact
        else:
            calc_exact = pred_set == true_set
            calc_top1_hit = (r["top1"] in true_set) if (r["top1"] and not r["abstained"]) else False
            calc_fp = False

        if calc_exact != r["exact_match"]:
            raise AssertionError(f"{sid}/{strat}/r{r['round']} exact_match mismatch: calc={calc_exact}, stored={r['exact_match']}")
        if calc_top1_hit != r["top1_hit"]:
            raise AssertionError(f"{sid}/{strat}/r{r['round']} top1_hit mismatch: calc={calc_top1_hit}, stored={r['top1_hit']}")
        if calc_fp != r["control_false_positive"]:
            raise AssertionError(f"{sid}/{strat}/r{r['round']} control_false_positive mismatch")

        probe_sum = r["primary_probes"] + r["followup_probes"] + r["serial_probes"]
        if probe_sum != r["total_probes"]:
            raise AssertionError(f"{sid}/{strat}/r{r['round']} total_probes mismatch: {probe_sum} != {r['total_probes']}")

        expected_active = r["primary_probe_sec"] + r["followup_probe_sec"] + r["serial_replay_sec"] + r["diagnose_ms"] / 1000.0
        if abs(expected_active - r["active_verify_sec"]) > 0.002:
            raise AssertionError(
                f"{sid}/{strat}/r{r['round']} active_verify_sec mismatch: {expected_active:.4f} vs {r['active_verify_sec']}"
            )
        if r["end_to_end_sec"] + 0.005 < r["apply_and_health_sec"] + r["active_verify_sec"]:
            raise AssertionError(f"{sid}/{strat}/r{r['round']} end_to_end_sec shorter than component sum")

        by_strat[strat].append(r)
        by_grp_strat[grp][strat].append(r)
        by_sc_strat[sid][strat].append(r)

    # 4. Recompute aggregations and check 3-round prediction consistency
    recomp_by_strat = {st: _agg_runs(by_strat[st]) for st in STRATEGIES}
    for st in STRATEGIES:
        s = recomp_by_strat[st]
        if s["runs"] != 72 or s["fault_runs"] != 54 or s["control_runs"] != 18:
            raise AssertionError(f"Strategy {st} split count mismatch: {s}")

    recomp_by_grp = {
        grp: {st: _agg_runs(by_grp_strat[grp][st]) for st in STRATEGIES}
        for grp in GROUPS
    }

    recomp_per_scenario: dict[str, Any] = {}
    recomp_diffs: list[dict[str, Any]] = []
    round_consistent_pairs = 0
    for sid in expected_scenarios:
        first_row = by_sc_strat[sid][STRATEGIES[0]][0]
        entry: dict[str, Any] = {
            "group": first_row["group"],
            "true_layers": list(first_row["true_layers"]),
            "strategies": {},
        }
        for st in STRATEGIES:
            rs = sorted(by_sc_strat[sid][st], key=lambda x: x["round"])
            preds = [x["predicted_layers"] for x in rs]
            if len({tuple(p) for p in preds}) == 1:
                round_consistent_pairs += 1
            entry["strategies"][st] = {
                "exact_3r": sum(x["exact_match"] for x in rs),
                "mean_total_probes": round(mean(x["total_probes"] for x in rs), 2),
                "mean_followup_probes": round(mean(x["followup_probes"] for x in rs), 2),
                "mean_active_sec": round(mean(x["active_verify_sec"] for x in rs), 3),
                "mean_e2e_sec": round(mean(x["end_to_end_sec"] for x in rs), 3),
                "predicted_by_round": preds,
            }
        recomp_per_scenario[sid] = entry
        if entry["strategies"]["adaptive_followup"]["exact_3r"] != entry["strategies"]["full40"]["exact_3r"]:
            recomp_diffs.append({
                "scenario_id": sid,
                "group": entry["group"],
                "adaptive_exact_3r": entry["strategies"]["adaptive_followup"]["exact_3r"],
                "full40_exact_3r": entry["strategies"]["full40"]["exact_3r"],
            })

    # 5. Cross-check against raw summary.json and processed followup_bench_20261225.json
    if raw_summary != proc_summary:
        raise AssertionError("Raw summary.json and processed followup_bench_20261225.json differ")
    if proc_summary["completed_runs"] != 288:
        raise AssertionError(f"Summary completed_runs={proc_summary['completed_runs']} != 288")
    if proc_summary["by_strategy"] != recomp_by_strat:
        raise AssertionError("Recomputed by_strategy differs from archived summary")
    if proc_summary["by_group_and_strategy"] != recomp_by_grp:
        raise AssertionError("Recomputed by_group_and_strategy differs from archived summary")
    stored_per_sc = proc_summary["per_scenario"]
    if set(stored_per_sc.keys()) != set(recomp_per_scenario.keys()):
        raise AssertionError("Recomputed per_scenario keys differ from archived summary")
    for sid, rec_entry in recomp_per_scenario.items():
        st_entry = stored_per_sc[sid]
        if (
            st_entry["group"] != rec_entry["group"]
            or set(st_entry["true_layers"]) != set(rec_entry["true_layers"])
            or st_entry["strategies"] != rec_entry["strategies"]
        ):
            raise AssertionError(f"Recomputed per_scenario[{sid}] differs from archived summary")
    if proc_summary["adaptive_vs_full40_scenario_diffs"] != recomp_diffs:
        raise AssertionError("Recomputed adaptive_vs_full40_scenario_diffs differs from archived summary")

    return {
        "total_runs": len(rows),
        "scenarios": len(expected_scenarios),
        "strategies": list(STRATEGIES),
        "rounds": len(ROUNDS),
        "round_consistent_scenario_strategy_pairs": round_consistent_pairs,
        "total_scenario_strategy_pairs": len(expected_scenarios) * len(STRATEGIES),
        "by_strategy": recomp_by_strat,
        "by_group_and_strategy": recomp_by_grp,
        "dedup_verified_against_66_existing": check_dedup,
        "audit_scope": {
            "recomputed_from_archived_runs": [
                "exact_match",
                "top1_hit",
                "abstained",
                "control_false_positive",
                "probe_counts_sum",
                "timing_aggregates",
                "3_round_prediction_consistency",
                "raw_vs_processed_summary_parity",
            ],
            "not_archived_in_raw_runs": [
                "per_request_raw_probe_records",
                "per_run_nft_counter_snapshots",
            ],
        },
    }


def main() -> None:
    res = verify_followup_archive()
    print(
        f"[verify-followup] PASS: {res['total_runs']} runs "
        f"({res['scenarios']} scenarios x {len(res['strategies'])} strategies x {res['rounds']} rounds), "
        f"3-round consistent={res['round_consistent_scenario_strategy_pairs']}/{res['total_scenario_strategy_pairs']}, "
        f"dedup_66_ok={res['dedup_verified_against_66_existing']}"
    )
    for st in STRATEGIES:
        s = res["by_strategy"][st]
        print(
            f"  {st:18s}: total={s['exact_matches']}/{s['runs']} "
            f"fault_exact={s['fault_exact_matches']}/{s['fault_runs']} "
            f"fault_top1={s['fault_top1_hits']}/{s['fault_runs']} "
            f"ctrl_FP={s['control_false_positives']}/{s['control_runs']} "
            f"probes={s['mean_total_probes']:.2f} active={s['mean_active_verify_sec']:.3f}s"
        )


if __name__ == "__main__":
    main()
