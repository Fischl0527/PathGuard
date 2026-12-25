#!/usr/bin/env python3
"""Offline statistical evaluator for RQ1 (multi-ingress), RQ2 (WG-2Phase + Fill/Ablations), and RQ3 (diagnosis ablation).

Reads frozen results/raw/isolated_main/ and writes results/processed/metrics.json.
Strict zero-leakage: each CV/LOCO fold estimates test latencies strictly from its dev_fault_ids.
Reports mean, std, IQR, min, max, and per-fold breakdowns for weighted recall, unweighted recall, and cost.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from statistics import median, pstdev
import sys
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from pathguard.config_model import ConfigSnapshot  # noqa: E402
from pathguard.diff_engine import evaluate_record, is_deviation  # noqa: E402
from pathguard.diagnoser import diagnose_scenario  # noqa: E402
from pathguard.intent import load_intent  # noqa: E402
from pathguard.models import ProbeRecord  # noqa: E402
from pathguard.planner import active_cases, build_test_plan  # noqa: E402
from pathguard.evaluation import FaultMeta, evaluate_all_methods, loco_splits, score_selection_on_eval, stratified_k_folds
from pathguard.selector import (  # noqa: E402
    compute_costs,
)

RAW_DIR = ROOT / "results" / "raw" / "isolated_main"
PROC_DIR = ROOT / "results" / "processed"


def _iqr(vals: list[float]) -> float:
    if len(vals) < 2:
        return 0.0
    s = sorted(vals)
    return round(s[(3 * len(s)) // 4] - s[len(s) // 4], 4)


def _aggregate_splits(split_results: list[dict[str, dict[str, dict[str, float]]]]) -> dict[str, dict[str, dict[str, Any]]]:
    out: dict[str, dict[str, dict[str, Any]]] = {}
    budgets = list(split_results[0].keys())
    methods = list(split_results[0][budgets[0]].keys())
    for b in budgets:
        out[b] = {}
        for m in methods:
            keys = list(split_results[0][b][m].keys())
            entry: dict[str, Any] = {
                k: round(sum(sr[b][m][k] for sr in split_results) / len(split_results), 4)
                for k in keys
            }
            wr_folds = [round(sr[b][m]["weighted_recall"], 4) for sr in split_results]
            ur_folds = [round(sr[b][m]["unweighted_recall"], 4) for sr in split_results]
            ms_folds = [round(sr[b][m].get("actual_ms", 0.0), 2) for sr in split_results]
            entry["wr_std"] = round(pstdev(wr_folds), 4) if len(wr_folds) > 1 else 0.0
            entry["wr_iqr"] = _iqr(wr_folds)
            entry["wr_min"] = min(wr_folds)
            entry["wr_max"] = max(wr_folds)
            entry["ur_std"] = round(pstdev(ur_folds), 4) if len(ur_folds) > 1 else 0.0
            entry["actual_ms_std"] = round(pstdev(ms_folds), 2) if len(ms_folds) > 1 else 0.0
            entry["per_fold_wr"] = wr_folds
            entry["per_fold_ur"] = ur_folds
            out[b][m] = entry
    return out


def _latencies_for_scenarios(
    records_by_scenario_round: dict[tuple[str, int], list[ProbeRecord]],
    scenario_ids: set[str],
    cases: list,
) -> dict[str, float]:
    buckets: dict[str, list[float]] = {c.case_id: [] for c in cases}
    for (sid, _), recs in records_by_scenario_round.items():
        if sid not in scenario_ids:
            continue
        for r in recs:
            if r.case_id in buckets:
                buckets[r.case_id].append(r.duration_ms)
    return {cid: round(median(vals), 2) if vals else 15.0 for cid, vals in buckets.items()}


def main() -> None:
    PROC_DIR.mkdir(parents=True, exist_ok=True)
    spec = load_intent(ROOT / "config" / "intent.yaml")
    cases = active_cases(build_test_plan(spec))

    eval_labels = json.loads((RAW_DIR / "eval_labels.json").read_text(encoding="utf-8"))
    snapshots_r1 = json.loads((RAW_DIR / "snapshots_r1.json").read_text(encoding="utf-8"))
    manifest = json.loads((RAW_DIR / "manifest.json").read_text(encoding="utf-8"))

    records_by_scenario_round: dict[tuple[str, int], list[ProbeRecord]] = {}
    latencies_by_case: dict[str, list[float]] = {c.case_id: [] for c in cases}

    with (RAW_DIR / "records.jsonl").open("r", encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            d = json.loads(line)
            r_idx = int(d.pop("round", 1))
            rec = ProbeRecord(**d)
            evaluate_record(rec)
            records_by_scenario_round.setdefault((rec.scenario_id, r_idx), []).append(rec)
            latencies_by_case[rec.case_id].append(rec.duration_ms)

    median_lat_ms = {cid: round(median(vals), 2) if vals else 15.0 for cid, vals in latencies_by_case.items()}

    control_ids = [sid for sid, meta in eval_labels.items() if meta["is_control"]]
    mutation_ids = [sid for sid, meta in eval_labels.items() if not meta["is_control"]]

    control_fp = 0
    for cid in control_ids:
        has_dev = any(
            is_deviation(r)
            for (sid, _), recs in records_by_scenario_round.items()
            if sid == cid
            for r in recs
        )
        if has_dev:
            control_fp += 1

    coverage_matrix: dict[str, set[str]] = {c.case_id: set() for c in cases}
    detected_per_round: dict[str, list[set[str]]] = {mid: [] for mid in mutation_ids}

    for mid in mutation_ids:
        rounds_for_mid = sorted(r_idx for (sid, r_idx) in records_by_scenario_round if sid == mid)
        for r_idx in rounds_for_mid:
            recs = records_by_scenario_round[(mid, r_idx)]
            det_cases = {r.case_id for r in recs if is_deviation(r)}
            detected_per_round[mid].append(det_cases)
        r1_cases = detected_per_round[mid][0] if detected_per_round[mid] else set()
        for cid in r1_cases:
            coverage_matrix[cid].add(mid)

    round_consistent_mutations = sum(
        1 for mid, sets in detected_per_round.items()
        if len(sets) >= 1 and all(bool(s) == bool(sets[0]) for s in sets)
    )

    all_detected_by_exhaustive = set().union(*coverage_matrix.values()) if coverage_matrix else set()
    faults_135: dict[str, FaultMeta] = {}
    faults_123: dict[str, FaultMeta] = {}
    weight_map_123 = {1.0: 1.0, 3.0: 2.0, 5.0: 3.0}

    for mid in sorted(mutation_ids):
        m = eval_labels[mid]
        det = mid in all_detected_by_exhaustive
        w = float(m["weight"])
        faults_135[mid] = FaultMeta(mid, m["fault_class"], m["severity"], w, detectable=det)
        faults_123[mid] = FaultMeta(mid, m["fault_class"], m["severity"], weight_map_123.get(w, w), detectable=det)

    # ==================== RQ1: Multi-ingress vs Single-ingress Coverage ====================
    unit_costs = compute_costs(cases, cost_mode="unit")
    v4_direct_ids = [c.case_id for c in cases if c.ip_family == "ipv4" and c.ingress == "direct_ip"]
    ds_direct_ids = [c.case_id for c in cases if c.ingress == "direct_ip"]
    v4_all_ids = [c.case_id for c in cases if c.ip_family == "ipv4"]
    all_ids = [c.case_id for c in cases]

    rq1 = {
        "ipv4_single_ingress_9": score_selection_on_eval(v4_direct_ids, faults_135, coverage_matrix, unit_costs, median_lat_ms),
        "dualstack_single_ingress_18": score_selection_on_eval(ds_direct_ids, faults_135, coverage_matrix, unit_costs, median_lat_ms),
        "ipv4_multi_ingress_18": score_selection_on_eval(v4_all_ids, faults_135, coverage_matrix, unit_costs, median_lat_ms),
        "dualstack_multi_ingress_36": score_selection_on_eval(all_ids, faults_135, coverage_matrix, unit_costs, median_lat_ms),
        "per_class_detection": {},
    }
    for cls_name in sorted({f.fault_class for f in faults_135.values()}):
        cls_mids = {m for m, f in faults_135.items() if f.fault_class == cls_name}
        cls_meta = {m: faults_135[m] for m in cls_mids}
        rq1["per_class_detection"][cls_name] = {
            "ipv4_single": score_selection_on_eval(v4_direct_ids, cls_meta, coverage_matrix, unit_costs)["unweighted_recall"],
            "dualstack_single": score_selection_on_eval(ds_direct_ids, cls_meta, coverage_matrix, unit_costs)["unweighted_recall"],
            "dualstack_multi": score_selection_on_eval(all_ids, cls_meta, coverage_matrix, unit_costs)["unweighted_recall"],
        }

    # ==================== RQ2: Per-Fold Dev-Only Cost Estimation & Full Ablations ====================
    strat_splits = stratified_k_folds(faults_135, k=4)
    loco_list = loco_splits(faults_135)

    def run_cv_suite(split_pairs: list[tuple[set[str], set[str]]], f_meta: dict[str, FaultMeta], c_list: list, cost_mode: str):
        fold_outputs = []
        for dev_ids, eval_ids in split_pairs:
            dev_lat = _latencies_for_scenarios(records_by_scenario_round, dev_ids, c_list)
            eval_lat = _latencies_for_scenarios(records_by_scenario_round, eval_ids, c_list)
            fold_outputs.append(
                evaluate_all_methods(
                    c_list,
                    f_meta,
                    coverage_matrix,
                    dev_fault_ids=dev_ids,
                    eval_fault_ids=eval_ids,
                    dev_latencies_ms=dev_lat,
                    eval_latencies_ms=eval_lat,
                    cost_mode=cost_mode,
                )
            )
        return _aggregate_splits(fold_outputs)

    strat_unit_135 = run_cv_suite(strat_splits, faults_135, cases, "unit")
    loco_unit_135 = run_cv_suite([(d, e) for _, d, e in loco_list], faults_135, cases, "unit")

    cases_123 = active_cases(build_test_plan(spec, weight_override={"public": 1.0, "backend": 2.0, "admin": 3.0}))
    strat_unit_123 = run_cv_suite(strat_splits, faults_123, cases_123, "unit")

    strat_raw_ms = run_cv_suite(strat_splits, faults_135, cases, "raw_ms")
    strat_log_ms = run_cv_suite(strat_splits, faults_135, cases, "log_ms")

    allow_lats = [median_lat_ms[c.case_id] for c in cases if c.expected == "ALLOW"]
    deny_direct_lats = [median_lat_ms[c.case_id] for c in cases if c.expected == "DENY" and c.ingress == "direct_ip"]
    med_allow_ms = round(median(allow_lats), 2) if allow_lats else 10.0
    med_deny_drop_ms = round(median(deny_direct_lats), 2) if deny_direct_lats else 500.0

    inversion_diag = {
        "median_allow_ms": med_allow_ms,
        "median_direct_deny_drop_ms": med_deny_drop_ms,
        "raw_pub_allow_ratio": round(1.0 / med_allow_ms, 5),
        "raw_adm_deny_ratio": round(5.0 / med_deny_drop_ms, 5),
        "inversion_factor": round((1.0 / med_allow_ms) / (5.0 / med_deny_drop_ms), 2),
        "log_pub_allow_ratio": round(1.0 / (1.0 + math.log(1.0 + med_allow_ms / 50.0)), 4),
        "log_back_deny_ratio": round(3.0 / (1.0 + math.log(1.0 + med_deny_drop_ms / 50.0)), 4),
        "log_adm_deny_ratio": round(5.0 / (1.0 + math.log(1.0 + med_deny_drop_ms / 50.0)), 4),
    }

    # ==================== RQ3: Cross-Layer Diagnosis 3-Way Ablation ====================
    ablation_summary: dict[str, dict[str, Any]] = {}
    diagnosis_details: dict[str, dict[str, Any]] = {}

    detectable_mids = sorted(m for m, f in faults_135.items() if f.detectable)
    for mode in ("client_only", "client_plus_config", "full_evidence"):
        top1_ok = 0
        top3_ok = 0
        abstained = 0
        cand_counts = []
        per_mid = {}

        for mid in detectable_mids:
            recs = records_by_scenario_round[(mid, 1)]
            snap_meta = snapshots_r1[mid]
            combined_nft = snap_meta["origin_nft"] + "\n" + snap_meta["edge_nft"]
            snap = ConfigSnapshot(
                nft_ruleset=combined_nft,
                nginx_conf=snap_meta["nginx_conf"],
                service_binds=snap_meta["service_binds"],
                include_nat_forward=True,
            )
            res = diagnose_scenario(mid, recs, snapshot=snap, ablation_mode=mode)
            true_layer = eval_labels[mid]["changed_layer"]
            if res.abstained:
                abstained += 1
            else:
                cand_counts.append(len(res.candidates))
                if res.top1 == true_layer:
                    top1_ok += 1
                if true_layer in res.top3:
                    top3_ok += 1
            per_mid[mid] = {
                "true_layer": true_layer,
                "abstained": res.abstained,
                "top1": res.top1,
                "top3": res.top3,
                "evidence_summary": res.evidence_summary,
                "fix_suggestion": res.fix_suggestion,
                "fix_diff": res.fix_diff,
            }

        n_all = len(detectable_mids)
        n_decided = n_all - abstained
        ablation_summary[mode] = {
            "total_detectable": n_all,
            "decided_count": n_decided,
            "abstained_count": abstained,
            "abstain_rate": round(abstained / n_all, 4) if n_all else 0.0,
            "top1_all": round(top1_ok / n_all, 4) if n_all else 0.0,
            "top3_all": round(top3_ok / n_all, 4) if n_all else 0.0,
            "top1_decided": round(top1_ok / n_decided, 4) if n_decided else 0.0,
            "top3_decided": round(top3_ok / n_decided, 4) if n_decided else 0.0,
            "avg_candidates": round(sum(cand_counts) / len(cand_counts), 2) if cand_counts else 0.0,
        }
        diagnosis_details[mode] = per_mid

    metrics = {
        "manifest": {
            "run_id": manifest["run_id"],
            "executed_at_utc": manifest["executed_at_utc"],
            "rounds": manifest["rounds"],
            "total_probes": manifest["total_probes"],
            "elapsed_sec": manifest["elapsed_sec"],
            "control_instances": len(control_ids),
            "control_false_positives": control_fp,
            "control_fpr": round(control_fp / len(control_ids), 4) if control_ids else 0.0,
            "mutation_instances": len(mutation_ids),
            "detectable_mutations": len(detectable_mids),
            "equivalent_mutations": len(mutation_ids) - len(detectable_mids),
            "round_consistent_mutations": round_consistent_mutations,
        },
        "rq1_multi_ingress": rq1,
        "rq2_selection": {
            "strat_4fold_unit_135": strat_unit_135,
            "loco_unseen_unit_135": loco_unit_135,
            "strat_4fold_unit_123": strat_unit_123,
            "strat_4fold_raw_ms": strat_raw_ms,
            "strat_4fold_log_ms": strat_log_ms,
            "timeout_inversion": inversion_diag,
            "median_case_latencies_ms": median_lat_ms,
        },
        "rq3_diagnosis": {
            "ablation_summary": ablation_summary,
            "details": diagnosis_details,
        },
    }

    out_path = PROC_DIR / "metrics.json"
    if "--check" in sys.argv:
        saved = json.loads(out_path.read_text(encoding="utf-8"))
        assert json.loads(json.dumps(metrics)) == saved, "Archived metrics differ from offline evaluation"
        print("[eval] All archived metrics matched")
        return
    out_path.write_text(json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[eval] Wrote full RQ1-RQ3 metrics -> {out_path}")
    for b in ("20%", "40%", "60%", "80%"):
        s = strat_unit_135[b]
        print(
            f"  [Strat-4Fold {b}] Orig-WG={s['Orig-WG']['weighted_recall']} | "
            f"RandFill={s['Orig-WG+RandFill']['weighted_recall']} | "
            f"RiskFill={s['Orig-WG+RiskFill']['weighted_recall']} | "
            f"NoPrior={s['WG-NoPrior']['weighted_recall']} | "
            f"NoDecay={s['WG-NoDecay']['weighted_recall']} | "
            f"WG-2Phase={s['WG-2Phase']['weighted_recall']} (std={s['WG-2Phase']['wr_std']})"
        )


if __name__ == "__main__":
    main()
