"""Offline split assignment and evaluation. Only development coverage enters selection."""
from __future__ import annotations
from dataclasses import dataclass
from statistics import median, pstdev
import math

from .models import TestCase
from .selector import (compute_costs, select_ipv4_single, select_dualstack_single, select_fixed,
                       select_greedy, select_orig_wg, select_orig_wg_risk_fill, select_orig_wg_rand_fill,
                       select_wg_2phase, select_random)


@dataclass(frozen=True)
class FaultMeta:
    mutation_id: str
    fault_class: str
    severity: str
    weight: float
    detectable: bool = True


def score_selection_on_eval(
    selected: list[str],
    eval_faults: dict[str, FaultMeta],
    eval_coverage: dict[str, set[str]],
    costs: dict[str, float],
    actual_latencies_ms: dict[str, float] | None = None,
) -> dict[str, float]:
    detectable_ids = {mid for mid, meta in eval_faults.items() if meta.detectable}
    all_ids = set(eval_faults.keys())

    detected: set[str] = set()
    for cid in selected:
        detected |= (eval_coverage.get(cid, set()) & all_ids)

    det_detectable = detected & detectable_ids
    tot_w = sum(eval_faults[m].weight for m in detectable_ids)
    det_w = sum(eval_faults[m].weight for m in det_detectable)

    actual_ms = sum(actual_latencies_ms.get(cid, 0.0) for cid in selected) if actual_latencies_ms else 0.0

    return {
        "n_tests": float(len(selected)),
        "total_cost": round(sum(costs[cid] for cid in selected), 3),
        "actual_ms": round(actual_ms, 2),
        "detected_count": float(len(det_detectable)),
        "detectable_total": float(len(detectable_ids)),
        "unweighted_recall": round(len(det_detectable) / len(detectable_ids), 4) if detectable_ids else 0.0,
        "all_fault_recall": round(len(detected) / len(all_ids), 4) if all_ids else 0.0,
        "weighted_recall": round(det_w / tot_w, 4) if tot_w > 0 else 0.0,
    }


def _aggregate_seed_runs(seed_scores: list[dict[str, float]]) -> dict[str, float]:
    wr_list = sorted(r["weighted_recall"] for r in seed_scores)
    ur_list = sorted(r["unweighted_recall"] for r in seed_scores)
    return {
        "n_tests": round(sum(r["n_tests"] for r in seed_scores) / len(seed_scores), 2),
        "total_cost": round(sum(r["total_cost"] for r in seed_scores) / len(seed_scores), 2),
        "actual_ms": round(sum(r["actual_ms"] for r in seed_scores) / len(seed_scores), 2),
        "weighted_recall": round(sum(wr_list) / len(wr_list), 4),
        "weighted_recall_std": round(pstdev(wr_list), 4) if len(wr_list) > 1 else 0.0,
        "weighted_recall_median": round(median(wr_list), 4),
        "weighted_recall_p10": round(wr_list[max(0, int(0.1 * len(wr_list)))], 4),
        "weighted_recall_p90": round(wr_list[min(len(wr_list) - 1, int(0.9 * len(wr_list)))], 4),
        "unweighted_recall": round(sum(ur_list) / len(ur_list), 4),
    }


def evaluate_all_methods(
    cases: list[TestCase],
    faults: dict[str, FaultMeta],
    coverage_matrix: dict[str, set[str]],
    *,
    dev_fault_ids: set[str],
    eval_fault_ids: set[str],
    dev_latencies_ms: dict[str, float] | None = None,
    eval_latencies_ms: dict[str, float] | None = None,
    cost_mode: str = "unit",
    budget_fractions: tuple[float, ...] = (0.2, 0.4, 0.6, 0.8, 1.0),
    random_seeds: range = range(100, 130),
    gamma: float = 0.3,
    lam: float = 0.5,
) -> dict[str, dict[str, dict[str, float]]]:
    """Run all selection methods & ablations on a single (dev, eval) split.

    Cost estimation uses strictly dev_latencies_ms; execution duration reports eval_latencies_ms.
    """
    costs = compute_costs(cases, latencies_ms=dev_latencies_ms, cost_mode=cost_mode)
    total_cost = sum(costs.values())
    act_lat = eval_latencies_ms or dev_latencies_ms

    dev_cov = {cid: (coverage_matrix.get(cid, set()) & dev_fault_ids) for cid in costs}
    eval_cov = {cid: (coverage_matrix.get(cid, set()) & eval_fault_ids) for cid in costs}
    dev_weights = {m: faults[m].weight for m in dev_fault_ids if m in faults}
    eval_meta = {m: faults[m] for m in eval_fault_ids if m in faults}

    results: dict[str, dict[str, dict[str, float]]] = {}
    for frac in budget_fractions:
        bkey = f"{int(round(frac * 100))}%"
        budget = math.floor(total_cost * frac + 1e-9) if cost_mode == "unit" else total_cost * frac
        budget = max(min(costs.values()), float(budget))

        methods_out: dict[str, dict[str, float]] = {}

        methods_out["IPv4-Single"] = score_selection_on_eval(
            select_ipv4_single(cases, costs, budget), eval_meta, eval_cov, costs, act_lat
        )
        methods_out["DualStack-Single"] = score_selection_on_eval(
            select_dualstack_single(cases, costs, budget), eval_meta, eval_cov, costs, act_lat
        )
        methods_out["Fixed"] = score_selection_on_eval(
            select_fixed(cases, costs, budget), eval_meta, eval_cov, costs, act_lat
        )
        methods_out["Greedy"] = score_selection_on_eval(
            select_greedy(cases, dev_cov, costs, budget), eval_meta, eval_cov, costs, act_lat
        )
        methods_out["Orig-WG"] = score_selection_on_eval(
            select_orig_wg(cases, dev_cov, dev_weights, costs, budget), eval_meta, eval_cov, costs, act_lat
        )
        methods_out["Orig-WG+RiskFill"] = score_selection_on_eval(
            select_orig_wg_risk_fill(cases, dev_cov, dev_weights, costs, budget), eval_meta, eval_cov, costs, act_lat
        )
        methods_out["Orig-WG+RandFill"] = _aggregate_seed_runs([
            score_selection_on_eval(
                select_orig_wg_rand_fill(cases, dev_cov, dev_weights, costs, budget, seed=s),
                eval_meta, eval_cov, costs, act_lat,
            )
            for s in random_seeds
        ])
        methods_out["WG-NoPrior"] = score_selection_on_eval(
            select_wg_2phase(cases, dev_cov, dev_weights, costs, budget, gamma=gamma, lam=0.0),
            eval_meta, eval_cov, costs, act_lat,
        )
        methods_out["WG-NoDecay"] = score_selection_on_eval(
            select_wg_2phase(cases, dev_cov, dev_weights, costs, budget, gamma=0.0, lam=lam),
            eval_meta, eval_cov, costs, act_lat,
        )
        methods_out["WG-2Phase"] = score_selection_on_eval(
            select_wg_2phase(cases, dev_cov, dev_weights, costs, budget, gamma=gamma, lam=lam),
            eval_meta, eval_cov, costs, act_lat,
        )
        methods_out["Exhaustive"] = score_selection_on_eval(
            [c.case_id for c in cases], eval_meta, eval_cov, costs, act_lat
        )
        methods_out["Random"] = _aggregate_seed_runs([
            score_selection_on_eval(
                select_random(cases, costs, budget, seed=s), eval_meta, eval_cov, costs, act_lat
            )
            for s in random_seeds
        ])

        results[bkey] = methods_out
    return results


def stratified_k_folds(faults: dict[str, FaultMeta], k: int = 4) -> list[tuple[set[str], set[str]]]:
    by_class: dict[str, list[str]] = {}
    for mid in sorted(faults.keys()):
        by_class.setdefault(faults[mid].fault_class, []).append(mid)

    folds: list[set[str]] = [set() for _ in range(k)]
    for cls_name in sorted(by_class.keys()):
        for idx, mid in enumerate(by_class[cls_name]):
            folds[idx % k].add(mid)

    all_ids = set(faults.keys())
    return [(all_ids - f, f) for f in folds]


def loco_splits(faults: dict[str, FaultMeta]) -> list[tuple[str, set[str], set[str]]]:
    by_class: dict[str, set[str]] = {}
    for mid, meta in faults.items():
        by_class.setdefault(meta.fault_class, set()).add(mid)
    all_ids = set(faults.keys())
    return [(cls_name, all_ids - ids, ids) for cls_name, ids in sorted(by_class.items())]
