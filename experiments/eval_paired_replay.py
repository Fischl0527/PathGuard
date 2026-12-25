#!/usr/bin/env python3
"""Offline evaluator for dual-stack auth-paired plans (E12) and adaptive recovery under masking.

Strictly separates runtime decision logic (src/pathguard/{paired_plan,followup,serial_sampling,diagnoser}.py)
from evaluation truth comparison. Reads frozen 2026-12-16/19/20 archives only.

Frozen archive (read-only in --check and --write-audit):
  - results/processed/paired_recovery_offline.json

Derived prediction-set & Top-1 audit artifact:
  - results/processed/paired_recovery_audit.json (generated via --write-audit, verified via --check)
"""

from __future__ import annotations

from collections import Counter
from dataclasses import replace
from functools import lru_cache
from itertools import combinations
import json
from pathlib import Path
import sys
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "lab"), str(ROOT / "experiments")]

from ext_mutations import build_ext_scenarios  # noqa: E402
from pathguard.config_model import ConfigSnapshot  # noqa: E402
from pathguard.diagnoser import diagnose_scenario  # noqa: E402
from pathguard.diff_engine import evaluate_record, is_deviation  # noqa: E402
from pathguard.followup import select_followup_cases  # noqa: E402
from pathguard.intent import load_intent  # noqa: E402
from pathguard.models import ProbeRecord  # noqa: E402
from pathguard.paired_plan import (  # noqa: E402
    build_dual_stack_paired_plan,
    enumerate_paired_minimal_plans,
    verify_paired_lower_bound,
)
from pathguard.planner import active_cases, build_test_plan, with_auth_controls  # noqa: E402
from pathguard.serial_sampling import attach, collect  # noqa: E402
from verify_regression import solve  # noqa: E402

RAW_DIR = ROOT / "results" / "raw"
PROC_DIR = ROOT / "results" / "processed"
OUT_PATH = PROC_DIR / "paired_recovery_offline.json"
AUDIT_OUT_PATH = PROC_DIR / "paired_recovery_audit.json"


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def compare_masking_outcomes(
    a_pred: Iterable[str],
    a_top1: str | None,
    a_abstained: bool,
    b_pred: Iterable[str],
    b_top1: str | None,
    b_abstained: bool,
    truth_layers: Iterable[str],
) -> dict[str, Any]:
    """Compare two strategy outcomes directly on actual predicted layer sets and Top-1 ranks.

    Comparison on predicted layer sets is strictly order-independent (frozenset equality),
    so two strategies that are both wrong with *different* wrong sets are flagged as a
    predicted_layer_set disagreement even though their exact-match booleans are both False.
    """
    truth = frozenset(truth_layers)
    a_set = frozenset() if a_abstained else frozenset(a_pred)
    b_set = frozenset() if b_abstained else frozenset(b_pred)
    a_eff_top1 = None if a_abstained else a_top1
    b_eff_top1 = None if b_abstained else b_top1

    a_exact = a_set == truth
    b_exact = b_set == truth
    a_top1_hit = (a_eff_top1 in truth) if (a_eff_top1 is not None and bool(truth)) else False
    b_top1_hit = (b_eff_top1 in truth) if (b_eff_top1 is not None and bool(truth)) else False

    exact_disagree = a_exact != b_exact
    layer_set_disagree = a_set != b_set
    abstain_disagree = bool(a_abstained) != bool(b_abstained)
    top1_order_disagree = a_eff_top1 != b_eff_top1
    top1_hit_disagree = a_top1_hit != b_top1_hit
    top1_order_both_hit = top1_order_disagree and a_top1_hit and b_top1_hit

    return {
        "a_exact": a_exact,
        "b_exact": b_exact,
        "a_top1_hit": a_top1_hit,
        "b_top1_hit": b_top1_hit,
        "exact_disagree": exact_disagree,
        "layer_set_disagree": layer_set_disagree,
        "abstain_disagree": abstain_disagree,
        "top1_order_disagree": top1_order_disagree,
        "top1_hit_disagree": top1_hit_disagree,
        "top1_order_both_hit": top1_order_both_hit,
        "a_layers": sorted(a_set),
        "b_layers": sorted(b_set),
        "a_top1": a_eff_top1,
        "b_top1": b_eff_top1,
    }


def _evaluate_masking_suite(
    *,
    losses: int,
    truth: dict[str, set[str]],
    rows_by_sid: dict[str, list[ProbeRecord]],
    snaps_by_sid: dict[str, ConfigSnapshot],
    serial_ev: dict[str, dict[str, Any]],
    paired21_default: frozenset[str],
    full_plan: list[Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Run exhaustive loss-masking over every valid combination across all scenarios.

    Returns (legacy_section, audit_section) without mutating frozen archives.
    Deterministic trial-outcome memoization keys strictly on (sid, sel_tuple, masked_in_sel),
    guaranteeing exact bit-for-bit parity with uncached execution across all 13,940 combinations.
    """
    strategies = (
        ("paired21", "sibling", "ingress_service", "service", "ingress", "all_remaining", "full40")
        if losses == 1
        else ("paired21", "sibling", "ingress_service", "full40")
    )
    agg: dict[str, dict[str, Any]] = {
        st: {
            "primary": 0,
            "serial": 0,
            "exact": 0,
            "top1_hit": 0,
            "abstained": 0,
            "n": 0,
            "incomplete_by_scenario": Counter(),
        }
        for st in strategies
    }

    exact_disagreements = 0
    layer_set_disagreements = 0
    abstain_disagreements = 0
    top1_order_disagreements = 0
    top1_hit_disagreements = 0
    top1_order_both_hit = 0
    exact_disagree_examples: list[dict[str, Any]] = []
    layer_set_disagree_examples: list[dict[str, Any]] = []
    top1_order_disagree_examples: list[dict[str, Any]] = []
    disagreements_by_scenario: dict[str, dict[str, int]] = {}
    evaluated_scenarios: list[str] = []
    excluded_scenarios: list[dict[str, Any]] = []

    for sid in sorted(truth):
        orig_rows = rows_by_sid[sid]
        positions = [r.case_id for r in orig_rows if r.observed != "UNKNOWN"]
        if len(positions) < losses:
            excluded_scenarios.append({
                "scenario_id": sid,
                "reason": "no_non_unknown_observations" if not positions else "insufficient_valid_observations",
                "valid_positions": len(positions),
            })
            continue
        evaluated_scenarios.append(sid)
        row_by_cid = {r.case_id: r for r in orig_rows}
        hidden_by_cid: dict[str, ProbeRecord] = {}
        for cid in positions:
            h = replace(
                row_by_cid[cid],
                observed="UNKNOWN",
                tcp_status="unknown",
                tls_status="na",
                http_status=None,
                response_service_id=None,
                error_class="missing_observation",
                server_log_hit=False,
                duration_ms=0.0,
                notes="",
                counter_hits=[],
            )
            evaluate_record(h)
            hidden_by_cid[cid] = h

        # Pure memoization cache scoped strictly to this scenario
        # Result tuple: (serial_count, exact_flag, abstained_flag, pred_tuple, top1_eff)
        eval_cache: dict[tuple[tuple[str, ...], tuple[str, ...]], tuple[int, int, int, tuple[str, ...], str | None]] = {}
        snap_sid = snaps_by_sid[sid]
        truth_sid = truth[sid]
        ev_sid = serial_ev[sid]

        def eval_visible(sel_tuple: tuple[str, ...], miss_set: frozenset[str]) -> tuple[int, int, int, tuple[str, ...], str | None]:
            masked_in_sel = tuple(sorted(c for c in miss_set if c in sel_tuple))
            ckey = (sel_tuple, masked_in_sel)
            cached = eval_cache.get(ckey)
            if cached is not None:
                return cached
            masked_lookup = set(masked_in_sel)
            obs_rows = [
                replace(hidden_by_cid[cid]) if cid in masked_lookup else replace(row_by_cid[cid])
                for cid in sel_tuple
            ]

            def replay_fn(rec: ProbeRecord, _ml=masked_lookup):
                assert rec.case_id not in _ml and rec.case_id in sel_tuple
                return ev_sid[rec.case_id]

            rep_data = collect(obs_rows, replay_fn, True)
            dx = diagnose_scenario("", attach(obs_rows, rep_data), snapshot=snap_sid)
            pred = () if dx.abstained else tuple(sorted(dx.predicted_layers))
            top1_eff = None if dx.abstained else dx.top1
            res = (len(rep_data["samples"]), int(set(pred) == truth_sid), int(dx.abstained), pred, top1_eff)
            eval_cache[ckey] = res
            return res

        # Precompute ordered primary case IDs for fast round-1 list construction
        prim_order = [r.case_id for r in orig_rows if r.case_id in paired21_default]

        for missing in combinations(positions, losses):
            miss_set = frozenset(missing)
            first_visible = [
                hidden_by_cid[cid] if cid in miss_set else row_by_cid[cid]
                for cid in prim_order
            ]
            decisions = {
                st: select_followup_cases(first_visible, full_plan, policy=st).selected_cases
                for st in strategies
            }
            outcomes: dict[tuple[str, ...], tuple[int, int, int, tuple[str, ...], str | None]] = {}
            for sel_tuple in dict.fromkeys(decisions.values()):
                outcomes[sel_tuple] = eval_visible(sel_tuple, miss_set)

            for st, sel_tuple in decisions.items():
                ser_n, ex_flag, abs_flag, _pred, top1_eff = outcomes[sel_tuple]
                row_a = agg[st]
                row_a["primary"] += len(sel_tuple)
                row_a["serial"] += ser_n
                row_a["exact"] += ex_flag
                row_a["top1_hit"] += int((top1_eff in truth_sid) if (top1_eff is not None and truth_sid) else False)
                row_a["abstained"] += abs_flag
                row_a["n"] += 1
                if not ex_flag:
                    row_a["incomplete_by_scenario"][sid] += 1

            is_out = outcomes[decisions["ingress_service"]]
            full_out = outcomes[decisions["full40"]]
            cmp = compare_masking_outcomes(
                is_out[3], is_out[4], bool(is_out[2]),
                full_out[3], full_out[4], bool(full_out[2]),
                truth_sid,
            )
            if cmp["exact_disagree"]:
                exact_disagreements += 1
                if len(exact_disagree_examples) < 10:
                    exact_disagree_examples.append({"scenario": sid, "masked": list(missing)})
            if cmp["layer_set_disagree"]:
                layer_set_disagreements += 1
                if len(layer_set_disagree_examples) < 10:
                    layer_set_disagree_examples.append({
                        "scenario": sid,
                        "masked": list(missing),
                        "adaptive_layers": cmp["a_layers"],
                        "full40_layers": cmp["b_layers"],
                        "adaptive_abstained": bool(is_out[2]),
                        "full40_abstained": bool(full_out[2]),
                    })
            if cmp["abstain_disagree"]:
                abstain_disagreements += 1
            if cmp["top1_order_disagree"]:
                top1_order_disagreements += 1
                if len(top1_order_disagree_examples) < 10:
                    top1_order_disagree_examples.append({
                        "scenario": sid,
                        "masked": list(missing),
                        "adaptive_top1": cmp["a_top1"],
                        "full40_top1": cmp["b_top1"],
                        "adaptive_layers": cmp["a_layers"],
                        "full40_layers": cmp["b_layers"],
                        "both_hit": cmp["top1_order_both_hit"],
                    })
            if cmp["top1_hit_disagree"]:
                top1_hit_disagreements += 1
            if cmp["top1_order_both_hit"]:
                top1_order_both_hit += 1

            if (
                cmp["exact_disagree"]
                or cmp["layer_set_disagree"]
                or cmp["abstain_disagree"]
                or cmp["top1_order_disagree"]
                or cmp["top1_hit_disagree"]
            ):
                bucket = disagreements_by_scenario.setdefault(
                    sid,
                    {
                        "exact_disagreements": 0,
                        "predicted_layer_set_disagreements": 0,
                        "abstain_disagreements": 0,
                        "top1_order_disagreements": 0,
                        "top1_hit_disagreements": 0,
                        "top1_order_disagreements_both_hit": 0,
                    },
                )
                bucket["exact_disagreements"] += int(cmp["exact_disagree"])
                bucket["predicted_layer_set_disagreements"] += int(cmp["layer_set_disagree"])
                bucket["abstain_disagreements"] += int(cmp["abstain_disagree"])
                bucket["top1_order_disagreements"] += int(cmp["top1_order_disagree"])
                bucket["top1_hit_disagreements"] += int(cmp["top1_hit_disagree"])
                bucket["top1_order_disagreements_both_hit"] += int(cmp["top1_order_both_hit"])

    legacy_out_map: dict[str, Any] = {}
    audit_out_map: dict[str, Any] = {}
    for st, row_a in agg.items():
        n = row_a["n"]
        legacy_out_map[st] = {
            "n": n,
            "exact": row_a["exact"],
            "abstained": row_a["abstained"],
            "other_layers": n - row_a["exact"] - row_a["abstained"],
            "primary_total": row_a["primary"],
            "serial_total": row_a["serial"],
            "mean_primary": round(row_a["primary"] / n, 4) if n else 0.0,
            "mean_requests": round((row_a["primary"] + row_a["serial"]) / n, 4) if n else 0.0,
            "incomplete_by_scenario": dict(sorted(row_a["incomplete_by_scenario"].items())),
        }
        audit_out_map[st] = {
            **legacy_out_map[st],
            "top1_hit": row_a["top1_hit"],
        }

    req_is = agg["ingress_service"]["primary"] + agg["ingress_service"]["serial"]
    req_full = agg["full40"]["primary"] + agg["full40"]["serial"]
    req_drop_pct = round(100.0 * (1.0 - req_is / req_full), 2) if req_full else 0.0

    legacy_section = {
        "losses_per_trial": losses,
        "trials": agg["full40"]["n"],
        "ingress_service_vs_full40_exact_disagreements": exact_disagreements,
        "ingress_service_vs_full40_request_reduction_pct": req_drop_pct,
        "disagree_examples": exact_disagree_examples,
        "strategies": legacy_out_map,
    }
    audit_section = {
        "losses_per_trial": losses,
        "trials": agg["full40"]["n"],
        "evaluated_scenario_count": len(evaluated_scenarios),
        "evaluated_scenarios": evaluated_scenarios,
        "excluded_scenarios": excluded_scenarios,
        "ingress_service_vs_full40": {
            "exact_disagreements": exact_disagreements,
            "predicted_layer_set_disagreements": layer_set_disagreements,
            "abstain_disagreements": abstain_disagreements,
            "top1_order_disagreements": top1_order_disagreements,
            "top1_hit_disagreements": top1_hit_disagreements,
            "top1_order_disagreements_both_hit": top1_order_both_hit,
            "request_reduction_pct": req_drop_pct,
            "by_scenario": dict(sorted(disagreements_by_scenario.items())),
            "layer_set_disagree_examples": layer_set_disagree_examples,
            "top1_order_disagree_examples": top1_order_disagree_examples,
        },
        "strategies": audit_out_map,
    }
    return legacy_section, audit_section


def build_offline_reports(*, include_double_loss: bool = True) -> tuple[dict[str, Any], dict[str, Any]]:
    base_plan = active_cases(build_test_plan(load_intent(ROOT / "config" / "intent.yaml")))
    full_plan = with_auth_controls(base_plan)
    base_ids = frozenset(c.case_id for c in base_plan)
    full_ids = frozenset(c.case_id for c in full_plan)
    neg_ids = full_ids - base_ids
    fixed16 = frozenset(_read_json(ROOT / "config" / "regression16.json"))

    # 1. Verify 3-round invariance of known-fault triggering & prove 21-case lower bound
    main_rows = _read_jsonl(RAW_DIR / "isolated_main" / "records.jsonl")
    cert = None
    for rnd in (1, 2, 3):
        blk = [r for r in main_rows if r["round"] == rnd]
        res = solve(blk)
        if cert is None:
            cert = res
        assert res == cert, f"Round {rnd} trigger mismatch"
    assert cert is not None
    required, witnesses, extras, hits = cert
    suites64 = [frozenset(required) | frozenset(extra) for extra in extras]
    assert len(suites64) == 64 and fixed16 in suites64

    paired_enum = enumerate_paired_minimal_plans(base_plan, suites64)
    lower_bound = verify_paired_lower_bound(base_plan, required, hits)
    assert paired_enum["distinct_paired_count"] == lower_bound["distinct_solutions"] == 32
    assert lower_bound["minimum_total_size"] == 21
    assert set(tuple(v) for v in paired_enum["paired_plans"].values()) == set(
        tuple(v) for v in lower_bound["solutions"]
    )

    # 2. Load frozen 18 extended scenarios (2026-12-19 & 2026-12-20)
    meta = _read_json(PROC_DIR / "diag_auth_ext.json")
    truth = {z["scenario_id"]: set(z["true_layers"]) for z in meta["scenarios"]}
    ext_cfgs = build_ext_scenarios()
    rows_by_day: dict[tuple[str, str], list[ProbeRecord]] = {}
    snaps: dict[tuple[str, str], ConfigSnapshot] = {}
    serial_ev: dict[str, dict[str, Any]] = {}
    fields = (
        "expected", "observed", "predicted", "diff_status",
        "tcp_status", "http_status", "response_service_id", "server_log_hit",
    )
    matched_pairs = 0

    for sid in sorted(truth):
        cfg = ext_cfgs[sid]
        clip = _read_json(RAW_DIR / "serial-20261220" / f"{sid}.json")
        day19 = _read_jsonl(RAW_DIR / meta["run_id"] / f"{sid}.jsonl")
        day20 = clip["rows"]
        for tag, blk in (("19", day19), ("20", day20)):
            clean: list[ProbeRecord] = []
            for r in blk:
                rec = replace(ProbeRecord(**r), scenario_id="", request_id="", run_id="", evidence_ref="")
                assert evaluate_record(rec) == r["diff_status"]
                if tag == "20":
                    rec = replace(rec, counter_hits=[])
                clean.append(rec)
            rows_by_day[(tag, sid)] = clean
        idx19 = {r["case_id"]: r for r in day19}
        for r in day20:
            assert all(idx19[r["case_id"]][f] == r[f] for f in fields)
            matched_pairs += 1
        snaps[("19", sid)] = ConfigSnapshot(
            nft_ruleset=cfg.origin_nft + "\n" + cfg.edge_nft,
            nginx_conf=cfg.nginx_conf,
            service_binds=dict(cfg.service_binds),
            include_nat_forward=True,
        )
        snaps[("20", sid)] = ConfigSnapshot(**clip["snapshot"])
        serial_ev[sid] = clip["exhaustive"]["samples"]

    @lru_cache(maxsize=None)
    def eval_suite(day: str, mode: str, sid: str, suite: frozenset[str]):
        grp = [replace(r) for r in rows_by_day[(day, sid)] if r.case_id in suite]
        extra = None
        if day == "20":
            smp = collect(grp, lambda r: serial_ev[sid][r.case_id], mode == "adaptive")
            assert set(smp["sources"].values()) <= suite
            grp = attach(grp, smp)
            extra = len(smp["samples"])
        dx = diagnose_scenario("", grp, snapshot=snaps[(day, sid)])
        pred = frozenset() if dx.abstained else frozenset(dx.predicted_layers)
        flagged = sum(is_deviation(r) for r in grp)
        return (flagged, extra or 0, pred == truth[sid], tuple(sorted(pred)), dx.top1)

    unique_paired = {pid: frozenset(cids) for pid, cids in paired_enum["paired_plans"].items()}
    plans_list = (
        [(f"S{i:02d}", s) for i, s in enumerate(suites64, 1)]
        + [(f"N{i:02d}", s | neg_ids) for i, s in enumerate(suites64, 1)]
        + [(pid, s) for pid, s in sorted(unique_paired.items())]
        + [("B36", base_ids), ("B40", full_ids)]
    )

    mode_exact_hist: dict[str, dict[str, dict[str, int]]] = {}
    adaptive20_dist: dict[str, dict[str, dict[str, int]]] = {}
    e12_case_study: dict[str, Any] = {}

    for day, mode in (("19", "recorded"), ("20", "exhaustive"), ("20", "adaptive")):
        key = f"{day}_{mode}"
        by_sz: dict[int, Counter[int]] = {}
        by_sz_not_exact: dict[int, Counter[str]] = {}
        by_sz_serial: dict[int, Counter[int]] = {}
        for name, suite in plans_list:
            sz = len(suite)
            ex_cnt = 0
            ser_sum = 0
            missed = []
            for sid in sorted(truth):
                _fl, ser, exact, pred, _top1 = eval_suite(day, mode, sid, suite)
                ex_cnt += int(exact)
                ser_sum += ser
                if not exact:
                    missed.append(sid)
                if day == "20" and mode == "adaptive" and sid == "E12" and name in ("N01", "P01", "N41", "P09"):
                    e12_case_study[name] = {
                        "size": sz,
                        "e12_predicted_layers": list(pred),
                        "e12_exact": exact,
                    }
            by_sz.setdefault(sz, Counter())[ex_cnt] += 1
            if day == "20" and mode == "adaptive":
                by_sz_not_exact.setdefault(sz, Counter())["|".join(missed)] += 1
                by_sz_serial.setdefault(sz, Counter())[ser_sum] += 1
        mode_exact_hist[key] = {
            str(sz): {str(k): v for k, v in sorted(cnt.items())}
            for sz, cnt in sorted(by_sz.items())
        }
        if day == "20" and mode == "adaptive":
            for sz in sorted(by_sz):
                adaptive20_dist[str(sz)] = {
                    "exact_counts": {str(k): v for k, v in sorted(by_sz[sz].items())},
                    "not_exact_scenarios": dict(sorted(by_sz_not_exact[sz].items())),
                    "total_serial_replays": {str(k): v for k, v in sorted(by_sz_serial[sz].items())},
                }

    # 3. Exhaustive 64 x 20 = 1,280 single-case additions from 20-case plans
    pos_set = set(paired_enum["required_auth_positives"])
    add_all_exact = 0
    add_prev_inc_total = 0
    add_prev_inc_restored = 0
    add_paired_total = 0
    add_paired_restored = 0
    add_paired_all_exact = 0
    add_losses = 0

    for s in suites64:
        before = s | neg_ids
        before_exact = {sid: eval_suite("20", "adaptive", sid, before)[2] for sid in truth}
        before_all = all(before_exact.values())
        for cand in sorted(base_ids - s):
            after = before | {cand}
            after_exact = {sid: eval_suite("20", "adaptive", sid, after)[2] for sid in truth}
            after_all = all(after_exact.values())
            if after_all:
                add_all_exact += 1
            if any(before_exact[sid] and not after_exact[sid] for sid in truth):
                add_losses += 1
            if not before_all:
                add_prev_inc_total += 1
                if after_all:
                    add_prev_inc_restored += 1
            if cand in pos_set:
                add_paired_total += 1
                if after_all:
                    add_paired_all_exact += 1
                if not before_all and after_all:
                    add_paired_restored += 1

    # 4. Exhaustive single-loss (680) and double-loss (13,260) masking recovery evaluation
    paired21_default = frozenset(build_dual_stack_paired_plan(base_plan, fixed16))
    assert len(paired21_default) == 21
    rows_day20 = {sid: rows_by_day[("20", sid)] for sid in truth}
    snaps_day20 = {sid: snaps[("20", sid)] for sid in truth}

    mask_1, audit_1 = _evaluate_masking_suite(
        losses=1,
        truth=truth,
        rows_by_sid=rows_day20,
        snaps_by_sid=snaps_day20,
        serial_ev=serial_ev,
        paired21_default=paired21_default,
        full_plan=full_plan,
    )
    if include_double_loss:
        mask_2, audit_2 = _evaluate_masking_suite(
            losses=2,
            truth=truth,
            rows_by_sid=rows_day20,
            snaps_by_sid=snaps_day20,
            serial_ev=serial_ev,
            paired21_default=paired21_default,
            full_plan=full_plan,
        )
    else:
        mask_2, audit_2 = None, None

    legacy_report = {
        "original_main_rows": len(main_rows),
        "matched_day19_day20_pairs": matched_pairs,
        "paired_plan_proof": {
            "original_minimum": 16,
            "original_solutions": 64,
            "required_direct": len(required),
            "disjoint_proxy_witnesses": list(witnesses),
            "required_auth_positives": paired_enum["required_auth_positives"],
            "required_auth_negatives": paired_enum["required_auth_negatives"],
            "paired_minimum": lower_bound["minimum_total_size"],
            "constrained_counts_by_size": {str(k): v for k, v in lower_bound["counts_by_total_size"].items()},
            "distinct_paired_solutions": paired_enum["distinct_paired_count"],
        },
        "e12_case_study": e12_case_study,
        "mode_exact_histograms": mode_exact_hist,
        "day20_adaptive_distribution": adaptive20_dist,
        "single_addition_comparison": {
            "all_total": 64 * 20,
            "all_exact": add_all_exact,
            "all_exact_pct": round(100.0 * add_all_exact / (64 * 20), 2),
            "previously_incomplete_total": add_prev_inc_total,
            "previously_incomplete_restored": add_prev_inc_restored,
            "previously_incomplete_restored_pct": round(100.0 * add_prev_inc_restored / add_prev_inc_total, 2),
            "paired_counterpart_total": add_paired_total,
            "paired_counterpart_all_exact": add_paired_all_exact,
            "paired_counterpart_restored": add_paired_restored,
            "paired_counterpart_restored_pct": round(100.0 * add_paired_restored / (add_prev_inc_total // 20), 2),
            "regressions": add_losses,
        },
        "masking_single_loss": mask_1,
        "masking_double_loss": mask_2,
    }

    combined_audit = None
    if audit_2 is not None:
        c1 = audit_1["ingress_service_vs_full40"]
        c2 = audit_2["ingress_service_vs_full40"]
        by_sc: dict[str, dict[str, int]] = {}
        for sc_map in (c1["by_scenario"], c2["by_scenario"]):
            for sid, counts in sc_map.items():
                dst = by_sc.setdefault(sid, {k: 0 for k in counts})
                for k, v in counts.items():
                    dst[k] += v
        combined_audit = {
            "total_trials": audit_1["trials"] + audit_2["trials"],
            "evaluated_scenario_count": audit_1["evaluated_scenario_count"],
            "excluded_scenarios": audit_1["excluded_scenarios"],
            "exact_disagreements": c1["exact_disagreements"] + c2["exact_disagreements"],
            "predicted_layer_set_disagreements": (
                c1["predicted_layer_set_disagreements"] + c2["predicted_layer_set_disagreements"]
            ),
            "abstain_disagreements": c1["abstain_disagreements"] + c2["abstain_disagreements"],
            "top1_order_disagreements": c1["top1_order_disagreements"] + c2["top1_order_disagreements"],
            "top1_hit_disagreements": c1["top1_hit_disagreements"] + c2["top1_hit_disagreements"],
            "top1_order_disagreements_both_hit": (
                c1["top1_order_disagreements_both_hit"] + c2["top1_order_disagreements_both_hit"]
            ),
            "by_scenario": dict(sorted(by_sc.items())),
        }

    audit_report = {
        "schema_version": 1,
        "source_archives": [
            "results/raw/isolated_main/records.jsonl",
            f"results/raw/{meta['run_id']}",
            "results/raw/serial-20261220",
        ],
        "paired_plan_summary": {
            "base_plan_size": len(base_ids),
            "full_plan_size": len(full_ids),
            "auth_negative_count": len(neg_ids),
            "original_minimum": 16,
            "original_solutions": 64,
            "augmented_plan_size": 16 + len(neg_ids),
            "augmented_exact_18_count": mode_exact_hist["20_adaptive"][str(16 + len(neg_ids))].get("18", 0),
            "paired_minimum": lower_bound["minimum_total_size"],
            "distinct_paired_solutions": paired_enum["distinct_paired_count"],
            "paired_exact_18_count": mode_exact_hist["20_adaptive"][str(lower_bound["minimum_total_size"])].get("18", 0),
            "paired_restore_pct": legacy_report["single_addition_comparison"]["paired_counterpart_restored_pct"],
            "single_addition_restore_pct": legacy_report["single_addition_comparison"]["previously_incomplete_restored_pct"],
            "single_addition_restored": add_prev_inc_restored,
            "single_addition_total": add_prev_inc_total,
            "all_modes_match": (
                mode_exact_hist["19_recorded"] == mode_exact_hist["20_exhaustive"] == mode_exact_hist["20_adaptive"]
            ),
        },
        "masking_single_loss": audit_1,
        "masking_double_loss": audit_2,
        "combined_masking": combined_audit,
    }
    return legacy_report, audit_report


def build_offline_report(*, include_double_loss: bool = True) -> dict[str, Any]:
    legacy_report, _audit = build_offline_reports(include_double_loss=include_double_loss)
    return legacy_report


def main() -> None:
    args = set(sys.argv[1:])
    check_mode = "--check" in args
    fast_mode = "--fast" in args
    write_audit = "--write-audit" in args

    if check_mode:
        saved_legacy = _read_json(OUT_PATH)
        recomp_legacy, recomp_audit = build_offline_reports(include_double_loss=not fast_mode)
        if fast_mode:
            print(
                "[paired-replay] WARN: --fast mode enabled — checking 64/32 plans, 1,280 additions, "
                "and 680 single-loss trials; SKIPPING 13,260 double-loss trials (not full acceptance).",
                flush=True,
            )
            for k in (
                "original_main_rows",
                "matched_day19_day20_pairs",
                "paired_plan_proof",
                "e12_case_study",
                "mode_exact_histograms",
                "day20_adaptive_distribution",
                "single_addition_comparison",
                "masking_single_loss",
            ):
                assert saved_legacy[k] == recomp_legacy[k], f"Mismatch in frozen report key {k}"
            if AUDIT_OUT_PATH.is_file():
                saved_audit = _read_json(AUDIT_OUT_PATH)
                for k in ("schema_version", "source_archives", "paired_plan_summary", "masking_single_loss"):
                    assert saved_audit[k] == recomp_audit[k], f"Mismatch in audit report key {k}"
            print("[paired-replay] Fast check passed (64/32 plans + 1,280 additions + 680 single-loss)")
            return

        assert saved_legacy == recomp_legacy, "Frozen paired_recovery_offline.json mismatch"
        assert AUDIT_OUT_PATH.is_file(), f"Derived audit file missing: {AUDIT_OUT_PATH}"
        saved_audit = _read_json(AUDIT_OUT_PATH)
        assert saved_audit == recomp_audit, "Derived paired_recovery_audit.json mismatch"
        c = recomp_audit["combined_masking"]
        assert c is not None
        print(
            f"[paired-replay] Full check passed: {c['total_trials']:,} masking trials "
            f"(layer_set_diff={c['predicted_layer_set_disagreements']}, "
            f"top1_order_diff={c['top1_order_disagreements']}, "
            f"top1_hit_diff={c['top1_hit_disagreements']}, "
            f"both_hit_swaps={c['top1_order_disagreements_both_hit']})"
        )
        return

    if write_audit:
        if fast_mode:
            raise SystemExit("--write-audit requires full 13,940-trial recomputation (cannot combine with --fast).")
        saved_legacy = _read_json(OUT_PATH)
        recomp_legacy, recomp_audit = build_offline_reports(include_double_loss=True)
        assert saved_legacy == recomp_legacy, "Frozen paired_recovery_offline.json differs from recomputation!"
        AUDIT_OUT_PATH.write_text(json.dumps(recomp_audit, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
        c = recomp_audit["combined_masking"]
        print(f"[paired-replay] Wrote derived audit {AUDIT_OUT_PATH} (frozen {OUT_PATH.name} verified untouched)")
        print(
            f"  13,940 combined: layer_set_diff={c['predicted_layer_set_disagreements']}, "
            f"top1_order_diff={c['top1_order_disagreements']}, "
            f"top1_hit_diff={c['top1_hit_disagreements']}, "
            f"both_hit_swaps={c['top1_order_disagreements_both_hit']}"
        )
        return

    raise SystemExit("Refusing to overwrite frozen paired_recovery_offline.json. Use --check or --write-audit.")


if __name__ == "__main__":
    main()
