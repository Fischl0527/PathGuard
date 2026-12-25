#!/usr/bin/env python3
"""Real 5-node confirmatory benchmark: 24 independent scenarios (F01-F24) x 4 strategies x 3 rounds (288 runs).

Evaluates frozen runtime modules (paired_plan.py, followup.py, serial_sampling.py, diagnoser.py)
with balanced Latin-square strategy rotation per scenario/round under identical total concurrency (12).

Strategies compared:
  - fixed20_g41:       20-case plan from minimal regression Group #41 + 4 auth negatives (exposes E12-class risk)
  - paired21:          21-case dual-stack auth-paired plan (default P01, no follow-up)
  - adaptive_followup: 21-case paired plan + conditional ingress_service follow-up on healthy UNKNOWN
  - full40:            complete 40-case dual-stack + auth catalog

Saves independently to:
  - results/raw/followup_<utc_tag>/
  - results/processed/followup_bench_20261225.json
"""

from __future__ import annotations

from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from statistics import mean, median
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "lab"), str(ROOT / "experiments")]

from indep_scenarios import IndepScenario, build_indep_scenarios  # noqa: E402
from mutations import ScenarioSpec, build_scenarios  # noqa: E402
from pathguard.config_model import ConfigSnapshot, predict_case  # noqa: E402
from pathguard.diagnoser import diagnose_scenario  # noqa: E402
from pathguard.diff_engine import evaluate_record, is_deviation  # noqa: E402
from pathguard.followup import select_followup_cases, summarize_post_followup  # noqa: E402
from pathguard.intent import load_intent  # noqa: E402
from pathguard.models import ProbeRecord, TestCase  # noqa: E402
from pathguard.paired_plan import build_dual_stack_paired_plan  # noqa: E402
from pathguard.planner import active_cases, build_test_plan, with_auth_controls  # noqa: E402
from pathguard.prober import make_probe_record  # noqa: E402
from pathguard.serial_sampling import attach, collect  # noqa: E402
import lab_ctl  # noqa: E402
import run_iso  # noqa: E402
from verify_regression import solve  # noqa: E402

STRATEGIES = ("fixed20_g41", "paired21", "adaptive_followup", "full40")
ROUNDS = 3
PROC_OUT = ROOT / "results" / "processed" / "followup_bench_20261225.json"


def _strip_impair_table(nft_text: str) -> str:
    """Exclude auxiliary container-only pg_impair transit table from policy snapshots & counters."""
    return re.sub(r"table inet pg_impair\s*\{.*?\n\}\n?", "", nft_text, flags=re.S)


def _read_policy_nft(role_key: str) -> str:
    raw = lab_ctl.read_nft_ruleset(role_key)
    return _strip_impair_table(raw) if role_key == "edge" else raw


def _clear_edge_impair() -> None:
    lab_ctl.docker_exec(
        lab_ctl.CONTAINERS["edge"],
        ["sh", "-c", "nft delete table inet pg_impair 2>/dev/null || true"],
        check=False,
    )


def apply_indep(sc: IndepScenario, prev_state: tuple | None) -> tuple[float, tuple]:
    """Apply scenario atomically inside pg-origin & pg-edge; return (apply_and_health_sec, state_key)."""
    t0 = time.perf_counter()
    _clear_edge_impair()
    spec = ScenarioSpec(
        scenario_id=sc.scenario_id,
        template_id="INDEP",
        is_control=(sc.group == "control"),
        description=sc.description,
        origin_nft=sc.origin_nft,
        edge_nft=sc.edge_nft,
        nginx_conf=sc.nginx_conf,
        service_binds=dict(sc.service_binds),
    )
    cur_bind_state = (tuple(sorted(sc.service_binds.items())), sc.stop_origin_svc, sc.stop_nginx)
    needs_restart = (
        prev_state is None
        or prev_state[0] != cur_bind_state[0]
        or prev_state[1]  # previous stopped origin -> must restart
    )
    lab_ctl.apply_scenario(spec, restart_services=needs_restart)
    if sc.stop_origin_svc:
        lab_ctl.docker_exec(
            lab_ctl.CONTAINERS["origin"],
            ["sh", "-c", "for p in $(cat /run/pg-mock-svc.pid 2>/dev/null || true); do kill -9 $p 2>/dev/null || true; done; rm -f /run/pg-mock-svc.pid"],
            check=False,
        )
    if sc.stop_nginx:
        lab_ctl.docker_exec(
            lab_ctl.CONTAINERS["edge"],
            ["sh", "-c", "if [ -s /run/pg-nginx.pid ]; then kill $(cat /run/pg-nginx.pid) 2>/dev/null || true; fi"],
            check=False,
        )
    if sc.edge_impair_nft:
        lab_ctl.write_ctr_file(lab_ctl.CONTAINERS["edge"], "/tmp/pg_impair.nft", sc.edge_impair_nft)
        lab_ctl.docker_exec(lab_ctl.CONTAINERS["edge"], ["nft", "-f", "/tmp/pg_impair.nft"])
    time.sleep(0.08)
    _ = lab_ctl.check_health()
    return time.perf_counter() - t0, cur_bind_state


def _probe_case_subset(
    run_id: str,
    round_idx: int,
    sc: IndepScenario,
    cases_subset: list[TestCase],
    health_ok: bool,
) -> tuple[list[ProbeRecord], float, str, str]:
    """Execute one parallel batch of cases under fixed total concurrency budget (12)."""
    workers = run_iso.allocate_workers(cases_subset)
    orig_before = _read_policy_nft("origin")
    edge_before = _read_policy_nft("edge")

    jobs_by_role: dict[str, list[dict]] = {r: [] for r in run_iso.CLIENT_META}
    for c in cases_subset:
        tgt = run_iso.TARGETS[c.ingress]
        rid = f"pg-{sc.scenario_id}-r{round_idx}-{uuid.uuid4().hex[:8]}"
        jobs_by_role[c.role].append({
            "case_id": c.case_id,
            "host": tgt[c.ip_family],
            "port": tgt["ports"][c.service_id],
            "ip_family": c.ip_family,
            "timeout": run_iso.TIMEOUT_SEC,
            "request_id": rid,
            "headers": run_iso.lab_headers(c),
        })

    raw_by_case: dict[str, dict] = {}
    t_b0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=3) as ex:
        futs = {
            role: ex.submit(run_iso.run_client_batch, role, jobs, workers[role])
            for role, jobs in jobs_by_role.items()
            if jobs
        }
        for _role, fut in futs.items():
            for item in fut.result():
                raw_by_case[item["case_id"]] = item
    wall_sec = time.perf_counter() - t_b0

    orig_after = _read_policy_nft("origin")
    edge_after = _read_policy_nft("edge")
    origin_logs = [] if sc.suppress_origin_logs else lab_ctl.read_origin_logs()
    log_rids = {entry.get("request_id") for entry in origin_logs if entry.get("request_id")}

    snap_orig = ConfigSnapshot(
        nft_ruleset=orig_after,
        nginx_conf=sc.nginx_conf,
        service_binds=dict(sc.service_binds),
        include_nat_forward=False,
    )
    snap_edge = ConfigSnapshot(
        nft_ruleset=edge_after,
        nginx_conf=sc.nginx_conf,
        service_binds=dict(sc.service_binds),
        include_nat_forward=False,
    )

    out_recs: list[ProbeRecord] = []
    for c in cases_subset:
        raw = raw_by_case[c.case_id]
        cmeta = run_iso.CLIENT_META[c.role]
        src_ip = cmeta[c.ip_family]
        port = run_iso.TARGETS[c.ingress]["ports"][c.service_id]
        if c.ingress == "proxy_overlay":
            pred, pred_reason = predict_case(
                c, snap_edge, src_ip=src_ip, iifname=cmeta["iif_edge"],
                target_port=port, has_admin_token=(c.role == "authorized_admin" and c.auth_state == "default"),
            )
        else:
            pred, pred_reason = predict_case(
                c, snap_orig, src_ip=src_ip, iifname="eth0",
                target_port=port, has_admin_token=(c.role == "authorized_admin" and c.auth_state == "default"),
            )
        hit_origin = raw["request_id"] in log_rids
        confirmed_drop = bool(
            health_ok and not hit_origin and (raw["tcp_status"] == "timeout" or raw["http_status"] in (502, 504))
        )
        rec = make_probe_record(
            run_id=run_id,
            scenario_id="",  # blind runtime diagnosis
            source_id=c.role,
            case=c,
            predicted=pred,
            raw=raw,
            health_ok=health_ok,
            confirmed_drop=confirmed_drop,
        )
        rec.server_log_hit = hit_origin
        rec.notes = pred_reason
        rec.counter_hits = []
        evaluate_record(rec)
        out_recs.append(rec)

    return out_recs, wall_sec, orig_after, edge_after


def _serial_measure_one(cases_by_id: dict[str, TestCase], sc: IndepScenario, r: ProbeRecord) -> dict:
    c = cases_by_id[r.case_id]
    tgt = run_iso.TARGETS[c.ingress]
    rid = f"pg-fser-{uuid.uuid4().hex[:10]}"
    orig_before = _read_policy_nft("origin")
    edge_before = _read_policy_nft("edge")
    (reply,) = run_iso.run_client_batch(
        c.role,
        [{
            "case_id": c.case_id,
            "host": tgt[c.ip_family],
            "port": tgt["ports"][c.service_id],
            "ip_family": c.ip_family,
            "timeout": run_iso.TIMEOUT_SEC,
            "request_id": rid,
            "headers": run_iso.lab_headers(c),
        }],
    )
    orig_after = _read_policy_nft("origin")
    edge_after = _read_policy_nft("edge")
    hits = (
        []
        if sc.suppress_counters
        else run_iso.diff_counters(orig_before, orig_after, "origin")
        + run_iso.diff_counters(edge_before, edge_after, "edge")
    )
    return {
        "request_id": rid,
        "hits": hits,
        "tcp_status": reply["tcp_status"],
        "http_status": reply["http_status"],
        "response_service_id": reply["response_service_id"],
    }


def _file_sha12(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()[:12]


def _git_head() -> str:
    res = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=False)
    return res.stdout.strip() if res.returncode == 0 else "unknown"


def _build_strategy_plans(base_plan: list[TestCase], full_plan: list[TestCase]) -> dict[str, tuple[str, ...]]:
    full_ids = tuple(sorted(c.case_id for c in full_plan))
    neg_ids = set(full_ids) - {c.case_id for c in base_plan}

    # Group #41 from the 64 minimal regression sets (for fixed20_g41 comparison)
    r1_rows = [
        json.loads(ln)
        for ln in (ROOT / "results/raw/isolated_main/records.jsonl").read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    req, _wit, extras, _hits = solve([r for r in r1_rows if r["round"] == 1])
    suites64 = [frozenset(req) | frozenset(ex) for ex in extras]
    fixed20_g41 = tuple(sorted(suites64[40] | neg_ids))  # 0-based index 40 = Group #41

    reg16 = json.loads((ROOT / "config/regression16.json").read_text(encoding="utf-8"))
    paired21 = build_dual_stack_paired_plan(base_plan, reg16)
    assert len(fixed20_g41) == 20 and len(paired21) == 21 and len(full_ids) == 40
    return {
        "fixed20_g41": fixed20_g41,
        "paired21": paired21,
        "adaptive_followup": paired21,
        "full40": full_ids,
    }


def main() -> None:
    dry_run = "--dry-run" in sys.argv[1:]
    base_plan = active_cases(build_test_plan(load_intent(ROOT / "config" / "intent.yaml")))
    full_plan = with_auth_controls(base_plan)
    cases_by_id = {c.case_id: c for c in full_plan}
    plans = _build_strategy_plans(base_plan, full_plan)
    scenarios = build_indep_scenarios()

    if dry_run:
        print(f"[dry-run] {len(scenarios)} scenarios x {len(STRATEGIES)} strategies x {ROUNDS} rounds = {len(scenarios)*len(STRATEGIES)*ROUNDS} runs")
        for st, cids in plans.items():
            print(f"  {st:18s}: initial={len(cids)} cases")
        for sid, sc in scenarios.items():
            print(f"  {sid} [{sc.group:14s}] true={list(sc.true_layers)}")
        return

    if sys.platform != "linux":
        raise SystemExit("Run experiments/run_followup_bench.py on the Linux 5-node lab host.")
    if not lab_ctl.check_health():
        raise RuntimeError("Five-node lab is not healthy before starting benchmark.")

    tag = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_id = f"followup-{tag}"
    out_dir = ROOT / "results" / "raw" / f"followup_{tag}"
    out_dir.mkdir(parents=True, exist_ok=False)

    provenance = {
        "run_id": run_id,
        "started_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "git_head": _git_head(),
        "frozen_digests": {
            rel: _file_sha12(ROOT / rel)
            for rel in (
                "src/pathguard/paired_plan.py",
                "src/pathguard/followup.py",
                "src/pathguard/serial_sampling.py",
                "src/pathguard/diagnoser.py",
                "lab/indep_scenarios.py",
            )
        },
        "rounds": ROUNDS,
        "total_planned_runs": len(scenarios) * len(STRATEGIES) * ROUNDS,
    }

    records_out: list[dict] = []
    prev_state = None
    t_all0 = time.perf_counter()

    try:
        for rnd in range(1, ROUNDS + 1):
            sc_list = list(scenarios.values())
            print(f"[followup-bench] === Round {rnd}/{ROUNDS} ({len(sc_list)} scenarios x {len(STRATEGIES)} strategies) ===", flush=True)
            for sc_idx, sc in enumerate(sc_list):
                # Balanced Latin-square strategy rotation per (round, scenario)
                rot = (rnd - 1 + sc_idx) % len(STRATEGIES)
                order = STRATEGIES[rot:] + STRATEGIES[:rot]
                if rnd == 2:
                    order = tuple(reversed(order))

                for strat in order:
                    t_e2e0 = time.perf_counter()
                    apply_sec, prev_state = apply_indep(sc, prev_state)
                    health_ok = lab_ctl.check_health()

                    prim_cases = [cases_by_id[cid] for cid in plans[strat]]
                    prim_recs, prim_sec, orig_nft, edge_nft = _probe_case_subset(run_id, rnd, sc, prim_cases, health_ok)

                    followup_sec = 0.0
                    followup_recs: list[ProbeRecord] = []
                    policy_name = "ingress_service" if strat == "adaptive_followup" else ("full40" if strat == "full40" else "paired21")
                    dec = select_followup_cases(prim_recs, full_plan, policy=policy_name, expected_run_id=run_id)
                    if strat == "adaptive_followup" and dec.followup_cases:
                        fu_cases = [cases_by_id[cid] for cid in dec.followup_cases]
                        followup_recs, followup_sec, orig_nft, edge_nft = _probe_case_subset(run_id, rnd, sc, fu_cases, health_ok)

                    all_recs = prim_recs + followup_recs
                    post_info = summarize_post_followup(all_recs, full_plan, dec)

                    # Cluster-representative serial counter replay on visible deviating records
                    t_s0 = time.perf_counter()
                    ser_data = collect(all_recs, lambda r: _serial_measure_one(cases_by_id, sc, r), True)
                    serial_sec = time.perf_counter() - t_s0
                    attached_recs = attach(all_recs, ser_data)

                    t_d0 = time.perf_counter()
                    snap = ConfigSnapshot(
                        nft_ruleset=orig_nft + "\n" + edge_nft,
                        nginx_conf=sc.nginx_conf,
                        service_binds=dict(sc.service_binds),
                        include_nat_forward=True,
                    )
                    dx = diagnose_scenario("", attached_recs, snapshot=snap, ablation_mode="full_evidence")
                    diag_ms = (time.perf_counter() - t_d0) * 1000.0
                    e2e_sec = time.perf_counter() - t_e2e0

                    pred_set = set() if dx.abstained else set(dx.predicted_layers)
                    true_set = set(sc.true_layers)
                    is_ctrl = (sc.group == "control")
                    if is_ctrl:
                        exact = (len(pred_set) == 0)
                        top1_hit = exact
                        false_positive = not exact
                    else:
                        exact = (pred_set == true_set)
                        top1_hit = (dx.top1 in true_set) if (dx.top1 and not dx.abstained) else False
                        false_positive = False

                    row = {
                        "round": rnd,
                        "scenario_id": sc.scenario_id,
                        "group": sc.group,
                        "strategy": strat,
                        "strategy_order_pos": order.index(strat) + 1,
                        "true_layers": sorted(true_set),
                        "predicted_layers": sorted(pred_set),
                        "top1": dx.top1,
                        "abstained": dx.abstained,
                        "exact_match": exact,
                        "top1_hit": top1_hit,
                        "control_false_positive": false_positive,
                        "primary_probes": len(prim_recs),
                        "followup_probes": len(followup_recs),
                        "serial_probes": len(ser_data["samples"]),
                        "total_probes": len(prim_recs) + len(followup_recs) + len(ser_data["samples"]),
                        "unknown_primary": sum(r.observed == "UNKNOWN" for r in prim_recs),
                        "unknown_total": sum(r.observed == "UNKNOWN" for r in all_recs),
                        "deviations_visible": sum(is_deviation(r) for r in all_recs),
                        "fallback_groups": len(ser_data["fallback"]),
                        "followup_reasons": post_info["reasons"],
                        "apply_and_health_sec": round(apply_sec, 4),
                        "primary_probe_sec": round(prim_sec, 4),
                        "followup_probe_sec": round(followup_sec, 4),
                        "serial_replay_sec": round(serial_sec, 4),
                        "diagnose_ms": round(diag_ms, 3),
                        "end_to_end_sec": round(e2e_sec, 4),
                        "active_verify_sec": round(prim_sec + followup_sec + serial_sec + diag_ms / 1000.0, 4),
                    }
                    records_out.append(row)

                if (sc_idx + 1) % 6 == 0:
                    el = time.perf_counter() - t_all0
                    print(f"  [R{rnd} {sc_idx+1:2d}/24] last={sc.scenario_id} ({sc.group}) elapsed={el:.1f}s", flush=True)
    finally:
        _clear_edge_impair()
        lab_ctl.apply_scenario(build_scenarios()["C01"], restart_services=True)

    # Save raw JSONL runs
    with (out_dir / "runs.jsonl").open("w", encoding="utf-8", newline="\n") as fh:
        for row in records_out:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")

    # Build clean aggregated summary by strategy and by (group x strategy)
    by_strat: dict[str, list[dict]] = defaultdict(list)
    by_grp_strat: dict[str, dict[str, list[dict]]] = defaultdict(lambda: defaultdict(list))
    by_sc_strat: dict[str, dict[str, list[dict]]] = defaultdict(lambda: defaultdict(list))
    for r in records_out:
        by_strat[r["strategy"]].append(r)
        by_grp_strat[r["group"]][r["strategy"]].append(r)
        by_sc_strat[r["scenario_id"]][r["strategy"]].append(r)

    def _agg(rs: list[dict]) -> dict:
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

    # Per-scenario comparison table highlighting where strategies differ
    per_scenario_summary = {}
    adaptive_vs_full_diffs = []
    for sid in sorted(scenarios):
        sc = scenarios[sid]
        entry = {"group": sc.group, "true_layers": list(sc.true_layers), "strategies": {}}
        for st in STRATEGIES:
            rs = by_sc_strat[sid][st]
            entry["strategies"][st] = {
                "exact_3r": sum(x["exact_match"] for x in rs),
                "mean_total_probes": round(mean(x["total_probes"] for x in rs), 2),
                "mean_followup_probes": round(mean(x["followup_probes"] for x in rs), 2),
                "mean_active_sec": round(mean(x["active_verify_sec"] for x in rs), 3),
                "mean_e2e_sec": round(mean(x["end_to_end_sec"] for x in rs), 3),
                "predicted_by_round": [x["predicted_layers"] for x in rs],
            }
        per_scenario_summary[sid] = entry
        if entry["strategies"]["adaptive_followup"]["exact_3r"] != entry["strategies"]["full40"]["exact_3r"]:
            adaptive_vs_full_diffs.append({
                "scenario_id": sid,
                "group": sc.group,
                "adaptive_exact_3r": entry["strategies"]["adaptive_followup"]["exact_3r"],
                "full40_exact_3r": entry["strategies"]["full40"]["exact_3r"],
            })

    summary = {
        **provenance,
        "archive_dir": str(out_dir.relative_to(ROOT)).replace("\\", "/"),
        "completed_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "total_wall_sec": round(time.perf_counter() - t_all0, 2),
        "completed_runs": len(records_out),
        "by_strategy": {st: _agg(by_strat[st]) for st in STRATEGIES},
        "by_group_and_strategy": {
            grp: {st: _agg(by_grp_strat[grp][st]) for st in STRATEGIES}
            for grp in ("control", "unseen_single", "compound", "incomplete_obs")
        },
        "adaptive_vs_full40_scenario_diffs": adaptive_vs_full_diffs,
        "per_scenario": per_scenario_summary,
    }

    payload = json.dumps(summary, indent=2, ensure_ascii=False) + "\n"
    (out_dir / "summary.json").write_text(payload, encoding="utf-8", newline="\n")
    PROC_OUT.write_text(payload, encoding="utf-8", newline="\n")

    print(f"\n[followup-bench] Done {len(records_out)}/288 runs in {summary['total_wall_sec']}s -> {PROC_OUT}")
    for st in STRATEGIES:
        s = summary["by_strategy"][st]
        print(
            f"  {st:18s} | exact={s['exact_matches']:2d}/{s['runs']} (faults {s['fault_exact_matches']}/{s['fault_runs']}, ctrl_FP={s['control_false_positives']}/{s['control_runs']}) "
            f"| probes={s['mean_total_probes']:5.2f} (fu={s['mean_followup_probes']:.2f}, ser={s['mean_serial_probes']:.2f}) "
            f"| active={s['mean_active_verify_sec']:.3f}s | e2e={s['mean_end_to_end_sec']:.3f}s"
        )


if __name__ == "__main__":
    main()
