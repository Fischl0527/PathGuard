#!/usr/bin/env python3
"""Run PathGuard isolated multi-ingress mutation experiments (48 instances x 36 cases x 3 rounds).

Saves frozen raw probe records (JSONL), sanitized config snapshots, per-scenario summaries,
and separate offline evaluation labels under results/raw/isolated_main/.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from pathlib import Path
import random
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "lab"))

from pathguard.config_model import ConfigSnapshot, parse_nft_ruleset, predict_case  # noqa: E402
from pathguard.diff_engine import evaluate_record, summarize_records  # noqa: E402
from pathguard.intent import load_intent  # noqa: E402
from pathguard.planner import active_cases, build_test_plan  # noqa: E402
from pathguard.prober import make_probe_record  # noqa: E402
import lab_ctl  # noqa: E402
from mutations import ScenarioSpec, build_scenarios  # noqa: E402

ROUNDS = 3
TIMEOUT_SEC = 0.5
CONCURRENCY_PER_CLIENT = 4
ROUND_SEEDS = [202601, 202602, 202603]
OUT_DIR = ROOT / "results" / "raw" / "isolated_main"

CLIENT_META = {
    "public_client": {"ctr": "pg-client-pub", "ipv4": "10.240.10.10", "ipv6": "fd42:7067:10::10", "iif_edge": "eth_pub", "headers": {}},
    "internal_client": {"ctr": "pg-client-int", "ipv4": "10.240.30.10", "ipv6": "fd42:7067:30::10", "iif_edge": "eth_int", "headers": {}},
    "authorized_admin": {"ctr": "pg-client-adm", "ipv4": "10.240.40.10", "ipv6": "fd42:7067:40::10", "iif_edge": "eth_adm", "headers": {"X-Admin-Token": "pg-lab-admin-token"}},
}

TARGETS = {
    "direct_ip": {"ipv4": "10.240.20.20", "ipv6": "fd42:7067:20::20", "ports": {"public": 8081, "backend": 8082, "admin": 8083}},
    "proxy_overlay": {"ipv4": "10.240.20.10", "ipv6": "fd42:7067:20::10", "ports": {"public": 8091, "backend": 8092, "admin": 8093}},
}


def lab_headers(case) -> dict[str, str]:
    """Synthetic lab credentials, never used for the public measurement suite."""
    if case.auth_state == "missing":
        return {}
    if case.auth_state == "invalid":
        return {"X-Admin-Token": "invalid-lab-fixture"}
    if case.auth_state != "default":
        raise ValueError("Unsupported lab authentication state")
    return dict(CLIENT_META[case.role]["headers"])


def extract_rule_counters(ruleset_text: str) -> dict[tuple[str, int], tuple[str, int]]:
    chains = parse_nft_ruleset(ruleset_text)
    out: dict[tuple[str, int], tuple[str, int]] = {}
    seen = set()
    for cname, ch in chains.items():
        if id(ch) in seen:
            continue
        seen.add(id(ch))
        bare = cname.rsplit(".", 1)[-1]
        if chains.get(bare) is ch:
            cname = bare
        for r in ch.rules:
            out[(cname, r.index)] = (r.raw, r.packets)
    return out


def diff_counters(before: str, after: str, node_label: str) -> list[dict]:
    c1 = extract_rule_counters(before)
    c2 = extract_rule_counters(after)
    hits = []
    for key, (raw, pkts_after) in c2.items():
        pkts_before = c1.get(key, (raw, 0))[1]
        delta = pkts_after - pkts_before
        if delta > 0:
            hits.append(
                {
                    "node": node_label,
                    "chain": key[0],
                    "index": key[1],
                    "raw": raw,
                    "delta_packets": delta,
                }
            )
    return hits


def allocate_workers(cases: list) -> dict[str, int]:
    """Divide the fixed lab budget among active clients in proportion to their tests."""
    sizes = {role: sum(c.role == role for c in cases) for role in CLIENT_META}
    workers = {role: int(size > 0) for role, size in sizes.items()}
    budget = min(len(cases), len(CLIENT_META) * CONCURRENCY_PER_CLIENT)
    while sum(workers.values()) < budget:
        candidates = [r for r in sizes if workers[r] < sizes[r]]
        role = max(candidates, key=lambda r: sizes[r] * budget - workers[r] * len(cases))
        workers[role] += 1
    return workers


def run_client_batch(role: str, jobs: list[dict], concurrency: int = CONCURRENCY_PER_CLIENT) -> list[dict]:
    ctr = CLIENT_META[role]["ctr"]
    payload = json.dumps({"jobs": jobs, "concurrency": concurrency})
    res = subprocess.run(
        ["docker", "exec", "-i", ctr, "python3", "/opt/pathguard/probe_runner.py"],
        input=payload,
        text=True,
        capture_output=True,
        check=True,
    )
    return json.loads(res.stdout)


def run_single_scenario(run_id: str, round_idx: int, spec: ScenarioSpec, cases: list, prev_binds: dict | None, *, skip_apply: bool = False, workers: dict[str, int] | None = None) -> tuple[list[dict], dict]:
    t_apply = time.perf_counter()
    if not skip_apply:
        needs_restart = (prev_binds is None) or (spec.service_binds != prev_binds)
        lab_ctl.apply_scenario(spec, restart_services=needs_restart)
    health_ok = lab_ctl.check_health()
    apply_and_health = time.perf_counter() - t_apply

    orig_nft_before = lab_ctl.read_nft_ruleset("origin")
    edge_nft_before = lab_ctl.read_nft_ruleset("edge")

    # Build jobs per client role
    jobs_by_role: dict[str, list[dict]] = {r: [] for r in CLIENT_META}
    case_by_id = {c.case_id: c for c in cases}
    for c in cases:
        tgt = TARGETS[c.ingress]
        rid = f"pg-{spec.scenario_id}-r{round_idx}-{uuid.uuid4().hex[:8]}"
        jobs_by_role[c.role].append(
            {
                "case_id": c.case_id,
                "host": tgt[c.ip_family],
                "port": tgt["ports"][c.service_id],
                "ip_family": c.ip_family,
                "timeout": TIMEOUT_SEC,
                "request_id": rid,
                "headers": lab_headers(c),
            }
        )

    # Execute 3 clients in parallel
    raw_by_case: dict[str, dict] = {}
    t_batch = time.perf_counter()
    with ThreadPoolExecutor(max_workers=3) as ex:
        futs = {role: ex.submit(run_client_batch, role, jobs, workers[role] if workers else CONCURRENCY_PER_CLIENT)
                for role, jobs in jobs_by_role.items() if jobs}
        for role, fut in futs.items():
            for item in fut.result():
                raw_by_case[item["case_id"]] = item

    probe_wall = time.perf_counter() - t_batch
    orig_nft_after = lab_ctl.read_nft_ruleset("origin")
    edge_nft_after = lab_ctl.read_nft_ruleset("edge")
    origin_logs = lab_ctl.read_origin_logs()
    log_rids = {entry.get("request_id") for entry in origin_logs if entry.get("request_id")}

    orig_hits = diff_counters(orig_nft_before, orig_nft_after, "origin")
    edge_hits = diff_counters(edge_nft_before, edge_nft_after, "edge")
    all_hits = orig_hits + edge_hits

    # Build static snapshots (host-input-only for origin direct_ip to expose Template C DNAT runtime bypass)
    snap_origin_host_only = ConfigSnapshot(
        nft_ruleset=orig_nft_after,
        nginx_conf=spec.nginx_conf,
        service_binds=dict(spec.service_binds),
        include_nat_forward=False,
    )
    snap_edge_proxy = ConfigSnapshot(
        nft_ruleset=edge_nft_after,
        nginx_conf=spec.nginx_conf,
        service_binds=dict(spec.service_binds),
        include_nat_forward=False,
    )

    records_obj = []
    for c in cases:
        raw = raw_by_case[c.case_id]
        cmeta = CLIENT_META[c.role]
        src_ip = cmeta[c.ip_family]
        port = TARGETS[c.ingress]["ports"][c.service_id]
        if c.ingress == "proxy_overlay":
            pred, pred_reason = predict_case(
                c,
                snap_edge_proxy,
                src_ip=src_ip,
                iifname=cmeta["iif_edge"],
                target_port=port,
                has_admin_token=(c.role == "authorized_admin" and c.auth_state == "default"),
            )
        else:
            pred, pred_reason = predict_case(
                c,
                snap_origin_host_only,
                src_ip=src_ip,
                iifname="eth0",
                target_port=port,
                has_admin_token=(c.role == "authorized_admin" and c.auth_state == "default"),
            )

        hit_origin = raw["request_id"] in log_rids
        # Confirmed drop when service is healthy, origin received no request, and timeout or proxy 502/504 occurred on isolated link
        confirmed_drop = bool(
            health_ok
            and not hit_origin
            and (raw["tcp_status"] == "timeout" or raw["http_status"] in (502, 504))
        )

        rec = make_probe_record(
            run_id=run_id,
            scenario_id=spec.scenario_id,
            source_id=c.role,
            case=c,
            predicted=pred,
            raw=raw,
            health_ok=health_ok,
            confirmed_drop=confirmed_drop,
            evidence_ref=f"origin_log:{raw['request_id']}" if hit_origin else f"nft_hits:{len(all_hits)}",
        )
        rec.server_log_hit = hit_origin
        rec.counter_hits = all_hits
        rec.notes = pred_reason
        evaluate_record(rec)
        records_obj.append(rec)

    summary = summarize_records(records_obj)
    meta = {
        "scenario_id": spec.scenario_id,
        "template_id": spec.template_id,
        "is_control": spec.is_control,
        "round": round_idx,
        "health_ok": health_ok,
        "apply_And_health_sec": apply_and_health,
        "probe_wall_sec": probe_wall,
        "summary": summary,
        "origin_nft": orig_nft_after,
        "edge_nft": edge_nft_after,
        "nginx_conf": spec.nginx_conf,
        "service_binds": dict(spec.service_binds),
        "counter_hits": all_hits,
        "origin_log_count": len(origin_logs),
    }
    return [r.to_dict() for r in records_obj], meta


def allocate_workers_latency_aware(
    cases: list,
    dev_latencies_ms: dict[str, float],
    total_budget: int | None = None,
) -> dict[str, int]:
    """Allocate client concurrency slots to minimize estimated makespan max_r(T_r / w_r)."""
    sizes = {role: sum(c.role == role for c in cases) for role in CLIENT_META}
    loads = {
        role: sum(max(1.0, float(dev_latencies_ms.get(c.case_id, 15.0))) for c in cases if c.role == role)
        for role in CLIENT_META
    }
    workers = {role: int(size > 0) for role, size in sizes.items()}
    budget = min(len(cases), total_budget if total_budget is not None else len(CLIENT_META) * CONCURRENCY_PER_CLIENT)
    while sum(workers.values()) < budget:
        candidates = [r for r in sizes if workers[r] < sizes[r]]
        if not candidates:
            break
        role = max(candidates, key=lambda r: (loads[r] / workers[r], sizes[r], r))
        workers[role] += 1
    return workers


def main() -> None:
    import argparse

    p = argparse.ArgumentParser(description="Run PathGuard isolated mutation suite")
    p.add_argument("--rounds", type=int, default=ROUNDS)
    p.add_argument("--only", nargs="*", default=None, help="Optional subset of scenario IDs")
    p.add_argument("--out-dir", default=str(OUT_DIR))
    p.add_argument("--case-list", type=Path, help="JSON list of case IDs for isolated regression")
    p.add_argument("--proportional", action="store_true", help="Share 12 lab workers by selected case count")
    args = p.parse_args()
    if args.proportional and not args.case_list:
        p.error("--proportional requires a subset selected with --case-list")
    if args.case_list and Path(args.out_dir).resolve() == OUT_DIR.resolve():
        p.error("Use a separate --out-dir for a subset")


    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    spec_intent = load_intent(ROOT / "config" / "intent.yaml")
    cases = active_cases(build_test_plan(spec_intent))
    if args.case_list:
        subset = json.loads(args.case_list.read_text(encoding="utf-8"))
        if not isinstance(subset, list) or not subset or not all(isinstance(i, str) for i in subset):
            p.error("Expected a non-empty list of case IDs")
        wanted = set(subset)
        cases = [c for c in cases if c.case_id in wanted]
        if len(cases) != len(subset):
            p.error("Duplicate or unknown case ID")
        if (out_dir / "records.jsonl").exists():
            p.error("Select an unused output directory for regression")
    scenarios = build_scenarios()

    workers = allocate_workers(cases) if args.proportional else {r: CONCURRENCY_PER_CLIENT for r in CLIENT_META}
    selected_ids = args.only if args.only else list(scenarios.keys())
    run_id = f"iso-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"

    # Write separate offline ground-truth labels (never imported by runtime diagnosis/selection)
    eval_labels = {
        sid: {
            "scenario_id": s.scenario_id,
            "template_id": s.template_id,
            "is_control": s.is_control,
            "fault_class": s.fault_class,
            "changed_layer": s.changed_layer,
            "severity": s.severity,
            "weight": s.weight,
            "expected_property": s.expected_property,
            "description": s.description,
        }
        for sid, s in scenarios.items()
        if sid in selected_ids
    }
    (out_dir / "eval_labels.json").write_text(json.dumps(eval_labels, indent=2, ensure_ascii=False), encoding="utf-8")

    t_start = time.perf_counter()
    all_records: list[dict] = []
    scenario_snapshots: dict[str, dict] = {}
    round_summaries: list[dict] = []
    prev_binds: dict | None = None

    rec_path = out_dir / "records.jsonl"
    with rec_path.open("w", encoding="utf-8") as fh:
        for r_idx in range(1, args.rounds + 1):
            seed = ROUND_SEEDS[(r_idx - 1) % len(ROUND_SEEDS)]
            order = list(selected_ids)
            random.Random(seed).shuffle(order)
            print(f"[iso] === Round {r_idx}/{args.rounds} (seed={seed}, scenarios={len(order)}) ===", flush=True)
            for pos, sid in enumerate(order, start=1):
                spec = scenarios[sid]
                recs, meta = run_single_scenario(run_id, r_idx, spec, cases, prev_binds, workers=workers)
                prev_binds = dict(spec.service_binds)
                for row in recs:
                    row["round"] = r_idx
                    fh.write(json.dumps(row, ensure_ascii=False) + "\n")
                all_records.extend(recs)
                round_summaries.append(
                    {
                        "round": r_idx,
                        "scenario_id": sid,
                        "apply_And_health_sec": meta["apply_And_health_sec"],
                        "probe_wall_sec": meta["probe_wall_sec"],
                        "compliance_rate": meta["summary"]["compliance_rate"],
                        "leak_count": meta["summary"]["leak_count"],
                        "false_deny_count": meta["summary"]["false_deny_count"],
                        "runtime_bypass_count": meta["summary"]["runtime_bypass_count"],
                        "dual_stack_divergent_pairs": meta["summary"]["dual_stack_divergent_pairs"],
                        "unknown_cases": meta["summary"]["unknown_cases"],
                    }
                )
                # Keep round-1 full snapshot for diagnosis & UI inspection
                if r_idx == 1:
                    scenario_snapshots[sid] = meta
                if pos % 8 == 0 or pos == len(order):
                    elapsed = time.perf_counter() - t_start
                    print(
                        f"  [{pos:2d}/{len(order)}] {sid} ({spec.template_id}) "
                        f"leaks={meta['summary']['leak_count']} fdeny={meta['summary']['false_deny_count']} "
                        f"bypass={meta['summary']['runtime_bypass_count']} unk={meta['summary']['unknown_cases']} "
                        f"elapsed={elapsed:.1f}s",
                        flush=True,
                    )

    # Restore clean C01 baseline
    lab_ctl.apply_scenario(scenarios["C01"], restart_services=True)
    total_sec = round(time.perf_counter() - t_start, 2)

    (out_dir / "snapshots_r1.json").write_text(json.dumps(scenario_snapshots, indent=2, ensure_ascii=False), encoding="utf-8")
    manifest = {
        "run_id": run_id,
        "executed_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "rounds": args.rounds,
        "round_seeds": ROUND_SEEDS[: args.rounds],
        "scenarios_count": len(selected_ids),
        "cases_per_scenario": len(cases),
        "total_probes": len(all_records),
        "timeout_sec": TIMEOUT_SEC,
        "concurrency_per_client": None if args.proportional else CONCURRENCY_PER_CLIENT,
        "workers_by_role": workers,
        "elapsed_sec": total_sec,
        "apply_And_health_sec": sum(m["apply_And_health_sec"] for m in round_summaries),
        "probe_wall_sec": sum(m["probe_wall_sec"] for m in round_summaries),
        "round_summaries": round_summaries,
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[iso] Completed {len(all_records)} probes in {total_sec}s -> {out_dir}")


if __name__ == "__main__":
    main()
