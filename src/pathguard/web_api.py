"""PathGuard FastAPI backend (127.0.0.1:8001) with SSE live isolated lab streaming,
privacy redaction filter, and offline frozen-data replay.

Security guardrails:
  - Binds strictly to 127.0.0.1:8001.
  - Never executes arbitrary shell commands or modifies public/host firewalls.
  - Live SSE mutation lab only runs pre-registered whitelisted scenarios inside isolated lab.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import math
import os
from pathlib import Path
import re
from statistics import median
import sys
from typing import Any, AsyncGenerator

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "lab"))
sys.path.insert(0, str(ROOT / "experiments"))

from pathguard.public_eval import read_public_archive
from pathguard.config_model import ConfigSnapshot  # noqa: E402
from pathguard.diff_engine import evaluate_record, is_deviation, summarize_records  # noqa: E402
from pathguard.diagnoser import diagnose_scenario  # noqa: E402
from pathguard.intent import load_intent  # noqa: E402
from pathguard.models import ProbeRecord  # noqa: E402
from pathguard.planner import active_cases, build_test_plan  # noqa: E402
from pathguard.evaluation import FaultMeta, evaluate_all_methods, score_selection_on_eval, stratified_k_folds
from pathguard.selector import (  # noqa: E402
    compute_costs,
    select_by_name,
)

RESULTS_DIR = Path(os.environ.get("PG_RESULTS_DIR", str(ROOT / "results")))
RAW_ISO_DIR = RESULTS_DIR / "raw" / "isolated_main"
RAW_PUB_DIR = RESULTS_DIR / "raw" / "public_main"
PROC_DIR = RESULTS_DIR / "processed"
STATIC_DIR = Path(os.environ.get("PG_STATIC_DIR", str(ROOT / "src" / "pathguard" / "web_static")))
ENABLE_LIVE_LAB = os.environ.get("PG_ENABLE_LIVE_LAB", "false").lower() == "true"

app = FastAPI(title="PathGuard Verification Workbench", version="1.0.0")

_IPV4_RE = re.compile(r"\b(\d{1,3}\.\d{1,3})\.\d{1,3}\.\d{1,3}\b")
_IPV6_GUA_RE = re.compile(r"\b(2[0-9a-fA-F]{3}:[0-9a-fA-F]{1,4}):(?!:xxxx\b)[0-9a-fA-F:]+\b")
_IPV6_TS_RE = re.compile(r"\bfd7a:115c:a1e0:(?!:xxxx\b)[0-9a-fA-F:]+\b")
_DOMAIN_RE = re.compile(r"\b([a-zA-Z0-9-]+)\.([a-zA-Z0-9-]+\.(?:com|cn|net|org|io|dev|top|xyz|me|space))\b")


def redact_text(text: str) -> str:
    def mask_ipv4(match: re.Match[str]) -> str:
        prefix = match.group(1)
        if prefix == "10.240" or prefix.startswith("127."):
            return match.group(0)
        return prefix + ".x.x"

    text = _IPV4_RE.sub(mask_ipv4, text)
    text = _IPV6_GUA_RE.sub(r"\1::xxxx", text)
    text = _IPV6_TS_RE.sub("fd7a:115c:a1e0::xxxx", text)
    text = _DOMAIN_RE.sub(r"\1.[redacted-domain]", text)
    return text


def redact_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, list):
        return [redact_obj(x) for x in obj]
    if isinstance(obj, dict):
        return {k: redact_obj(v) for k, v in obj.items()}
    return obj


_MEM_PAIR_RE = re.compile(
    r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([KMGT]?i?B)\s*/\s*([0-9]+(?:\.[0-9]+)?)\s*([KMGT]?i?B)\s*$",
    re.IGNORECASE,
)
_MEM_UNITS_MIB = {
    "b": 1.0 / (1024.0 * 1024.0),
    "kb": 1000.0 / (1024.0 * 1024.0),
    "kib": 1.0 / 1024.0,
    "mb": 1000.0 * 1000.0 / (1024.0 * 1024.0),
    "mib": 1.0,
    "gb": 1000.0 * 1000.0 * 1000.0 / (1024.0 * 1024.0),
    "gib": 1024.0,
}


def _parse_mem_pair_mib(mem_usage: str) -> tuple[float, float]:
    m = _MEM_PAIR_RE.match(str(mem_usage or ""))
    if not m:
        return 0.0, 0.0
    used = float(m.group(1)) * _MEM_UNITS_MIB.get(m.group(2).lower(), 0.0)
    limit = float(m.group(3)) * _MEM_UNITS_MIB.get(m.group(4).lower(), 0.0)
    return used, limit


def _intent_meta() -> dict[str, Any]:
    intent_path = ROOT / "config" / "intent.yaml"
    if not intent_path.exists():
        return {}
    spec = load_intent(intent_path)
    cases = active_cases(build_test_plan(spec))
    services = [
        {
            "id": sid,
            "port": int(meta.get("port", 0)),
            "risk": int(meta.get("risk", spec.risk_weights.get(sid, 1))),
            "severity": str(meta.get("severity", "")),
        }
        for sid, meta in spec.services.items()
    ]
    return {
        "candidate_case_count": len(cases),
        "risk_weights": dict(spec.risk_weights),
        "services": services,
        "roles": list(spec.roles),
        "ingresses": list(spec.ingresses),
        "families": list(spec.families),
    }


def _extract_date_token(text: Any) -> str | None:
    s = str(text or "")
    m_iso = re.search(r"(\d{4}-\d{2}-\d{2})", s)
    if m_iso:
        return m_iso.group(1)
    m_compact = re.search(r"(\d{4})(\d{2})(\d{2})", s)
    if m_compact:
        return f"{m_compact.group(1)}-{m_compact.group(2)}-{m_compact.group(3)}"
    return None


def _compute_perf_summary(perf: dict[str, Any]) -> dict[str, Any]:
    active = perf.get("container_stats_active") or []
    idle = perf.get("container_stats_idle") or []
    active_mem = 0.0
    limit_mem = 0.0
    for c in active:
        u, lim = _parse_mem_pair_mib(c.get("mem_usage", ""))
        active_mem += u
        limit_mem += lim
    idle_mem = sum(_parse_mem_pair_mib(c.get("mem_usage", ""))[0] for c in idle)
    repro_checks = perf.get("reproduction_checks") or []
    repro_passed = sum(1 for r in repro_checks if r.get("consistent_with_frozen"))
    return {
        "container_count": len(active) or len(idle),
        "active_mem_mib": round(active_mem, 2),
        "idle_mem_mib": round(idle_mem, 2),
        "total_mem_limit_mib": round(limit_mem, 1),
        "repro_total": len(repro_checks),
        "repro_passed": repro_passed,
    }


def _compute_public_combined_summary(
    main_data: dict[str, Any],
    neg_v6: dict[str, Any] | None,
) -> dict[str, Any]:
    main_exps = list(main_data.get("experiments") or [])
    neg_exps = list((neg_v6 or {}).get("experiments") or []) if (neg_v6 or {}).get("ready") else []

    def _tally(exps: list[dict[str, Any]]) -> dict[str, int]:
        total = 0
        known = 0
        conformant = 0
        non_conformant = 0
        unknown = 0
        for e in exps:
            n = int(e.get("samples", 0))
            k = int(e.get("known_samples", n))
            u = int(e.get("unknown_samples", max(0, n - k)))
            if "conformant_count" in e and e["conformant_count"] is not None:
                c = int(e["conformant_count"])
            elif e.get("match_rate") is not None and k > 0:
                c = int(round(float(e["match_rate"]) * k))
            else:
                c = 0
            nc = max(0, k - c)
            total += n
            known += k
            conformant += c
            non_conformant += nc
            unknown += u
        return {
            "total_probes": total,
            "known_samples": known,
            "conformant_samples": conformant,
            "non_conformant_samples": non_conformant,
            "unknown_samples": unknown,
        }

    main_t = _tally(main_exps)
    neg_t = _tally(neg_exps)
    p6_list = list(main_data.get("p6_config_ab") or [])
    main_date = _extract_date_token(main_data.get("executed_at_utc"))
    neg_date = _extract_date_token((neg_v6 or {}).get("executed_at_utc")) if (neg_v6 or {}).get("ready") else None
    dates = [d for d in (main_date, neg_date) if d]
    main_batches = int(main_data.get("batches_count", 0))
    neg_batches = int((neg_v6 or {}).get("batches_count", 0)) if (neg_v6 or {}).get("ready") else 0

    return {
        "main_regular_probes": main_t["total_probes"],
        "ipv6_neg_probes": neg_t["total_probes"],
        "total_probes": main_t["total_probes"] + neg_t["total_probes"],
        "known_samples": main_t["known_samples"] + neg_t["known_samples"],
        "conformant_samples": main_t["conformant_samples"] + neg_t["conformant_samples"],
        "non_conformant_samples": main_t["non_conformant_samples"] + neg_t["non_conformant_samples"],
        "unknown_samples": main_t["unknown_samples"] + neg_t["unknown_samples"],
        "p6_ab_probes": len(p6_list),
        "main_batches_count": main_batches,
        "ipv6_neg_batches_count": neg_batches,
        "total_batches_count": main_batches + neg_batches,
        "main_date": main_date,
        "ipv6_neg_date": neg_date,
        "dates": dates,
    }


def _load_json(path: Path, default: Any = None) -> Any:
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def _load_iso_records_by_scenario() -> dict[str, list[dict[str, Any]]]:
    rec_path = RAW_ISO_DIR / "records.jsonl"
    if not rec_path.exists():
        return {}
    by_sid: dict[str, list[dict[str, Any]]] = {}
    with rec_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            d = json.loads(line)
            if int(d.get("round", 1)) != 1:
                continue
            by_sid.setdefault(d["scenario_id"], []).append(d)
    return by_sid


@app.get("/api/health")
def api_health():
    metrics = _load_json(PROC_DIR / "metrics.json", {})
    pub = _load_json(RAW_PUB_DIR / "summary.json", {})
    return {
        "status": "ok",
        "service": "pathguard-workbench",
        "bind": "127.0.0.1:8001",
        "live_lab_enabled": ENABLE_LIVE_LAB,
        "isolated_ready": (RAW_ISO_DIR / "records.jsonl").exists(),
        "metrics_ready": bool(metrics),
        "public_ready": bool(pub),
        "manifest": metrics.get("manifest", {}),
        "intent_meta": _intent_meta(),
    }


@app.get("/api/scenarios")
def api_scenarios():
    labels = _load_json(RAW_ISO_DIR / "eval_labels.json", {})
    snaps = _load_json(RAW_ISO_DIR / "snapshots_r1.json", {})
    items = []
    for sid in sorted(labels.keys()):
        meta = labels[sid]
        snap_sum = snaps.get(sid, {}).get("summary", {})
        items.append(
            {
                "scenario_id": sid,
                "template_id": meta["template_id"],
                "is_control": meta["is_control"],
                "fault_class": meta["fault_class"],
                "severity": meta["severity"],
                "weight": meta["weight"],
                "description": meta["description"],
                "leak_count": snap_sum.get("leak_count", 0),
                "false_deny_count": snap_sum.get("false_deny_count", 0),
                "runtime_bypass_count": snap_sum.get("runtime_bypass_count", 0),
                "dual_stack_divergent_pairs": snap_sum.get("dual_stack_divergent_pairs", 0),
                "compliance_rate": snap_sum.get("compliance_rate", 1.0),
            }
        )
    return {"scenarios": items}


@app.get("/api/scenario/{scenario_id}")
def api_scenario_detail(
    scenario_id: str,
    redact: bool = Query(False),
    ablation: str = Query("full_evidence", pattern="^(client_only|client_plus_config|full_evidence)$"),
):
    by_sid = _load_iso_records_by_scenario()
    if scenario_id not in by_sid:
        raise HTTPException(status_code=404, detail=f"Scenario {scenario_id} not found in frozen dataset")

    raw_recs = by_sid[scenario_id]
    snaps = _load_json(RAW_ISO_DIR / "snapshots_r1.json", {})
    labels = _load_json(RAW_ISO_DIR / "eval_labels.json", {})
    snap_meta = snaps.get(scenario_id, {})

    recs_obj = []
    for row in raw_recs:
        clean = {k: v for k, v in row.items() if k != "round"}
        r = ProbeRecord(**clean)
        evaluate_record(r)
        recs_obj.append(r)

    combined_nft = (snap_meta.get("origin_nft", "") + "\n" + snap_meta.get("edge_nft", "")).strip()
    snap = ConfigSnapshot(
        nft_ruleset=combined_nft,
        nginx_conf=snap_meta.get("nginx_conf", ""),
        service_binds=snap_meta.get("service_binds", {}),
        include_nat_forward=True,
    )
    diag = diagnose_scenario(scenario_id, recs_obj, snapshot=snap, ablation_mode=ablation)
    summary = summarize_records(recs_obj)

    payload = {
        "scenario_id": scenario_id,
        "meta": labels.get(scenario_id, {}),
        "summary": summary,
        "records": [r.to_dict() for r in recs_obj],
        "diagnosis": diag.to_dict(),
        "counter_hits": snap_meta.get("counter_hits", []),
        "service_binds": snap_meta.get("service_binds", {}),
        "origin_log_count": snap_meta.get("origin_log_count", 0),
    }
    return redact_obj(payload) if redact else payload


@app.get("/api/metrics")
def api_metrics():
    data = _load_json(PROC_DIR / "metrics.json")
    if not data:
        raise HTTPException(status_code=404, detail="Processed metrics not generated yet")
    intent = _intent_meta()
    rq2 = data.get("rq2_selection") or {}
    strat_tbl = rq2.get("strat_4fold_unit_135") or {}
    first_budget = next(iter(strat_tbl.values()), {}) if isinstance(strat_tbl, dict) else {}
    wg_sample = first_budget.get("WG-2Phase") or {}
    cv_folds = len(wg_sample.get("per_fold_wr") or []) or None
    default_seeds = inspect.signature(evaluate_all_methods).parameters["random_seeds"].default
    random_seeds_count = len(default_seeds) if hasattr(default_seeds, "__len__") else None
    out = dict(data)
    out["workbench_meta"] = {
        "candidate_case_count": intent.get("candidate_case_count"),
        "cv_folds": cv_folds,
        "random_seeds_count": random_seeds_count,
        "risk_weights": intent.get("risk_weights", {}),
        "selection_algorithms_all": list(first_budget.keys()),
    }
    return out


@app.get("/api/diagnostics/ext")
def api_diag_ext():
    ext = _load_json(PROC_DIR / "diag_ext.json", {"ready": False})
    rem = _load_json(PROC_DIR / "remediation.json", [])
    perf = _load_json(PROC_DIR / "perf_repro.json", {})
    auth = _load_json(PROC_DIR / "auth_loopback.json", {})
    extended = _load_json(PROC_DIR / "diag_auth_ext.json", {})
    full_rem = _load_json(PROC_DIR / "remediation_auth.json", [])
    serial_adaptive = _load_json(PROC_DIR / "serial_adaptive_cmp.json", {})
    order_ablation = _load_json(PROC_DIR / "order_ablation.json", {})
    order_peak = _load_json(PROC_DIR / "order_peak_20261225.json", {})
    retest = _load_json(PROC_DIR / "five_retest.json", {})

    intent = _intent_meta()
    base_cases = intent.get("candidate_case_count")
    ext_cases_total = extended.get("cases_per_scenario")
    auth_ctrl_cases = (ext_cases_total - base_cases) if (ext_cases_total and base_cases) else None

    comp = retest.get("comparison") or {}
    plan_keys = [k for k in ("main", "short", "balanced") if isinstance(comp.get(k), dict)]
    main_comp = comp.get("main") or {}
    short_comp = comp.get("short") or {}
    bal_comp = comp.get("balanced") or {}
    bal_w_map = bal_comp.get("workers") or {}
    short_w_map = short_comp.get("workers") or {}
    role_order = intent.get("roles") or ["public_client", "internal_client", "authorized_admin"]
    bal_workers = [bal_w_map[r] for r in role_order if r in bal_w_map]
    short_workers = [short_w_map[r] for r in role_order if r in short_w_map]

    ext_scenarios = ext.get("scenarios") or []
    e01_e14_count = (ext.get("summary_e01_e14") or {}).get("total_scenarios")
    holdout_count = (ext.get("summary_e15_e18_holdout") or {}).get("total_scenarios")

    workbench_summary = {
        "perf_summary": _compute_perf_summary(perf) if perf else None,
        "retest_summary": {
            "plans_count": len(plan_keys),
            "rounds_per_plan": len(main_comp.get("rounds") or []),
            "configs_per_round": order_ablation.get("configs"),
            "main_cases": main_comp.get("cases"),
            "short_cases": short_comp.get("cases"),
            "balanced_cases": bal_comp.get("cases"),
            "total_concurrency": sum(bal_workers) if bal_workers else (sum(short_workers) if short_workers else None),
            "short_workers": short_workers,
            "balanced_workers": bal_workers,
        }
        if comp or order_ablation
        else None,
        "extended_summary": {
            "base_cases": base_cases,
            "auth_control_cases": auth_ctrl_cases,
            "total_cases": ext_cases_total,
            "serial_date": _extract_date_token(serial_adaptive.get("run") or order_ablation.get("run")),
            "ablation_count": len((serial_adaptive.get("evidence_ablation") or {}).get("matrix") or []),
            "ext_total_scenarios": len(ext_scenarios),
            "e01_e14_count": e01_e14_count,
            "holdout_count": holdout_count,
        },
    }
    return {
        "ext": ext,
        "remediation": rem,
        "perf": perf,
        "auth": auth,
        "extended": extended,
        "full_remediation": full_rem,
        "serial_adaptive": serial_adaptive,
        "order_ablation": order_ablation,
        "order_peak_20261225": order_peak,
        "retest": retest,
        "workbench_summary": workbench_summary,
    }


@app.get("/api/paired-followup")
def api_paired_followup():
    offline = _load_json(PROC_DIR / "paired_recovery_offline.json", {})
    audit = _load_json(PROC_DIR / "paired_recovery_audit.json", {})
    split1k = _load_json(PROC_DIR / "split_stability_1000.json", {})
    bench = _load_json(PROC_DIR / "followup_bench_20261225.json", {})
    abba = _load_json(PROC_DIR / "monitor_abba_20261225.json", {})
    order_peak = _load_json(PROC_DIR / "order_peak_20261225.json", {})

    per_sc_keys = sorted((bench.get("per_scenario") or {}).keys())
    scenario_range = f"{per_sc_keys[0]}–{per_sc_keys[-1]}" if len(per_sc_keys) >= 2 else (per_sc_keys[0] if per_sc_keys else "")
    summary = {
        "audit_ready": bool(audit.get("combined_masking")),
        "bench_ready": bool(bench.get("by_strategy")),
        "abba_ready": bool(abba.get("comparison")),
        "split_ready": bool(split1k.get("repeats")),
        "bench_scenario_count": len(per_sc_keys),
        "bench_scenario_range": scenario_range,
        "bench_strategy_count": len(bench.get("by_strategy") or {}),
        "bench_rounds": bench.get("rounds"),
        "bench_executed_date": _extract_date_token(bench.get("completed_at_utc") or bench.get("started_at_utc")),
        "abba_executed_date": _extract_date_token(abba.get("executed_at_utc")),
        "order_peak_date": _extract_date_token(order_peak.get("second_pair_run")),
    }
    return {
        "offline_paired_recovery": offline,
        "paired_recovery_audit": audit,
        "split_stability_1000": split1k,
        "followup_bench_20261225": bench,
        "monitor_abba_20261225": abba,
        "order_peak_20261225": order_peak,
        "summary": summary,
    }


@app.get("/api/public")
def api_public(redact: bool = Query(True)):
    data = read_public_archive(RAW_PUB_DIR)
    if not data:
        return {"ready": False, "batches": [], "experiments": [], "message": "Public measurement archive not yet collected."}
    neg_v6 = _load_json(PROC_DIR / "public_ipv6_neg.json", {})
    if neg_v6.get("ready"):
        neg_copy = dict(neg_v6)
        neg_copy["executed_date"] = _extract_date_token(neg_copy.get("executed_at_utc"))
        data["ipv6_neg_20261225"] = neg_copy
    data["combined_regular_summary"] = _compute_public_combined_summary(data, neg_v6)
    return redact_obj(data) if redact else data


@app.get("/api/select")
def api_select(
    budget: float = Query(0.6, ge=0.1, le=1.0),
    cost_mode: str = Query("unit", pattern="^(unit|raw_ms|log_ms)$"),
    algo: str = Query("WG-2Phase", pattern="^(WG-2Phase|Orig-WG|Orig-WG\\+RiskFill|Fixed|Greedy)$"),
    fold: int = Query(0, ge=0, le=3),
):
    """Run budgeted test selection on a stratified CV dev fold and score on its held-out eval fold."""
    rec_path = RAW_ISO_DIR / "records.jsonl"
    labels = _load_json(RAW_ISO_DIR / "eval_labels.json", {})
    if not rec_path.exists() or not labels:
        raise HTTPException(status_code=404, detail="Frozen isolated dataset not available for selection")

    spec = load_intent(ROOT / "config" / "intent.yaml")
    cases = active_cases(build_test_plan(spec))
    probe_fields = set(ProbeRecord.__dataclass_fields__.keys())

    by_sid_r: dict[tuple[str, int], list[ProbeRecord]] = {}
    with rec_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            raw = json.loads(line)
            r_idx = int(raw.get("round", 1))
            clean = {k: v for k, v in raw.items() if k in probe_fields}
            rec = ProbeRecord(**clean)
            evaluate_record(rec)
            by_sid_r.setdefault((rec.scenario_id, r_idx), []).append(rec)

    mutation_ids = sorted(sid for sid, meta in labels.items() if not meta.get("is_control"))
    coverage: dict[str, set[str]] = {c.case_id: set() for c in cases}
    for mid in mutation_ids:
        for r in by_sid_r.get((mid, 1), []):
            if is_deviation(r) and r.case_id in coverage:
                coverage[r.case_id].add(mid)

    detectable = set().union(*coverage.values()) if coverage else set()
    faults = {
        mid: FaultMeta(
            mid,
            labels[mid]["fault_class"],
            labels[mid]["severity"],
            float(labels[mid]["weight"]),
            detectable=(mid in detectable),
        )
        for mid in mutation_ids
    }
    folds = stratified_k_folds(faults, k=4)
    dev_ids, eval_ids = folds[fold]

    def _med_lat(sids: set[str]) -> dict[str, float]:
        buckets: dict[str, list[float]] = {c.case_id: [] for c in cases}
        for (sid, _), recs in by_sid_r.items():
            if sid in sids:
                for r in recs:
                    if r.case_id in buckets:
                        buckets[r.case_id].append(r.duration_ms)
        return {cid: round(median(v), 2) if v else 15.0 for cid, v in buckets.items()}

    dev_lat = _med_lat(dev_ids)
    eval_lat = _med_lat(eval_ids)
    costs = compute_costs(cases, latencies_ms=dev_lat, cost_mode=cost_mode)
    total_cost = sum(costs.values())
    budget_limit = math.floor(total_cost * budget + 1e-9) if cost_mode == "unit" else total_cost * budget
    budget_limit = max(min(costs.values()), float(budget_limit))

    dev_cov = {cid: (coverage[cid] & dev_ids) for cid in costs}
    eval_cov = {cid: (coverage[cid] & eval_ids) for cid in costs}
    dev_weights = {m: faults[m].weight for m in dev_ids if m in faults}
    eval_meta = {m: faults[m] for m in eval_ids if m in faults}

    selected = select_by_name(algo, cases, dev_cov, dev_weights, costs, budget_limit)
    sel_set = set(selected)
    eval_metrics = score_selection_on_eval(selected, eval_meta, eval_cov, costs, eval_lat)
    detected_eval = sorted(set().union(*(eval_cov[c] for c in selected)) if selected else set())
    missed_eval = sorted(m for m in eval_ids if faults[m].detectable and m not in set(detected_eval))

    return {
        "algo": algo,
        "cost_mode": cost_mode,
        "budget_fraction": budget,
        "fold": fold,
        "budget_limit": round(budget_limit, 3),
        "total_possible_cost": round(total_cost, 3),
        "estimated_cost": eval_metrics["total_cost"],
        "selected_count": len(selected),
        "total_cases": len(cases),
        "fold_count": len(folds),
        "selected_cases": selected,
        "eval_metrics": eval_metrics,
        "detected_faults": detected_eval,
        "missed_faults": missed_eval,
        "eval_fault_total": len([m for m in eval_ids if faults[m].detectable]),
        "cases": [
            {
                "case_id": c.case_id,
                "role": c.role,
                "ingress": c.ingress,
                "ip_family": c.ip_family,
                "service_id": c.service_id,
                "expected": c.expected,
                "risk_weight": c.risk_weight,
                "cost": round(costs[c.case_id], 2),
                "selected": c.case_id in sel_set,
                "rank": (selected.index(c.case_id) + 1) if c.case_id in sel_set else None,
            }
            for c in cases
        ],
    }


@app.get("/api/live/stream")
async def api_live_stream(
    scenario_id: str = Query("M37"),
    mode: str = Query("replay", pattern="^(live|replay)$"),
    redact: bool = Query(False),
):
    """Stream probe execution events over SSE (live isolated lab or frozen replay)."""

    async def event_gen() -> AsyncGenerator[str, None]:
        def sse(evt: str, data: dict[str, Any]) -> str:
            payload = redact_obj(data) if redact else data
            return f"event: {evt}\ndata: {json.dumps(payload, ensure_ascii=False)}\n\n"

        probe_fields = set(ProbeRecord.__dataclass_fields__.keys())

        if mode == "replay" or not ENABLE_LIVE_LAB:
            by_sid = _load_iso_records_by_scenario()
            recs = by_sid.get(scenario_id)
            if not recs:
                yield sse("error", {"message": f"Unknown scenario {scenario_id}"})
                return
            yield sse("start", {"scenario_id": scenario_id, "mode": "replay", "total": len(recs)})
            recs_obj: list[ProbeRecord] = []
            for idx, r in enumerate(recs, start=1):
                await asyncio.sleep(0.035)
                clean = {k: v for k, v in r.items() if k in probe_fields}
                rec_o = ProbeRecord(**clean)
                evaluate_record(rec_o)
                recs_obj.append(rec_o)
                yield sse("probe", {"index": idx, "total": len(recs), "record": r})
            snaps = _load_json(RAW_ISO_DIR / "snapshots_r1.json", {})
            snap_meta = snaps.get(scenario_id, {})
            combined_nft = (snap_meta.get("origin_nft", "") + "\n" + snap_meta.get("edge_nft", "")).strip()
            snap = ConfigSnapshot(
                nft_ruleset=combined_nft,
                nginx_conf=snap_meta.get("nginx_conf", ""),
                service_binds=snap_meta.get("service_binds", {}),
                include_nat_forward=True,
            )
            diag = diagnose_scenario(scenario_id, recs_obj, snapshot=snap, ablation_mode="full_evidence")
            yield sse(
                "complete",
                {
                    "scenario_id": scenario_id,
                    "mode": "replay",
                    "summary": snap_meta.get("summary", {}),
                    "counter_hits": snap_meta.get("counter_hits", []),
                    "diagnosis": diag.to_dict(),
                },
            )
            return

        # Live isolated lab execution (strictly whitelisted scenarios only)
        try:
            import lab_ctl
            from mutations import build_scenarios
            import run_iso as iso_mod
        except Exception as exc:
            yield sse("error", {"message": f"Live lab unavailable: {exc}"})
            return

        scenarios = build_scenarios()
        if scenario_id not in scenarios:
            yield sse("error", {"message": f"Scenario {scenario_id} is not in isolated whitelist"})
            return

        spec = scenarios[scenario_id]
        intent_spec = load_intent(ROOT / "config" / "intent.yaml")
        cases = active_cases(build_test_plan(intent_spec))
        yield sse("start", {"scenario_id": scenario_id, "mode": "live", "total": len(cases), "description": spec.description})

        try:
            recs, meta = await asyncio.to_thread(iso_mod.run_single_scenario, f"live-{scenario_id}", 1, spec, cases, None)
            recs_obj = []
            for idx, r in enumerate(recs, start=1):
                await asyncio.sleep(0.025)
                clean = {k: v for k, v in r.items() if k in probe_fields}
                rec_o = ProbeRecord(**clean)
                evaluate_record(rec_o)
                recs_obj.append(rec_o)
                yield sse("probe", {"index": idx, "total": len(recs), "record": r})

            combined_nft = (meta.get("origin_nft", "") + "\n" + meta.get("edge_nft", "")).strip()
            snap = ConfigSnapshot(
                nft_ruleset=combined_nft,
                nginx_conf=meta.get("nginx_conf", ""),
                service_binds=meta.get("service_binds", {}),
                include_nat_forward=True,
            )
            diag = diagnose_scenario(scenario_id, recs_obj, snapshot=snap, ablation_mode="full_evidence")
            yield sse(
                "complete",
                {
                    "scenario_id": scenario_id,
                    "mode": "live",
                    "summary": meta["summary"],
                    "counter_hits": meta["counter_hits"],
                    "diagnosis": diag.to_dict(),
                },
            )
        except Exception as exc:
            yield sse("error", {"message": f"Live scenario execution failed: {exc}"})
        finally:
            if "C01" in scenarios:
                await asyncio.to_thread(lab_ctl.apply_scenario, scenarios["C01"], True)

    return StreamingResponse(event_gen(), media_type="text/event-stream")


if STATIC_DIR.exists():
    assets_dir = STATIC_DIR / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}")
    def serve_spa(full_path: str):
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="API endpoint not found")
        candidate = STATIC_DIR / full_path
        if full_path and candidate.is_file():
            return FileResponse(candidate)
        index_html = STATIC_DIR / "index.html"
        if index_html.exists():
            return FileResponse(index_html)
        raise HTTPException(status_code=404, detail="Frontend build not found")
