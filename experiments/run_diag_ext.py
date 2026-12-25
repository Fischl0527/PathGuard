#!/usr/bin/env python3
"""Two-stage (fast parallel detection + fine-grained serial diagnosis) runner,
18-instance extension evaluation with independent authentication controls, and live isolated remediation verification.

Outputs:
  - results/processed/diag_auth_ext.json
  - results/processed/remediation_auth.json
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "lab"))

from pathguard.config_model import ConfigSnapshot, predict_case  # noqa: E402
from pathguard.diff_engine import evaluate_record, is_deviation, summarize_records  # noqa: E402
from pathguard.diagnoser import diagnose_scenario  # noqa: E402
from pathguard.intent import load_intent  # noqa: E402
from pathguard.models import ProbeRecord  # noqa: E402
from pathguard.planner import active_cases, build_test_plan, with_auth_controls  # noqa: E402
from pathguard.prober import make_probe_record  # noqa: E402
import lab_ctl  # noqa: E402
from ext_mutations import ExtScenario, build_ext_scenarios  # noqa: E402
from mutations import ScenarioSpec, build_scenarios  # noqa: E402
import run_iso  # noqa: E402

PROC_DIR = ROOT / "results" / "processed"


def apply_ext(ext: ExtScenario) -> None:
    spec = ScenarioSpec(
        scenario_id=ext.scenario_id,
        template_id="EXT",
        is_control=False,
        description=ext.description,
        origin_nft=ext.origin_nft,
        edge_nft=ext.edge_nft,
        nginx_conf=ext.nginx_conf,
        service_binds=ext.service_binds,
    )
    lab_ctl.apply_scenario(spec, restart_services=True)
    if ext.stop_origin_svc:
        lab_ctl.docker_exec(
            lab_ctl.CONTAINERS["origin"],
            ["sh", "-c", "for p in $(cat /run/pg-mock-svc.pid 2>/dev/null || true); do kill -9 $p 2>/dev/null || true; done; rm -f /run/pg-mock-svc.pid"],
            check=False,
        )
    if ext.stop_nginx:
        lab_ctl.docker_exec(
            lab_ctl.CONTAINERS["edge"],
            ["sh", "-c", "if [ -s /run/pg-nginx.pid ]; then kill $(cat /run/pg-nginx.pid) 2>/dev/null || true; fi"],
            check=False,
        )
    time.sleep(0.1)


def _measure(cases_by_id, r):
    c = cases_by_id[r.case_id]
    tgt = run_iso.TARGETS[c.ingress]
    rid = f"pg-ser-{uuid.uuid4().hex[:12]}"

    orig_before = lab_ctl.read_nft_ruleset("origin")
    edge_before = lab_ctl.read_nft_ruleset("edge")

    reply, = run_iso.run_client_batch(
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

    orig_after = lab_ctl.read_nft_ruleset("origin")
    edge_after = lab_ctl.read_nft_ruleset("edge")
    hits = run_iso.diff_counters(orig_before, orig_after, "origin") + run_iso.diff_counters(edge_before, edge_after, "edge")
    assert reply["request_id"] == rid and reply["case_id"] == c.case_id
    return dict(request_id=rid, hits=hits, tcp_status=reply["tcp_status"],
                http_status=reply["http_status"], response_service_id=reply["response_service_id"])


def serial_diagnose_deviating_cases(cases_by_id, recs):
    from pathguard.serial_sampling import collect
    result = collect(recs, lambda r: _measure(cases_by_id, r), False)
    hits = {cid: event["hits"] for cid, event in result["samples"].items()}
    for r in recs:
        if r.case_id in hits:
            r.counter_hits = hits[r.case_id]
    return round(result["elapsed_sec"] * 1000, 2), hits


def score_multilabel(pred_layers: set[str], true_layers: set[str]) -> tuple[float, float, float, bool]:
    tp = len(pred_layers & true_layers)
    prec = tp / len(pred_layers) if pred_layers else 0.0
    rec = tp / len(true_layers) if true_layers else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
    exact = (pred_layers == true_layers)
    return prec, rec, f1, exact


def restore_proxy(ext: ExtScenario, clean: ScenarioSpec) -> None:
    """Check that this comparison changes only the two reference policy checks."""
    if any(getattr(ext, k) != getattr(clean, k) for k in ("service_binds", "origin_nft", "edge_nft")):
        raise ValueError("Policies differ outside the admin proxy")
    lines = clean.nginx_conf.splitlines(keepends=True)
    checks = [line for line in lines if "$http_x_admin_token" in line]
    if len(checks) != 2 or "".join(x for x in lines if x not in checks) != ext.nginx_conf:
        raise ValueError("Expected a two-line policy difference")
    lab_ctl.apply_proxy(clean.nginx_conf)


def main() -> None:
    PROC_DIR.mkdir(parents=True, exist_ok=True)
    spec_intent = load_intent(ROOT / "config" / "intent.yaml")
    cases = active_cases(build_test_plan(spec_intent))
    base_ids = {c.case_id for c in cases}
    extended_cases = with_auth_controls(cases)
    cases_by_id = {c.case_id: c for c in extended_cases}

    ext_map = build_ext_scenarios()
    ext_results = []
    started = datetime.now(timezone.utc)
    run_id = started.strftime("five-%Y%m%dT%H%M%S%fZ")
    archive = ROOT / "results" / "raw" / run_id
    archive.mkdir(parents=True)
    clean = build_scenarios()["C01"]

    def save_records(name, rows):
        if len(rows) != len(extended_cases) or {r["case_id"] for r in rows} != set(cases_by_id):
            raise RuntimeError(f"Incomplete scenario {name}")
        with (archive / (name + ".jsonl")).open("x", encoding="utf-8") as f:
            for row in rows:
                f.write(json.dumps(row, ensure_ascii=False) + "\n")

    def control(name, *, skip_apply=False):
        rows, meta = run_iso.run_single_scenario(run_id, 1, clean, extended_cases, None, skip_apply=skip_apply)
        save_records(name, rows)
        score = meta["summary"]
        print(f"[control] {name}: {score['compliance_rate']} unknown={score['unknown_cases']}", flush=True)
        if score["compliance_rate"] != 1 or score["unknown_cases"]:
            raise RuntimeError(f"Control failed in {name}")
        return score

    controls = {"reference": control("reference")}

    print(f"[ext] Running 2-stage (parallel detect + serial counter diag) on {len(ext_map)} frozen extension scenarios...", flush=True)
    for sid, ext in ext_map.items():
        apply_ext(ext)

        # Stage 1: fast parallel detection
        t_p0 = time.perf_counter()
        raw_recs, meta = run_iso.run_single_scenario(
            run_id, 1,
            ScenarioSpec(
                ext.scenario_id, "EXT", False, ext.description,
                ext.origin_nft, ext.edge_nft, ext.nginx_conf, ext.service_binds
            ),
            extended_cases,
            prev_binds=ext.service_binds,
            skip_apply=True,
        )
        parallel_ms = round((time.perf_counter() - t_p0) * 1000.0, 2)

        recs_obj = [ProbeRecord(**r) for r in raw_recs]
        for r in recs_obj:
            evaluate_record(r)

        # Stage 2: serial per-case counter diagnosis
        serial_ms, per_case_hits = serial_diagnose_deviating_cases(cases_by_id, recs_obj)

        t_d0 = time.perf_counter()
        snap = ConfigSnapshot(
            nft_ruleset=meta["origin_nft"] + "\n" + meta["edge_nft"],
            nginx_conf=ext.nginx_conf,
            service_binds=dict(ext.service_binds),
            include_nat_forward=True,
        )
        diag = diagnose_scenario(sid, recs_obj, snapshot=snap, ablation_mode="full_evidence")
        diag_cpu_ms = round((time.perf_counter() - t_d0) * 1000.0, 2)

        save_records(sid, [r.to_dict() for r in recs_obj])
        # Keep the same observations when comparing the plans. Reuse the measured per-case counters.
        base_rows = [r for r in recs_obj if r.case_id in base_ids]
        base_diag = diagnose_scenario(sid, base_rows, snapshot=snap, ablation_mode="full_evidence")
        base_pred = set(base_diag.predicted_layers) if not base_diag.abstained else set()
        if not base_pred and base_diag.top1:
            base_pred = {base_diag.top1}
        true_set = set(ext.true_layers)
        # Original 0.70 * top_score global threshold baseline (kept for direct before/after comparison)
        top_score = diag.candidates[0]["score"] if diag.candidates else 0.0
        orig_pred_set = {c["layer"] for c in diag.candidates if c["score"] >= 0.70 * top_score} if not diag.abstained else set()
        if not orig_pred_set and diag.top1:
            orig_pred_set = {diag.top1}
        orig_prec, orig_rec, orig_f1, orig_exact = score_multilabel(orig_pred_set, true_set)

        # Upgraded per-cluster multi-fault attribution (zero ground-truth label usage)
        pred_set = set(diag.predicted_layers) if not diag.abstained else set()
        if not pred_set and diag.top1:
            pred_set = {diag.top1}

        prec, rec, f1, exact = score_multilabel(pred_set, true_set)
        top1_hit = (diag.top1 in true_set) if diag.top1 else False

        ext_results.append({
            "scenario_id": sid,
            "category": ext.category,
            "base_predicted_layers": sorted(base_pred),
            "base_exact_match": base_pred == true_set,
            "base_top1_hit": base_diag.top1 in true_set,
            "measurement": meta["summary"],
            "description": ext.description,
            "true_layers": list(ext.true_layers),
            "predicted_layers": sorted(pred_set),
            "orig_predicted_layers": sorted(orig_pred_set),
            "top1": diag.top1,
            "top1_hit": top1_hit,
            "exact_match": exact,
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
            "orig_exact_match": orig_exact,
            "orig_precision": round(orig_prec, 4),
            "orig_recall": round(orig_rec, 4),
            "orig_f1": round(orig_f1, 4),
            "abstained": diag.abstained,
            "parallel_detect_ms": parallel_ms,
            "serial_probe_ms": serial_ms,
            "diag_engine_ms": diag_cpu_ms,
            "serial_cases_probed": len(per_case_hits),
        })
        print(
            f"  {sid} ({ext.category:14s}): true={list(ext.true_layers)} "
            f"pred={sorted(pred_set)} (orig={sorted(orig_pred_set)}) "
            f"top1_hit={top1_hit} F1={f1:.3f} (orig_F1={orig_f1:.3f})",
            flush=True,
        )

        if sid == "E03":
            restore_proxy(ext, clean)
            controls["restored"] = control("restored", skip_apply=True)

    controls["final"] = control("final")

    def _summarize(rows: list[dict], *, use_orig: bool = False) -> dict:
        m = len(rows)
        if not m:
            return {}
        p_k = "orig_precision" if use_orig else "precision"
        r_k = "orig_recall" if use_orig else "recall"
        f_k = "orig_f1" if use_orig else "f1"
        e_k = "orig_exact_match" if use_orig else "exact_match"
        return {
            "total_scenarios": m,
            "top1_accuracy": round(sum(1 for x in rows if x["top1_hit"]) / m, 4),
            "exact_match_accuracy": round(sum(1 for x in rows if x[e_k]) / m, 4),
            "macro_precision": round(sum(x[p_k] for x in rows) / m, 4),
            "macro_recall": round(sum(x[r_k] for x in rows) / m, 4),
            "macro_f1": round(sum(x[f_k] for x in rows) / m, 4),
            "avg_parallel_detect_ms": round(sum(x["parallel_detect_ms"] for x in rows) / m, 2),
            "avg_serial_probe_ms": round(sum(x["serial_probe_ms"] for x in rows) / m, 2),
            "avg_diag_engine_ms": round(sum(x["diag_engine_ms"] for x in rows) / m, 2),
        }

    e01_e14 = [x for x in ext_results if x["scenario_id"] <= "E14"]
    e15_e18 = [x for x in ext_results if x["scenario_id"] > "E14"]

    summary_ext = _summarize(ext_results, use_orig=False)
    summary_e01_e14 = _summarize(e01_e14, use_orig=False)
    summary_e01_e14_orig = _summarize(e01_e14, use_orig=True)
    summary_e15_e18 = _summarize(e15_e18, use_orig=False)

    (PROC_DIR / "diag_auth_ext.json").write_text(
        json.dumps(
            {
                "run_id": run_id,
                "started_utc": started.isoformat(),
                "finished_utc": datetime.now(timezone.utc).isoformat(),
                "controls": controls,
                "cases_per_scenario": len(extended_cases),
                "summary": summary_ext,
                "summary_e01_e14": summary_e01_e14,
                "summary_e01_e14_orig_threshold": summary_e01_e14_orig,
                "summary_e15_e18_holdout": summary_e15_e18,
                "scenarios": ext_results,
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    print(f"[ext] E01-E18 Summary: Top-1={summary_ext['top1_accuracy']} Exact={summary_ext['exact_match_accuracy']} Macro-F1={summary_ext['macro_f1']}")
    print(f"[ext] E01-E14 Upgraded: Top-1={summary_e01_e14['top1_accuracy']} Exact={summary_e01_e14['exact_match_accuracy']} Macro-F1={summary_e01_e14['macro_f1']} (orig_threshold F1={summary_e01_e14_orig['macro_f1']})")
    print(f"[ext] E15-E18 Holdout:  Top-1={summary_e15_e18['top1_accuracy']} Exact={summary_e15_e18['exact_match_accuracy']} Macro-F1={summary_e15_e18['macro_f1']}")

    # ==================== Live Isolated Config Remediation & Re-verification ====================
    scenarios = build_scenarios()
    clean_spec = scenarios["C01"]
    remediation_targets = ["M01", "M17", "M29", "M37"]
    rem_records = []

    print("[remediate] Executing live isolated remediation & re-verification...", flush=True)
    for sid in remediation_targets:
        faulty = scenarios[sid]
        before, meta_before = run_iso.run_single_scenario(f"rem-before-{sid}", 1, faulty, extended_cases, None)
        save_records(f"before-{sid}", before)
        after, meta_after = run_iso.run_single_scenario(f"rem-after-{sid}", 1, clean_spec, extended_cases, faulty.service_binds)
        save_records(f"after-{sid}", after)
        rem_records.append({
            "scenario_id": sid,
            "description": faulty.description,
            "before": meta_before["summary"],
            "after": meta_after["summary"],
            "before_counter_hits": len(meta_before["counter_hits"]),
            "after_counter_hits": len(meta_after["counter_hits"]),
        })
        print(
            f"  {sid}: before comp={meta_before['summary']['compliance_rate']} leaks={meta_before['summary']['leak_count']} -> "
            f"after comp={meta_after['summary']['compliance_rate']} leaks={meta_after['summary']['leak_count']}",
            flush=True,
        )

    lab_ctl.apply_scenario(clean_spec, restart_services=True)
    (PROC_DIR / "remediation_auth.json").write_text(json.dumps(rem_records, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[remediate] Saved -> {PROC_DIR / 'remediation_auth.json'}")


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--compare-serial"]:
            from serial_comparison import run
            run()
        elif not sys.argv[1:]:
            main()
        else:
            raise SystemExit("Use --compare-serial or no arguments")
    finally:
        lab_ctl.apply_scenario(build_scenarios()["C01"], restart_services=True)
