"""PathGuard unified CLI: validate-intent, plan, measure, compare, select, diagnose, report."""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
from statistics import median
import sys
from typing import Any

import yaml

from .public_eval import read_public_archive
from .config_model import ConfigSnapshot
from .diff_engine import evaluate_record, is_deviation, summarize_records
from .diagnoser import diagnose_scenario
from .intent import load_intent, validate_targets_whitelist
from .models import ProbeRecord
from .planner import active_cases, build_test_plan
from .prober import make_probe_record, probe_endpoint
from .evaluation import FaultMeta, score_selection_on_eval, stratified_k_folds
from .selector import (
    compute_costs,
    select_by_name,
)

_PROBE_FIELDS = set(ProbeRecord.__dataclass_fields__.keys())


def _load_probe_records(
    path: str | Path,
    *,
    scenario: str | None = None,
    round_num: int | None = None,
) -> list[ProbeRecord]:
    recs: list[ProbeRecord] = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        raw = json.loads(line)
        if scenario and raw.get("scenario_id") != scenario:
            continue
        if round_num is not None and int(raw.get("round", 1)) != round_num:
            continue
        clean = {k: v for k, v in raw.items() if k in _PROBE_FIELDS}
        rec = ProbeRecord(**clean)
        evaluate_record(rec)
        recs.append(rec)
    return recs


def cmd_validate_intent(args: argparse.Namespace) -> int:
    spec = load_intent(args.intent)
    cases = build_test_plan(spec)
    print(f"[ok] Valid intent v{spec.version}: {len(spec.rules)} rules -> {len(cases)} candidate cases ({len(active_cases(cases))} active).")
    if args.targets:
        raw_t = yaml.safe_load(Path(args.targets).read_text(encoding="utf-8"))
        errs = validate_targets_whitelist(raw_t)
        if errs:
            for e in errs:
                print(f"[error] {e}", file=sys.stderr)
            return 1
        print("[ok] Target whitelist & safety guardrails passed.")
    return 0


def cmd_plan(args: argparse.Namespace) -> int:
    spec = load_intent(args.intent)
    cases = build_test_plan(spec)
    payload = [c.to_dict() for c in cases]
    if args.out:
        Path(args.out).write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"[ok] Wrote {len(payload)} planned cases -> {args.out}")
    else:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0


def cmd_compare(args: argparse.Namespace) -> int:
    recs = _load_probe_records(args.input, scenario=args.scenario, round_num=args.round)
    summary = summarize_records(recs)
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


def cmd_diagnose(args: argparse.Namespace) -> int:
    scenario_filter = args.scenario if args.scenario and args.scenario != "ad-hoc" else None
    recs = _load_probe_records(args.input, scenario=scenario_filter, round_num=args.round)
    if not recs and scenario_filter:
        recs = _load_probe_records(args.input, scenario=None, round_num=args.round)
    snap = ConfigSnapshot()
    if args.nft:
        snap.nft_ruleset = Path(args.nft).read_text(encoding="utf-8")
    if args.nginx:
        snap.nginx_conf = Path(args.nginx).read_text(encoding="utf-8")
    res = diagnose_scenario(args.scenario, recs, snapshot=snap, ablation_mode=args.mode)
    print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
    return 0


def cmd_select(args: argparse.Namespace) -> int:
    spec = load_intent(args.intent)
    cases = active_cases(build_test_plan(spec))
    labels = json.loads(Path(args.labels).read_text(encoding="utf-8"))

    by_sid_r: dict[tuple[str, int], list[ProbeRecord]] = {}
    for line in Path(args.records).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        raw = json.loads(line)
        r_idx = int(raw.get("round", 1))
        clean = {k: v for k, v in raw.items() if k in _PROBE_FIELDS}
        rec = ProbeRecord(**clean)
        evaluate_record(rec)
        by_sid_r.setdefault((rec.scenario_id, r_idx), []).append(rec)

    mutation_ids = sorted(sid for sid, meta in labels.items() if not meta.get("is_control"))
    coverage: dict[str, set[str]] = {c.case_id: set() for c in cases}
    for mid in mutation_ids:
        recs_r1 = by_sid_r.get((mid, 1), [])
        for r in recs_r1:
            if is_deviation(r) and r.case_id in coverage:
                coverage[r.case_id].add(mid)

    detectable = set().union(*coverage.values()) if coverage else set()
    faults = {
        mid: FaultMeta(mid, labels[mid]["fault_class"], labels[mid]["severity"], float(labels[mid]["weight"]), detectable=(mid in detectable))
        for mid in mutation_ids
    }
    folds = stratified_k_folds(faults, k=4)
    fold_idx = max(0, min(len(folds) - 1, int(args.fold)))
    dev_ids, eval_ids = folds[fold_idx]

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
    costs = compute_costs(cases, latencies_ms=dev_lat, cost_mode=args.cost_mode)
    total_cost = sum(costs.values())
    budget = math.floor(total_cost * args.budget + 1e-9) if args.cost_mode == "unit" else total_cost * args.budget
    budget = max(min(costs.values()), float(budget))

    dev_cov = {cid: (coverage[cid] & dev_ids) for cid in costs}
    eval_cov = {cid: (coverage[cid] & eval_ids) for cid in costs}
    dev_weights = {m: faults[m].weight for m in dev_ids if m in faults}
    eval_meta = {m: faults[m] for m in eval_ids if m in faults}

    selected = select_by_name(args.algo, cases, dev_cov, dev_weights, costs, budget)
    eval_metrics = score_selection_on_eval(selected, eval_meta, eval_cov, costs, eval_lat)
    detected_eval = sorted(set().union(*(eval_cov[c] for c in selected)) if selected else set())
    missed_eval = sorted(m for m in eval_ids if faults[m].detectable and m not in set(detected_eval))

    out = {
        "algo": args.algo,
        "cost_mode": args.cost_mode,
        "budget_fraction": args.budget,
        "fold": fold_idx,
        "budget_limit": round(budget, 3),
        "total_possible_cost": round(total_cost, 3),
        "selected_count": len(selected),
        "selected_cases": selected,
        "eval_metrics": eval_metrics,
        "detected_eval_faults": detected_eval,
        "missed_eval_faults": missed_eval,
    }
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    from .web_api import redact_text

    res_dir = Path(args.results_dir)
    proc_dir = res_dir / "processed"
    pub_dir = res_dir / "raw" / "public_main"

    def _read_json(p: Path) -> Any:
        return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None

    metrics = _read_json(proc_dir / "metrics.json") or {}
    diag_ext = _read_json(proc_dir / "diag_ext.json") or {}
    extended = _read_json(proc_dir / "diag_auth_ext.json") or {}
    remediation = _read_json(proc_dir / "remediation.json") or []
    perf = _read_json(proc_dir / "perf_repro.json") or {}
    public = read_public_archive(pub_dir)

    man = metrics.get("manifest", {})
    rq1 = metrics.get("rq1_multi_ingress", {})
    rq3 = metrics.get("rq3_diagnosis", {}).get("ablation_summary", {})
    ext_sum = diag_ext.get("summary", {})
    ext_14 = diag_ext.get("summary_e01_e14", {})
    ext_ho = diag_ext.get("summary_e15_e18_holdout", {})

    lines = [
        "# PathGuard 安全验证审计汇总报告",
        "",
        "## 1. 隔离实验总览",
        f"- 运行批次：`{man.get('run_id', 'N/A')}`，总探测数：`{man.get('total_probes', 0)}`，耗时：`{man.get('elapsed_sec', 0)} s`",
        f"- 控制组误报率：`{man.get('control_false_positives', 0)}/{man.get('control_instances', 0)}`（`{man.get('control_fpr', 0.0) * 100:.2f}%`）",
        f"- 变异体可检出数：`{man.get('detectable_mutations', 0)}/{man.get('mutation_instances', 0)}`，三轮一致数：`{man.get('round_consistent_mutations', 0)}`",
        "",
        "## 2. 多入口覆盖与跨层诊断指标",
        f"- RQ1 风险加权检出率：单入口 IPv4 `{rq1.get('ipv4_single_ingress_9', {}).get('weighted_recall', 0) * 100:.2f}%` → 单入口双栈 `{rq1.get('dualstack_single_ingress_18', {}).get('weighted_recall', 0) * 100:.2f}%` → 多入口双栈 `{rq1.get('dualstack_multi_ingress_36', {}).get('weighted_recall', 0) * 100:.2f}%`",
        f"- RQ3 主变异三向消融 Top-1：`client_only {rq3.get('client_only', {}).get('top1_all', 0) * 100:.1f}%` → `client_plus_config {rq3.get('client_plus_config', {}).get('top1_all', 0) * 100:.1f}%` → `full_evidence {rq3.get('full_evidence', {}).get('top1_all', 0) * 100:.1f}%`",
    ]
    if ext_sum:
        lines.append(
            f"- 原36项扩展诊断集（共 {ext_sum.get('total_scenarios', 0)} 场景）：Top-1 `{ext_sum.get('top1_accuracy', 0) * 100:.2f}%`，Exact-Match `{ext_sum.get('exact_match_accuracy', 0) * 100:.2f}%`，Macro-F1 `{ext_sum.get('macro_f1', 0) * 100:.2f}%`"
        )
    if ext_14:
        lines.append(
            f"  - E01–E14 升级后：Top-1 `{ext_14.get('top1_accuracy', 0) * 100:.2f}%`，Exact-Match `{ext_14.get('exact_match_accuracy', 0) * 100:.2f}%`，Macro-F1 `{ext_14.get('macro_f1', 0) * 100:.2f}%`"
        )
    if ext_ho:
        lines.append(
            f"  - E15–E18 独立留出集：Top-1 `{ext_ho.get('top1_accuracy', 0) * 100:.2f}%`，Exact-Match `{ext_ho.get('exact_match_accuracy', 0) * 100:.2f}%`，Macro-F1 `{ext_ho.get('macro_f1', 0) * 100:.2f}%`"
        )

    if extended.get("scenarios"):
        group = extended["scenarios"]
        total = len(group)
        prior = sum(s["base_exact_match"] for s in group)
        matched = sum(s["exact_match"] for s in group)
        lines.append(f"- 五节点复测按场景计算完全匹配数。相同记录取原36项为 {prior}/{total}，"
                     f"含认证对照的{extended['cases_per_scenario']}项为 {matched}/{total}。")
    if remediation:
        lines.extend(["", "## 3. 隔离配置修复复验"])
        for item in remediation:
            b = item.get("before", {})
            a = item.get("after", {})
            lines.append(
                f"- `{item.get('scenario_id')}`：修复前符合率 `{b.get('compliance_rate', 0) * 100:.1f}%`（越权 `{b.get('leak_count', 0)}`）→ 修复后符合率 `{a.get('compliance_rate', 0) * 100:.1f}%`（越权 `{a.get('leak_count', 0)}`）"
            )

    if public.get("ready"):
        lines.extend([
            "",
            "## 4. 公网受控验证（已脱敏）",
            f"- 总探测数：`{public.get('total_probes', 0)}`，源站请求级日志匹配：`{public.get('origin_log_total', 0)}`",
        ])
        for exp in public.get("experiments", []):
            lines.append(
                f"- `{exp['exp_id']}` ({exp['ip_family']}): `{exp['target_desc']}` | 期望 `{exp['expected']}` → 实测 `{exp['observed_summary']}` | 中位延迟 `{exp['median_ms']}` ms"
            )

    if perf:
        active_ctrs = perf.get("container_stats_active") or perf.get("container_stats_idle") or []
        lines.extend([
            "",
            "## 5. 工程性能与复现一致性",
            f"- 隔离容器数：`{len(active_ctrs)}`，环境冷启动：`{perf.get('lab_up_sec', 'N/A')} s`，三实例复现耗时：`{perf.get('repro_3_scenarios_sec', 'N/A')} s`，复现一致性：`{perf.get('all_repro_consistent', 'N/A')}`",
        ])

    report_md = redact_text("\n".join(lines) + "\n")
    if args.out:
        Path(args.out).write_text(report_md, encoding="utf-8")
        print(f"[ok] Wrote redacted Markdown audit report -> {args.out}")
    else:
        print(report_md)
    return 0


def _target_allowed(targets, case, host: str, port: int) -> bool:
    """Match an explicit host and service port in the selected target group."""
    if not host or any(c in host for c in "*/?#") or not 1 <= port <= 65535:
        return False
    mode = targets.get("mode")
    if mode == "isolated" or (mode is None and "isolated_topology" in targets):
        topology = targets.get("isolated_topology")
        endpoints = topology.get("endpoints") if isinstance(topology, dict) else None
        group = endpoints.get(case.ingress) if isinstance(endpoints, dict) else None
        if not isinstance(group, dict) or group.get(case.ip_family) != host:
            return False
        ports = group.get("ports")
        return isinstance(ports, dict) and ports.get(case.service_id) == port
    if mode not in (None, "public"):
        return False
    field = "host_v4" if case.ip_family == "ipv4" else "host_v6"
    for group in targets.get("public_targets", {}).values():
        if host not in (group.get(field), group.get("hostname")):
            continue
        ports = group.get("ports")
        if isinstance(ports, dict) and ports.get(case.service_id) == port:
            return True
        if ports is None and group.get("port") == port and group.get("scheme", case.protocol) == case.protocol:
            return True
    return False


def cmd_measure(args: argparse.Namespace) -> int:
    spec = load_intent(args.intent)
    cases = active_cases(build_test_plan(spec))
    case = next((c for c in cases if c.case_id == args.case_id), None)
    if case is None:
        print(f"[error] Unknown case_id: {args.case_id}", file=sys.stderr)
        return 1
    if args.targets is not None:
        try:
            config = yaml.safe_load(Path(args.targets).read_text(encoding="utf-8"))
        except (OSError, UnicodeError, yaml.YAMLError):
            print("[error] Cannot read target whitelist.", file=sys.stderr)
            return 1
        if validate_targets_whitelist(config) or not _target_allowed(config, case, args.host, args.port):
            print("[error] Target not authorized or safety limits invalid.", file=sys.stderr)
            return 1
    raw = probe_endpoint(
        host=args.host,
        port=args.port,
        ip_family=case.ip_family,
        protocol=case.protocol,
        timeout=args.timeout,
    )
    rec = make_probe_record(
        run_id=args.run_id,
        scenario_id=args.scenario,
        source_id=case.role,
        case=case,
        predicted="UNKNOWN",
        raw=raw,
        health_ok=True,
        confirmed_drop=False,
    )
    evaluate_record(rec)
    print(json.dumps(rec.to_dict(), indent=2, ensure_ascii=False))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pathguard", description="PathGuard multi-ingress verification CLI")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_val = sub.add_parser("validate-intent")
    p_val.add_argument("--intent", default="config/intent.yaml")
    p_val.add_argument("--targets", default=None)
    p_val.set_defaults(func=cmd_validate_intent)

    p_plan = sub.add_parser("plan")
    p_plan.add_argument("--intent", default="config/intent.yaml")
    p_plan.add_argument("--out", default=None)
    p_plan.set_defaults(func=cmd_plan)

    p_m = sub.add_parser("measure")
    p_m.add_argument("--intent", default="config/intent.yaml")
    p_m.add_argument("--case-id", required=True)
    p_m.add_argument("--targets", help="Require an authorized host and service port from the YAML file")
    p_m.add_argument("--host", required=True)
    p_m.add_argument("--port", type=int, required=True)
    p_m.add_argument("--timeout", type=float, default=1.0)
    p_m.add_argument("--run-id", default="cli-probe")
    p_m.add_argument("--scenario", default="ad-hoc")
    p_m.set_defaults(func=cmd_measure)

    p_cmp = sub.add_parser("compare")
    p_cmp.add_argument("--input", required=True)
    p_cmp.add_argument("--scenario", default=None)
    p_cmp.add_argument("--round", type=int, default=None)
    p_cmp.set_defaults(func=cmd_compare)

    p_sel = sub.add_parser("select")
    p_sel.add_argument("--intent", default="config/intent.yaml")
    p_sel.add_argument("--records", default="results/raw/isolated_main/records.jsonl")
    p_sel.add_argument("--labels", default="results/raw/isolated_main/eval_labels.json")
    p_sel.add_argument("--budget", type=float, default=0.6)
    p_sel.add_argument("--cost-mode", default="unit", choices=["unit", "raw_ms", "log_ms"])
    p_sel.add_argument("--algo", default="WG-2Phase", choices=["WG-2Phase", "Orig-WG", "Orig-WG+RiskFill", "Fixed", "Greedy"])
    p_sel.add_argument("--fold", type=int, default=0)
    p_sel.set_defaults(func=cmd_select)

    p_diag = sub.add_parser("diagnose")
    p_diag.add_argument("--input", required=True)
    p_diag.add_argument("--scenario", default="ad-hoc")
    p_diag.add_argument("--round", type=int, default=None)
    p_diag.add_argument("--nft", default=None)
    p_diag.add_argument("--nginx", default=None)
    p_diag.add_argument("--mode", default="full_evidence", choices=["client_only", "client_plus_config", "full_evidence"])
    p_diag.set_defaults(func=cmd_diagnose)

    p_rep = sub.add_parser("report")
    p_rep.add_argument("--results-dir", default="results")
    p_rep.add_argument("--out", default=None)
    p_rep.set_defaults(func=cmd_report)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
