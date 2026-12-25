#!/usr/bin/env python3
"""Pure offline verification of:
  1. ABBA 4-run container monitoring control (3,072 raw records + manifests + TSV sampling)
  2. 2026-12-25 second mirrored order ablation (6,528 raw records + 203 continuous peak snapshots + M17 audit)
  3. 2026-12-16 + 2026-12-25 combined public field records (130 regular + 12 P6 A/B)

Reads frozen archives only — never invokes Docker, SSH, or network requests.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime
import json
from pathlib import Path
from statistics import mean
import sys
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "experiments")]

from eval_order_peak import summarize_docker_stats  # noqa: E402
from pathguard.diff_engine import evaluate_record  # noqa: E402
from pathguard.models import ProbeRecord  # noqa: E402
from pathguard.public_eval import ENDPOINTS, classify_public_obs  # noqa: E402

FIELDS = (
    "expected",
    "predicted",
    "observed",
    "tcp_status",
    "http_status",
    "response_service_id",
    "server_log_hit",
    "diff_status",
)
FAULT_STATUSES = frozenset({"INTENT_LEAK", "RUNTIME_BYPASS", "WRONG_SERVICE", "INTENT_FALSE_DENY"})
ABBA_SEQUENCE = ("ON_1", "OFF_1", "OFF_2", "ON_2")

RAW_DIR = ROOT / "results" / "raw"
PROC_DIR = ROOT / "results" / "processed"
PROBE_FIELDS = set(ProbeRecord.__dataclass_fields__.keys())


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _load_reference_r1(iso_records_path: Path) -> tuple[dict[tuple[str, str], dict[str, Any]], set[str], set[str]]:
    ref: dict[tuple[str, str], dict[str, Any]] = {}
    scenarios: set[str] = set()
    cases: set[str] = set()
    for r in _read_jsonl(iso_records_path):
        if int(r.get("round", 1)) != 1:
            continue
        key = (r["scenario_id"], r["case_id"])
        ref[key] = r
        scenarios.add(r["scenario_id"])
        cases.add(r["case_id"])
    return ref, scenarios, cases


def _audit_iso_run(
    run_dir: Path,
    *,
    ref_r1: dict[tuple[str, str], dict[str, Any]],
    expected_scenarios: set[str],
    expected_cases: set[str],
) -> dict[str, Any]:
    """Audit one run_iso.py output directory at the individual record level."""
    manifest = _read_json(run_dir / "manifest.json")
    recs = _read_jsonl(run_dir / "records.jsonl")
    expected_count = len(expected_scenarios) * len(expected_cases)
    if len(recs) != expected_count:
        raise AssertionError(f"{run_dir}: expected {expected_count} records, got {len(recs)}")

    seen_pairs: set[tuple[str, str]] = set()
    seen_rids: set[str] = set()
    seen_scenarios: set[str] = set()
    seen_cases: set[str] = set()
    field_diffs = {f: 0 for f in FIELDS}
    faults_hit: set[str] = set()
    unknown_rows: list[dict[str, Any]] = []
    diff_rows: list[dict[str, Any]] = []

    for r in recs:
        pair = (r["scenario_id"], r["case_id"])
        if pair in seen_pairs:
            raise AssertionError(f"{run_dir}: duplicate (scenario_id, case_id) {pair}")
        seen_pairs.add(pair)
        rid = r["request_id"]
        if rid in seen_rids:
            raise AssertionError(f"{run_dir}: duplicate request_id {rid}")
        seen_rids.add(rid)
        seen_scenarios.add(r["scenario_id"])
        seen_cases.add(r["case_id"])

        # Recompute E/P/O diff_status from raw record fields
        clean = {k: v for k, v in r.items() if k in PROBE_FIELDS}
        rec_obj = ProbeRecord(**clean)
        recomp_status = evaluate_record(rec_obj)
        if recomp_status != r["diff_status"]:
            raise AssertionError(
                f"{run_dir} {pair}: recomputed diff_status={recomp_status} != stored {r['diff_status']}"
            )
        if r["diff_status"] in FAULT_STATUSES:
            faults_hit.add(r["scenario_id"])
        if r["observed"] == "UNKNOWN":
            unknown_rows.append(r)

        ref_row = ref_r1[pair]
        row_diff_fields = [f for f in FIELDS if r[f] != ref_row[f]]
        if row_diff_fields:
            for f in row_diff_fields:
                field_diffs[f] += 1
            diff_rows.append({
                "scenario_id": r["scenario_id"],
                "case_id": r["case_id"],
                "diff_fields": row_diff_fields,
                "observed": r["observed"],
                "tcp_status": r["tcp_status"],
                "duration_ms": r["duration_ms"],
                "server_log_hit": bool(r["server_log_hit"]),
            })

    if seen_scenarios != expected_scenarios:
        raise AssertionError(f"{run_dir}: scenario set mismatch")
    if seen_cases != expected_cases:
        raise AssertionError(f"{run_dir}: case set mismatch")

    all_mutations = sorted(s for s in expected_scenarios if s.startswith("M"))
    detected_mutations = sorted(s for s in faults_hit if s.startswith("M"))
    undetected_mutations = sorted(set(all_mutations) - set(detected_mutations))
    control_fps = sorted(s for s in faults_hit if s.startswith("C"))

    return {
        "records": len(recs),
        "elapsed_sec": manifest["elapsed_sec"],
        "apply_and_health_sec": manifest["apply_And_health_sec"],
        "probe_wall_sec": manifest["probe_wall_sec"],
        "detected_faults": len(detected_mutations),
        "undetected_faults": undetected_mutations,
        "control_false_positives": len(control_fps),
        "unknown_count": len(unknown_rows),
        "unknown_with_origin_log_hit": sum(bool(r["server_log_hit"]) for r in unknown_rows),
        "unknown_by_scenario": dict(sorted(Counter(r["scenario_id"] for r in unknown_rows).items())),
        "unknown_rows": unknown_rows,
        "diff_row_count": len(diff_rows),
        "field_diffs": field_diffs,
        "total_field_diffs": sum(field_diffs.values()),
    }


def _summarize_abba_tsv(tsv_path: Path) -> dict[str, Any]:
    ts_map: dict[str, set[str]] = defaultdict(set)
    for ln in tsv_path.read_text(encoding="utf-8").splitlines():
        parts = ln.split("\t")
        if len(parts) >= 2:
            ts_map[parts[0]].add(parts[1])
    stamps = sorted(datetime.fromisoformat(t.replace("Z", "+00:00")) for t, s in ts_map.items() if len(s) == 6)
    gaps = [(b - a).total_seconds() for a, b in zip(stamps, stamps[1:])]
    return {
        "complete_snapshots": len(stamps),
        "mean_gap_sec": round(mean(gaps), 3) if gaps else 0.0,
        "gap_histogram_sec": {str(k): v for k, v in sorted(Counter(gaps).items())},
    }


def verify_abba_archive(
    abba_dir: Path = RAW_DIR / "monitor_abba_20261225T034716Z",
    proc_path: Path = PROC_DIR / "monitor_abba_20261225.json",
    iso_records_path: Path = RAW_DIR / "isolated_main" / "records.jsonl",
    reg16_path: Path = ROOT / "config" / "regression16.json",
) -> dict[str, Any]:
    """Independently verify all 4 ABBA runs (3,072 records), TSV intervals, and unrounded overhead."""
    raw_summary = _read_json(abba_dir / "summary.json")
    proc_summary = _read_json(proc_path)
    if raw_summary != proc_summary:
        raise AssertionError("ABBA raw summary.json and processed monitor_abba_20261225.json differ")

    seq = tuple(proc_summary.get("sequence", []))
    if seq != ABBA_SEQUENCE:
        raise AssertionError(f"ABBA sequence mismatch: expected {ABBA_SEQUENCE}, got {seq}")
    if tuple(r["slot"] for r in proc_summary.get("runs", [])) != ABBA_SEQUENCE:
        raise AssertionError("ABBA runs list order does not match ON_1, OFF_1, OFF_2, ON_2")

    ref_r1, expected_scenarios, _all36 = _load_reference_r1(iso_records_path)
    subset16 = set(_read_json(reg16_path))

    recomp_runs: list[dict[str, Any]] = []
    total_records = 0
    for slot, stored_run in zip(ABBA_SEQUENCE, proc_summary["runs"]):
        mon_on = slot.startswith("ON")
        if bool(stored_run["monitor_enabled"]) != mon_on:
            raise AssertionError(f"ABBA slot {slot} monitor_enabled flag mismatch")
        audit = _audit_iso_run(
            abba_dir / slot,
            ref_r1=ref_r1,
            expected_scenarios=expected_scenarios,
            expected_cases=subset16,
        )
        total_records += audit["records"]
        sampling = _summarize_abba_tsv(abba_dir / f"{slot}_docker_stats.tsv") if mon_on else None

        recomp_entry = {
            "slot": slot,
            "monitor_enabled": mon_on,
            "elapsed_sec": audit["elapsed_sec"],
            "apply_and_health_sec": round(audit["apply_and_health_sec"], 3),
            "probe_wall_sec": round(audit["probe_wall_sec"], 3),
            "detected_faults": audit["detected_faults"],
            "control_false_positives": audit["control_false_positives"],
            "unknown_count": audit["unknown_count"],
            "unknown_with_origin_log_hit": audit["unknown_with_origin_log_hit"],
            "field_diffs": audit["field_diffs"],
            "total_field_diffs": audit["total_field_diffs"],
            "sampling": sampling,
        }
        if recomp_entry != stored_run:
            raise AssertionError(f"ABBA slot {slot} mismatch:\n  recomp={recomp_entry}\n  stored={stored_run}")
        recomp_runs.append(recomp_entry)

    # Compute unrounded means BEFORE subtracting (exact matching of run_monitor_abba.py)
    on_el = mean(r["elapsed_sec"] for r in recomp_runs if r["monitor_enabled"])
    off_el = mean(r["elapsed_sec"] for r in recomp_runs if not r["monitor_enabled"])
    on_pw = mean(r["probe_wall_sec"] for r in recomp_runs if r["monitor_enabled"])
    off_pw = mean(r["probe_wall_sec"] for r in recomp_runs if not r["monitor_enabled"])

    recomp_cmp = {
        "monitor_on_mean_elapsed_sec": round(on_el, 2),
        "monitor_off_mean_elapsed_sec": round(off_el, 2),
        "elapsed_overhead_sec": round(on_el - off_el, 2),
        "monitor_on_mean_probe_wall_sec": round(on_pw, 2),
        "monitor_off_mean_probe_wall_sec": round(off_pw, 2),
        "probe_wall_overhead_sec": round(on_pw - off_pw, 2),
        "monitor_on_total_unknowns": sum(r["unknown_count"] for r in recomp_runs if r["monitor_enabled"]),
        "monitor_off_total_unknowns": sum(r["unknown_count"] for r in recomp_runs if not r["monitor_enabled"]),
        "monitor_on_all_40_0": all(
            r["detected_faults"] == 40 and r["control_false_positives"] == 0
            for r in recomp_runs if r["monitor_enabled"]
        ),
        "monitor_off_all_40_0": all(
            r["detected_faults"] == 40 and r["control_false_positives"] == 0
            for r in recomp_runs if not r["monitor_enabled"]
        ),
    }
    if recomp_cmp != proc_summary["comparison"]:
        raise AssertionError(f"ABBA comparison mismatch:\n  recomp={recomp_cmp}\n  stored={proc_summary['comparison']}")

    return {
        "total_records": total_records,
        "sequence": list(ABBA_SEQUENCE),
        "comparison": recomp_cmp,
    }


def verify_order_peak_archive(
    order_dir: Path = RAW_DIR / "order-20261225T020507243227Z",
    proc_path: Path = PROC_DIR / "order_peak_20261225.json",
    iso_records_path: Path = RAW_DIR / "isolated_main" / "records.jsonl",
    reg16_path: Path = ROOT / "config" / "regression16.json",
) -> dict[str, Any]:
    """Independently verify all 6 runs (6,528 raw records), M17 audit, and 203 continuous peak snapshots."""
    ref_r1, expected_scenarios, cases36 = _load_reference_r1(iso_records_path)
    cases16 = set(_read_json(reg16_path))
    raw_order = _read_json(order_dir / "order_ablation.json")
    proc_peak = _read_json(proc_path)

    total_records = 0
    per_run: dict[str, dict[str, Any]] = {}
    for direction in ("reverse", "forward"):
        for plan in ("balanced", "short", "main"):
            exp_cases = cases36 if plan == "main" else cases16
            audit = _audit_iso_run(
                order_dir / direction / plan,
                ref_r1=ref_r1,
                expected_scenarios=expected_scenarios,
                expected_cases=exp_cases,
            )
            total_records += audit["records"]
            key = f"{direction}_{plan}"
            per_run[key] = audit

            stored_raw = raw_order[direction][plan]
            if audit["detected_faults"] != stored_raw["detected"]:
                raise AssertionError(f"{key} detected mismatch: {audit['detected_faults']} != {stored_raw['detected']}")
            if audit["control_false_positives"] != stored_raw["controls"]:
                raise AssertionError(f"{key} controls mismatch")
            if audit["field_diffs"] != stored_raw["changes"]:
                raise AssertionError(f"{key} field_diffs mismatch: {audit['field_diffs']} != {stored_raw['changes']}")
            if abs(audit["elapsed_sec"] - stored_raw["elapsed_sec"]) > 1e-6:
                raise AssertionError(f"{key} elapsed_sec mismatch")
            if abs(audit["probe_wall_sec"] - stored_raw["probe_wall_sec"]) > 1e-6:
                raise AssertionError(f"{key} probe_wall_sec mismatch")

            stored_proc_run = proc_peak["second_pair_detected_by_run"][key]
            if (
                stored_proc_run["detected"] != audit["detected_faults"]
                or stored_proc_run["controls"] != audit["control_false_positives"]
                or stored_proc_run["diff_fields"] != audit["total_field_diffs"]
            ):
                raise AssertionError(f"{key} processed summary mismatch")

    # Explicitly verify forward_main 39/40 audit and zero-diff on the other 5 runs
    fm = per_run["forward_main"]
    if fm["detected_faults"] != 39 or fm["undetected_faults"] != ["M17"]:
        raise AssertionError(f"forward_main expected 39/40 missing M17, got {fm['detected_faults']} missing {fm['undetected_faults']}")
    if fm["control_false_positives"] != 0:
        raise AssertionError("forward_main had unexpected control false positives")
    if fm["unknown_count"] != 16 or fm["unknown_by_scenario"] != {"M17": 13, "M32": 3}:
        raise AssertionError(f"forward_main UNKNOWN breakdown mismatch: {fm['unknown_by_scenario']}")
    if fm["unknown_with_origin_log_hit"] != 16:
        raise AssertionError("Expected all 16 forward_main UNKNOWN timeouts to hit origin logs")
    if fm["diff_row_count"] != 16 or fm["total_field_diffs"] != 80:
        raise AssertionError(f"forward_main diff count mismatch: rows={fm['diff_row_count']}, fields={fm['total_field_diffs']}")

    for key, audit in per_run.items():
        if key == "forward_main":
            continue
        if audit["detected_faults"] != 40 or audit["control_false_positives"] != 0 or audit["unknown_count"] != 0 or audit["total_field_diffs"] != 0:
            raise AssertionError(f"{key} expected clean 40/40 0-FP 0-UNK 0-diff, got {audit}")

    # Cross-check forward_main_diff_audit.json if present
    audit_json_path = order_dir / "forward_main_diff_audit.json"
    if audit_json_path.is_file():
        saved_fm = _read_json(audit_json_path)
        assert saved_fm["detected_faults"] == 39 and saved_fm["undetected_faults"] == ["M17"]
        assert saved_fm["total_diff_rows"] == 16 and saved_fm["total_diff_fields"] == 80
        assert saved_fm == proc_peak["forward_main_39_40_audit"]

    # Recompute continuous docker stats peak from docker_stats_2s.tsv
    recomp_stats = summarize_docker_stats(order_dir / "docker_stats_2s.tsv")
    stored_stats = proc_peak["continuous_docker_stats"]
    if recomp_stats != stored_stats:
        raise AssertionError("Recomputed continuous_docker_stats differs from order_peak_20261225.json")
    if recomp_stats["complete_6container_snapshots"] != 203 or recomp_stats["observed_elapsed_sec"] != 819.0:
        raise AssertionError("Unexpected continuous monitoring snapshot count or span")
    if recomp_stats["gap_histogram_sec"] != {"4.0": 191, "5.0": 11}:
        raise AssertionError(f"Unexpected sampling gap histogram: {recomp_stats['gap_histogram_sec']}")

    return {
        "total_records": total_records,
        "forward_main_detected": fm["detected_faults"],
        "forward_main_undetected": fm["undetected_faults"],
        "forward_main_unknowns": fm["unknown_count"],
        "forward_main_unknown_by_scenario": fm["unknown_by_scenario"],
        "forward_main_diff_fields": fm["total_field_diffs"],
        "other_5_runs_all_40_0_zero_diff": True,
        "complete_6container_snapshots": recomp_stats["complete_6container_snapshots"],
        "observed_elapsed_sec": recomp_stats["observed_elapsed_sec"],
        "observed_mean_gap_sec": recomp_stats["observed_mean_gap_sec"],
        "gap_histogram_sec": recomp_stats["gap_histogram_sec"],
    }


def verify_public_archives(
    pub_main_dir: Path = RAW_DIR / "public_main",
    pub_neg_dir: Path = RAW_DIR / "public_ipv6_neg_20261225",
    proc_neg_path: Path = PROC_DIR / "public_ipv6_neg.json",
) -> dict[str, Any]:
    """Independently verify combined 130 regular public probes + 12 P6 A/B probes without treating UNKNOWN as conformant."""
    pub = _read_jsonl(pub_main_dir / "records.jsonl")
    neg = _read_jsonl(pub_neg_dir / "records.jsonl")
    kinds = dict(ENDPOINTS, P3d="cf_v6_adm", P5d="win_to_ts_v6_unauth")
    all_rows = pub + neg

    conformant = 0
    non_conformant = 0
    unknown = 0
    for r in all_rows:
        obs = classify_public_obs(
            r,
            expected=r["expected"],
            kind=kinds[r["exp_id"]],
            health_ok=r.get("health_ok"),
        )
        if obs == "UNKNOWN":
            unknown += 1
        elif obs == ("ALLOW" if r["expected"] == "ALLOW" else "DENY_EVIDENCED"):
            conformant += 1
        else:
            non_conformant += 1

    known = conformant + non_conformant
    if known + unknown != len(all_rows):
        raise AssertionError("Public probe classification partition invalid")
    if len(pub) != 110 or len(neg) != 20 or len(all_rows) != 130:
        raise AssertionError(f"Expected 110+20=130 regular public probes, got {len(pub)}+{len(neg)}")
    if conformant != 97 or non_conformant != 0 or unknown != 33:
        raise AssertionError(f"Unexpected public tally: conf={conformant}, non_conf={non_conformant}, unk={unknown}")

    p6 = _read_json(pub_main_dir / "summary.json")["p6_config_ab"]
    if len(p6) != 12:
        raise AssertionError(f"Expected 12 P6 A/B probes, got {len(p6)}")

    proc_neg = _read_json(proc_neg_path)
    neg_known = sum(e["known_samples"] for e in proc_neg["experiments"])
    neg_unk = sum(e["unknown_samples"] for e in proc_neg["experiments"])
    if neg_known != 17 or neg_unk != 3:
        raise AssertionError(f"public_ipv6_neg.json tally mismatch: known={neg_known}, unk={neg_unk}")

    return {
        "main_regular_probes": len(pub),
        "ipv6_neg_probes": len(neg),
        "combined_regular_probes": len(all_rows),
        "known_samples": known,
        "conformant_samples": conformant,
        "non_conformant_samples": non_conformant,
        "unknown_samples": unknown,
        "p6_ab_probes": len(p6),
    }


def main() -> None:
    abba = verify_abba_archive()
    print(
        f"[verify-monitor] ABBA PASS: {abba['total_records']} records ({', '.join(abba['sequence'])}), "
        f"on={abba['comparison']['monitor_on_mean_elapsed_sec']}s vs off={abba['comparison']['monitor_off_mean_elapsed_sec']}s "
        f"(elapsed +{abba['comparison']['elapsed_overhead_sec']}s, probe +{abba['comparison']['probe_wall_overhead_sec']}s)"
    )
    peak = verify_order_peak_archive()
    print(
        f"[verify-monitor] ORDER-PEAK PASS: {peak['total_records']} records, "
        f"forward_main={peak['forward_main_detected']}/40 (missing {peak['forward_main_undetected']}, "
        f"{peak['forward_main_unknowns']} UNKNOWN {peak['forward_main_unknown_by_scenario']}, "
        f"{peak['forward_main_diff_fields']} field diffs), "
        f"{peak['complete_6container_snapshots']} snapshots over {peak['observed_elapsed_sec']}s "
        f"(mean gap {peak['observed_mean_gap_sec']}s)"
    )
    pub = verify_public_archives()
    print(
        f"[verify-monitor] PUBLIC PASS: {pub['combined_regular_probes']} regular "
        f"(conformant={pub['conformant_samples']}/{pub['known_samples']}, "
        f"non_conformant={pub['non_conformant_samples']}, unknown={pub['unknown_samples']}) "
        f"+ {pub['p6_ab_probes']} P6 A/B"
    )


if __name__ == "__main__":
    main()
