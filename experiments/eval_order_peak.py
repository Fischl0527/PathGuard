#!/usr/bin/env python3
"""Summarize the 2026-12-25 second mirrored order ablation and 2-second continuous container stats.

Reads:
  - results/processed/order_ablation.json (2026-12-20 first mirrored pair, read-only)
  - results/raw/<new_order_dir>/order_ablation.json (2026-12-25 second mirrored pair)
  - results/raw/<new_order_dir>/docker_stats_2s.tsv (2-second continuous docker stats samples)

Writes:
  - results/processed/order_peak_20261225.json
"""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime
import json
from pathlib import Path
import re
from statistics import mean, median
import sys

ROOT = Path(__file__).resolve().parent.parent
RAW_DIR = ROOT / "results" / "raw"
PROC_DIR = ROOT / "results" / "processed"
FIRST_ORDER_JSON = PROC_DIR / "order_ablation.json"
OUT_JSON = PROC_DIR / "order_peak_20261225.json"

_MEM_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([KMGT]?i?B)\s*/", re.IGNORECASE)
_UNITS_MIB = {
    "b": 1.0 / (1024.0 * 1024.0),
    "kb": 1000.0 / (1024.0 * 1024.0),
    "kib": 1.0 / 1024.0,
    "mb": 1000.0 * 1000.0 / (1024.0 * 1024.0),
    "mib": 1.0,
    "gb": 1000.0 * 1000.0 * 1000.0 / (1024.0 * 1024.0),
    "gib": 1024.0,
}


def parse_mib(mem_usage: str) -> float:
    m = _MEM_RE.match(mem_usage)
    if not m:
        raise ValueError(f"Unparseable MemUsage: {mem_usage!r}")
    val = float(m.group(1))
    unit = m.group(2).lower()
    if unit not in _UNITS_MIB:
        raise ValueError(f"Unknown memory unit: {unit!r}")
    return val * _UNITS_MIB[unit]


def parse_cpu_pct(cpu_str: str) -> float:
    return float(cpu_str.strip().rstrip("%"))


def percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    idx = (len(sorted_vals) - 1) * p
    lo = int(idx)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = idx - lo
    return sorted_vals[lo] + frac * (sorted_vals[hi] - sorted_vals[lo])


def summarize_docker_stats(tsv_path: Path) -> dict:
    per_ts: dict[str, dict[str, tuple[float, float]]] = defaultdict(dict)
    per_container_mem: dict[str, list[float]] = defaultdict(list)
    per_container_cpu: dict[str, list[float]] = defaultdict(list)

    lines = [ln for ln in tsv_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    for ln in lines:
        parts = ln.split("\t")
        if len(parts) < 4:
            continue
        ts, name, cpu_s, mem_s = parts[0], parts[1], parts[2], parts[3]
        cpu = parse_cpu_pct(cpu_s)
        mem = parse_mib(mem_s)
        per_ts[ts][name] = (mem, cpu)
        per_container_mem[name].append(mem)
        per_container_cpu[name].append(cpu)

    # Keep complete 6-container snapshots for aggregate peak calculation
    complete_ts = [ts for ts, snap in sorted(per_ts.items()) if len(snap) == 6]
    parsed_dt = [datetime.fromisoformat(ts.replace("Z", "+00:00")) for ts in complete_ts]
    gaps_sec = [(b - a).total_seconds() for a, b in zip(parsed_dt, parsed_dt[1:])]
    gap_hist = {str(k): v for k, v in sorted(Counter(gaps_sec).items())}

    total_mems = sorted(sum(v[0] for v in per_ts[ts].values()) for ts in complete_ts)
    total_cpus = sorted(sum(v[1] for v in per_ts[ts].values()) for ts in complete_ts)

    peak_mem_ts = max(complete_ts, key=lambda ts: sum(v[0] for v in per_ts[ts].values())) if complete_ts else None
    peak_cpu_ts = max(complete_ts, key=lambda ts: sum(v[1] for v in per_ts[ts].values())) if complete_ts else None

    containers = {}
    for name in sorted(per_container_mem):
        mems = sorted(per_container_mem[name])
        cpus = sorted(per_container_cpu[name])
        containers[name] = {
            "samples": len(mems),
            "mem_mib": {
                "min": round(mems[0], 2),
                "median": round(median(mems), 2),
                "p95": round(percentile(mems, 0.95), 2),
                "max": round(mems[-1], 2),
            },
            "cpu_pct": {
                "median": round(median(cpus), 2),
                "p95": round(percentile(cpus, 0.95), 2),
                "max": round(cpus[-1], 2),
            },
        }

    return {
        "source_file": str(tsv_path.relative_to(ROOT)).replace("\\", "/"),
        "configured_sleep_sec": 2,
        "observed_elapsed_sec": round(sum(gaps_sec), 2) if gaps_sec else 0.0,
        "observed_median_gap_sec": round(median(gaps_sec), 2) if gaps_sec else 0.0,
        "observed_mean_gap_sec": round(mean(gaps_sec), 4) if gaps_sec else 0.0,
        "gap_histogram_sec": gap_hist,
        "raw_lines": len(lines),
        "complete_6container_snapshots": len(complete_ts),
        "time_span_utc": [complete_ts[0], complete_ts[-1]] if complete_ts else [],
        "combined_6containers": {
            "mem_mib": {
                "min": round(total_mems[0], 2) if total_mems else None,
                "median": round(median(total_mems), 2) if total_mems else None,
                "p95": round(percentile(total_mems, 0.95), 2) if total_mems else None,
                "max": round(total_mems[-1], 2) if total_mems else None,
                "peak_timestamp_utc": peak_mem_ts,
            },
            "cpu_pct": {
                "median": round(median(total_cpus), 2) if total_cpus else None,
                "p95": round(percentile(total_cpus, 0.95), 2) if total_cpus else None,
                "max": round(total_cpus[-1], 2) if total_cpus else None,
                "peak_timestamp_utc": peak_cpu_ts,
            },
        },
        "containers": containers,
    }


def _pair_symmetric(order_data: dict) -> dict:
    out = {}
    for plan in ("main", "short", "balanced"):
        f_el = order_data["forward"][plan]["elapsed_sec"]
        r_el = order_data["reverse"][plan]["elapsed_sec"]
        f_pw = order_data["forward"][plan]["probe_wall_sec"]
        r_pw = order_data["reverse"][plan]["probe_wall_sec"]
        out[plan] = {
            "forward_elapsed_sec": round(f_el, 2),
            "reverse_elapsed_sec": round(r_el, 2),
            "mean_elapsed_sec": round((f_el + r_el) / 2.0, 2),
            "forward_probe_wall_sec": round(f_pw, 2),
            "reverse_probe_wall_sec": round(r_pw, 2),
            "mean_probe_wall_sec": round((f_pw + r_pw) / 2.0, 2),
        }
    out["saving_pct_mean"] = {
        "balanced_vs_main_elapsed": round(100.0 * (1.0 - out["balanced"]["mean_elapsed_sec"] / out["main"]["mean_elapsed_sec"]), 2),
        "balanced_vs_short_elapsed": round(100.0 * (1.0 - out["balanced"]["mean_elapsed_sec"] / out["short"]["mean_elapsed_sec"]), 2),
        "balanced_vs_main_probe_wall": round(100.0 * (1.0 - out["balanced"]["mean_probe_wall_sec"] / out["main"]["mean_probe_wall_sec"]), 2),
        "balanced_vs_short_probe_wall": round(100.0 * (1.0 - out["balanced"]["mean_probe_wall_sec"] / out["short"]["mean_probe_wall_sec"]), 2),
    }
    return out


def find_latest_new_order_dir() -> Path:
    candidates = sorted(
        p for p in RAW_DIR.glob("order-20261225*")
        if p.is_dir() and (p / "order_ablation.json").is_file() and (p / "docker_stats_2s.tsv").is_file()
    )
    if not candidates:
        raise FileNotFoundError("No results/raw/order-20261225* directory with order_ablation.json and docker_stats_2s.tsv found.")
    return candidates[-1]


def main() -> None:
    target_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else find_latest_new_order_dir()
    first = json.loads(FIRST_ORDER_JSON.read_text(encoding="utf-8"))
    second = json.loads((target_dir / "order_ablation.json").read_text(encoding="utf-8"))
    stats_summary = summarize_docker_stats(target_dir / "docker_stats_2s.tsv")

    p1 = _pair_symmetric(first)
    p2 = _pair_symmetric(second)

    combined = {}
    for plan in ("main", "short", "balanced"):
        els = [
            first["forward"][plan]["elapsed_sec"],
            first["reverse"][plan]["elapsed_sec"],
            second["forward"][plan]["elapsed_sec"],
            second["reverse"][plan]["elapsed_sec"],
        ]
        pws = [
            first["forward"][plan]["probe_wall_sec"],
            first["reverse"][plan]["probe_wall_sec"],
            second["forward"][plan]["probe_wall_sec"],
            second["reverse"][plan]["probe_wall_sec"],
        ]
        combined[plan] = {
            "n_runs": 4,
            "elapsed_sec_runs": [round(x, 2) for x in els],
            "elapsed_sec_mean": round(mean(els), 2),
            "elapsed_sec_min": round(min(els), 2),
            "elapsed_sec_max": round(max(els), 2),
            "probe_wall_sec_runs": [round(x, 2) for x in pws],
            "probe_wall_sec_mean": round(mean(pws), 2),
            "probe_wall_sec_min": round(min(pws), 2),
            "probe_wall_sec_max": round(max(pws), 2),
        }

    # Check zero-change invariance across all 6 new runs
    total_changes = sum(
        sum(second[d][plan]["changes"].values())
        for d in ("forward", "reverse")
        for plan in ("main", "short", "balanced")
    )
    all_40_0 = all(
        second[d][plan]["detected"] == 40 and second[d][plan]["controls"] == 0
        for d in ("forward", "reverse")
        for plan in ("main", "short", "balanced")
    )

    combined["saving_pct_4run_mean"] = {
        "balanced_vs_main_elapsed": round(100.0 * (1.0 - combined["balanced"]["elapsed_sec_mean"] / combined["main"]["elapsed_sec_mean"]), 2),
        "balanced_vs_short_elapsed": round(100.0 * (1.0 - combined["balanced"]["elapsed_sec_mean"] / combined["short"]["elapsed_sec_mean"]), 2),
        "balanced_vs_main_probe_wall": round(100.0 * (1.0 - combined["balanced"]["probe_wall_sec_mean"] / combined["main"]["probe_wall_sec_mean"]), 2),
        "balanced_vs_short_probe_wall": round(100.0 * (1.0 - combined["balanced"]["probe_wall_sec_mean"] / combined["short"]["probe_wall_sec_mean"]), 2),
    }

    diff_audit_path = target_dir / "forward_main_diff_audit.json"
    diff_audit = json.loads(diff_audit_path.read_text(encoding="utf-8")) if diff_audit_path.is_file() else None

    payload = {
        "first_pair_run": first["run"],
        "second_pair_run": second["run"],
        "second_pair_all_40_0_and_zero_diff": bool(all_40_0 and total_changes == 0),
        "second_pair_total_field_diffs": total_changes,
        "second_pair_detected_by_run": {
            f"{d}_{plan}": {
                "detected": second[d][plan]["detected"],
                "controls": second[d][plan]["controls"],
                "diff_fields": sum(second[d][plan]["changes"].values()),
            }
            for d in ("reverse", "forward")
            for plan in second[d]["order"]
        },
        "forward_main_39_40_audit": diff_audit,
        "pair1_20261220": p1,
        "pair2_20261225": p2,
        "combined_2pairs_4runs_each": combined,
        "continuous_docker_stats": stats_summary,
    }
    OUT_JSON.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(f"[order-peak] Wrote {OUT_JSON}")
    print(f"  Pair 2 ({second['run']}): zero_diff={total_changes == 0}, all_40_0={all_40_0}")
    print(f"  Pair 2 saving (mean): elapsed vs main={p2['saving_pct_mean']['balanced_vs_main_elapsed']}%, vs short={p2['saving_pct_mean']['balanced_vs_short_elapsed']}%; probe vs short={p2['saving_pct_mean']['balanced_vs_short_probe_wall']}%")
    print(f"  Combined 2-pair (n=4/plan): main={combined['main']['elapsed_sec_mean']}s, short={combined['short']['elapsed_sec_mean']}s, balanced={combined['balanced']['elapsed_sec_mean']}s (saving vs main={combined['saving_pct_4run_mean']['balanced_vs_main_elapsed']}%, vs short={combined['saving_pct_4run_mean']['balanced_vs_short_elapsed']}%)")
    c6 = stats_summary["combined_6containers"]
    print(f"  6-container continuous stats ({stats_summary['complete_6container_snapshots']} snapshots): mem median={c6['mem_mib']['median']} MiB, p95={c6['mem_mib']['p95']} MiB, peak={c6['mem_mib']['max']} MiB | cpu median={c6['cpu_pct']['median']}%, p95={c6['cpu_pct']['p95']}%, peak={c6['cpu_pct']['max']}%")


if __name__ == "__main__":
    main()
