#!/usr/bin/env python3
"""Independent ABBA (ON-OFF-OFF-ON) container monitoring overhead & tail-timeout control experiment.

Runs the fixed 16-case proportional regression schedule (48 configs, workers 6/3/3)
four times in balanced ABBA order:
  1. ON  (docker stats --no-stream polling active in background)
  2. OFF (no docker stats polling)
  3. OFF (no docker stats polling)
  4. ON  (docker stats --no-stream polling active in background)

Saves raw runs independently under results/raw/monitor_abba_<tag>/ and summary to
results/processed/monitor_abba_20261225.json.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
from pathlib import Path
from statistics import mean, median
import subprocess
import sys
import threading
import time

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "lab"), str(ROOT / "experiments")]

import lab_ctl  # noqa: E402
from mutations import build_scenarios  # noqa: E402
from verify_five import read, rows  # noqa: E402

CONTAINERS = ["pg-client-pub", "pg-client-int", "pg-client-adm", "pg-edge", "pg-origin", "pg-workbench"]
SEQUENCE = ("ON_1", "OFF_1", "OFF_2", "ON_2")
PROC_OUT = ROOT / "results" / "processed" / "monitor_abba_20261225.json"
FIELDS = ("expected", "predicted", "observed", "tcp_status", "http_status", "response_service_id", "server_log_hit", "diff_status")


def _start_stats_thread(out_tsv: Path, stop_evt: threading.Event) -> threading.Thread:
    def _worker() -> None:
        with out_tsv.open("w", encoding="utf-8", newline="\n") as fh:
            while not stop_evt.is_set():
                ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                res = subprocess.run(
                    [
                        "docker", "stats", "--no-stream",
                        "--format", f"{ts}\t{{{{.Name}}}}\t{{{{.CPUPerc}}}}\t{{{{.MemUsage}}}}\t{{{{.MemPerc}}}}",
                        *CONTAINERS,
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if res.returncode == 0 and res.stdout:
                    fh.write(res.stdout)
                    fh.flush()
                stop_evt.wait(2.0)

    th = threading.Thread(target=_worker, daemon=True)
    th.start()
    return th


def main() -> None:
    if "--dry-run" in sys.argv[1:]:
        print("[dry-run] ABBA monitor control sequence:", SEQUENCE)
        return
    if sys.platform != "linux":
        raise SystemExit("Run experiments/run_monitor_abba.py on the Linux lab host.")
    if not lab_ctl.check_health():
        raise RuntimeError("Five-node lab is not healthy.")

    tag = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = ROOT / "results" / "raw" / f"monitor_abba_{tag}"
    base.mkdir(parents=True, exist_ok=False)

    ref = {(r["scenario_id"], r["case_id"]): r for r in rows(ROOT / "results/raw/isolated_main/records.jsonl") if r["round"] == 1}
    subset = set(read(ROOT / "config/regression16.json"))

    run_summaries = []
    try:
        for slot in SEQUENCE:
            mon_on = slot.startswith("ON")
            out_dir = base / slot
            stop_evt = threading.Event()
            th = None
            tsv_path = base / f"{slot}_docker_stats.tsv"
            if mon_on:
                th = _start_stats_thread(tsv_path, stop_evt)
                time.sleep(0.5)
            try:
                cmd = [
                    sys.executable, "experiments/run_iso.py",
                    "--rounds", "1",
                    "--case-list", "config/regression16.json",
                    "--proportional",
                    "--out-dir", str(out_dir),
                ]
                subprocess.run(cmd, cwd=ROOT, check=True)
            finally:
                if th is not None:
                    stop_evt.set()
                    th.join(timeout=10.0)

            manifest = read(out_dir / "manifest.json")
            recs = rows(out_dir / "records.jsonl")
            assert len(recs) == 768 and {r["case_id"] for r in recs} == subset
            diff = {f: sum(r[f] != ref[(r["scenario_id"], r["case_id"])][f] for r in recs) for f in FIELDS}
            unknowns = [r for r in recs if r["observed"] == "UNKNOWN"]
            fault_statuses = ("INTENT_LEAK", "RUNTIME_BYPASS", "WRONG_SERVICE", "INTENT_FALSE_DENY")
            faults_hit = {r["scenario_id"] for r in recs if r["diff_status"] in fault_statuses}

            sampling_info = None
            if mon_on and tsv_path.is_file():
                ts_map: dict[str, set[str]] = defaultdict(set)
                for ln in tsv_path.read_text(encoding="utf-8").splitlines():
                    parts = ln.split("\t")
                    if len(parts) >= 2:
                        ts_map[parts[0]].add(parts[1])
                stamps = sorted(datetime.fromisoformat(t.replace("Z", "+00:00")) for t, s in ts_map.items() if len(s) == 6)
                gaps = [(b - a).total_seconds() for a, b in zip(stamps, stamps[1:])]
                sampling_info = {
                    "complete_snapshots": len(stamps),
                    "mean_gap_sec": round(mean(gaps), 3) if gaps else 0.0,
                    "gap_histogram_sec": {str(k): v for k, v in sorted(Counter(gaps).items())},
                }

            run_summaries.append({
                "slot": slot,
                "monitor_enabled": mon_on,
                "elapsed_sec": manifest["elapsed_sec"],
                "apply_and_health_sec": round(manifest["apply_And_health_sec"], 3),
                "probe_wall_sec": round(manifest["probe_wall_sec"], 3),
                "detected_faults": sum(s.startswith("M") for s in faults_hit),
                "control_false_positives": sum(s.startswith("C") for s in faults_hit),
                "unknown_count": len(unknowns),
                "unknown_with_origin_log_hit": sum(bool(r["server_log_hit"]) for r in unknowns),
                "field_diffs": diff,
                "total_field_diffs": sum(diff.values()),
                "sampling": sampling_info,
            })
            print(
                f"[abba] {slot:5s} (mon={mon_on}): elapsed={manifest['elapsed_sec']:.2f}s "
                f"probe={manifest['probe_wall_sec']:.2f}s det={run_summaries[-1]['detected_faults']}/40 "
                f"unk={len(unknowns)} diffs={sum(diff.values())}",
                flush=True,
            )
    finally:
        lab_ctl.apply_scenario(build_scenarios()["C01"], restart_services=True)

    on_runs = [r for r in run_summaries if r["monitor_enabled"]]
    off_runs = [r for r in run_summaries if not r["monitor_enabled"]]
    summary = {
        "run_dir": str(base.relative_to(ROOT)).replace("\\", "/"),
        "executed_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "plan": "16-case proportional (workers 6/3/3, 48 configs)",
        "sequence": list(SEQUENCE),
        "runs": run_summaries,
        "comparison": {
            "monitor_on_mean_elapsed_sec": round(mean(r["elapsed_sec"] for r in on_runs), 2),
            "monitor_off_mean_elapsed_sec": round(mean(r["elapsed_sec"] for r in off_runs), 2),
            "elapsed_overhead_sec": round(mean(r["elapsed_sec"] for r in on_runs) - mean(r["elapsed_sec"] for r in off_runs), 2),
            "monitor_on_mean_probe_wall_sec": round(mean(r["probe_wall_sec"] for r in on_runs), 2),
            "monitor_off_mean_probe_wall_sec": round(mean(r["probe_wall_sec"] for r in off_runs), 2),
            "probe_wall_overhead_sec": round(mean(r["probe_wall_sec"] for r in on_runs) - mean(r["probe_wall_sec"] for r in off_runs), 2),
            "monitor_on_total_unknowns": sum(r["unknown_count"] for r in on_runs),
            "monitor_off_total_unknowns": sum(r["unknown_count"] for r in off_runs),
            "monitor_on_all_40_0": all(r["detected_faults"] == 40 and r["control_false_positives"] == 0 for r in on_runs),
            "monitor_off_all_40_0": all(r["detected_faults"] == 40 and r["control_false_positives"] == 0 for r in off_runs),
        },
    }
    payload = json.dumps(summary, indent=2, ensure_ascii=False) + "\n"
    (base / "summary.json").write_text(payload, encoding="utf-8", newline="\n")
    PROC_OUT.write_text(payload, encoding="utf-8", newline="\n")
    print(f"[abba] Wrote {PROC_OUT} -> overhead elapsed={summary['comparison']['elapsed_overhead_sec']:+.2f}s, probe={summary['comparison']['probe_wall_overhead_sec']:+.2f}s")


if __name__ == "__main__":
    main()
