"""Repeat the paired lab measurements in fresh directories, keeping all archives."""
import argparse
from datetime import datetime, timezone
import subprocess
import sys

from order_comparison import PLANS, RAW, ROOT, summarize
import serial_comparison


def plans(base):
    for direction, sequence in (("reverse", PLANS[::-1]), ("forward", PLANS)):
        for name in sequence:
            cmd = [sys.executable, "experiments/run_iso.py", "--rounds", "1",
                   "--out-dir", str(base / direction / name)]
            if name != "main":
                cmd.extend(["--case-list", "config/regression16.json"])
            if name == "balanced":
                cmd.append("--proportional")
            yield cmd


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("order", "serial", "both"))
    parser.add_argument("--dry-run", action="store_true", help="show planned paths and arguments only")
    args = parser.parse_args()
    tag = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    base = RAW / ("order-" + tag)
    serial = RAW / ("serial-" + tag)
    timed = args.mode != "serial"
    sampled = args.mode != "order"
    if args.dry_run:
        if timed:
            for cmd in plans(base):
                print(*cmd)
        if sampled:
            print("serial", serial)
        return
    if sys.platform != "linux" or not __debug__:
        parser.error("Use the Linux lab with assertions enabled")
    from run_iso import lab_ctl, build_scenarios
    if not lab_ctl.check_health():
        raise RuntimeError("Check the five isolated lab nodes first")
    try:
        if timed:
            base.mkdir()
            for cmd in plans(base):
                subprocess.run(cmd, cwd=ROOT, check=True)
            result = summarize(base)
            serial_comparison.write(base / "order_ablation.json", result)
            print(base, result["reverse"]["saving_pct"], result["forward"]["saving_pct"])
        if sampled:
            serial_comparison.run(serial, serial / "serial_adaptive_cmp.json")
            print(serial)
    finally:
        lab_ctl.apply_scenario(build_scenarios()["C01"], restart_services=True)


if __name__ == "__main__":
    main()
