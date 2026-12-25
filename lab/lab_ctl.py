#!/usr/bin/env python3
"""PathGuard isolated dual-stack lab controller (Python 3.12 stdlib only).

Usage:
  python3 lab/lab_ctl.py build
  python3 lab/lab_ctl.py up
  python3 lab/lab_ctl.py check
  python3 lab/lab_ctl.py apply C01
  python3 lab/lab_ctl.py reset
  python3 lab/lab_ctl.py down
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent.parent
LAB_DIR = ROOT / "lab"
COMPOSE = LAB_DIR / "compose.yaml"

sys.path.insert(0, str(LAB_DIR))
from mutations import ScenarioSpec, build_scenarios  # noqa: E402

CONTAINERS = {
    "edge": "pg-edge",
    "origin": "pg-origin",
    "pub": "pg-client-pub",
    "int": "pg-client-int",
    "adm": "pg-client-adm",
}


def run(cmd: list[str], *, check: bool = True, capture: bool = False, input_text: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=check, text=True, capture_output=capture, input=input_text)


def container_pid(name: str) -> str:
    res = run(["docker", "inspect", "-f", "{{.State.Pid}}", name], check=False, capture=True)
    if res.returncode != 0:
        return "0"
    pid = res.stdout.strip()
    return pid if pid.isdigit() and int(pid) > 0 else "0"


def docker_exec(ctr: str, cmd: list[str], *, check: bool = True, input_text: str | None = None) -> subprocess.CompletedProcess:
    return run(["docker", "exec", "-i", ctr, *cmd], check=check, capture=True, input_text=input_text)


def write_ctr_file(ctr: str, dest: str, content: str) -> None:
    docker_exec(ctr, ["sh", "-c", f"cat > {dest}"], input_text=content)


def wire_lab() -> None:
    pids = {
        "PID_EDGE": container_pid(CONTAINERS["edge"]),
        "PID_ORIG": container_pid(CONTAINERS["origin"]),
        "PID_PUB": container_pid(CONTAINERS["pub"]),
        "PID_INT": container_pid(CONTAINERS["int"]),
        "PID_ADM": container_pid(CONTAINERS["adm"]),
    }
    missing = [k for k, v in pids.items() if v == "0"]
    if missing:
        raise RuntimeError(f"Containers not running: {', '.join(missing)}")

    wire_sh = (LAB_DIR / "wire_lab.sh").resolve()
    cmd = [
        "docker", "run", "--rm", "--network=none", "--privileged", "--pid=host",
        "-v", f"{wire_sh}:/tmp/wire_lab.sh:ro",
    ]
    for k, v in pids.items():
        cmd.extend(["-e", f"{k}={v}"])
    cmd.extend(["pathguard-node:local", "bash", "/tmp/wire_lab.sh"])
    res = run(cmd, capture=True)
    print(res.stdout.strip())


def start_mock_services(binds: dict[str, str]) -> None:
    # Stop existing mock_svc forcefully via PID file (or fallback killall python3 mock_svc) and wait until ports release
    docker_exec(
        CONTAINERS["origin"],
        [
            "sh",
            "-c",
            "for p in $(cat /run/pg-mock-svc.pid 2>/dev/null || true) $(pgrep -f 'mock_svc.py' 2>/dev/null || true); do kill -9 $p 2>/dev/null || true; done; rm -f /run/pg-mock-svc.pid",
        ],
        check=False,
    )
    deadline_stop = time.time() + 3.0
    while time.time() < deadline_stop:
        chk = docker_exec(CONTAINERS["origin"], ["sh", "-c", "ss -tln | grep -q ':8080 '"], check=False)
        if chk.returncode != 0:
            break
        time.sleep(0.05)
    run(
        [
            "docker", "exec", "-d",
            "-e", f"PG_BIND_PUBLIC={binds.get('public', '::')}",
            "-e", f"PG_BIND_BACKEND={binds.get('backend', '::')}",
            "-e", f"PG_BIND_ADMIN={binds.get('admin', '::')}",
            CONTAINERS["origin"],
            "python3", "/opt/pathguard/mock_svc.py",
        ]
    )
    # Wait for loopback health endpoint (bound AFTER public/backend/admin sockets are ready)
    deadline = time.time() + 5.0
    while time.time() < deadline:
        r = docker_exec(CONTAINERS["origin"], ["curl", "-sf", "http://127.0.0.1:8080/health"], check=False)
        if r.returncode == 0 and '"service_id": "health"' in r.stdout:
            return
        time.sleep(0.1)
    raise RuntimeError("Origin mock services failed health check on 127.0.0.1:8080")


def apply_scenario(spec: ScenarioSpec, *, restart_services: bool = True) -> None:
    if restart_services:
        start_mock_services(spec.service_binds)

    # Clear origin request log for clean per-scenario correlation
    docker_exec(CONTAINERS["origin"], ["sh", "-c", ": > /var/log/pathguard/origin.jsonl"])

    # Apply nftables rulesets atomically inside pg-origin and pg-edge
    write_ctr_file(CONTAINERS["origin"], "/etc/pathguard/origin.nft", spec.origin_nft)
    docker_exec(CONTAINERS["origin"], ["sh", "-c", "nft flush ruleset && nft -f /etc/pathguard/origin.nft"])

    write_ctr_file(CONTAINERS["edge"], "/etc/pathguard/edge.nft", spec.edge_nft)
    docker_exec(CONTAINERS["edge"], ["sh", "-c", "nft flush ruleset && nft -f /etc/pathguard/edge.nft"])

    # Flush IPv6 neighbor cache so ICMPv6 ND mutations (M25) take real effect
    docker_exec(CONTAINERS["origin"], ["ip", "-6", "neigh", "flush", "all"], check=False)
    docker_exec(CONTAINERS["edge"], ["ip", "-6", "neigh", "flush", "all"], check=False)

    apply_proxy(spec.nginx_conf)


def apply_proxy(nginx_conf: str) -> None:
    """Reload only the lab edge proxy, keeping the running origin and rules unchanged."""
    write_ctr_file(CONTAINERS["edge"], "/etc/pathguard/nginx.conf", nginx_conf)
    docker_exec(CONTAINERS["edge"], ["nginx", "-c", "/etc/pathguard/nginx.conf", "-t"])
    chk = docker_exec(CONTAINERS["edge"], ["sh", "-c", "test -s /run/pg-nginx.pid && kill -0 $(cat /run/pg-nginx.pid)"], check=False)
    if chk.returncode == 0:
        docker_exec(CONTAINERS["edge"], ["nginx", "-c", "/etc/pathguard/nginx.conf", "-s", "reload"])
    else:
        docker_exec(CONTAINERS["edge"], ["nginx", "-c", "/etc/pathguard/nginx.conf"])
    time.sleep(0.1)


def read_nft_ruleset(role_key: str) -> str:
    res = docker_exec(CONTAINERS[role_key], ["nft", "list", "ruleset"])
    return res.stdout


def read_origin_logs() -> list[dict]:
    res = docker_exec(CONTAINERS["origin"], ["cat", "/var/log/pathguard/origin.jsonl"], check=False)
    out = []
    for line in res.stdout.splitlines():
        line = line.strip()
        if line:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return out


def check_health() -> bool:
    r = docker_exec(CONTAINERS["origin"], ["curl", "-sf", "http://127.0.0.1:8080/health"], check=False)
    return r.returncode == 0 and '"service_id": "health"' in r.stdout


def cmd_build() -> None:
    res = run(["docker", "compose", "-f", str(COMPOSE), "build"])
    print(f"[build] Exit code {res.returncode}")


def cmd_up() -> None:
    run(["docker", "compose", "-f", str(COMPOSE), "up", "-d", "--force-recreate"])
    wire_lab()
    scenarios = build_scenarios()
    apply_scenario(scenarios["C01"], restart_services=True)
    print("[up] PathGuard isolated dual-stack lab ready (C01 baseline applied).")


def cmd_down() -> None:
    run(["docker", "compose", "-f", str(COMPOSE), "down", "--remove-orphans"])
    print("[down] PathGuard isolated lab removed.")


def cmd_check() -> None:
    assert check_health(), "Origin health check failed!"
    # Verify positive ALLOW and negative DENY on both IPv4 and IPv6
    checks = [
        ("pg-client-pub", "http://10.240.20.10:8091/probe", True, "public_client proxy v4 public"),
        ("pg-client-pub", "http://[fd42:7067:20::10]:8091/probe", True, "public_client proxy v6 public"),
        ("pg-client-pub", "http://10.240.20.20:8083/probe", False, "public_client direct v4 admin"),
        ("pg-client-pub", "http://[fd42:7067:20::20]:8083/probe", False, "public_client direct v6 admin"),
        ("pg-client-adm", "http://10.240.20.10:8093/probe", True, "authorized_admin overlay v4 admin"),
        ("pg-client-adm", "http://[fd42:7067:20::10]:8093/probe", True, "authorized_admin overlay v6 admin"),
    ]
    for ctr, url, expect_ok, label in checks:
        cmd = ["curl", "-sf", "--max-time", "1"]
        if ctr == "pg-client-adm":
            cmd.extend(["-H", "X-Admin-Token: pg-lab-admin-token"])
        cmd.append(url)
        r = docker_exec(ctr, cmd, check=False)
        ok = r.returncode == 0
        if ok != expect_ok:
            raise RuntimeError(f"Check FAILED for {label}: expect_ok={expect_ok}, got={ok}, out={r.stdout}, err={r.stderr}")
        print(f"[check] OK: {label} -> {'ALLOW' if ok else 'DENY'}")

    # Verify strict host isolation: pg-client-pub routes stay inside isolated lab subnet and cannot reach external test IP
    r_rt = docker_exec("pg-client-pub", ["ip", "-4", "route"], check=True)
    for line in r_rt.stdout.splitlines():
        s = line.strip()
        if not s:
            continue
        if not (s.startswith("10.240.") or s.startswith("default via 10.240.")):
            raise RuntimeError(f"ISOLATION BREACH: unexpected route in pg-client-pub: {s}")
    iso_probe_ip = os.environ.get("PG_ISO_CHECK_IP", "192.0.2.1")
    r_iso = docker_exec("pg-client-pub", ["ping", "-c", "1", "-W", "1", iso_probe_ip], check=False)
    if r_iso.returncode == 0:
        raise RuntimeError(f"ISOLATION BREACH: pg-client-pub reached external address {iso_probe_ip}!")
    print("[check] OK: Container network isolation verified (routes scoped to 10.240.x/24, zero external reachability).")


def main() -> None:
    p = argparse.ArgumentParser(description="PathGuard isolated dual-stack lab controller")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("build")
    sub.add_parser("up")
    sub.add_parser("down")
    sub.add_parser("check")
    sub.add_parser("reset")
    p_app = sub.add_parser("apply")
    p_app.add_argument("scenario_id")

    args = p.parse_args()
    if args.cmd == "build":
        cmd_build()
    elif args.cmd == "up":
        cmd_up()
    elif args.cmd == "down":
        cmd_down()
    elif args.cmd == "check":
        cmd_check()
    elif args.cmd == "reset":
        apply_scenario(build_scenarios()["C01"], restart_services=True)
        print("[reset] Restored C01 clean baseline.")
    elif args.cmd == "apply":
        sc = build_scenarios()
        if args.scenario_id not in sc:
            raise SystemExit(f"Unknown scenario_id: {args.scenario_id}")
        apply_scenario(sc[args.scenario_id], restart_services=True)
        print(f"[apply] Applied scenario {args.scenario_id}: {sc[args.scenario_id].description}")


if __name__ == "__main__":
    main()
