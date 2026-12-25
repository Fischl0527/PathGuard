#!/usr/bin/env python3
"""One-click engineering quality gate for PathGuard.

Runs:
  1. Full-repository privacy & sensitive address regex audit
  2. Full pytest unit & integration test suite
  3. Unified CLI checks with a loopback-only service
  4. Offline statistical evaluator (experiments/eval_algo.py)
  5. Frontend production bundle build (npm run build)
"""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent

SKIP_DIRS = {
    ".git",
    ".venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "backup",
    "tmp",
    "runtime",
}
SKIP_FILES = {
    "targets.local.yaml",
}
TEXT_EXTS = {
    ".py",
    ".js",
    ".vue",
    ".css",
    ".html",
    ".json",
    ".jsonl",
    ".yaml",
    ".yml",
    ".md",
    ".sh",
    ".toml",
    ".conf",
    ".txt", ".log",
}

_IPV4_SCAN_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_IPV6_GUA_SCAN_RE = re.compile(r"\b([23][0-9a-fA-F]{3}:[0-9a-fA-Fx:]+)\b")
_IPV6_TS_SCAN_RE = re.compile(r"\b(fd7a:115c:a1e0:[0-9a-fA-Fx:]+)\b", re.IGNORECASE)
_EXTRA_PRIVACY_PAT = os.environ.get("PG_PRIVACY_EXTRA_REGEX", "").strip()
_EXTRA_PRIVACY_RE = re.compile(_EXTRA_PRIVACY_PAT, re.IGNORECASE) if _EXTRA_PRIVACY_PAT else None

ALLOWED_DOC_IPV4_NETS = [
    ipaddress.ip_network("10.240.0.0/16"),   # Isolated lab subnets
    ipaddress.ip_network("10.0.0.0/24"),     # Generic private RFC1918 docs
    ipaddress.ip_network("127.0.0.0/8"),     # Loopback
    ipaddress.ip_network("0.0.0.0/8"),       # Wildcard bind
    ipaddress.ip_network("192.0.2.0/24"),    # RFC 5737 TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"), # RFC 5737 TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),  # RFC 5737 TEST-NET-3
    ipaddress.ip_network("100.64.0.0/24"),   # Generic CGNAT example
    ipaddress.ip_network("192.168.0.0/16"),  # Generic LAN example
    ipaddress.ip_network("172.16.0.0/12"),   # Generic Docker/RFC1918 example
]


def _is_safe_ipv4(ip_str: str, rel_path: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return any(addr in net for net in ALLOWED_DOC_IPV4_NETS)


def privacy_findings(text: str, rel: str) -> list[str]:
    findings: list[str] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if _EXTRA_PRIVACY_RE and _EXTRA_PRIVACY_RE.search(line):
            findings.append(f"{rel}:{lineno} custom privacy pattern leak: {line.strip()[:100]}")
        for m in _IPV6_TS_SCAN_RE.finditer(line):
            val = m.group(1)
            if val.lower() == "fd7a:115c:a1e0::xxxx":
                continue
            findings.append(f"{rel}:{lineno} unredacted Tailscale IPv6: {val}")
        for m in _IPV6_GUA_SCAN_RE.finditer(line):
            val = m.group(1)
            if val.lower().endswith("::xxxx") or val.lower().startswith("2001:db8:"):
                continue
            if "::" not in val and val.count(":") < 3:
                continue
            findings.append(f"{rel}:{lineno} unredacted GUA IPv6: {val}")
        for m in _IPV4_SCAN_RE.finditer(line):
            ip_str = m.group(1)
            if not _is_safe_ipv4(ip_str, rel):
                findings.append(f"{rel}:{lineno} unredacted public IPv4: {ip_str}")

    return findings


def check_privacy() -> tuple[bool, list[str]]:
    findings: list[str] = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.name in SKIP_FILES:
            continue
        if path.suffix.lower() not in TEXT_EXTS:
            continue

        rel = str(path.relative_to(ROOT)).replace("\\", "/")
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        findings.extend(privacy_findings(text, rel))

    return (len(findings) == 0), findings


def run_step(name: str, cmd: list[str], *, cwd: Path = ROOT, env: dict[str, str] | None = None) -> bool:
    print(f"\n[verify] === {name} ===", flush=True)
    proc = subprocess.run(cmd, cwd=str(cwd), env=env, text=True)
    ok = proc.returncode == 0
    print(f"[verify] {'PASS' if ok else 'FAIL'}: {name}", flush=True)
    return ok


def main() -> int:
    fast_mode = "--fast" in sys.argv[1:]
    results: list[tuple[str, bool]] = []

    if fast_mode:
        print(
            "[verify] WARN: --fast development mode active — skipping 13,260 double-loss masking trials "
            "(do NOT use --fast as final acceptance).",
            flush=True,
        )

    print("[verify] === 1. Full-Repo Privacy Regex Audit ===", flush=True)
    priv_ok, findings = check_privacy()
    if findings:
        for f in findings[:25]:
            print(f"  [LEAK] {f}")
        print(f"  Total findings: {len(findings)}")
    else:
        print("  0 sensitive IP/domain leaks found across repository.")
    results.append(("Privacy Audit", priv_ok))

    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    env["PYTHONPATH"] = str(ROOT / "src")

    # 2. Pytest
    results.append((
        "Pytest Suite",
        run_step("2. Pytest Unit & API Suite", [sys.executable, "-m", "pytest", "-v", "tests/"], env=env),
    ))

    # 3. CLI smoke tests
    cli_ok = True
    with tempfile.TemporaryDirectory(dir=ROOT, prefix="tmp-cli-") as td:
        rep_out = str(Path(td) / "audit_report.md")
        smoke_cmds = [
            ("CLI validate-intent", [sys.executable, "-m", "pathguard.cli", "validate-intent", "--intent", "config/intent.yaml", "--targets", "config/targets.example.yaml"]),
            ("CLI plan", [sys.executable, "-m", "pathguard.cli", "plan", "--intent", "config/intent.yaml", "--out", str(Path(td) / "plan.json")]),
            ("CLI compare", [sys.executable, "-m", "pathguard.cli", "compare", "--input", "results/raw/isolated_main/records.jsonl", "--scenario", "M37", "--round", "1"]),
            ("CLI diagnose", [sys.executable, "-m", "pathguard.cli", "diagnose", "--input", "results/raw/isolated_main/records.jsonl", "--scenario", "M37", "--round", "1", "--mode", "client_only"]),
            ("CLI select", [sys.executable, "-m", "pathguard.cli", "select", "--budget", "0.6", "--cost-mode", "unit", "--algo", "WG-2Phase"]),
            ("CLI report", [sys.executable, "-m", "pathguard.cli", "report", "--results-dir", "results", "--out", rep_out]),
        ]
        for label, cmd in smoke_cmds:
            if not run_step(f"3. {label}", cmd, env=env):
                cli_ok = False
        from http.server import HTTPServer, BaseHTTPRequestHandler
        import threading
        import json

        class LocalService(BaseHTTPRequestHandler):
            def do_GET(self):
                from urllib.parse import parse_qs
                assert self.path.split("?", 1)[0] == "/probe"
                request_id = self.headers.get("X-PathGuard-Request-Id")
                assert request_id and request_id.strip()
                params = parse_qs(self.path.partition("?")[2], keep_blank_values=True)
                assert "rid" not in params or params["rid"] == [request_id]
                payload = json.dumps(dict(service_id="public", request_id=request_id)).encode()
                self.send_response(200)
                self.end_headers()
                self.wfile.write(payload)

        with HTTPServer(("127.0.0.1", 0), LocalService) as srv:
            port = srv.server_address[1]
            targets = Path(td) / "targets.yaml"
            targets.write_text(json.dumps({
                "mode": "isolated",
                "isolated_topology": {"endpoints": {
                    "direct_ip": {"ipv4": "127.0.0.1", "ports": {"public": port}}
                }}
            }), encoding="utf-8")
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            try:
                proc = subprocess.run([sys.executable, "-m", "pathguard.cli", "measure", "--host", "127.0.0.1",
                                       "--port", str(port), "--targets", str(targets), "--case-id", "public_client:direct_ip:ipv4:public"],
                                      cwd=ROOT, env=env, text=True, capture_output=True, check=True, timeout=10)
                r = json.loads(proc.stdout)
                assert r["http_status"] == 200 and r["response_service_id"] == "public" and r["observed"] == "ALLOW"
                print("CLI measure OK", r["http_status"], r["observed"])
            finally:
                srv.shutdown()
                thread.join()
    results.append(("CLI checks (7 cmds)", cli_ok))
    for script in ("verify_regression", "verify_five", "order_comparison", "serial_comparison"):
        results.append((script, run_step(script, [sys.executable, "experiments/" + script + ".py"], env=env)))

    # 4. Offline evaluators & full 2026-12-25 archive verifiers
    results.append((
        "eval_algo.py",
        run_step("4a. Offline Algorithm & RQ1-RQ3 Evaluator", [sys.executable, "experiments/eval_algo.py", "--check"], env=env),
    ))
    results.append((
        "eval_stats.py",
        run_step("4b. Offline Statistical Rigor & Scalability Audit", [sys.executable, "experiments/eval_stats.py", "--check"], env=env),
    ))
    paired_cmd = [sys.executable, "experiments/eval_paired_replay.py", "--check"]
    if fast_mode:
        paired_cmd.append("--fast")
    paired_label = (
        "4c. Paired Plan & Masking Recovery Check (--fast: 680 single-loss only)"
        if fast_mode
        else "4c. Paired Plan & Complete 13,940 Masking Recovery Audit"
    )
    results.append((
        "eval_paired_replay.py",
        run_step(paired_label, paired_cmd, env=env),
    ))
    results.append((
        "eval_split_stability.py",
        run_step("4d. 1,000-Split Stratified CV Stability Check", [sys.executable, "experiments/eval_split_stability.py", "--check"], env=env),
    ))
    results.append((
        "verify_followup.py (288 runs)",
        run_step("4e. Independent 24-Scenario 288-Run Follow-up Archive Audit", [sys.executable, "experiments/verify_followup.py"], env=env),
    ))
    results.append((
        "verify_monitor.py (ABBA + OrderPeak + Public)",
        run_step(
            "4f. ABBA (3,072) + Dec 25 OrderPeak (6,528 + 203 snapshots) + Public (130+12) Audit",
            [sys.executable, "experiments/verify_monitor.py"],
            env=env,
        ),
    ))

    # 5. Frontend build
    npm_bin = shutil.which("npm.cmd") or shutil.which("npm")
    if npm_bin:
        results.append((
            "Frontend npm run build",
            run_step("5. Vue 3 Workbench Production Build", [npm_bin, "run", "build"], cwd=ROOT / "frontend"),
        ))
    else:
        print("[verify] WARN: npm not found on PATH; skipping frontend build check.")
        results.append(("Frontend npm run build", False))

    print("\n================ PathGuard Verification Summary ================")
    all_ok = True
    for name, ok in results:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
        if not ok:
            all_ok = False
    print("================================================================")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
