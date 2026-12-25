"""Regression checks on the measured archives and on conflict decisions."""
import ast
from dataclasses import replace
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "experiments"))

from fastapi.testclient import TestClient
from pathguard.web_api import app
from pathguard.serial_sampling import collect
from serial_comparison import RAW, OUT, blind, summarize
from order_comparison import summarize as times, OUT as ORDER


def read(path):
    return json.loads(path.read_text(encoding="utf8"))


def test_serial_match_and_cost():
    s = summarize()
    assert s == read(OUT)
    exhaustive, adaptive = s["exhaustive"], s["adaptive"]
    assert s["count"] == exhaustive["top1"] == exhaustive["exact"] == 18
    assert adaptive["exact"] == adaptive["top1"] == 18
    assert all(r["adaptive"]["layers"] == r["exhaustive"]["layers"] for r in s["scenarios"])
    assert exhaustive["probes"] == 116 and adaptive["probes"] * 4 < exhaustive["probes"] * 3
    assert adaptive["seconds"] < exhaustive["seconds"] and adaptive["e14_sec"] < exhaustive["e14_sec"]


def test_representative_provenance():
    for path in RAW.glob("E*.json"):
        item = read(path)
        rows = {x["case_id"]: x for x in item["rows"]}
        ev = item["adaptive"]
        assert set(ev["sources"]) == set(item["exhaustive"]["samples"])
        for item_id, source in ev["sources"].items():
            assert source in ev["samples"]
            for f in ("ingress", "ip_family", "diff_status", "service_id"):
                assert rows[item_id][f] == rows[source][f]
        assert len(set(ev["sources"].values())) == len(ev["samples"])


def test_conflict_forces_replay():
    item = read(RAW / "E14.json")
    seen = item["exhaustive"]["samples"]
    rows = [r for r in blind(item["rows"]) if r.case_id in seen and
            r.ip_family == "ipv4" and r.service_id == "public" and r.ingress == "proxy_overlay"]
    assert len(rows) > 1
    result = collect(rows, lambda r: seen[r.case_id], True)
    assert len(result["samples"]) == 1
    conflict = [replace(rows[0], predicted="UNKNOWN"), *rows[1:]]
    fallback = collect(conflict, lambda r: seen[r.case_id], True)
    assert len(fallback["samples"]) == len(rows)
    assert fallback["fallback"][rows[0].case_id] == "inconsistent_path"
    missing = collect(rows, lambda r: dict(seen[r.case_id], hits=[]), True)
    assert missing["fallback"][rows[0].case_id] == "insufficient_evidence"
    assert set(missing["samples"]) == {r.case_id for r in rows}


def test_timing_matched_pair():
    t = times()
    assert t == read(ORDER)
    assert t["forward"]["order"] == list(reversed(t["reverse"]["order"]))
    for order in ("forward", "reverse"):
        g = t[order]
        for key in g["order"]:
            row = g[key]
            assert len(row["changes"]) == 8 and not any(row["changes"].values())
            assert (row["detected"], row["controls"]) == (40, 0)
            assert 0 < row["probe_wall_sec"] + row["apply_And_health_sec"] < row["elapsed_sec"]
        for field in ("probe_wall_sec", "elapsed_sec"):
            assert g["balanced"][field] < min(g["main"][field], g["short"][field])


def test_api_matches_measured_summaries():
    with TestClient(app) as client:
        r = client.get("/api/diagnostics/ext")
    assert r.status_code == 200
    assert r.json()["serial_adaptive"] == read(OUT)
    assert r.json()["order_ablation"] == read(ORDER)


def test_no_scoring_inputs_in_runtime():
    for filename in ("diagnoser.py", "selector.py", "serial_sampling.py", "paired_plan.py", "followup.py"):
        tree = ast.parse((ROOT / "src/pathguard" / filename).read_text(encoding="utf8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute):
                assert node.attr not in {"fault_class", "true_layers", "changed_layer", "read_text", "open"}
            if isinstance(node, ast.ImportFrom):
                assert node.module not in {"evaluation", "mutations", "ext_mutations"}
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                assert not any(k in node.value for k in ("eval_labels.json", "true_layers", "changed_layer"))


def test_rerun_order_and_protection(tmp_path):
    from rerun_pairs import plans
    commands = list(plans(tmp_path))
    paths = [Path(cmd[cmd.index("--out-dir") + 1]) for cmd in commands]
    assert [p.name for p in paths] == ["balanced", "short", "main", "main", "short", "balanced"]
    assert len(set(paths)) == 6 and all(p.parent.parent == tmp_path for p in paths)
    for cmd, path in zip(commands, paths):
        assert ("--proportional" in cmd) == (path.name == "balanced")
        assert ("--case-list" in cmd) == (path.name != "main")
        assert cmd[cmd.index("--rounds") + 1] == "1"


def test_changed_reply_requires_fallback():
    item = read(RAW / "E14.json")
    samples = item["exhaustive"]["samples"]
    rows = [r for r in blind(item["rows"]) if r.case_id in samples and
            r.ip_family == "ipv4" and r.service_id == "public" and r.ingress == "proxy_overlay"]
    result = collect(rows, lambda r: dict(samples[r.case_id], http_status=200), True)
    assert len(rows) > 1 and len(result["samples"]) == len(rows)
    assert result["fallback"][rows[0].case_id] == "response_changed"
