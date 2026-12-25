"""API, CLI, and privacy redaction tests for PathGuard."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from pathguard import cli
from pathguard.web_api import app, redact_text

ROOT = Path(__file__).resolve().parent.parent


def test_privacy_redaction_masks_ips_and_domains():
    s = (
        "ECS 192.0.2.34, GUA 2001:db8:85a3:1001::6b7, "
        "Tailscale fd7a:115c:a1e0:" ":beef:1234, Lab fd42:7067:10::10 "
        "via pg-test.myhost.com and pg-lab.example.space"
    )
    out = redact_text(s)
    assert "192.0.x.x" in out
    assert "192.0.2.34" not in out
    assert "2001:db8::xxxx" in out
    assert "2001:db8:85a3:1001::6b7" not in out
    assert "fd7a:115c:a1e0::xxxx" in out
    assert "beef:1234" not in out
    assert "fd42:7067:10::10" in out
    assert "myhost.com" not in out
    assert "example.space" not in out
    # Redaction must be strictly idempotent
    assert redact_text(out) == out
    assert redact_text("10.240.20.10 127.0.0.1 127.1.2.3") == "10.240.20.10 127.0.0.1 127.1.2.3"
    assert redact_text("10.0.0.5 192.168.1.8 100.64.0.10") == "10.0.x.x 192.168.x.x 100.64.x.x"


def test_measure_rejects_unauthorized_targets_before_network(tmp_path, monkeypatch, capsys):
    import yaml

    def unexpected_probe(**kwargs):
        raise AssertionError("Rejected input reached the network")

    monkeypatch.setattr(cli, "probe_endpoint", unexpected_probe)
    config = yaml.safe_load((ROOT / "config/targets.example.yaml").read_text(encoding="utf-8"))
    path = tmp_path / "targets.yaml"
    args = ["measure", "--intent", str(ROOT / "config/intent.yaml"), "--targets", str(path),
            "--case-id", "public_client:direct_ip:ipv4:public"]
    path.write_text(yaml.safe_dump(config), encoding="utf-8")
    assert cli.main([*args, "--host", "127.0.0.1", "--port", "8081"]) == 1
    assert cli.main([*args, "--host", "10.240.20.20", "--port", "8083"]) == 1
    config["safety_limits"]["public"]["max_concurrency"] = 8
    path.write_text(yaml.safe_dump(config), encoding="utf-8")
    assert cli.main([*args, "--host", "10.240.20.20", "--port", "8081"]) == 1
    assert capsys.readouterr().err.count("not authorized") == 3


def test_health_endpoint():
    client = TestClient(app)
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["bind"] == "127.0.0.1:8001"


def test_select_endpoint():
    client = TestClient(app)
    r = client.get("/api/select?budget=0.6&cost_mode=unit&algo=WG-2Phase&fold=0")
    assert r.status_code == 200
    body = r.json()
    assert body["algo"] == "WG-2Phase"
    assert body["selected_count"] > 0
    assert len(body["cases"]) == 36
    assert 0.0 <= body["eval_metrics"]["weighted_recall"] <= 1.0


def test_cli_compare_select_and_report(capsys, tmp_path):
    rec_path = ROOT / "results" / "raw" / "isolated_main" / "records.jsonl"
    labels_path = ROOT / "results" / "raw" / "isolated_main" / "eval_labels.json"
    intent_path = ROOT / "config" / "intent.yaml"

    rc_cmp = cli.main(["compare", "--input", str(rec_path), "--scenario", "M37", "--round", "1"])
    assert rc_cmp == 0
    cmp_out = json.loads(capsys.readouterr().out)
    assert cmp_out["runtime_bypass_count"] >= 1

    rc_sel = cli.main([
        "select",
        "--intent", str(intent_path),
        "--records", str(rec_path),
        "--labels", str(labels_path),
        "--budget", "0.6",
        "--cost-mode", "unit",
        "--algo", "WG-2Phase",
    ])
    assert rc_sel == 0
    sel_out = json.loads(capsys.readouterr().out)
    assert sel_out["selected_count"] > 0

    out_md = tmp_path / "audit.md"
    rc_rep = cli.main(["report", "--results-dir", str(ROOT / "results"), "--out", str(out_md)])
    assert rc_rep == 0
    capsys.readouterr()
    txt = out_md.read_text(encoding="utf-8")
    assert "PathGuard" in txt
    assert "fd7a:115c:a1e0::xxxx" in txt or "fd7a:115c:a1e0" not in txt


def test_sse_replay_includes_diagnosis():
    client = TestClient(app)
    with client.stream("GET", "/api/live/stream?scenario_id=M37&mode=replay") as resp:
        assert resp.status_code == 200
        body = "".join(resp.iter_text())
    assert "event: complete" in body
    complete_block = body.split("event: complete")[-1]
    data_line = next(ln for ln in complete_block.splitlines() if ln.startswith("data: "))
    payload = json.loads(data_line[len("data: "):])
    assert payload["mode"] == "replay"
    assert payload["diagnosis"]["candidates"][0]["layer"] == "nat_forward_bypass"
    assert payload["diagnosis"]["fix_diff"]


def test_paired_followup_endpoint():
    client = TestClient(app)
    r = client.get("/api/paired-followup")
    assert r.status_code == 200
    body = r.json()
    assert body["offline_paired_recovery"]["paired_plan_proof"]["distinct_paired_solutions"] == 32
    assert body["split_stability_1000"]["repeats"] == 1000
    assert body["order_peak_20261225"]["continuous_docker_stats"]["complete_6container_snapshots"] == 203
    audit = body["paired_recovery_audit"]
    assert audit["combined_masking"]["total_trials"] == 13940
    assert audit["combined_masking"]["predicted_layer_set_disagreements"] == 0
    assert audit["combined_masking"]["top1_order_disagreements"] == 36
    assert audit["combined_masking"]["top1_hit_disagreements"] == 0
    assert body["summary"]["audit_ready"] is True
    assert body["summary"]["bench_scenario_count"] == 24
    assert body["summary"]["bench_strategy_count"] == 4


def test_archive_driven_workbench_apis_and_missing_graceful_fallback(tmp_path, monkeypatch):
    import pathguard.web_api as web_api_mod

    client = TestClient(app)

    # 1. Verify /api/health, /api/metrics, /api/select, /api/diagnostics/ext, /api/public dynamic metadata
    health = client.get("/api/health").json()
    assert health["intent_meta"]["candidate_case_count"] == 36
    assert health["intent_meta"]["risk_weights"] == {"public": 1, "backend": 3, "admin": 5}

    metrics = client.get("/api/metrics").json()
    assert metrics["workbench_meta"]["candidate_case_count"] == 36
    assert metrics["workbench_meta"]["cv_folds"] == 4
    assert metrics["workbench_meta"]["random_seeds_count"] == 30

    sel = client.get("/api/select?budget=0.6&cost_mode=unit&algo=WG-2Phase&fold=0").json()
    assert sel["total_cases"] == 36
    assert sel["fold_count"] == 4

    ext = client.get("/api/diagnostics/ext").json()
    wb = ext["workbench_summary"]
    assert wb["perf_summary"]["container_count"] == 6
    assert wb["perf_summary"]["total_mem_limit_mib"] == 928.0
    assert wb["perf_summary"]["repro_passed"] == 3 and wb["perf_summary"]["repro_total"] == 3
    assert wb["retest_summary"]["configs_per_round"] == 48
    assert wb["retest_summary"]["rounds_per_plan"] == 3
    assert wb["retest_summary"]["total_concurrency"] == 12
    assert wb["retest_summary"]["balanced_workers"] == [6, 3, 3]
    assert wb["extended_summary"]["base_cases"] == 36
    assert wb["extended_summary"]["auth_control_cases"] == 4
    assert wb["extended_summary"]["total_cases"] == 40

    pub = client.get("/api/public?redact=true").json()
    comb = pub["combined_regular_summary"]
    assert comb["main_regular_probes"] == 110
    assert comb["ipv6_neg_probes"] == 20
    assert comb["total_probes"] == 130
    assert comb["known_samples"] == 97
    assert comb["conformant_samples"] == 97
    assert comb["non_conformant_samples"] == 0
    assert comb["unknown_samples"] == 33
    assert comb["p6_ab_probes"] == 12

    # 2. Missing derived audit in isolated tmp_path PROC_DIR -> graceful audit_ready=False without fake zeros
    monkeypatch.setattr(web_api_mod, "PROC_DIR", tmp_path)
    pf_empty = client.get("/api/paired-followup").json()
    assert pf_empty["summary"]["audit_ready"] is False
    assert pf_empty["paired_recovery_audit"] == {}

    # 3. Dynamic public summary reflects non-conformant and UNKNOWN records accurately (UNKNOWN != conformant)
    fake_neg = {
        "ready": True,
        "executed_at_utc": "2026-12-25T02:02:45.966Z",
        "batches_count": 2,
        "total_probes": 10,
        "experiments": [
            {
                "exp_id": "P3d",
                "samples": 10,
                "known_samples": 6,
                "unknown_samples": 4,
                "conformant_count": 4,
                "match_rate": 4 / 6,
            }
        ],
    }
    (tmp_path / "public_ipv6_neg.json").write_text(json.dumps(fake_neg), encoding="utf-8")
    pub_mut = client.get("/api/public?redact=true").json()
    c_mut = pub_mut["combined_regular_summary"]
    assert c_mut["total_probes"] == 120
    assert c_mut["known_samples"] == 86
    assert c_mut["conformant_samples"] == 84
    assert c_mut["non_conformant_samples"] == 2
    assert c_mut["unknown_samples"] == 34


def test_vue_views_have_no_hardcoded_experiment_totals():
    algo_src = (ROOT / "frontend/src/views/AlgoLabView.vue").read_text(encoding="utf-8")
    live_src = (ROOT / "frontend/src/views/LivePubView.vue").read_text(encoding="utf-8")
    for forbidden in ("13,940", "13,260", "680 组", "288 次", "928 MiB", "< 64 MiB", "32 / 32", "48/64"):
        assert forbidden not in algo_src, f"Hardcoded metric {forbidden!r} still in AlgoLabView.vue"
    for forbidden in ("130 次", "97/97", "33 次", "36 组双栈探测", "高危 w=5"):
        assert forbidden not in live_src, f"Hardcoded metric {forbidden!r} still in LivePubView.vue"
