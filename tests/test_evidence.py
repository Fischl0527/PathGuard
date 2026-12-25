"""Verify dual-stack controls, public decisions and archived evidence."""
import json
from pathlib import Path
import sys

import pytest
from pathguard.config_model import ConfigSnapshot, predict_case
from pathguard.diagnoser import diagnose_scenario
from pathguard.diff_engine import summarize_records
from pathguard.intent import load_intent
from pathguard.models import ProbeRecord
from pathguard.planner import active_cases, build_test_plan, dual_stack_pairs, with_auth_controls
from pathguard.public_eval import classify_public_obs, read_public_archive, score_experiment

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "experiments"))
import run_iso
from ext_mutations import build_ext_scenarios
from mutations import build_scenarios


def test_controls_preserve_main_plan():
    main = active_cases(build_test_plan(load_intent(ROOT / "config/intent.yaml")))
    extended = with_auth_controls(main)
    assert len(main) == 36 and len(extended) == len({c.case_id for c in extended}) == 40
    assert with_auth_controls(extended) == extended
    assert len(dual_stack_pairs(extended)) == 20
    for item in extended[36:]:
        assert item.expected == "DENY"
        assert (item.role, item.service_id, item.ingress) == ("authorized_admin", "admin", "proxy_overlay")
        assert run_iso.lab_headers(item) != run_iso.CLIENT_META[item.role]["headers"]
        assert bool(run_iso.lab_headers(item)) == (item.auth_state == "invalid")


@pytest.mark.parametrize("state", ["timeout", "unreachable", "refused"])
@pytest.mark.parametrize("health", [True, None, False])
def test_transport_failure_is_not_a_policy_verdict(state, health):
    assert classify_public_obs(dict(tcp_status=state, http_status=None), expected="DENY",
                               kind="win_to_ecs_adm", health_ok=health) == "UNKNOWN"


def test_partial_evidence():
    def verdict(code, service=None):
        return classify_public_obs(dict(tcp_status="ok", http_status=code, response_service_id=service),
                                    expected="ALLOW", kind="cf_v4_pub", health_ok=True)
    assert verdict(200, "admin") == "WRONG_SERVICE"
    assert verdict(200, "public") == "ALLOW"
    assert verdict(403) == "DENY_EVIDENCED"
    assert verdict(504) == verdict(404) == verdict(200) == "UNKNOWN"
    rows = [dict(observed=verdict(code), duration_ms=10) for code in (403, 504)]
    exp = score_experiment({"expected": "DENY"}, rows)
    assert exp["conformant"] is None and exp["known_samples"] == exp["unknown_samples"] == 1
    assert exp["match_rate"] == 1 and exp["observed_summary"] == "PARTIAL"
    assert score_experiment({"expected": "NA"}, [])["match_rate"] is None


def test_same_port_distinct_families():
    spec = build_ext_scenarios()["E15"]
    cases = [c for c in build_test_plan(load_intent(ROOT / "config/intent.yaml")) if c.rule_id == "I04"]
    reasons = []
    for case in cases:
        reasons.append(predict_case(case, ConfigSnapshot(nginx_conf=spec.nginx_conf),
                                    src_ip=run_iso.CLIENT_META[case.role][case.ip_family],
                                    iifname="eth_pub", target_port=8091)[1])
    assert reasons == ["nginx_allow:public", "nginx_wrong_upstream:admin"]


def test_public_replay():
    data = read_public_archive(ROOT / "results/raw/public_main")
    exps = data["experiments"]
    assert sum(e["known_samples"] for e in exps) == 80
    assert sum(e["unknown_samples"] for e in exps) == 30
    assert {e["exp_id"] for e in exps if e["observed_summary"] == "UNKNOWN"} == {"P1b", "P2b", "P4-Alt"}
    assert all(e["match_rate"] is None and e["conformant"] is None for e in exps if not e["known_samples"])
    assert sum(not r["conformant"] for r in data["p6_config_ab"]) == 3


def test_local_capture():
    capture = json.loads((ROOT / "results/processed/auth_loopback.json").read_text(encoding="utf-8"))
    assert [s["stage"] for s in capture["stages"]] == ["reference", "policy_change", "restored"]
    for stage in capture["stages"]:
        changed = stage["stage"] == "policy_change"
        conf = (build_ext_scenarios()["E03"] if changed else build_scenarios()["C01"]).nginx_conf
        records = [ProbeRecord(**r) for r in stage["records"]]
        assert len(records) == 6
        assert all(r.server_log_hit == (r.http_status == 200) for r in records)
        summary = summarize_records(records)
        assert summary["comparable_dual_stack_pairs"] == 3 and not summary["unknown_cases"]
        assert summary["leak_count"] == (4 if changed else 0)
        diag = diagnose_scenario("local", records, snapshot=ConfigSnapshot(nginx_conf=conf))
        assert diag.top1 == ("reverse_proxy_config" if changed else None)


def test_regression_certificate_and_cost():
    from verify_regression import audit
    result = audit()
    assert len(result["required"]) == 11
    assert len(result["disjoint_witnesses"]) == 5
    assert result["minimum"] == 16 and result["solutions"] == 64
    assert result["deletion_checks"] == {
        "per_round": 1024,
        "total_across_rounds": 3072,
        "removable_count": 0,
        "min_missed": 1,
        "max_missed": 6,
    }
    for r in result["rounds"]:
        assert (r["status_only"], r["with_identity"]) == (38, 40)
        assert r["full_timeouts"] == 608 and r["timeouts_per_suite"] == [390]
        assert r["min_seconds"] <= r["example_seconds"] <= r["max_seconds"] < r["full_seconds"]


def test_workbench_separates_auth_from_original_extension():
    from fastapi.testclient import TestClient
    from pathguard.web_api import app
    with TestClient(app) as client:
        ext = client.get("/api/diagnostics/ext").json()
        assert len(ext["ext"]["scenarios"]) == 18
        assert [s["violations"] for s in ext["auth"]["stages"]] == [0, 4, 0]
        summary = client.get("/api/public").json()
        assert summary["scoring"] == "response_evidence_v2"
        assert sum(e["unknown_samples"] for e in summary["experiments"]) == 30


def test_five_node_records():
    from verify_five import extension
    record = extension()
    assert record["original_matches"] == 17
    assert record["extended_matches"] == record["top1"] == 18
    assert record["changed"] == ["E03"]
    assert record["rows"] == 1160 and record["serial"] == 116
    assert record["fixes"] == {"M01": [39, 40], "M17": [37, 40], "M29": [34, 40], "M37": [39, 40]}


def test_replay_diagnoses_from_five_node_archive():
    from verify_five import RAW, RESULTS, read, rows
    archive = read(RESULTS / "processed/diag_auth_ext.json")
    base = {c.case_id for c in active_cases(build_test_plan(load_intent(ROOT / "config/intent.yaml")))}
    controls = build_ext_scenarios()
    for entry in archive["scenarios"]:
        sid = entry["scenario_id"]
        records = [ProbeRecord(**r) for r in rows(RAW / archive["run_id"] / (sid + ".jsonl"))]
        cfg = controls[sid]
        snapshot = ConfigSnapshot(nft_ruleset=cfg.origin_nft + "\n" + cfg.edge_nft,
                                  nginx_conf=cfg.nginx_conf, service_binds=dict(cfg.service_binds),
                                  include_nat_forward=True)
        for r in records:
            r.scenario_id = "replay"
        original = [rec for rec in records if rec.case_id in base]
        assert len(original) == 36 and len(records) == 40
        for prefix, group in [("base_", original), ("", records)]:
            prediction = diagnose_scenario("replay", group, snapshot=snapshot)
            assert sorted(prediction.predicted_layers) == entry[prefix + "predicted_layers"]
        if sid == "E11":
            assert all(not r.health_ok and r.observed == "UNKNOWN" for r in records)
            assert prediction.top1 == "service_binding"


def test_counter_aliases_preserve_distinct_tables():
    template = """table inet NAME {
 chain input {
  tcp dport 8081 counter packets 1 bytes 60 accept
 }
}
"""
    sample = template.replace("NAME", "first") + template.replace("NAME", "second")
    counters = run_iso.extract_rule_counters(sample)
    assert len(counters) == 2
    hits = run_iso.diff_counters(sample, sample.replace("packets 1", "packets 2"), "origin")
    assert {h["chain"] for h in hits} == {"input", "second.input"}
    assert len(hits) == 2 and all(h["delta_packets"] == 1 for h in hits)


def test_worker_budget_by_role():
    from verify_regression import audit
    selected = audit()["example"]
    assert selected == json.loads((ROOT / "config/regression16.json").read_text(encoding="utf-8"))
    plan = active_cases(build_test_plan(load_intent(ROOT / "config/intent.yaml")))
    assert run_iso.allocate_workers(plan) == {r: 4 for r in run_iso.CLIENT_META}
    subset = [c for c in plan if c.case_id in selected]
    assert run_iso.allocate_workers(subset) == {"public_client": 6, "internal_client": 3, "authorized_admin": 3}
    for size in range(len(plan) + 1):
        share = run_iso.allocate_workers(plan[:size])
        assert sum(share.values()) == min(12, size)
        for role, slots in share.items():
            jobs = sum(c.role == role for c in plan[:size])
            assert int(jobs > 0) <= slots <= jobs


def test_preserve_primary_results_for_subset(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["run_iso", "--case-list", "config/regression16.json"])
    with pytest.raises(SystemExit) as err:
        run_iso.main()
    assert err.value.code == 2


def test_five_timing():
    from fastapi.testclient import TestClient
    from pathguard.web_api import app
    from verify_five import comparison
    groups = comparison()
    with TestClient(app) as client:
        result = client.get("/api/diagnostics/ext").json()["retest"]
    assert groups == result["comparison"]
    assert result["extension"]["extended_matches"] == 18
    for key, size in [("main", 5184), ("short", 2304), ("balanced", 2304)]:
        run = groups[key]
        assert run["requests"] == size and not any(run["changes"].values())
        assert len(run["rounds"]) == 3
        for batch in run["rounds"]:
            assert (batch["detected"], batch["controls"]) == (40, 0)
            timeouts = batch["timeouts_by_role"]
            assert timeouts["public_client"] == (260 if key == "main" else 259)
            assert sum(timeouts.values()) == (608 if key == "main" else 390)
    assert groups["balanced"]["workers"] == {"public_client": 6, "internal_client": 3, "authorized_admin": 3}
    assert groups["vs_full_pct"] == 14.88 and groups["vs_short_pct"] == 13.17
