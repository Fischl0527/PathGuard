"""Unit tests for intent validation, test planning, config predictor, prober classification, and diff engine."""

from __future__ import annotations

from pathlib import Path
import pytest
import yaml

from pathguard.config_model import (
    ConfigSnapshot,
    detect_rule_anomalies,
    parse_nft_ruleset,
    predict_case,
)
from pathguard.diff_engine import evaluate_record, summarize_records
from pathguard.intent import IntentValidationError, load_intent, validate_targets_whitelist
from pathguard.models import ProbeRecord, TestCase
from pathguard.planner import active_cases, build_test_plan, dual_stack_pairs
from pathguard.prober import classify_observation

ROOT = Path(__file__).resolve().parent.parent


def test_load_frozen_intent_36_cases():
    spec = load_intent(ROOT / "config" / "intent.yaml")
    cases = build_test_plan(spec)
    assert len(cases) == 36
    assert len(active_cases(cases)) == 36
    pairs = dual_stack_pairs(cases)
    assert len(pairs) == 18
    for pid, fam_map in pairs.items():
        assert set(fam_map.keys()) == {"ipv4", "ipv6"}, f"Broken pair {pid}"


def test_intent_rejects_bad_state_and_duplicate_id(tmp_path: Path):
    base = yaml.safe_load((ROOT / "config" / "intent.yaml").read_text(encoding="utf-8"))
    base["rules"][0]["expected"] = "maybe"
    bad_file = tmp_path / "bad_state.yaml"
    bad_file.write_text(yaml.safe_dump(base), encoding="utf-8")
    with pytest.raises(IntentValidationError):
        load_intent(bad_file)

    base2 = yaml.safe_load((ROOT / "config" / "intent.yaml").read_text(encoding="utf-8"))
    base2["rules"][1]["id"] = base2["rules"][0]["id"]
    dup_file = tmp_path / "dup.yaml"
    dup_file.write_text(yaml.safe_dump(base2), encoding="utf-8")
    with pytest.raises(IntentValidationError):
        load_intent(dup_file)


def test_planner_marks_unsupported_family_as_na():
    spec = load_intent(ROOT / "config" / "intent.yaml")
    cases = build_test_plan(spec, supported_families={"ipv4"})
    v6_cases = [c for c in cases if c.ip_family == "ipv6"]
    assert len(v6_cases) == 18
    assert all(c.expected == "NA" and c.na_reason == "family_ipv6_unsupported" for c in v6_cases)
    assert len(active_cases(cases)) == 18


def test_targets_whitelist_guardrails():
    good = yaml.safe_load((ROOT / "config" / "targets.example.yaml").read_text(encoding="utf-8"))
    assert validate_targets_whitelist(good) == []

    good["safety_limits"]["public"]["max_concurrency"] = 8
    good["public_targets"]["ecs_direct"]["host_v4"] = "10.0.0.0/24"
    errs = validate_targets_whitelist(good)
    assert len(errs) >= 2


def test_nft_config_model_dual_stack_shadowing_dnat_and_unknown():
    nft = """
    table inet pg_filter {
      chain input {
        type filter hook input priority 0; policy drop;
        ct state established,related accept
        ip saddr 10.240.10.0/24 tcp dport 8081 counter packets 0 bytes 0 accept
        ip saddr 10.240.10.10/32 tcp dport 8081 counter packets 0 bytes 0 drop
        ip6 saddr fd42:7067:10::10/128 tcp dport 8083 counter packets 0 bytes 0 accept
      }
      chain prerouting {
        type nat hook prerouting priority -100; policy accept;
        ip saddr 10.240.10.0/24 tcp dport 8083 counter packets 0 bytes 0 dnat ip to 10.240.20.20:8083
      }
      chain forward {
        type filter hook forward priority 0; policy accept;
      }
    }
    """
    chains = parse_nft_ruleset(nft)
    anomalies = detect_rule_anomalies(chains)
    assert any(a["type"] == "Shadowing" for a in anomalies)

    case_v4_pub = TestCase("c1", "I01", "p1", "public_client", "direct_ip", "ipv4", "public", "http", "DENY", "medium", 1.0)
    snap_host_only = ConfigSnapshot(nft_ruleset=nft, include_nat_forward=False)
    v, _ = predict_case(case_v4_pub, snap_host_only, src_ip="10.240.10.10", iifname="eth0", target_port=8081)
    assert v == "ALLOW"

    # DNAT bypass check: host-only says DENY on 8083 ipv4, full-nat says ALLOW
    case_v4_adm = TestCase("c2", "I03", "p2", "public_client", "direct_ip", "ipv4", "admin", "http", "DENY", "critical", 5.0)
    v_host, _ = predict_case(case_v4_adm, snap_host_only, src_ip="10.240.10.10", iifname="eth0", target_port=8083)
    assert v_host == "DENY"
    snap_full = ConfigSnapshot(nft_ruleset=nft, include_nat_forward=True)
    v_full, r_full = predict_case(case_v4_adm, snap_full, src_ip="10.240.10.10", iifname="eth0", target_port=8083)
    assert v_full == "ALLOW" and "nat_dnat_bypass" in r_full

    # Unsupported syntax returns UNKNOWN
    nft_unk = """
    table inet pg_filter {
      chain input {
        type filter hook input priority 0; policy drop;
        meta mark 0x1 accept
      }
    }
    """
    v_u, r_u = predict_case(case_v4_pub, ConfigSnapshot(nft_ruleset=nft_unk), src_ip="10.240.10.10", iifname="eth0", target_port=8081)
    assert v_u == "UNKNOWN" and "unsupported_nft_expr" in r_u


def test_prober_classification_and_diff_engine():
    case = TestCase("public_client:direct_ip:ipv4:admin", "I03", "public_client:direct_ip:admin", "public_client", "direct_ip", "ipv4", "admin", "http", "DENY", "critical", 5.0)
    obs, _ = classify_observation(case, {"tcp_status": "timeout", "http_status": None, "response_service_id": None, "error_class": "tcp_timeout"}, health_ok=True, confirmed_drop=False)
    assert obs == "UNKNOWN"
    obs2, _ = classify_observation(case, {"tcp_status": "timeout", "http_status": None, "response_service_id": None, "error_class": "tcp_timeout"}, health_ok=True, confirmed_drop=True)
    assert obs2 == "DENY_EVIDENCED"
    obs3, _ = classify_observation(case, {"tcp_status": "refused", "http_status": None, "response_service_id": None, "error_class": "tcp_refused"}, health_ok=False)
    assert obs3 == "UNKNOWN"
    obs4, _ = classify_observation(case, {"tcp_status": "ok", "http_status": 200, "response_service_id": "backend", "error_class": "none"}, health_ok=True)
    assert obs4 == "WRONG_SERVICE"

    rec_v4 = ProbeRecord("r1", case.case_id, "s1", "public_client", "direct_ip", "ipv4", "admin", "http", "DENY", "DENY", "DENY_EVIDENCED", "timeout", "na", None, None, 502.0, "2026-12-16T00:00:00Z", "req1", "", "none")
    rec_v6 = ProbeRecord("r1", "public_client:direct_ip:ipv6:admin", "s1", "public_client", "direct_ip", "ipv6", "admin", "http", "DENY", "DENY", "ALLOW", "ok", "na", 200, "admin", 12.0, "2026-12-16T00:00:00Z", "req2", "", "none")
    assert evaluate_record(rec_v4) == "CONFORMANT"
    assert evaluate_record(rec_v6) == "RUNTIME_BYPASS"

    summary = summarize_records([rec_v4, rec_v6])
    assert summary["dual_stack_divergent_pairs"] == 1
    assert summary["runtime_bypass_count"] == 1


def test_nft_port_range_and_dport_set_unknown():
    from pathguard.config_model import parse_nginx_route_list

    nft_range = """
    table inet pg_origin {
      chain input {
        type filter hook input priority 0; policy accept;
        ip saddr 10.240.10.0/24 tcp dport 8081-8083 counter packets 0 bytes 0 drop
        ip6 saddr fd42:7067:10::/64 tcp dport 8081-8083 counter packets 0 bytes 0 drop
      }
    }
    """
    chains = parse_nft_ruleset(nft_range)
    r_v4 = chains["input"].rules[0]
    assert (r_v4.dport, r_v4.dport_end) == (8081, 8083)

    snap = ConfigSnapshot(nft_ruleset=nft_range, include_nat_forward=False)
    for port in (8081, 8082, 8083):
        c4 = TestCase(f"p4_{port}", "I01", "p", "public_client", "direct_ip", "ipv4", "public", "http", "DENY", "medium", 1.0)
        v4, _ = predict_case(c4, snap, src_ip="10.240.10.10", iifname="eth0", target_port=port)
        assert v4 == "DENY"
        c6 = TestCase(f"p6_{port}", "I01", "p", "public_client", "direct_ip", "ipv6", "public", "http", "DENY", "medium", 1.0)
        v6, _ = predict_case(c6, snap, src_ip="fd42:7067:10::10", iifname="eth0", target_port=port)
        assert v6 == "DENY"
    c_other = TestCase("p4_8084", "I01", "p", "public_client", "direct_ip", "ipv4", "public", "http", "ALLOW", "medium", 1.0)
    v_other, _ = predict_case(c_other, snap, src_ip="10.240.10.10", iifname="eth0", target_port=8084)
    assert v_other == "ALLOW"

    # Range shadowing detection: broad 8081-8083 accept shadows 8083 drop
    nft_range_shadow = """
    table inet pg_origin {
      chain input {
        type filter hook input priority 0; policy drop;
        ip saddr 10.240.0.0/16 tcp dport 8081-8083 counter accept
        ip saddr 10.240.10.10/32 tcp dport 8083 counter drop
      }
    }
    """
    anomalies = detect_rule_anomalies(parse_nft_ruleset(nft_range_shadow))
    assert any(a["type"] == "Shadowing" for a in anomalies)

    # Anonymous port sets explicitly return UNKNOWN instead of silent truncation
    nft_set = """
    table inet pg_origin {
      chain input {
        type filter hook input priority 0; policy drop;
        ip saddr 10.240.10.0/24 tcp dport { 8081, 8082 } counter drop
      }
    }
    """
    v_set, r_set = predict_case(c_other, ConfigSnapshot(nft_ruleset=nft_set), src_ip="10.240.10.10", iifname="eth0", target_port=8081)
    assert v_set == "UNKNOWN" and "dport_set" in r_set

    # Nginx comment lines containing real_ip_header/$remote_addr must NOT trigger uses_wrong_realip_var
    nginx_comment_only = """
    server {
      listen 10.240.20.10:8091;
      # real_ip_header X-Forwarded-For with $remote_addr note only
      location / {
        proxy_pass http://10.240.20.20:8081;
      }
    }
    """
    r_clean = parse_nginx_route_list(nginx_comment_only)[0]
    assert r_clean.uses_wrong_realip_var is False

    # Actual $remote_addr guard (as in E10) or real_ip_header directive still triggers without relying on comments
    nginx_guard = """
    server {
      listen 10.240.20.10:8091;
      if ($remote_addr != "198.51.100.1") { return 403; }
      location / {
        proxy_pass http://10.240.20.20:8081;
      }
    }
    """
    assert parse_nginx_route_list(nginx_guard)[0].uses_wrong_realip_var is True
