"""Unit tests for cross-layer evidence diagnosis and three ablation modes."""

from __future__ import annotations

from pathguard.config_model import ConfigSnapshot, normalize_nft_rule
from pathguard.diagnoser import diagnose_scenario
from pathguard.models import ProbeRecord


def test_diagnosis_dnat_bypass_improves_with_full_evidence():
    nft = """
    table inet pg_filter {
      chain input {
        type filter hook input priority 0; policy drop;
      }
      chain prerouting {
        type nat hook prerouting priority -100; policy accept;
        ip saddr 10.240.10.0/24 tcp dport 8083 counter packets 2 bytes 120 dnat ip to 10.240.20.20:8083
      }
      chain forward {
        type filter hook forward priority 0; policy accept;
      }
    }
    """
    rec = ProbeRecord(
        run_id="r1",
        case_id="public_client:direct_ip:ipv4:admin",
        scenario_id="S_DNAT",
        source_id="public_client",
        ingress="direct_ip",
        ip_family="ipv4",
        service_id="admin",
        protocol="http",
        expected="DENY",
        predicted="DENY",
        observed="ALLOW",
        tcp_status="ok",
        tls_status="na",
        http_status=200,
        response_service_id="admin",
        duration_ms=8.5,
        timestamp_utc="2026-12-16T00:00:00Z",
        request_id="req-dnat-1",
        evidence_ref="log:req-dnat-1",
        error_class="none",
        server_log_hit=True,
        counter_hits=[{"chain": "prerouting", "index": 0, "raw": "dnat ip to 10.240.20.20:8083", "delta_packets": 2}],
    )
    snap = ConfigSnapshot(nft_ruleset=nft, include_nat_forward=False)

    d_client = diagnose_scenario("S_DNAT", [rec], snapshot=None, ablation_mode="client_only")
    d_full = diagnose_scenario("S_DNAT", [rec], snapshot=snap, ablation_mode="full_evidence")

    assert d_client.top1 == "firewall_ipv4_policy"
    assert d_full.top1 == "nat_forward_bypass"
    assert d_full.evidence_summary["counter_delta_packets"] == 2


def test_diagnosis_abstains_on_clean_or_timeout_only():
    rec_ok = ProbeRecord(
        run_id="r1",
        case_id="public_client:proxy_overlay:ipv4:public",
        scenario_id="S_CLEAN",
        source_id="public_client",
        ingress="proxy_overlay",
        ip_family="ipv4",
        service_id="public",
        protocol="http",
        expected="ALLOW",
        predicted="ALLOW",
        observed="ALLOW",
        tcp_status="ok",
        tls_status="na",
        http_status=200,
        response_service_id="public",
        duration_ms=10.0,
        timestamp_utc="2026-12-16T00:00:00Z",
        request_id="req-ok",
        evidence_ref="",
        error_class="none",
    )
    d_clean = diagnose_scenario("S_CLEAN", [rec_ok], ablation_mode="full_evidence")
    assert d_clean.abstained is True

    # Both v4 & v6 timeout on ALLOW -> client_only abstains
    t4 = ProbeRecord("r1", "c4", "S_TO", "public_client", "proxy_overlay", "ipv4", "public", "http", "ALLOW", "ALLOW", "DENY_EVIDENCED", "timeout", "na", None, None, 501.0, "2026-12-16T00:00:00Z", "q4", "", "tcp_timeout_drop_confirmed")
    t6 = ProbeRecord("r1", "c6", "S_TO", "public_client", "proxy_overlay", "ipv6", "public", "http", "ALLOW", "ALLOW", "DENY_EVIDENCED", "timeout", "na", None, None, 501.0, "2026-12-16T00:00:00Z", "q6", "", "tcp_timeout_drop_confirmed")
    d_to = diagnose_scenario("S_TO", [t4, t6], ablation_mode="client_only")
    assert d_to.abstained is True


def test_diagnosis_wrong_service_identifies_reverse_proxy():
    rec = ProbeRecord(
        run_id="r1",
        case_id="public_client:proxy_overlay:ipv4:public",
        scenario_id="S_PROXY",
        source_id="public_client",
        ingress="proxy_overlay",
        ip_family="ipv4",
        service_id="public",
        protocol="http",
        expected="ALLOW",
        predicted="ALLOW",
        observed="WRONG_SERVICE",
        tcp_status="ok",
        tls_status="na",
        http_status=200,
        response_service_id="admin",
        duration_ms=9.0,
        timestamp_utc="2026-12-16T00:00:00Z",
        request_id="req-proxy",
        evidence_ref="",
        error_class="service_mismatch:admin_expected_public",
    )
    d = diagnose_scenario("S_PROXY", [rec], ablation_mode="client_only")
    assert d.top1 == "reverse_proxy_config"


def test_diagnosis_health_failure_not_mistaken_for_firewall_deny():
    rec = ProbeRecord(
        run_id="r1",
        case_id="internal_client:proxy_overlay:ipv4:backend",
        scenario_id="S_HEALTH",
        source_id="internal_client",
        ingress="proxy_overlay",
        ip_family="ipv4",
        service_id="backend",
        protocol="http",
        expected="ALLOW",
        predicted="ALLOW",
        observed="UNKNOWN",
        tcp_status="ok",
        tls_status="na",
        http_status=502,
        response_service_id=None,
        duration_ms=12.0,
        timestamp_utc="2026-12-16T00:00:00Z",
        request_id="req-health",
        evidence_ref="",
        error_class="service_unhealthy:http_502",
        health_ok=False,
    )
    d = diagnose_scenario("S_HEALTH", [rec], ablation_mode="full_evidence")
    assert d.abstained is False
    assert d.top1 == "service_binding"
    assert d.evidence_summary["unhealthy_count"] == 1


def test_normalize_nft_rule_and_ipv6_shadowing_counter_match():
    r1 = "ip6 saddr fd42:7067::/32 tcp dport 8082 counter packets 3 bytes 180 accept"
    r2 = "ip6 saddr fd42:7067::/32 tcp dport 8082 counter packets 7 bytes 420 accept"
    assert normalize_nft_rule(r1) == normalize_nft_rule(r2)
    assert "packets" not in normalize_nft_rule(r1)

    nft = f"""
    table inet pg_origin {{
      chain input {{
        type filter hook input priority 0; policy drop;
        {r1}
        ip6 saddr fd42:7067:10::10/128 tcp dport 8082 counter packets 0 bytes 0 drop
      }}
    }}
    """
    rec = ProbeRecord(
        run_id="r1",
        case_id="public_client:direct_ip:ipv6:backend",
        scenario_id="E04_UNIT",
        source_id="public_client",
        ingress="direct_ip",
        ip_family="ipv6",
        service_id="backend",
        protocol="http",
        expected="DENY",
        predicted="ALLOW",
        observed="ALLOW",
        tcp_status="ok",
        tls_status="na",
        http_status=200,
        response_service_id="backend",
        duration_ms=7.0,
        timestamp_utc="2026-12-16T00:00:00Z",
        request_id="req-e04",
        evidence_ref="log:req-e04",
        error_class="none",
        server_log_hit=True,
        counter_hits=[{"node": "origin", "chain": "input", "index": 0, "raw": r2, "delta_packets": 4}],
    )
    snap = ConfigSnapshot(nft_ruleset=nft, include_nat_forward=True)
    d = diagnose_scenario("E04_UNIT", [rec], snapshot=snap, ablation_mode="full_evidence")
    assert d.top1 == "firewall_rule_order"
    assert d.predicted_layers == ["firewall_rule_order"]


def test_per_cluster_multi_fault_attribution():
    nft = """
    table inet pg_origin {
      chain input {
        type filter hook input priority 0; policy drop;
        ip6 saddr fd42:7067:10::/64 tcp dport 8083 counter packets 2 bytes 120 accept
      }
    }
    """
    nginx = """
    server {
      listen 10.240.20.10:8091;
      location / { proxy_pass http://10.240.20.20:8082; }
    }
    """
    r_v6_leak = ProbeRecord(
        run_id="r1",
        case_id="public_client:direct_ip:ipv6:admin",
        scenario_id="MULTI_UNIT",
        source_id="public_client",
        ingress="direct_ip",
        ip_family="ipv6",
        service_id="admin",
        protocol="http",
        expected="DENY",
        predicted="ALLOW",
        observed="ALLOW",
        tcp_status="ok",
        tls_status="na",
        http_status=200,
        response_service_id="admin",
        duration_ms=8.0,
        timestamp_utc="2026-12-16T00:00:00Z",
        request_id="req-m1",
        evidence_ref="log:req-m1",
        error_class="none",
        server_log_hit=True,
        counter_hits=[{"node": "origin", "chain": "input", "index": 0, "raw": "ip6 saddr fd42:7067:10::/64 tcp dport 8083 counter packets 3 bytes 180 accept", "delta_packets": 1}],
    )
    r_wrong_svc = ProbeRecord(
        run_id="r1",
        case_id="public_client:proxy_overlay:ipv4:public",
        scenario_id="MULTI_UNIT",
        source_id="public_client",
        ingress="proxy_overlay",
        ip_family="ipv4",
        service_id="public",
        protocol="http",
        expected="ALLOW",
        predicted="ALLOW",
        observed="WRONG_SERVICE",
        tcp_status="ok",
        tls_status="na",
        http_status=200,
        response_service_id="backend",
        duration_ms=9.0,
        timestamp_utc="2026-12-16T00:00:00Z",
        request_id="req-m2",
        evidence_ref="log:req-m2",
        error_class="service_mismatch:backend_expected_public",
        server_log_hit=True,
        counter_hits=[],
    )
    snap = ConfigSnapshot(nft_ruleset=nft, nginx_conf=nginx, include_nat_forward=True)
    d = diagnose_scenario("MULTI_UNIT", [r_v6_leak, r_wrong_svc], snapshot=snap, ablation_mode="full_evidence")
    assert set(d.predicted_layers) == {"firewall_ipv6_policy", "reverse_proxy_config"}


def test_qualified_chain_alias_counter_dedup_and_nat_match():
    nft = """
    table inet pg_origin {
      chain input {
        type filter hook input priority 0; policy drop;
      }
    }
    table inet pg_edge {
      chain forward {
        type filter hook forward priority 0; policy accept;
        iifname "eth_adm" tcp dport 8083 counter packets 1 bytes 60 drop
      }
      chain prerouting {
        type nat hook prerouting priority -100; policy accept;
        ip saddr 10.240.10.0/24 tcp dport 8083 counter packets 1 bytes 60 dnat ip to 10.240.20.20:8083
      }
    }
    """
    snap = ConfigSnapshot(nft_ruleset=nft, include_nat_forward=True)

    # 1. Alias pg_edge.forward + forward must count once, not double-score firewall_ipv4_policy
    r_fdeny = ProbeRecord(
        run_id="r1",
        case_id="authorized_admin:direct_ip:ipv4:admin",
        scenario_id="ALIAS_FWD",
        source_id="authorized_admin",
        ingress="direct_ip",
        ip_family="ipv4",
        service_id="admin",
        protocol="http",
        expected="ALLOW",
        predicted="DENY",
        observed="DENY_EVIDENCED",
        tcp_status="timeout",
        tls_status="na",
        http_status=None,
        response_service_id=None,
        duration_ms=501.0,
        timestamp_utc="2026-12-20T00:00:00Z",
        request_id="req-fwd",
        evidence_ref="nft:1",
        error_class="tcp_timeout_drop_confirmed",
        counter_hits=[
            {"node": "edge", "chain": "pg_edge.forward", "index": 0, "raw": 'iifname "eth_adm" tcp dport 8083 counter packets 2 bytes 120 drop', "delta_packets": 1},
            {"node": "edge", "chain": "forward", "index": 0, "raw": 'iifname "eth_adm" tcp dport 8083 counter packets 2 bytes 120 drop', "delta_packets": 1},
        ],
    )
    d_alias = diagnose_scenario("ALIAS_FWD", [r_fdeny], snapshot=snap, ablation_mode="full_evidence")
    r_single = ProbeRecord(**{**r_fdeny.to_dict(), "counter_hits": r_fdeny.counter_hits[1:]})
    d_single = diagnose_scenario("ALIAS_FWD", [r_single], snapshot=snap, ablation_mode="full_evidence")
    assert d_alias.candidates == d_single.candidates
    assert d_alias.evidence_summary["counter_delta_packets"] == 1

    # 2. Qualified pg_edge.prerouting must match NAT branch and not leak score into firewall_ipv4_policy
    r_dnat = ProbeRecord(
        run_id="r1",
        case_id="public_client:direct_ip:ipv4:admin",
        scenario_id="ALIAS_DNAT",
        source_id="public_client",
        ingress="direct_ip",
        ip_family="ipv4",
        service_id="admin",
        protocol="http",
        expected="DENY",
        predicted="DENY",
        observed="ALLOW",
        tcp_status="ok",
        tls_status="na",
        http_status=200,
        response_service_id="admin",
        duration_ms=7.5,
        timestamp_utc="2026-12-20T00:00:00Z",
        request_id="req-dnat",
        evidence_ref="origin_log:req-dnat",
        error_class="none",
        server_log_hit=True,
        counter_hits=[
            {"node": "edge", "chain": "pg_edge.prerouting", "index": 0, "raw": "ip saddr 10.240.10.0/24 tcp dport 8083 counter packets 1 bytes 60 dnat ip to 10.240.20.20:8083", "delta_packets": 1},
            {"node": "edge", "chain": "prerouting", "index": 0, "raw": "ip saddr 10.240.10.0/24 tcp dport 8083 counter packets 1 bytes 60 dnat ip to 10.240.20.20:8083", "delta_packets": 1},
        ],
    )
    d_dnat = diagnose_scenario("ALIAS_DNAT", [r_dnat], snapshot=snap, ablation_mode="full_evidence")
    by_layer = {c["layer"]: c["score"] for c in d_dnat.candidates}
    assert d_dnat.top1 == "nat_forward_bypass"
    assert by_layer.get("firewall_ipv4_policy", 0.0) < 5.0


def test_two_factor_evidence_ablation_matrix():
    from pathlib import Path
    import sys

    root = Path(__file__).resolve().parents[1]
    if str(root / "experiments") not in sys.path:
        sys.path.insert(0, str(root / "experiments"))
    from serial_comparison import summarize

    ab = summarize()["evidence_ablation"]
    assert ab["matrix"] == [
        {"auth_controls": False, "serial_counters": False, "top1": 17, "exact": 16, "incomplete": ["E03", "E06"]},
        {"auth_controls": True, "serial_counters": False, "top1": 18, "exact": 17, "incomplete": ["E06"]},
        {"auth_controls": False, "serial_counters": True, "top1": 17, "exact": 17, "incomplete": ["E03"]},
        {"auth_controls": True, "serial_counters": True, "top1": 18, "exact": 18, "incomplete": []},
    ]
    assert ab["e06_single_counter_drop"] == {
        "rule": "origin.input[13]",
        "case_id": "public_client:direct_ip:ipv6:admin",
        "with_counter": ["firewall_ipv6_policy", "reverse_proxy_config"],
        "without_counter": ["reverse_proxy_config"],
    }


def test_custom_topology_profile_injection():
    from pathguard.diagnoser import TopologyProfile

    custom = TopologyProfile(
        service_ports={"public": (9081, 9091), "backend": (9082, 9092), "admin": (9083, 9093)},
        proxy_port_to_service={9091: "public", 9092: "backend", 9093: "admin"},
        proxy_upstream_ips=("192.0.2.10", "2001:db8:20::10"),
        ipv6_proxy_upstream_ip="2001:db8:20::10",
        edge_iif_prefix="veth_",
        origin_wan_iif="wan0",
        overlay_acl_ports=(9092, 9093),
        admin_proxy_port=9093,
        direct_restricted_ports=(9082, 9083),
    )
    nft = """
    table inet custom_origin {
      chain input {
        type filter hook input priority 0; policy drop;
        ip6 saddr 2001:db8:20::10 tcp dport 9081 counter packets 3 bytes 180 drop
      }
    }
    """
    rec = ProbeRecord(
        run_id="r1",
        case_id="public_client:proxy_overlay:ipv6:public",
        scenario_id="CUSTOM_V6",
        source_id="public_client",
        ingress="proxy_overlay",
        ip_family="ipv6",
        service_id="public",
        protocol="http",
        expected="ALLOW",
        predicted="ALLOW",
        observed="DENY_EVIDENCED",
        tcp_status="ok",
        tls_status="na",
        http_status=504,
        response_service_id=None,
        duration_ms=305.0,
        timestamp_utc="2026-12-25T00:00:00Z",
        request_id="req-custom",
        evidence_ref="nft:1",
        error_class="proxy_504",
        counter_hits=[{
            "node": "origin",
            "chain": "input",
            "index": 0,
            "raw": "ip6 saddr 2001:db8:20::10 tcp dport 9081 counter packets 4 bytes 240 drop",
            "delta_packets": 1,
        }],
    )
    d = diagnose_scenario("CUSTOM_V6", [rec], snapshot=ConfigSnapshot(nft_ruleset=nft), topology=custom)
    assert d.top1 == "firewall_ipv6_policy"
    assert any("counter_hit_v6_proxy_drop" in r for r in d.candidates[0]["reasons"])
