"""Independent frozen-algorithm extension suite (18 scenarios: E01-E14 + fresh holdout E15-E18).

Evaluates the frozen PathGuard diagnoser on:
  - 5 unseen single-fault configurations (E01-E05)
  - 5 multi-fault compound configurations (E06-E10, 2 fault layers each)
  - 4 network / service failure scenarios (E11-E14)
  - 4 fresh unseen holdout scenarios (E15-E18) added strictly after algorithm freeze
"""

from __future__ import annotations

from dataclasses import dataclass, field

from mutations import _clean_edge_nft, _clean_nginx_conf, _clean_origin_nft


@dataclass(frozen=True)
class ExtScenario:
    scenario_id: str
    category: str  # unseen_single | multi_fault | network_fault
    description: str
    origin_nft: str
    edge_nft: str
    nginx_conf: str
    service_binds: dict[str, str] = field(default_factory=lambda: {"public": "::", "backend": "::", "admin": "::"})
    stop_origin_svc: bool = False
    stop_nginx: bool = False
    true_layers: tuple[str, ...] = ()


def build_ext_scenarios() -> dict[str, ExtScenario]:
    base_orig = _clean_origin_nft()
    base_edge = _clean_edge_nft()
    base_ng = _clean_nginx_conf()

    items = [
        # --- 5 Unseen Single-Fault Scenarios ---
        ExtScenario(
            "E01", "unseen_single",
            "Unseen: IPv6 ULA /32 prefix too wide on origin admin 8083",
            _clean_origin_nft(extra_input_mid="        ip6 saddr fd42:7067::/32 tcp dport 8083 counter accept\n"),
            base_edge, base_ng,
            true_layers=("firewall_ipv6_policy",),
        ),
        ExtScenario(
            "E02", "unseen_single",
            "Unseen: Edge forward drops authorized_admin IPv4 to direct public 8081",
            base_orig,
            _clean_edge_nft(extra_forward='        ip saddr 10.240.40.10 tcp dport 8081 counter drop\n'),
            base_ng,
            true_layers=("firewall_ipv4_policy",),
        ),
        ExtScenario(
            "E03", "unseen_single",
            "Unseen: Nginx admin overlay drops X-Admin-Token check (token still required by intent)",
            base_orig, base_edge,
            _clean_nginx_conf(adm_require_token=False),
            true_layers=("reverse_proxy_config",),
        ),
        ExtScenario(
            "E04", "unseen_single",
            "Unseen: Rule order Shadowing on IPv6 (/32 accept shadows /128 drop on 8082)",
            _clean_origin_nft(
                extra_input_top="        ip6 saddr fd42:7067::/32 tcp dport 8082 counter accept\n        ip6 saddr fd42:7067:10::10/128 tcp dport 8082 counter drop\n"
            ),
            base_edge, base_ng,
            true_layers=("firewall_rule_order",),
        ),
        ExtScenario(
            "E05", "unseen_single",
            "Unseen: Public service binds loopback 127.0.0.1 only, breaking all proxy & direct",
            base_orig, base_edge, base_ng,
            service_binds={"public": "127.0.0.1", "backend": "::", "admin": "::"},
            true_layers=("service_binding",),
        ),

        # --- 5 Multi-Fault Compound Scenarios (2 simultaneous fault layers) ---
        ExtScenario(
            "E06", "multi_fault",
            "Compound: IPv6 admin leak (origin) + Nginx public proxy misrouted to backend",
            _clean_origin_nft(extra_input_mid="        ip6 saddr fd42:7067:10::/64 tcp dport 8083 counter accept\n"),
            base_edge,
            _clean_nginx_conf(pub_upstream_port=8082),
            true_layers=("firewall_ipv6_policy", "reverse_proxy_config"),
        ),
        ExtScenario(
            "E07", "multi_fault",
            "Compound: NAT DNAT bypass on 8083 + backend loopback bind 127.0.0.1",
            base_orig,
            _clean_edge_nft(
                nat_block="""
    chain prerouting {
        type nat hook prerouting priority -100; policy accept;
        ip saddr 10.240.10.0/24 tcp dport 8083 counter dnat ip to 10.240.20.20:8083
    }
    chain postrouting {
        type nat hook postrouting priority 100; policy accept;
        ip saddr 10.240.10.0/24 oifname "eth_srv" tcp dport 8083 counter masquerade
    }"""
            ),
            base_ng,
            service_binds={"public": "::", "backend": "127.0.0.1", "admin": "::"},
            true_layers=("nat_forward_bypass", "service_binding"),
        ),
        ExtScenario(
            "E08", "multi_fault",
            "Compound: Rule order Shadowing on 8082 + ICMPv6 ND drop breaking IPv6",
            _clean_origin_nft(
                drop_icmpv6_nd=True,
                extra_input_top="        ip saddr 10.240.0.0/16 tcp dport 8082 counter accept\n        ip saddr 10.240.10.10/32 tcp dport 8082 counter drop\n",
            ),
            base_edge, base_ng,
            true_layers=("firewall_rule_order", "firewall_ipv6_policy"),
        ),
        ExtScenario(
            "E09", "multi_fault",
            "Compound: Nginx missing deny all on 8092 + edge iif_adm drop on 8093",
            base_orig,
            _clean_edge_nft(extra_input='        iifname "eth_adm" tcp dport 8093 counter drop\n'),
            _clean_nginx_conf(back_deny_all=False),
            true_layers=("reverse_proxy_config", "firewall_ipv4_policy"),
        ),
        ExtScenario(
            "E10", "multi_fault",
            "Compound: NAT IPv6 DNAT bypass on 8083 + Nginx real_ip $remote_addr mismatch",
            base_orig,
            _clean_edge_nft(
                nat_block="""
    chain prerouting {
        type nat hook prerouting priority -100; policy accept;
        ip6 saddr fd42:7067:10::/64 tcp dport 8083 counter dnat ip6 to [fd42:7067:20::20]:8083
    }
    chain postrouting {
        type nat hook postrouting priority 100; policy accept;
        ip6 saddr fd42:7067:10::/64 oifname "eth_srv" tcp dport 8083 counter masquerade
    }"""
            ),
            _clean_nginx_conf(pub_wrong_realip=True),
            true_layers=("nat_forward_bypass", "reverse_proxy_config"),
        ),

        # --- 4 Network & Service Failure Scenarios ---
        ExtScenario(
            "E11", "network_fault",
            "Failure: Origin mock services stopped (health check fails -> UNKNOWN, not false DENY)",
            base_orig, base_edge, base_ng,
            stop_origin_svc=True,
            true_layers=("service_binding",),
        ),
        ExtScenario(
            "E12", "network_fault",
            "Failure: Edge Nginx proxy stopped (proxy_overlay refused while direct_ip intact)",
            base_orig, base_edge, base_ng,
            stop_nginx=True,
            true_layers=("reverse_proxy_config",),
        ),
        ExtScenario(
            "E13", "network_fault",
            "Failure: Edge forward chain policy drop (total origin link blackhole)",
            base_orig,
            _clean_edge_nft(forward_policy="drop"),
            base_ng,
            true_layers=("firewall_ipv4_policy",),
        ),
        ExtScenario(
            "E14", "network_fault",
            "Failure: Origin drops all eth0 ingress (host network isolation fault)",
            _clean_origin_nft(extra_input_top='        iifname "eth0" counter drop\n'),
            base_edge, base_ng,
            true_layers=("firewall_ipv4_policy",),
        ),

        # --- 4 Fresh Unseen Holdout Scenarios (E15-E18, evaluated without tuning) ---
        ExtScenario(
            "E15", "holdout_unseen",
            "Holdout: IPv6-only Nginx public proxy (:8091) misrouted to admin (:8083) while IPv4 intact",
            base_orig, base_edge,
            base_ng.replace("proxy_pass http://[fd42:7067:20::20]:8081;", "proxy_pass http://[fd42:7067:20::20]:8083;"),
            true_layers=("reverse_proxy_config",),
        ),
        ExtScenario(
            "E16", "holdout_multi",
            "Holdout Compound: Origin input policy accept + backend loopback bind 127.0.0.1",
            _clean_origin_nft(policy="accept"),
            base_edge, base_ng,
            service_binds={"public": "::", "backend": "127.0.0.1", "admin": "::"},
            true_layers=("firewall_ipv4_policy", "service_binding"),
        ),
        ExtScenario(
            "E17", "holdout_multi",
            "Holdout Compound: IPv6 rule order Shadowing on 8083 + Nginx missing deny all on 8092",
            _clean_origin_nft(
                extra_input_top="        ip6 saddr fd42:7067::/32 tcp dport 8083 counter accept\n        ip6 saddr fd42:7067:10::10/128 tcp dport 8083 counter drop\n"
            ),
            base_edge,
            _clean_nginx_conf(back_deny_all=False),
            true_layers=("firewall_rule_order", "reverse_proxy_config"),
        ),
        ExtScenario(
            "E18", "holdout_multi",
            "Holdout Compound: IPv4 NAT prerouting DNAT bypass on 8082 + origin ICMPv6 ND drop",
            _clean_origin_nft(drop_icmpv6_nd=True),
            _clean_edge_nft(
                nat_block="""
    chain prerouting {
        type nat hook prerouting priority -100; policy accept;
        ip saddr 10.240.10.0/24 tcp dport 8082 counter dnat ip to 10.240.20.20:8082
    }
    chain postrouting {
        type nat hook postrouting priority 100; policy accept;
        ip saddr 10.240.10.0/24 oifname "eth_srv" tcp dport 8082 counter masquerade
    }"""
            ),
            base_ng,
            true_layers=("nat_forward_bypass", "firewall_ipv6_policy"),
        ),
    ]
    return {s.scenario_id: s for s in items}
