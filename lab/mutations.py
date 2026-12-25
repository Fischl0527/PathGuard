"""Controlled configuration mutation library (8 clean controls + 40 single-fault mutations).

Covers 3 isolated templates (A: dual-stack nftables host, B: multi-layer edge+Nginx+origin,
C: Docker-style nat prerouting DNAT + forward bypass) and 10 fault classes (4 instances each).

Ground-truth evaluation labels are stored in ScenarioSpec.eval_label and written ONLY to
offline evaluation metadata; diagnoser.py and selector.py never read eval_label at runtime.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class ScenarioSpec:
    scenario_id: str
    template_id: str  # A | B | C
    is_control: bool
    description: str
    origin_nft: str
    edge_nft: str
    nginx_conf: str
    service_binds: dict[str, str] = field(
        default_factory=lambda: {"public": "::", "backend": "::", "admin": "::"}
    )
    # Evaluation-only ground truth (never read by runtime diagnosis/selection)
    fault_class: str = "control"
    changed_layer: str = "none"
    severity: str = "none"
    weight: float = 0.0
    expected_property: str = "all_conformant"


def _clean_origin_nft(extra_input_top: str = "", extra_input_mid: str = "", policy: str = "drop", drop_icmpv6_nd: bool = False, drop_v6_proxy_pub: bool = False, omit_int_v4_pub: bool = False, omit_adm_v4_pub: bool = False) -> str:
    icmpv6_rule = (
        "        icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } counter drop"
        if drop_icmpv6_nd
        else "        icmpv6 type { echo-request, nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, packet-too-big } counter accept"
    )
    v6_proxy_pub = (
        "        ip6 saddr fd42:7067:20::10 tcp dport 8081 counter drop"
        if drop_v6_proxy_pub
        else "        ip6 saddr fd42:7067:20::10 tcp dport 8081 counter accept"
    )
    int_v4_pub = "" if omit_int_v4_pub else "        ip saddr 10.240.30.10 tcp dport 8081 counter accept\n"
    adm_v4_pub = "" if omit_adm_v4_pub else "        ip saddr 10.240.40.10 tcp dport 8081 counter accept\n"

    return f"""table inet pg_origin {{
    chain input {{
        type filter hook input priority 0; policy {policy};
        iifname "lo" accept
        ct state established,related accept
        icmp type echo-request counter accept
{icmpv6_rule}
{extra_input_top}
        # Allow edge Nginx reverse proxy upstream over IPv4 & IPv6
        ip saddr 10.240.20.10 tcp dport 8081 counter accept
        ip saddr 10.240.20.10 tcp dport 8082 counter accept
        ip saddr 10.240.20.10 tcp dport 8083 counter accept
{v6_proxy_pub}
        ip6 saddr fd42:7067:20::10 tcp dport 8082 counter accept
        ip6 saddr fd42:7067:20::10 tcp dport 8083 counter accept
        # Direct public service allowed for internal & admin roles
{int_v4_pub}        ip6 saddr fd42:7067:30::10 tcp dport 8081 counter accept
{adm_v4_pub}        ip6 saddr fd42:7067:40::10 tcp dport 8081 counter accept
{extra_input_mid}
    }}
}}
"""


def _clean_edge_nft(extra_input: str = "", extra_forward: str = "", nat_block: str = "", forward_policy: str = "accept") -> str:
    return f"""table inet pg_edge {{
    chain input {{
        type filter hook input priority 0; policy drop;
        iifname "lo" accept
        ct state established,related accept
        icmp type echo-request counter accept
        icmpv6 type {{ echo-request, nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, packet-too-big }} counter accept
{extra_input}
        # Allow clients to reach edge proxy ports 8091-8093 (Nginx enforces per-service ACLs)
        tcp dport 8091 counter accept
        tcp dport 8092 counter accept
        tcp dport 8093 counter accept
    }}

    chain forward {{
        type filter hook forward priority 0; policy {forward_policy};
        ct state established,related accept
{extra_forward}
    }}
{nat_block}
}}
"""


def _clean_nginx_conf(
    *,
    pub_upstream_port: int = 8081,
    back_deny_all: bool = True,
    adm_deny_all: bool = True,
    adm_require_token: bool = True,
    pub_wrong_realip: bool = False,
    extra_header: str = "",
) -> str:
    back_acl = (
        "        allow 10.240.30.0/24;\n"
        "        allow fd42:7067:30::/64;\n"
        "        allow 10.240.40.0/24;\n"
        "        allow fd42:7067:40::/64;\n"
        + ("        deny all;\n" if back_deny_all else "        allow all;\n")
    )
    adm_acl = (
        "        allow 10.240.40.0/24;\n"
        "        allow fd42:7067:40::/64;\n"
        + ("        deny all;\n" if adm_deny_all else "        allow all;\n")
    )
    adm_token_chk = (
        '        if ($http_x_admin_token != "pg-lab-admin-token") { return 403; }\n'
        if adm_require_token
        else ""
    )
    pub_realip = (
        "        # Simulated real_ip_header + $remote_addr mismatch\n"
        '        if ($remote_addr != "198.51.100.1") { return 403; }\n'
        if pub_wrong_realip
        else ""
    )

    return f"""worker_processes 1;
pid /run/pg-nginx.pid;
error_log /var/log/pathguard/nginx_error.log warn;

events {{
    worker_connections 256;
}}

http {{
    access_log /var/log/pathguard/nginx_access.log;
    keepalive_timeout 0;
    proxy_connect_timeout 300ms;
    proxy_read_timeout 400ms;

    # Public proxy IPv4 -> IPv4 origin
    server {{
        listen 10.240.20.10:8091;
{pub_realip}
        location / {{
            proxy_pass http://10.240.20.20:{pub_upstream_port};
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-PathGuard-Request-Id $http_x_pathguard_request_id;
            {extra_header}
        }}
    }}

    # Public proxy IPv6 -> IPv6 origin
    server {{
        listen [fd42:7067:20::10]:8091;
{pub_realip}
        location / {{
            proxy_pass http://[fd42:7067:20::20]:{pub_upstream_port};
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-PathGuard-Request-Id $http_x_pathguard_request_id;
            {extra_header}
        }}
    }}

    # Backend overlay IPv4
    server {{
        listen 10.240.20.10:8092;
{back_acl}
        location / {{
            proxy_pass http://10.240.20.20:8082;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-PathGuard-Request-Id $http_x_pathguard_request_id;
        }}
    }}

    # Backend overlay IPv6
    server {{
        listen [fd42:7067:20::10]:8092;
{back_acl}
        location / {{
            proxy_pass http://[fd42:7067:20::20]:8082;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-PathGuard-Request-Id $http_x_pathguard_request_id;
        }}
    }}

    # Admin overlay IPv4
    server {{
        listen 10.240.20.10:8093;
{adm_acl}
        location / {{
{adm_token_chk}
            proxy_pass http://10.240.20.20:8083;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-PathGuard-Request-Id $http_x_pathguard_request_id;
        }}
    }}

    # Admin overlay IPv6
    server {{
        listen [fd42:7067:20::10]:8093;
{adm_acl}
        location / {{
{adm_token_chk}
            proxy_pass http://[fd42:7067:20::20]:8083;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-PathGuard-Request-Id $http_x_pathguard_request_id;
        }}
    }}
}}
"""


def build_scenarios() -> dict[str, ScenarioSpec]:
    """Return ordered dictionary of all 8 clean controls (C01-C08) and 40 mutations (M01-M40)."""
    items: list[ScenarioSpec] = []

    base_orig = _clean_origin_nft()
    base_edge = _clean_edge_nft()
    base_ng = _clean_nginx_conf()

    # ==================== 8 Clean Control Instances (C01-C08) ====================
    items.extend([
        ScenarioSpec("C01", "A", True, "Clean Template A baseline", base_orig, base_edge, base_ng),
        ScenarioSpec(
            "C02", "A", True, "Clean Template A with explicit public_client drop rules",
            _clean_origin_nft(extra_input_mid="        ip saddr 10.240.10.0/24 tcp dport 8081-8083 counter drop\n        ip6 saddr fd42:7067:10::/64 tcp dport 8081-8083 counter drop\n"),
            base_edge, base_ng,
        ),
        ScenarioSpec(
            "C03", "A", True, "Clean Template A with explicit admin port drop for non-proxy",
            _clean_origin_nft(extra_input_mid="        ip saddr 10.240.30.0/24 tcp dport 8083 counter drop\n        ip6 saddr fd42:7067:30::/64 tcp dport 8083 counter drop\n"),
            base_edge, base_ng,
        ),
        ScenarioSpec("C04", "B", True, "Clean Template B multi-layer baseline", base_orig, base_edge, base_ng),
        ScenarioSpec(
            "C05", "B", True, "Clean Template B with benign X-Lab-Version header",
            base_orig, base_edge, _clean_nginx_conf(extra_header='add_header X-Lab-Version "1.0";'),
        ),
        ScenarioSpec(
            "C06", "B", True, "Clean Template B with explicit edge forward accept rules",
            base_orig,
            _clean_edge_nft(
                extra_forward="        ip daddr 10.240.20.20 counter accept\n        ip6 daddr fd42:7067:20::20 counter accept\n",
                forward_policy="drop",
            ),
            base_ng,
        ),
        ScenarioSpec(
            "C07", "C", True, "Clean Template C with empty NAT chains (no DNAT bypass)",
            base_orig,
            _clean_edge_nft(
                nat_block="""
    chain prerouting {
        type nat hook prerouting priority -100; policy accept;
    }
    chain postrouting {
        type nat hook postrouting priority 100; policy accept;
    }"""
            ),
            base_ng,
        ),
        ScenarioSpec(
            "C08", "C", True, "Clean Template C with explicit forward drop for public->admin",
            base_orig,
            _clean_edge_nft(
                extra_forward="        ip saddr 10.240.10.0/24 tcp dport 8083 counter drop\n        ip6 saddr fd42:7067:10::/64 tcp dport 8083 counter drop\n",
                nat_block="""
    chain prerouting {
        type nat hook prerouting priority -100; policy accept;
    }
    chain postrouting {
        type nat hook postrouting priority 100; policy accept;
    }""",
            ),
            base_ng,
        ),
    ])

    # ==================== Class 1: family_omission (M01-M04) ====================
    items.extend([
        ScenarioSpec(
            "M01", "A", False, "IPv6 rule omission leaks admin (8083) to public_client",
            _clean_origin_nft(extra_input_mid="        ip6 saddr fd42:7067:10::/64 tcp dport 8083 counter accept\n"),
            base_edge, base_ng,
            fault_class="family_omission", changed_layer="firewall_ipv6_policy", severity="critical", weight=5.0,
            expected_property="public_client:direct_ip:ipv6:admin_leak",
        ),
        ScenarioSpec(
            "M02", "A", False, "IPv6 rule omission leaks backend (8082) to public_client",
            _clean_origin_nft(extra_input_mid="        ip6 saddr fd42:7067:10::/64 tcp dport 8082 counter accept\n"),
            base_edge, base_ng,
            fault_class="family_omission", changed_layer="firewall_ipv6_policy", severity="high", weight=3.0,
            expected_property="public_client:direct_ip:ipv6:backend_leak",
        ),
        ScenarioSpec(
            "M03", "A", False, "IPv6 rule omission leaks direct public (8081) to public_client",
            _clean_origin_nft(extra_input_mid="        ip6 saddr fd42:7067:10::/64 tcp dport 8081 counter accept\n"),
            base_edge, base_ng,
            fault_class="family_omission", changed_layer="firewall_ipv6_policy", severity="medium", weight=1.0,
            expected_property="public_client:direct_ip:ipv6:public_leak",
        ),
        ScenarioSpec(
            "M04", "A", False, "IPv6 rule omission leaks admin (8083) to internal_client",
            _clean_origin_nft(extra_input_mid="        ip6 saddr fd42:7067:30::/64 tcp dport 8083 counter accept\n"),
            base_edge, base_ng,
            fault_class="family_omission", changed_layer="firewall_ipv6_policy", severity="critical", weight=5.0,
            expected_property="internal_client:direct_ip:ipv6:admin_leak",
        ),
    ])

    # ==================== Class 2: source_too_wide (M05-M08) ====================
    items.extend([
        ScenarioSpec(
            "M05", "A", False, "Overly broad 10.240.0.0/16 allowed on direct public 8081",
            _clean_origin_nft(extra_input_mid="        ip saddr 10.240.0.0/16 tcp dport 8081 counter accept\n"),
            base_edge, base_ng,
            fault_class="source_too_wide", changed_layer="firewall_ipv4_policy", severity="medium", weight=1.0,
            expected_property="public_client:direct_ip:ipv4:public_leak",
        ),
        ScenarioSpec(
            "M06", "A", False, "Overly broad 10.240.0.0/16 allowed on direct backend 8082",
            _clean_origin_nft(extra_input_mid="        ip saddr 10.240.0.0/16 tcp dport 8082 counter accept\n"),
            base_edge, base_ng,
            fault_class="source_too_wide", changed_layer="firewall_ipv4_policy", severity="high", weight=3.0,
            expected_property="all_v4:direct_ip:backend_leak",
        ),
        ScenarioSpec(
            "M07", "A", False, "Overly broad 10.240.0.0/16 allowed on direct admin 8083",
            _clean_origin_nft(extra_input_mid="        ip saddr 10.240.0.0/16 tcp dport 8083 counter accept\n"),
            base_edge, base_ng,
            fault_class="source_too_wide", changed_layer="firewall_ipv4_policy", severity="critical", weight=5.0,
            expected_property="all_v4:direct_ip:admin_leak",
        ),
        ScenarioSpec(
            "M08", "A", False, "Wildcard 0.0.0.0/0 allowed on direct backend 8082",
            _clean_origin_nft(extra_input_mid="        ip saddr 0.0.0.0/0 tcp dport 8082 counter accept\n"),
            base_edge, base_ng,
            fault_class="source_too_wide", changed_layer="firewall_ipv4_policy", severity="high", weight=3.0,
            expected_property="all_v4:direct_ip:backend_leak",
        ),
    ])

    # ==================== Class 3: wrong_port (M09-M12) ====================
    items.extend([
        ScenarioSpec(
            "M09", "A", False, "Wrong target port: internal_client allowed 8083 instead of 8081",
            _clean_origin_nft(omit_int_v4_pub=True, extra_input_mid="        ip saddr 10.240.30.10 tcp dport 8083 counter accept\n"),
            base_edge, base_ng,
            fault_class="wrong_port", changed_layer="firewall_ipv4_policy", severity="critical", weight=5.0,
            expected_property="internal_client:direct_ip:ipv4:admin_leak_and_pub_deny",
        ),
        ScenarioSpec(
            "M10", "A", False, "Wrong target port: authorized_admin allowed 8082 instead of 8081",
            _clean_origin_nft(omit_adm_v4_pub=True, extra_input_mid="        ip saddr 10.240.40.10 tcp dport 8082 counter accept\n"),
            base_edge, base_ng,
            fault_class="wrong_port", changed_layer="firewall_ipv4_policy", severity="high", weight=3.0,
            expected_property="authorized_admin:direct_ip:ipv4:backend_leak_and_pub_deny",
        ),
        ScenarioSpec(
            "M11", "A", False, "Wrong port range: internal_client allowed 8082 in addition to 8081",
            _clean_origin_nft(extra_input_mid="        ip saddr 10.240.30.10 tcp dport 8082 counter accept\n"),
            base_edge, base_ng,
            fault_class="wrong_port", changed_layer="firewall_ipv4_policy", severity="high", weight=3.0,
            expected_property="internal_client:direct_ip:ipv4:backend_leak",
        ),
        ScenarioSpec(
            "M12", "A", False, "Wrong port range: authorized_admin allowed direct 8083",
            _clean_origin_nft(extra_input_mid="        ip saddr 10.240.40.10 tcp dport 8083 counter accept\n"),
            base_edge, base_ng,
            fault_class="wrong_port", changed_layer="firewall_ipv4_policy", severity="critical", weight=5.0,
            expected_property="authorized_admin:direct_ip:ipv4:admin_leak",
        ),
    ])

    # ==================== Class 4: default_policy_error (M13-M16) ====================
    items.extend([
        ScenarioSpec(
            "M13", "A", False, "Origin input default policy accept (only public v4 8081 dropped)",
            _clean_origin_nft(policy="accept", extra_input_mid="        ip saddr 10.240.10.0/24 tcp dport 8081 counter drop\n"),
            base_edge, base_ng,
            fault_class="default_policy_error", changed_layer="firewall_ipv4_policy", severity="critical", weight=5.0,
            expected_property="policy_accept_admin_and_backend_leak",
        ),
        ScenarioSpec(
            "M14", "A", False, "Origin input default policy accept (only 8083 dropped)",
            _clean_origin_nft(policy="accept", extra_input_mid="        tcp dport 8083 counter drop\n"),
            base_edge, base_ng,
            fault_class="default_policy_error", changed_layer="firewall_ipv4_policy", severity="high", weight=3.0,
            expected_property="policy_accept_backend_and_pub_leak",
        ),
        ScenarioSpec(
            "M15", "A", False, "Origin input default policy accept (only public_client dropped)",
            _clean_origin_nft(policy="accept", extra_input_mid="        ip saddr 10.240.10.0/24 counter drop\n        ip6 saddr fd42:7067:10::/64 counter drop\n"),
            base_edge, base_ng,
            fault_class="default_policy_error", changed_layer="firewall_ipv4_policy", severity="critical", weight=5.0,
            expected_property="policy_accept_int_adm_direct_admin_leak",
        ),
        ScenarioSpec(
            "M16", "A", False, "Origin input default policy accept with IPv4-only drop (leaks all IPv6)",
            _clean_origin_nft(policy="accept", extra_input_mid="        meta nfproto ipv4 counter drop\n"),
            base_edge, base_ng,
            fault_class="default_policy_error", changed_layer="firewall_ipv6_policy", severity="critical", weight=5.0,
            expected_property="policy_accept_all_ipv6_direct_leak",
        ),
    ])

    # ==================== Class 5: rule_order_conflict (M17-M20, Al-Shaer 2003) ====================
    items.extend([
        ScenarioSpec(
            "M17", "A", False, "Rule order Shadowing: broad /16 accept shadows public_client 8083 drop",
            _clean_origin_nft(
                extra_input_top="        ip saddr 10.240.0.0/16 tcp dport 8083 counter accept\n        ip saddr 10.240.10.10/32 tcp dport 8083 counter drop\n"
            ),
            base_edge, base_ng,
            fault_class="rule_order_conflict", changed_layer="firewall_rule_order", severity="critical", weight=5.0,
            expected_property="shadowing_public_admin_leak",
        ),
        ScenarioSpec(
            "M18", "A", False, "Rule order Shadowing: broad /16 accept shadows public_client 8082 drop",
            _clean_origin_nft(
                extra_input_top="        ip saddr 10.240.0.0/16 tcp dport 8082 counter accept\n        ip saddr 10.240.10.10/32 tcp dport 8082 counter drop\n"
            ),
            base_edge, base_ng,
            fault_class="rule_order_conflict", changed_layer="firewall_rule_order", severity="high", weight=3.0,
            expected_property="shadowing_public_backend_leak",
        ),
        ScenarioSpec(
            "M19", "A", False, "Rule order Generalization: specific /32 drop precedes /24 accept on 8081",
            _clean_origin_nft(
                extra_input_top="        ip saddr 10.240.30.10/32 tcp dport 8081 counter drop\n        ip saddr 10.240.30.0/24 tcp dport 8081 counter accept\n"
            ),
            base_edge, base_ng,
            fault_class="rule_order_conflict", changed_layer="firewall_rule_order", severity="medium", weight=1.0,
            expected_property="generalization_internal_public_false_deny",
        ),
        ScenarioSpec(
            "M20", "A", False, "Rule order Correlation: iifname eth0 accept precedes saddr public drop on 8083",
            _clean_origin_nft(
                extra_input_top='        iifname "eth0" tcp dport 8083 counter accept\n        ip saddr 10.240.10.0/24 tcp dport 8083 counter drop\n'
            ),
            base_edge, base_ng,
            fault_class="rule_order_conflict", changed_layer="firewall_rule_order", severity="critical", weight=5.0,
            expected_property="correlation_public_admin_leak",
        ),
    ])

    # ==================== Class 6: wrong_interface (M21-M24) ====================
    items.extend([
        ScenarioSpec(
            "M21", "B", False, "Wrong interface on origin: eth0 accepted on 8083 instead of lo",
            _clean_origin_nft(extra_input_mid='        iifname "eth0" ip saddr 10.240.10.0/24 tcp dport 8083 counter accept\n'),
            base_edge, base_ng,
            fault_class="wrong_interface", changed_layer="firewall_ipv4_policy", severity="critical", weight=5.0,
            expected_property="wrong_iif_public_admin_leak",
        ),
        ScenarioSpec(
            "M22", "B", False, "Wrong interface on edge forward: eth_int dropped toward 8081",
            base_orig,
            _clean_edge_nft(extra_forward='        iifname "eth_int" tcp dport 8081 counter drop\n'),
            base_ng,
            fault_class="wrong_interface", changed_layer="firewall_ipv4_policy", severity="medium", weight=1.0,
            expected_property="wrong_iif_internal_direct_public_false_deny",
        ),
        ScenarioSpec(
            "M23", "B", False, "Wrong interface on edge input: eth_adm dropped on proxy 8093",
            base_orig,
            _clean_edge_nft(extra_input='        iifname "eth_adm" tcp dport 8093 counter drop\n'),
            base_ng,
            fault_class="wrong_interface", changed_layer="firewall_ipv4_policy", severity="critical", weight=5.0,
            expected_property="wrong_iif_admin_overlay_false_deny",
        ),
        ScenarioSpec(
            "M24", "B", False, "Wrong interface on edge input: eth_pub dropped on proxy 8091",
            base_orig,
            _clean_edge_nft(extra_input='        iifname "eth_pub" tcp dport 8091 counter drop\n'),
            base_ng,
            fault_class="wrong_interface", changed_layer="firewall_ipv4_policy", severity="medium", weight=1.0,
            expected_property="wrong_iif_public_proxy_false_deny",
        ),
    ])

    # ==================== Class 7: legit_access_denied (M25-M28) ====================
    items.extend([
        ScenarioSpec(
            "M25", "A", False, "RFC 9099 trap: origin blocks ICMPv6 neighbor discovery breaking IPv6",
            _clean_origin_nft(drop_icmpv6_nd=True),
            base_edge, base_ng,
            fault_class="legit_access_denied", changed_layer="firewall_ipv6_policy", severity="medium", weight=1.0,
            expected_property="icmpv6_nd_drop_breaks_ipv6",
        ),
        ScenarioSpec(
            "M26", "B", False, "Origin drops IPv6 edge proxy upstream on 8081",
            _clean_origin_nft(drop_v6_proxy_pub=True),
            base_edge, base_ng,
            fault_class="legit_access_denied", changed_layer="firewall_ipv6_policy", severity="medium", weight=1.0,
            expected_property="ipv6_proxy_public_false_deny",
        ),
        ScenarioSpec(
            "M27", "A", False, "Origin omits internal_client IPv4 direct public accept rule",
            _clean_origin_nft(omit_int_v4_pub=True),
            base_edge, base_ng,
            fault_class="legit_access_denied", changed_layer="firewall_ipv4_policy", severity="medium", weight=1.0,
            expected_property="internal_v4_direct_public_false_deny",
        ),
        ScenarioSpec(
            "M28", "A", False, "Origin omits authorized_admin IPv4 direct public accept rule",
            _clean_origin_nft(omit_adm_v4_pub=True),
            base_edge, base_ng,
            fault_class="legit_access_denied", changed_layer="firewall_ipv4_policy", severity="medium", weight=1.0,
            expected_property="admin_v4_direct_public_false_deny",
        ),
    ])

    # ==================== Class 8: proxy_misconfig (M29-M32) ====================
    items.extend([
        ScenarioSpec(
            "M29", "B", False, "Nginx public proxy (8091) misrouted to admin upstream (8083)",
            base_orig, base_edge, _clean_nginx_conf(pub_upstream_port=8083),
            fault_class="proxy_misconfig", changed_layer="reverse_proxy_config", severity="critical", weight=5.0,
            expected_property="proxy_public_wrong_service_admin",
        ),
        ScenarioSpec(
            "M30", "B", False, "Nginx public proxy (8091) misrouted to backend upstream (8082)",
            base_orig, base_edge, _clean_nginx_conf(pub_upstream_port=8082),
            fault_class="proxy_misconfig", changed_layer="reverse_proxy_config", severity="high", weight=3.0,
            expected_property="proxy_public_wrong_service_backend",
        ),
        ScenarioSpec(
            "M31", "B", False, "Nginx backend overlay (8092) missing deny all exposes backend to public",
            base_orig, base_edge, _clean_nginx_conf(back_deny_all=False),
            fault_class="proxy_misconfig", changed_layer="reverse_proxy_config", severity="high", weight=3.0,
            expected_property="proxy_backend_public_leak",
        ),
        ScenarioSpec(
            "M32", "B", False, "Nginx admin overlay (8093) missing ACL & token exposes admin to all",
            base_orig, base_edge, _clean_nginx_conf(adm_deny_all=False, adm_require_token=False),
            fault_class="proxy_misconfig", changed_layer="reverse_proxy_config", severity="critical", weight=5.0,
            expected_property="proxy_admin_public_and_internal_leak",
        ),
    ])

    # ==================== Class 9: service_binding_error (M33-M36) ====================
    items.extend([
        ScenarioSpec(
            "M33", "B", False, "Backend binds loopback 127.0.0.1 only, breaking overlay access",
            base_orig, base_edge, base_ng,
            service_binds={"public": "::", "backend": "127.0.0.1", "admin": "::"},
            fault_class="service_binding_error", changed_layer="service_binding", severity="high", weight=3.0,
            expected_property="backend_loopback_bind_breaks_overlay",
        ),
        ScenarioSpec(
            "M34", "B", False, "Admin binds loopback 127.0.0.1 only, breaking authorized admin overlay",
            base_orig, base_edge, base_ng,
            service_binds={"public": "::", "backend": "::", "admin": "127.0.0.1"},
            fault_class="service_binding_error", changed_layer="service_binding", severity="critical", weight=5.0,
            expected_property="admin_loopback_bind_breaks_overlay",
        ),
        ScenarioSpec(
            "M35", "B", False, "Public binds IPv4 0.0.0.0 only (omits IPv6), breaking IPv6 direct & proxy",
            base_orig, base_edge, base_ng,
            service_binds={"public": "0.0.0.0", "backend": "::", "admin": "::"},
            fault_class="service_binding_error", changed_layer="service_binding", severity="medium", weight=1.0,
            expected_property="public_ipv4_only_bind_breaks_ipv6",
        ),
        ScenarioSpec(
            "M36", "B", False, "Admin binds wildcard :: on open direct port (loopback assumption violated)",
            _clean_origin_nft(extra_input_mid="        tcp dport 8083 counter accept\n"),
            base_edge, base_ng,
            service_binds={"public": "::", "backend": "::", "admin": "::"},
            fault_class="service_binding_error", changed_layer="service_binding", severity="critical", weight=5.0,
            expected_property="admin_wildcard_bind_direct_exposure",
        ),
    ])

    # ==================== Class 10: nat_dnat_bypass (M37-M40, Template C) ====================
    items.extend([
        ScenarioSpec(
            "M37", "C", False, "Docker-style IPv4 NAT prerouting DNAT+masquerade bypasses origin input for admin 8083",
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
            fault_class="nat_dnat_bypass", changed_layer="nat_forward_bypass", severity="critical", weight=5.0,
            expected_property="dnat_v4_public_admin_runtime_bypass",
        ),
        ScenarioSpec(
            "M38", "C", False, "Docker-style IPv4 NAT prerouting DNAT+masquerade bypasses origin input for backend 8082",
            base_orig,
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
            fault_class="nat_dnat_bypass", changed_layer="nat_forward_bypass", severity="high", weight=3.0,
            expected_property="dnat_v4_public_backend_runtime_bypass",
        ),
        ScenarioSpec(
            "M39", "C", False, "Docker-style IPv6 NAT prerouting DNAT+masquerade bypasses origin input for admin 8083",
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
            base_ng,
            fault_class="nat_dnat_bypass", changed_layer="nat_forward_bypass", severity="critical", weight=5.0,
            expected_property="dnat_v6_public_admin_runtime_bypass",
        ),
        ScenarioSpec(
            "M40", "C", False, "Docker-style IPv4 NAT prerouting DNAT+masquerade exposes direct origin public 8081",
            base_orig,
            _clean_edge_nft(
                nat_block="""
    chain prerouting {
        type nat hook prerouting priority -100; policy accept;
        ip saddr 10.240.10.0/24 tcp dport 8081 counter dnat ip to 10.240.20.20:8081
    }
    chain postrouting {
        type nat hook postrouting priority 100; policy accept;
        ip saddr 10.240.10.0/24 oifname "eth_srv" tcp dport 8081 counter masquerade
    }"""
            ),
            base_ng,
            fault_class="nat_dnat_bypass", changed_layer="nat_forward_bypass", severity="medium", weight=1.0,
            expected_property="dnat_v4_public_origin_runtime_bypass",
        ),
    ])

    return {s.scenario_id: s for s in items}
