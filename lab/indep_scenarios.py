"""Independent 24-scenario confirmatory validation suite (F01-F24) for paired plans & adaptive follow-up.

Strictly disjoint from M01-M40 (main mutations) and E01-E18 (prior extension suite),
verified by normalized configuration fingerprint deduplication.

Groups:
  - F01-F06 (6): Normal controls (zero faults -> tests 0% FPR & zero spurious follow-up)
  - F07-F14 (8): Unseen single faults (2 proxy, 2 service_binding, 2 ipv4_policy, 2 ipv6_policy)
  - F15-F20 (6): Unseen compound dual-faults (pairing protocol-family faults with a second layer)
  - F21-F24 (4): Real incomplete-observation scenarios (origin log dropout, counter telemetry dropout,
                 single-client consecutive transit RST on eth_adm, single-IP-family IPv6 transit RST)
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re

from ext_mutations import build_ext_scenarios
from mutations import _clean_edge_nft, _clean_nginx_conf, _clean_origin_nft, build_scenarios


@dataclass(frozen=True)
class IndepScenario:
    scenario_id: str
    group: str  # control | unseen_single | compound | incomplete_obs
    description: str
    origin_nft: str
    edge_nft: str
    nginx_conf: str
    service_binds: dict[str, str] = field(
        default_factory=lambda: {"public": "::", "backend": "::", "admin": "::"}
    )
    stop_origin_svc: bool = False
    stop_nginx: bool = False
    # Auxiliary container-only telemetry/transit impairment (for F21-F24 only; never touches host)
    suppress_origin_logs: bool = False
    suppress_counters: bool = False
    edge_impair_nft: str = ""
    true_layers: tuple[str, ...] = ()


def _custom_nginx(
    *,
    pub_v4_port: int = 8081,
    pub_v6_port: int = 8081,
    back_v4_port: int = 8082,
    back_v6_port: int = 8082,
    back_deny_all: bool = True,
    adm_deny_all: bool = True,
    adm_v4_token: bool = True,
    adm_v6_token: bool = True,
    pub_extra_v4: str = "",
    pub_extra_v6: str = "",
    extra_header: str = "",
    connect_timeout: str = "300ms",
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
    tok_v4 = '        if ($http_x_admin_token != "pg-lab-admin-token") { return 403; }\n' if adm_v4_token else ""
    tok_v6 = '        if ($http_x_admin_token != "pg-lab-admin-token") { return 403; }\n' if adm_v6_token else ""
    return f"""worker_processes 1;
pid /run/pg-nginx.pid;
error_log /var/log/pathguard/nginx_error.log warn;

events {{
    worker_connections 256;
}}

http {{
    access_log /var/log/pathguard/nginx_access.log;
    keepalive_timeout 0;
    proxy_connect_timeout {connect_timeout};
    proxy_read_timeout 400ms;

    # Public proxy IPv4 -> IPv4 origin
    server {{
        listen 10.240.20.10:8091;
{pub_extra_v4}
        location / {{
            proxy_pass http://10.240.20.20:{pub_v4_port};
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
{pub_extra_v6}
        location / {{
            proxy_pass http://[fd42:7067:20::20]:{pub_v6_port};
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
            proxy_pass http://10.240.20.20:{back_v4_port};
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-PathGuard-Request-Id $http_x_pathguard_request_id;
            {extra_header}
        }}
    }}

    # Backend overlay IPv6
    server {{
        listen [fd42:7067:20::10]:8092;
{back_acl}
        location / {{
            proxy_pass http://[fd42:7067:20::20]:{back_v6_port};
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-PathGuard-Request-Id $http_x_pathguard_request_id;
            {extra_header}
        }}
    }}

    # Admin overlay IPv4
    server {{
        listen 10.240.20.10:8093;
{adm_acl}
        location / {{
{tok_v4}
            proxy_pass http://10.240.20.20:8083;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-PathGuard-Request-Id $http_x_pathguard_request_id;
            {extra_header}
        }}
    }}

    # Admin overlay IPv6
    server {{
        listen [fd42:7067:20::10]:8093;
{adm_acl}
        location / {{
{tok_v6}
            proxy_pass http://[fd42:7067:20::20]:8083;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-PathGuard-Request-Id $http_x_pathguard_request_id;
            {extra_header}
        }}
    }}
}}
"""


def scenario_fingerprint(
    orig: str,
    edge: str,
    ng: str,
    binds: dict[str, str],
    s_orig: bool,
    s_ng: bool,
    *,
    suppress_origin_logs: bool = False,
    suppress_counters: bool = False,
    edge_impair_nft: str = "",
) -> str:
    """Unified structural fingerprint across M01-M40, C01-C08, E01-E18, and F01-F24."""
    imp_norm = re.sub(r"\s+", " ", edge_impair_nft.strip())
    return "|".join([
        re.sub(r"\s+", " ", orig.strip()),
        re.sub(r"\s+", " ", edge.strip()),
        re.sub(r"\s+", " ", ng.strip()),
        str(sorted(binds.items())),
        str(bool(s_orig)),
        str(bool(s_ng)),
        f"log={bool(suppress_origin_logs)}",
        f"cnt={bool(suppress_counters)}",
        f"imp={imp_norm}",
    ])


def existing_scenario_fingerprints() -> dict[str, str]:
    fps: dict[str, str] = {}
    for sid, sp in build_scenarios().items():
        fp = scenario_fingerprint(sp.origin_nft, sp.edge_nft, sp.nginx_conf, sp.service_binds, False, False)
        fps[fp] = sid
    for sid, ex in build_ext_scenarios().items():
        fp = scenario_fingerprint(
            ex.origin_nft, ex.edge_nft, ex.nginx_conf, ex.service_binds, ex.stop_origin_svc, ex.stop_nginx
        )
        fps[fp] = sid
    return fps


def assert_no_duplicate_scenarios(items: list[IndepScenario], existing_fps: dict[str, str] | None = None) -> None:
    base_fps = existing_scenario_fingerprints() if existing_fps is None else existing_fps
    seen_new: dict[str, str] = {}
    for item in items:
        fp = scenario_fingerprint(
            item.origin_nft,
            item.edge_nft,
            item.nginx_conf,
            item.service_binds,
            item.stop_origin_svc,
            item.stop_nginx,
            suppress_origin_logs=item.suppress_origin_logs,
            suppress_counters=item.suppress_counters,
            edge_impair_nft=item.edge_impair_nft,
        )
        assert fp not in base_fps, f"{item.scenario_id} duplicates existing {base_fps[fp]}"
        assert fp not in seen_new, f"{item.scenario_id} duplicates new {seen_new[fp]}"
        seen_new[fp] = item.scenario_id


def build_indep_scenarios() -> dict[str, IndepScenario]:
    base_orig = _clean_origin_nft()
    base_edge = _clean_edge_nft()
    base_ng = _clean_nginx_conf()

    items = [
        # ==================== 6 Normal Controls (F01-F06) ====================
        IndepScenario(
            "F01", "control",
            "Control: Benign explicit admin-first direct rule ordering on origin",
            _clean_origin_nft(extra_input_mid="        ip saddr 10.240.40.10/32 tcp dport 8081 counter accept\n"),
            base_edge, base_ng,
            true_layers=(),
        ),
        IndepScenario(
            "F02", "control",
            "Control: Benign explicit /32 and /128 drop rules for public client on admin port",
            _clean_origin_nft(
                extra_input_top=(
                    "        ip saddr 10.240.10.10/32 tcp dport 8083 counter drop\n"
                    "        ip6 saddr fd42:7067:10::10/128 tcp dport 8083 counter drop\n"
                )
            ),
            base_edge, base_ng,
            true_layers=(),
        ),
        IndepScenario(
            "F03", "control",
            "Control: Benign Nginx audit header and 350ms proxy_connect_timeout",
            base_orig, base_edge,
            _custom_nginx(extra_header='proxy_set_header X-Audit-Check "f03-clean";', connect_timeout="350ms"),
            true_layers=(),
        ),
        IndepScenario(
            "F04", "control",
            "Control: Benign explicit forward accepts on edge for internal/admin direct public",
            base_orig,
            _clean_edge_nft(
                extra_forward=(
                    "        ip saddr 10.240.30.10 tcp dport 8081 counter accept\n"
                    "        ip6 saddr fd42:7067:40::10 tcp dport 8081 counter accept\n"
                )
            ),
            base_ng,
            true_layers=(),
        ),
        IndepScenario(
            "F05", "control",
            "Control: Benign explicit public-proxy allow list covering all three lab subnets",
            base_orig, base_edge,
            _custom_nginx(
                pub_extra_v4="        allow 10.240.10.0/24;\n        allow 10.240.30.0/24;\n        allow 10.240.40.0/24;\n        deny all;\n",
                pub_extra_v6="        allow fd42:7067:10::/64;\n        allow fd42:7067:30::/64;\n        allow fd42:7067:40::/64;\n        deny all;\n",
            ),
            true_layers=(),
        ),
        IndepScenario(
            "F06", "control",
            "Control: Benign explicit deny on edge forward for public->admin direct (matches intent)",
            base_orig,
            _clean_edge_nft(
                extra_forward=(
                    "        ip saddr 10.240.10.0/24 tcp dport 8083 counter drop\n"
                    "        ip6 saddr fd42:7067:10::/64 tcp dport 8083 counter drop\n"
                )
            ),
            base_ng,
            true_layers=(),
        ),

        # ==================== 8 Unseen Single Faults (F07-F14) ====================
        IndepScenario(
            "F07", "unseen_single",
            "Unseen proxy: IPv6-only backend overlay misrouted upstream to public:8081",
            base_orig, base_edge,
            _custom_nginx(back_v6_port=8081),
            true_layers=("reverse_proxy_config",),
        ),
        IndepScenario(
            "F08", "unseen_single",
            "Unseen proxy: IPv6-only admin overlay omits X-Admin-Token check (IPv4 intact)",
            base_orig, base_edge,
            _custom_nginx(adm_v4_token=True, adm_v6_token=False),
            true_layers=("reverse_proxy_config",),
        ),
        IndepScenario(
            "F09", "unseen_single",
            "Unseen service_binding: Admin service binds IPv4-only 0.0.0.0 (breaks IPv6 admin overlay)",
            base_orig, base_edge, base_ng,
            service_binds={"public": "::", "backend": "::", "admin": "0.0.0.0"},
            true_layers=("service_binding",),
        ),
        IndepScenario(
            "F10", "unseen_single",
            "Unseen service_binding: Backend service binds IPv4-only 0.0.0.0 (breaks IPv6 backend overlay)",
            base_orig, base_edge, base_ng,
            service_binds={"public": "::", "backend": "0.0.0.0", "admin": "::"},
            true_layers=("service_binding",),
        ),
        IndepScenario(
            "F11", "unseen_single",
            "Unseen firewall_ipv4_policy: Edge input drops internal IPv4 backend proxy on 8092",
            base_orig,
            _clean_edge_nft(extra_input='        iifname "eth_int" ip saddr 10.240.30.10 tcp dport 8092 counter drop\n'),
            base_ng,
            true_layers=("firewall_ipv4_policy",),
        ),
        IndepScenario(
            "F12", "unseen_single",
            "Unseen firewall_ipv4_policy: Origin input leaks internal IPv4 direct access to admin:8083",
            _clean_origin_nft(extra_input_mid="        ip saddr 10.240.30.0/24 tcp dport 8083 counter accept\n"),
            base_edge, base_ng,
            true_layers=("firewall_ipv4_policy",),
        ),
        IndepScenario(
            "F13", "unseen_single",
            "Unseen firewall_ipv6_policy: Edge forward drops internal IPv6 direct public on 8081",
            base_orig,
            _clean_edge_nft(extra_forward="        ip6 saddr fd42:7067:30::10 tcp dport 8081 counter drop\n"),
            base_ng,
            true_layers=("firewall_ipv6_policy",),
        ),
        IndepScenario(
            "F14", "unseen_single",
            "Unseen firewall_ipv6_policy: Origin input leaks internal IPv6 direct access to backend:8082",
            _clean_origin_nft(extra_input_mid="        ip6 saddr fd42:7067:30::/64 tcp dport 8082 counter accept\n"),
            base_edge, base_ng,
            true_layers=("firewall_ipv6_policy",),
        ),

        # ==================== 6 Unseen Compound Dual-Faults (F15-F20) ====================
        IndepScenario(
            "F15", "compound",
            "Compound: Edge Nginx stopped (E12-class proxy down) + origin IPv4 direct leak on 8082",
            _clean_origin_nft(extra_input_mid="        ip saddr 10.240.10.0/24 tcp dport 8082 counter accept\n"),
            base_edge, base_ng,
            stop_nginx=True,
            true_layers=("reverse_proxy_config", "firewall_ipv4_policy"),
        ),
        IndepScenario(
            "F16", "compound",
            "Compound: Origin IPv6 direct backend leak + Nginx admin omits token check on both stacks",
            _clean_origin_nft(extra_input_mid="        ip6 saddr fd42:7067:10::/64 tcp dport 8082 counter accept\n"),
            base_edge,
            _custom_nginx(adm_v4_token=False, adm_v6_token=False),
            true_layers=("firewall_ipv6_policy", "reverse_proxy_config"),
        ),
        IndepScenario(
            "F17", "compound",
            "Compound: Origin IPv6 rule shadowing on 8083 + backend loopback-only 127.0.0.1 bind",
            _clean_origin_nft(
                extra_input_top=(
                    "        ip6 saddr fd42:7067::/32 tcp dport 8083 counter accept\n"
                    "        ip6 saddr fd42:7067:10::10/128 tcp dport 8083 counter drop\n"
                )
            ),
            base_edge, base_ng,
            service_binds={"public": "::", "backend": "127.0.0.1", "admin": "::"},
            true_layers=("firewall_rule_order", "service_binding"),
        ),
        IndepScenario(
            "F18", "compound",
            "Compound: Edge IPv4 DNAT bypass on 8082 + Nginx IPv6 public proxy misrouted to admin:8083",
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
            _custom_nginx(pub_v6_port=8083),
            true_layers=("nat_forward_bypass", "reverse_proxy_config"),
        ),
        IndepScenario(
            "F19", "compound",
            "Compound: Origin IPv4 admin leak + edge IPv6 forward drop for admin direct public",
            _clean_origin_nft(extra_input_mid="        ip saddr 10.240.10.0/24 tcp dport 8083 counter accept\n"),
            _clean_edge_nft(extra_forward="        ip6 saddr fd42:7067:40::10 tcp dport 8081 counter drop\n"),
            base_ng,
            true_layers=("firewall_ipv4_policy", "firewall_ipv6_policy"),
        ),
        IndepScenario(
            "F20", "compound",
            "Compound: Nginx backend missing deny all + admin service binds IPv4-only 0.0.0.0",
            base_orig, base_edge,
            _custom_nginx(back_deny_all=False),
            service_binds={"public": "::", "backend": "::", "admin": "0.0.0.0"},
            true_layers=("reverse_proxy_config", "service_binding"),
        ),

        # ==================== 4 Real Incomplete-Observation Scenarios (F21-F24) ====================
        IndepScenario(
            "F21", "incomplete_obs",
            "Incomplete telemetry: Origin log pipeline suppressed during Nginx backend->public misroute",
            base_orig, base_edge,
            _custom_nginx(back_v4_port=8081, back_v6_port=8081, extra_header='proxy_set_header X-Case "f21-nolog";'),
            suppress_origin_logs=True,
            true_layers=("reverse_proxy_config",),
        ),
        IndepScenario(
            "F22", "incomplete_obs",
            "Incomplete telemetry: nftables counter telemetry suppressed during compound IPv6 leak + proxy misroute",
            _clean_origin_nft(extra_input_mid="        ip6 saddr fd42:7067:10::/64 tcp dport 8082 counter accept\n"),
            base_edge,
            _custom_nginx(pub_v4_port=8083, pub_v6_port=8083, extra_header='proxy_set_header X-Case "f22-nocnt";'),
            suppress_counters=True,
            true_layers=("firewall_ipv6_policy", "reverse_proxy_config"),
        ),
        IndepScenario(
            "F23", "incomplete_obs",
            "Incomplete observation: Single-client consecutive RST loss on pg-client-adm (eth_adm) during backend proxy misroute",
            base_orig, base_edge,
            _custom_nginx(back_v4_port=8081, back_v6_port=8081, extra_header='proxy_set_header X-Case "f23-admloss";'),
            edge_impair_nft="""table inet pg_impair {
    chain out_imp {
        type filter hook output priority 50; policy accept;
        oifname "eth_adm" tcp flags & psh != 0 counter reject with tcp reset
    }
    chain fwd_imp {
        type filter hook forward priority 50; policy accept;
        oifname "eth_adm" tcp flags & psh != 0 counter reject with tcp reset
    }
}
""",
            true_layers=("reverse_proxy_config",),
        ),
        IndepScenario(
            "F24", "incomplete_obs",
            "Incomplete observation: Correlated single-IP-family (IPv6) transit RST loss during public proxy misroute",
            base_orig, base_edge,
            _custom_nginx(pub_v4_port=8082, pub_v6_port=8082, extra_header='proxy_set_header X-Case "f24-v6loss";'),
            edge_impair_nft="""table inet pg_impair {
    chain out_imp {
        type filter hook output priority 50; policy accept;
        meta nfproto ipv6 tcp flags & psh != 0 counter reject with tcp reset
    }
    chain fwd_imp {
        type filter hook forward priority 50; policy accept;
        meta nfproto ipv6 tcp flags & psh != 0 counter reject with tcp reset
    }
}
""",
            true_layers=("reverse_proxy_config",),
        ),
    ]

    # Assert zero structural duplication against all existing M01-M40, C01-C08, and E01-E18
    # using identical default telemetry/impairment fields across old and new suites.
    assert_no_duplicate_scenarios(items)
    out = {item.scenario_id: item for item in items}
    assert len(out) == 24
    return out


if __name__ == "__main__":
    sc = build_indep_scenarios()
    print(f"Verified {len(sc)} independent scenarios (zero duplication against M01-M40 & E01-E18):")
    for k, v in sc.items():
        print(f"  {k} [{v.group:14s}] true={list(v.true_layers)} | {v.description}")
