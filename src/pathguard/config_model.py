"""Limited-scope interpretable static configuration predictor P(t) and rule anomaly detector.

Supports the concrete rule subset used in PathGuard experiments:
  - nftables table inet ordered rules (iifname, ip/ip6 saddr, tcp dport, icmpv6, accept/drop/reject)
  - chain default policy (accept/drop)
  - NAT prerouting DNAT + forward bypass modeling (optional host-input-only vs full-path mode)
  - Nginx reverse proxy upstream routing & client IP allow/deny directives
  - Service socket bind-address checks (loopback vs wildcard)

Any unsupported nftables/proxy construct explicitly returns UNKNOWN.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import re
from typing import Any

from .models import TestCase


@dataclass
class NftRule:
    chain: str
    index: int
    raw: str
    action: str  # accept | drop | reject | dnat | unknown
    iifname: str | None = None
    family_match: str | None = None  # ipv4 | ipv6 | both
    saddr: str | None = None
    dport: int | None = None
    dport_end: int | None = None
    proto: str | None = None
    dnat_to: str | None = None
    packets: int = 0
    bytes_count: int = 0
    supported: bool = True
    unsupported_reason: str = ""


@dataclass
class NftChain:
    name: str
    hook: str | None = None
    policy: str = "accept"
    rules: list[NftRule] = field(default_factory=list)


@dataclass
class ProxyRoute:
    listen_port: int
    upstream_service: str
    upstream_port: int
    allow_cidrs: list[str] = field(default_factory=list)
    deny_all: bool = False
    require_header: tuple[str, str] | None = None
    uses_wrong_realip_var: bool = False
    ip_family: str = "both"


@dataclass
class ConfigSnapshot:
    nft_ruleset: str = ""
    nginx_conf: str = ""
    service_binds: dict[str, str] = field(default_factory=dict)  # service -> bind addr
    include_nat_forward: bool = True
    cloud_model_complete: bool = True


_TABLE_RE = re.compile(r"^\s*table\s+\S+\s+(\S+)\s*\{")
_CHAIN_RE = re.compile(r"^\s*chain\s+(\S+)\s*\{")
_HOOK_POLICY_RE = re.compile(r"type\s+\S+\s+hook\s+(\S+).*?policy\s+(accept|drop)\s*;")
_IIF_RE = re.compile(r'iifname\s+"?([A-Za-z0-9_.:-]+)"?')
_SADDR_V4_RE = re.compile(r"\bip\s+saddr\s+([0-9./]+)")
_SADDR_V6_RE = re.compile(r"\bip6\s+saddr\s+([0-9a-fA-F:./]+)")
_DPORT_RE = re.compile(r"\btcp\s+dport\s+(\d+)(?:-(\d+))?")
_DPORT_SET_RE = re.compile(r"\btcp\s+dport\s*\{")
_COUNTER_RE = re.compile(r"counter\s+packets\s+(\d+)\s+bytes\s+(\d+)")
_COUNTER_STRIP_RE = re.compile(r"\bcounter(?:\s+packets\s+\d+\s+bytes\s+\d+)?\b")
_DNAT_RE = re.compile(r"dnat\s+(?:ip6?\s+)?to\s+(\S+)")


def normalize_nft_rule(raw: str) -> str:
    """Strip dynamic nftables packet/byte counters and collapse whitespace for semantic rule comparison."""
    cleaned = _COUNTER_STRIP_RE.sub("", raw)
    return " ".join(cleaned.split()).strip()

_UNSUPPORTED_TOKENS = (
    " ct mark ",
    " meta mark ",
    " fib ",
    " meter ",
    " limit rate ",
    " jump ",
    " goto ",
)


def parse_nft_ruleset(text: str) -> dict[str, NftChain]:
    """Parse supported nftables ruleset text into chains and ordered rules.

    When multiple tables appear in one snapshot, keeps both bare chain names (first seen)
    and table-qualified keys (`table.chain`) so origin and edge chains never overwrite each other.
    """
    chains: dict[str, NftChain] = {}
    current: NftChain | None = None
    current_table = ""

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        tm = _TABLE_RE.match(raw_line)
        if tm:
            current_table = tm.group(1)
            continue
        if line == "}":
            if current is not None:
                current = None
            else:
                current_table = ""
            continue

        cm = _CHAIN_RE.match(raw_line)
        if cm:
            cname = cm.group(1)
            qname = f"{current_table}.{cname}" if current_table else cname
            current = NftChain(name=qname)
            chains[qname] = current
            if cname not in chains:
                chains[cname] = current
            continue

        if current is None:
            continue

        hm = _HOOK_POLICY_RE.search(line)
        if hm:
            current.hook = hm.group(1)
            current.policy = hm.group(2)
            continue

        # Skip established/related helper rule from static new-connection evaluation
        if "ct state" in line and ("established" in line or "related" in line):
            continue

        padded = f" {line} "
        unsupported = [tok.strip() for tok in _UNSUPPORTED_TOKENS if tok in padded]
        if _DPORT_SET_RE.search(line):
            unsupported.append("dport_set")
        if unsupported:
            current.rules.append(
                NftRule(
                    chain=current.name,
                    index=len(current.rules),
                    raw=line,
                    action="unknown",
                    supported=False,
                    unsupported_reason=f"unsupported_nft_expr:{','.join(unsupported)}",
                )
            )
            continue

        action = "unknown"
        if " dnat " in padded or line.startswith("dnat "):
            action = "dnat"
        elif re.search(r"\baccept\b", line):
            action = "accept"
        elif re.search(r"\bdrop\b", line):
            action = "drop"
        elif re.search(r"\breject\b", line):
            action = "reject"

        iif_m = _IIF_RE.search(line)
        v4_m = _SADDR_V4_RE.search(line)
        v6_m = _SADDR_V6_RE.search(line)
        dp_m = _DPORT_RE.search(line)
        cnt_m = _COUNTER_RE.search(line)
        dnat_m = _DNAT_RE.search(line)

        fam_match = "both"
        saddr = None
        if v4_m:
            fam_match = "ipv4"
            saddr = v4_m.group(1)
        elif v6_m:
            fam_match = "ipv6"
            saddr = v6_m.group(1)
        elif "meta nfproto ipv4" in line:
            fam_match = "ipv4"
        elif "meta nfproto ipv6" in line or "icmpv6" in line:
            fam_match = "ipv6"

        proto = (
            "tcp"
            if "tcp" in line
            else ("icmpv6" if "icmpv6" in line else ("icmp" if re.search(r"\bicmp\b", line) else None))
        )

        dport_start = int(dp_m.group(1)) if dp_m else None
        dport_end = int(dp_m.group(2)) if (dp_m and dp_m.group(2)) else dport_start
        if dport_start is not None and dport_end is not None and dport_end < dport_start:
            dport_start, dport_end = dport_end, dport_start

        current.rules.append(
            NftRule(
                chain=current.name,
                index=len(current.rules),
                raw=line,
                action=action,
                iifname=iif_m.group(1) if iif_m else None,
                family_match=fam_match,
                saddr=saddr,
                dport=dport_start,
                dport_end=dport_end,
                proto=proto,
                dnat_to=dnat_m.group(1) if dnat_m else None,
                packets=int(cnt_m.group(1)) if cnt_m else 0,
                bytes_count=int(cnt_m.group(2)) if cnt_m else 0,
                supported=(action != "unknown"),
                unsupported_reason="" if action != "unknown" else "unknown_action",
            )
        )
    return chains


def _cidr_contains(net_str: str | None, ip_str: str) -> bool:
    if net_str is None:
        return True
    ip_obj = ipaddress.ip_address(ip_str)
    net_obj = ipaddress.ip_network(net_str, strict=False)
    return ip_obj.version == net_obj.version and ip_obj in net_obj


def _rule_matches(rule: NftRule, *, iifname: str, src_ip: str, ip_family: str, dport: int) -> bool:
    if rule.proto in ("icmp", "icmpv6"):
        return False
    if rule.family_match in ("ipv4", "ipv6") and rule.family_match != ip_family:
        return False
    if rule.iifname is not None and rule.iifname != iifname:
        return False
    if rule.saddr is not None and not _cidr_contains(rule.saddr, src_ip):
        return False
    if rule.dport is not None:
        end_port = rule.dport_end if rule.dport_end is not None else rule.dport
        if not (rule.dport <= dport <= end_port):
            return False
    return True


def _port_bounds(rule: NftRule) -> tuple[int, int] | None:
    if rule.dport is None:
        return None
    end_port = rule.dport_end if rule.dport_end is not None else rule.dport
    return (rule.dport, end_port)


def _ports_overlap(r1: NftRule, r2: NftRule) -> bool:
    b1, b2 = _port_bounds(r1), _port_bounds(r2)
    if b1 is None or b2 is None:
        return True
    return b1[0] <= b2[1] and b2[0] <= b1[1]


def _port_covers(outer: NftRule, inner: NftRule) -> bool:
    b_out, b_in = _port_bounds(outer), _port_bounds(inner)
    if b_out is None:
        return True
    if b_in is None:
        return False
    return b_out[0] <= b_in[0] and b_in[1] <= b_out[1]


def eval_nft_chain(
    chain: NftChain | None,
    *,
    iifname: str,
    src_ip: str,
    ip_family: str,
    dport: int,
) -> tuple[str, str]:
    """Evaluate a single nftables chain for a new TCP connection."""
    if chain is None:
        return "UNKNOWN", "missing_chain"

    for rule in chain.rules:
        if not rule.supported:
            return "UNKNOWN", rule.unsupported_reason
        if _rule_matches(rule, iifname=iifname, src_ip=src_ip, ip_family=ip_family, dport=dport):
            if rule.action == "accept":
                return "ALLOW", f"{chain.name}[{rule.index}]:accept"
            if rule.action in ("drop", "reject"):
                return "DENY", f"{chain.name}[{rule.index}]:{rule.action}"
            if rule.action == "dnat":
                return "DNAT", f"{chain.name}[{rule.index}]:dnat:{rule.dnat_to}"

    verdict = "ALLOW" if chain.policy == "accept" else "DENY"
    return verdict, f"{chain.name}:policy:{chain.policy}"


def detect_rule_anomalies(chains: dict[str, NftChain]) -> list[dict[str, Any]]:
    """Detect Shadowing, Correlation, and Generalization anomalies (Al-Shaer & Hamed 2003)."""
    anomalies: list[dict[str, Any]] = []
    seen_chains: set[int] = set()
    for cname, chain in chains.items():
        if id(chain) in seen_chains:
            continue
        seen_chains.add(id(chain))
        rules = [r for r in chain.rules if r.supported and r.proto == "tcp" and r.action in ("accept", "drop", "reject")]
        for i in range(len(rules)):
            r1 = rules[i]
            for j in range(i + 1, len(rules)):
                r2 = rules[j]
                if r1.family_match != r2.family_match and "both" not in (r1.family_match, r2.family_match):
                    continue
                if not _ports_overlap(r1, r2):
                    continue
                if r1.iifname is not None and r2.iifname is not None and r1.iifname != r2.iifname:
                    continue

                # Compare source address subset relationship
                r1_superset = r1.saddr is None
                r2_superset = r2.saddr is None
                if r1.saddr and r2.saddr:
                    n1 = ipaddress.ip_network(r1.saddr, strict=False)
                    n2 = ipaddress.ip_network(r2.saddr, strict=False)
                    if n1.version != n2.version:
                        continue
                    r1_superset = n2.subnet_of(n1)
                    r2_superset = n1.subnet_of(n2)

                r1_port_sup = _port_covers(r1, r2)
                r2_port_sup = _port_covers(r2, r1)
                r1_if_sup = r1.iifname is None or r1.iifname == r2.iifname
                r2_if_sup = r2.iifname is None or r2.iifname == r1.iifname

                r1_covers_r2 = r1_superset and r1_port_sup and r1_if_sup
                r2_covers_r1 = r2_superset and r2_port_sup and r2_if_sup
                diff_action = (r1.action == "accept") != (r2.action == "accept")

                if r1_covers_r2 and diff_action:
                    anomalies.append(
                        {
                            "chain": cname,
                            "type": "Shadowing",
                            "earlier_index": r1.index,
                            "later_index": r2.index,
                            "earlier_raw": r1.raw,
                            "later_raw": r2.raw,
                        }
                    )
                elif r2_covers_r1 and not r1_covers_r2 and diff_action:
                    anomalies.append(
                        {
                            "chain": cname,
                            "type": "Generalization",
                            "earlier_index": r1.index,
                            "later_index": r2.index,
                            "earlier_raw": r1.raw,
                            "later_raw": r2.raw,
                        }
                    )
                elif diff_action and not r1_covers_r2 and not r2_covers_r1:
                    # Partial overlap across dimensions (e.g., iif vs saddr)
                    if (r1_superset and r2_if_sup) or (r2_superset and r1_if_sup):
                        anomalies.append(
                            {
                                "chain": cname,
                                "type": "Correlation",
                                "earlier_index": r1.index,
                                "later_index": r2.index,
                                "earlier_raw": r1.raw,
                                "later_raw": r2.raw,
                            }
                        )
    return anomalies


def _strip_nginx_comments(conf_text: str) -> str:
    """Remove unquoted '#' comments from Nginx configuration lines."""
    out_lines: list[str] = []
    for line in conf_text.splitlines():
        in_quote = False
        cut = len(line)
        for idx, ch in enumerate(line):
            if ch == '"' and (idx == 0 or line[idx - 1] != "\\"):
                in_quote = not in_quote
            elif ch == "#" and not in_quote:
                cut = idx
                break
        out_lines.append(line[:cut])
    return "\n".join(out_lines)


def parse_nginx_route_list(conf_text: str) -> list[ProxyRoute]:
    """Parse all PathGuard Nginx server blocks, preserving per-family blocks sharing a listen port."""
    routes: list[ProxyRoute] = []
    clean_conf = _strip_nginx_comments(conf_text)
    if not clean_conf.strip():
        return routes

    blocks = re.split(r"\bserver\s*\{", clean_conf)
    port_to_svc = {8081: "public", 8082: "backend", 8083: "admin"}

    for blk in blocks[1:]:
        listen_m = re.search(r"listen\s+(?:(\[[^\]]+\]):|([0-9.]+):)?(\d+)", blk)
        pass_m = re.search(r"proxy_pass\s+http://(?:\[[^\]]+\]|[^:]+):(\d+)", blk)
        if not listen_m or not pass_m:
            continue
        fam = "ipv6" if listen_m.group(1) else ("ipv4" if listen_m.group(2) else "both")
        lport = int(listen_m.group(3))
        uport = int(pass_m.group(1))
        allows = [a.strip() for a in re.findall(r"\ballow\s+([^;]+);", blk) if a.strip() != "all"]
        allow_all = bool(re.search(r"\ballow\s+all\s*;", blk))
        deny_all = bool(re.search(r"\bdeny\s+all\s*;", blk)) and not allow_all
        req_hdr = None
        hdr_m = re.search(r'if\s*\(\s*\$http_x_admin_token\s*!=\s*"([^"]+)"\s*\)', blk)
        if hdr_m:
            req_hdr = ("X-Admin-Token", hdr_m.group(1))
        has_realip_directive = bool(re.search(r"\breal_ip_header\s+\S+\s*;", blk)) and "$remote_addr" in blk
        has_remote_addr_guard = bool(
            re.search(r'if\s*\(\s*\$remote_addr\s*!=\s*"[^"]+"\s*\)\s*\{\s*return\s+403\s*;', blk)
        )
        wrong_realip = has_realip_directive or has_remote_addr_guard
        routes.append(
            ProxyRoute(
                listen_port=lport,
                upstream_service=port_to_svc.get(uport, "unknown"),
                upstream_port=uport,
                allow_cidrs=[a.strip() for a in allows],
                deny_all=deny_all,
                require_header=req_hdr,
                uses_wrong_realip_var=wrong_realip,
                ip_family=fam,
            )
        )
    return routes


def parse_nginx_routes(conf_text: str) -> dict[int, ProxyRoute]:
    """Parse simplified PathGuard Nginx server blocks into port -> ProxyRoute map."""
    return {r.listen_port: r for r in parse_nginx_route_list(conf_text)}


def predict_case(
    case: TestCase,
    snapshot: ConfigSnapshot,
    *,
    src_ip: str,
    iifname: str,
    target_port: int,
    has_admin_token: bool = False,
) -> tuple[str, str]:
    """Predict static reachability P(t) in {ALLOW, DENY, UNKNOWN, NA}."""
    if case.expected == "NA":
        return "NA", case.na_reason or "not_applicable"
    if not snapshot.cloud_model_complete:
        return "UNKNOWN", "incomplete_cloud_config"

    chains = parse_nft_ruleset(snapshot.nft_ruleset) if snapshot.nft_ruleset else {}

    # Check if IPv6 ICMPv6 neighbor discovery is blocked in input/forward
    if case.ip_family == "ipv6":
        for cname in ("input", "forward"):
            ch = chains.get(cname)
            if ch:
                for r in ch.rules:
                    if r.proto == "icmpv6" and r.action in ("drop", "reject"):
                        return "DENY", f"{cname}[{r.index}]:icmpv6_blocked"

    # Check NAT prerouting DNAT bypass if enabled in model
    if snapshot.include_nat_forward and "prerouting" in chains:
        pre_v, pre_reason = eval_nft_chain(
            chains.get("prerouting"),
            iifname=iifname,
            src_ip=src_ip,
            ip_family=case.ip_family,
            dport=target_port,
        )
        if pre_v == "DNAT":
            fwd_v, fwd_reason = eval_nft_chain(
                chains.get("forward"),
                iifname=iifname,
                src_ip=src_ip,
                ip_family=case.ip_family,
                dport=target_port,
            )
            return fwd_v, f"nat_dnat_bypass({pre_reason}->{fwd_reason})"

    # Evaluate host input or gateway forward firewall
    if case.ingress == "proxy_overlay" and snapshot.nginx_conf:
        # First check gateway/proxy input chain if present
        if "input" in chains:
            fw_v, fw_r = eval_nft_chain(
                chains.get("input"),
                iifname=iifname,
                src_ip=src_ip,
                ip_family=case.ip_family,
                dport=target_port,
            )
            if fw_v != "ALLOW":
                return fw_v, fw_r
        routes = [r for r in parse_nginx_route_list(snapshot.nginx_conf)
                  if r.listen_port == target_port and r.ip_family in (case.ip_family, "both")]
        if len(routes) > 1:
            return "UNKNOWN", "ambiguous_nginx_listener"
        route = routes[0] if routes else None
        if route is None:
            return "DENY", f"nginx_no_listener:{target_port}"
        if route.uses_wrong_realip_var:
            return "DENY", "nginx_realip_remote_addr_mismatch"
        if route.allow_cidrs or route.deny_all:
            allowed = any(_cidr_contains(c, src_ip) for c in route.allow_cidrs)
            if not allowed and route.deny_all:
                return "DENY", f"nginx_acl_deny:{src_ip}"
        if route.require_header and not has_admin_token:
            return "DENY", "nginx_missing_admin_token"
        if route.upstream_service != case.service_id:
            return "ALLOW", f"nginx_wrong_upstream:{route.upstream_service}"
        return "ALLOW", f"nginx_allow:{route.upstream_service}"

    # Direct IP path: check service bind address + host input chain
    bind_addr = snapshot.service_binds.get(case.service_id)
    if bind_addr in ("127.0.0.1", "::1") and case.ingress == "direct_ip":
        return "DENY", f"service_loopback_only:{bind_addr}"

    if "input" in chains:
        return eval_nft_chain(
            chains.get("input"),
            iifname=iifname,
            src_ip=src_ip,
            ip_family=case.ip_family,
            dport=target_port,
        )
    return "UNKNOWN", "no_firewall_snapshot"
