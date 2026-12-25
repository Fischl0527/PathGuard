"""Evidence-assisted fault layer localization engine (strictly zero label leakage).

Supports three ablation modes:
  - client_only: uses only client TCP/TLS/HTTP/response_service_id observations
  - client_plus_config: adds static configuration snapshot P(t), rule anomalies, Nginx & bind configs
  - full_evidence: adds server origin request_id logs and fault-correlated nftables counter deltas

Canonical fault layers:
  - firewall_ipv6_policy
  - firewall_ipv4_policy
  - firewall_rule_order
  - nat_forward_bypass
  - reverse_proxy_config
  - service_binding
"""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
import re
from typing import Any

from .config_model import (
    ConfigSnapshot,
    NftChain,
    detect_rule_anomalies,
    normalize_nft_rule,
    parse_nft_ruleset,
    parse_nginx_route_list,
)
from .diff_engine import evaluate_record, is_deviation
from .models import DiagnosisResult, ProbeRecord


@dataclass(frozen=True)
class TopologyProfile:
    """Externalized network topology parameters for portable cross-layer diagnosis."""

    service_ports: dict[str, tuple[int, ...]] = field(
        default_factory=lambda: {"public": (8081, 8091), "backend": (8082, 8092), "admin": (8083, 8093)}
    )
    proxy_port_to_service: dict[int, str] = field(
        default_factory=lambda: {8091: "public", 8092: "backend", 8093: "admin"}
    )
    proxy_upstream_ips: tuple[str, ...] = ("10.240.20.10", "fd42:7067:20::10")
    ipv6_proxy_upstream_ip: str = "fd42:7067:20::10"
    edge_iif_prefix: str = "eth_"
    origin_wan_iif: str = "eth0"
    overlay_acl_ports: tuple[int, ...] = (8092, 8093)
    admin_proxy_port: int = 8093
    direct_restricted_ports: tuple[int, ...] = (8082, 8083)


DEFAULT_TOPOLOGY = TopologyProfile()
_SVC_PORTS = DEFAULT_TOPOLOGY.service_ports
_PORT_TO_SVC = DEFAULT_TOPOLOGY.proxy_port_to_service
_HARD_EVIDENCE_PREFIXES = (
    "static_rule_anomaly:",
    "nft_",
    "edge_iif_drop:",
    "nginx_",
    "runtime_socket_",
    "counter_delta_",
    "counter_hit_",
    "proxy_502_",
    "direct_refused_",
    "client_observed_wrong_service_id",
)


@lru_cache(maxsize=64)
def _cached_nft_analysis(nft_ruleset: str) -> tuple[dict[str, NftChain], tuple[dict[str, Any], ...]]:
    chains = parse_nft_ruleset(nft_ruleset)
    return chains, tuple(detect_rule_anomalies(chains))


@lru_cache(maxsize=64)
def _cached_nginx_routes(nginx_conf: str):
    return tuple(parse_nginx_route_list(nginx_conf))


def _add_score(scores: dict[str, dict[str, Any]], layer: str, pts: float, reason: str) -> None:
    entry = scores.setdefault(layer, {"layer": layer, "score": 0.0, "reasons": []})
    entry["score"] += pts
    if reason not in entry["reasons"]:
        entry["reasons"].append(reason)


def _is_benign_proxy_upstream_rule(raw: str, topology: TopologyProfile = DEFAULT_TOPOLOGY) -> bool:
    return any(ip in raw for ip in topology.proxy_upstream_ips) and "accept" in raw


def _has_hard_evidence(cand: dict[str, Any]) -> bool:
    return any(
        any(r.startswith(pref) for pref in _HARD_EVIDENCE_PREFIXES)
        for r in cand.get("reasons", [])
    )


def _rule_matches_anomalies(raw_rule: str, anomalies: list[dict[str, Any]]) -> bool:
    norm_hit = normalize_nft_rule(raw_rule)
    if not norm_hit:
        return False
    for a in anomalies:
        norm_earlier = normalize_nft_rule(str(a.get("earlier_raw", "")))
        if norm_earlier and (norm_earlier == norm_hit or norm_earlier in norm_hit or norm_hit in norm_earlier):
            return True
    return False


def _score_deviation_group(
    deviations: list[ProbeRecord],
    *,
    snapshot: ConfigSnapshot | None,
    ablation_mode: str,
    chains: dict[str, NftChain],
    all_anomalies: list[dict[str, Any]],
    topology: TopologyProfile = DEFAULT_TOPOLOGY,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], int, int]:
    """Score candidate fault layers for a set (or cluster) of deviating records.

    Design note: Under compound faults, host firewall attribution intentionally requires
    runtime counter-hit evidence (`counter_hit_*` in Tier 3) or an explicit static anomaly
    before being promoted to a hard cluster layer, preventing false-positive layers when
    the static model diverges from runtime forwarding.
    """
    scores: dict[str, dict[str, Any]] = {}
    v4_devs = [r for r in deviations if r.ip_family == "ipv4"]
    v6_devs = [r for r in deviations if r.ip_family == "ipv6"]
    proxy_devs = [r for r in deviations if r.ingress == "proxy_overlay"]
    direct_devs = [r for r in deviations if r.ingress == "direct_ip"]
    wrong_svc_devs = [r for r in deviations if r.observed == "WRONG_SERVICE"]
    http_403_devs = [r for r in deviations if r.http_status in (401, 403)]
    http_502_devs = [r for r in deviations if r.http_status in (502, 504)]
    refused_devs = [r for r in deviations if r.tcp_status == "refused"]
    dev_svcs = {r.service_id for r in deviations}
    dev_ports = {p for s in dev_svcs for p in topology.service_ports.get(s, ())}
    dev_fams = {r.ip_family for r in deviations}
    has_leak = any(r.diff_status in ("INTENT_LEAK", "RUNTIME_BYPASS") for r in deviations)
    has_false_deny = any(r.diff_status == "INTENT_FALSE_DENY" for r in deviations)

    # --- Tier 1: Client-only observable evidence ---
    if wrong_svc_devs:
        _add_score(scores, "reverse_proxy_config", 8.0, "client_observed_wrong_service_id")

    if http_403_devs and proxy_devs:
        _add_score(scores, "reverse_proxy_config", 5.0, "proxy_returned_http_403_on_allowed_intent")

    if v6_devs and not v4_devs:
        _add_score(scores, "firewall_ipv6_policy", 4.5, "deviation_isolated_to_ipv6_family")
    elif v4_devs and not v6_devs:
        _add_score(scores, "firewall_ipv4_policy", 4.0, "deviation_isolated_to_ipv4_family")
    else:
        if proxy_devs and not direct_devs:
            _add_score(scores, "reverse_proxy_config", 3.5, "deviation_isolated_to_proxy_ingress")
        elif direct_devs and not proxy_devs:
            _add_score(scores, "firewall_ipv4_policy", 2.5, "direct_ingress_dual_stack_deviation")
            _add_score(scores, "service_binding", 2.0, "possible_direct_bind_exposure")
            _add_score(scores, "nat_forward_bypass", 2.0, "possible_nat_forward_bypass")
        else:
            _add_score(scores, "firewall_ipv4_policy", 2.2, "multi_ingress_deviation")
            _add_score(scores, "firewall_rule_order", 1.8, "possible_rule_order_conflict")

    # --- Tier 2: Static configuration snapshot, anomalies, Nginx & socket binds ---
    anomalies: list[dict[str, Any]] = []
    if ablation_mode in ("client_plus_config", "full_evidence") and snapshot is not None:
        # Keep anomalies relevant to deviated ports & matching IP family, excluding edge iif Generalization
        for a in all_anomalies:
            earlier_raw = str(a["earlier_raw"])
            later_raw = str(a["later_raw"])
            if not any(str(p) in earlier_raw or str(p) in later_raw for p in dev_ports):
                continue
            if f'iifname "{topology.edge_iif_prefix}' in earlier_raw and a["type"] == "Generalization":
                continue
            if "ip6 saddr" in earlier_raw and "ipv6" not in dev_fams:
                continue
            if "ip saddr" in earlier_raw and "ipv4" not in dev_fams:
                continue
            anomalies.append(a)

        if anomalies and direct_devs:
            _add_score(scores, "firewall_rule_order", 8.5, f"static_rule_anomaly:{anomalies[0]['type']}")

        # NAT prerouting DNAT rules targeting deviated ports & families
        for cname, ch in chains.items():
            if not cname.endswith("prerouting"):
                continue
            matched_dnat = any(
                r.action == "dnat"
                and (r.dport is None or r.dport in dev_ports)
                and (r.family_match in (None, "both") or r.family_match in dev_fams)
                for r in ch.rules
            )
            if matched_dnat and direct_devs and has_leak:
                _add_score(scores, "nat_forward_bypass", 9.0, "nft_prerouting_dnat_chain_present")
                break

        origin_in = chains.get("pg_origin.input") or chains.get("input")
        if origin_in:
            if v6_devs and has_false_deny:
                if any(r.proto == "icmpv6" and r.action in ("drop", "reject") for r in origin_in.rules):
                    _add_score(scores, "firewall_ipv6_policy", 9.0, "nft_icmpv6_nd_blocked")
                if any(topology.ipv6_proxy_upstream_ip in r.raw and r.action in ("drop", "reject") for r in origin_in.rules):
                    _add_score(scores, "firewall_ipv6_policy", 9.0, "nft_ipv6_proxy_upstream_blocked")

            # Origin blanket ingress drop (e.g., iifname "eth0" counter drop)
            if has_false_deny and any(
                r.action in ("drop", "reject") and r.dport is None and r.saddr is None and r.proto is None
                for r in origin_in.rules
            ):
                _add_score(scores, "firewall_ipv4_policy", 8.5, "nft_origin_blanket_ingress_drop")

            # Default policy accept
            if origin_in.policy == "accept" and direct_devs and any(r.diff_status == "INTENT_LEAK" for r in direct_devs):
                if v6_devs and not v4_devs:
                    _add_score(scores, "firewall_ipv6_policy", 8.0, "nft_policy_accept_ipv6_exposed")
                else:
                    _add_score(scores, "firewall_ipv4_policy", 8.0, "nft_input_default_policy_accept")

        # Edge interface drop rules & edge forward policy drop
        edge_fwd = chains.get("pg_edge.forward") or chains.get("forward")
        if edge_fwd and edge_fwd.policy == "drop" and direct_devs and has_false_deny:
            _add_score(scores, "firewall_ipv4_policy", 8.5, "nft_edge_forward_policy_drop")

        for cname, ch in chains.items():
            if "pg_edge" in cname or cname in ("forward", "input"):
                for r in ch.rules:
                    if r.action in ("drop", "reject") and r.iifname and r.iifname.startswith(topology.edge_iif_prefix) and r.dport in dev_ports:
                        if has_false_deny:
                            _add_score(scores, "firewall_ipv4_policy", 8.5, f"edge_iif_drop:{r.iifname}:{r.dport}")

        # Nginx reverse proxy config inspection (scoped to proxy_devs & deviated ports/families)
        if snapshot.nginx_conf and proxy_devs:
            routes = _cached_nginx_routes(snapshot.nginx_conf)
            for route in routes:
                lport = route.listen_port
                if lport not in dev_ports:
                    continue
                if route.ip_family in ("ipv4", "ipv6") and route.ip_family not in dev_fams:
                    continue
                if route.uses_wrong_realip_var and has_false_deny:
                    _add_score(scores, "reverse_proxy_config", 8.5, "nginx_realip_remote_addr_conflict")
                expected_svc = topology.proxy_port_to_service.get(lport)
                if expected_svc and route.upstream_service != expected_svc:
                    _add_score(scores, "reverse_proxy_config", 10.0, f"nginx_wrong_upstream:{lport}->{route.upstream_service}")
                if lport in topology.overlay_acl_ports and not route.deny_all and has_leak:
                    _add_score(scores, "reverse_proxy_config", 10.0, f"nginx_missing_deny_all:{lport}")
                if lport == topology.admin_proxy_port and not route.require_header and any(
                    r.service_id == "admin" and r.ingress == "proxy_overlay" and r.observed == "ALLOW"
                    for r in proxy_devs
                ):
                    _add_score(scores, "reverse_proxy_config", 10.0, "nginx_missing_admin_token_check")

    # --- Tier 3: Full evidence (live socket binds + origin logs + direction-aware nft counter deltas) ---
    total_counter_hits = 0
    server_hits = sum(1 for r in deviations if r.server_log_hit)
    if ablation_mode == "full_evidence":
        if snapshot is not None:
            for svc in dev_svcs:
                bval = snapshot.service_binds.get(svc, "::")
                if bval in ("127.0.0.1", "::1") and any(
                    r.service_id == svc and r.diff_status == "INTENT_FALSE_DENY" for r in deviations
                ):
                    _add_score(scores, "service_binding", 10.5, f"runtime_socket_{svc}_loopback_only_bind")
                elif bval == "0.0.0.0" and any(
                    r.service_id == svc and r.ip_family == "ipv6" and r.diff_status == "INTENT_FALSE_DENY" for r in deviations
                ):
                    _add_score(scores, "service_binding", 10.5, f"runtime_socket_{svc}_ipv4_only_bind")
            origin_in = chains.get("pg_origin.input") or chains.get("input")
            if (
                origin_in
                and direct_devs
                and has_leak
                and any(
                    r.action == "accept" and r.saddr is None and r.iifname is None and r.dport in topology.direct_restricted_ports and r.dport in dev_ports
                    for r in origin_in.rules
                )
                and any(snapshot.service_binds.get(s, "") in ("::", "0.0.0.0") for s in ("backend", "admin") if s in dev_svcs)
            ):
                _add_score(scores, "service_binding", 10.0, "runtime_socket_wildcard_on_open_port")

        unique_hits: dict[tuple[str, str, int, str], dict[str, Any]] = {}
        for r in deviations:
            for hit in r.counter_hits:
                raw_chain = str(hit.get("chain", ""))
                ch_bare = raw_chain.rsplit(".", 1)[-1]
                node_name = str(hit.get("node", ""))
                if "." in raw_chain and (
                    raw_chain == f"pg_{node_name}.{ch_bare}"
                    or (chains.get(raw_chain) is not None and chains.get(raw_chain) is chains.get(ch_bare))
                ):
                    canon_chain = ch_bare
                else:
                    canon_chain = raw_chain
                norm_raw = normalize_nft_rule(str(hit.get("raw", "")))
                key = (node_name, canon_chain, int(hit.get("index", -1)), norm_raw)
                prev = unique_hits.get(key)
                if prev is None or int(hit.get("delta_packets", 0)) > int(prev.get("delta_packets", 0)):
                    unique_hits[key] = dict(hit, chain=canon_chain)

        for hit in unique_hits.values():
            delta = int(hit.get("delta_packets", 0))
            if delta <= 0:
                continue
            total_counter_hits += delta
            ch_name = str(hit.get("chain", "")).rsplit(".", 1)[-1]
            raw_rule = str(hit.get("raw", ""))

            if _is_benign_proxy_upstream_rule(raw_rule, topology):
                continue

            if ch_name in ("prerouting", "postrouting") and ("dnat" in raw_rule or "masquerade" in raw_rule):
                if direct_devs and has_leak and any(str(p) in raw_rule for p in dev_ports):
                    _add_score(scores, "nat_forward_bypass", 11.0, f"counter_delta_{ch_name}:+{delta}")
            elif anomalies and direct_devs and _rule_matches_anomalies(raw_rule, anomalies):
                _add_score(scores, "firewall_rule_order", 10.5, f"counter_hit_anomalous_rule:+{delta}")
            elif "icmpv6" in raw_rule and "drop" in raw_rule:
                if v6_devs and has_false_deny:
                    _add_score(scores, "firewall_ipv6_policy", 10.0, f"counter_hit_icmpv6_drop:+{delta}")
            elif topology.ipv6_proxy_upstream_ip in raw_rule and "drop" in raw_rule:
                if v6_devs and has_false_deny:
                    _add_score(scores, "firewall_ipv6_policy", 10.0, f"counter_hit_v6_proxy_drop:+{delta}")
            elif f'iifname "{topology.edge_iif_prefix}' in raw_rule and "drop" in raw_rule:
                if has_false_deny and any(str(p) in raw_rule for p in dev_ports):
                    _add_score(scores, "firewall_ipv4_policy", 10.0, f"counter_hit_edge_iif_drop:+{delta}")
            elif f'iifname "{topology.origin_wan_iif}"' in raw_rule and "drop" in raw_rule:
                if has_false_deny:
                    _add_score(scores, "firewall_ipv4_policy", 10.0, f"counter_hit_origin_blanket_drop:+{delta}")
            elif any(str(p) in raw_rule for p in dev_ports):
                is_accept_rule = "accept" in raw_rule
                if is_accept_rule and not has_leak:
                    continue
                if not is_accept_rule and not has_false_deny:
                    continue
                if "ip6 saddr" in raw_rule and v6_devs and not v4_devs:
                    _add_score(scores, "firewall_ipv6_policy", 9.0, f"counter_hit_ipv6_rule:+{delta}")
                elif "ip saddr" in raw_rule and v4_devs:
                    _add_score(scores, "firewall_ipv4_policy", 7.0, f"counter_hit_ipv4_rule:+{delta}")

        if http_502_devs and server_hits == 0 and snapshot is not None:
            for svc in dev_svcs:
                if snapshot.service_binds.get(svc) in ("127.0.0.1", "::1", "0.0.0.0"):
                    _add_score(scores, "service_binding", 6.0, "proxy_502_zero_origin_log_with_bind_mismatch")

        if refused_devs and server_hits == 0 and snapshot is not None:
            for svc in dev_svcs:
                if snapshot.service_binds.get(svc) in ("127.0.0.1", "::1", "0.0.0.0"):
                    _add_score(scores, "service_binding", 6.0, "direct_refused_with_bind_mismatch")

    ranked = sorted(scores.values(), key=lambda x: (-x["score"], x["layer"]))
    return ranked, anomalies, server_hits, total_counter_hits


def diagnose_scenario(
    scenario_id: str,
    records: list[ProbeRecord],
    *,
    snapshot: ConfigSnapshot | None = None,
    ablation_mode: str = "full_evidence",
    topology: TopologyProfile = DEFAULT_TOPOLOGY,
) -> DiagnosisResult:
    """Rank candidate fault layers strictly from observable runtime & config evidence.

    Never inspects mutation labels, fault_class annotations, or script filenames.
    Also performs per-cluster attribution across independent (ingress, service_id, diff_status)
    deviation groups to localize compound multi-fault configurations.
    """
    if ablation_mode not in ("client_only", "client_plus_config", "full_evidence"):
        raise ValueError(f"Unsupported ablation_mode: {ablation_mode!r}")

    for rec in records:
        evaluate_record(rec)

    deviations = [r for r in records if is_deviation(r)]
    unknowns = [r for r in records if r.diff_status == "OBSERVATION_UNKNOWN"]

    if not deviations and unknowns:
        unhealthy = [r for r in unknowns if not r.health_ok]
        cf502 = [r for r in unknowns if r.http_status in (502, 504)]
        cands = []
        if unhealthy:
            cands.append({"layer": "service_binding", "score": 8.0, "reasons": ["target_service_health_check_failed"]})
        elif cf502:
            cands.append({"layer": "reverse_proxy_config", "score": 8.0, "reasons": ["proxy_502_504_upstream_unreachable"]})
        else:
            cands.append({"layer": "firewall_ipv4_policy", "score": 4.0, "reasons": ["network_or_link_unconfirmed_timeout"]})
        abstained = (not unhealthy and not cf502)
        pred_layers = [] if abstained else [cands[0]["layer"]]
        return DiagnosisResult(
            scenario_id=scenario_id,
            case_id=unknowns[0].case_id,
            ablation_mode=ablation_mode,
            abstained=abstained,
            candidates=cands,
            evidence_summary={
                "deviation_count": 0,
                "unknown_count": len(unknowns),
                "unhealthy_count": len(unhealthy),
                "reason": "health_or_proxy_outage_detected" if (unhealthy or cf502) else "unconfirmed_network_unknown",
            },
            fix_suggestion="检测到目标模拟服务健康检查失败或反代网关 502 异常，请先恢复服务进程或链路连通性。",
            predicted_layers=pred_layers,
        )

    if not deviations:
        return DiagnosisResult(
            scenario_id=scenario_id,
            case_id="none",
            ablation_mode=ablation_mode,
            abstained=True,
            candidates=[],
            evidence_summary={
                "deviation_count": 0,
                "unknown_count": 0,
                "reason": "no_evidenced_deviation_observed",
            },
            fix_suggestion="未观测到可证实的策略偏差。",
            predicted_layers=[],
        )

    v4_devs = [r for r in deviations if r.ip_family == "ipv4"]
    v6_devs = [r for r in deviations if r.ip_family == "ipv6"]
    wrong_svc_devs = [r for r in deviations if r.observed == "WRONG_SERVICE"]
    http_403_devs = [r for r in deviations if r.http_status in (401, 403)]
    timeout_devs = [r for r in deviations if r.tcp_status == "timeout"]

    chains: dict[str, NftChain] = {}
    all_anomalies: list[dict[str, Any]] = []
    if ablation_mode in ("client_plus_config", "full_evidence") and snapshot is not None and snapshot.nft_ruleset:
        chains, cached_anoms = _cached_nft_analysis(snapshot.nft_ruleset)
        all_anomalies = list(cached_anoms)

    ranked, anomalies, server_hits, total_counter_hits = _score_deviation_group(
        deviations,
        snapshot=snapshot,
        ablation_mode=ablation_mode,
        chains=chains,
        all_anomalies=all_anomalies,
        topology=topology,
    )

    if ablation_mode == "client_only":
        if not wrong_svc_devs and not http_403_devs and len(timeout_devs) == len(deviations) and not (v6_devs and not v4_devs):
            return DiagnosisResult(
                scenario_id=scenario_id,
                case_id=deviations[0].case_id,
                ablation_mode=ablation_mode,
                abstained=True,
                candidates=ranked,
                evidence_summary={
                    "deviation_count": len(deviations),
                    "reason": "client_timeout_only_insufficient_for_layer_isolation",
                },
                fix_suggestion="仅凭客户端超时无法区分防火墙策略、路由与代理故障，需结合配置快照与规则计数定位。",
                predicted_layers=[],
            )

    # --- Per-cluster multi-fault attribution across independent (ingress, service_id, diff_status) groups ---
    clusters: dict[tuple[str, str, str], list[ProbeRecord]] = {}
    for r in deviations:
        ckey = (r.ingress, r.service_id, r.diff_status)
        clusters.setdefault(ckey, []).append(r)

    cluster_summaries: list[dict[str, Any]] = []
    hard_cluster_layers: list[str] = []
    if ablation_mode != "client_only" and len(clusters) > 1:
        for (ing, svc, dstat), c_devs in sorted(clusters.items()):
            c_ranked, _, _, _ = _score_deviation_group(
                c_devs,
                snapshot=snapshot,
                ablation_mode=ablation_mode,
                chains=chains,
                all_anomalies=all_anomalies,
                topology=topology,
            )
            if not c_ranked:
                continue
            top_c = c_ranked[0]
            has_hard = _has_hard_evidence(top_c)
            cluster_summaries.append({
                "cluster": f"{ing}:{svc}:{dstat}",
                "count": len(c_devs),
                "top_layer": top_c["layer"],
                "score": round(float(top_c["score"]), 2),
                "hard_evidence": has_hard,
                "reasons": list(top_c["reasons"]),
            })
            if has_hard and top_c["layer"] not in hard_cluster_layers:
                hard_cluster_layers.append(top_c["layer"])

    top_layer = ranked[0]["layer"] if ranked else "unknown"
    if hard_cluster_layers:
        predicted_layers = list(hard_cluster_layers)
    elif ranked:
        predicted_layers = [ranked[0]["layer"]]
    else:
        predicted_layers = []

    fix_suggestion, fix_diff = _build_fix_recommendation(top_layer, deviations, anomalies)

    return DiagnosisResult(
        scenario_id=scenario_id,
        case_id=deviations[0].case_id,
        ablation_mode=ablation_mode,
        abstained=False,
        candidates=ranked,
        evidence_summary={
            "deviation_count": len(deviations),
            "ipv4_deviations": len(v4_devs),
            "ipv6_deviations": len(v6_devs),
            "server_log_hits": server_hits,
            "counter_delta_packets": total_counter_hits,
            "static_anomalies": len(anomalies),
            "cluster_count": len(clusters),
            "clusters": cluster_summaries,
        },
        fix_suggestion=fix_suggestion,
        fix_diff=fix_diff,
        predicted_layers=predicted_layers,
    )


def _build_fix_recommendation(
    layer: str,
    deviations: list[ProbeRecord],
    anomalies: list[dict[str, Any]],
) -> tuple[str, str]:
    sample = deviations[0]
    if layer == "nat_forward_bypass":
        return (
            "检测到 NAT prerouting DNAT 与 postrouting 伪装经由 forward 链绕过主机 input 过滤策略，建议移除非授权 DNAT 映射并在 forward 链显式收紧来源限制。",
            "--- a/edge.nft\n+++ b/edge.nft\n- ip saddr 10.240.10.0/24 tcp dport 8083 counter dnat ip to 10.240.20.20:8083\n+ # 仅通过受控代理或私有组网暴露管理服务",
        )
    if layer == "firewall_ipv6_policy":
        return (
            "检测到 IPv6 地址族过滤策略与 IPv4 不一致或误拦截 ICMPv6 邻居发现，建议在 table inet 中补齐对应 ip6 saddr 规则并放行基础 ICMPv6 报文。",
            "--- a/origin.nft\n+++ b/origin.nft\n+ icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, packet-too-big } counter accept\n+ ip6 saddr fd42:7067:10::/64 tcp dport 8081-8083 counter drop",
        )
    if layer == "firewall_rule_order":
        atype = anomalies[0]["type"] if anomalies else "Shadowing"
        return (
            f"检测到防火墙规则顺序冲突（{atype}），靠前的宽泛规则遮蔽了后续精细策略，建议将更具体的拒绝/放行规则前置。",
            "--- a/origin.nft\n+++ b/origin.nft\n# 将特定来源与端口的精细规则移至宽泛网段规则之前",
        )
    if layer == "reverse_proxy_config":
        return (
            f"检测到反向代理路径（服务 {sample.service_id}）存在上游错配或缺少 deny all / 令牌校验，建议核对 proxy_pass 端口与 ACL 规则。",
            f"--- a/nginx.conf\n+++ b/nginx.conf\n  location / {{\n-   proxy_pass http://10.240.20.20:wrong_port;\n+   proxy_pass http://10.240.20.20:{8081 if sample.service_id == 'public' else (8082 if sample.service_id == 'backend' else 8083)};\n  }}",
        )
    if layer == "service_binding":
        return (
            f"检测到服务 {sample.service_id} 监听绑定地址不符合双栈与最小权限隔离要求，建议按服务暴露级别精确绑定监听地址。",
            "--- a/service.env\n+++ b/service.env\n- PG_BIND_SERVICE=misconfigured\n+ PG_BIND_SERVICE=:: (配合主机防火墙最小权限策略)",
        )
    return (
        "检测到主机或网关 IPv4 访问控制规则偏差（来源前缀、目标端口、入口接口或默认策略错误），建议恢复默认 drop 策略并收紧最小权限放行规则。",
        "--- a/origin.nft\n+++ b/origin.nft\n- chain input { type filter hook input priority 0; policy accept; }\n+ chain input { type filter hook input priority 0; policy drop; }",
    )
