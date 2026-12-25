"""Deterministic test-case planner with dual-stack pairing and NA handling."""

from __future__ import annotations

from dataclasses import replace
from typing import Iterable

from .intent import IntentSpec
from .models import TestCase


def build_test_plan(
    spec: IntentSpec,
    supported_families: set[str] | None = None,
    supported_ingresses: set[str] | None = None,
    weight_override: dict[str, float] | None = None,
) -> list[TestCase]:
    """Expand validated intent rules into deterministic candidate test cases."""
    weights = dict(spec.risk_weights)
    if weight_override:
        weights.update({k: float(v) for k, v in weight_override.items()})

    cases: list[TestCase] = []
    for rule in spec.rules:
        pair_id = f"{rule.role}:{rule.ingress}:{rule.service}"
        for fam in rule.families:
            case_id = f"{rule.role}:{rule.ingress}:{fam}:{rule.service}"
            expected = rule.expected.upper()
            na_reason = rule.na_reason

            if expected != "NA":
                if supported_families is not None and fam not in supported_families:
                    expected = "NA"
                    na_reason = f"family_{fam}_unsupported"
                elif supported_ingresses is not None and rule.ingress not in supported_ingresses:
                    expected = "NA"
                    na_reason = f"ingress_{rule.ingress}_unsupported"

            cases.append(
                TestCase(
                    case_id=case_id,
                    rule_id=rule.rule_id,
                    pair_id=pair_id,
                    role=rule.role,
                    ingress=rule.ingress,
                    ip_family=fam,
                    service_id=rule.service,
                    protocol=rule.protocol,
                    expected=expected,
                    severity=rule.severity,
                    risk_weight=float(weights.get(rule.service, 1.0)),
                    dual_stack_parity=rule.dual_stack_parity,
                    na_reason=na_reason,
                )
            )
    cases.sort(key=lambda c: (c.rule_id, c.ip_family))
    return cases


def active_cases(cases: Iterable[TestCase]) -> list[TestCase]:
    """Return executable test cases (excluding NA combinations)."""
    return [c for c in cases if c.expected != "NA"]


def dual_stack_pairs(cases: Iterable[TestCase]) -> dict[str, dict[str, TestCase]]:
    """Group test cases by (role, ingress, service) into {ipv4, ipv6} pairs."""
    grouped: dict[str, dict[str, TestCase]] = {}
    for c in cases:
        grouped.setdefault(c.pair_id, {})[c.ip_family] = c
    return grouped


def with_auth_controls(cases: Iterable[TestCase]) -> list[TestCase]:
    """Add two negative controls per permitted admin proxy path in the isolated lab."""
    plan = list(cases)
    ids = {case.case_id for case in plan}
    for case in tuple(plan):
        if (case.role, case.ingress, case.service_id, case.expected) != (
            "authorized_admin", "proxy_overlay", "admin", "ALLOW"
        ):
            continue
        for state in ("missing", "invalid"):
            case_id = f"{case.case_id}:{state}"
            if case_id not in ids:
                plan.append(replace(case, case_id=case_id, pair_id=f"{case.pair_id}:{state}",
                                    expected="DENY", auth_state=state))
                ids.add(case_id)
    return plan
