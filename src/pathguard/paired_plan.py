"""Dual-stack authentication-paired test plan construction (zero label access).

Constructs minimal plans that preserve known-fault regression coverage while ensuring
both IPv4 and IPv6 cover all three authentication states (valid, missing, invalid)
on the administrative reverse-proxy entry. Strictly consumes only public test-plan
definitions and caller-supplied regression sets—never scenario IDs or fault labels.
"""

from __future__ import annotations

from itertools import combinations
from typing import Any, Iterable, Sequence

from .models import TestCase
from .planner import with_auth_controls


def _token_state(case: TestCase) -> str:
    if case.auth_state and case.auth_state != "default":
        return case.auth_state
    parts = case.case_id.split(":")
    if len(parts) >= 5:
        return parts[4]
    return "valid"


def auth_control_cases(
    base_plan: Sequence[TestCase],
    *,
    role: str = "authorized_admin",
    ingress: str = "proxy_overlay",
    service_id: str = "admin",
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return sorted (positive_case_ids, negative_case_ids) for dual-stack auth completeness."""
    full_plan = with_auth_controls(list(base_plan))
    positives = sorted(
        c.case_id
        for c in full_plan
        if c.role == role
        and c.ingress == ingress
        and c.service_id == service_id
        and _token_state(c) == "valid"
    )
    negatives = sorted(
        c.case_id
        for c in full_plan
        if c.role == role
        and c.ingress == ingress
        and c.service_id == service_id
        and _token_state(c) in ("missing", "invalid")
    )
    return tuple(positives), tuple(negatives)


def build_dual_stack_paired_plan(
    base_plan: Sequence[TestCase],
    base_suite: Iterable[str],
    *,
    role: str = "authorized_admin",
    ingress: str = "proxy_overlay",
    service_id: str = "admin",
    include_negatives: bool = True,
) -> tuple[str, ...]:
    """Augment a regression suite with missing dual-stack auth counterpart(s) and negative controls."""
    full_plan = with_auth_controls(list(base_plan))
    allowed_ids = {c.case_id for c in full_plan}
    selected = set(base_suite)
    unknown = selected - allowed_ids
    if unknown:
        raise ValueError(f"Unknown case_ids not in plan: {sorted(unknown)}")

    positives, negatives = auth_control_cases(
        base_plan, role=role, ingress=ingress, service_id=service_id
    )
    selected.update(positives)
    if include_negatives:
        selected.update(negatives)
    return tuple(sorted(selected))


def enumerate_paired_minimal_plans(
    base_plan: Sequence[TestCase],
    base_solutions: Sequence[Iterable[str]],
    *,
    role: str = "authorized_admin",
    ingress: str = "proxy_overlay",
    service_id: str = "admin",
) -> dict[str, Any]:
    """Map every base minimal regression solution into its deduplicated dual-stack paired plan."""
    positives, negatives = auth_control_cases(
        base_plan, role=role, ingress=ingress, service_id=service_id
    )
    pos_set = set(positives)
    mapping: list[dict[str, Any]] = []
    unique_plans: dict[tuple[str, ...], str] = {}

    raw_paired = [
        build_dual_stack_paired_plan(
            base_plan,
            sol,
            role=role,
            ingress=ingress,
            service_id=service_id,
            include_negatives=True,
        )
        for sol in base_solutions
    ]
    for plan_tuple in sorted(set(raw_paired)):
        unique_plans[plan_tuple] = f"P{len(unique_plans) + 1:02d}"

    for idx, (sol, paired_tuple) in enumerate(zip(base_solutions, raw_paired), start=1):
        sol_set = set(sol)
        missing_pos = sorted(pos_set - sol_set)
        mapping.append({
            "source_id": f"S{idx:02d}",
            "negative_id": f"N{idx:02d}",
            "paired_id": unique_plans[paired_tuple],
            "base_size": len(sol_set),
            "paired_size": len(paired_tuple),
            "added_positives": missing_pos,
        })

    return {
        "required_auth_positives": list(positives),
        "required_auth_negatives": list(negatives),
        "source_count": len(base_solutions),
        "distinct_paired_count": len(unique_plans),
        "paired_plans": {pid: list(pt) for pt, pid in unique_plans.items()},
        "mapping": mapping,
    }


def verify_paired_lower_bound(
    base_plan: Sequence[TestCase],
    required_base: Iterable[str],
    coverage_by_target: dict[str, set[str]],
    *,
    role: str = "authorized_admin",
    ingress: str = "proxy_overlay",
    service_id: str = "admin",
) -> dict[str, Any]:
    """Independently prove the minimum size under base coverage + dual-stack 6-state auth."""
    base_ids = {c.case_id for c in base_plan}
    positives, negatives = auth_control_cases(
        base_plan, role=role, ingress=ingress, service_id=service_id
    )
    forced = set(required_base) | set(positives)
    remaining = [cases for cases in coverage_by_target.values() if not (cases & forced)]
    candidates = sorted(base_ids - forced)

    counts_by_total: dict[int, int] = {}
    solutions: list[tuple[str, ...]] = []
    max_extra = len(remaining) + 1
    for k in range(0, max_extra + 1):
        sols = {
            tuple(sorted(forced | set(extra) | set(negatives)))
            for extra in combinations(candidates, k)
            if all(req.intersection(extra) for req in remaining)
        }
        total_size = len(forced) + k + len(negatives)
        counts_by_total[total_size] = len(sols)
        if sols:
            solutions = sorted(sols)
            break

    return {
        "forced_base_size": len(forced),
        "negative_auth_size": len(negatives),
        "minimum_total_size": len(solutions[0]) if solutions else None,
        "counts_by_total_size": counts_by_total,
        "distinct_solutions": len(solutions),
        "solutions": [list(s) for s in solutions],
    }
