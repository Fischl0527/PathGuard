"""Adaptive follow-up test selection under incomplete/unknown observations.

Strictly runtime-only: depends exclusively on visible primary ProbeRecords,
independent health_ok status, and the public TestCase catalog. Never reads
ground-truth labels, scenario IDs, or future observations.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Sequence

from .models import ProbeRecord, TestCase

VALID_POLICIES = (
    "paired21",
    "sibling",
    "ingress_service",
    "service",
    "ingress",
    "all_remaining",
    "full40",
)


@dataclass(frozen=True)
class FollowupDecision:
    policy: str
    primary_cases: tuple[str, ...]
    followup_cases: tuple[str, ...]
    selected_cases: tuple[str, ...]
    triggered_by_unknown: tuple[str, ...]
    skipped_unhealthy: tuple[str, ...]
    reasons: tuple[str, ...] = field(default_factory=tuple)
    primary_status_counts: dict[str, int] = field(default_factory=dict)


def select_followup_cases(
    primary_records: Sequence[ProbeRecord],
    catalog: Sequence[TestCase],
    *,
    policy: str = "ingress_service",
    expected_run_id: str | None = None,
) -> FollowupDecision:
    """Choose additional test cases when healthy primary probes return UNKNOWN."""
    if policy not in VALID_POLICIES:
        raise ValueError(f"Unsupported followup policy: {policy!r}. Expected one of {VALID_POLICIES}")

    by_id = {c.case_id: c for c in catalog}
    if not by_id:
        raise ValueError("Empty test case catalog")

    seen_primary: list[str] = []
    seen_set: set[str] = set()
    status_counts: Counter[str] = Counter()
    triggered: list[str] = []
    skipped_unhealthy: list[str] = []

    for rec in primary_records:
        if expected_run_id is not None and rec.run_id and rec.run_id != expected_run_id:
            raise ValueError(f"Run ID mismatch: expected {expected_run_id!r}, got {rec.run_id!r}")
        if rec.case_id not in by_id:
            raise ValueError(f"Primary record case_id not in catalog: {rec.case_id!r}")
        if rec.case_id not in seen_set:
            seen_set.add(rec.case_id)
            seen_primary.append(rec.case_id)
        status_counts[rec.observed] += 1
        if rec.observed == "UNKNOWN":
            if rec.health_ok:
                triggered.append(rec.case_id)
            else:
                skipped_unhealthy.append(rec.case_id)

    primary_sorted = tuple(sorted(seen_set))
    triggered_sorted = tuple(sorted(set(triggered)))
    unhealthy_sorted = tuple(sorted(set(skipped_unhealthy)))

    selected = set(seen_set)
    reasons: list[str] = []

    if policy == "full40":
        selected.update(by_id.keys())
        reasons.append("policy_full_catalog")
    elif unhealthy_sorted and not triggered_sorted:
        reasons.append("service_unhealthy_no_followup")
    elif not triggered_sorted:
        reasons.append("no_healthy_unknown_observations")
    elif policy == "paired21":
        reasons.append("fixed_policy_no_followup")
    else:
        for cid in triggered_sorted:
            src_case = by_id[cid]
            if policy == "all_remaining":
                selected.update(by_id.keys())
                break
            for cand in catalog:
                if cand.case_id in selected:
                    continue
                if policy == "sibling" and cand.pair_id == src_case.pair_id:
                    selected.add(cand.case_id)
                elif (
                    policy == "ingress_service"
                    and cand.ingress == src_case.ingress
                    and cand.service_id == src_case.service_id
                ):
                    selected.add(cand.case_id)
                elif policy == "service" and cand.service_id == src_case.service_id:
                    selected.add(cand.case_id)
                elif policy == "ingress" and cand.ingress == src_case.ingress:
                    selected.add(cand.case_id)

        added = selected - seen_set
        if added:
            reasons.append(f"followup_expanded_{policy}:{len(added)}")
        else:
            reasons.append("group_already_fully_observed")

    if unhealthy_sorted and triggered_sorted:
        reasons.append(f"partial_unhealthy_skipped:{len(unhealthy_sorted)}")

    followup_sorted = tuple(sorted(selected - seen_set))
    selected_sorted = tuple(sorted(selected))
    return FollowupDecision(
        policy=policy,
        primary_cases=primary_sorted,
        followup_cases=followup_sorted,
        selected_cases=selected_sorted,
        triggered_by_unknown=triggered_sorted,
        skipped_unhealthy=unhealthy_sorted,
        reasons=tuple(reasons),
        primary_status_counts=dict(sorted(status_counts.items())),
    )


def summarize_post_followup(
    all_records: Sequence[ProbeRecord],
    catalog: Sequence[TestCase],
    decision: FollowupDecision,
) -> dict[str, Any]:
    """Summarize visible evidence states (UNOBSERVED vs UNKNOWN vs DENY_EVIDENCED vs ALLOW)."""
    obs_by_id = {r.case_id: r for r in all_records}
    counts: Counter[str] = Counter()
    still_unknown_followup: list[str] = []
    for c in catalog:
        rec = obs_by_id.get(c.case_id)
        if rec is None:
            counts["UNOBSERVED"] += 1
        else:
            counts[rec.observed] += 1
            if rec.case_id in decision.followup_cases and rec.observed == "UNKNOWN":
                still_unknown_followup.append(rec.case_id)

    post_reasons = list(decision.reasons)
    if still_unknown_followup:
        post_reasons.append(f"followup_still_unknown:{len(still_unknown_followup)}")
    return {
        "policy": decision.policy,
        "primary_count": len(decision.primary_cases),
        "followup_count": len(decision.followup_cases),
        "observed_total": len(obs_by_id),
        "status_counts": dict(sorted(counts.items())),
        "still_unknown_after_followup": sorted(still_unknown_followup),
        "reasons": post_reasons,
    }
