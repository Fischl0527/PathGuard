"""Three-way differential verifier: E(t) Intent vs P(t) Predicted vs O(t) Observed."""

from __future__ import annotations

from typing import Any, Iterable

from .models import ProbeRecord


def _norm_obs_for_compare(obs: str) -> str:
    if obs == "DENY_EVIDENCED":
        return "DENY"
    return obs


def evaluate_record(rec: ProbeRecord) -> str:
    """Compute differential verdict for a single ProbeRecord and store on rec.diff_status."""
    e = rec.expected
    p = rec.predicted
    o = rec.observed

    if e == "NA" or o == "NA":
        rec.diff_status = "NA"
        return rec.diff_status
    if o == "UNKNOWN":
        rec.diff_status = "OBSERVATION_UNKNOWN"
        return rec.diff_status
    if o == "WRONG_SERVICE":
        rec.diff_status = "WRONG_SERVICE"
        return rec.diff_status

    o_norm = _norm_obs_for_compare(o)

    if e == "DENY" and o_norm == "ALLOW":
        if p == "DENY":
            rec.diff_status = "RUNTIME_BYPASS"
        else:
            rec.diff_status = "INTENT_LEAK"
        return rec.diff_status

    if e == "ALLOW" and o_norm == "DENY":
        rec.diff_status = "INTENT_FALSE_DENY"
        return rec.diff_status

    if e == o_norm and p not in (o_norm, "NA"):
        rec.diff_status = "MODEL_GAP"
        return rec.diff_status

    rec.diff_status = "CONFORMANT"
    return rec.diff_status


def is_deviation(rec: ProbeRecord) -> bool:
    return rec.diff_status in {
        "INTENT_LEAK",
        "INTENT_FALSE_DENY",
        "WRONG_SERVICE",
        "RUNTIME_BYPASS",
    }


def summarize_records(records: Iterable[ProbeRecord]) -> dict[str, Any]:
    """Compute core PathGuard compliance, leak, false-deny, and dual-stack parity metrics."""
    recs = list(records)
    for r in recs:
        evaluate_record(r)

    valid = [r for r in recs if r.expected != "NA"]
    known = [r for r in valid if r.observed != "UNKNOWN"]
    unknown = [r for r in valid if r.observed == "UNKNOWN"]

    conformant = [r for r in known if not is_deviation(r)]
    exp_deny = [r for r in valid if r.expected == "DENY"]
    exp_allow = [r for r in valid if r.expected == "ALLOW"]

    leaks = [r for r in exp_deny if r.observed in ("ALLOW", "WRONG_SERVICE")]
    runtime_bypasses = [r for r in leaks if r.diff_status == "RUNTIME_BYPASS"]
    false_denies = [r for r in exp_allow if r.observed in ("DENY_EVIDENCED", "WRONG_SERVICE")]
    wrong_services = [r for r in known if r.observed == "WRONG_SERVICE"]

    # Dual-stack parity across (source_id, ingress, service_id)
    by_pair: dict[tuple[str, str, str], dict[str, ProbeRecord]] = {}
    for r in valid:
        state = r.case_id.rsplit(":", 1)[-1]
        service = f"{r.service_id}:{state}" if state in ("missing", "invalid") else r.service_id
        key = (r.source_id, r.ingress, service)
        by_pair.setdefault(key, {})[r.ip_family] = r

    comparable_pairs = 0
    incomparable_pairs = 0
    dual_stack_divergent = 0
    divergent_pair_keys: list[str] = []
    for key, fams in sorted(by_pair.items()):
        r4 = fams.get("ipv4")
        r6 = fams.get("ipv6")
        if not r4 or not r6:
            incomparable_pairs += 1
            continue
        if r4.observed == "UNKNOWN" or r6.observed == "UNKNOWN":
            incomparable_pairs += 1
            continue
        comparable_pairs += 1
        if _norm_obs_for_compare(r4.observed) != _norm_obs_for_compare(r6.observed):
            dual_stack_divergent += 1
            divergent_pair_keys.append(":".join(key))

    n_valid = len(valid)
    n_known = len(known)

    return {
        "total_records": len(recs),
        "valid_cases": n_valid,
        "known_cases": n_known,
        "unknown_cases": len(unknown),
        "unknown_rate": round(len(unknown) / n_valid, 4) if n_valid else 0.0,
        "compliance_rate": round(len(conformant) / n_known, 4) if n_known else 0.0,
        "compliance_lower_bound": round(len(conformant) / n_valid, 4) if n_valid else 0.0,
        "leak_count": len(leaks),
        "leak_rate": round(len(leaks) / len(exp_deny), 4) if exp_deny else 0.0,
        "runtime_bypass_count": len(runtime_bypasses),
        "false_deny_count": len(false_denies),
        "false_deny_rate": round(len(false_denies) / len(exp_allow), 4) if exp_allow else 0.0,
        "wrong_service_count": len(wrong_services),
        "comparable_dual_stack_pairs": comparable_pairs,
        "incomparable_dual_stack_pairs": incomparable_pairs,
        "dual_stack_divergent_pairs": dual_stack_divergent,
        "dual_stack_divergence_rate": round(dual_stack_divergent / comparable_pairs, 4) if comparable_pairs else 0.0,
        "divergent_pair_keys": divergent_pair_keys,
    }
