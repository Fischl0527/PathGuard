"""Risk-weighted budgeted test selection algorithms and ablations.

Implements:
  - IPv4-Single: IPv4 direct_ip subset only
  - DualStack-Single: IPv4+IPv6 direct_ip subset only
  - Random: 30 fixed random seeds within budget
  - Fixed: static intent risk ranking (no coverage matrix)
  - Greedy: unweighted marginal coverage / cost
  - Orig-WG: 1-Cover weighted greedy + best singleton (Khuller-Moss-Naor 1999)
  - Orig-WG-RandFill: Phase-1 Orig-WG + Phase-2 random fill (30 seeds)
  - Orig-WG-RiskFill: Phase-1 Orig-WG + Phase-2 static intent risk fill
  - WG-NoPrior: Phase-1 Orig-WG + Phase-2 multi-cover decay only (gamma=0.3, lam=0.0)
  - WG-NoDecay: Phase-1 Orig-WG + Phase-2 static intent prior only (gamma=0.0, lam=0.5)
  - WG-2Phase: Phase-1 Orig-WG + Phase-2 multi-cover decay + prior (gamma=0.3, lam=0.5)
  - Exhaustive: all active candidate tests (upper bound)
"""

from __future__ import annotations

import math
import random
from typing import Iterable

from .models import TestCase


def compute_costs(
    cases: Iterable[TestCase],
    latencies_ms: dict[str, float] | None = None,
    cost_mode: str = "unit",
    *,
    base_ms: float = 50.0,
    alpha: float = 0.5,
) -> dict[str, float]:
    """Compute strictly positive per-test cost c(t) under unit, raw_ms, log_ms, or log_ms_damped mode."""
    costs: dict[str, float] = {}
    lat = latencies_ms or {}
    for c in cases:
        ms = max(1.0, float(lat.get(c.case_id, 15.0)))
        if cost_mode == "unit":
            costs[c.case_id] = 1.0
        elif cost_mode == "raw_ms":
            costs[c.case_id] = ms
        elif cost_mode == "log_ms":
            costs[c.case_id] = 1.0 + math.log(1.0 + ms / base_ms)
        elif cost_mode == "log_ms_damped":
            costs[c.case_id] = 1.0 + alpha * math.log(1.0 + ms / base_ms)
        else:
            raise ValueError(f"Unsupported cost_mode: {cost_mode!r}")
    return costs


def _objective_1cover(selected: list[str], coverage: dict[str, set[str]], fault_weights: dict[str, float]) -> float:
    covered: set[str] = set()
    for cid in selected:
        covered |= coverage.get(cid, set())
    return sum(fault_weights.get(m, 0.0) for m in covered)


def select_ipv4_single(cases: list[TestCase], costs: dict[str, float], budget: float) -> list[str]:
    pool = [c for c in cases if c.ip_family == "ipv4" and c.ingress == "direct_ip"]
    pool.sort(key=lambda c: (-c.risk_weight, c.case_id))
    selected: list[str] = []
    spent = 0.0
    for c in pool:
        cost = costs[c.case_id]
        if spent + cost <= budget + 1e-9:
            selected.append(c.case_id)
            spent += cost
    return selected


def select_dualstack_single(cases: list[TestCase], costs: dict[str, float], budget: float) -> list[str]:
    pool = [c for c in cases if c.ingress == "direct_ip"]
    pool.sort(key=lambda c: (-c.risk_weight, c.ip_family, c.case_id))
    selected: list[str] = []
    spent = 0.0
    for c in pool:
        cost = costs[c.case_id]
        if spent + cost <= budget + 1e-9:
            selected.append(c.case_id)
            spent += cost
    return selected


def select_fixed(cases: list[TestCase], costs: dict[str, float], budget: float) -> list[str]:
    ordered = sorted(
        cases,
        key=lambda c: (
            -c.risk_weight,
            0 if c.expected == "DENY" else 1,
            0 if c.ingress == "direct_ip" else 1,
            c.case_id,
        ),
    )
    selected: list[str] = []
    spent = 0.0
    for c in ordered:
        cost = costs[c.case_id]
        if spent + cost <= budget + 1e-9:
            selected.append(c.case_id)
            spent += cost
    return selected


def select_random(cases: list[TestCase], costs: dict[str, float], budget: float, seed: int = 100) -> list[str]:
    rng = random.Random(seed)
    pool = [c.case_id for c in cases]
    rng.shuffle(pool)
    selected: list[str] = []
    spent = 0.0
    for cid in pool:
        cost = costs[cid]
        if spent + cost <= budget + 1e-9:
            selected.append(cid)
            spent += cost
    return selected


def select_greedy(
    cases: list[TestCase],
    dev_coverage: dict[str, set[str]],
    costs: dict[str, float],
    budget: float,
) -> list[str]:
    case_map = {c.case_id: c for c in cases}
    remaining = sorted(case_map.keys())
    covered: set[str] = set()
    selected: list[str] = []
    spent = 0.0

    while remaining:
        best_cid = None
        best_score = 0.0
        for cid in remaining:
            cost = costs[cid]
            if spent + cost > budget + 1e-9:
                continue
            gain = float(len(dev_coverage.get(cid, set()) - covered))
            if gain <= 0.0:
                continue
            ratio = gain / cost
            if best_cid is None or ratio > best_score + 1e-12:
                best_cid = cid
                best_score = ratio
        if best_cid is None:
            break
        selected.append(best_cid)
        spent += costs[best_cid]
        covered |= dev_coverage.get(best_cid, set())
        remaining.remove(best_cid)
    return selected


def select_orig_wg(
    cases: list[TestCase],
    dev_coverage: dict[str, set[str]],
    fault_weights: dict[str, float],
    costs: dict[str, float],
    budget: float,
) -> list[str]:
    case_map = {c.case_id: c for c in cases}
    remaining = sorted(case_map.keys())
    covered: set[str] = set()
    selected: list[str] = []
    spent = 0.0

    while remaining:
        best_cid = None
        best_key = None
        for cid in remaining:
            cost = costs[cid]
            if spent + cost > budget + 1e-9:
                continue
            new_faults = dev_coverage.get(cid, set()) - covered
            gain = sum(fault_weights.get(m, 0.0) for m in new_faults)
            if gain <= 0.0:
                continue
            ratio = gain / cost
            key = (ratio, gain, case_map[cid].risk_weight, cid)
            if best_key is None or (key[0] > best_key[0] + 1e-12) or (
                abs(key[0] - best_key[0]) <= 1e-12
                and (
                    (key[1], key[2]) > (best_key[1], best_key[2])
                    or ((key[1], key[2]) == (best_key[1], best_key[2]) and cid < best_key[3])
                )
            ):
                best_cid = cid
                best_key = key
        if best_cid is None:
            break
        selected.append(best_cid)
        spent += costs[best_cid]
        covered |= dev_coverage.get(best_cid, set())
        remaining.remove(best_cid)

    best_single: list[str] = []
    best_single_val = -1.0
    for cid in sorted(case_map.keys()):
        if costs[cid] <= budget + 1e-9:
            val = _objective_1cover([cid], dev_coverage, fault_weights)
            if val > best_single_val:
                best_single_val = val
                best_single = [cid]

    if best_single and best_single_val > _objective_1cover(selected, dev_coverage, fault_weights) + 1e-12:
        return best_single
    return selected


def select_orig_wg_risk_fill(
    cases: list[TestCase],
    dev_coverage: dict[str, set[str]],
    fault_weights: dict[str, float],
    costs: dict[str, float],
    budget: float,
) -> list[str]:
    """Phase-1 Orig-WG, then Phase-2 fills remaining budget by static intent risk priority."""
    selected = select_orig_wg(cases, dev_coverage, fault_weights, costs, budget)
    chosen = set(selected)
    spent = sum(costs[cid] for cid in selected)

    remaining = sorted(
        [c for c in cases if c.case_id not in chosen],
        key=lambda c: (-c.risk_weight, 0 if c.expected == "DENY" else 1, 0 if c.ingress == "direct_ip" else 1, c.case_id),
    )
    for c in remaining:
        cost = costs[c.case_id]
        if spent + cost <= budget + 1e-9:
            selected.append(c.case_id)
            spent += cost
    return selected


def select_orig_wg_rand_fill(
    cases: list[TestCase],
    dev_coverage: dict[str, set[str]],
    fault_weights: dict[str, float],
    costs: dict[str, float],
    budget: float,
    seed: int = 100,
) -> list[str]:
    """Phase-1 Orig-WG, then Phase-2 fills remaining budget randomly."""
    selected = select_orig_wg(cases, dev_coverage, fault_weights, costs, budget)
    chosen = set(selected)
    spent = sum(costs[cid] for cid in selected)

    remaining = [c.case_id for c in cases if c.case_id not in chosen]
    random.Random(seed).shuffle(remaining)
    for cid in remaining:
        cost = costs[cid]
        if spent + cost <= budget + 1e-9:
            selected.append(cid)
            spent += cost
    return selected


def select_wg_2phase(
    cases: list[TestCase],
    dev_coverage: dict[str, set[str]],
    fault_weights: dict[str, float],
    costs: dict[str, float],
    budget: float,
    *,
    gamma: float = 0.3,
    lam: float = 0.5,
) -> list[str]:
    """Two-phase risk-weighted submodular selection (WG-2Phase).

    Supports ablations:
      - gamma=0.3, lam=0.5 -> full WG-2Phase
      - gamma=0.3, lam=0.0 -> WG-NoPrior (multi-cover decay only)
      - gamma=0.0, lam=0.5 -> WG-NoDecay (static intent prior only, note 0^0=1 for uncovered)
    """
    case_map = {c.case_id: c for c in cases}
    selected = select_orig_wg(cases, dev_coverage, fault_weights, costs, budget)
    spent = sum(costs[cid] for cid in selected)

    cover_count: dict[str, int] = {}
    for cid in selected:
        for m in dev_coverage.get(cid, set()):
            cover_count[m] = cover_count.get(m, 0) + 1

    remaining = [cid for cid in sorted(case_map.keys()) if cid not in set(selected)]

    while remaining:
        best_cid = None
        best_score = -1.0
        best_prior = -1.0
        for cid in remaining:
            cost = costs[cid]
            if spent + cost > budget + 1e-9:
                continue
            mc_gain = 0.0
            for m in dev_coverage.get(cid, set()):
                k = cover_count.get(m, 0)
                if k == 0:
                    mc_gain += fault_weights.get(m, 0.0)
                elif gamma > 0.0:
                    mc_gain += fault_weights.get(m, 0.0) * (gamma ** k)
            r_intent = case_map[cid].risk_weight
            score = (mc_gain + lam * r_intent) / cost
            if best_cid is None or score > best_score + 1e-12 or (
                abs(score - best_score) <= 1e-12 and r_intent > best_prior + 1e-12
            ):
                best_cid = cid
                best_score = score
                best_prior = r_intent
        if best_cid is None:
            break
        selected.append(best_cid)
        spent += costs[best_cid]
        for m in dev_coverage.get(best_cid, set()):
            cover_count[m] = cover_count.get(m, 0) + 1
        remaining.remove(best_cid)

    return selected


def select_by_name(
    algo: str,
    cases: list[TestCase],
    dev_coverage: dict[str, set[str]],
    dev_weights: dict[str, float],
    costs: dict[str, float],
    budget: float,
    *,
    gamma: float = 0.3,
    lam: float = 0.5,
) -> list[str]:
    """Dispatch a single deterministic selection algorithm by canonical name."""
    if algo == "WG-2Phase":
        return select_wg_2phase(cases, dev_coverage, dev_weights, costs, budget, gamma=gamma, lam=lam)
    if algo == "Orig-WG":
        return select_orig_wg(cases, dev_coverage, dev_weights, costs, budget)
    if algo == "Orig-WG+RiskFill":
        return select_orig_wg_risk_fill(cases, dev_coverage, dev_weights, costs, budget)
    if algo == "Fixed":
        return select_fixed(cases, costs, budget)
    if algo == "Greedy":
        return select_greedy(cases, dev_coverage, costs, budget)
    raise ValueError(f"Unsupported selection algorithm: {algo!r}")
