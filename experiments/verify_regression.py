"""Recompute the minimum test suites and their cost from the isolated archive only."""
from collections import defaultdict
from itertools import combinations
import json
from pathlib import Path
from statistics import median

ARCHIVE = Path(__file__).resolve().parents[1] / "results/raw/isolated_main/records.jsonl"


def is_fault(row, identity=True):
    success = row["http_status"] == 200
    wrong = success and row["response_service_id"] != row["service_id"]
    return success != (row["expected"] == "ALLOW") or (identity and wrong)


def solve(records):
    """Return a lower-bound certificate, and all covers attaining it."""
    coverage = defaultdict(set)
    for row in records:
        tests = coverage[row["case_id"]]
        if is_fault(row):
            tests.add(row["scenario_id"])
    faults = set().union(*coverage.values())
    hits = {k: {case for case, found in coverage.items() if k in found} for k in faults}
    unique = {k: next(iter(v)) for k, v in hits.items() if len(v) == 1}
    required = sorted(set(unique.values()))
    remaining = faults.difference(*(coverage[t] for t in required))
    # Each disjoint group forces the selection of at least one additional request.
    proof = []
    occupied = set()
    for k in sorted(remaining):
        if hits[k].isdisjoint(occupied):
            proof.append(k)
            occupied.update(hits[k])
    options = sorted(t for t in coverage if coverage[t] & remaining)
    selected = [extra for extra in combinations(options, len(proof))
                if remaining.issubset(set().union(*(coverage[t] for t in extra)))]
    if not selected:
        raise ValueError("This archive needs a stronger lower bound or a separate cover search.")
    return required, proof, selected, hits


def audit(archive=ARCHIVE):
    rounds = defaultdict(list)
    with archive.open(encoding="utf-8") as fh:
        for line in fh:
            row = json.loads(line)
            rounds[row["round"]].append(row)
    if sorted(rounds) != [1, 2, 3]:
        raise ValueError("Expected three archived rounds")
    first = solve(rounds[1])
    required, proof, solutions, hits = first
    suites = [required + list(t) for t in solutions]
    cov_r1 = defaultdict(set)
    for row in rounds[1]:
        if is_fault(row):
            cov_r1[row["case_id"]].add(row["scenario_id"])
    del_missed = []
    for s in suites:
        for c in s:
            covered = set().union(*(cov_r1[x] for x in s if x != c))
            missed = len(hits) - len(covered)
            if missed <= 0:
                raise ValueError(f"Redundant test {c} in minimal suite")
            del_missed.append(missed)
    report = dict(
        required=required,
        disjoint_witnesses=proof,
        minimum=len(suites[0]),
        solutions=len(suites),
        deletion_checks=dict(
            per_round=len(del_missed),
            total_across_rounds=len(del_missed) * len(rounds),
            removable_count=0,
            min_missed=min(del_missed),
            max_missed=max(del_missed),
        ),
        example=suites[0],
        rounds=[],
    )
    for n, rows in sorted(rounds.items()):
        if len(rows) != 1728 or len({(x["case_id"], x["scenario_id"]) for x in rows}) != 1728:
            raise ValueError(f"Incomplete matrix in round {n}")
        if any(x["observed"] == "UNKNOWN" for x in rows):
            raise ValueError("Only fully classified isolated observations are supported")
        if solve(rows) != first:
            raise ValueError(f"Coverage changed in round {n}")
        times = defaultdict(int)
        timeout = defaultdict(int)
        for row in rows:
            times[row["case_id"]] += round(row["duration_ms"] * 100)
            timeout[row["case_id"]] += row["tcp_status"] == "timeout"
        costs = [sum(times[t] for t in s) / 100000 for s in suites]
        report["rounds"].append(dict(
            round=n, status_only=len({r["scenario_id"] for r in rows if is_fault(r, False)}),
            with_identity=len(hits), full_seconds=sum(times.values()) / 100000,
            example_seconds=costs[0], full_timeouts=sum(timeout.values()),
            timeouts_per_suite=sorted({sum(timeout[t] for t in s) for s in suites}),
            min_seconds=min(costs), median_seconds=median(costs), max_seconds=max(costs)))
    return report


if __name__ == "__main__":
    print(json.dumps(audit(), ensure_ascii=False, indent=2))
