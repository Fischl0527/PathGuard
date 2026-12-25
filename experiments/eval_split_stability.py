#!/usr/bin/env python3
"""1,000-repeat stratified 4-fold split sensitivity check at fixed 28-test budget.

Evaluates whether Orig-WG+RiskFill vs WG-2Phase advantage holds across 1,000 random
within-class permutations (seeds 20261225..20262224).

Writes:
  - results/processed/split_stability_1000.json (supports --check)
"""

from __future__ import annotations

from collections import defaultdict
from itertools import chain
import json
from pathlib import Path
import random
from statistics import mean, median, quantiles
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "experiments")]

from eval_stats import _load_isolated_archive  # noqa: E402
from pathguard.evaluation import stratified_k_folds  # noqa: E402
from pathguard.selector import select_orig_wg_risk_fill, select_wg_2phase  # noqa: E402

REPEATS = 1000
BUDGET = 28
BASE_SEED = 20261225
OUT_PATH = ROOT / "results" / "processed" / "split_stability_1000.json"


def build_split_stability(repeats: int = REPEATS) -> dict:
    cases, faults, coverage, _, _ = _load_isolated_archive()
    ids = set(faults)
    groups: dict[str, list[str]] = defaultdict(list)
    for mid in sorted(ids):
        groups[faults[mid].fault_class].append(mid)
    assert len(groups) == 10 and all(len(g) == 4 for g in groups.values())
    unit = {c.case_id: 1.0 for c in cases}
    cache: dict[tuple[str, ...], list[float]] = {}

    def eval_fold(test_ids: set[str]) -> list[float]:
        key = tuple(sorted(test_ids))
        if key in cache:
            return cache[key]
        dev = ids - test_ids
        train_cov = {cid: fs & dev for cid, fs in coverage.items()}
        dev_weights = {m: faults[m].weight for m in dev}
        vals: list[float] = []
        for fn in (select_orig_wg_risk_fill, select_wg_2phase):
            chosen = fn(cases, train_cov, dev_weights, unit, BUDGET)
            assert len(set(chosen)) == BUDGET
            found = test_ids & set(chain.from_iterable(coverage[t] for t in chosen))
            vals.append(sum(faults[m].weight for m in found) / sum(faults[m].weight for m in test_ids))
            vals.append(len(found) / len(test_ids))
        cache[key] = vals
        return vals

    def aggregate(blocks: list[set[str]]) -> tuple[float, ...]:
        assert len(set.union(*blocks)) == 40 and sum(map(len, blocks)) == 40
        rw, ru, ww, wu = [mean(col) for col in zip(*(eval_fold(b) for b in blocks))]
        return (rw, ww, rw - ww, ru, wu, ru - wu)

    orig = aggregate([ev for _, ev in stratified_k_folds(faults)])
    rows = []
    for seed in range(BASE_SEED, BASE_SEED + repeats):
        rng = random.Random(seed)
        blocks = [set() for _ in range(4)]
        for cls in sorted(groups):
            items = list(groups[cls])
            rng.shuffle(items)
            for i, mid in enumerate(items):
                blocks[i].add(mid)
        rows.append(aggregate(blocks))

    def summarize_delta(col_idx: int) -> dict:
        vals = [r[col_idx] for r in rows]
        qs = quantiles(vals, n=100, method="inclusive")
        return {
            "mean": round(mean(vals), 6),
            "p05": round(qs[4], 6),
            "median": round(median(vals), 6),
            "p95": round(qs[94], 6),
            "win": sum(v > 1e-10 for v in vals),
            "tie": sum(abs(v) <= 1e-10 for v in vals),
            "loss": sum(v < -1e-10 for v in vals),
        }

    return {
        "repeats": repeats,
        "budget": BUDGET,
        "seed_range": [BASE_SEED, BASE_SEED + repeats - 1],
        "original_4fold": {
            "risk_weighted": round(orig[0], 6),
            "wg_weighted": round(orig[1], 6),
            "delta_weighted": round(orig[2], 6),
            "risk_unweighted": round(orig[3], 6),
            "wg_unweighted": round(orig[4], 6),
            "delta_unweighted": round(orig[5], 6),
        },
        "mean_risk_weighted": round(mean(r[0] for r in rows), 6),
        "mean_wg_weighted": round(mean(r[1] for r in rows), 6),
        "mean_risk_unweighted": round(mean(r[3] for r in rows), 6),
        "mean_wg_unweighted": round(mean(r[4] for r in rows), 6),
        "delta_weighted": summarize_delta(2),
        "delta_unweighted": summarize_delta(5),
    }


def main() -> None:
    if "--check" in sys.argv[1:]:
        saved = json.loads(OUT_PATH.read_text(encoding="utf-8"))
        recomp = build_split_stability()
        assert saved == recomp, "split_stability_1000.json mismatch"
        print("[split-stability] Check passed (1,000 random stratified 4-fold splits matched)")
        return

    res = build_split_stability()
    OUT_PATH.write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(f"[split-stability] Wrote {OUT_PATH}")
    dw = res["delta_weighted"]
    print(
        f"  1,000 splits (budget={BUDGET}): RiskFill={res['mean_risk_weighted']*100:.2f}% "
        f"vs WG-2Phase={res['mean_wg_weighted']*100:.2f}% (delta={dw['mean']*100:+.2f} pp, "
        f"win/tie/loss={dw['win']}/{dw['tie']}/{dw['loss']})"
    )


if __name__ == "__main__":
    main()
