"""Recompute paired order effects from the six one-round manifests and records."""
import json
from pathlib import Path
from verify_five import read, rows, RAW, ROOT

BASE = RAW / "order-20261220"
OUT = ROOT / "results/processed/order_ablation.json"
FIELDS = ("expected", "predicted", "observed", "tcp_status", "http_status",
          "response_service_id", "server_log_hit", "diff_status")
PLANS = ("main", "short", "balanced")


def summarize(base=BASE):
    def key(r):
        return r["scenario_id"], r["case_id"]

    ref = {key(r): r for r in rows(RAW / "isolated_main/records.jsonl") if r["round"] == 1}
    subset = set(read(ROOT / "config/regression16.json"))
    assert len(ref) == 1728 and len(subset) == 16
    sequence = list(dict.fromkeys(k[0] for k in ref))
    assert len(sequence) == 48
    summary = dict(run=base.name, fields=list(FIELDS), configs=len(sequence))
    prev = ""
    for direction in ("reverse", "forward"):
        plans = PLANS[::-1] if direction == "reverse" else PLANS
        group = {"order": list(plans)}
        for plan in plans:
            path = base / direction / plan
            m = read(path / "manifest.json")
            assert m["executed_at_utc"] > prev and m["rounds"] == 1 and m["timeout_sec"] == 0.5
            prev = m["executed_at_utc"]
            rr = rows(path / "records.jsonl")
            expect = {k for k in ref if plan == "main" or k[1] in subset}
            assert len(rr) == len(expect) == len({r["request_id"] for r in rr}) == m["total_probes"]
            assert {key(r) for r in rr} == expect and all(r["round"] == 1 for r in rr)
            assert list(dict.fromkeys(r["scenario_id"] for r in rr)) == sequence
            diff = {field: sum(r[field] != ref[key(r)][field] for r in rr) for field in FIELDS}
            faults = {r["scenario_id"] for r in rr if r["diff_status"] in
                      ("INTENT_LEAK", "RUNTIME_BYPASS", "WRONG_SERVICE", "INTENT_FALSE_DENY")}
            stages = m["round_summaries"]
            assert [x["scenario_id"] for x in stages] == sequence
            timing = {}
            for field in ("apply_And_health_sec", "probe_wall_sec"):
                assert all(x[field] > 0 for x in stages)
                timing[field] = sum(x[field] for x in stages)
                assert abs(timing[field] - m[field]) < 1e-6
            other = m["elapsed_sec"] - sum(timing.values())
            assert other > 0
            workers = [m["workers_by_role"][s] for s in ("public_client", "internal_client", "authorized_admin")]
            assert workers == ([6, 3, 3] if plan == "balanced" else [4, 4, 4])
            group[plan] = dict(requests=len(rr), workers=workers, changes=diff,
                               finished=m["executed_at_utc"], elapsed_sec=m["elapsed_sec"],
                               other_sec=other, detected=sum(s.startswith("M") for s in faults),
                               controls=sum(s.startswith("C") for s in faults), **timing)
        group["saving_pct"] = {
            k: {f: round(100 * (1 - group["balanced"][f] / group[k][f]), 2)
                for f in ("elapsed_sec", "probe_wall_sec")} for k in ("main", "short")}
        summary[direction] = group
    return summary


if __name__ == "__main__":
    d = summarize()
    if OUT.exists():
        assert d == read(OUT)
    else:
        with OUT.open("x", encoding="utf8") as f:
            json.dump(d, f, indent=2)
    for order in ("forward", "reverse"):
        for plan in d[order]["order"]:
            x = d[order][plan]
            print(order, plan, x["elapsed_sec"], x["probe_wall_sec"], x["detected"], x["controls"], x["changes"])
        print(d[order]["saving_pct"])
