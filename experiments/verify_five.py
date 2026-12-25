"""Compare the archived five-node runs without contacting any lab service."""
import json
from collections import Counter
from pathlib import Path
from statistics import median, quantiles

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"
RAW = RESULTS / "raw"


def read(file):
    return json.loads(file.read_text(encoding="utf-8"))


def rows(file):
    return [json.loads(s) for s in file.read_text(encoding="utf-8").splitlines()]


def validate(condition, reason):
    if not condition:
        raise ValueError(reason)


def extension():
    diag = read(RESULTS / "processed/diag_auth_ext.json")
    topology = read(RESULTS / "processed/topology.json")
    nodes = topology["nodes"]
    validate(len({n["id"] for n in nodes}) == 5, "missing or repeated container")
    validate(all(n["network"] == "none" and not n["published"] for n in nodes), "published node")
    folder = RAW / diag["run_id"]
    clips = {f.stem: rows(f) for f in folder.glob("*.jsonl")}
    seq = diag["scenarios"]
    rem = read(RESULTS / "processed/remediation_auth.json")
    validate(set(clips) == {"reference", "restored", "final"} |
             {f"E{i:02d}" for i in range(1, 19)} |
             {f"{stage}-{m['scenario_id']}" for m in rem for stage in ["before", "after"]},
             "missing or unexpected record group")
    plan = {r["case_id"] for r in clips["reference"]}
    validate(len(plan) == 40, "invalid number of cases")
    ids = set()
    for name, group in clips.items():
        validate(len(group) == 40 and {r["case_id"] for r in group} == plan, name)
        for row in group:
            validate(row["request_id"] not in ids, "repeated request id")
            ids.add(row["request_id"])
        if name.startswith("after-") or name in diag["controls"]:
            validate(all(r["diff_status"] == "CONFORMANT" for r in group), name)
    validate({s["scenario_id"] for s in seq} == {f"E{i:02d}" for i in range(1, 19)}, "extension labels")
    for s in seq:
        sid = s["scenario_id"]
        group = clips[sid]
        validate(all(r["scenario_id"] == sid for r in group), sid)
        validate(sum(r["observed"] == "UNKNOWN" for r in group) == s["measurement"]["unknown_cases"], sid)
        for prefix in ["base_", ""]:
            match = set(s[prefix + "predicted_layers"]) == set(s["true_layers"])
            validate(match == s[prefix + "exact_match"], sid)
    auth = {}
    for name in ["reference", "E03", "restored"]:
        auth[name] = [r for r in clips[name] if r["source_id"] == "authorized_admin" and
                      r["service_id"] == "admin" and r["ingress"] == "proxy_overlay"]
        for r in auth[name]:
            accepted = name == "E03" or r["case_id"].endswith(":admin")
            validate(r["http_status"] == (200 if accepted else 403), r["request_id"])
            validate(r["server_log_hit"] == accepted, r["request_id"])
            if accepted:
                validate(r["response_service_id"] == "admin", r["request_id"])
        validate(len(auth[name]) == 6, "admin record count")
    fixes = {}
    for m in rem:
        sid = m["scenario_id"]
        fixes[sid] = []
        for stage in ["before", "after"]:
            correct = sum(r["diff_status"] == "CONFORMANT" for r in clips[f"{stage}-{sid}"])
            validate(correct / 40 == m[stage]["compliance_rate"], sid)
            fixes[sid].append(correct)
    return dict(original_matches=sum(e["base_exact_match"] for e in seq),
                extended_matches=sum(e["exact_match"] for e in seq),
                top1=sum(e["top1_hit"] for e in seq),
                changed=[s["scenario_id"] for s in seq if s["exact_match"] != s["base_exact_match"]],
                serial=sum(s["serial_cases_probed"] for s in seq), fixes=fixes,
                controls=list(diag["controls"]), rows=len(ids))


def comparison(include_balanced=True):
    fields = ("diff_status", "observed", "predicted", "tcp_status", "http_status",
              "response_service_id", "server_log_hit", "expected")

    def key(r):
        return r["round"], r["scenario_id"], r["case_id"]

    original = {key(r): r for r in rows(RAW / "isolated_main/records.jsonl")}
    suite = set(read(ROOT / "config/regression16.json"))
    validate(len(original) == 5184 and len(suite) == 16, "reference size")
    previous = None
    results = {}
    plans = [("main", 36), ("short", 16)]
    if include_balanced:
        plans.append(("balanced", 16))
    for kind, count in plans:
        folder = RAW / (kind + "_retest")
        m = read(folder / "manifest.json")
        rr = rows(folder / "records.jsonl")
        observed = {key(r) for r in rr}
        workers = m.get("workers_by_role", {k: m["concurrency_per_client"] for k in
                                          ("public_client", "internal_client", "authorized_admin")})
        validate(sum(workers.values()) == 12 and m["timeout_sec"] == 0.5, "worker or timeout change")
        target = {k for k in original if count == 36 or k[2] in suite}
        validate(len(rr) == len(observed) == len({r["request_id"] for r in rr}) == 144 * count,
                 "duplicate or missing records")
        validate(target == observed, "different case set")
        order = list(dict.fromkeys((r["round"], r["scenario_id"]) for r in rr))
        validate(len(order) == 144, "incomplete run")
        if previous is not None:
            validate(previous == order, "schedule mismatch")
        previous = order
        diffs = {f: sum(r[f] != original[key(r)][f] for r in rr) for f in fields}
        per_round = []
        for i in range(1, 4):
            batch = [r for r in rr if r["round"] == i]
            hits = {r["scenario_id"] for r in batch if r["diff_status"] in
                    ("INTENT_LEAK", "RUNTIME_BYPASS", "INTENT_FALSE_DENY", "WRONG_SERVICE")}
            per_round.append(dict(detected=sum(h.startswith("M") for h in hits),
                                  controls=sum(h.startswith("C") for h in hits),
                                  timeouts_by_role=dict(Counter(r["source_id"] for r in batch
                                                                if r["tcp_status"] == "timeout")),
                                  status=dict(Counter(r["diff_status"] for r in batch))))
        durations = [r["duration_ms"] for r in rr]
        results[kind] = dict(run_id=m["run_id"], requests=len(rr), elapsed_sec=m["elapsed_sec"],
                             cases=count, rounds=per_round, changes=diffs, workers=workers,
                             total_request_sec=round(sum(durations) / 1000, 3),
                             timeouts=sum(r["tcp_status"] == "timeout" for r in rr),
                             median_ms=median(durations), p95_ms=round(quantiles(
                                 durations, n=100, method="inclusive")[94], 2))
    full, short = results["main"]["elapsed_sec"], results["short"]["elapsed_sec"]
    results["wall_time_reduction_pct"] = round(100 * (1 - short / full), 2)
    if include_balanced:
        balanced = results["balanced"]["elapsed_sec"]
        results["vs_full_pct"] = round(100 * (1 - balanced / full), 2)
        results["vs_short_pct"] = round(100 * (1 - balanced / short), 2)
    return results


def verify():
    from serial_comparison import summarize as serial
    from order_comparison import summarize as timing
    five = dict(extension=extension(), comparison=comparison())
    assert five == read(RESULTS / "processed/five_retest.json")
    a, b = serial(), timing()
    assert a == read(RESULTS / "processed/serial_adaptive_cmp.json")
    assert b == read(RESULTS / "processed/order_ablation.json")
    return dict(**five, serial_adaptive=a, order_ablation=b)


if __name__ == "__main__":
    print(json.dumps(verify(), indent=2))
