"""Collect serial evidence on the fixed set of lab cases. No scoring inputs."""
from collections import defaultdict
from dataclasses import replace
from time import perf_counter

from .diff_engine import is_deviation


def signature(r):
    return (r.expected, r.predicted, r.observed, r.tcp_status, r.http_status,
            r.response_service_id, r.server_log_hit, r.notes)


def needs_fallback(group, sample):
    r = group[0]
    if len({signature(x) for x in group}) != 1:
        return "inconsistent_path"
    reply = (sample["tcp_status"], sample["http_status"], sample["response_service_id"])
    if reply != (r.tcp_status, r.http_status, r.response_service_id):
        return "response_changed"
    counted = any(h["delta_packets"] > 0 and h["chain"] in
                  {"input", "forward", "prerouting", "postrouting"} for h in sample["hits"])
    static = r.predicted in {"ALLOW", "DENY"} and r.predicted != r.expected and bool(r.notes)
    logged = r.server_log_hit and r.http_status == 200 and bool(r.response_service_id)
    if not (counted or static or logged):
        return "insufficient_evidence"
    return ""


def collect(records, replay, adaptive):
    start = perf_counter()
    groups = defaultdict(list)
    for r in records:
        if is_deviation(r):
            key = r.ingress, r.service_id, r.diff_status, r.ip_family
            groups[key].append(r)
    samples, sources, fallback = {}, {}, {}

    def measure(row):
        samples[row.case_id] = replay(row)
        sources[row.case_id] = row.case_id

    if not adaptive:
        for row in records:
            if is_deviation(row):
                measure(row)
    else:
        for group in groups.values():
            measure(group[0])
        for group in groups.values():
            first = group[0].case_id
            reason = needs_fallback(group, samples[first])
            if reason and len(group) > 1:
                fallback[first] = reason
                for row in group[1:]:
                    measure(row)
            else:
                for row in group[1:]:
                    sources[row.case_id] = first
    elapsed = perf_counter() - start
    return dict(elapsed_sec=elapsed, clusters=len(groups), samples=samples,
                sources=sources, fallback=fallback)


def attach(records, result):
    """Keep a source map so shared evidence is never counted as a new measurement."""
    sources, samples = result["sources"], result["samples"]
    return [replace(r, counter_hits=samples[sources[r.case_id]]["hits"] if r.case_id in sources else [])
            for r in records]
