"""Conservative scoring of public measurements and read-only archive replay."""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from statistics import median

ENDPOINTS = {
    "P1a": "server_to_ecs_pub", "P1b": "server_to_ecs_adm",
    "P2a": "win_to_ecs_pub", "P2b": "win_to_ecs_adm",
    "P3a": "cf_v4_pub", "P3b": "cf_v6_pub", "P3c": "cf_v4_adm",
    "P4-Alt": "win_to_gua_v6_adm",
    "P5a": "win_to_ts_v4_adm", "P5b": "win_to_ts_v6_adm", "P5c": "win_to_ts_v4_unauth",
}


def classify_public_obs(raw: dict, *, expected: str, kind: str, health_ok: bool | None) -> str:
    """Score the response independently of intent. A remote timeout has no drop proof."""
    code = raw.get("http_status")
    if raw.get("tcp_status") != "ok":
        return "UNKNOWN"
    if code in (401, 403):
        return "DENY_EVIDENCED"
    if kind in ("server_to_ecs_pub", "win_to_ecs_pub") and code in (200, 301, 302):
        return "ALLOW"
    if code != 200:
        return "UNKNOWN"
    service = raw.get("response_service_id")
    if not service:
        return "UNKNOWN"
    target = "public" if kind.endswith("_pub") else "admin"
    return "ALLOW" if service == target else "WRONG_SERVICE"


def score_experiment(exp: dict, rows: list[dict]) -> dict:
    if not rows:
        return dict(exp, samples=0, observed_summary="UNSUPPORTED" if exp["expected"] == "NA" else "UNKNOWN",
                    conformant=None, match_rate=None, known_samples=0, unknown_samples=0,
                    median_ms=None, iqr_ms=None, origin_verified_hits=0)
    wanted = "ALLOW" if exp["expected"] == "ALLOW" else "DENY_EVIDENCED"
    counts = Counter(row["observed"] for row in rows)
    known = len(rows) - counts["UNKNOWN"]
    times = sorted(row["duration_ms"] for row in rows)
    n = len(rows)
    return dict(exp, samples=n, known_samples=known, unknown_samples=counts["UNKNOWN"],
                observed_summary=next(iter(counts)) if len(counts) == 1 else "PARTIAL",
                conformant=False if counts[wanted] < known else (True if known == n else None),
                match_rate=round(counts[wanted] / known, 4) if known else None,
                median_ms=round(median(times), 2), iqr_ms=round(times[3*n//4] - times[n//4], 2),
                origin_verified_hits=sum(bool(x.get("origin_log_hit")) for x in rows))


def read_public_archive(folder: Path) -> dict:
    """Recompute decision fields from the trace without rewriting original measurements."""
    src = folder / "summary.json"
    if not src.exists():
        return {}
    summary = json.loads(src.read_text(encoding="utf-8"))
    path = folder / "records.jsonl"
    rows = []
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            kind = ENDPOINTS[row["exp_id"]]
            row["observed"] = classify_public_obs(row, expected=row["expected"], kind=kind,
                                                  health_ok=row.get("health_ok") if kind.startswith("cf_") else None)
            rows.append(row)
    summary["experiments"] = [score_experiment(e, [x for x in rows if x["exp_id"] == e["exp_id"]])
                              for e in summary.get("experiments", [])]
    for row in summary.get("p6_config_ab", []):
        target = "cf_v4_pub" if row["service"] == "public" else "cf_v4_adm"
        raw = dict(row, tcp_status=row.get("tcp_status", "ok" if row.get("http_status") else "unknown"))
        obs = classify_public_obs(raw, expected=row["expected"], kind=target, health_ok=None)
        row["observed"] = obs
        row["conformant"] = None if obs == "UNKNOWN" else obs == (
            "ALLOW" if row["expected"] == "ALLOW" else "DENY_EVIDENCED")
    summary["scoring"] = "response_evidence_v2"
    return summary
