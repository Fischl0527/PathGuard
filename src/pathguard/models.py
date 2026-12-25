"""Core data models for PathGuard."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

VALID_EXPECTED = {"allow", "deny", "na"}
VALID_OBSERVED = {"ALLOW", "DENY_EVIDENCED", "WRONG_SERVICE", "UNKNOWN", "NA"}
VALID_PREDICTED = {"ALLOW", "DENY", "UNKNOWN", "NA"}
VALID_SEVERITY = {"low", "medium", "high", "critical"}
VALID_FAMILIES = {"ipv4", "ipv6"}


@dataclass(frozen=True)
class IntentRule:
    rule_id: str
    role: str
    ingress: str
    families: tuple[str, ...]
    service: str
    protocol: str
    expected: str
    severity: str
    dual_stack_parity: bool = True
    rationale: str = ""
    na_reason: str = ""


@dataclass(frozen=True)
class TestCase:
    __test__ = False
    case_id: str
    rule_id: str
    pair_id: str
    role: str
    ingress: str
    ip_family: str
    service_id: str
    protocol: str
    expected: str  # ALLOW | DENY | NA
    severity: str
    risk_weight: float
    dual_stack_parity: bool = True
    na_reason: str = ""

    auth_state: str = "default"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ProbeRecord:
    run_id: str
    case_id: str
    scenario_id: str
    source_id: str
    ingress: str
    ip_family: str
    service_id: str
    protocol: str
    expected: str
    predicted: str
    observed: str
    tcp_status: str
    tls_status: str
    http_status: int | None
    response_service_id: str | None
    duration_ms: float
    timestamp_utc: str
    request_id: str
    evidence_ref: str
    error_class: str
    health_ok: bool = True
    diff_status: str = "CONFORMANT"
    server_log_hit: bool = False
    counter_hits: list[dict[str, Any]] = field(default_factory=list)
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DiagnosisResult:
    scenario_id: str
    case_id: str
    ablation_mode: str
    abstained: bool
    candidates: list[dict[str, Any]]
    evidence_summary: dict[str, Any]
    fix_suggestion: str
    fix_diff: str = ""
    predicted_layers: list[str] = field(default_factory=list)

    @property
    def top1(self) -> str | None:
        if self.abstained or not self.candidates:
            return None
        return self.candidates[0]["layer"]

    @property
    def top3(self) -> list[str]:
        if self.abstained:
            return []
        return [c["layer"] for c in self.candidates[:3]]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
