"""Load and strictly validate independent security intent specifications."""

from __future__ import annotations

from dataclasses import dataclass
import math
from pathlib import Path
from typing import Any

import yaml

from .models import IntentRule, VALID_EXPECTED, VALID_FAMILIES, VALID_SEVERITY


class IntentValidationError(ValueError):
    """Raised when intent.yaml violates schema or authorization invariants."""


@dataclass
class IntentSpec:
    version: int
    metadata: dict[str, Any]
    roles: tuple[str, ...]
    ingresses: tuple[str, ...]
    families: tuple[str, ...]
    services: dict[str, dict[str, Any]]
    risk_weights: dict[str, float]
    rules: tuple[IntentRule, ...]


def load_intent(path: str | Path) -> IntentSpec:
    p = Path(path)
    raw = yaml.safe_load(p.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise IntentValidationError("Intent file must contain a YAML mapping.")

    version = raw.get("version")
    if version != 1:
        raise IntentValidationError(f"Unsupported intent version: {version!r}")

    roles = tuple(raw.get("roles") or ())
    ingresses = tuple(raw.get("ingresses") or ())
    families = tuple(raw.get("families") or ())
    services = raw.get("services") or {}
    risk_weights = {k: float(v) for k, v in (raw.get("risk_weights") or {}).items()}

    if not roles or not ingresses or not families or not isinstance(services, dict) or not services:
        raise IntentValidationError("roles, ingresses, families, and services must be non-empty.")

    for fam in families:
        if fam not in VALID_FAMILIES:
            raise IntentValidationError(f"Invalid IP family declared: {fam!r}")

    for svc_name, svc_cfg in services.items():
        if not isinstance(svc_cfg, dict) or "port" not in svc_cfg:
            raise IntentValidationError(f"Service {svc_name!r} missing port configuration.")
        if svc_name not in risk_weights:
            risk_weights[svc_name] = float(svc_cfg.get("risk", 1.0))

    raw_rules = raw.get("rules")
    if not isinstance(raw_rules, list) or not raw_rules:
        raise IntentValidationError("Intent rules must be a non-empty list.")

    seen_ids: set[str] = set()
    seen_tuples: set[tuple[str, str, str, str]] = set()
    rules: list[IntentRule] = []

    for idx, item in enumerate(raw_rules):
        if not isinstance(item, dict):
            raise IntentValidationError(f"Rule #{idx} must be a mapping.")
        rid = str(item.get("id", "")).strip()
        if not rid:
            raise IntentValidationError(f"Rule #{idx} missing id.")
        if rid in seen_ids:
            raise IntentValidationError(f"Duplicate rule id: {rid!r}")
        seen_ids.add(rid)

        role = str(item.get("role", "")).strip()
        if role not in roles:
            raise IntentValidationError(f"Rule {rid}: unknown role {role!r}")

        ingress = str(item.get("ingress", "")).strip()
        if ingress not in ingresses:
            raise IntentValidationError(f"Rule {rid}: unknown ingress {ingress!r}")

        service = str(item.get("service", "")).strip()
        if service not in services:
            raise IntentValidationError(f"Rule {rid}: unknown service {service!r}")

        fam_list = item.get("family")
        if isinstance(fam_list, str):
            fam_list = [fam_list]
        if not isinstance(fam_list, list) or not fam_list:
            raise IntentValidationError(f"Rule {rid}: family must be a non-empty list.")
        for fam in fam_list:
            if fam not in families:
                raise IntentValidationError(f"Rule {rid}: unknown family {fam!r}")

        expected = str(item.get("expected", "")).strip().lower()
        if expected not in VALID_EXPECTED:
            raise IntentValidationError(f"Rule {rid}: invalid expected state {expected!r}")

        severity = str(item.get("severity", "medium")).strip().lower()
        if severity not in VALID_SEVERITY:
            raise IntentValidationError(f"Rule {rid}: invalid severity {severity!r}")

        protocol = str(item.get("protocol", "http")).strip().lower()
        if protocol not in {"http", "https", "tcp"}:
            raise IntentValidationError(f"Rule {rid}: unsupported protocol {protocol!r}")

        for fam in fam_list:
            key = (role, ingress, fam, service)
            if key in seen_tuples:
                raise IntentValidationError(f"Rule {rid}: duplicate combination {key}")
            seen_tuples.add(key)

        rules.append(
            IntentRule(
                rule_id=rid,
                role=role,
                ingress=ingress,
                families=tuple(fam_list),
                service=service,
                protocol=protocol,
                expected=expected,
                severity=severity,
                dual_stack_parity=bool(item.get("dual_stack_parity", True)),
                rationale=str(item.get("rationale", "")),
                na_reason=str(item.get("na_reason", "")),
            )
        )

    return IntentSpec(
        version=version,
        metadata=dict(raw.get("metadata") or {}),
        roles=roles,
        ingresses=ingresses,
        families=families,
        services=services,
        risk_weights=risk_weights,
        rules=tuple(rules),
    )


def validate_targets_whitelist(targets: dict[str, Any], allowed_hosts: set[str] | None = None) -> list[str]:
    """Ensure target config defines explicit authorized endpoints without wildcard scans."""
    errors: list[str] = []
    if not isinstance(targets, dict):
        return ["Target config must be a mapping."]

    safety = targets.get("safety_limits", {})
    pub = targets.get("public_targets", {})
    if not isinstance(safety, dict) or not isinstance(pub, dict):
        return ["Target groups and safety limits must be mappings."]
    limits = safety.get("public", {})
    if not isinstance(limits, dict):
        return ["Public safety limits must be a mapping."]
    if limits or pub:
        concurrency = limits.get("max_concurrency")
        interval = limits.get("min_interval_sec")
        if type(concurrency) is not int or not 1 <= concurrency <= 2:
            errors.append("Public max_concurrency must be 1 or 2.")
        if type(interval) not in (int, float) or not math.isfinite(interval) or interval < 1:
            errors.append("Public min_interval_sec must be at least 1.0s.")

    for name, cfg in pub.items():
        if not isinstance(cfg, dict):
            errors.append(f"Target {name} must be a mapping.")
            continue
        for field_name in ("host_v4", "host_v6", "hostname"):
            val = cfg.get(field_name)
            if not val:
                continue
            sval = str(val).strip()
            if "/" in sval or "*" in sval:
                errors.append(f"Target {name}.{field_name} contains CIDR/wildcard: {sval}")
            if allowed_hosts is not None and sval not in allowed_hosts:
                errors.append(f"Target {name}.{field_name}={sval} is outside authorized whitelist.")
    return errors
