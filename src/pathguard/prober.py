"""Dual-stack IPv4/IPv6 active measurement client with strict evidence & safety guardrails."""

from __future__ import annotations

from datetime import datetime, timezone
import http.client
import json
import socket
import ssl
import time
import uuid
from typing import Any

from .models import ProbeRecord, TestCase

CLOUDFLARE_5XX_MAP = {
    521: "cf_521_origin_refused_or_down",
    522: "cf_522_origin_timeout_or_drop",
    502: "cf_502_tunnel_or_upstream_bad_gateway",
    530: "cf_530_tunnel_or_origin_unreachable",
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _open_family_socket(host: str, port: int, ip_family: str, timeout: float) -> socket.socket:
    af = socket.AF_INET6 if ip_family == "ipv6" else socket.AF_INET
    infos = socket.getaddrinfo(host, port, af, socket.SOCK_STREAM)
    if not infos:
        raise socket.gaierror(f"No {ip_family} address for {host}")
    family, socktype, proto, _, sockaddr = infos[0]
    sock = socket.socket(family, socktype, proto)
    sock.settimeout(timeout)
    sock.connect(sockaddr)
    return sock


def probe_endpoint(
    *,
    host: str,
    port: int,
    ip_family: str,
    protocol: str = "http",
    path: str = "/probe",
    timeout: float = 0.5,
    request_id: str | None = None,
    extra_headers: dict[str, str] | None = None,
    sni_hostname: str | None = None,
) -> dict[str, Any]:
    """Execute a single fresh-connection TCP/(TLS)/HTTP probe without connection reuse."""
    req_id = request_id or uuid.uuid4().hex[:16]
    t0 = time.perf_counter()
    tcp_status = "error"
    tls_status = "na"
    http_status: int | None = None
    resp_service_id: str | None = None
    resp_request_id: str | None = None
    error_class = "none"
    tls_ms: float | None = None
    tcp_ms: float | None = None
    sock: socket.socket | None = None

    try:
        sock = _open_family_socket(host, port, ip_family, timeout)
        tcp_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        tcp_status = "ok"

        if protocol == "https":
            t_tls = time.perf_counter()
            ctx = ssl.create_default_context()
            try:
                sock = ctx.wrap_socket(sock, server_hostname=sni_hostname or host)
                tls_ms = round((time.perf_counter() - t_tls) * 1000.0, 2)
                tls_status = "ok"
            except Exception as exc:
                tls_status = "fail"
                error_class = f"tls_error:{type(exc).__name__}"
                duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                return {
                    "request_id": req_id,
                    "tcp_status": tcp_status,
                    "tls_status": tls_status,
                    "http_status": None,
                    "response_service_id": None,
                    "response_request_id": None,
                    "tcp_ms": tcp_ms,
                    "tls_ms": tls_ms,
                    "duration_ms": duration_ms,
                    "error_class": error_class,
                }

        if protocol in ("http", "https"):
            headers = {
                "Host": sni_hostname or (f"[{host}]:{port}" if ip_family == "ipv6" else f"{host}:{port}"),
                "User-Agent": "PathGuard-Prober/1.0",
                "Cache-Control": "no-store",
                "Connection": "close",
                "X-PathGuard-Request-Id": req_id,
            }
            if extra_headers:
                headers.update(extra_headers)

            sep = "&" if "?" in path else "?"
            full_path = f"{path}{sep}rid={req_id}"
            req_lines = [f"GET {full_path} HTTP/1.1"]
            req_lines.extend(f"{k}: {v}" for k, v in headers.items())
            req_bytes = ("\r\n".join(req_lines) + "\r\n\r\n").encode("ascii")
            sock.sendall(req_bytes)

            resp = http.client.HTTPResponse(sock)
            resp.begin()
            http_status = resp.status
            body = resp.read(8192).decode("utf-8", errors="replace")
            resp.close()

            if http_status in CLOUDFLARE_5XX_MAP:
                error_class = CLOUDFLARE_5XX_MAP[http_status]
            elif http_status == 200:
                try:
                    payload = json.loads(body)
                    if isinstance(payload, dict):
                        resp_service_id = payload.get("service_id")
                        resp_request_id = payload.get("request_id")
                except json.JSONDecodeError:
                    error_class = "http_non_json_body"
            elif http_status in (401, 403):
                error_class = f"http_{http_status}_denied"
            else:
                error_class = f"http_{http_status}"
    except socket.timeout:
        tcp_status = "timeout"
        error_class = "tcp_timeout"
    except ConnectionRefusedError:
        tcp_status = "refused"
        error_class = "tcp_refused"
    except OSError as exc:
        eno = getattr(exc, "errno", None)
        if eno in (101, 113):  # ENETUNREACH / EHOSTUNREACH
            tcp_status = "unreachable"
            error_class = f"net_unreachable:{eno}"
        else:
            tcp_status = "error"
            error_class = f"os_error:{type(exc).__name__}"
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "request_id": req_id,
        "tcp_status": tcp_status,
        "tls_status": tls_status,
        "http_status": http_status,
        "response_service_id": resp_service_id,
        "response_request_id": resp_request_id,
        "tcp_ms": tcp_ms,
        "tls_ms": tls_ms,
        "duration_ms": duration_ms,
        "error_class": error_class,
    }


def classify_observation(
    case: TestCase,
    raw: dict[str, Any],
    *,
    health_ok: bool = True,
    confirmed_drop: bool = False,
) -> tuple[str, str]:
    """Map raw probe outcome + health confirmation to OBSERVED verdict.

    Strict rule:
      - HTTP 200 with matching service_id -> ALLOW
      - HTTP 200 with wrong service_id -> WRONG_SERVICE
      - Unhealthy target service -> UNKNOWN (never mistake service outage for firewall deny)
      - Explicit HTTP 401/403 or TCP refused (with healthy service) -> DENY_EVIDENCED
      - Timeout with confirmed firewall drop (health_ok and confirmed_drop) -> DENY_EVIDENCED
      - Single unconfirmed timeout / TLS / network error -> UNKNOWN
    """
    if case.expected == "NA":
        return "NA", "not_applicable"

    tcp_status = raw["tcp_status"]
    http_status = raw["http_status"]
    resp_svc = raw["response_service_id"]
    err = raw["error_class"]

    if tcp_status == "ok" and http_status == 200:
        if resp_svc == case.service_id:
            return "ALLOW", "none"
        if resp_svc:
            return "WRONG_SERVICE", f"service_mismatch:{resp_svc}_expected_{case.service_id}"
        return "UNKNOWN", "missing_service_id"

    if not health_ok:
        return "UNKNOWN", f"service_unhealthy:{err}"

    if tcp_status == "ok" and http_status in (401, 403):
        return "DENY_EVIDENCED", err

    if tcp_status == "refused":
        return "DENY_EVIDENCED", "tcp_refused"

    if tcp_status == "unreachable":
        return "DENY_EVIDENCED", err

    if tcp_status == "timeout":
        if confirmed_drop:
            return "DENY_EVIDENCED", "tcp_timeout_drop_confirmed"
        return "UNKNOWN", "tcp_timeout_unconfirmed"

    if http_status in (502, 504) and confirmed_drop:
        return "DENY_EVIDENCED", f"proxy_{http_status}_upstream_unreachable"

    if http_status in CLOUDFLARE_5XX_MAP:
        return "UNKNOWN", CLOUDFLARE_5XX_MAP[http_status]

    return "UNKNOWN", err


def make_probe_record(
    *,
    run_id: str,
    scenario_id: str,
    source_id: str,
    case: TestCase,
    predicted: str,
    raw: dict[str, Any],
    health_ok: bool = True,
    confirmed_drop: bool = False,
    evidence_ref: str = "",
) -> ProbeRecord:
    observed, err_cls = classify_observation(
        case, raw, health_ok=health_ok, confirmed_drop=confirmed_drop
    )
    return ProbeRecord(
        run_id=run_id,
        case_id=case.case_id,
        scenario_id=scenario_id,
        source_id=source_id,
        ingress=case.ingress,
        ip_family=case.ip_family,
        service_id=case.service_id,
        protocol=case.protocol,
        expected=case.expected,
        predicted=predicted,
        observed=observed,
        tcp_status=raw["tcp_status"],
        tls_status=raw["tls_status"],
        http_status=raw["http_status"],
        response_service_id=raw["response_service_id"],
        duration_ms=float(raw["duration_ms"]),
        timestamp_utc=utc_now_iso(),
        request_id=raw["request_id"],
        evidence_ref=evidence_ref,
        error_class=err_cls,
        health_ok=health_ok,
    )
