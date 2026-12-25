#!/usr/bin/env python3
"""In-container fast dual-stack HTTP/TCP probe runner invoked by PathGuard experiments."""

from __future__ import annotations

import http.client
import json
import socket
import sys
import time


def run_one(job: dict) -> dict:
    host = job["host"]
    port = int(job["port"])
    fam = job["ip_family"]
    timeout = float(job.get("timeout", 0.5))
    req_id = job["request_id"]
    headers = dict(job.get("headers") or {})

    af = socket.AF_INET6 if fam == "ipv6" else socket.AF_INET
    t0 = time.perf_counter()
    tcp_status = "error"
    http_status = None
    resp_svc = None
    resp_rid = None
    error_class = "none"
    sock = None

    try:
        infos = socket.getaddrinfo(host, port, af, socket.SOCK_STREAM)
        family, stype, proto, _, sockaddr = infos[0]
        sock = socket.socket(family, stype, proto)
        sock.settimeout(timeout)
        sock.connect(sockaddr)
        tcp_status = "ok"

        hdrs = {
            "Host": f"[{host}]:{port}" if fam == "ipv6" else f"{host}:{port}",
            "User-Agent": "PathGuard-LabProber/1.0",
            "Cache-Control": "no-store",
            "Connection": "close",
            "X-PathGuard-Request-Id": req_id,
        }
        hdrs.update(headers)
        lines = [f"GET /probe?rid={req_id} HTTP/1.1"] + [f"{k}: {v}" for k, v in hdrs.items()]
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))

        resp = http.client.HTTPResponse(sock)
        resp.begin()
        http_status = resp.status
        body = resp.read(4096).decode("utf-8", errors="replace")
        resp.close()
        if http_status == 200:
            try:
                data = json.loads(body)
                resp_svc = data.get("service_id")
                resp_rid = data.get("request_id")
            except json.JSONDecodeError:
                error_class = "http_non_json"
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
        if eno in (101, 113):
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

    return {
        "case_id": job["case_id"],
        "request_id": req_id,
        "tcp_status": tcp_status,
        "tls_status": "na",
        "http_status": http_status,
        "response_service_id": resp_svc,
        "response_request_id": resp_rid,
        "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "error_class": error_class,
    }


def main() -> None:
    from concurrent.futures import ThreadPoolExecutor

    payload = json.loads(sys.stdin.read())
    jobs = payload["jobs"]
    workers = int(payload.get("concurrency", 4))
    with ThreadPoolExecutor(max_workers=workers) as ex:
        results = list(ex.map(run_one, jobs))
    print(json.dumps(results))


if __name__ == "__main__":
    main()
