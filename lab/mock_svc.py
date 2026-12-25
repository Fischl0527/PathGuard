#!/usr/bin/env python3
"""Lightweight dual-stack mock HTTP services (public/backend/admin) + loopback health endpoint.

Zero real data or credentials. Logs every request with X-PathGuard-Request-Id to JSONL.
"""

from __future__ import annotations

from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import sys
import threading

LOG_PATH = Path(os.environ.get("PG_LOG_PATH", "/var/log/pathguard/origin.jsonl"))
LOG_LOCK = threading.Lock()


class DualStackHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, server_address, handler_cls, *, ipv6_dual: bool = True, ipv6_only: bool = False):
        if ":" in server_address[0]:
            self.address_family = socket.AF_INET6
        else:
            self.address_family = socket.AF_INET
        self._ipv6_dual = ipv6_dual
        self._ipv6_only = ipv6_only
        super().__init__(server_address, handler_cls)

    def server_bind(self):
        if self.address_family == socket.AF_INET6:
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1 if self._ipv6_only else 0)
        # Call TCPServer.server_bind directly to skip HTTPServer's blocking socket.getfqdn() DNS lookup in network_mode:none
        from socketserver import TCPServer
        TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = int(port)


def make_handler(service_id: str, listen_port: int):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def do_GET(self):
            req_id = self.headers.get("X-PathGuard-Request-Id", "")
            if not req_id and "rid=" in self.path:
                req_id = self.path.split("rid=", 1)[1].split("&", 1)[0]
            ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
            remote_ip = self.client_address[0]
            if remote_ip.startswith("::ffff:"):
                remote_ip = remote_ip[7:]

            if service_id != "health":
                entry = {
                    "timestamp_utc": ts,
                    "service_id": service_id,
                    "port": listen_port,
                    "request_id": req_id,
                    "remote_addr": remote_ip,
                    "path": self.path,
                    "x_forwarded_for": self.headers.get("X-Forwarded-For", ""),
                }
                with LOG_LOCK:
                    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
                    with LOG_PATH.open("a", encoding="utf-8") as fh:
                        fh.write(json.dumps(entry) + "\n")

            body = json.dumps(
                {
                    "status": "ok",
                    "service_id": service_id,
                    "port": listen_port,
                    "request_id": req_id,
                    "remote_addr": remote_ip,
                    "timestamp_utc": ts,
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def main() -> None:
    bind_public = os.environ.get("PG_BIND_PUBLIC", "::")
    bind_backend = os.environ.get("PG_BIND_BACKEND", "::")
    bind_admin = os.environ.get("PG_BIND_ADMIN", "::")

    specs = [
        ("public", bind_public, 8081, bind_public == "::"),
        ("backend", bind_backend, 8082, bind_backend == "::"),
        ("admin", bind_admin, 8083, bind_admin == "::"),
        ("health", "127.0.0.1", 8080, False),
    ]
    Path("/run/pg-mock-svc.pid").write_text(str(os.getpid()), encoding="utf-8")
    servers = []
    threads = []
    for svc, host, port, dual in specs:
        srv = DualStackHTTPServer((host, port), make_handler(svc, port), ipv6_dual=dual, ipv6_only=False)
        servers.append(srv)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        threads.append(t)

    # Keep main thread alive until terminated
    try:
        for t in threads:
            t.join()
    except KeyboardInterrupt:
        for srv in servers:
            srv.shutdown()


if __name__ == "__main__":
    main()
