"""Authenticated, loopback-only HTTP bridge for read-only Kali diagnostics.

Run on Kali with JARVIS_KALI_AGENT_TOKEN set to a random 32+ character secret.
Expose it to the Windows JARVIS host only through an SSH local port forward.
"""
from __future__ import annotations

import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from jarvis.actions.kali_tools import (
    kali_environment_status,
    kali_host_health,
    kali_hardware_health,
    kali_network_snapshot,
    kali_service_health,
    kali_storage_health,
)

HOST = "127.0.0.1"
PORT = int(os.environ.get("JARVIS_KALI_AGENT_PORT", "8765"))
TOKEN_ENV = "JARVIS_KALI_AGENT_TOKEN"
MAX_REQUEST_TARGET_LENGTH = 128


class _Handler(BaseHTTPRequestHandler):
    server_version = "JarvisKaliAgent/1"

    def log_message(self, _format, *_args):
        # Never log request headers, tokens, or network inventory.
        return

    def _send(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def _method_not_allowed(self) -> None:
        self._send(405, {"error": "Method not allowed. Use GET."})
    
    def do_POST(self) -> None:
        self._method_not_allowed()

    def do_PUT(self) -> None:
        self._method_not_allowed()

    def do_PATCH(self) -> None:
        self._method_not_allowed()

    def do_DELETE(self) -> None:
        self._method_not_allowed()

    def do_OPTIONS(self) -> None:
        self._method_not_allowed()

    def do_HEAD(self) -> None:
        self._method_not_allowed()

    def do_GET(self) -> None:
        expected = os.environ.get(TOKEN_ENV, "")
        supplied = self.headers.get("Authorization", "")
        if len(expected) < 32:
            self._send(503, {"error": "Agent token is not configured securely."})
            return
        if not hmac.compare_digest(supplied, "Bearer " + expected):
            self._send(401, {"error": "Unauthorized."})
            return

        if len(self.path) > MAX_REQUEST_TARGET_LENGTH:
            self._send(414, {"error": "Request target is too long."})
            return
        if any(char in self.path for char in ("?", "#", "%")) or chr(92) in self.path:
            self._send(400, {"error": "Invalid request target."})
            return

        routes = {
            "/v1/status": kali_environment_status,
            "/v1/host-health": kali_host_health,
            "/v1/hardware-health": kali_hardware_health,
            "/v1/service-health": kali_service_health,
            "/v1/storage-health": kali_storage_health,
            "/v1/network-snapshot": kali_network_snapshot,
        }
        handler = routes.get(self.path)
        if handler is None:
            self._send(404, {"error": "Unknown read-only endpoint."})
            return
        try:
            self._send(200, {"result": str(handler({}))[:10_000]})
        except Exception:
            self._send(500, {"error": "Diagnostic request failed."})


def main() -> None:
    token = os.environ.get(TOKEN_ENV, "")
    if len(token) < 32:
        raise SystemExit(f"Set {TOKEN_ENV} to a random secret of at least 32 characters.")
    server = ThreadingHTTPServer((HOST, PORT), _Handler)
    server.daemon_threads = True
    print(f"JARVIS Kali read-only agent listening on {HOST}:{PORT}")
    print("Use an SSH local port forward; do not bind this service to a public interface.")
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
