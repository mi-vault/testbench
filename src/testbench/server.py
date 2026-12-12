from __future__ import annotations

import logging
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from testbench.app import TestBenchService
from testbench.config import Settings
from testbench.security import SECURITY_HEADERS, RedactingFilter


class _HardenedHandler(BaseHTTPRequestHandler):
    """HTTP handler enforcing pre-read body limits and suppressed server banners."""

    protocol_version = "HTTP/1.1"
    server_version = ""
    sys_version = ""

    def __init__(self, *args, service: TestBenchService, **kwargs) -> None:
        self._service = service
        super().__init__(*args, **kwargs)

    def setup(self) -> None:
        super().setup()
        self.request.settimeout(10.0)

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def version_string(self) -> str:
        return "testbench"

    def _send_tuple(self, status: int, headers: dict[str, str], body: bytes) -> None:
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _dispatch(self, method: str) -> None:
        raw_len = self.headers.get("Content-Length", "0").strip()
        try:
            length = int(raw_len)
        except ValueError:
            self._send_tuple(400, dict(SECURITY_HEADERS), b'{"error":"Invalid Content-Length"}')
            return

        if length < 0:
            self._send_tuple(400, dict(SECURITY_HEADERS), b'{"error":"Invalid Content-Length"}')
            return
        if length > self._service.settings.max_body_bytes:
            self._send_tuple(413, dict(SECURITY_HEADERS), b'{"error":"Payload too large"}')
            return

        body = self.rfile.read(length) if length > 0 else b""
        # Authoritative identity: drop any client-supplied X-Client-ID so it
        # cannot be rotated to evade rate limits; use the socket peer.
        hdrs = {k: v for k, v in self.headers.items() if k.lower() != "x-client-id"}
        hdrs["X-Client-ID"] = self.client_address[0]
        status, resp_hdrs, resp_body = self._service.handle(method, self.path, hdrs, body)
        self._send_tuple(status, resp_hdrs, resp_body)

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def do_PATCH(self) -> None:  # noqa: N802
        self._dispatch("PATCH")


def create_http_server(settings: Settings) -> ThreadingHTTPServer:
    """Builds a hardened multi-threaded HTTP server around TestBenchService."""
    root_logger = logging.getLogger("testbench")
    if not any(isinstance(f, RedactingFilter) for f in root_logger.filters):
        root_logger.addFilter(RedactingFilter())

    service = TestBenchService(settings)
    handler = partial(_HardenedHandler, service=service)
    return ThreadingHTTPServer((settings.host, settings.port), handler)


def main() -> None:
    """Starts TestBench using fail-closed environment settings."""
    settings = Settings.from_env()
    server = create_http_server(settings)
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
