from __future__ import annotations

import logging
import signal
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from testbench.app import TestBenchService
from testbench.config import Settings
from testbench.security import SECURITY_HEADERS, RedactingFilter, client_identity


class _BoundedServer(ThreadingHTTPServer):
    """Threading HTTP server with bounded concurrency and a deep listen backlog.

    Stdlib defaults (unbounded threads, ``request_queue_size=5``) either
    exhaust memory under a flood or drop connections under a burst. A fixed
    worker pool plus a 128-deep backlog absorbs bursts gracefully.
    """

    daemon_threads = True
    request_queue_size = 128

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: Callable[..., BaseHTTPRequestHandler],
        *,
        max_workers: int,
    ) -> None:
        self._executor = ThreadPoolExecutor(
            max_workers=max_workers, thread_name_prefix="testbench-http"
        )
        try:
            super().__init__(server_address, handler_cls)
        except Exception:
            self._executor.shutdown(wait=False)
            raise

    def process_request(self, request: object, client_address: tuple[str, int]) -> None:  # type: ignore[override]
        try:
            self._executor.submit(self.process_request_thread, request, client_address)  # type: ignore[arg-type]
        except RuntimeError:
            self.shutdown_request(request)  # type: ignore[arg-type]

    def server_close(self) -> None:
        self._executor.shutdown(wait=False)
        super().server_close()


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

    def _send_tuple(
        self, status: int, headers: dict[str, str], body: bytes, *, close: bool = False
    ) -> None:
        if close:
            self.close_connection = True
        try:
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            if close:
                self.send_header("Connection", "close")
            self.end_headers()
            if body:
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, OSError):
            self.close_connection = True

    def _dispatch(self, method: str) -> None:
        raw_len = self.headers.get("Content-Length", "0").strip()
        try:
            length = int(raw_len)
        except ValueError:
            self._send_tuple(
                400, dict(SECURITY_HEADERS), b'{"error":"Invalid Content-Length"}', close=True
            )
            return

        if length < 0:
            self._send_tuple(
                400, dict(SECURITY_HEADERS), b'{"error":"Invalid Content-Length"}', close=True
            )
            return
        if length > self._service.settings.max_body_bytes:
            # Close deliberately: the unread body would desync keep-alive.
            self._send_tuple(
                413, dict(SECURITY_HEADERS), b'{"error":"Payload too large"}', close=True
            )
            return

        body = self.rfile.read(length) if length > 0 else b""
        # Authoritative identity: drop client-supplied X-Client-ID; honour
        # X-Forwarded-For only when a trusted proxy is configured.
        hdrs = {k: v for k, v in self.headers.items() if k.lower() != "x-client-id"}
        hdrs["X-Client-ID"] = client_identity(
            self.headers,
            self.client_address[0],
            trust_proxy_headers=self._service.settings.trust_proxy_headers,
        )
        status, resp_hdrs, resp_body = self._service.handle(method, self.path, hdrs, body)
        self._send_tuple(status, resp_hdrs, resp_body)

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def do_PATCH(self) -> None:  # noqa: N802
        self._dispatch("PATCH")


def create_http_server(settings: Settings) -> _BoundedServer:
    """Builds a hardened, bounded-concurrency HTTP server around TestBenchService."""
    root_logger = logging.getLogger("testbench")
    if not any(isinstance(f, RedactingFilter) for f in root_logger.filters):
        root_logger.addFilter(RedactingFilter())

    service = TestBenchService(settings)
    handler = partial(_HardenedHandler, service=service)
    return _BoundedServer(
        (settings.host, settings.port), handler, max_workers=settings.max_workers
    )


def main() -> None:
    """Starts TestBench using fail-closed environment settings."""
    settings = Settings.from_env()
    server = create_http_server(settings)

    def _shutdown(signum: int, frame: object) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _shutdown)
        except (ValueError, OSError):
            pass

    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
