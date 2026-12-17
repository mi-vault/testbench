from __future__ import annotations

import hashlib
import hmac
import html
import ipaddress
import logging
import re
import threading
import time
from collections import deque
from collections.abc import Mapping
from urllib.parse import urlparse

SECURITY_HEADERS: dict[str, str] = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
}

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,47}$")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SECRET_RE = re.compile(
    r"(tb_ing_[A-Za-z0-9_-]+|fe_live_[A-Za-z0-9_-]+|Bearer\s+[A-Za-z0-9._=-]+|(?:bearer|token|secret|password|api_key)\s*[=:]\s*['\"]?[A-Za-z0-9._=-]+)",
    re.IGNORECASE,
)


class PayloadTooLargeError(ValueError):
    """Raised when an HTTP request body exceeds maximum permitted size."""


class UnsupportedMediaError(ValueError):
    """Raised when a mutation request uses a disallowed Content-Type."""


class AuthError(PermissionError):
    """Raised when admin or ingest credentials are missing or invalid."""


class InputError(ValueError):
    """Raised when submitted form fields fail strict sanitization rules."""


class RateLimitError(RuntimeError):
    """Raised when a caller exceeds its request quota."""


def sanitize_slug(raw: str) -> str:
    """Validates project slugs against lowercase alphanumeric allowlist."""
    cleaned = raw.strip().lower()
    if not _SLUG_RE.match(cleaned):
        raise InputError("Project slug must be 2-48 chars [a-z0-9_-]")
    return cleaned


def sanitize_text(raw: str, max_len: int, *, allow_empty: bool = False) -> str:
    """Strips dangerous control characters, trims whitespace, and bounds length."""
    if not isinstance(raw, str):
        raise InputError("Text field must be a string")
    cleaned = _CONTROL_CHARS_RE.sub("", raw).strip()
    if not allow_empty and not cleaned:
        raise InputError("Required text field cannot be empty")
    if len(cleaned) > max_len:
        raise InputError(f"Text exceeds maximum length of {max_len} characters")
    return cleaned


def escape_html(value: str) -> str:
    """Escapes untrusted text for safe HTML export rendering."""
    return html.escape(value, quote=True)


def scrub_secrets(value: str) -> str:
    """Masks bearer tokens, ingest keys, and credential patterns in untrusted strings."""
    return _SECRET_RE.sub("[REDACTED]", value)


def validate_safe_webhook_url(raw_url: str, *, allow_private: bool = False) -> str:
    """Validates external HTTPS webhook URLs and blocks loopback or private SSRF targets.

    ``allow_private=True`` is a development-only escape hatch (used by the
    worker in debug mode): it permits http and private/loopback targets.
    Embedded credentials are rejected either way.
    """
    cleaned = sanitize_text(raw_url, max_len=300)
    parsed = urlparse(cleaned)
    allowed_schemes = ("https", "http") if allow_private else ("https",)
    if parsed.scheme not in allowed_schemes or not parsed.netloc or not parsed.hostname:
        raise InputError("webhook_url must be a valid https:// URL")
    if parsed.username or parsed.password:
        raise InputError("webhook_url cannot embed credentials")
    if allow_private:
        return cleaned

    host = parsed.hostname.strip().lower()
    if host in ("localhost", "localhost.localdomain") or host.endswith(".local") or host.endswith(".internal"):
        raise InputError("webhook_url cannot target internal hostnames")

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and (
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified
    ):
        raise InputError("webhook_url cannot target private or loopback IPs")
    return cleaned


def client_identity(
    headers: Mapping[str, str], peer: str, *, trust_proxy_headers: bool = False
) -> str:
    """Returns the authoritative rate-limit identity for a request.

    Default: the socket peer — client-supplied identity headers are ignored
    so they cannot be rotated to evade throttling. Only behind a trusted
    reverse proxy (`trust_proxy_headers`) is the first valid
    `X-Forwarded-For` entry honoured.
    """
    if trust_proxy_headers:
        for key, value in headers.items():
            if key.lower() == "x-forwarded-for" and value:
                candidate = value.split(",", 1)[0].strip()
                try:
                    ipaddress.ip_address(candidate)
                except ValueError:
                    break
                return candidate
    return peer.strip() or "unknown"


def hash_token(raw_token: str, pepper: str) -> str:
    """Computes keyed HMAC-SHA256 digest so raw ingest tokens are never stored."""
    return hmac.new(pepper.encode("utf-8"), raw_token.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_hashed_token(raw_token: str | None, expected_hash: str, pepper: str) -> bool:
    """Compares a presented ingest token against its stored hash in constant time."""
    if not raw_token:
        return False
    candidate = hash_token(raw_token, pepper)
    return hmac.compare_digest(candidate, expected_hash)


def verify_admin_bearer(auth_header: str | None, expected_admin_token: str) -> None:
    """Authenticates admin bearer header in constant time."""
    if not auth_header or not auth_header.startswith("Bearer "):
        raise AuthError("Missing admin bearer token")
    token = auth_header[len("Bearer ") :].strip()
    if not token or not hmac.compare_digest(token, expected_admin_token):
        raise AuthError("Invalid admin credentials")


def sign_webhook(payload: bytes, secret: str, timestamp: int | None = None) -> tuple[str, str]:
    """Generates HMAC-SHA256 webhook signature and timestamp header values."""
    ts = str(int(time.time()) if timestamp is None else timestamp)
    msg = ts.encode("ascii") + b"." + payload
    digest = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return ts, f"v1={digest}"


def verify_webhook(
    payload: bytes,
    secret: str,
    timestamp_hdr: str,
    signature_hdr: str,
    max_age_seconds: int = 300,
    now: int | None = None,
) -> bool:
    """Validates webhook HMAC signature within a strict replay window."""
    try:
        ts = int(timestamp_hdr)
    except ValueError:
        return False
    cur = int(time.time()) if now is None else now
    if abs(cur - ts) > max_age_seconds:
        return False
    _, expected = sign_webhook(payload, secret, timestamp=ts)
    return hmac.compare_digest(signature_hdr, expected)


class SlidingWindowRateLimiter:
    """Per-client sliding-window request throttle."""

    def __init__(self, limit_per_window: int, window_seconds: int = 60) -> None:
        self._limit = limit_per_window
        self._window = window_seconds
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = {}

    def check(self, key: str, now: float | None = None) -> int:
        """Records one hit or raises RateLimitError when limit is exhausted."""
        ts = time.monotonic() if now is None else now
        cutoff = ts - self._window
        with self._lock:
            q = self._hits.setdefault(key, deque())
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self._limit:
                raise RateLimitError("Rate limit exceeded")
            q.append(ts)
            return self._limit - len(q)


class RedactingFilter(logging.Filter):
    """Scrubs tokens and credentials from log messages and format arguments."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = scrub_secrets(record.msg)
        if record.args:
            redacted = []
            for arg in record.args if isinstance(record.args, tuple) else (record.args,):
                redacted.append(scrub_secrets(arg) if isinstance(arg, str) else arg)
            record.args = tuple(redacted)
        return True
