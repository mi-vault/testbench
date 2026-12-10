from __future__ import annotations

import threading
import time
from collections.abc import Callable

from testbench.security import sign_webhook
from testbench.storage import PulseRepository


class CircuitOpenError(RuntimeError):
    """Raised when downstream webhook delivery circuit breaker is open."""


class CircuitBreaker:
    """Protects notification targets against cascading failures."""

    def __init__(self, failure_threshold: int = 3, recovery_seconds: float = 30.0) -> None:
        self._threshold = failure_threshold
        self._recovery = recovery_seconds
        self._lock = threading.Lock()
        self._failures = 0
        self._opened_at: float | None = None

    def allow(self, now: float | None = None) -> bool:
        """Returns True if calls should proceed or cooldown has elapsed."""
        ts = time.monotonic() if now is None else now
        with self._lock:
            if self._opened_at is None:
                return True
            if ts - self._opened_at >= self._recovery:
                return True
            return False

    def record_success(self) -> None:
        """Resets failure count after a successful downstream call."""
        with self._lock:
            self._failures = 0
            self._opened_at = None

    def record_failure(self, now: float | None = None) -> None:
        """Increments failure count and opens breaker at threshold."""
        ts = time.monotonic() if now is None else now
        with self._lock:
            self._failures += 1
            if self._failures >= self._threshold:
                self._opened_at = ts


class OutboxDispatcher:
    """Delivers transactional outbox events with exponential backoff and DLQ isolation."""

    def __init__(
        self,
        repo: PulseRepository,
        webhook_secret: str,
        sender: Callable[[str, bytes, dict[str, str]], None],
        base_backoff_seconds: float = 1.0,
        breaker: CircuitBreaker | None = None,
    ) -> None:
        self._repo = repo
        self._secret = webhook_secret
        self._sender = sender
        self._base_backoff = base_backoff_seconds
        self._breaker = breaker or CircuitBreaker()

    def process_due(self, now: float | None = None) -> dict[str, int]:
        """Processes pending outbox events, scheduling exponential retries or moving to DLQ."""
        cur = time.time() if now is None else now
        due = self._repo.fetch_due_outbox(cur)
        counts = {"delivered": 0, "retried": 0, "dead_lettered": 0}

        for event in due:
            event_id = str(event["id"])
            attempts = int(event["attempts"])
            max_attempts = int(event["max_attempts"])
            topic = str(event["topic"])
            payload = str(event["payload_json"]).encode("utf-8")

            if not self._breaker.allow():
                next_ts = cur + self._base_backoff * (2**attempts)
                self._repo.mark_outbox_retry(event_id, attempts + 1, max_attempts, next_ts, "Circuit open")
                if attempts + 1 >= max_attempts:
                    counts["dead_lettered"] += 1
                else:
                    counts["retried"] += 1
                continue

            ts_hdr, sig_hdr = sign_webhook(payload, self._secret, timestamp=int(cur))
            headers = {
                "Content-Type": "application/json",
                "X-TestBench-Topic": topic,
                "X-TestBench-Timestamp": ts_hdr,
                "X-TestBench-Signature": sig_hdr,
            }
            try:
                self._sender(topic, payload, headers)
                self._breaker.record_success()
                self._repo.mark_outbox_delivered(event_id)
                counts["delivered"] += 1
            except Exception as exc:
                self._breaker.record_failure()
                next_attempt = attempts + 1
                next_ts = cur + self._base_backoff * (2**attempts)
                self._repo.mark_outbox_retry(event_id, next_attempt, max_attempts, next_ts, str(exc)[:200])
                if next_attempt >= max_attempts:
                    counts["dead_lettered"] += 1
                else:
                    counts["retried"] += 1

        return counts
