from __future__ import annotations

import json
import threading
import time
import uuid
from typing import Any, Protocol

from testbench.config import Settings
from testbench.security import RateLimitError, SlidingWindowRateLimiter
from testbench.storage import ConflictError, PulseRepository


class RateLimiter(Protocol):
    """Protocol for local or distributed sliding-window rate limiters."""

    def check(self, key: str, now: float | None = None) -> int: ...


class RedisRateLimiter:
    """Distributed sliding-window rate limiter backed by Redis sorted sets."""

    def __init__(self, redis_client: Any, limit_per_window: int, window_seconds: int = 60, prefix: str = "tb:rl:") -> None:
        self._redis = redis_client
        self._limit = limit_per_window
        self._window = window_seconds
        self._prefix = prefix

    def check(self, key: str, now: float | None = None) -> int:
        ts = time.time() if now is None else now
        cutoff = ts - self._window
        rkey = f"{self._prefix}{key}"
        member = f"{ts:.6f}:{uuid.uuid4().hex[:8]}"

        pipe = self._redis.pipeline()
        pipe.zremrangebyscore(rkey, "-inf", cutoff)
        pipe.zcard(rkey)
        _, current = pipe.execute()
        if int(current) >= self._limit:
            raise RateLimitError("Rate limit exceeded")

        pipe = self._redis.pipeline()
        pipe.zadd(rkey, {member: ts})
        pipe.pexpire(rkey, int(self._window * 1000) + 1000)
        pipe.execute()
        return self._limit - int(current) - 1


class AtomicIdempotencyStore:
    """Atomic claim/complete/release idempotency guard for concurrent multi-worker ingest."""

    def __init__(self, repo: PulseRepository, redis_client: Any | None = None, ttl_seconds: int = 86400) -> None:
        self._repo = repo
        self._redis = redis_client
        self._ttl = ttl_seconds
        self._lock = threading.Lock()
        self._in_flight: dict[str, str] = {}

    def claim(self, scope: str, key: str, payload_hash: str) -> tuple[int, dict[str, object]] | None:
        """Claims an idempotency key atomically; returns cached response or raises ConflictError."""
        cached = self._repo.check_idempotency(scope, key, payload_hash)
        if cached is not None:
            return cached

        scope_key = f"{scope}:{key}"
        if self._redis is not None:
            rkey = f"tb:idem:{scope_key}"
            raw = self._redis.get(rkey)
            if raw is not None:
                return self._resolve_redis_entry(raw, payload_hash)
            pending = json.dumps({"state": "pending", "hash": payload_hash})
            if not self._redis.set(rkey, pending, nx=True, ex=self._ttl):
                raw_after = self._redis.get(rkey)
                if raw_after is not None:
                    return self._resolve_redis_entry(raw_after, payload_hash)
                raise ConflictError("Idempotency-Key request already in progress")
            return None

        with self._lock:
            existing_hash = self._in_flight.get(scope_key)
            if existing_hash is not None:
                if existing_hash != payload_hash:
                    raise ConflictError("Idempotency-Key reused with different payload")
                raise ConflictError("Idempotency-Key request already in progress")
            self._in_flight[scope_key] = payload_hash
            return None

    def complete(self, scope: str, key: str, payload_hash: str, status: int, body: dict[str, object]) -> None:
        """Persists completed idempotency result and releases in-flight lock."""
        self._repo.save_idempotency(scope, key, payload_hash, status, body)
        scope_key = f"{scope}:{key}"
        if self._redis is not None:
            done = json.dumps({"state": "done", "hash": payload_hash, "status": status, "body": body})
            self._redis.set(f"tb:idem:{scope_key}", done, ex=self._ttl)
            return
        with self._lock:
            self._in_flight.pop(scope_key, None)

    def release(self, scope: str, key: str) -> None:
        """Releases an in-flight claim when request processing fails."""
        scope_key = f"{scope}:{key}"
        if self._redis is not None:
            self._redis.delete(f"tb:idem:{scope_key}")
            return
        with self._lock:
            self._in_flight.pop(scope_key, None)

    @staticmethod
    def _resolve_redis_entry(raw: str | bytes, payload_hash: str) -> tuple[int, dict[str, object]]:
        data = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
        if data.get("hash") != payload_hash:
            raise ConflictError("Idempotency-Key reused with different payload")
        if data.get("state") == "done":
            return int(data["status"]), dict(data["body"])
        raise ConflictError("Idempotency-Key request already in progress")


def _connect_redis(redis_url: str) -> Any | None:
    if not redis_url:
        return None
    try:
        import redis  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError("TESTBENCH_REDIS_URL is set but 'redis' is not installed (pip install -e '.[infra]')") from exc
    return redis.Redis.from_url(redis_url, decode_responses=True)


def create_rate_limiter(settings: Settings, redis_client: Any | None = None) -> RateLimiter:
    """Builds RedisRateLimiter when Redis is configured, else local SlidingWindowRateLimiter."""
    client = redis_client if redis_client is not None else _connect_redis(settings.redis_url)
    if client is not None:
        return RedisRateLimiter(client, settings.rate_limit_per_min)
    return SlidingWindowRateLimiter(settings.rate_limit_per_min)


def create_idempotency_store(
    settings: Settings,
    repo: PulseRepository,
    redis_client: Any | None = None,
) -> AtomicIdempotencyStore:
    """Builds AtomicIdempotencyStore backed by Redis when configured, else process lock."""
    client = redis_client if redis_client is not None else _connect_redis(settings.redis_url)
    return AtomicIdempotencyStore(repo, redis_client=client)
