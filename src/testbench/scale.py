from __future__ import annotations

import time
import uuid
from typing import Any, Protocol

from testbench.config import Settings
from testbench.security import RateLimitError, SlidingWindowRateLimiter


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
