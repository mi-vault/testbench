from __future__ import annotations

import json
import threading
import unittest

from testbench.app import TestBenchService
from testbench.config import ConfigError, Settings
from testbench.scale import AtomicIdempotencyStore, RedisRateLimiter
from testbench.security import RateLimitError
from testbench.storage import ConflictError, PulseRepository
from testbench.worker import run_worker_once


class _FakePipeline:
    def __init__(self, store: _FakeRedis) -> None:
        self._store = store
        self._ops: list[tuple[str, tuple[object, ...]]] = []

    def zremrangebyscore(self, key: str, min_score: object, max_score: float) -> _FakePipeline:
        self._ops.append(("zremrangebyscore", (key, max_score)))
        return self

    def zcard(self, key: str) -> _FakePipeline:
        self._ops.append(("zcard", (key,)))
        return self

    def zadd(self, key: str, mapping: dict[str, float]) -> _FakePipeline:
        self._ops.append(("zadd", (key, mapping)))
        return self

    def pexpire(self, key: str, ms: int) -> _FakePipeline:
        self._ops.append(("pexpire", (key, ms)))
        return self

    def execute(self) -> list[object]:
        out: list[object] = []
        for op, args in self._ops:
            if op == "zremrangebyscore":
                key, cutoff = args
                zset = self._store.zsets.setdefault(str(key), {})
                removed = [m for m, s in zset.items() if s <= float(cutoff)]  # type: ignore[arg-type]
                for m in removed:
                    del zset[m]
                out.append(len(removed))
            elif op == "zcard":
                key = str(args[0])
                out.append(len(self._store.zsets.get(key, {})))
            elif op == "zadd":
                key, mapping = args
                zset = self._store.zsets.setdefault(str(key), {})
                zset.update(mapping)  # type: ignore[arg-type]
                out.append(len(mapping))  # type: ignore[arg-type]
            elif op == "pexpire":
                out.append(True)
        self._ops.clear()
        return out


class _FakeRedis:
    def __init__(self) -> None:
        self.kv: dict[str, str] = {}
        self.zsets: dict[str, dict[str, float]] = {}
        self._lock = threading.Lock()

    def pipeline(self) -> _FakePipeline:
        return _FakePipeline(self)

    def get(self, key: str) -> str | None:
        with self._lock:
            return self.kv.get(key)

    def set(self, key: str, value: str, *, nx: bool = False, ex: int | None = None) -> bool:
        del ex
        with self._lock:
            if nx and key in self.kv:
                return False
            self.kv[key] = value
            return True

    def delete(self, key: str) -> int:
        with self._lock:
            return 1 if self.kv.pop(key, None) is not None else 0


def _settings(**overrides: object) -> Settings:
    base = {
        "env": "development",
        "debug": False,
        "host": "127.0.0.1",
        "port": 8080,
        "admin_token": "A" * 32,
        "webhook_secret": "B" * 32,
        "api_key_pepper": "C" * 32,
        "db_path": ":memory:",
    }
    base.update(overrides)
    return Settings(**base)  # type: ignore[arg-type]


class Step11ScaleTests(unittest.TestCase):
    def test_redis_url_validation(self) -> None:
        s = _settings(redis_url="rediss://cache.example.com:6380/0")
        self.assertEqual(s.redis_url, "rediss://cache.example.com:6380/0")
        with self.assertRaises(ConfigError):
            _settings(redis_url="http://localhost:6379")

    def test_redis_rate_limiter_enforces_window(self) -> None:
        redis = _FakeRedis()
        limiter = RedisRateLimiter(redis, limit_per_window=2, window_seconds=60)
        self.assertEqual(limiter.check("ip:1.2.3.4", now=100.0), 1)
        self.assertEqual(limiter.check("ip:1.2.3.4", now=110.0), 0)
        with self.assertRaises(RateLimitError):
            limiter.check("ip:1.2.3.4", now=120.0)
        self.assertEqual(limiter.check("ip:1.2.3.4", now=161.0), 0)
        self.assertEqual(limiter.check("ip:1.2.3.4", now=232.0), 1)

    def test_atomic_idempotency_blocks_concurrent_inflight_and_replays_done(self) -> None:
        repo = PulseRepository(":memory:", "C" * 32)
        redis = _FakeRedis()
        store = AtomicIdempotencyStore(repo, redis_client=redis)

        self.assertIsNone(store.claim("fb:mibicc", "k1", "hash1"))
        with self.assertRaises(ConflictError):
            store.claim("fb:mibicc", "k1", "hash1")
        with self.assertRaises(ConflictError):
            store.claim("fb:mibicc", "k1", "different-hash")

        store.complete("fb:mibicc", "k1", "hash1", 201, {"id": "fb-1"})
        replayed = store.claim("fb:mibicc", "k1", "hash1")
        self.assertEqual(replayed, (201, {"id": "fb-1"}))

        self.assertIsNone(store.claim("fb:mibicc", "k2", "hash2"))
        store.release("fb:mibicc", "k2")
        self.assertIsNone(store.claim("fb:mibicc", "k2", "hash2"))

    def test_app_releases_idempotency_on_handler_error_and_replays_success(self) -> None:
        settings = _settings()
        svc = TestBenchService(settings)
        admin_hdrs = {"Authorization": f"Bearer {settings.admin_token}", "Content-Type": "application/json"}
        status, _, raw = svc.handle(
            "POST",
            "/v1/admin/projects",
            admin_hdrs,
            json.dumps({"slug": "mibicc", "name": "Mibicc", "webhook_url": "https://hooks.example.com/tb"}).encode(),
        )
        self.assertEqual(status, 201)
        ingest_token = json.loads(raw)["ingest_token"]

        hdrs = {
            "X-Ingest-Token": ingest_token,
            "Content-Type": "application/json",
            "Idempotency-Key": "run-1",
        }
        bad_status, _, _ = svc.handle(
            "POST",
            "/v1/feedback",
            hdrs,
            json.dumps({"project_slug": "mibicc", "satisfaction": 99}).encode(),
        )
        self.assertEqual(bad_status, 400)

        ok_body = json.dumps({"project_slug": "mibicc", "satisfaction": 5, "no_issues": True}).encode()
        s1, _, r1 = svc.handle("POST", "/v1/feedback", hdrs, ok_body)
        s2, h2, r2 = svc.handle("POST", "/v1/feedback", hdrs, ok_body)
        self.assertEqual(s1, 201)
        self.assertEqual(s2, 201)
        self.assertEqual(h2.get("X-Idempotent-Replay"), "true")
        self.assertEqual(json.loads(r1)["id"], json.loads(r2)["id"])

    def test_worker_once_delivers_signed_webhook(self) -> None:
        repo = PulseRepository(":memory:", "C" * 32)
        repo.create_project("mibicc", "Mibicc", "https://hooks.example.com/tb")
        repo.record_error("mibicc", "e_boom", "crash", "production", "1.0.0", "high")

        sent: list[tuple[str, bytes, dict[str, str]]] = []
        stats = run_worker_once(
            repo,
            "B" * 32,
            sender=lambda url, body, hdrs: sent.append((url, body, hdrs)),
        )
        self.assertEqual(stats, {"delivered": 1, "retried": 0, "dead_lettered": 0})
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0][0], "error.alert")
        self.assertIn("X-TestBench-Signature", sent[0][2])
