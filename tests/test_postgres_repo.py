from __future__ import annotations

import os
import secrets
import unittest

from testbench.config import ConfigError, Settings
from testbench.storage import ConflictError, PulseRepository, create_repository


def _settings(**overrides: object) -> Settings:
    kwargs: dict[str, object] = {
        "env": "production",
        "debug": False,
        "host": "127.0.0.1",
        "port": 8080,
        "admin_token": "a" * 40,
        "webhook_secret": "w" * 40,
        "api_key_pepper": "p" * 40,
        "db_path": ":memory:",
    }
    kwargs.update(overrides)
    return Settings(**kwargs)  # type: ignore[arg-type]


class PostgresConfigTests(unittest.TestCase):
    """Settings/factory behaviour that needs no live database."""

    def test_database_url_validation(self) -> None:
        ok = _settings(database_url="postgresql://user:pass@localhost:5432/testbench")
        self.assertTrue(ok.database_url.startswith("postgresql://"))
        with self.assertRaises(ConfigError):
            _settings(database_url="mysql://localhost/db")
        with self.assertRaises(ConfigError):
            _settings(database_url="postgresql://")

    def test_database_url_from_env(self) -> None:
        env = {
            "TESTBENCH_ENV": "production",
            "TESTBENCH_DEBUG": "false",
            "TESTBENCH_ADMIN_TOKEN": "a" * 40,
            "TESTBENCH_WEBHOOK_SECRET": "w" * 40,
            "TESTBENCH_API_KEY_PEPPER": "p" * 40,
            "TESTBENCH_DATABASE_URL": "postgres://u:p@db:5432/testbench",
        }
        self.assertEqual(
            Settings.from_env(env).database_url, "postgres://u:p@db:5432/testbench"
        )

    def test_factory_defaults_to_sqlite(self) -> None:
        repo = create_repository(_settings())
        self.assertIsInstance(repo, PulseRepository)
        self.assertNotIn("Postgres", type(repo).__name__)


@unittest.skipUnless(
    os.environ.get("TESTBENCH_TEST_DATABASE_URL"),
    "set TESTBENCH_TEST_DATABASE_URL to a throwaway PostgreSQL database to run",
)
class PostgresRepositoryIntegrationTests(unittest.TestCase):
    """End-to-end repository flow against a real PostgreSQL database."""

    def test_full_repository_flow(self) -> None:
        import time

        from testbench.storage_pg import PostgresPulseRepository

        url = os.environ["TESTBENCH_TEST_DATABASE_URL"]
        repo = PostgresPulseRepository(url, pepper="p" * 40)
        self.assertTrue(repo.ping())
        slug = f"pgtest{secrets.token_hex(4)}"

        created = repo.create_project(slug, "PG Test")
        self.assertTrue(created["ingest_token"].startswith("tb_ing_"))
        with self.assertRaises(ConflictError):
            repo.create_project(slug, "duplicate")

        fb = repo.record_feedback(slug, 5, True, True, "works", "1.0")
        summary = repo.get_summary(slug)
        self.assertEqual(summary.total_feedback, 1)
        self.assertTrue(summary.user_acclaimed is False)  # needs >= 5 feedback

        updated = repo.update_feedback_status(str(fb["id"]), "acknowledged", 1)
        self.assertEqual(updated["version"], 2)
        with self.assertRaises(ConflictError):
            repo.update_feedback_status(str(fb["id"]), "resolved", 1)

        repo.record_error(slug, "auth-fail", "login failed for user 111", "production", "1.0", "medium")
        second = repo.record_error(
            slug, "auth-fail", "login failed for user 222", "production", "1.0", "medium"
        )
        self.assertEqual(second["fingerprint"], repo.get_admin_report(slug)["error_clusters"][0]["fingerprint"])

        repo.record_test_run(slug, "suite", "test_one", "passed", 10, "abc1234", "", "")
        repo.record_test_run(slug, "suite", "test_two", "failed", 20, "abc1234", "", "boom")

        report = repo.get_admin_report(slug)
        self.assertEqual(report["test_summary"]["total_runs"], 2)
        self.assertEqual(report["test_summary"]["pass_rate_pct"], 50.0)
        series = repo.get_timeseries(slug, 7)
        self.assertEqual(len(series["days"]), 7)
        self.assertEqual(sum(series["test_passed"]), 1)
        self.assertEqual(sum(series["test_failed"]), 1)
        self.assertEqual(report["error_clusters"][0]["occurrences"], 2)

        repo.save_idempotency(f"fb:{slug}", "k1", "hash1", 201, {"id": "fb_x"})
        self.assertEqual(repo.check_idempotency(f"fb:{slug}", "k1", "hash1")[1]["id"], "fb_x")

        first, replayed = repo.record_feedback_once(
            slug, 5, True, True, "atomic", "1.0",
            idempotency_key="k2", payload_hash="h2",
        )
        self.assertFalse(replayed)
        again, replayed_again = repo.record_feedback_once(
            slug, 5, True, True, "atomic", "1.0",
            idempotency_key="k2", payload_hash="h2",
        )
        self.assertTrue(replayed_again)
        self.assertEqual(first["id"], again["id"])

        due = repo.fetch_due_outbox(time.time() + 60)
        self.assertTrue(any(e["topic"] == "test.failed" for e in due))
        repo.mark_outbox_delivered(str(due[0]["id"]))
        self.assertEqual(repo.list_audit_logs()[0]["action"], "project.created")
        repo.close()
