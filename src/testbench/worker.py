from __future__ import annotations

import json
import logging
import signal
import time
import urllib.request
from collections.abc import Callable

from testbench.config import Settings
from testbench.outbox import CircuitBreaker, OutboxDispatcher
from testbench.security import RedactingFilter, validate_safe_webhook_url
from testbench.storage import PulseRepository, create_repository

LOGGER = logging.getLogger("testbench.worker")
LOGGER.addFilter(RedactingFilter())


def http_webhook_sender(
    repo: PulseRepository,
    timeout_seconds: float = 5.0,
    *,
    allow_private_targets: bool = False,
) -> Callable[[str, bytes, dict[str, str]], None]:
    """Builds an SSRF-checked HTTP POST webhook sender resolved by project_slug."""

    def _send(_topic: str, body: bytes, headers: dict[str, str]) -> None:
        payload = json.loads(body.decode("utf-8"))
        slug = str(payload.get("project_slug") or "")
        project = repo.get_project(slug) if slug else None
        target_url = str(project.get("webhook_url") or "") if project else ""
        if not target_url:
            return
        validate_safe_webhook_url(target_url, allow_private=allow_private_targets)
        req = urllib.request.Request(target_url, data=body, headers=headers, method="POST")  # noqa: S310 -- validated above
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:  # nosec B310 -- validated above  # noqa: S310
            if resp.status >= 400:
                raise RuntimeError(f"Webhook target returned HTTP {resp.status}")

    return _send


def run_worker_once(
    repo: PulseRepository,
    webhook_secret: str,
    sender: Callable[[str, bytes, dict[str, str]], None] | None = None,
    *,
    breaker: CircuitBreaker | None = None,
    allow_private_targets: bool = False,
    now: float | None = None,
) -> dict[str, int]:
    """Runs one outbox drain cycle."""
    dispatcher = OutboxDispatcher(
        repo=repo,
        webhook_secret=webhook_secret,
        sender=sender or http_webhook_sender(repo, allow_private_targets=allow_private_targets),
        breaker=breaker,
    )
    return dispatcher.process_due(now=now)


def run_worker_loop(
    settings: Settings,
    *,
    poll_interval: float = 2.0,
    max_cycles: int | None = None,
    sender: Callable[[str, bytes, dict[str, str]], None] | None = None,
) -> None:
    """Runs the standalone outbox worker loop until stopped or max_cycles reached."""
    repo = create_repository(settings)
    breaker = CircuitBreaker()
    stopping = False

    def _stop(_signum: int, _frame: object) -> None:
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    cycles = 0
    while not stopping:
        stats = run_worker_once(
            repo,
            settings.webhook_secret,
            sender=sender,
            breaker=breaker,
            allow_private_targets=settings.debug,
        )
        if any(stats.values()):
            LOGGER.info("outbox_cycle=%s", stats)
        cycles += 1
        if max_cycles is not None and cycles >= max_cycles:
            break
        time.sleep(poll_interval)


if __name__ == "__main__":  # pragma: no cover
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    run_worker_loop(Settings.from_env())
