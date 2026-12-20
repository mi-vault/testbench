from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlparse

_WEAK_MARKERS = ("replace-with-", "changeme", "default", "secret", "example", "test-only")


class ConfigError(ValueError):
    """Raised when runtime environment settings violate fail-closed security checks."""


def _is_weak_secret(value: str) -> bool:
    """Rejects short or template-placeholder secret strings."""
    cleaned = value.strip()
    if len(cleaned) < 32:
        return True
    low = cleaned.lower()
    return any(marker in low for marker in _WEAK_MARKERS)


def _parse_bool(raw: str | None, default: bool = False) -> bool:
    """Parses strict boolean environment values."""
    if raw is None:
        return default
    val = raw.strip().lower()
    if val in ("1", "true", "yes"):
        return True
    if val in ("0", "false", "no"):
        return False
    raise ConfigError(f"Invalid boolean setting: {raw!r}")


def _parse_int(src: Mapping[str, str], key: str, default: int) -> int:
    """Parses an integer setting with a named ConfigError on bad input."""
    raw = src.get(key)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ConfigError(f"Invalid integer setting {key}: {raw!r}") from exc


@dataclass(frozen=True)
class Settings:
    """Validated runtime settings ensuring debug stays off in production."""

    env: str
    debug: bool
    host: str
    port: int
    admin_token: str
    webhook_secret: str
    api_key_pepper: str
    db_path: str = ":memory:"
    database_url: str = ""
    redis_url: str = ""
    rate_limit_per_min: int = 30
    cache_ttl_seconds: float = 5.0
    max_body_bytes: int = 65536
    trust_proxy_headers: bool = False
    max_workers: int = 32
    # Step 15b (optional): LLM digest provider. Empty base URL = disabled.
    llm_base_url: str = ""
    llm_api_key: str = ""
    llm_model: str = ""

    def __post_init__(self) -> None:
        if self.llm_base_url:
            object.__setattr__(self, "llm_base_url", self.llm_base_url.rstrip("/"))
        if self.env not in ("production", "staging", "development"):
            raise ConfigError("TESTBENCH_ENV must be production, staging, or development")
        if self.env == "production" and self.debug:
            raise ConfigError("TESTBENCH_DEBUG must be false in production")
        if self.database_url:
            parsed = urlparse(self.database_url)
            if parsed.scheme not in ("postgres", "postgresql") or not parsed.netloc:
                raise ConfigError("TESTBENCH_DATABASE_URL must be a postgresql:// URL")
        if self.redis_url:
            parsed_redis = urlparse(self.redis_url)
            if parsed_redis.scheme not in ("redis", "rediss") or not parsed_redis.netloc:
                raise ConfigError("TESTBENCH_REDIS_URL must be a redis:// or rediss:// URL")
        if self.llm_base_url:
            parsed_llm = urlparse(self.llm_base_url)
            if parsed_llm.scheme not in ("http", "https") or not parsed_llm.netloc:
                raise ConfigError("TESTBENCH_LLM_BASE_URL must be an http(s) URL")
            if not self.llm_api_key or not self.llm_model:
                raise ConfigError(
                    "TESTBENCH_LLM_API_KEY and TESTBENCH_LLM_MODEL are required when TESTBENCH_LLM_BASE_URL is set"
                )
        if self.rate_limit_per_min <= 0 or self.max_body_bytes <= 0:
            raise ConfigError("Limits must be positive integers")
        if not 1 <= self.max_workers <= 512:
            raise ConfigError("TESTBENCH_MAX_WORKERS must be between 1 and 512")
        for key_name, secret in (
            ("TESTBENCH_ADMIN_TOKEN", self.admin_token),
            ("TESTBENCH_WEBHOOK_SECRET", self.webhook_secret),
            ("TESTBENCH_API_KEY_PEPPER", self.api_key_pepper),
        ):
            if _is_weak_secret(secret):
                raise ConfigError(f"{key_name} must be at least 32 non-placeholder characters")

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> Settings:
        """Loads and validates configuration from environment variables."""
        src = os.environ if environ is None else environ
        return cls(
            env=src.get("TESTBENCH_ENV", "production").strip().lower(),
            debug=_parse_bool(src.get("TESTBENCH_DEBUG"), default=False),
            host=src.get("TESTBENCH_HOST", "0.0.0.0"),  # noqa: S104 -- env-configurable bind; containers/proxies require 0.0.0.0  # nosec B104
            port=int(src.get("TESTBENCH_PORT", "8080")),
            admin_token=src.get("TESTBENCH_ADMIN_TOKEN", ""),
            webhook_secret=src.get("TESTBENCH_WEBHOOK_SECRET", ""),
            api_key_pepper=src.get("TESTBENCH_API_KEY_PEPPER", ""),
            db_path=src.get("TESTBENCH_DB_PATH", ":memory:"),
            database_url=src.get("TESTBENCH_DATABASE_URL", "").strip(),
            redis_url=src.get("TESTBENCH_REDIS_URL", "").strip(),
            rate_limit_per_min=int(src.get("TESTBENCH_RATE_LIMIT_PER_MIN", "30")),
            cache_ttl_seconds=float(src.get("TESTBENCH_CACHE_TTL_SECONDS", "5.0")),
            max_body_bytes=int(src.get("TESTBENCH_MAX_BODY_BYTES", "65536")),
            trust_proxy_headers=_parse_bool(
                src.get("TESTBENCH_TRUST_PROXY_HEADERS"), default=False
            ),
            max_workers=_parse_int(src, "TESTBENCH_MAX_WORKERS", 32),
            llm_base_url=src.get("TESTBENCH_LLM_BASE_URL", "").strip().rstrip("/"),
            llm_api_key=src.get("TESTBENCH_LLM_API_KEY", "").strip(),
            llm_model=src.get("TESTBENCH_LLM_MODEL", "").strip(),
        )
