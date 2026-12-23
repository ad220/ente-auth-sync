"""Runtime configuration, read from the environment."""

from __future__ import annotations

import os
from dataclasses import dataclass
from urllib.parse import urlsplit


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Settings:
    page_base_url: str
    pair_ttl_seconds: int = 300
    max_payload_bytes: int = 64 * 1024
    rate_limit_per_minute: int = 120

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            page_base_url=os.getenv(
                "PAGE_BASE_URL", "http://localhost:8000"
            ).rstrip("/"),
            pair_ttl_seconds=int(os.getenv("PAIR_TTL_SECONDS", "300")),
            max_payload_bytes=int(os.getenv("MAX_PAYLOAD_BYTES", str(64 * 1024))),
            rate_limit_per_minute=int(os.getenv("RATE_LIMIT_PER_MINUTE", "120")),
        )

    def __post_init__(self) -> None:
        parts = urlsplit(self.page_base_url)
        if parts.scheme not in {"http", "https"} or not parts.netloc:
            raise ConfigError("PAGE_BASE_URL must be an absolute http(s) URL")
        if parts.query or parts.fragment:
            raise ConfigError("PAGE_BASE_URL must not contain a query or fragment")
        if self.pair_ttl_seconds <= 0:
            raise ConfigError("PAIR_TTL_SECONDS must be positive")
        if self.max_payload_bytes <= 0:
            raise ConfigError("MAX_PAYLOAD_BYTES must be positive")
