"""Configuration for the pfSense MCP server, loaded from environment variables."""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass

logger = logging.getLogger(__name__)


@dataclass
class Config:
    """Runtime configuration for the MCP server."""

    url: str
    api_key: str | None = None
    username: str | None = None
    password: str | None = None
    verify_ssl: bool = False
    read_only: bool = False
    audit_log: str | None = None
    timeout: float = 90.0
    max_pages: int = 20

    @classmethod
    def from_env(cls) -> "Config":
        """Build a Config from environment variables."""
        url = os.environ.get("PFSENSE_URL", "").rstrip("/")
        if not url:
            raise ValueError(
                "PFSENSE_URL is required (e.g. https://192.168.1.1 or https://127.0.0.1:8443)"
            )

        api_key = os.environ.get("PFSENSE_API_KEY") or None
        username = os.environ.get("PFSENSE_USERNAME") or None
        password = os.environ.get("PFSENSE_PASSWORD") or None

        if not api_key and not (username and password):
            raise ValueError(
                "Set PFSENSE_API_KEY, or PFSENSE_USERNAME + PFSENSE_PASSWORD for basic auth"
            )

        if api_key:
            stripped = api_key.strip()
            # The key format is '<client_id_hex> <client_secret>' — the
            # single space between the two parts is required, so only
            # surrounding whitespace and embedded newlines are rejected.
            if stripped != api_key or "\n" in api_key or "\r" in api_key:
                raise ValueError(
                    "PFSENSE_API_KEY must be '<client_id_hex> <client_secret>' "
                    "with no surrounding whitespace or newlines"
                )
            api_key = stripped
        if api_key and (username or password):
            logger.warning(
                "Both PFSENSE_API_KEY and PFSENSE_USERNAME/PASSWORD are set — "
                "the API key takes precedence"
            )

        return cls(
            url=url,
            api_key=api_key,
            username=username,
            password=password,
            verify_ssl=_env_bool("PFSENSE_VERIFY_SSL", default=False),
            read_only=_env_bool("PFSENSE_READ_ONLY", default=False),
            audit_log=os.environ.get("PFSENSE_AUDIT_LOG") or None,
            timeout=float(os.environ.get("PFSENSE_TIMEOUT", "90")),
            max_pages=int(os.environ.get("PFSENSE_MAX_PAGES", "20")),
        )


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}
