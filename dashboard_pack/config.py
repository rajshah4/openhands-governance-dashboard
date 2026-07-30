"""Runtime configuration for the dashboard pack."""

from __future__ import annotations

import os
from dataclasses import dataclass


def _csv(name: str) -> tuple[str, ...]:
    return tuple(value.strip() for value in os.getenv(name, "").split(",") if value.strip())


@dataclass(frozen=True)
class DashboardConfig:
    """Environment-backed, secret-safe dashboard configuration."""

    openhands_base_url: str
    api_key: str | None
    openhands_version: str
    request_timeout_seconds: float
    cache_ttl_seconds: int
    cors_origins: tuple[str, ...]

    @classmethod
    def from_env(cls) -> "DashboardConfig":
        return cls(
            openhands_base_url=os.getenv(
                "OPENHANDS_BASE_URL", "https://app.all-hands.dev"
            ).rstrip("/"),
            api_key=(
                os.getenv("OPENHANDS_API_KEY")
                or os.getenv("OPENHANDS_CLOUD_API_KEY")
                or os.getenv("OH_API_KEY")
            ),
            openhands_version=os.getenv("OPENHANDS_VERSION", "unknown"),
            request_timeout_seconds=float(
                os.getenv("DASHBOARD_REQUEST_TIMEOUT_SECONDS", "20")
            ),
            cache_ttl_seconds=int(os.getenv("DASHBOARD_CACHE_TTL_SECONDS", "60")),
            cors_origins=_csv("DASHBOARD_CORS_ORIGINS"),
        )

    @property
    def automation_api_url(self) -> str:
        return f"{self.openhands_base_url}/api/automation/v1"

    def public_dict(self) -> dict[str, object]:
        """Return configuration safe to expose through health endpoints."""
        return {
            "openhands_base_url": self.openhands_base_url,
            "openhands_version": self.openhands_version,
            "automation_api_url": self.automation_api_url,
            "credential_configured": bool(self.api_key),
            "cache_ttl_seconds": self.cache_ttl_seconds,
        }
