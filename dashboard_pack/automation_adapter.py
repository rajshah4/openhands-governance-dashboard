"""Read-only normalization for the OpenHands Automations API."""

from __future__ import annotations

import threading
import time
from collections import Counter
from datetime import datetime, timezone
from statistics import median
from typing import Any

import requests

from .config import DashboardConfig


class AutomationAdapterError(RuntimeError):
    """Raised when the configured automation source cannot be read safely."""


TERMINAL_STATUSES = {"COMPLETED", "FAILED", "CANCELLED"}
RUNNING_STATUSES = {"PENDING", "RUNNING"}


def _items(payload: Any, *keys: str) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if not isinstance(payload, dict):
        return []
    for key in keys:
        value = payload.get(key)
        if isinstance(value, list):
            return [item for item in value if isinstance(item, dict)]
    return []


def _parse_time(value: Any) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _duration_seconds(run: dict[str, Any]) -> float | None:
    direct = run.get("duration_seconds")
    if isinstance(direct, (int, float)) and direct >= 0:
        return float(direct)
    started = _parse_time(
        run.get("started_at") or run.get("start_time") or run.get("created_at")
    )
    ended = _parse_time(
        run.get("completed_at")
        or run.get("ended_at")
        or run.get("updated_at")
        or run.get("finish_time")
    )
    if started and ended:
        return max(0.0, (ended - started).total_seconds())
    return None


def _status(run: dict[str, Any]) -> str:
    raw = str(run.get("status") or "UNKNOWN").upper()
    aliases = {
        "SUCCESS": "COMPLETED",
        "SUCCEEDED": "COMPLETED",
        "ERROR": "FAILED",
        "CANCELED": "CANCELLED",
        "QUEUED": "PENDING",
    }
    return aliases.get(raw, raw)


def _trigger(definition: dict[str, Any]) -> dict[str, Any]:
    trigger = definition.get("trigger")
    if not isinstance(trigger, dict):
        trigger = {}
    trigger_type = str(
        trigger.get("type") or definition.get("trigger_type") or "unknown"
    ).lower()
    return {
        "type": trigger_type,
        "schedule": trigger.get("schedule") or definition.get("schedule"),
        "timezone": trigger.get("timezone") or definition.get("timezone"),
        "source": trigger.get("source") or definition.get("source"),
        "event": trigger.get("on") or definition.get("event_type"),
    }


def _error_category(value: Any) -> str | None:
    """Return a low-detail failure category without exposing raw payload text."""
    if not value:
        return None
    text = str(value).lower()
    categories = (
        ("authentication", ("unauthorized", "forbidden", "authentication", "401", "403", "token")),
        ("rate_limit", ("rate limit", "too many requests", "429")),
        ("timeout", ("timeout", "timed out", "deadline")),
        ("runtime", ("sandbox", "runtime", "pod", "container")),
        ("integration", ("webhook", "github", "slack", "linear", "jira")),
        ("configuration", ("configuration", "missing", "not configured", "invalid")),
        ("agent", ("conversation", "agent", "llm", "model")),
    )
    for category, needles in categories:
        if any(needle in text for needle in needles):
            return category
    return "unknown"


def _percentile(values: list[float], percentile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round((len(ordered) - 1) * percentile)))
    return ordered[index]


class AutomationAdapter:
    """Collect and normalize automations without exposing source credentials."""

    def __init__(
        self,
        config: DashboardConfig,
        session: requests.Session | None = None,
    ) -> None:
        self.config = config
        self.session = session or requests.Session()
        self._lock = threading.Lock()
        self._cached_at = 0.0
        self._cached_overview: dict[str, Any] | None = None

    @property
    def headers(self) -> dict[str, str]:
        if not self.config.api_key:
            raise AutomationAdapterError(
                "No OpenHands API credential is configured for the read-only adapter."
            )
        return {
            "Authorization": f"Bearer {self.config.api_key}",
            "Accept": "application/json",
        }

    def _get(self, url: str, params: dict[str, Any] | None = None) -> Any:
        try:
            response = self.session.get(
                url,
                headers=self.headers,
                params=params,
                timeout=self.config.request_timeout_seconds,
            )
            response.raise_for_status()
            return response.json()
        except requests.RequestException as exc:
            status = getattr(exc.response, "status_code", None)
            suffix = f" (HTTP {status})" if status else ""
            raise AutomationAdapterError(
                f"Unable to read the configured OpenHands automation API{suffix}."
            ) from exc
        except ValueError as exc:
            raise AutomationAdapterError(
                "The OpenHands automation API returned an invalid JSON response."
            ) from exc

    def list_definitions(self) -> list[dict[str, Any]]:
        payload = self._get(self.config.automation_api_url, {"limit": 100})
        return _items(payload, "items", "automations", "data")

    def list_runs(self, automation_id: str) -> list[dict[str, Any]]:
        payload = self._get(
            f"{self.config.automation_api_url}/{automation_id}/runs", {"limit": 50}
        )
        return _items(payload, "items", "runs", "data")

    def overview(self, force: bool = False) -> dict[str, Any]:
        now_monotonic = time.monotonic()
        with self._lock:
            if (
                not force
                and self._cached_overview
                and now_monotonic - self._cached_at < self.config.cache_ttl_seconds
            ):
                return {**self._cached_overview, "cache": {"hit": True}}

        definitions = [
            definition
            for definition in self.list_definitions()
            if not definition.get("deleted_at")
        ]
        rows = []
        all_runs: list[dict[str, Any]] = []
        unavailable_run_histories = 0
        for definition in definitions:
            automation_id = str(definition.get("id") or "")
            if not automation_id:
                continue
            run_history_available = True
            try:
                runs = self.list_runs(automation_id)
            except AutomationAdapterError:
                # Keep the fleet visible when one history endpoint is temporarily
                # unavailable. The API error is intentionally not exposed.
                runs = []
                run_history_available = False
                unavailable_run_histories += 1
            all_runs.extend(runs)
            rows.append(
                self._normalize_definition(
                    definition,
                    runs,
                    run_history_available=run_history_available,
                )
            )

        priority = {
            "failing": 0,
            "degraded": 1,
            "running": 2,
            "never_run": 3,
            "healthy": 4,
            "paused": 5,
        }
        rows.sort(key=lambda row: (priority.get(row["health"], 6), row["name"].lower()))
        overview = self._build_overview(
            rows,
            all_runs,
            unavailable_run_histories=unavailable_run_histories,
        )
        with self._lock:
            self._cached_at = time.monotonic()
            self._cached_overview = overview
        return {**overview, "cache": {"hit": False}}

    def _normalize_definition(
        self,
        definition: dict[str, Any],
        runs: list[dict[str, Any]],
        *,
        run_history_available: bool = True,
    ) -> dict[str, Any]:
        normalized_runs = [self._normalize_run(run) for run in runs]
        normalized_runs.sort(key=lambda run: run["started_at"] or "", reverse=True)
        statuses = Counter(run["status"] for run in normalized_runs)
        terminal = [
            run for run in normalized_runs if run["status"] in TERMINAL_STATUSES
        ]
        success_rate = statuses["COMPLETED"] / len(terminal) if terminal else None
        durations = [
            run["duration_seconds"]
            for run in normalized_runs
            if run["duration_seconds"] is not None
        ]
        enabled = bool(definition.get("enabled", True))
        health = (
            self._health(enabled, normalized_runs, success_rate)
            if run_history_available
            else ("paused" if not enabled else "degraded")
        )
        recent_error = next(
            (run["error_category"] for run in normalized_runs if run["error_category"]),
            None,
        )
        return {
            "id": str(definition.get("id")),
            "name": str(definition.get("name") or "Untitled automation"),
            "enabled": enabled,
            "health": health,
            "trigger": _trigger(definition),
            "model": definition.get("model"),
            "timeout_seconds": definition.get("timeout"),
            "created_at": definition.get("created_at"),
            "updated_at": definition.get("updated_at"),
            "last_run": normalized_runs[0] if normalized_runs else None,
            "run_history_available": run_history_available,
            "last_success_at": next(
                (
                    run["completed_at"] or run["started_at"]
                    for run in normalized_runs
                    if run["status"] == "COMPLETED"
                ),
                None,
            ),
            "run_count": len(normalized_runs),
            "success_rate": success_rate,
            "status_counts": dict(statuses),
            "median_duration_seconds": median(durations) if durations else None,
            "p95_duration_seconds": _percentile(durations, 0.95),
            "recent_error_category": recent_error,
            "activity": [
                {"status": run["status"], "started_at": run["started_at"]}
                for run in normalized_runs[:30]
            ],
            "runs": normalized_runs[:20],
        }

    @staticmethod
    def _health(
        enabled: bool,
        runs: list[dict[str, Any]],
        success_rate: float | None,
    ) -> str:
        if not enabled:
            return "paused"
        if not runs:
            return "never_run"
        if runs[0]["status"] in RUNNING_STATUSES:
            return "running"
        consecutive_failures = 0
        for run in runs:
            if run["status"] == "FAILED":
                consecutive_failures += 1
            else:
                break
        if consecutive_failures >= 2:
            return "failing"
        if runs[0]["status"] == "FAILED" or (
            success_rate is not None and success_rate < 0.8
        ):
            return "degraded"
        return "healthy"

    @staticmethod
    def _normalize_run(run: dict[str, Any]) -> dict[str, Any]:
        started_at = (
            run.get("started_at") or run.get("start_time") or run.get("created_at")
        )
        completed_at = (
            run.get("completed_at")
            or run.get("ended_at")
            or run.get("finish_time")
        )
        error_value = (
            run.get("error_detail") or run.get("error") or run.get("message")
        )
        conversation_id = (
            run.get("conversation_id")
            or run.get("app_conversation_id")
            or run.get("conversation")
        )
        if isinstance(conversation_id, dict):
            conversation_id = conversation_id.get("id")
        return {
            "id": str(run.get("id") or ""),
            "status": _status(run),
            "started_at": started_at,
            "completed_at": completed_at,
            "duration_seconds": _duration_seconds(run),
            "conversation_id": conversation_id,
            "error_category": _error_category(error_value),
        }

    def _build_overview(
        self,
        rows: list[dict[str, Any]],
        all_runs: list[dict[str, Any]],
        *,
        unavailable_run_histories: int = 0,
    ) -> dict[str, Any]:
        health_counts = Counter(row["health"] for row in rows)
        normalized_runs = [self._normalize_run(run) for run in all_runs]
        run_statuses = Counter(run["status"] for run in normalized_runs)
        terminal = [
            run for run in normalized_runs if run["status"] in TERMINAL_STATUSES
        ]
        durations = [
            run["duration_seconds"]
            for run in normalized_runs
            if run["duration_seconds"] is not None
        ]
        success_rate = run_statuses["COMPLETED"] / len(terminal) if terminal else None
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "source": {
                "kind": "openhands-automation-api",
                "base_url": self.config.openhands_base_url,
                "openhands_version": self.config.openhands_version,
                "partial": unavailable_run_histories > 0,
                "unavailable_run_histories": unavailable_run_histories,
            },
            "summary": {
                "automations_total": len(rows),
                "automations_enabled": sum(1 for row in rows if row["enabled"]),
                "healthy": health_counts["healthy"],
                "degraded": health_counts["degraded"],
                "failing": health_counts["failing"],
                "running": health_counts["running"],
                "paused": health_counts["paused"],
                "never_run": health_counts["never_run"],
                "runs_observed": len(normalized_runs),
                "completed_runs": run_statuses["COMPLETED"],
                "failed_runs": run_statuses["FAILED"],
                "cancelled_runs": run_statuses["CANCELLED"],
                "success_rate": success_rate,
                "median_duration_seconds": median(durations) if durations else None,
                "p95_duration_seconds": _percentile(durations, 0.95),
            },
            "automations": rows,
        }
