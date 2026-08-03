"""Read-only governance views derived from OpenHands Enterprise APIs."""

from __future__ import annotations

import hashlib
import re
import threading
import time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any

import requests

from .config import DashboardConfig


class GovernanceAdapterError(RuntimeError):
    """Raised when a governance source cannot be read safely."""


def _items(payload: Any, *keys: str) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        for key in keys:
            value = payload.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
    return []


def _number(value: Any) -> float:
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


def _timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _short_model(value: Any) -> str:
    model = str(value or "Unknown")
    return model.rsplit("/", 1)[-1]


def _metrics(conversation: dict[str, Any]) -> tuple[float, int]:
    metrics = conversation.get("metrics")
    if not isinstance(metrics, dict):
        return 0.0, 0
    usage = metrics.get("accumulated_token_usage")
    if not isinstance(usage, dict):
        usage = {}
    tokens = sum(
        int(_number(usage.get(field)))
        for field in (
            "prompt_tokens",
            "completion_tokens",
            "reasoning_tokens",
            "cache_read_tokens",
            "cache_write_tokens",
        )
    )
    return _number(metrics.get("accumulated_cost")), tokens


def _status(conversation: dict[str, Any]) -> str:
    sandbox = str(conversation.get("sandbox_status") or "UNKNOWN").upper()
    execution = str(conversation.get("execution_status") or "").lower()
    if sandbox == "RUNNING":
        return "running"
    if sandbox == "PAUSED":
        return "paused"
    if execution in {"error", "failed"}:
        return "failed"
    if execution in {"completed", "finished"}:
        return "completed"
    if sandbox == "MISSING":
        return "ended"
    return "unknown"


def _contributor_key(value: Any) -> str:
    """Create a non-reversible grouping key without exposing user identifiers."""
    return hashlib.sha256(str(value or "unknown").encode("utf-8")).hexdigest()[:12]


RISK_PATTERNS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    (
        "credential_access",
        "high",
        (".env", "id_rsa", "/secrets/", ".pem", ".key"),
    ),
    (
        "destructive_operation",
        "high",
        ("rm -rf", "drop table", "truncate table", "shred "),
    ),
    (
        "privilege_change",
        "high",
        ("sudo ", "chmod 777", "chown "),
    ),
    (
        "remote_execution",
        "high",
        ("curl | sh", "curl|sh", "wget | sh", "wget|sh"),
    ),
    (
        "network_access",
        "medium",
        ("curl ", "wget ", "ssh ", "scp ", "nc "),
    ),
    (
        "system_modification",
        "medium",
        ("pip install", "uv add", "npm install", "apt install", "brew install"),
    ),
    (
        "data_encoding",
        "medium",
        ("base64 ", "xxd "),
    ),
)


class GovernanceAdapter:
    """Aggregate conversation metadata into redacted dashboard contracts."""

    def __init__(
        self,
        config: DashboardConfig,
        session: requests.Session | None = None,
    ) -> None:
        self.config = config
        self.session = session or requests.Session()
        self._lock = threading.Lock()
        self._conversation_cache: list[dict[str, Any]] | None = None
        self._conversation_cached_at = 0.0
        self._security_cache: dict[str, Any] | None = None
        self._security_cached_at = 0.0

    @property
    def headers(self) -> dict[str, str]:
        if not self.config.api_key:
            raise GovernanceAdapterError(
                "No OpenHands API credential is configured for the read-only adapter."
            )
        return {
            "Authorization": f"Bearer {self.config.api_key}",
            "Accept": "application/json",
        }

    def _get(
        self,
        path: str,
        params: dict[str, Any] | None = None,
    ) -> Any:
        try:
            response = self.session.get(
                f"{self.config.openhands_base_url}{path}",
                headers=self.headers,
                params=params,
                timeout=self.config.request_timeout_seconds,
            )
            response.raise_for_status()
            return response.json()
        except requests.RequestException as exc:
            status = getattr(exc.response, "status_code", None)
            suffix = f" (HTTP {status})" if status else ""
            raise GovernanceAdapterError(
                f"Unable to read the configured OpenHands governance API{suffix}."
            ) from exc
        except ValueError as exc:
            raise GovernanceAdapterError(
                "The OpenHands governance API returned invalid JSON."
            ) from exc

    def conversations(self, force: bool = False) -> list[dict[str, Any]]:
        now = time.monotonic()
        with self._lock:
            if (
                not force
                and self._conversation_cache is not None
                and now - self._conversation_cached_at
                < self.config.cache_ttl_seconds
            ):
                return list(self._conversation_cache)

        conversations: list[dict[str, Any]] = []
        page_id: str | None = None
        for _ in range(50):
            params: dict[str, Any] = {
                "limit": 100,
                "sort_order": "UPDATED_AT_DESC",
            }
            if page_id:
                params["page_id"] = page_id
            payload = self._get("/api/v1/app-conversations/search", params)
            conversations.extend(_items(payload, "items", "results", "data"))
            page_id = (
                payload.get("next_page_id") if isinstance(payload, dict) else None
            )
            if not page_id:
                break

        with self._lock:
            self._conversation_cache = conversations
            self._conversation_cached_at = time.monotonic()
        return list(conversations)

    def _source(
        self,
        conversations: list[dict[str, Any]],
        *,
        partial: bool = False,
        note: str | None = None,
    ) -> dict[str, Any]:
        metrics_count = sum(
            isinstance(item.get("metrics"), dict) for item in conversations
        )
        source = {
            "kind": "openhands-v1-app-api",
            "base_url": self.config.openhands_base_url,
            "openhands_version": self.config.openhands_version,
            "partial": partial,
            "conversation_count": len(conversations),
            "metrics_coverage": (
                metrics_count / len(conversations) if conversations else None
            ),
        }
        if note:
            source["note"] = note
        return source

    @staticmethod
    def _public_conversation(conversation: dict[str, Any]) -> dict[str, Any]:
        cost, tokens = _metrics(conversation)
        return {
            "id": str(conversation.get("id") or ""),
            "title": str(conversation.get("title") or "Untitled conversation"),
            "repository": str(
                conversation.get("selected_repository") or "Unassigned"
            ),
            "model": _short_model(conversation.get("llm_model")),
            "trigger": str(conversation.get("trigger") or "manual"),
            "status": _status(conversation),
            "cost_usd": cost,
            "tokens": tokens,
            "created_at": conversation.get("created_at"),
            "updated_at": conversation.get("updated_at")
            or conversation.get("created_at"),
        }

    def _aggregate_projects(
        self, conversations: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        projects: dict[str, dict[str, Any]] = {}
        for conversation in conversations:
            item = self._public_conversation(conversation)
            name = item["repository"]
            project = projects.setdefault(
                name,
                {
                    "name": name,
                    "conversations": 0,
                    "cost_usd": 0.0,
                    "tokens": 0,
                    "active": 0,
                    "failed": 0,
                    "contributors": set(),
                    "models": Counter(),
                    "last_activity_at": None,
                },
            )
            project["conversations"] += 1
            project["cost_usd"] += item["cost_usd"]
            project["tokens"] += item["tokens"]
            project["active"] += item["status"] == "running"
            project["failed"] += item["status"] == "failed"
            project["contributors"].add(
                _contributor_key(conversation.get("created_by_user_id"))
            )
            project["models"][item["model"]] += 1
            if item["updated_at"] and (
                not project["last_activity_at"]
                or str(item["updated_at"]) > str(project["last_activity_at"])
            ):
                project["last_activity_at"] = item["updated_at"]

        rows = []
        for project in projects.values():
            rows.append(
                {
                    **{
                        key: value
                        for key, value in project.items()
                        if key not in {"contributors", "models"}
                    },
                    "contributors": len(project["contributors"]),
                    "primary_model": (
                        project["models"].most_common(1)[0][0]
                        if project["models"]
                        else "Unknown"
                    ),
                }
            )
        rows.sort(key=lambda item: (-item["cost_usd"], -item["conversations"]))
        return rows

    def usage(self, force: bool = False) -> dict[str, Any]:
        conversations = self.conversations(force=force)
        public = [self._public_conversation(item) for item in conversations]
        total_cost = sum(item["cost_usd"] for item in public)
        total_tokens = sum(item["tokens"] for item in public)
        contributors = {
            _contributor_key(item.get("created_by_user_id"))
            for item in conversations
        }

        daily: dict[str, dict[str, Any]] = {}
        model_rows: dict[str, dict[str, Any]] = {}
        for item in public:
            created = _timestamp(item["created_at"])
            if created:
                date = created.date().isoformat()
                bucket = daily.setdefault(
                    date, {"date": date, "conversations": 0, "cost_usd": 0.0, "tokens": 0}
                )
                bucket["conversations"] += 1
                bucket["cost_usd"] += item["cost_usd"]
                bucket["tokens"] += item["tokens"]

            model = model_rows.setdefault(
                item["model"],
                {
                    "name": item["model"],
                    "conversations": 0,
                    "cost_usd": 0.0,
                    "tokens": 0,
                },
            )
            model["conversations"] += 1
            model["cost_usd"] += item["cost_usd"]
            model["tokens"] += item["tokens"]

        models = sorted(
            model_rows.values(),
            key=lambda item: (-item["cost_usd"], -item["conversations"]),
        )
        projects = self._aggregate_projects(conversations)
        recent = sorted(
            public,
            key=lambda item: str(item["updated_at"] or ""),
            reverse=True,
        )[:20]
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "source": self._source(conversations),
            "summary": {
                "conversations": len(conversations),
                "total_cost_usd": total_cost,
                "total_tokens": total_tokens,
                "active_contributors": len(contributors),
                "active_sandboxes": sum(
                    item["status"] == "running" for item in public
                ),
                "average_cost_usd": (
                    total_cost / len(conversations) if conversations else None
                ),
            },
            "daily": list(sorted(daily.values(), key=lambda item: item["date"]))[-30:],
            "models": models,
            "projects": projects,
            "recent_conversations": recent,
        }

    def projects(self, force: bool = False) -> dict[str, Any]:
        conversations = self.conversations(force=force)
        projects = self._aggregate_projects(conversations)
        assigned = [item for item in projects if item["name"] != "Unassigned"]
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "source": self._source(conversations),
            "summary": {
                "projects": len(assigned),
                "assigned_conversations": sum(
                    item["conversations"] for item in assigned
                ),
                "project_cost_usd": sum(item["cost_usd"] for item in assigned),
                "active_projects": sum(item["active"] > 0 for item in assigned),
                "unassigned_conversations": next(
                    (
                        item["conversations"]
                        for item in projects
                        if item["name"] == "Unassigned"
                    ),
                    0,
                ),
            },
            "projects": projects,
        }

    def organizations(self, force: bool = False) -> dict[str, Any]:
        conversations = self.conversations(force=force)
        payload = self._get("/api/organizations")
        organizations = _items(payload, "items", "organizations", "data")
        current_org_id = (
            payload.get("current_org_id") if isinstance(payload, dict) else None
        )

        contributor_rows: dict[str, dict[str, Any]] = {}
        for conversation in conversations:
            key = _contributor_key(conversation.get("created_by_user_id"))
            cost, _ = _metrics(conversation)
            row = contributor_rows.setdefault(
                key,
                {
                    "key": key,
                    "conversations": 0,
                    "cost_usd": 0.0,
                    "last_active_at": None,
                },
            )
            row["conversations"] += 1
            row["cost_usd"] += cost
            updated = conversation.get("updated_at") or conversation.get("created_at")
            if updated and (
                not row["last_active_at"]
                or str(updated) > str(row["last_active_at"])
            ):
                row["last_active_at"] = updated

        contributors = sorted(
            contributor_rows.values(),
            key=lambda item: (-item["conversations"], -item["cost_usd"]),
        )
        for index, row in enumerate(contributors):
            row["label"] = f"Contributor {index + 1}"
            row.pop("key", None)

        public_organizations = [
            {
                "name": str(item.get("name") or "Unnamed organization"),
                "is_personal": bool(item.get("is_personal")),
                "current": str(item.get("id")) == str(current_org_id),
            }
            for item in organizations
        ]
        total_cost = sum(_metrics(item)[0] for item in conversations)
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "source": self._source(
                conversations,
                note=(
                    "Conversation adoption is scoped to the organization bound "
                    "to the configured API key."
                ),
            ),
            "summary": {
                "organizations": len(public_organizations),
                "contributors": len(contributors),
                "conversations": len(conversations),
                "total_cost_usd": total_cost,
            },
            "organizations": public_organizations,
            "contributors": contributors[:25],
        }

    @staticmethod
    def _event_signals(
        conversation: dict[str, Any], events: list[dict[str, Any]]
    ) -> tuple[Counter[str], Counter[str], list[dict[str, Any]], int]:
        categories: Counter[str] = Counter()
        tools: Counter[str] = Counter()
        signals: list[dict[str, Any]] = []
        tool_calls = 0
        for event in events:
            tool = str(event.get("tool_name") or "")
            if tool:
                tools[tool] += 1
                tool_calls += 1

            structured = str(event.get("security_risk") or "").lower()
            if structured in {"high", "medium", "low"}:
                categories[f"structured_{structured}"] += 1

            action = event.get("action")
            command = ""
            if isinstance(action, dict):
                command = str(action.get("command") or "")
            lowered = re.sub(r"\s+", " ", command.lower()).strip()
            matched_categories: set[str] = set()
            for category, risk, needles in RISK_PATTERNS:
                if category in matched_categories:
                    continue
                if any(needle in lowered for needle in needles):
                    matched_categories.add(category)
                    categories[category] += 1
                    signals.append(
                        {
                            "conversation_id": str(conversation.get("id") or ""),
                            "conversation_title": str(
                                conversation.get("title")
                                or "Untitled conversation"
                            ),
                            "category": category,
                            "risk": risk,
                            "timestamp": event.get("timestamp"),
                            "tool": tool or "terminal",
                        }
                    )
        return categories, tools, signals, tool_calls

    def security(self, force: bool = False) -> dict[str, Any]:
        now = time.monotonic()
        with self._lock:
            if (
                not force
                and self._security_cache is not None
                and now - self._security_cached_at
                < max(self.config.cache_ttl_seconds, 120)
            ):
                return {**self._security_cache, "cache": {"hit": True}}

        conversations = self.conversations(force=force)
        # Event reads are one call per conversation in supported Enterprise
        # releases. Keep the live review sample deliberately bounded so a
        # dashboard refresh stays fast.
        targets = conversations[:8]
        results: list[
            tuple[dict[str, Any], list[dict[str, Any]]] | None
        ] = [None] * len(targets)

        def fetch_events(index: int, conversation: dict[str, Any]):
            payload = self._get(
                f"/api/v1/conversation/{conversation.get('id')}/events/search",
                {"limit": 100, "sort_order": "TIMESTAMP_DESC"},
            )
            return index, conversation, _items(payload, "items", "events", "data")

        failures = 0
        with ThreadPoolExecutor(max_workers=8) as executor:
            futures = [
                executor.submit(fetch_events, index, conversation)
                for index, conversation in enumerate(targets)
                if conversation.get("id")
            ]
            for future in as_completed(futures):
                try:
                    index, conversation, events = future.result()
                    results[index] = (conversation, events)
                except GovernanceAdapterError:
                    failures += 1

        categories: Counter[str] = Counter()
        tools: Counter[str] = Counter()
        signals: list[dict[str, Any]] = []
        tool_calls = 0
        events_analyzed = 0
        conversations_analyzed = 0
        for result in results:
            if result is None:
                continue
            conversation, events = result
            conversations_analyzed += 1
            events_analyzed += len(events)
            event_categories, event_tools, event_signals, event_tool_calls = (
                self._event_signals(conversation, events)
            )
            categories.update(event_categories)
            tools.update(event_tools)
            signals.extend(event_signals)
            tool_calls += event_tool_calls

        risk_for_category = {
            category: risk for category, risk, _needles in RISK_PATTERNS
        }
        category_rows = [
            {
                "name": name,
                "count": count,
                "risk": (
                    name.removeprefix("structured_")
                    if name.startswith("structured_")
                    else risk_for_category.get(name, "medium")
                ),
            }
            for name, count in categories.most_common()
        ]
        signals.sort(key=lambda item: str(item["timestamp"] or ""), reverse=True)
        overview = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "source": self._source(
                conversations,
                partial=failures > 0,
                note=(
                    "Signals are heuristic indicators for review, not verified "
                    "policy violations. Raw commands and event payloads are omitted."
                ),
            ),
            "summary": {
                "high_risk_signals": sum(
                    row["count"] for row in category_rows if row["risk"] == "high"
                ),
                "medium_risk_signals": sum(
                    row["count"]
                    for row in category_rows
                    if row["risk"] == "medium"
                ),
                "conversations_analyzed": conversations_analyzed,
                "events_analyzed": events_analyzed,
                "tool_calls": tool_calls,
                "unavailable_conversations": failures,
            },
            "categories": category_rows,
            "tools": [
                {"name": name, "count": count}
                for name, count in tools.most_common(15)
            ],
            "signals": signals[:50],
        }
        with self._lock:
            self._security_cache = overview
            self._security_cached_at = time.monotonic()
        return {**overview, "cache": {"hit": False}}

    def platform(self, force: bool = False) -> dict[str, Any]:
        started = time.monotonic()
        ready_status = "unavailable"
        ready_detail = "Readiness endpoint did not respond."
        ready_latency_ms: int | None = None
        try:
            response = self.session.get(
                f"{self.config.openhands_base_url}/ready",
                timeout=self.config.request_timeout_seconds,
            )
            ready_latency_ms = round((time.monotonic() - started) * 1000)
            if response.ok:
                ready_status = "healthy"
                ready_detail = "Application readiness endpoint is responding."
            else:
                ready_status = "degraded"
                ready_detail = f"Readiness endpoint returned HTTP {response.status_code}."
        except requests.RequestException:
            ready_latency_ms = round((time.monotonic() - started) * 1000)

        conversations_started = time.monotonic()
        conversations = self.conversations(force=force)
        conversation_latency_ms = round(
            (time.monotonic() - conversations_started) * 1000
        )
        statuses = Counter(
            str(item.get("sandbox_status") or "UNKNOWN").upper()
            for item in conversations
        )
        now = datetime.now(timezone.utc)
        stale = []
        for conversation in conversations:
            if str(conversation.get("sandbox_status") or "").upper() != "RUNNING":
                continue
            updated = _timestamp(
                conversation.get("updated_at") or conversation.get("created_at")
            )
            if updated and (now - updated).total_seconds() > 3600:
                stale.append(self._public_conversation(conversation))

        automation_started = time.monotonic()
        automation_status = "healthy"
        automation_detail = "Automation definitions endpoint is responding."
        try:
            self._get("/api/automation/v1", {"limit": 1})
        except GovernanceAdapterError:
            automation_status = "degraded"
            automation_detail = "Automation definitions endpoint is unavailable."
        automation_latency_ms = round(
            (time.monotonic() - automation_started) * 1000
        )

        checks = [
            {
                "name": "Application readiness",
                "status": ready_status,
                "detail": ready_detail,
                "latency_ms": ready_latency_ms,
            },
            {
                "name": "Conversation inventory",
                "status": "healthy",
                "detail": f"{len(conversations)} conversations are queryable.",
                "latency_ms": conversation_latency_ms,
            },
            {
                "name": "Automation service",
                "status": automation_status,
                "detail": automation_detail,
                "latency_ms": automation_latency_ms,
            },
        ]
        overall = (
            "healthy"
            if all(check["status"] == "healthy" for check in checks)
            and not stale
            else "degraded"
        )
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "source": self._source(conversations),
            "overall": overall,
            "summary": {
                "checks_healthy": sum(
                    check["status"] == "healthy" for check in checks
                ),
                "checks_total": len(checks),
                "running_sandboxes": statuses["RUNNING"],
                "paused_sandboxes": statuses["PAUSED"],
                "ended_sandboxes": statuses["MISSING"],
                "stale_running": len(stale),
            },
            "checks": checks,
            "sandbox_statuses": [
                {"name": name, "count": count}
                for name, count in statuses.most_common()
            ],
            "stale_conversations": stale[:20],
        }
