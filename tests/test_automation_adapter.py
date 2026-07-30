from datetime import datetime, timedelta, timezone

from dashboard_pack.automation_adapter import (
    AutomationAdapter,
    _duration_seconds,
    _error_category,
)
from dashboard_pack.config import DashboardConfig


def config() -> DashboardConfig:
    return DashboardConfig(
        openhands_base_url="https://openhands.example",
        api_key="not-a-real-key",
        openhands_version="0.24.0",
        request_timeout_seconds=1,
        cache_ttl_seconds=60,
        cors_origins=(),
    )


def test_error_details_are_reduced_to_categories():
    assert _error_category("401 unauthorized: secret value omitted") == "authentication"
    assert _error_category("request deadline exceeded") == "timeout"
    assert _error_category("unexpected internal detail") == "unknown"
    assert _error_category(None) is None


def test_duration_is_derived_from_timestamps():
    started = datetime.now(timezone.utc)
    ended = started + timedelta(seconds=42)
    assert _duration_seconds(
        {"started_at": started.isoformat(), "completed_at": ended.isoformat()}
    ) == 42


def test_health_prioritizes_pause_running_and_consecutive_failures():
    adapter = AutomationAdapter(config())
    assert adapter._health(False, [], None) == "paused"
    assert adapter._health(True, [], None) == "never_run"
    assert adapter._health(True, [{"status": "RUNNING"}], None) == "running"
    assert adapter._health(
        True,
        [{"status": "FAILED"}, {"status": "FAILED"}, {"status": "COMPLETED"}],
        1 / 3,
    ) == "failing"
    assert adapter._health(
        True,
        [{"status": "FAILED"}, {"status": "COMPLETED"}],
        0.5,
    ) == "degraded"
    assert adapter._health(True, [{"status": "COMPLETED"}], 1.0) == "healthy"


def test_normalized_run_does_not_expose_raw_error_text():
    run = AutomationAdapter._normalize_run(
        {
            "id": "run-1",
            "status": "ERROR",
            "created_at": "2026-07-29T10:00:00Z",
            "updated_at": "2026-07-29T10:00:05Z",
            "error_detail": "token abc-super-secret was rejected",
        }
    )
    assert run["status"] == "FAILED"
    assert run["error_category"] == "authentication"
    assert "error_detail" not in run


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self.payload


class FakeSession:
    def get(self, url, **_kwargs):
        if url.endswith("/api/automation/v1"):
            return FakeResponse(
                {
                    "items": [
                        {
                            "id": "automation-1",
                            "name": "Release monitor",
                            "enabled": True,
                            "trigger": {"type": "cron", "schedule": "0 * * * *"},
                        }
                    ]
                }
            )
        return FakeResponse(
            {
                "items": [
                    {
                        "id": "run-1",
                        "status": "FAILED",
                        "created_at": "2026-07-29T10:00:00Z",
                        "updated_at": "2026-07-29T10:05:00Z",
                        "error_detail": "request timed out after secret=hidden",
                    }
                ]
            }
        )


def test_overview_contract_is_normalized_and_redacted():
    overview = AutomationAdapter(config(), session=FakeSession()).overview()
    assert overview["summary"]["automations_total"] == 1
    assert overview["summary"]["failed_runs"] == 1
    assert overview["automations"][0]["health"] == "degraded"
    run = overview["automations"][0]["runs"][0]
    assert run["error_category"] == "timeout"
    assert "error_detail" not in run
    assert "api_key" not in str(overview).lower()


class PartiallyFailingSession(FakeSession):
    def get(self, url, **kwargs):
        if url.endswith("/api/automation/v1"):
            response = super().get(url, **kwargs)
            response.payload["items"].append(
                {
                    "id": "automation-2",
                    "name": "Unavailable history",
                    "enabled": True,
                    "trigger": {"type": "cron", "schedule": "0 0 * * *"},
                }
            )
            return response
        if "automation-2/runs" in url:
            import requests

            response = requests.Response()
            response.status_code = 503
            raise requests.HTTPError(response=response)
        return super().get(url, **kwargs)


def test_one_failed_run_history_marks_overview_partial():
    overview = AutomationAdapter(
        config(), session=PartiallyFailingSession()
    ).overview()
    assert overview["source"]["partial"] is True
    assert overview["source"]["unavailable_run_histories"] == 1
    unavailable = next(
        row for row in overview["automations"] if row["id"] == "automation-2"
    )
    assert unavailable["run_history_available"] is False
    assert unavailable["health"] == "degraded"
