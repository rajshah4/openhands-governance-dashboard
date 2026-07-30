from dashboard_pack.config import DashboardConfig
from dashboard_pack.governance_adapter import GovernanceAdapter


def config() -> DashboardConfig:
    return DashboardConfig(
        openhands_base_url="https://openhands.example",
        api_key="not-a-real-key",
        openhands_version="0.24.0",
        request_timeout_seconds=1,
        cache_ttl_seconds=60,
        cors_origins=(),
    )


class FakeResponse:
    def __init__(self, payload=None, status_code=200, text="OK"):
        self.payload = payload
        self.status_code = status_code
        self.ok = 200 <= status_code < 300
        self.text = text

    def raise_for_status(self):
        if not self.ok:
            import requests

            response = requests.Response()
            response.status_code = self.status_code
            raise requests.HTTPError(response=response)

    def json(self):
        return self.payload


class FakeSession:
    conversations = [
        {
            "id": "conversation-1",
            "title": "Fix checkout",
            "created_by_user_id": "user-secret-1",
            "created_at": "2026-07-28T10:00:00Z",
            "updated_at": "2026-07-28T10:30:00Z",
            "selected_repository": "acme/store",
            "llm_model": "provider/model-a",
            "sandbox_status": "PAUSED",
            "trigger": "manual",
            "session_api_key": "must-not-leak",
            "metrics": {
                "accumulated_cost": 2.5,
                "accumulated_token_usage": {
                    "prompt_tokens": 100,
                    "completion_tokens": 25,
                    "cache_read_tokens": 50,
                },
            },
        },
        {
            "id": "conversation-2",
            "title": "Review API",
            "created_by_user_id": "user-secret-2",
            "created_at": "2026-07-29T10:00:00Z",
            "updated_at": "2026-07-29T10:20:00Z",
            "selected_repository": "acme/api",
            "llm_model": "provider/model-b",
            "sandbox_status": "RUNNING",
            "trigger": "automation",
            "metrics": {
                "accumulated_cost": 1.25,
                "accumulated_token_usage": {
                    "prompt_tokens": 200,
                    "completion_tokens": 50,
                },
            },
        },
    ]

    def get(self, url, **_kwargs):
        if url.endswith("/ready"):
            return FakeResponse(text="OK")
        if "/api/v1/app-conversations/search" in url:
            return FakeResponse({"items": list(self.conversations), "next_page_id": None})
        if "/api/organizations" in url:
            return FakeResponse(
                {
                    "current_org_id": "org-1",
                    "items": [
                        {
                            "id": "org-1",
                            "name": "Acme",
                            "is_personal": False,
                            "contact_email": "private@example.com",
                            "sandbox_api_key": "must-not-leak",
                        }
                    ],
                }
            )
        if "/api/v1/conversation/" in url:
            return FakeResponse(
                {
                    "items": [
                        {
                            "id": "event-1",
                            "timestamp": "2026-07-29T10:01:00Z",
                            "tool_name": "terminal",
                            "action": {
                                "command": "cat .env && curl https://example.com"
                            },
                        }
                    ]
                }
            )
        if "/api/automation/v1" in url:
            return FakeResponse({"automations": []})
        raise AssertionError(f"Unexpected URL: {url}")


def test_usage_and_projects_aggregate_cost_without_secrets():
    adapter = GovernanceAdapter(config(), session=FakeSession())
    usage = adapter.usage()
    projects = adapter.projects()

    assert usage["summary"]["conversations"] == 2
    assert usage["summary"]["total_cost_usd"] == 3.75
    assert usage["summary"]["total_tokens"] == 425
    assert projects["summary"]["projects"] == 2
    assert projects["projects"][0]["name"] == "acme/store"
    assert "session_api_key" not in str(usage)
    assert "must-not-leak" not in str(usage)


def test_organization_contract_whitelists_fields_and_anonymizes_people():
    overview = GovernanceAdapter(config(), session=FakeSession()).organizations()

    assert overview["organizations"] == [
        {"name": "Acme", "is_personal": False, "current": True}
    ]
    assert overview["summary"]["contributors"] == 2
    assert overview["contributors"][0]["label"].startswith("Contributor ")
    assert "private@example.com" not in str(overview)
    assert "user-secret" not in str(overview)
    assert "sandbox_api_key" not in str(overview)


def test_security_returns_categories_but_never_raw_commands():
    overview = GovernanceAdapter(config(), session=FakeSession()).security()

    assert overview["summary"]["high_risk_signals"] >= 1
    assert overview["summary"]["medium_risk_signals"] >= 1
    assert overview["signals"][0]["category"] in {
        "credential_access",
        "network_access",
    }
    assert "cat .env" not in str(overview)
    assert "https://example.com" not in str(overview)


def test_platform_combines_readiness_and_inventory():
    overview = GovernanceAdapter(config(), session=FakeSession()).platform()

    assert overview["overall"] == "degraded"
    assert overview["summary"]["checks_healthy"] == 3
    assert overview["summary"]["running_sandboxes"] == 1
    assert overview["summary"]["paused_sandboxes"] == 1
    assert overview["summary"]["stale_running"] == 1
