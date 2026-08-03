# OpenHands Enterprise Dashboard Pack

An installable, OpenHands-native operations and governance dashboard for OpenHands Enterprise.

> **Compatibility preview:** the dashboard pack is live-validated against
> OpenHands Enterprise `0.36.1` on Replicated Embedded Cluster, with `0.24.0`
> retained as the previously validated baseline. The original prototype routes
> remain available while consumers migrate to the normalized, redacted
> `/api/dashboard/v1/*` contracts.

## Dashboard pack

The OpenHands-native navigation includes:

- **Automation health** — failures, reliability, schedules, and run investigation
- **Usage & cost** — conversation volume, model spend, tokens, and 30-day trends
- **Project economics** — repository-level cost, activity, models, and contributors
- **Organizations** — workspace inventory and anonymized adoption
- **Security signals** — a redacted risky-action review queue
- **Platform health** — application readiness, service checks, sandboxes, and stale work

Automation health answers a narrow operational question: **which automations
need attention right now?**

- Fleet health: healthy, degraded, failing, running, paused, and never run
- Exception-first morning review
- Completion rate and observed run totals
- Median and p95 duration
- Trigger, schedule, source, model, and last-success context
- Compact recent-activity history
- Run investigation drawer with redacted failure categories
- Direct links to related OpenHands conversations
- Short-lived server-side cache to protect the Automation API
- No prompts, model responses, session keys, or raw error details in the dashboard contract

The customer-facing UI uses the OpenHands Enterprise visual language. Grafana
exports can be added later for customers that want the same normalized metrics
in an existing operations stack.

## Architecture

```text
OpenHands Automation + V1 App APIs
               │ read only
               ▼
automation_adapter.py + governance_adapter.py
               │ normalized, redacted JSON
               ▼
React + TypeScript OpenHands-native dashboard pack
```

The legacy Flask routes are retained during migration. New product routes use
the `/api/dashboard/v1/*` namespace.

## Local development

```bash
cp .env.example .env
# Edit OPENHANDS_BASE_URL and OPENHANDS_API_KEY.

uv venv .venv
uv pip install --python .venv/bin/python -r requirements.txt pytest

cd web
npm install
npm run build
cd ..

set -a
source .env
set +a
.venv/bin/python app.py
```

Open `http://127.0.0.1:12000`. A redacted UI-only preview is available at
`http://127.0.0.1:12000/?demo=1`.

### Verification

```bash
.venv/bin/python -m pytest -q
cd web && npm run build
```

## Optional deployment packaging

Docker and Helm are not required for development or for connecting the
dashboard to an OpenHands instance. They are included only to make the finished
dashboard portable across Replicated/Kubernetes installations. Use the local
development flow above while building and evaluating dashboards.

### Container

```bash
docker build -t openhands-dashboard-pack:dev .
docker run --rm -p 12000:12000 \
  -e OPENHANDS_BASE_URL="https://app.replicated.example.com" \
  -e OPENHANDS_VERSION="0.36.1" \
  -e OPENHANDS_API_KEY \
  openhands-dashboard-pack:dev
```

### Helm

Create the credential as a Kubernetes Secret; do not put it in `values.yaml`.

```bash
kubectl -n openhands-dashboards create secret generic openhands-dashboard-pack \
  --from-literal=api-key="$OPENHANDS_API_KEY"

helm upgrade --install openhands-dashboard-pack \
  charts/openhands-dashboard-pack \
  --namespace openhands-dashboards \
  --create-namespace \
  --set openhands.baseUrl="https://app.replicated.example.com" \
  --set openhands.version="0.36.1"
```

Replicated Embedded Cluster administrators can obtain cluster access through
the application shell, then install this chart as an adjacent workload.

## Configuration

| Variable | Required | Purpose |
|---|---:|---|
| `OPENHANDS_BASE_URL` | Yes | OpenHands Enterprise application URL |
| `OPENHANDS_API_KEY` | Yes | Credential used only by the server-side read adapter |
| `OPENHANDS_VERSION` | Recommended | Compatibility and support context |
| `DASHBOARD_CACHE_TTL_SECONDS` | No | Automation response cache; default 60 seconds |
| `DASHBOARD_REQUEST_TIMEOUT_SECONDS` | No | Upstream request timeout; default 20 seconds |
| `DASHBOARD_CORS_ORIGINS` | No | Explicit origins for a separately hosted UI; same-origin is default |

Use the least-privileged credential available. The current OpenHands API does
not expose a dashboard-specific read-only scope, so production deployments
should isolate the secret to this workload and restrict network access.

## Current limitations

- The adapter performs one bounded run-history request per automation.
- “Silent” schedule detection awaits a supported next-run or schedule-state field.
- The security dashboard reports heuristic **signals**, not verified violations.
- Security review samples eight recent conversations to keep the supported
  per-conversation event API within an interactive response time.
- Contributor labels are anonymized; the current API contract does not expose
  a dashboard-specific identity-safe member dimension.
- The Helm chart currently exposes a ClusterIP service; ingress and SSO integration are deployment-specific.

## Screenshots

### Overview Tab
![Overview Dashboard](screenshots/overview.png)

### Operations Tab
Operations observability is included in the dashboard and surfaces background-job activity, trigger sources, automation runs, and parent/subagent lineage where available.

### Security & Permissions Tab
![Security Dashboard](screenshots/security.png)

## Features

### 📊 Overview Tab
- **Total Conversations** - Track all agent conversations over time
- **Active/Paused Sandboxes** - Monitor resource usage and costs
- **Model Distribution** - See which LLMs are being used
- **Repository Activity** - Track which codebases agents interact with
- **Activity Trends** - 30-day usage patterns and hourly distribution
- **Conversation Audit Log** - Searchable, filterable list of all conversations

### 🧭 Operations Tab
- **Background Job Monitoring** - Track automation, resolver, and Slack-triggered conversations
- **Running and Recent Jobs** - See active work plus a 24-hour morning review queue
- **Automation Run Breakdown** - Count distinct automation runs and top automation names
- **Trigger Visibility** - Break down background work by trigger source
- **Lineage Tracking** - Surface parent/child conversation links and observed subagents
- **Operational Telemetry** - Review repository, status, cost, and token usage per job

### 🔒 Security & Permissions Tab
- **Risk Distribution** - Visualize HIGH/MEDIUM/LOW risk actions
- **Tool Permission Usage** - Track which tools agents are using
- **Sensitive Actions Log** - Detect and flag potentially risky operations
- **Permission Categories** - Breakdown by file_system, terminal, browser, external_api
- **Real-time Alerts** - Anomaly detection and warnings

## Governance Capabilities

### Security Risk Levels
Where an event contains a structured risk label, the dashboard counts it.
Command metadata is also classified into heuristic review levels:
- **HIGH** - Requires review (data exfiltration, privilege escalation)
- **MEDIUM** - Monitored (file modifications, terminal commands, external APIs)
- **LOW** - Standard operations (read-only actions, browser navigation)

### Sensitive Pattern Detection
Automatically detects operations matching governance patterns:
- `credential_access` - Access to secrets, tokens, keys, .env files
- `system_modification` - rm -rf, chmod, sudo, package installations
- `network_access` - curl, wget, ssh, external URLs
- `data_exfiltration` - base64, uploads, POST requests with data
- `destructive_operations` - DROP TABLE, DELETE, format, shred

### Permission Categories
Tools are categorized for governance tracking:
- **terminal** - Shell/bash commands
- **file_system** - File read/write/edit operations
- **browser** - Web navigation and interaction
- **external_api** - Slack, Notion, GitHub, GitLab integrations
- **code_execution** - Running Python, Node.js code

## Quick Start

### Prerequisites
- Python 3.8+
- OpenHands API Key (set as `OH_API_KEY` environment variable)

### Installation

```bash
# Clone the repository
git clone https://github.com/rajshah4/openhands-governance-dashboard.git
cd openhands-governance-dashboard

# Install dependencies
pip install flask flask-cors requests

# Set your API key
export OH_API_KEY="your-openhands-api-key"

# Run the dashboard
python app.py
```

### Access the Dashboard
Open http://localhost:12000 in your browser.

## API Endpoints

### Dashboard pack APIs
| Endpoint | Description |
|----------|-------------|
| `GET /api/dashboard/v1/automations` | Automation fleet health and redacted run history |
| `GET /api/dashboard/v1/usage` | Conversation, token, model, and cost aggregates |
| `GET /api/dashboard/v1/projects` | Repository-level activity and project economics |
| `GET /api/dashboard/v1/organizations` | Whitelisted workspace inventory and anonymized adoption |
| `GET /api/dashboard/v1/security` | Redacted risky-action signals from a bounded recent sample |
| `GET /api/dashboard/v1/platform` | Application, API, and sandbox health |
| `GET /api/dashboard/v1/health` | Secret-free adapter readiness and compatibility |

### Legacy prototype APIs
| Endpoint | Description |
|----------|-------------|
| `GET /api/stats` | Aggregated governance statistics |
| `GET /api/conversations` | Paginated conversation list |
| `GET /api/conversation/{id}` | Single conversation details |
| `GET /api/filters` | Available filter options |
| `GET /api/refresh` | Force refresh conversation data |

### Operations APIs
| Endpoint | Description |
|----------|-------------|
| `GET /api/operations/overview` | Morning-review summary of background jobs, triggers, automation runs, and lineage |

### Security APIs
| Endpoint | Description |
|----------|-------------|
| `GET /api/security/overview` | Security analysis across active conversations |
| `GET /api/security/conversation/{id}` | Detailed security analysis for one conversation |
| `GET /api/security/alerts` | Current alerts and anomalies |
| `GET /api/governance/permissions` | Tool/permission usage summary |

## Legacy prototype architecture

```
governance-dashboard/
├── app.py              # Flask backend API
├── static/
│   └── index.html      # Single-page dashboard frontend
├── conversations_cache.json  # Persisted API cache for cold starts
└── README.md
```

## OpenHands API Integration

This dashboard uses the OpenHands V1 API:
- **App Server** (`https://app.all-hands.dev/api/v1/`) - Conversation management
- **Agent Server** (per-sandbox) - Event analysis and security scanning

## Use Cases

### For Governance Teams
- Audit AI agent activity across the organization
- Track which models and repositories are being accessed
- Monitor for sensitive operations and policy violations
- Generate compliance reports

### For Security Teams
- Detect potential data exfiltration attempts
- Monitor credential access patterns
- Track external API integrations
- Set up alerts for high-risk actions

### For Platform Teams
- Monitor sandbox resource usage
- Optimize costs by tracking active vs paused sandboxes
- Analyze usage patterns for capacity planning
- Review scheduled and background agent activity every morning
- Inspect automation lineage and subagent fan-out

## Contributing

Contributions welcome! Please open an issue or PR.

## License

MIT License - see LICENSE file for details.
