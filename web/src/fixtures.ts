import type { Overview } from "./types";

const now = new Date();
const minutesAgo = (minutes: number) =>
  new Date(now.getTime() - minutes * 60_000).toISOString();

export const demoOverview: Overview = {
  generated_at: now.toISOString(),
  source: {
    kind: "demo-fixture",
    base_url: "https://app.replicated.example.com",
    openhands_version: "0.24.0",
    partial: false,
    unavailable_run_histories: 0
  },
  summary: {
    automations_total: 8,
    automations_enabled: 6,
    healthy: 2,
    degraded: 1,
    failing: 1,
    running: 1,
    paused: 2,
    never_run: 1,
    runs_observed: 71,
    completed_runs: 18,
    failed_runs: 47,
    cancelled_runs: 6,
    success_rate: 18 / 71,
    median_duration_seconds: 299,
    p95_duration_seconds: 699
  },
  automations: [
    {
      id: "auto-release",
      name: "OpenHands Release Monitor",
      enabled: true,
      health: "failing",
      trigger: { type: "cron", schedule: "0 */2 * * *", timezone: "UTC" },
      model: "claude-sonnet-4-5",
      last_run: {
        id: "run-104",
        status: "FAILED",
        started_at: minutesAgo(22),
        completed_at: minutesAgo(12),
        duration_seconds: 604,
        conversation_id: "conv-release-104",
        error_category: "integration"
      },
      run_history_available: true,
      last_success_at: minutesAgo(600),
      run_count: 14,
      success_rate: 0.43,
      median_duration_seconds: 322,
      p95_duration_seconds: 710,
      recent_error_category: "integration",
      activity: ["FAILED", "FAILED", "COMPLETED", "FAILED", "COMPLETED", "FAILED"].map(
        (status, index) => ({ status, started_at: minutesAgo(index * 120 + 22) })
      ),
      runs: [
        {
          id: "run-104",
          status: "FAILED",
          started_at: minutesAgo(22),
          completed_at: minutesAgo(12),
          duration_seconds: 604,
          conversation_id: "conv-release-104",
          error_category: "integration"
        },
        {
          id: "run-103",
          status: "FAILED",
          started_at: minutesAgo(142),
          completed_at: minutesAgo(130),
          duration_seconds: 694,
          conversation_id: "conv-release-103",
          error_category: "timeout"
        }
      ]
    },
    {
      id: "auto-pr",
      name: "Pull Request Reviewer",
      enabled: true,
      health: "degraded",
      trigger: { type: "event", source: "github", event: "pull_request.opened" },
      model: "claude-sonnet-4-5",
      last_run: {
        id: "run-88",
        status: "FAILED",
        started_at: minutesAgo(47),
        completed_at: minutesAgo(40),
        duration_seconds: 412,
        conversation_id: "conv-pr-88",
        error_category: "agent"
      },
      run_history_available: true,
      last_success_at: minutesAgo(180),
      run_count: 22,
      success_rate: 0.77,
      median_duration_seconds: 284,
      p95_duration_seconds: 540,
      recent_error_category: "agent",
      activity: ["FAILED", "COMPLETED", "COMPLETED", "COMPLETED", "FAILED"].map(
        (status, index) => ({ status, started_at: minutesAgo(index * 60 + 47) })
      ),
      runs: []
    },
    {
      id: "auto-triage",
      name: "Issue Triage",
      enabled: true,
      health: "running",
      trigger: { type: "event", source: "github", event: "issues.opened" },
      model: "claude-haiku-4-5",
      last_run: {
        id: "run-65",
        status: "RUNNING",
        started_at: minutesAgo(4),
        completed_at: null,
        duration_seconds: null,
        conversation_id: "conv-triage-65",
        error_category: null
      },
      run_history_available: true,
      last_success_at: minutesAgo(90),
      run_count: 18,
      success_rate: 0.94,
      median_duration_seconds: 176,
      p95_duration_seconds: 310,
      recent_error_category: null,
      activity: ["RUNNING", "COMPLETED", "COMPLETED", "COMPLETED"].map(
        (status, index) => ({ status, started_at: minutesAgo(index * 45 + 4) })
      ),
      runs: []
    },
    ...["Daily Engineering Digest", "Dependency Update Review"].map((name, index) => ({
      id: `healthy-${index}`,
      name,
      enabled: true,
      health: "healthy" as const,
      trigger: { type: "cron", schedule: index ? "0 8 * * 1" : "0 9 * * 1-5", timezone: "UTC" },
      model: "claude-sonnet-4-5",
      last_run: {
        id: `healthy-run-${index}`,
        status: "COMPLETED",
        started_at: minutesAgo(70 + index * 20),
        completed_at: minutesAgo(65 + index * 20),
        duration_seconds: 295 + index * 30,
        conversation_id: `healthy-conv-${index}`,
        error_category: null
      },
      run_history_available: true,
      last_success_at: minutesAgo(65 + index * 20),
      run_count: 8 + index,
      success_rate: 1,
      median_duration_seconds: 295 + index * 30,
      p95_duration_seconds: 400 + index * 20,
      recent_error_category: null,
      activity: ["COMPLETED", "COMPLETED", "COMPLETED"].map((status, activityIndex) => ({
        status,
        started_at: minutesAgo(activityIndex * 1440 + 70)
      })),
      runs: []
    })),
    {
      id: "never",
      name: "Linear Escalation Assistant",
      enabled: true,
      health: "never_run",
      trigger: { type: "event", source: "linear", event: "Issue" },
      last_run: null,
      run_history_available: true,
      last_success_at: null,
      run_count: 0,
      success_rate: null,
      median_duration_seconds: null,
      p95_duration_seconds: null,
      recent_error_category: null,
      activity: [],
      runs: []
    },
    ...["Legacy Weekly Report", "Old Slack Notifier"].map((name, index) => ({
      id: `paused-${index}`,
      name,
      enabled: false,
      health: "paused" as const,
      trigger: { type: "cron", schedule: "0 9 * * 1", timezone: "UTC" },
      last_run: null,
      run_history_available: true,
      last_success_at: null,
      run_count: 0,
      success_rate: null,
      median_duration_seconds: null,
      p95_duration_seconds: null,
      recent_error_category: null,
      activity: [],
      runs: []
    }))
  ]
};
