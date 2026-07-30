export type Health =
  | "healthy"
  | "degraded"
  | "failing"
  | "running"
  | "paused"
  | "never_run";

export interface Run {
  id: string;
  status: string;
  started_at: string | null;
  completed_at: string | null;
  duration_seconds: number | null;
  conversation_id: string | null;
  error_category: string | null;
}

export interface Automation {
  id: string;
  name: string;
  enabled: boolean;
  health: Health;
  trigger: {
    type: string;
    schedule?: string | null;
    timezone?: string | null;
    source?: string | null;
    event?: string | string[] | null;
  };
  model?: string | null;
  timeout_seconds?: number | null;
  last_run: Run | null;
  run_history_available: boolean;
  last_success_at: string | null;
  run_count: number;
  success_rate: number | null;
  median_duration_seconds: number | null;
  p95_duration_seconds: number | null;
  recent_error_category: string | null;
  activity: Array<{ status: string; started_at: string | null }>;
  runs: Run[];
}

export interface Overview {
  generated_at: string;
  cache?: { hit: boolean };
  source: {
    kind: string;
    base_url: string;
    openhands_version: string;
    partial: boolean;
    unavailable_run_histories: number;
  };
  summary: {
    automations_total: number;
    automations_enabled: number;
    healthy: number;
    degraded: number;
    failing: number;
    running: number;
    paused: number;
    never_run: number;
    runs_observed: number;
    completed_runs: number;
    failed_runs: number;
    cancelled_runs: number;
    success_rate: number | null;
    median_duration_seconds: number | null;
    p95_duration_seconds: number | null;
  };
  automations: Automation[];
}
