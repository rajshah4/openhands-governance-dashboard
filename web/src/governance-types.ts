export interface GovernanceSource {
  kind: string;
  base_url: string;
  openhands_version: string;
  partial: boolean;
  conversation_count: number;
  metrics_coverage: number | null;
  note?: string;
}

export interface PublicConversation {
  id: string;
  title: string;
  repository: string;
  model: string;
  trigger: string;
  status: string;
  cost_usd: number;
  tokens: number;
  created_at: string | null;
  updated_at: string | null;
}

export interface ProjectRow {
  name: string;
  conversations: number;
  cost_usd: number;
  tokens: number;
  active: number;
  failed: number;
  contributors: number;
  primary_model: string;
  last_activity_at: string | null;
}

export interface UsageOverview {
  generated_at: string;
  source: GovernanceSource;
  summary: {
    conversations: number;
    total_cost_usd: number;
    total_tokens: number;
    active_contributors: number;
    active_sandboxes: number;
    average_cost_usd: number | null;
  };
  daily: Array<{ date: string; conversations: number; cost_usd: number; tokens: number }>;
  models: Array<{ name: string; conversations: number; cost_usd: number; tokens: number }>;
  projects: ProjectRow[];
  recent_conversations: PublicConversation[];
}

export interface ProjectsOverview {
  generated_at: string;
  source: GovernanceSource;
  summary: {
    projects: number;
    assigned_conversations: number;
    project_cost_usd: number;
    active_projects: number;
    unassigned_conversations: number;
  };
  projects: ProjectRow[];
}

export interface OrganizationsOverview {
  generated_at: string;
  source: GovernanceSource;
  summary: {
    organizations: number;
    contributors: number;
    conversations: number;
    total_cost_usd: number;
  };
  organizations: Array<{ name: string; is_personal: boolean; current: boolean }>;
  contributors: Array<{
    label: string;
    conversations: number;
    cost_usd: number;
    last_active_at: string | null;
  }>;
}

export interface SecurityOverview {
  generated_at: string;
  source: GovernanceSource;
  summary: {
    high_risk_signals: number;
    medium_risk_signals: number;
    conversations_analyzed: number;
    events_analyzed: number;
    tool_calls: number;
    unavailable_conversations: number;
  };
  categories: Array<{ name: string; count: number; risk: string }>;
  tools: Array<{ name: string; count: number }>;
  signals: Array<{
    conversation_id: string;
    conversation_title: string;
    category: string;
    risk: string;
    timestamp: string | null;
    tool: string;
  }>;
}

export interface PlatformOverview {
  generated_at: string;
  source: GovernanceSource;
  overall: string;
  summary: {
    checks_healthy: number;
    checks_total: number;
    running_sandboxes: number;
    paused_sandboxes: number;
    ended_sandboxes: number;
    stale_running: number;
  };
  checks: Array<{
    name: string;
    status: string;
    detail: string;
    latency_ms: number | null;
  }>;
  sandbox_statuses: Array<{ name: string; count: number }>;
  stale_conversations: PublicConversation[];
}
