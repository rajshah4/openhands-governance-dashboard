import { useEffect, useMemo, useRef, useState } from "react";
import { Sidebar, type DashboardView } from "./Navigation";
import type {
  OrganizationsOverview,
  PlatformOverview,
  ProjectsOverview,
  SecurityOverview,
  UsageOverview
} from "./governance-types";

type GovernanceData =
  | UsageOverview
  | ProjectsOverview
  | OrganizationsOverview
  | SecurityOverview
  | PlatformOverview;

const metadata: Record<Exclude<DashboardView, "automations">, {
  eyebrow: string;
  title: string;
  description: string;
}> = {
  overview: {
    eyebrow: "Governance",
    title: "Enterprise overview",
    description: "A shared operating picture for agent adoption, spend, reliability, and risk."
  },
  usage: {
    eyebrow: "Economics",
    title: "Usage & cost",
    description: "Understand where conversations, tokens, and model spend are accumulating."
  },
  projects: {
    eyebrow: "Portfolio",
    title: "Project economics",
    description: "Compare engineering activity and cost across connected repositories."
  },
  organizations: {
    eyebrow: "Adoption",
    title: "Organizations",
    description: "See workspace inventory and anonymized contributor adoption."
  },
  platform: {
    eyebrow: "Reliability",
    title: "Platform health",
    description: "Monitor application services, sandboxes, and stale running work."
  },
  security: {
    eyebrow: "Governance",
    title: "Security signals",
    description: "Review potentially risky agent actions without exposing raw commands."
  }
};

function money(value: number) {
  return new Intl.NumberFormat("en-US", {
    style: "currency",
    currency: "USD",
    minimumFractionDigits: value < 10 ? 2 : 0,
    maximumFractionDigits: value < 10 ? 2 : 0
  }).format(value);
}

function compact(value: number) {
  return new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 }).format(value);
}

function relative(value: string | null) {
  if (!value) return "Never";
  const minutes = Math.max(0, Math.floor((Date.now() - new Date(value).getTime()) / 60_000));
  if (minutes < 1) return "Just now";
  if (minutes < 60) return `${minutes}m ago`;
  if (minutes < 1440) return `${Math.floor(minutes / 60)}h ago`;
  return `${Math.floor(minutes / 1440)}d ago`;
}

function words(value: string) {
  return value.replaceAll("_", " ").replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function Metric({
  label,
  value,
  detail,
  tone
}: {
  label: string;
  value: string | number;
  detail: string;
  tone?: "danger" | "warning" | "success";
}) {
  return (
    <article className="metric">
      <div className="metric__label">{label}</div>
      <div className={`metric__value ${tone ? `text-${tone}` : ""}`}>{value}</div>
      <div className="metric__detail">{detail}</div>
    </article>
  );
}

function SourceNote({ data }: { data: GovernanceData }) {
  if (!data.source.partial && !data.source.note) return null;
  return (
    <div className={`banner ${data.source.partial ? "" : "banner--info"}`}>
      {data.source.partial ? "Some source data was unavailable. " : ""}
      {data.source.note}
    </div>
  );
}

function Bars({
  rows,
  value,
  label,
  format = compact
}: {
  rows: Array<Record<string, unknown>>;
  value: string;
  label: string;
  format?: (value: number) => string;
}) {
  const max = Math.max(1, ...rows.map((row) => Number(row[value]) || 0));
  return (
    <div className="bar-list">
      {rows.slice(0, 10).map((row, index) => (
        <div className="bar-row" key={`${String(row[label])}-${index}`}>
          <span title={String(row[label])}>{String(row[label])}</span>
          <div><i style={{ width: `${Math.max(2, ((Number(row[value]) || 0) / max) * 100)}%` }} /></div>
          <strong>{format(Number(row[value]) || 0)}</strong>
        </div>
      ))}
    </div>
  );
}

function UsageView({ data }: { data: UsageOverview }) {
  return (
    <>
      <section className="metrics">
        <Metric label="Observed spend" value={money(data.summary.total_cost_usd)} detail={`${data.summary.conversations} conversations`} />
        <Metric label="Tokens" value={compact(data.summary.total_tokens)} detail={`${Math.round((data.source.metrics_coverage || 0) * 100)}% metrics coverage`} />
        <Metric label="Contributors" value={data.summary.active_contributors} detail="Within the API-key organization scope" />
        <Metric label="Average cost" value={money(data.summary.average_cost_usd || 0)} detail={`${data.summary.active_sandboxes} sandboxes running`} />
      </section>
      <div className="dashboard-grid">
        <section className="panel panel--wide">
          <div className="section-title"><div><h2>30-day activity</h2><p>Conversation volume by creation date</p></div></div>
          <div className="trend-chart" aria-label="Conversation activity over 30 days">
            {data.daily.map((day) => {
              const max = Math.max(1, ...data.daily.map((item) => item.conversations));
              return <i key={day.date} style={{ height: `${Math.max(5, day.conversations / max * 100)}%` }} title={`${day.date}: ${day.conversations} conversations`} />;
            })}
          </div>
        </section>
        <section className="panel">
          <div className="section-title"><div><h2>Cost by model</h2><p>Observed conversation metrics</p></div></div>
          <Bars rows={data.models as unknown as Array<Record<string, unknown>>} value="cost_usd" label="name" format={money} />
        </section>
        <section className="panel">
          <div className="section-title"><div><h2>Cost by project</h2><p>Top connected repositories</p></div></div>
          <Bars rows={data.projects as unknown as Array<Record<string, unknown>>} value="cost_usd" label="name" format={money} />
        </section>
      </div>
      <section className="data-section">
        <div className="section-title"><div><h2>Recent conversations</h2><p>Newest activity with available cost metrics</p></div></div>
        <div className="table-wrap">
          <table><thead><tr><th>Conversation</th><th>Project</th><th>Model</th><th>Status</th><th>Tokens</th><th>Cost</th><th>Updated</th></tr></thead>
            <tbody>{data.recent_conversations.map((item) => (
              <tr key={item.id}><td><a href={`${data.source.base_url}/conversations/${item.id}`} target="_blank" rel="noreferrer"><strong>{item.title}</strong></a></td><td>{item.repository}</td><td>{item.model}</td><td><span className={`pill pill--${item.status}`}>{words(item.status)}</span></td><td>{compact(item.tokens)}</td><td>{money(item.cost_usd)}</td><td>{relative(item.updated_at)}</td></tr>
            ))}</tbody>
          </table>
        </div>
      </section>
    </>
  );
}

function ProjectsView({ data }: { data: ProjectsOverview }) {
  const maxCost = Math.max(1, ...data.projects.map((project) => project.cost_usd));
  return (
    <>
      <section className="metrics">
        <Metric label="Connected projects" value={data.summary.projects} detail={`${data.summary.active_projects} currently active`} />
        <Metric label="Project spend" value={money(data.summary.project_cost_usd)} detail={`${data.summary.assigned_conversations} assigned conversations`} />
        <Metric label="Unassigned work" value={data.summary.unassigned_conversations} detail="Conversations without a repository" tone={data.summary.unassigned_conversations ? "warning" : undefined} />
        <Metric label="Top project share" value={data.projects.length ? `${Math.round(data.projects[0].cost_usd / Math.max(data.summary.project_cost_usd, 0.01) * 100)}%` : "—"} detail="Share of observed project cost" />
      </section>
      <section className="data-section">
        <div className="section-title"><div><h2>Project portfolio</h2><p>Sorted by observed cost</p></div><span>{data.projects.length} rows</span></div>
        <div className="table-wrap">
          <table><thead><tr><th>Project</th><th>Cost</th><th>Cost share</th><th>Conversations</th><th>Tokens</th><th>Contributors</th><th>Primary model</th><th>Last active</th></tr></thead>
            <tbody>{data.projects.map((project) => (
              <tr key={project.name}>
                <td><strong>{project.name}</strong><small>{project.active} running · {project.failed} failed</small></td>
                <td>{money(project.cost_usd)}</td>
                <td><div className="inline-bar"><i style={{ width: `${project.cost_usd / maxCost * 100}%` }} /></div></td>
                <td>{project.conversations}</td><td>{compact(project.tokens)}</td><td>{project.contributors}</td><td>{project.primary_model}</td><td>{relative(project.last_activity_at)}</td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      </section>
    </>
  );
}

function OrganizationsView({ data }: { data: OrganizationsOverview }) {
  return (
    <>
      <section className="metrics">
        <Metric label="Workspaces" value={data.summary.organizations} detail="Visible to the configured key" />
        <Metric label="Contributors" value={data.summary.contributors} detail="Anonymized adoption count" />
        <Metric label="Conversations" value={data.summary.conversations} detail="Current organization scope" />
        <Metric label="Observed spend" value={money(data.summary.total_cost_usd)} detail="Across scoped conversations" />
      </section>
      <div className="organization-grid">
        {data.organizations.map((organization) => (
          <article className={`organization-card ${organization.current ? "organization-card--current" : ""}`} key={organization.name}>
            <span>{organization.is_personal ? "Personal workspace" : "Organization"}</span>
            <strong>{organization.name}</strong>
            <small>{organization.current ? "Current API-key scope" : "Available workspace"}</small>
          </article>
        ))}
      </div>
      <section className="data-section">
        <div className="section-title"><div><h2>Contributor adoption</h2><p>Identifiers are intentionally replaced with ranked labels</p></div></div>
        <div className="table-wrap">
          <table><thead><tr><th>Contributor</th><th>Conversations</th><th>Observed cost</th><th>Last active</th></tr></thead>
            <tbody>{data.contributors.map((contributor) => (
              <tr key={contributor.label}><td><strong>{contributor.label}</strong></td><td>{contributor.conversations}</td><td>{money(contributor.cost_usd)}</td><td>{relative(contributor.last_active_at)}</td></tr>
            ))}</tbody>
          </table>
        </div>
      </section>
    </>
  );
}

function SecurityView({ data }: { data: SecurityOverview }) {
  return (
    <>
      <section className="metrics">
        <Metric label="High-risk signals" value={data.summary.high_risk_signals} detail="Requires human review" tone={data.summary.high_risk_signals ? "danger" : "success"} />
        <Metric label="Medium-risk signals" value={data.summary.medium_risk_signals} detail="Potentially sensitive actions" tone={data.summary.medium_risk_signals ? "warning" : undefined} />
        <Metric label="Coverage" value={data.summary.conversations_analyzed} detail={`${data.summary.events_analyzed} recent events analyzed`} />
        <Metric label="Tool calls" value={data.summary.tool_calls} detail={`${data.summary.unavailable_conversations} conversations unavailable`} />
      </section>
      <div className="dashboard-grid">
        <section className="panel">
          <div className="section-title"><div><h2>Signal categories</h2><p>Heuristic categories, not violations</p></div></div>
          <Bars rows={data.categories as unknown as Array<Record<string, unknown>>} value="count" label="name" />
        </section>
        <section className="panel">
          <div className="section-title"><div><h2>Tool activity</h2><p>Most frequently observed tools</p></div></div>
          <Bars rows={data.tools as unknown as Array<Record<string, unknown>>} value="count" label="name" />
        </section>
      </div>
      <section className="data-section">
        <div className="section-title"><div><h2>Review queue</h2><p>Raw commands and event payloads are never returned</p></div><span>{data.signals.length} signals</span></div>
        <div className="table-wrap">
          <table><thead><tr><th>Risk</th><th>Category</th><th>Conversation</th><th>Tool</th><th>Observed</th></tr></thead>
            <tbody>{data.signals.map((signal, index) => (
              <tr key={`${signal.conversation_id}-${signal.timestamp}-${index}`}>
                <td><span className={`pill pill--${signal.risk}`}>{words(signal.risk)}</span></td><td>{words(signal.category)}</td>
                <td><a href={`${data.source.base_url}/conversations/${signal.conversation_id}`} target="_blank" rel="noreferrer"><strong>{signal.conversation_title}</strong></a></td>
                <td>{signal.tool}</td><td>{relative(signal.timestamp)}</td>
              </tr>
            ))}</tbody>
          </table>
          {!data.signals.length && <div className="empty"><strong>No signals found in the sampled window</strong><span>This does not certify that the conversations are risk-free.</span></div>}
        </div>
      </section>
    </>
  );
}

function PlatformView({ data }: { data: PlatformOverview }) {
  return (
    <>
      <section className="platform-hero">
        <span className={`health-orb health-orb--${data.overall}`} />
        <div><small>Overall status</small><strong>{words(data.overall)}</strong><p>{data.summary.checks_healthy} of {data.summary.checks_total} service checks healthy</p></div>
      </section>
      <section className="metrics">
        <Metric label="Running sandboxes" value={data.summary.running_sandboxes} detail={`${data.summary.stale_running} stale for more than 1 hour`} tone={data.summary.stale_running ? "warning" : "success"} />
        <Metric label="Paused sandboxes" value={data.summary.paused_sandboxes} detail="Available to resume" />
        <Metric label="Ended sandboxes" value={data.summary.ended_sandboxes} detail="Runtime no longer present" />
        <Metric label="Service checks" value={`${data.summary.checks_healthy}/${data.summary.checks_total}`} detail={`OpenHands ${data.source.openhands_version}`} />
      </section>
      <section className="data-section">
        <div className="section-title"><div><h2>Service checks</h2><p>Read-only probes from the dashboard workload</p></div></div>
        <div className="check-grid">{data.checks.map((check) => (
          <article className="check-card" key={check.name}>
            <span className={`health-dot health-dot--${check.status}`} />
            <div><strong>{check.name}</strong><p>{check.detail}</p></div>
            <small>{check.latency_ms === null ? "—" : `${check.latency_ms} ms`}</small>
          </article>
        ))}</div>
      </section>
      <section className="data-section">
        <div className="section-title"><div><h2>Stale running work</h2><p>Running sandboxes without an update for more than one hour</p></div></div>
        <div className="table-wrap">
          <table><thead><tr><th>Conversation</th><th>Project</th><th>Model</th><th>Updated</th></tr></thead>
            <tbody>{data.stale_conversations.map((item) => (
              <tr key={item.id}><td><a href={`${data.source.base_url}/conversations/${item.id}`} target="_blank" rel="noreferrer"><strong>{item.title}</strong></a></td><td>{item.repository}</td><td>{item.model}</td><td>{relative(item.updated_at)}</td></tr>
            ))}</tbody>
          </table>
          {!data.stale_conversations.length && <div className="empty compact"><strong>No stale running conversations</strong></div>}
        </div>
      </section>
    </>
  );
}

function OverviewView() {
  const cards = [
    ["automations", "Automation health", "Failures, reliability, schedules, and run investigations"],
    ["usage", "Usage & cost", "Conversation volume, model spend, token usage, and trends"],
    ["projects", "Project economics", "Repository-level activity, cost, and contributors"],
    ["organizations", "Organizations", "Workspace inventory and anonymized adoption"],
    ["security", "Security signals", "Risky-action categories with redacted evidence"],
    ["platform", "Platform health", "Service readiness, sandboxes, and stale work"]
  ];
  return (
    <div className="catalog-grid">
      {cards.map(([view, title, description]) => (
        <a href={`#${view}`} className="catalog-card" key={view}>
          <span>Available</span><strong>{title}</strong><p>{description}</p><em>Open dashboard →</em>
        </a>
      ))}
    </div>
  );
}

export function GovernanceDashboard({ view }: { view: Exclude<DashboardView, "automations"> }) {
  const [data, setData] = useState<GovernanceData | null>(null);
  const [loadedView, setLoadedView] = useState<DashboardView | null>(null);
  const [loading, setLoading] = useState(view !== "overview");
  const [error, setError] = useState<string | null>(null);
  const requestGeneration = useRef(0);
  const info = metadata[view];

  async function load(force = false) {
    if (view === "overview") return;
    const generation = ++requestGeneration.current;
    setLoading(true);
    setError(null);
    try {
      const response = await fetch(`/api/dashboard/v1/${view}${force ? "?refresh=true" : ""}`);
      const payload = await response.json();
      if (!response.ok) throw new Error(payload.message || "Dashboard data is unavailable.");
      if (requestGeneration.current === generation) {
        setData(payload);
        setLoadedView(view);
      }
    } catch (caught) {
      if (requestGeneration.current === generation) {
        setError(caught instanceof Error ? caught.message : "Dashboard data is unavailable.");
      }
    } finally {
      if (requestGeneration.current === generation) setLoading(false);
    }
  }

  useEffect(() => {
    requestGeneration.current += 1;
    setData(null);
    setLoading(view !== "overview");
    void load();
  }, [view]);

  const content = useMemo(() => {
    if (!data || loadedView !== view) return null;
    if (view === "usage") return <UsageView data={data as UsageOverview} />;
    if (view === "projects") return <ProjectsView data={data as ProjectsOverview} />;
    if (view === "organizations") return <OrganizationsView data={data as OrganizationsOverview} />;
    if (view === "security") return <SecurityView data={data as SecurityOverview} />;
    if (view === "platform") return <PlatformView data={data as PlatformOverview} />;
    return null;
  }, [data, loadedView, view]);

  const currentData = loadedView === view ? data : null;

  return (
    <div className="app-shell">
      <Sidebar active={view} />
      <main>
        <header className="page-header">
          <div><p className="eyebrow">{info.eyebrow}</p><h1>{info.title}</h1><p>{info.description}</p></div>
          <div className="page-header__meta">
            <span>{currentData ? `Updated ${relative(currentData.generated_at)}` : view === "overview" ? "Dashboard pack" : "Connecting…"}</span>
            {view !== "overview" && <button className="button button--secondary" onClick={() => void load(true)} disabled={loading}>{loading ? "Refreshing…" : "Refresh"}</button>}
          </div>
        </header>
        {view === "overview" ? <OverviewView /> : null}
        {currentData ? <SourceNote data={currentData} /> : null}
        {error ? <section className="configuration-state"><span className="configuration-state__icon">↻</span><h2>Dashboard data unavailable</h2><p>{error}</p><code>OPENHANDS_BASE_URL · OPENHANDS_API_KEY · OPENHANDS_VERSION</code></section> : null}
        {loading && !currentData ? <section className="skeleton-grid" aria-label={`Loading ${info.title}`}>{Array.from({ length: 8 }).map((_, index) => <span key={index} />)}</section> : null}
        {!error ? content : null}
      </main>
    </div>
  );
}
