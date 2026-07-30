import { useEffect, useMemo, useState } from "react";
import { demoOverview } from "./fixtures";
import type { Automation, Health, Overview, Run } from "./types";

const healthLabels: Record<Health, string> = {
  healthy: "Healthy",
  degraded: "Degraded",
  failing: "Failing",
  running: "Running",
  paused: "Paused",
  never_run: "Never run"
};

function formatPercent(value: number | null) {
  return value === null ? "—" : `${Math.round(value * 100)}%`;
}

function formatDuration(value: number | null) {
  if (value === null) return "—";
  if (value < 60) return `${Math.round(value)}s`;
  return `${Math.floor(value / 60)}m ${Math.round(value % 60)}s`;
}

function formatRelative(value: string | null) {
  if (!value) return "Never";
  const delta = Date.now() - new Date(value).getTime();
  const minutes = Math.max(0, Math.floor(delta / 60_000));
  if (minutes < 1) return "Just now";
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

function triggerLabel(automation: Automation) {
  const trigger = automation.trigger;
  if (trigger.type === "cron") {
    return trigger.schedule ? `Schedule · ${trigger.schedule}` : "Scheduled";
  }
  if (trigger.type === "event") {
    return `${trigger.source || "Event"} · ${
      Array.isArray(trigger.event) ? trigger.event.join(", ") : trigger.event || "event"
    }`;
  }
  return trigger.type || "Unknown";
}

function StatusBadge({ health }: { health: Health }) {
  return (
    <span className={`status status--${health}`}>
      <span className="status__dot" />
      {healthLabels[health]}
    </span>
  );
}

function Activity({ automation }: { automation: Automation }) {
  if (!automation.activity.length) return <span className="muted">No activity</span>;
  return (
    <span className="activity" aria-label={`${automation.activity.length} recent runs`}>
      {automation.activity
        .slice()
        .reverse()
        .slice(-12)
        .map((run, index) => (
          <span
            key={`${run.started_at}-${index}`}
            className={`activity__run activity__run--${run.status.toLowerCase()}`}
            title={`${run.status} · ${formatRelative(run.started_at)}`}
          />
        ))}
    </span>
  );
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

function RunRow({ run, baseUrl }: { run: Run; baseUrl: string }) {
  return (
    <tr>
      <td>
        <span className={`run-state run-state--${run.status.toLowerCase()}`}>
          {run.status}
        </span>
      </td>
      <td>{formatRelative(run.started_at)}</td>
      <td>{formatDuration(run.duration_seconds)}</td>
      <td>{run.error_category || "—"}</td>
      <td>
        {run.conversation_id ? (
          <a
            href={`${baseUrl}/conversations/${run.conversation_id}`}
            target="_blank"
            rel="noreferrer"
          >
            Open conversation ↗
          </a>
        ) : (
          <span className="muted">Not linked</span>
        )}
      </td>
    </tr>
  );
}

function Drawer({
  automation,
  baseUrl,
  onClose
}: {
  automation: Automation;
  baseUrl: string;
  onClose: () => void;
}) {
  return (
    <div className="drawer-layer" role="presentation" onMouseDown={onClose}>
      <aside
        className="drawer"
        role="dialog"
        aria-modal="true"
        aria-label={`${automation.name} details`}
        onMouseDown={(event) => event.stopPropagation()}
      >
        <div className="drawer__header">
          <div>
            <StatusBadge health={automation.health} />
            <h2>{automation.name}</h2>
            <p>{triggerLabel(automation)}</p>
          </div>
          <button className="icon-button" onClick={onClose} aria-label="Close details">
            ×
          </button>
        </div>

        <div className="drawer__summary">
          <div><span>Reliability</span><strong>{formatPercent(automation.success_rate)}</strong></div>
          <div><span>Median duration</span><strong>{formatDuration(automation.median_duration_seconds)}</strong></div>
          <div><span>Last success</span><strong>{formatRelative(automation.last_success_at)}</strong></div>
          <div><span>Recent failure</span><strong>{automation.recent_error_category || "None"}</strong></div>
        </div>

        <section className="drawer__section">
          <div className="section-title">
            <div>
              <h3>Recent runs</h3>
              <p>Errors are reduced to categories to avoid exposing sensitive output.</p>
            </div>
          </div>
          {automation.runs.length ? (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Status</th>
                    <th>Started</th>
                    <th>Duration</th>
                    <th>Error</th>
                    <th>Investigation</th>
                  </tr>
                </thead>
                <tbody>
                  {automation.runs.map((run) => (
                    <RunRow key={run.id} run={run} baseUrl={baseUrl} />
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="empty compact">
              <strong>No detailed runs in this response</strong>
              <span>The summary remains available from the normalized adapter.</span>
            </div>
          )}
        </section>
      </aside>
    </div>
  );
}

export function App() {
  const [overview, setOverview] = useState<Overview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState("");
  const [health, setHealth] = useState<Health | "all">("all");
  const [trigger, setTrigger] = useState("all");
  const [selected, setSelected] = useState<Automation | null>(null);
  const isDemo = new URLSearchParams(window.location.search).get("demo") === "1";

  async function load(force = false) {
    setLoading(true);
    setError(null);
    try {
      if (isDemo) {
        setOverview(demoOverview);
        return;
      }
      const response = await fetch(
        `/api/dashboard/v1/automations${force ? "?refresh=true" : ""}`
      );
      const payload = await response.json();
      if (!response.ok) throw new Error(payload.message || "Automation data is unavailable.");
      setOverview(payload);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Automation data is unavailable.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  const triggerOptions = useMemo(
    () =>
      Array.from(
        new Set(overview?.automations.map((automation) => automation.trigger.type) || [])
      ).sort(),
    [overview]
  );

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return (
      overview?.automations.filter(
        (automation) =>
          (health === "all" || automation.health === health) &&
          (trigger === "all" || automation.trigger.type === trigger) &&
          (!needle ||
            automation.name.toLowerCase().includes(needle) ||
            triggerLabel(automation).toLowerCase().includes(needle))
      ) || []
    );
  }, [overview, query, health, trigger]);

  const exceptions = filtered.filter((item) =>
    ["failing", "degraded", "never_run"].includes(item.health)
  );

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand__mark" aria-hidden="true">OH</div>
          <div><strong>OpenHands</strong><span>Enterprise</span></div>
        </div>
        <nav aria-label="Dashboard navigation">
          <a className="nav-item" href="#"><span>⌂</span>Overview</a>
          <a className="nav-item nav-item--active" href="#"><span>↻</span>Automations</a>
          <a className="nav-item" href="#"><span>◫</span>Usage &amp; cost<em>Soon</em></a>
          <a className="nav-item" href="#"><span>◇</span>Projects<em>Soon</em></a>
          <a className="nav-item" href="#"><span>♡</span>Platform<em>Soon</em></a>
          <a className="nav-item" href="#"><span>⌾</span>Security<em>Soon</em></a>
        </nav>
        <div className="sidebar__footer">
          <span className="source-dot" />
          <div><strong>Dashboard pack</strong><span>Compatibility preview</span></div>
        </div>
      </aside>

      <main>
        <header className="page-header">
          <div>
            <p className="eyebrow">Operations</p>
            <h1>Automation health</h1>
            <p>Find failing, degraded, and silent work before it becomes invisible.</p>
          </div>
          <div className="page-header__meta">
            <span>{overview ? `Updated ${formatRelative(overview.generated_at)}` : "Connecting…"}</span>
            <button className="button button--secondary" onClick={() => void load(true)} disabled={loading}>
              {loading ? "Refreshing…" : "Refresh"}
            </button>
          </div>
        </header>

        {isDemo && <div className="banner banner--demo">Previewing redacted demonstration data.</div>}
        {overview?.source.partial && (
          <div className="banner">
            Run history is unavailable for {overview.source.unavailable_run_histories} automation
            {overview.source.unavailable_run_histories === 1 ? "" : "s"}. Fleet totals are partial.
          </div>
        )}

        {error ? (
          <section className="configuration-state">
            <span className="configuration-state__icon">↻</span>
            <h2>Connect the automation source</h2>
            <p>{error}</p>
            <code>OPENHANDS_BASE_URL · OPENHANDS_API_KEY · OPENHANDS_VERSION</code>
            <a className="button" href="?demo=1">View with demo data</a>
          </section>
        ) : loading && !overview ? (
          <section className="skeleton-grid" aria-label="Loading automation health">
            {Array.from({ length: 8 }).map((_, index) => <span key={index} />)}
          </section>
        ) : overview ? (
          <>
            <section className="metrics" aria-label="Automation summary">
              <Metric
                label="Requires attention"
                value={overview.summary.failing + overview.summary.degraded}
                detail={`${overview.summary.failing} failing · ${overview.summary.degraded} degraded`}
                tone={overview.summary.failing ? "danger" : "warning"}
              />
              <Metric
                label="Run reliability"
                value={formatPercent(overview.summary.success_rate)}
                detail={`${overview.summary.completed_runs} completed of ${overview.summary.runs_observed} observed`}
              />
              <Metric
                label="Running now"
                value={overview.summary.running}
                detail={`${overview.summary.automations_enabled} enabled automations`}
                tone={overview.summary.running ? "success" : undefined}
              />
              <Metric
                label="Median duration"
                value={formatDuration(overview.summary.median_duration_seconds)}
                detail={`p95 ${formatDuration(overview.summary.p95_duration_seconds)}`}
              />
            </section>

            <section className="exceptions">
              <div className="section-title">
                <div>
                  <h2>Morning review</h2>
                  <p>Exceptions ordered by urgency. Open a row to investigate its run history.</p>
                </div>
                <span>{exceptions.length} items</span>
              </div>
              {exceptions.length ? (
                <div className="exception-list">
                  {exceptions.slice(0, 4).map((automation) => (
                    <button key={automation.id} onClick={() => setSelected(automation)}>
                      <StatusBadge health={automation.health} />
                      <span className="exception-list__name">
                        <strong>{automation.name}</strong>
                        <small>{triggerLabel(automation)}</small>
                      </span>
                      <span>
                        <small>Last run</small>
                        <strong>{formatRelative(automation.last_run?.started_at || null)}</strong>
                      </span>
                      <span>
                        <small>Reliability</small>
                        <strong>{formatPercent(automation.success_rate)}</strong>
                      </span>
                      <span className="exception-list__arrow">→</span>
                    </button>
                  ))}
                </div>
              ) : (
                <div className="empty compact"><strong>No exceptions in this view</strong></div>
              )}
            </section>

            <section className="automation-section">
              <div className="section-title">
                <div>
                  <h2>All automations</h2>
                  <p>{filtered.length} of {overview.summary.automations_total} automations</p>
                </div>
              </div>
              <div className="filters">
                <label className="search">
                  <span>⌕</span>
                  <input
                    value={query}
                    onChange={(event) => setQuery(event.target.value)}
                    placeholder="Search automations"
                  />
                </label>
                <select value={health} onChange={(event) => setHealth(event.target.value as Health | "all")}>
                  <option value="all">All health states</option>
                  {Object.entries(healthLabels).map(([value, label]) => (
                    <option value={value} key={value}>{label}</option>
                  ))}
                </select>
                <select value={trigger} onChange={(event) => setTrigger(event.target.value)}>
                  <option value="all">All triggers</option>
                  {triggerOptions.map((value) => <option key={value}>{value}</option>)}
                </select>
              </div>
              <div className="table-wrap main-table">
                <table>
                  <thead>
                    <tr>
                      <th>Health</th>
                      <th>Automation</th>
                      <th>Last run</th>
                      <th>Reliability</th>
                      <th>Duration</th>
                      <th>Recent activity</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filtered.map((automation) => (
                      <tr key={automation.id} onClick={() => setSelected(automation)}>
                        <td><StatusBadge health={automation.health} /></td>
                        <td>
                          <strong>{automation.name}</strong>
                          <small>{triggerLabel(automation)}</small>
                        </td>
                        <td>
                          <strong>{automation.last_run?.status || "No runs"}</strong>
                          <small>{formatRelative(automation.last_run?.started_at || null)}</small>
                        </td>
                        <td>{formatPercent(automation.success_rate)}</td>
                        <td>{formatDuration(automation.median_duration_seconds)}</td>
                        <td><Activity automation={automation} /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                {!filtered.length && (
                  <div className="empty"><strong>No automations match these filters</strong><span>Clear a filter to restore the fleet view.</span></div>
                )}
              </div>
            </section>
          </>
        ) : null}
      </main>

      {selected && (
        <Drawer
          automation={selected}
          baseUrl={overview?.source.base_url || ""}
          onClose={() => setSelected(null)}
        />
      )}
    </div>
  );
}
