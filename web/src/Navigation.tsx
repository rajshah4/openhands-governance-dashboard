export type DashboardView =
  | "overview"
  | "automations"
  | "usage"
  | "projects"
  | "organizations"
  | "platform"
  | "security";

const items: Array<{ view: DashboardView; icon: string; label: string }> = [
  { view: "overview", icon: "⌂", label: "Overview" },
  { view: "automations", icon: "↻", label: "Automations" },
  { view: "usage", icon: "◫", label: "Usage & cost" },
  { view: "projects", icon: "◇", label: "Projects" },
  { view: "organizations", icon: "◎", label: "Organizations" },
  { view: "platform", icon: "♡", label: "Platform" },
  { view: "security", icon: "⌾", label: "Security" }
];

export function dashboardViewFromHash(): DashboardView {
  const candidate = window.location.hash.replace(/^#/, "") as DashboardView;
  return items.some((item) => item.view === candidate) ? candidate : "automations";
}

export function Sidebar({ active }: { active: DashboardView }) {
  return (
    <aside className="sidebar">
      <div className="brand">
        <div className="brand__mark" aria-hidden="true">OH</div>
        <div><strong>OpenHands</strong><span>Enterprise</span></div>
      </div>
      <nav aria-label="Dashboard navigation">
        {items.map((item) => (
          <a
            className={`nav-item ${active === item.view ? "nav-item--active" : ""}`}
            href={`#${item.view}`}
            key={item.view}
          >
            <span>{item.icon}</span>{item.label}
          </a>
        ))}
      </nav>
      <div className="sidebar__footer">
        <span className="source-dot" />
        <div><strong>Dashboard pack</strong><span>Enterprise 0.24 compatible</span></div>
      </div>
    </aside>
  );
}
