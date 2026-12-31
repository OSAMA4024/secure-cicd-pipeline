import { useEffect, useMemo, useState, type FormEvent } from "react";
import { Link, useNavigate } from "@tanstack/react-router";
import {
  Activity,
  AlertTriangle,
  ArrowDownRight,
  ArrowRight,
  ArrowUpRight,
  Boxes,
  Check,
  CheckCircle2,
  ChevronDown,
  CircleHelp,
  Clock3,
  Code2,
  Command,
  Download,
  ExternalLink,
  FileCode2,
  GitBranch,
  GitCompareArrows,
  Gauge,
  KeyRound,
  Layers3,
  LayoutDashboard,
  LockKeyhole,
  Menu,
  MoreHorizontal,
  Package,
  Play,
  Radar,
  Search,
  Settings2,
  Shield,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Workflow,
  X,
  XCircle,
  type LucideIcon,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Scatter,
  ScatterChart,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { cn } from "@/lib/utils";
import { API_BASE_URL, fetchApi } from "@/lib/api";
import { calculateRisk, evaluatePolicy, formatRisk, getRiskBand } from "@/lib/risk";
import {
  demoBuilds,
  demoFindings,
  demoPipelineRuns,
  demoPolicies,
  demoRiskTrend,
  demoSbom,
  demoScanners,
} from "@/lib/security-demo-data";
import type {
  BuildRecord,
  Finding,
  PipelineRun,
  PipelineStage,
  PolicyRule,
  SbomComponent,
  Severity,
} from "@/lib/security-types";

export type SecureGatePage =
  | "overview"
  | "findings"
  | "scanners"
  | "risk"
  | "builds"
  | "regressions"
  | "sbom"
  | "policies"
  | "pipelines"
  | "settings";

export interface DashboardSearch {
  q?: string | undefined;
  severity?: string | undefined;
  scanner?: string | undefined;
  status?: string | undefined;
  sort?: string | undefined;
  page?: number | undefined;
  ecosystem?: string | undefined;
  dependency?: string | undefined;
  vulnerability?: string | undefined;
  base?: string | undefined;
  target?: string | undefined;
}

interface SecureGateAppProps {
  page: SecureGatePage;
  searchState?: DashboardSearch | undefined;
  onSearchStateChange?: ((update: Partial<DashboardSearch>) => void) | undefined;
}

const navigation: { label: string; to: string; page: SecureGatePage; icon: LucideIcon }[] = [
  { label: "Overview", to: "/", page: "overview", icon: LayoutDashboard },
  { label: "Security findings", to: "/findings", page: "findings", icon: ShieldAlert },
  { label: "Security scanners", to: "/scanners", page: "scanners", icon: Radar },
  { label: "Risk analytics", to: "/risk", page: "risk", icon: Activity },
  { label: "Build history", to: "/builds", page: "builds", icon: GitBranch },
  { label: "Security regression", to: "/regressions", page: "regressions", icon: GitCompareArrows },
  { label: "SBOM explorer", to: "/sbom", page: "sbom", icon: Boxes },
  { label: "Policy management", to: "/policies", page: "policies", icon: SlidersHorizontal },
  { label: "Pipeline runs", to: "/pipelines", page: "pipelines", icon: Workflow },
  { label: "Settings", to: "/settings", page: "settings", icon: Settings2 },
];

const pageCopy: Record<SecureGatePage, { title: string; eyebrow: string; description: string }> = {
  overview: {
    title: "Security overview",
    eyebrow: "COMMAND CENTER",
    description: "A clear view of pipeline risk, findings, and security activity.",
  },
  findings: {
    title: "Security findings",
    eyebrow: "VULNERABILITY MANAGEMENT",
    description: "Search, prioritize, and investigate findings across your sample scans.",
  },
  scanners: {
    title: "Security scanners",
    eyebrow: "TOOLING INVENTORY",
    description: "Review the six planned scanners and their sample execution reports.",
  },
  risk: {
    title: "Risk analytics",
    eyebrow: "INTELLIGENCE",
    description: "Follow risk distribution, enrichment, and build-to-build changes.",
  },
  builds: {
    title: "Build history",
    eyebrow: "DELIVERY HISTORY",
    description: "Compare sample pipeline builds and see how their security posture changed.",
  },
  regressions: {
    title: "Security regression",
    eyebrow: "CHANGE DETECTION",
    description: "Separate new exposure from existing, resolved, and rising-risk findings.",
  },
  sbom: {
    title: "SBOM explorer",
    eyebrow: "SOFTWARE INVENTORY",
    description: "Explore sample components, licenses, and known vulnerability references.",
  },
  policies: {
    title: "Policy management",
    eyebrow: "GUARDRAILS",
    description: "Adjust the demo rules and inspect the resulting policy decision.",
  },
  pipelines: {
    title: "Pipeline runs",
    eyebrow: "CI/CD ACTIVITY",
    description: "Inspect the sample 12-stage security pipeline and its execution logs.",
  },
  settings: {
    title: "Workspace settings",
    eyebrow: "PREFERENCES",
    description: "Review the demo workspace and the planned FastAPI connection point.",
  },
};

const severityOrder: Severity[] = ["Critical", "High", "Medium", "Low"];
const severityColors: Record<Severity, string> = {
  Critical: "var(--severity-critical)",
  High: "var(--severity-high)",
  Medium: "var(--severity-medium)",
  Low: "var(--severity-low)",
};

const openFindings = demoFindings.filter((finding) => finding.status !== "Resolved");
const findingById = new Map(demoFindings.map((finding) => [finding.id, finding]));

function riskOf(finding: Finding): number | null {
  return calculateRisk(finding.cvss, finding.epss);
}

function riskSeverity(finding: Finding): Severity {
  return getRiskBand(riskOf(finding)) ?? finding.severity;
}

function severityCounts(findings: Finding[]) {
  return severityOrder.map((name) => ({
    name,
    value: findings.filter((finding) => riskSeverity(finding) === name).length,
  }));
}

function scannerName(id: Finding["scanner"]): string {
  return demoScanners.find((scanner) => scanner.id === id)?.name ?? id;
}

function SecureGateMark({ className }: { className?: string }) {
  return (
    <span className={cn("brand-mark", className)} aria-hidden="true">
      <ShieldCheck className="size-[21px]" strokeWidth={2.2} />
    </span>
  );
}

function DemoDataBadge({ subtle = false }: { subtle?: boolean }) {
  return (
    <span className={cn("demo-badge", subtle && "demo-badge-subtle")}>
      <span className="demo-dot" />
      DEMO DATA
    </span>
  );
}

function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={cn("severity-badge", `severity-${severity.toLowerCase()}`)}>{severity}</span>;
}

function RiskValue({ finding }: { finding: Finding }) {
  const score = riskOf(finding);
  const band = getRiskBand(score);
  return (
    <span className="inline-flex items-center gap-2 whitespace-nowrap">
      {score === null ? (
        <>
          <span className="risk-incomplete">Incomplete</span>
          <span className="text-[11px] text-muted-foreground">{finding.severity} metadata</span>
        </>
      ) : (
        <>
          <span className="font-mono text-[13px] font-semibold text-foreground">{formatRisk(score)}</span>
          <span className={cn("risk-dot", band && `severity-bg-${band.toLowerCase()}`)} />
        </>
      )}
    </span>
  );
}

function DecisionBadge({ decision }: { decision: BuildRecord["decision"] }) {
  const className = decision === "BLOCK"
    ? "decision-block"
    : decision === "REQUIRE APPROVAL"
      ? "decision-approval"
      : decision === "WARN"
        ? "decision-warn"
        : "decision-allow";
  return <span className={cn("decision-badge", className)}>{decision}</span>;
}

function FindingStatusBadge({ status }: { status: Finding["status"] }) {
  return <span className={cn("status-badge", `status-${status.toLowerCase().replaceAll(" ", "-")}`)}>{status}</span>;
}

function PipelineStatus({ status }: { status: PipelineRun["status"] | PipelineStage["status"] }) {
  const icon = status === "Passed" ? CheckCircle2 : status === "Failed" ? XCircle : status === "Running" ? Activity : Clock3;
  const Icon = icon;
  return (
    <span className={cn("pipeline-status", `pipeline-${status.toLowerCase()}`)}>
      <Icon className="size-3.5" /> {status}
    </span>
  );
}

function SectionHeading({
  title,
  detail,
  action,
}: {
  title: string;
  detail?: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex items-start justify-between gap-4">
      <div>
        <h2 className="text-[15px] font-semibold tracking-[-0.01em] text-foreground">{title}</h2>
        {detail && <p className="mt-1 text-[12px] text-muted-foreground">{detail}</p>}
      </div>
      {action}
    </div>
  );
}

function EmptyState({ title, detail }: { title: string; detail: string }) {
  return (
    <div className="flex min-h-44 flex-col items-center justify-center rounded-xl border border-dashed border-border px-6 text-center">
      <Search className="mb-3 size-5 text-muted-foreground" />
      <p className="text-sm font-medium text-foreground">{title}</p>
      <p className="mt-1 max-w-sm text-xs leading-5 text-muted-foreground">{detail}</p>
    </div>
  );
}

function MetricCard({
  label,
  value,
  note,
  icon: Icon,
  tone,
}: {
  label: string;
  value: string | number;
  note: string;
  icon: LucideIcon;
  tone: "blue" | "red" | "orange" | "green" | "violet" | "cyan";
}) {
  return (
    <Card className="metric-card group min-w-0 overflow-hidden">
      <CardContent className="p-4 sm:p-5">
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0">
            <p className="truncate text-xs font-medium text-muted-foreground">{label}</p>
            <p className="mt-3 text-[26px] font-semibold leading-none tracking-[-0.04em] text-foreground">{value}</p>
          </div>
          <span className={cn("metric-icon", `metric-${tone}`)}><Icon className="size-[17px]" /></span>
        </div>
        <p className="mt-4 flex items-center gap-1.5 text-[11px] text-muted-foreground">
          <span className="metric-note-dot" />{note}
        </p>
      </CardContent>
    </Card>
  );
}

function SecureGateApp({ page, searchState, onSearchStateChange }: SecureGateAppProps) {
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [globalSearch, setGlobalSearch] = useState("");
  const navigate = useNavigate();
  const copy = pageCopy[page];

  function submitGlobalSearch(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const query = globalSearch.trim();
    void navigate({ to: "/findings", search: query ? { q: query, page: 1 } : { page: 1 } });
    setMobileNavOpen(false);
  }

  return (
    <div className="dark securegate-shell min-h-screen bg-background text-foreground">
      {mobileNavOpen && <button className="sidebar-backdrop" onClick={() => setMobileNavOpen(false)} aria-label="Close navigation" />}
      <aside className={cn("securegate-sidebar", mobileNavOpen && "securegate-sidebar-open")}>
        <div className="brand-lockup">
          <SecureGateMark />
          <div className="min-w-0">
            <p className="brand-name">SecureGate</p>
            <p className="brand-caption">DEVSECOPS PLATFORM</p>
          </div>
          <button className="mobile-close" onClick={() => setMobileNavOpen(false)} aria-label="Close navigation"><X className="size-4" /></button>
        </div>

        <div className="workspace-switcher">
          <div className="workspace-avatar">A</div>
          <div className="min-w-0 flex-1">
            <p className="truncate text-xs font-semibold text-foreground">Acme Engineering</p>
            <p className="mt-0.5 truncate text-[10px] text-muted-foreground">Security workspace</p>
          </div>
          <ChevronDown className="size-3.5 text-muted-foreground" />
        </div>

        <div className="sidebar-section-label">WORKSPACE</div>
        <nav className="sidebar-nav" aria-label="Main navigation">
          {navigation.map((item) => {
            const Icon = item.icon;
            const active = page === item.page;
            return (
              <Link
                key={item.page}
                to={item.to}
                aria-current={active ? "page" : false}
                onClick={() => setMobileNavOpen(false)}
                className={cn("sidebar-link", active && "sidebar-link-active")}
              >
                <Icon className="size-[17px]" strokeWidth={active ? 2.2 : 1.8} />
                <span>{item.label}</span>
                {item.page === "findings" && <span className="sidebar-count">{openFindings.length}</span>}
              </Link>
            );
          })}
        </nav>

        <div className="sidebar-bottom">
          <div className="sidebar-health">
            <span className="health-pulse" />
            <span className="text-[11px] font-medium text-foreground">Demo environment</span>
            <span className="ml-auto text-[10px] text-muted-foreground">LOCAL</span>
          </div>
          <div className="user-profile">
            <div className="user-avatar">OS</div>
            <div className="min-w-0 flex-1">
              <p className="truncate text-xs font-medium text-foreground">Osama Sayyed</p>
              <p className="mt-0.5 truncate text-[10px] text-muted-foreground">Project administrator</p>
            </div>
            <MoreHorizontal className="size-4 text-muted-foreground" />
          </div>
        </div>
      </aside>

      <div className="securegate-main">
        <header className="topbar">
          <div className="flex min-w-0 items-center gap-3">
            <Button className="mobile-menu-button" variant="ghost" size="icon-sm" onClick={() => setMobileNavOpen(true)} aria-label="Open navigation"><Menu /></Button>
            <div className="breadcrumb-line"><span>Workspace</span><span className="breadcrumb-slash">/</span><span className="text-foreground">{copy.title}</span></div>
          </div>
          <div className="topbar-actions">
            <form className="global-search" onSubmit={submitGlobalSearch} role="search">
              <Search className="size-4 shrink-0 text-muted-foreground" />
              <input aria-label="Search findings" placeholder="Search findings..." value={globalSearch} onChange={(event) => setGlobalSearch(event.target.value)} />
              <kbd><Command className="size-3" />K</kbd>
            </form>
            <div className="relative">
              <Button variant="ghost" size="icon-sm" className="topbar-icon-button" aria-label="Notifications" onClick={() => setNotificationsOpen((open) => !open)}>
                <span className="notification-indicator" /><CircleHelp className="size-[17px]" />
              </Button>
              {notificationsOpen && <div className="notification-popover"><p className="text-sm font-semibold text-foreground">Demo workspace</p><p className="mt-1 text-xs leading-5 text-muted-foreground">No live alerts are connected. Sample findings are available in the dashboard.</p><Link className="mt-3 inline-flex items-center gap-1 text-xs font-medium text-primary" to="/findings" onClick={() => setNotificationsOpen(false)}>Review findings <ArrowRight className="size-3" /></Link></div>}
            </div>
            <div className="topbar-avatar">OS</div>
          </div>
        </header>

        <main className="page-content">
          <div className="page-title-row">
            <div className="min-w-0">
              <div className="page-eyebrow"><span className="eyebrow-line" />{copy.eyebrow}</div>
              <h1 className="page-title">{copy.title}</h1>
              <p className="page-description">{copy.description}</p>
            </div>
            <div className="page-title-actions"><DemoDataBadge /><span className="updated-at"><span className="health-pulse" />Sample snapshot</span></div>
          </div>

          {page === "overview" && <OverviewPage />}
          {page === "findings" && <FindingsPage searchState={searchState} onSearchStateChange={onSearchStateChange} />}
          {page === "scanners" && <ScannersPage />}
          {page === "risk" && <RiskPage />}
          {page === "builds" && <BuildHistoryPage searchState={searchState} onSearchStateChange={onSearchStateChange} />}
          {page === "regressions" && <RegressionPage />}
          {page === "sbom" && <SbomPage searchState={searchState} onSearchStateChange={onSearchStateChange} />}
          {page === "policies" && <PoliciesPage />}
          {page === "pipelines" && <PipelinesPage />}
          {page === "settings" && <SettingsPage />}

          <footer className="page-footer">
            <span><SecureGateMark className="footer-mark" /> SecureGate <span className="footer-separator">·</span> Demo environment</span>
            <span>Sample records only · No live scanner or API connection</span>
          </footer>
        </main>
      </div>
    </div>
  );
}

function OverviewPage() {
  const critical = openFindings.filter((finding) => finding.severity === "Critical").length;
  const highRisk = openFindings.filter((finding) => ["Critical", "High"].includes(riskSeverity(finding))).length;
  const resolved = demoFindings.filter((finding) => finding.status === "Resolved").length;
  const completedBuilds = demoBuilds.filter((build) => build.status !== "Running");
  const passedBuilds = completedBuilds.filter((build) => build.status === "Passed").length;
  const successRate = completedBuilds.length ? Math.round((passedBuilds / completedBuilds.length) * 100) : 0;
  const distribution = severityCounts(openFindings);
  const chartTotal = distribution.reduce((sum, item) => sum + item.value, 0);

  return (
    <div className="page-stack">
      <section className="metric-grid" aria-label="Security summary">
        <MetricCard label="Total security findings" value={openFindings.length} note="Across all sample scanners" icon={ShieldAlert} tone="blue" />
        <MetricCard label="Critical vulnerabilities" value={critical} note="Scanner severity metadata" icon={AlertTriangle} tone="red" />
        <MetricCard label="High-risk findings" value={highRisk} note="High or critical risk bands" icon={Gauge} tone="orange" />
        <MetricCard label="Resolved vulnerabilities" value={resolved} note="Marked resolved in demo data" icon={CheckCircle2} tone="green" />
        <MetricCard label="SBOM components" value={demoSbom.length} note="Across sample package ecosystems" icon={Boxes} tone="violet" />
        <MetricCard label="Pipeline success rate" value={`${successRate}%`} note="Completed sample builds" icon={Activity} tone="cyan" />
      </section>

      <section className="overview-primary-grid">
        <Card className="panel-card risk-distribution-card">
          <CardHeader className="panel-header-row">
            <div><CardTitle className="panel-title">Security risk distribution</CardTitle><p className="panel-subtitle">Open findings grouped by calculated risk band</p></div>
            <Link to="/risk" className="text-link">View analytics <ArrowRight className="size-3.5" /></Link>
          </CardHeader>
          <CardContent className="risk-distribution-content">
            <div className="donut-chart-wrap">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={distribution} dataKey="value" nameKey="name" innerRadius="72%" outerRadius="94%" paddingAngle={4} stroke="none" cornerRadius={4} isAnimationActive={false}>
                    {distribution.map((entry) => <Cell key={entry.name} fill={severityColors[entry.name]} />)}
                  </Pie>
                  <Tooltip content={<RiskTooltip />} />
                </PieChart>
              </ResponsiveContainer>
              <div className="donut-center"><span>{chartTotal}</span><small>open findings</small></div>
            </div>
            <div className="legend-list">
              {distribution.map((item) => (
                <div className="legend-row" key={item.name}>
                  <span className={cn("legend-swatch", `severity-bg-${item.name.toLowerCase()}`)} />
                  <span className="flex-1 text-xs text-muted-foreground">{item.name}</span>
                  <span className="font-mono text-xs font-semibold text-foreground">{item.value}</span>
                  <span className="legend-percent">{chartTotal ? Math.round((item.value / chartTotal) * 100) : 0}%</span>
                </div>
              ))}
              <div className="risk-formula"><Sparkles className="size-3.5 text-primary" /><span>Risk score = CVSS × EPSS</span></div>
            </div>
          </CardContent>
        </Card>

        <Card className="panel-card priority-card">
          <CardHeader className="panel-header-row">
            <div><CardTitle className="panel-title">Needs attention</CardTitle><p className="panel-subtitle">Highest-priority items from the sample</p></div>
            <span className="attention-count">{critical} critical</span>
          </CardHeader>
          <CardContent className="priority-list">
            {openFindings.slice(0, 4).map((finding) => (
              <div className="priority-item" key={finding.id}>
                <span className={cn("priority-severity-bar", `severity-bg-${finding.severity.toLowerCase()}`)} />
                <div className="min-w-0 flex-1"><p className="truncate text-xs font-medium text-foreground">{finding.title}</p><p className="mt-1 truncate text-[10px] text-muted-foreground">{finding.id} <span className="dot-separator">·</span> {scannerName(finding.scanner)}</p></div>
                <div className="shrink-0 text-right"><SeverityBadge severity={finding.severity} /><p className="mt-1.5 font-mono text-[10px] text-muted-foreground">{formatRisk(riskOf(finding))}</p></div>
              </div>
            ))}
            <Link className="priority-footer-link" to="/findings">Review all findings <ArrowRight className="size-3.5" /></Link>
          </CardContent>
        </Card>
      </section>

      <section className="overview-secondary-grid">
        <Card className="panel-card scanner-activity-card">
          <CardHeader className="panel-header-row">
            <div><CardTitle className="panel-title">Scanner activity</CardTitle><p className="panel-subtitle">Sample results from the planned toolchain</p></div>
            <Link to="/scanners" className="text-link">All scanners <ArrowRight className="size-3.5" /></Link>
          </CardHeader>
          <CardContent className="scanner-activity-list">
            {demoScanners.map((scanner) => {
              const count = demoFindings.filter((finding) => finding.scanner === scanner.id && finding.status !== "Resolved").length;
              return <div className="scanner-activity-row" key={scanner.id}>
                <span className="scanner-avatar"><ScannerGlyph id={scanner.id} /></span>
                <div className="min-w-0 flex-1"><p className="truncate text-xs font-semibold text-foreground">{scanner.name}</p><p className="mt-0.5 truncate text-[10px] text-muted-foreground">{scanner.category}</p></div>
                <span className={cn("scanner-state", scanner.status === "Attention" ? "scanner-state-attention" : "scanner-state-ok")}><span />{scanner.status}</span>
                <span className="scanner-count"><strong>{count}</strong><small>findings</small></span>
                <span className="scanner-time">{scanner.lastScan}<small>{scanner.duration}</small></span>
              </div>;
            })}
          </CardContent>
        </Card>

        <Card className="panel-card recent-pipelines-card">
          <CardHeader className="panel-header-row">
            <div><CardTitle className="panel-title">Recent pipeline runs</CardTitle><p className="panel-subtitle">Build decisions in the demo dataset</p></div>
            <Link to="/pipelines" className="text-link">Open runs <ArrowRight className="size-3.5" /></Link>
          </CardHeader>
          <CardContent className="compact-build-list">
            {demoBuilds.slice(0, 4).map((build) => (
              <div className="compact-build-row" key={build.id}>
                <div className="build-id-block"><span className="build-id">{build.id}</span><span className="build-branch truncate"><GitBranch className="size-3" />{build.branch}</span></div>
                <div className="build-risk-block"><span className="text-[10px] text-muted-foreground">Risk</span><span className={cn("font-mono text-xs font-semibold", build.riskScore >= 7.5 ? "text-severity-critical" : "text-foreground")}>{build.riskScore.toFixed(2)}</span></div>
                <div className="text-right"><DecisionBadge decision={build.decision} /><div className="mt-1.5"><PipelineStatus status={build.status} /></div></div>
              </div>
            ))}
          </CardContent>
        </Card>
      </section>

      <RecentFindingsCard findings={demoFindings.slice(0, 5)} />
    </div>
  );
}

function RiskTooltip({ active, payload }: { active?: boolean; payload?: { name?: string; value?: number; color?: string }[] }) {
  const item = payload?.[0];
  if (!active || !item) return null;
  return <div className="chart-tooltip"><span className="chart-tooltip-dot" style={{ backgroundColor: item.color }} />{item.name}<strong>{item.value}</strong></div>;
}

function ScannerGlyph({ id }: { id: string }) {
  const glyphs: Record<string, LucideIcon> = { gitleaks: KeyRound, semgrep: Code2, trivy: Shield, checkov: LockKeyhole, zap: Radar, syft: Boxes };
  const Icon = glyphs[id] ?? Shield;
  return <Icon className="size-[17px]" />;
}

function RecentFindingsCard({ findings, compact = false }: { findings: Finding[]; compact?: boolean }) {
  const [selected, setSelected] = useState<Finding | null>(null);
  return (
    <Card className="panel-card recent-findings-card">
      <CardHeader className="panel-header-row">
        <div><CardTitle className="panel-title">Recent security findings</CardTitle><p className="panel-subtitle">Prioritized by the latest sample risk score</p></div>
        <Link to="/findings" className="text-link">Explore findings <ArrowRight className="size-3.5" /></Link>
      </CardHeader>
      <CardContent className="table-card-content">
        {findings.length ? <div className="table-scroll"><table className={cn("data-table", compact && "data-table-compact")}>
          <thead><tr><th>Finding</th><th>Scanner</th><th>CVE</th><th>Severity</th><th>Risk score</th><th>Status</th><th><span className="sr-only">Actions</span></th></tr></thead>
          <tbody>{findings.map((finding) => <tr key={finding.id}>
            <td><button className="table-primary-link" onClick={() => setSelected(finding)}><span className="table-id">{finding.id}</span><span className="table-title truncate">{finding.title}</span></button></td>
            <td><span className="table-scanner"><ScannerGlyph id={finding.scanner} />{scannerName(finding.scanner)}</span></td>
            <td className="font-mono text-[11px] text-muted-foreground">{finding.cve}</td>
            <td><SeverityBadge severity={finding.severity} /></td>
            <td><RiskValue finding={finding} /></td>
            <td><FindingStatusBadge status={finding.status} /></td>
            <td><Button size="icon-xs" variant="ghost" aria-label={`View ${finding.id}`} onClick={() => setSelected(finding)}><ExternalLink /></Button></td>
          </tr>)}</tbody>
        </table></div> : <EmptyState title="No findings match" detail="Try changing the filters or search terms." />}
      </CardContent>
      <FindingDialog finding={selected} onClose={() => setSelected(null)} />
    </Card>
  );
}

function FindingDialog({ finding, onClose }: { finding: Finding | null; onClose: () => void }) {
  return <Dialog open={finding !== null} onOpenChange={(open) => !open && onClose()}>
    <DialogContent className="detail-dialog">
      {finding && <>
        <DialogHeader>
          <div className="dialog-eyebrow"><span className="table-id">{finding.id}</span><SeverityBadge severity={finding.severity} /><FindingStatusBadge status={finding.status} /></div>
          <DialogTitle className="detail-dialog-title">{finding.title}</DialogTitle>
          <DialogDescription>{finding.description}</DialogDescription>
        </DialogHeader>
        <div className="detail-score-grid">
          <div><span>CVSS</span><strong>{finding.cvss === null ? "—" : finding.cvss.toFixed(1)}</strong></div>
          <div><span>EPSS</span><strong>{finding.epss === null ? "—" : `${(finding.epss * 100).toFixed(0)}%`}</strong></div>
          <div><span>Risk score</span><strong>{formatRisk(riskOf(finding))}</strong></div>
        </div>
        <div className="detail-section"><p className="detail-label">Technical evidence</p><pre className="evidence-block">{finding.evidence}</pre></div>
        <div className="detail-meta-grid">
          <div><p className="detail-label">Affected component</p><p>{finding.packageName} <span className="text-muted-foreground">{finding.affectedVersion}</span></p></div>
          <div><p className="detail-label">Scanner reference</p><p>{scannerName(finding.scanner)} <span className="text-muted-foreground">· {finding.cve}</span></p></div>
          <div className="detail-meta-wide"><p className="detail-label">File path / endpoint</p><p className="break-all font-mono text-[11px]">{finding.filePath}</p></div>
        </div>
        <div className="recommendation-box"><span className="recommendation-icon"><Sparkles className="size-4" /></span><div><p className="detail-label">Recommended remediation</p><p>{finding.recommendation}</p></div></div>
        <div className="dialog-footer-note">First seen {finding.firstSeen} <span>·</span> Build {finding.buildId} <span>·</span> Sample record</div>
      </>}
    </DialogContent>
  </Dialog>;
}

function FindingsPage({ searchState, onSearchStateChange }: Pick<SecureGateAppProps, "searchState" | "onSearchStateChange">) {
  const q = searchState?.q ?? "";
  const severity = searchState?.severity ?? "all";
  const scanner = searchState?.scanner ?? "all";
  const status = searchState?.status ?? "all";
  const sort = searchState?.sort ?? "risk";
  const page = Math.max(1, searchState?.page ?? 1);
  const [selected, setSelected] = useState<Finding | null>(null);
  const update = (values: Partial<DashboardSearch>) => onSearchStateChange?.(values);

  const filtered = useMemo(() => {
    const query = q.trim().toLowerCase();
    return [...demoFindings].filter((finding) => {
      const matchesText = !query || [finding.id, finding.title, finding.cve, finding.packageName, finding.filePath].some((value) => value.toLowerCase().includes(query));
      return matchesText && (severity === "all" || finding.severity.toLowerCase() === severity)
        && (scanner === "all" || finding.scanner === scanner)
        && (status === "all" || finding.status.toLowerCase().replaceAll(" ", "-") === status);
    }).sort((a, b) => {
      if (sort === "newest") return b.firstSeen.localeCompare(a.firstSeen);
      if (sort === "severity") return severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity);
      return (riskOf(b) ?? -1) - (riskOf(a) ?? -1);
    });
  }, [q, scanner, severity, sort, status]);

  const pageSize = 7;
  const pageCount = Math.max(1, Math.ceil(filtered.length / pageSize));
  const safePage = Math.min(page, pageCount);
  const visible = filtered.slice((safePage - 1) * pageSize, safePage * pageSize);

  return <div className="page-stack">
    <div className="findings-summary-row">
      <div className="findings-summary-copy"><span className="summary-icon"><ShieldAlert className="size-4" /></span><div><p className="text-sm font-semibold text-foreground">{filtered.length} finding{filtered.length === 1 ? "" : "s"} in view</p><p className="mt-0.5 text-xs text-muted-foreground">Includes resolved sample records · sort is based on CVSS × EPSS</p></div></div>
      <Button variant="outline" size="sm" onClick={() => update({ q: "", severity: "all", scanner: "all", status: "all", sort: "risk", page: 1 })}><X className="size-3.5" /> Clear filters</Button>
    </div>
    <Card className="panel-card">
      <CardContent className="filter-toolbar">
        <label className="filter-search"><Search className="size-4 text-muted-foreground" /><Input aria-label="Search security findings" placeholder="Search title, CVE, package, or ID..." value={q} onChange={(event) => update({ q: event.target.value, page: 1 })} /></label>
        <Select value={severity} onValueChange={(value) => update({ severity: value, page: 1 })}><SelectTrigger aria-label="Filter by severity" className="filter-select"><SelectValue placeholder="Severity" /></SelectTrigger><SelectContent><SelectItem value="all">All severities</SelectItem>{severityOrder.map((value) => <SelectItem key={value} value={value.toLowerCase()}>{value}</SelectItem>)}</SelectContent></Select>
        <Select value={scanner} onValueChange={(value) => update({ scanner: value, page: 1 })}><SelectTrigger aria-label="Filter by scanner" className="filter-select"><SelectValue placeholder="Scanner" /></SelectTrigger><SelectContent><SelectItem value="all">All scanners</SelectItem>{demoScanners.map((item) => <SelectItem key={item.id} value={item.id}>{item.name}</SelectItem>)}</SelectContent></Select>
        <Select value={status} onValueChange={(value) => update({ status: value, page: 1 })}><SelectTrigger aria-label="Filter by status" className="filter-select"><SelectValue placeholder="Status" /></SelectTrigger><SelectContent><SelectItem value="all">All statuses</SelectItem><SelectItem value="open">Open</SelectItem><SelectItem value="in-review">In review</SelectItem><SelectItem value="resolved">Resolved</SelectItem></SelectContent></Select>
        <Select value={sort} onValueChange={(value) => update({ sort: value, page: 1 })}><SelectTrigger aria-label="Sort findings" className="filter-select"><SelectValue placeholder="Sort" /></SelectTrigger><SelectContent><SelectItem value="risk">Highest risk</SelectItem><SelectItem value="severity">Severity</SelectItem><SelectItem value="newest">Newest first</SelectItem></SelectContent></Select>
      </CardContent>
      <div className="table-scroll findings-table-scroll"><table className="data-table findings-table">
        <thead><tr><th>Finding ID</th><th>Vulnerability title</th><th>Scanner</th><th>CVE</th><th>Package</th><th>Affected version</th><th>Severity</th><th>CVSS</th><th>EPSS</th><th>Risk score</th><th>Regression</th><th>Actions</th></tr></thead>
        <tbody>{visible.map((finding) => <tr key={finding.id}>
          <td><button className="table-id table-id-button" onClick={() => setSelected(finding)}>{finding.id}</button></td>
          <td><button className="table-primary-link" onClick={() => setSelected(finding)}><span className="table-title truncate">{finding.title}</span></button></td>
          <td><span className="table-scanner"><ScannerGlyph id={finding.scanner} />{scannerName(finding.scanner)}</span></td>
          <td className="font-mono text-[11px] text-muted-foreground">{finding.cve}</td>
          <td>{finding.packageName}</td>
          <td className="font-mono text-[11px] text-muted-foreground">{finding.affectedVersion}</td>
          <td><SeverityBadge severity={finding.severity} /></td>
          <td className="font-mono text-xs">{finding.cvss === null ? "—" : finding.cvss.toFixed(1)}</td>
          <td className="font-mono text-xs">{finding.epss === null ? "—" : `${(finding.epss * 100).toFixed(0)}%`}</td>
          <td><RiskValue finding={finding} /></td>
          <td><RegressionBadge value={finding.regression} /></td>
          <td><Button size="icon-xs" variant="ghost" aria-label={`Open ${finding.id} details`} onClick={() => setSelected(finding)}><ExternalLink /></Button></td>
        </tr>)}</tbody>
      </table>{visible.length === 0 && <div className="p-8"><EmptyState title="No findings match these filters" detail="Try broadening the severity, scanner, status, or search terms." /></div>}</div>
      <div className="table-pagination"><span>Showing <strong>{filtered.length ? (safePage - 1) * pageSize + 1 : 0}–{Math.min(safePage * pageSize, filtered.length)}</strong> of <strong>{filtered.length}</strong></span><div className="pagination-actions"><Button variant="outline" size="sm" disabled={safePage <= 1} onClick={() => update({ page: safePage - 1 })}>Previous</Button><span>Page {safePage} of {pageCount}</span><Button variant="outline" size="sm" disabled={safePage >= pageCount} onClick={() => update({ page: safePage + 1 })}>Next</Button></div></div>
    </Card>
    <FindingDialog finding={selected} onClose={() => setSelected(null)} />
  </div>;
}

function RegressionBadge({ value }: { value: Finding["regression"] }) {
  return <span className={cn("regression-badge", `regression-${value.toLowerCase().replaceAll(" ", "-")}`)}>{value}</span>;
}

function ScannersPage() {
  const [selectedScannerId, setSelectedScannerId] = useState<string | null>(null);
  const selectedScanner = demoScanners.find((scanner) => scanner.id === selectedScannerId) ?? null;
  return <div className="page-stack">
    <div className="callout-banner"><span className="callout-icon"><Radar className="size-4" /></span><div><strong>Planned scanner toolchain</strong><p>These are demonstration records only. No scanner process or report endpoint is currently connected.</p></div><DemoDataBadge subtle /></div>
    <section className="scanner-card-grid">
      {demoScanners.map((scanner, index) => {
        const count = demoFindings.filter((finding) => finding.scanner === scanner.id).length;
        const open = demoFindings.filter((finding) => finding.scanner === scanner.id && finding.status !== "Resolved").length;
        return <Card className="panel-card scanner-card" key={scanner.id}>
          <CardContent className="p-5">
            <div className="scanner-card-top"><span className={cn("scanner-avatar scanner-avatar-large", `scanner-color-${index + 1}`)}><ScannerGlyph id={scanner.id} /></span><span className={cn("scanner-state", scanner.status === "Attention" ? "scanner-state-attention" : "scanner-state-ok")}><span />{scanner.status}</span></div>
            <h2 className="mt-4 text-base font-semibold text-foreground">{scanner.name}</h2><p className="mt-1 text-xs text-muted-foreground">{scanner.category}</p>
            <p className="mt-3 min-h-10 text-xs leading-5 text-muted-foreground">{scanner.description}</p>
            <div className="scanner-card-stats"><div><strong>{count}</strong><span>Total findings</span></div><div><strong>{open}</strong><span>Unresolved</span></div><div><strong>{scanner.duration}</strong><span>Duration</span></div></div>
            <div className="scanner-card-meta"><span><Clock3 className="size-3.5" />{scanner.lastScan}</span><span><FileCode2 className="size-3.5" />{scanner.report}</span></div>
            <Button variant="outline" className="mt-4 w-full" onClick={() => setSelectedScannerId(scanner.id)}>View sample report <ArrowRight className="size-3.5" /></Button>
          </CardContent>
        </Card>;
      })}
    </section>
    <div className="inline-note"><CircleHelp className="size-4" /><span>“Operational” and “Attention” are illustrative sample states, not health checks from running tools.</span></div>
    <Dialog open={selectedScanner !== null} onOpenChange={(open) => !open && setSelectedScannerId(null)}>
      <DialogContent className="detail-dialog">
        {selectedScanner && <><DialogHeader><div className="dialog-eyebrow"><DemoDataBadge subtle /><span className="scanner-state scanner-state-ok"><span />Sample report ready</span></div><DialogTitle className="detail-dialog-title">{selectedScanner.name} report</DialogTitle><DialogDescription>{selectedScanner.description}</DialogDescription></DialogHeader>
          <div className="report-summary-grid"><div><span>Artifact</span><strong>{selectedScanner.report}</strong></div><div><span>Execution time</span><strong>{selectedScanner.duration}</strong></div><div><span>Last sample run</span><strong>{selectedScanner.lastScan}</strong></div></div>
          <p className="detail-label">Sample findings</p><div className="report-finding-list">{demoFindings.filter((finding) => finding.scanner === selectedScanner.id).map((finding) => <div key={finding.id}><span className="table-id">{finding.id}</span><span className="truncate text-xs text-foreground">{finding.title}</span><SeverityBadge severity={finding.severity} /></div>)}</div>
          <p className="dialog-footer-note">This is a local demonstration summary. No report file is downloaded or fetched.</p>
        </>}
      </DialogContent>
    </Dialog>
  </div>;
}

function RiskPage() {
  const [classificationSummary, setClassificationSummary] = useState<Record<string, number> | null>(null);
  const [apiError, setApiError] = useState<string | null>(null);
  useEffect(() => {
    if (!API_BASE_URL) return;
    let active = true;
    fetchApi<Record<string, number>>("/risk/classification/summary")
      .then((summary) => active && setClassificationSummary(summary))
      .catch((error: unknown) => active && setApiError(error instanceof Error ? error.message : "API request failed"));
    return () => { active = false; };
  }, []);
  const completeFindings = openFindings.filter((finding) => riskOf(finding) !== null);
  const incompleteCount = openFindings.length - completeFindings.length;
  const scatterBySeverity = severityOrder.map((severity) => ({
    severity,
    color: severityColors[severity],
    data: completeFindings.filter((finding) => finding.severity === severity && finding.cvss !== null && finding.epss !== null)
      .map((finding) => ({ name: finding.id, title: finding.title, cvss: finding.cvss ?? 0, epss: finding.epss ?? 0, score: riskOf(finding) ?? 0 })),
  }));
  const mostDangerous = [...openFindings].sort((a, b) => (riskOf(b) ?? -1) - (riskOf(a) ?? -1)).slice(0, 6);
  return <div className="page-stack">
    {classificationSummary && <div className="risk-rule-banner"><span className="risk-rule-icon"><Activity className="size-4" /></span><div><strong>Live risk classification</strong><p>Critical {classificationSummary.critical ?? 0} · High {classificationSummary.high ?? 0} · Medium {classificationSummary.medium ?? 0} · Low {classificationSummary.low ?? 0} · Incomplete {classificationSummary.incomplete ?? 0}</p></div></div>}
    {apiError && <div className="inline-note"><AlertTriangle className="size-4" /><span>Live API unavailable: {apiError}. The dashboard is retaining demo data instead of fabricating backend results.</span></div>}
    <div className="risk-rule-banner"><span className="risk-rule-icon"><Sparkles className="size-4" /></span><div><strong>Risk model</strong><p>Risk Score = CVSS × EPSS <span>·</span> CVSS 0–10 <span>·</span> EPSS 0–1</p></div><div className="risk-rule-bands">{severityOrder.map((band) => <span key={band}><i className={`severity-bg-${band.toLowerCase()}`} />{band}</span>)}</div></div>
    <section className="risk-analytics-grid">
      <Card className="panel-card chart-card risk-trend-card"><CardHeader className="panel-header-row"><div><CardTitle className="panel-title">Finding trend</CardTitle><p className="panel-subtitle">Sample vulnerability counts across December</p></div><Badge variant="outline" className="subtle-outline-badge">8 checkpoints</Badge></CardHeader><CardContent className="chart-content"><ResponsiveContainer width="100%" height="100%"><AreaChart data={demoRiskTrend} margin={{ top: 10, right: 8, left: -18, bottom: 0 }}><defs>{severityOrder.map((band) => <linearGradient id={`fill-${band.toLowerCase()}`} key={band} x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor={severityColors[band]} stopOpacity={0.28} /><stop offset="100%" stopColor={severityColors[band]} stopOpacity={0.01} /></linearGradient>)}</defs><CartesianGrid stroke="var(--chart-grid)" vertical={false} /><XAxis dataKey="date" tickLine={false} axisLine={false} tick={{ fill: "var(--chart-label)", fontSize: 10 }} /><YAxis tickLine={false} axisLine={false} tick={{ fill: "var(--chart-label)", fontSize: 10 }} /><Tooltip content={<TrendTooltip />} />{severityOrder.map((band) => <Area key={band} type="monotone" dataKey={band.toLowerCase()} name={band} stackId="1" stroke={severityColors[band]} fill={`url(#fill-${band.toLowerCase()})`} strokeWidth={2} />)}</AreaChart></ResponsiveContainer></CardContent></Card>
      <Card className="panel-card chart-card"><CardHeader><CardTitle className="panel-title">CVSS vs EPSS</CardTitle><p className="panel-subtitle">Only findings with complete enrichment</p></CardHeader><CardContent className="chart-content scatter-chart-content"><ResponsiveContainer width="100%" height="100%"><ScatterChart margin={{ top: 12, right: 10, left: -16, bottom: 0 }}><CartesianGrid stroke="var(--chart-grid)" /><XAxis type="number" dataKey="cvss" name="CVSS" domain={[0, 10]} tickLine={false} axisLine={false} tick={{ fill: "var(--chart-label)", fontSize: 10 }} /><YAxis type="number" dataKey="epss" name="EPSS" domain={[0, 1]} tickFormatter={(value: number) => `${Math.round(value * 100)}%`} tickLine={false} axisLine={false} tick={{ fill: "var(--chart-label)", fontSize: 10 }} /><Tooltip cursor={{ strokeDasharray: "4 4" }} content={<ScatterTooltip />} />{scatterBySeverity.map((group) => <Scatter key={group.severity} name={group.severity} data={group.data} fill={group.color} />)}</ScatterChart></ResponsiveContainer><div className="scatter-axis-x">CVSS score</div></CardContent></Card>
    </section>
    <section className="risk-analytics-grid risk-analytics-bottom">
      <Card className="panel-card chart-card"><CardHeader className="panel-header-row"><div><CardTitle className="panel-title">Risk score by build</CardTitle><p className="panel-subtitle">Latest sample pipeline builds · score out of 10</p></div><Link to="/builds" className="text-link">Compare builds <ArrowRight className="size-3.5" /></Link></CardHeader><CardContent className="chart-content bar-chart-content"><ResponsiveContainer width="100%" height="100%"><BarChart data={[...demoBuilds].reverse()} margin={{ top: 12, right: 12, left: -16, bottom: 0 }}><CartesianGrid stroke="var(--chart-grid)" vertical={false} /><XAxis dataKey="id" tickLine={false} axisLine={false} tick={{ fill: "var(--chart-label)", fontSize: 10 }} /><YAxis domain={[0, 10]} tickLine={false} axisLine={false} tick={{ fill: "var(--chart-label)", fontSize: 10 }} /><Tooltip content={<BuildRiskTooltip />} /><Bar dataKey="riskScore" name="Risk score" radius={[4, 4, 0, 0]}>{[...demoBuilds].reverse().map((build) => <Cell key={build.id} fill={build.riskScore >= 7.5 ? "var(--severity-critical)" : build.riskScore >= 5 ? "var(--severity-high)" : "var(--primary)"} />)}</Bar></BarChart></ResponsiveContainer></CardContent></Card>
      <Card className="panel-card dangerous-findings-card"><CardHeader className="panel-header-row"><div><CardTitle className="panel-title">Highest risk findings</CardTitle><p className="panel-subtitle">Sorted by calculated risk score</p></div><span className="incomplete-count">{incompleteCount} incomplete</span></CardHeader><CardContent className="dangerous-list">{mostDangerous.map((finding, index) => <div className="dangerous-item" key={finding.id}><span className="dangerous-rank">{String(index + 1).padStart(2, "0")}</span><span className={cn("dangerous-bar", `severity-bg-${riskSeverity(finding).toLowerCase()}`)} /><div className="min-w-0 flex-1"><p className="truncate text-xs font-medium text-foreground">{finding.title}</p><p className="mt-1 text-[10px] text-muted-foreground">{finding.id} · {finding.cve}</p></div><div className="text-right"><span className="font-mono text-xs font-semibold text-foreground">{formatRisk(riskOf(finding))}</span><p className="mt-1"><SeverityBadge severity={riskSeverity(finding)} /></p></div></div>)}</CardContent></Card>
    </section>
    {incompleteCount > 0 && <div className="inline-note"><AlertTriangle className="size-4 text-severity-medium" /><span>{incompleteCount} finding has missing CVSS / EPSS enrichment. Its score remains incomplete; the available scanner severity is still shown.</span></div>}
  </div>;
}

function TrendTooltip({ active, payload, label }: { active?: boolean; payload?: { name?: string; value?: number; color?: string }[]; label?: string }) {
  if (!active || !payload?.length) return null;
  return <div className="chart-tooltip chart-tooltip-column"><span className="chart-tooltip-label">{label}</span>{payload.map((item) => <span key={item.name} className="chart-tooltip-row"><i className="chart-tooltip-dot" style={{ backgroundColor: item.color }} />{item.name}<strong>{item.value}</strong></span>)}</div>;
}

function ScatterTooltip({ active, payload }: { active?: boolean; payload?: { payload?: { title?: string; cvss?: number; epss?: number; score?: number } }[] }) {
  const item = payload?.[0]?.payload;
  if (!active || !item) return null;
  return <div className="chart-tooltip chart-tooltip-column"><strong className="max-w-48 truncate">{item.title}</strong><span>CVSS {item.cvss?.toFixed(1)} · EPSS {item.epss === undefined ? "—" : `${(item.epss * 100).toFixed(0)}%`}</span><span>Risk score <b>{item.score?.toFixed(2)}</b></span></div>;
}

function BuildRiskTooltip({ active, payload }: { active?: boolean; payload?: { payload?: BuildRecord }[] }) {
  const build = payload?.[0]?.payload;
  if (!active || !build) return null;
  return <div className="chart-tooltip chart-tooltip-column"><strong>{build.id} · {build.branch}</strong><span>Risk score <b>{build.riskScore.toFixed(2)}</b></span><span>{build.findings} findings · {build.decision}</span></div>;
}

function BuildHistoryPage({ searchState, onSearchStateChange }: Pick<SecureGateAppProps, "searchState" | "onSearchStateChange">) {
  const [liveBuilds, setLiveBuilds] = useState<unknown[]>([]);
  const [liveBuildError, setLiveBuildError] = useState<string | null>(null);
  useEffect(() => {
    if (!API_BASE_URL) return;
    let active = true;
    fetchApi<unknown[]>("/builds")
      .then((builds) => active && setLiveBuilds(builds))
      .catch((error: unknown) => active && setLiveBuildError(error instanceof Error ? error.message : "API request failed"));
    return () => { active = false; };
  }, []);
  const builds = demoBuilds;
  const baseId = searchState?.base ?? builds[1]?.id ?? builds[0]?.id ?? "";
  const targetId = searchState?.target ?? builds[0]?.id ?? "";
  const base = builds.find((build) => build.id === baseId) ?? builds[1] ?? builds[0];
  const target = builds.find((build) => build.id === targetId) ?? builds[0];
  const update = (values: Partial<DashboardSearch>) => onSearchStateChange?.(values);
  const comparison = base && target ? {
    findings: target.findings - base.findings,
    newFindings: target.newFindings - base.newFindings,
    resolved: target.resolvedFindings - base.resolvedFindings,
    risk: Number((target.riskScore - base.riskScore).toFixed(2)),
  } : null;

  return <div className="page-stack">
    {liveBuilds.length > 0 && <div className="inline-note"><GitBranch className="size-4" /><span>{liveBuilds.length} live build records are available from FastAPI. Sample build visualizations remain shown until a live comparison is explicitly selected.</span></div>}
    {liveBuildError && <div className="inline-note"><AlertTriangle className="size-4" /><span>Live build API unavailable: {liveBuildError}. Showing demo build data.</span></div>}
    <div className="build-history-summary"><div><span className="summary-icon"><GitBranch className="size-4" /></span><div><p className="text-sm font-semibold text-foreground">{builds.length} sample builds</p><p className="mt-0.5 text-xs text-muted-foreground">Ordered newest first · build records are illustrative</p></div></div><Button variant="outline" size="sm" onClick={() => update({ base: builds[1]?.id, target: builds[0]?.id })}><GitCompareArrows className="size-3.5" />Reset comparison</Button></div>
    <Card className="panel-card compare-card"><CardHeader className="panel-header-row"><div><CardTitle className="panel-title">Build comparison</CardTitle><p className="panel-subtitle">Choose two sample builds to compare their recorded posture</p></div><span className="compare-icon"><GitCompareArrows className="size-4" /></span></CardHeader><CardContent>
      <div className="compare-select-row"><div><label className="filter-label" htmlFor="compare-base">BASELINE BUILD</label><Select value={base?.id ?? ""} onValueChange={(value) => update({ base: value })}><SelectTrigger id="compare-base" aria-label="Baseline build"><SelectValue /></SelectTrigger><SelectContent>{builds.map((build) => <SelectItem key={build.id} value={build.id}>{build.id} · {build.branch}</SelectItem>)}</SelectContent></Select></div><ArrowRight className="compare-arrow" /><div><label className="filter-label" htmlFor="compare-target">TARGET BUILD</label><Select value={target?.id ?? ""} onValueChange={(value) => update({ target: value })}><SelectTrigger id="compare-target" aria-label="Target build"><SelectValue /></SelectTrigger><SelectContent>{builds.map((build) => <SelectItem key={build.id} value={build.id}>{build.id} · {build.branch}</SelectItem>)}</SelectContent></Select></div></div>
      {base && target && comparison && <div className="comparison-results"><ComparisonMetric label="Total findings" value={comparison.findings} suffix="vs baseline" /><ComparisonMetric label="New findings" value={comparison.newFindings} suffix="change" /><ComparisonMetric label="Resolved findings" value={comparison.resolved} suffix="change" /><ComparisonMetric label="Risk score" value={comparison.risk} suffix="points" /></div>}
      {base && target && <div className="compare-build-meta"><span><GitBranch className="size-3.5" />{base.branch} <span className="font-mono">{base.commit}</span></span><ArrowRight className="size-3.5 text-muted-foreground" /><span><GitBranch className="size-3.5" />{target.branch} <span className="font-mono">{target.commit}</span></span><span className="ml-auto text-[10px] text-muted-foreground">{target.date}</span></div>}
    </CardContent></Card>
    <Card className="panel-card"><CardHeader className="panel-header-row"><div><CardTitle className="panel-title">Build timeline</CardTitle><p className="panel-subtitle">Decision and risk history from sample runs</p></div><DemoDataBadge subtle /></CardHeader><CardContent className="table-card-content"><div className="table-scroll"><table className="data-table"><thead><tr><th>Build</th><th>Branch / commit</th><th>Date</th><th>Findings</th><th>New</th><th>Resolved</th><th>Risk increased</th><th>Risk score</th><th>Decision</th><th>Status</th></tr></thead><tbody>{builds.map((build) => <tr key={build.id}><td className="font-mono text-xs font-semibold text-primary">{build.id}</td><td><span className="block text-xs text-foreground">{build.branch}</span><span className="mt-1 block font-mono text-[10px] text-muted-foreground">{build.commit}</span></td><td className="whitespace-nowrap text-[11px] text-muted-foreground">{build.date}</td><td>{build.findings}</td><td><span className="delta-pill delta-up">+{build.newFindings}</span></td><td><span className="delta-pill delta-down">−{build.resolvedFindings}</span></td><td>{build.riskIncreased}</td><td className="font-mono text-xs font-semibold">{build.riskScore.toFixed(2)}</td><td><DecisionBadge decision={build.decision} /></td><td><PipelineStatus status={build.status} /></td></tr>)}</tbody></table></div></CardContent></Card>
  </div>;
}

function ComparisonMetric({ label, value, suffix }: { label: string; value: number; suffix: string }) {
  const positiveIsGood = label === "Resolved findings";
  const tone = value === 0 ? "neutral" : (value > 0) === positiveIsGood ? "good" : "bad";
  return <div className="comparison-metric"><span>{label}</span><strong className={`comparison-${tone}`}>{value > 0 && label !== "Risk score" ? "+" : ""}{value}{label === "Risk score" ? "" : ""}</strong><small>{suffix}</small></div>;
}

function RegressionPage() {
  const categories: { title: string; key: Finding["regression"]; description: string; icon: LucideIcon; tone: string }[] = [
    { title: "New findings", key: "NEW", description: "First detected in a recent sample build", icon: ArrowUpRight, tone: "red" },
    { title: "Existing", key: "EXISTING", description: "Still present from an earlier scan", icon: Layers3, tone: "blue" },
    { title: "Resolved", key: "RESOLVED", description: "Marked fixed in the demo record", icon: CheckCircle2, tone: "green" },
    { title: "Risk increased", key: "RISK INCREASED", description: "Existing issue with an increased risk marker", icon: ArrowDownRight, tone: "orange" },
  ];
  return <div className="page-stack">
    <section className="regression-summary-grid">{categories.map((category) => {
      const Icon = category.icon;
      const count = demoFindings.filter((finding) => finding.regression === category.key).length;
      return <Card className="panel-card regression-summary-card" key={category.key}><CardContent className="p-4"><span className={`regression-icon regression-icon-${category.tone}`}><Icon className="size-4" /></span><p className="mt-4 text-[24px] font-semibold tracking-tight text-foreground">{count}</p><p className="mt-1 text-xs font-medium text-foreground">{category.title}</p><p className="mt-1 text-[10px] text-muted-foreground">{category.description}</p></CardContent></Card>;
    })}</section>
    <Card className="panel-card"><CardHeader className="panel-header-row"><div><CardTitle className="panel-title">Finding changes</CardTitle><p className="panel-subtitle">Classification based on sample regression labels</p></div><span className="regression-window"><GitCompareArrows className="size-3.5" />#8418 → #8421</span></CardHeader><CardContent className="table-card-content"><div className="table-scroll"><table className="data-table"><thead><tr><th>Finding</th><th>Change type</th><th>Severity</th><th>Risk score</th><th>Scanner</th><th>First seen</th><th>Current status</th></tr></thead><tbody>{demoFindings.map((finding) => <tr key={finding.id}><td><span className="table-id">{finding.id}</span><span className="table-title truncate">{finding.title}</span></td><td><RegressionBadge value={finding.regression} /></td><td><SeverityBadge severity={finding.severity} /></td><td><RiskValue finding={finding} /></td><td><span className="table-scanner"><ScannerGlyph id={finding.scanner} />{scannerName(finding.scanner)}</span></td><td className="whitespace-nowrap text-[11px] text-muted-foreground">{finding.firstSeen}</td><td><FindingStatusBadge status={finding.status} /></td></tr>)}</tbody></table></div></CardContent></Card>
    <div className="inline-note"><CircleHelp className="size-4" /><span>Regression labels are demonstration data. They are not produced by a live baseline comparison.</span></div>
  </div>;
}

function SbomPage({ searchState, onSearchStateChange }: Pick<SecureGateAppProps, "searchState" | "onSearchStateChange">) {
  const q = searchState?.q ?? "";
  const dependency = searchState?.dependency ?? "all";
  const vulnerability = searchState?.vulnerability ?? "all";
  const ecosystem = searchState?.ecosystem ?? "all";
  const update = (values: Partial<DashboardSearch>) => onSearchStateChange?.(values);
  const [selected, setSelected] = useState<SbomComponent | null>(null);
  const filtered = useMemo(() => demoSbom.filter((component) => {
    const query = q.trim().toLowerCase();
    const matchesQuery = !query || [component.name, component.version, component.id, component.license, component.path].some((item) => item.toLowerCase().includes(query));
    const matchesDependency = dependency === "all" || component.dependencyType.toLowerCase() === dependency;
    const matchesVulnerability = vulnerability === "all" || (vulnerability === "vulnerable" ? component.status === "Vulnerable" : vulnerability === "clean" ? component.status === "Clean" : component.status === "Needs review");
    return matchesQuery && matchesDependency && matchesVulnerability && (ecosystem === "all" || component.ecosystem.toLowerCase() === ecosystem);
  }), [dependency, ecosystem, q, vulnerability]);
  const direct = demoSbom.filter((component) => component.dependencyType === "Direct").length;
  const transitive = demoSbom.length - direct;
  const vulnerable = demoSbom.filter((component) => component.status === "Vulnerable").length;
  const ecosystems = [...new Set(demoSbom.map((component) => component.ecosystem))];
  return <div className="page-stack">
    <div className="sbom-metric-grid"><SbomMetric icon={Boxes} label="Components" value={demoSbom.length} note="Sample package inventory" /><SbomMetric icon={Package} label="Direct dependencies" value={direct} note={`${transitive} transitive`} /><SbomMetric icon={ShieldAlert} label="Vulnerable" value={vulnerable} note="Known CVE references" /><SbomMetric icon={CheckCircle2} label="Clean" value={demoSbom.length - vulnerable - 1} note="No sample CVE attached" /></div>
    <Card className="panel-card"><CardHeader className="panel-header-row"><div><CardTitle className="panel-title">Software components</CardTitle><p className="panel-subtitle">Sample CycloneDX-style inventory from the planned Syft output</p></div><DemoDataBadge subtle /></CardHeader><CardContent className="filter-toolbar sbom-filter-toolbar">
      <label className="filter-search"><Search className="size-4 text-muted-foreground" /><Input aria-label="Search SBOM components" placeholder="Search package, version, license..." value={q} onChange={(event) => update({ q: event.target.value })} /></label>
      <Select value={dependency} onValueChange={(value) => update({ dependency: value })}><SelectTrigger aria-label="Filter dependency type" className="filter-select"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="all">All dependency types</SelectItem><SelectItem value="direct">Direct</SelectItem><SelectItem value="transitive">Transitive</SelectItem></SelectContent></Select>
      <Select value={vulnerability} onValueChange={(value) => update({ vulnerability: value })}><SelectTrigger aria-label="Filter vulnerability status" className="filter-select"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="all">All vulnerability states</SelectItem><SelectItem value="vulnerable">Vulnerable</SelectItem><SelectItem value="clean">Clean</SelectItem><SelectItem value="review">Needs review</SelectItem></SelectContent></Select>
      <Select value={ecosystem} onValueChange={(value) => update({ ecosystem: value })}><SelectTrigger aria-label="Filter ecosystem" className="filter-select"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="all">All ecosystems</SelectItem>{ecosystems.map((item) => <SelectItem key={item} value={item.toLowerCase()}>{item}</SelectItem>)}</SelectContent></Select>
    </CardContent><CardContent className="table-card-content sbom-table-content"><div className="table-scroll"><table className="data-table"><thead><tr><th>Component</th><th>Version</th><th>Ecosystem</th><th>Dependency</th><th>License</th><th>Associated CVEs</th><th>Status</th><th><span className="sr-only">Actions</span></th></tr></thead><tbody>{filtered.map((component) => <tr key={component.id}><td><button className="table-primary-link" onClick={() => setSelected(component)}><Package className="size-4 shrink-0 text-primary" /><span className="table-title truncate">{component.name}</span></button></td><td className="font-mono text-xs">{component.version}</td><td><span className="ecosystem-pill">{component.ecosystem}</span></td><td><span className="dependency-type">{component.dependencyType}</span></td><td className="text-xs text-muted-foreground">{component.license}</td><td className="font-mono text-[10px] text-muted-foreground">{component.vulnerabilities.length ? component.vulnerabilities.join(", ") : "—"}</td><td><SbomStatus status={component.status} /></td><td><Button size="icon-xs" variant="ghost" aria-label={`View ${component.name} details`} onClick={() => setSelected(component)}><ExternalLink /></Button></td></tr>)}</tbody></table>{filtered.length === 0 && <div className="p-8"><EmptyState title="No components match" detail="Adjust the inventory filters or search for a different package." /></div>}</div></CardContent></Card>
    <section className="sbom-comparison-grid"><Card className="panel-card"><CardHeader className="panel-header-row"><div><CardTitle className="panel-title">Dependency changes</CardTitle><p className="panel-subtitle">Historical comparison</p></div><span className="compare-icon"><GitCompareArrows className="size-4" /></span></CardHeader><CardContent className="dependency-empty-state"><p>The archive includes one illustrative software inventory but no earlier SBOM snapshot to compare.</p></CardContent></Card><div className="sbom-source-card"><span className="sbom-source-icon"><Boxes className="size-5" /></span><div><strong>SBOM source: Syft</strong><p>Syft is the planned component inventory generator. This sample inventory is not fetched from a build.</p><Link to="/scanners">View scanner plan <ArrowRight className="size-3.5" /></Link></div></div></section>
    <Dialog open={selected !== null} onOpenChange={(open) => !open && setSelected(null)}><DialogContent className="detail-dialog">{selected && <><DialogHeader><div className="dialog-eyebrow"><span className="ecosystem-pill">{selected.ecosystem}</span><SbomStatus status={selected.status} /></div><DialogTitle className="detail-dialog-title">{selected.name} <span className="font-mono text-base font-medium text-muted-foreground">{selected.version}</span></DialogTitle><DialogDescription>{selected.description}</DialogDescription></DialogHeader><div className="report-summary-grid"><div><span>Dependency type</span><strong>{selected.dependencyType}</strong></div><div><span>License</span><strong>{selected.license}</strong></div><div><span>Package URL</span><strong className="break-all font-mono text-[10px]">{selected.id}</strong></div></div><div className="detail-section"><p className="detail-label">Known vulnerability references</p>{selected.vulnerabilities.length ? selected.vulnerabilities.map((cve) => <span className="cve-chip" key={cve}>{cve}</span>) : <p className="text-xs text-muted-foreground">No sample CVE references are attached to this component.</p>}</div><div className="detail-section"><p className="detail-label">Inventory source path</p><p className="font-mono text-xs text-muted-foreground">{selected.path}</p></div><p className="dialog-footer-note">Component metadata is part of the local demonstration dataset.</p></>}</DialogContent></Dialog>
  </div>;
}

function SbomMetric({ icon: Icon, label, value, note }: { icon: LucideIcon; label: string; value: number; note: string }) {
  return <Card className="panel-card sbom-metric-card"><CardContent className="p-4"><span className="sbom-metric-icon"><Icon className="size-4" /></span><div><p className="text-[21px] font-semibold text-foreground">{value}</p><p className="text-xs font-medium text-foreground">{label}</p></div><p className="text-[10px] text-muted-foreground">{note}</p></CardContent></Card>;
}

function SbomStatus({ status }: { status: SbomComponent["status"] }) {
  const classes = status === "Vulnerable" ? "sbom-status-vulnerable" : status === "Needs review" ? "sbom-status-review" : "sbom-status-clean";
  return <span className={cn("sbom-status", classes)}><span />{status}</span>;
}

function PoliciesPage() {
  const [rules, setRules] = useState<PolicyRule[]>(demoPolicies.map((rule) => ({ ...rule })));
  const [hasEvaluated, setHasEvaluated] = useState(false);
  const [livePolicyStatus, setLivePolicyStatus] = useState<Record<string, boolean | string> | null>(null);
  const [policyApiError, setPolicyApiError] = useState<string | null>(null);
  useEffect(() => {
    if (!API_BASE_URL) return;
    let active = true;
    fetchApi<Record<string, boolean | string>>("/policy/status")
      .then((status) => active && setLivePolicyStatus(status))
      .catch((error: unknown) => active && setPolicyApiError(error instanceof Error ? error.message : "API request failed"));
    return () => { active = false; };
  }, []);
  const result = evaluatePolicy(rules, demoFindings);
  function toggleRule(ruleId: string, enabled: boolean) {
    setRules((current) => current.map((rule) => rule.id === ruleId ? { ...rule, enabled } : rule));
  }
  return <div className="page-stack">
    <div className="policy-intro-banner"><span className="policy-intro-icon"><ShieldCheck className="size-4" /></span><div><strong>Risk-aware pipeline guardrails</strong><p>Adjust rules, then evaluate the sample finding set. OPA / Conftest is the planned policy engine; this screen runs a local demo simulation.</p></div><DemoDataBadge subtle /></div>
    {livePolicyStatus && <div className="inline-note"><ShieldCheck className="size-4" /><span>Live policy status · OPA {livePolicyStatus.opa_available ? "available" : "unavailable"} · Conftest {livePolicyStatus.conftest_available ? "available" : "unavailable"} · Policy {String(livePolicyStatus.policy_version ?? "")}</span></div>}
    {policyApiError && <div className="inline-note"><AlertTriangle className="size-4" /><span>Live policy API unavailable: {policyApiError}. Demo policy evaluation is still isolated.</span></div>}
    <div className="policy-layout-grid">
      <Card className="panel-card policy-rules-card"><CardHeader className="panel-header-row"><div><CardTitle className="panel-title">Policy rules</CardTitle><p className="panel-subtitle">Toggle a rule to include or exclude it from the demo evaluation</p></div><span className="active-rules-count">{rules.filter((rule) => rule.enabled).length} / {rules.length} active</span></CardHeader><CardContent className="policy-rule-list">{rules.map((rule, index) => <div className="policy-rule-row" key={rule.id}><span className={cn("policy-rule-icon", `policy-rule-icon-${index % 4}`)}><PolicyIcon id={rule.id} /></span><div className="min-w-0 flex-1"><div className="policy-rule-name-row"><p className="text-xs font-semibold text-foreground">{rule.name}</p><DecisionBadge decision={rule.decision} /></div><p className="mt-1.5 text-[11px] leading-5 text-muted-foreground">{rule.description}</p></div><Switch aria-label={`${rule.enabled ? "Disable" : "Enable"} ${rule.name}`} checked={rule.enabled} onCheckedChange={(checked) => toggleRule(rule.id, checked)} /></div>)}</CardContent></Card>
      <div className="policy-result-column"><Card className={cn("policy-decision-card", `policy-decision-${result.decision.toLowerCase().replaceAll(" ", "-")}`)}><CardContent className="p-5"><div className="policy-result-top"><div><span className="policy-result-label">CURRENT SAMPLE DECISION</span><h2>{result.decision}</h2></div><span className="policy-result-icon">{result.decision === "BLOCK" ? <ShieldAlert className="size-5" /> : result.decision === "ALLOW" ? <CheckCircle2 className="size-5" /> : <AlertTriangle className="size-5" />}</span></div><p className="policy-reason">{result.reason}</p><div className="policy-result-divider" /><div className="policy-result-meta"><span>Evaluated findings</span><strong>{openFindings.length} open</strong></div><div className="policy-result-meta"><span>Enabled rules</span><strong>{rules.filter((rule) => rule.enabled).length} of {rules.length}</strong></div><Button className="mt-5 w-full" onClick={() => setHasEvaluated(true)}><Play className="size-3.5" />Run demo evaluation</Button>{hasEvaluated && <p className="mt-3 flex items-center gap-1.5 text-[10px] text-muted-foreground"><Check className="size-3 text-severity-low" />Evaluation refreshed locally just now</p>}</CardContent></Card>
        <Card className="panel-card policy-decision-key"><CardHeader><CardTitle className="panel-title">Decision levels</CardTitle><p className="panel-subtitle">Possible outcomes from the policy rules</p></CardHeader><CardContent className="decision-key-list"><DecisionKey decision="BLOCK" description="Stop pipeline progression" /><DecisionKey decision="REQUIRE APPROVAL" description="Wait for an authorized review" /><DecisionKey decision="WARN" description="Continue with a visible warning" /><DecisionKey decision="ALLOW" description="Continue without a policy hold" /></CardContent></Card>
      </div>
    </div>
    <div className="inline-note"><LockKeyhole className="size-4" /><span>Policy switches and evaluation results stay in this page session. They are not saved to OPA or an API.</span></div>
  </div>;
}

function PolicyIcon({ id }: { id: string }) {
  const icon = id.includes("critical") || id.includes("regression") ? ShieldAlert : id.includes("approval") ? CheckCircle2 : id.includes("incomplete") ? CircleHelp : id.includes("failure") ? XCircle : Gauge;
  const Icon = icon;
  return <Icon className="size-4" />;
}

function DecisionKey({ decision, description }: { decision: BuildRecord["decision"]; description: string }) {
  return <div className="decision-key-row"><DecisionBadge decision={decision} /><span>{description}</span></div>;
}

function PipelinesPage() {
  const [runs, setRuns] = useState<PipelineRun[]>(demoPipelineRuns);
  const [selectedRunId, setSelectedRunId] = useState(demoPipelineRuns[0]?.id ?? "");
  const [expandedStages, setExpandedStages] = useState<string[]>(["policy"]);
  const selectedRun = runs.find((run) => run.id === selectedRunId) ?? runs[0];
  const currentStageIndex = selectedRun?.stages.findIndex((stage) => stage.status === "Running") ?? -1;

  function addDemoRun() {
    const source = demoPipelineRuns[0];
    if (!source) return;
    const stages = source.stages.map((stage, index) => ({ ...stage, status: index === 0 ? "Passed" as const : index === 1 ? "Running" as const : "Pending" as const, duration: index === 0 ? "00:08" : "—", detail: index === 0 ? "Repository cloned" : index === 1 ? "Building sample application" : "Waiting to start", log: index === 0 ? ["Demo run initialized", "Sample branch checked out"] : index === 1 ? ["Simulated application build is running"] : ["Waiting for the previous stage"] }));
    const run: PipelineRun = { ...source, id: "#8422", branch: "demo/manual-trigger", commit: "c4f9a2b", date: "Just now · demo", status: "Running", decision: "ALLOW", riskScore: 0, stages };
    setRuns((current) => [run, ...current.filter((item) => item.id !== run.id)]);
    setSelectedRunId(run.id);
    setExpandedStages(["build"]);
  }

  function toggleStage(stageId: string) {
    setExpandedStages((current) => current.includes(stageId) ? current.filter((id) => id !== stageId) : [...current, stageId]);
  }

  return <div className="page-stack">
    <div className="pipeline-toolbar"><div className="pipeline-summary"><span className="pipeline-live-dot" /><div><p className="text-sm font-semibold text-foreground">Pipeline demo console</p><p className="mt-0.5 text-xs text-muted-foreground">{runs.length} sample runs · 12 workflow stages</p></div></div><div className="pipeline-toolbar-actions"><DemoDataBadge subtle /><Button onClick={addDemoRun}><Play className="size-3.5" />Simulate demo run</Button></div></div>
    <div className="pipeline-layout-grid">
      <Card className="panel-card pipeline-run-list-card"><CardHeader><CardTitle className="panel-title">Recent runs</CardTitle><p className="panel-subtitle">Select a sample pipeline to inspect</p></CardHeader><CardContent className="pipeline-run-list">{runs.map((run) => <button key={run.id} className={cn("pipeline-run-button", selectedRunId === run.id && "pipeline-run-selected")} onClick={() => setSelectedRunId(run.id)}><span className="run-status-icon"><PipelineStatus status={run.status} /></span><span className="min-w-0 flex-1"><span className="flex items-center justify-between gap-2"><strong>{run.id}</strong><span className="font-mono text-[10px] text-muted-foreground">{run.riskScore.toFixed(2)} risk</span></span><span className="mt-1 block truncate text-[10px] text-muted-foreground">{run.branch} · {run.commit}</span><span className="mt-1.5 block text-[10px] text-muted-foreground">{run.date}</span></span></button>)}</CardContent></Card>
      {selectedRun && <Card className="panel-card pipeline-detail-card"><CardHeader className="pipeline-detail-header"><div className="pipeline-detail-title"><div><div className="dialog-eyebrow"><span className="table-id">{selectedRun.id}</span><PipelineStatus status={selectedRun.status} /><DecisionBadge decision={selectedRun.decision} /></div><CardTitle className="panel-title">{selectedRun.branch}</CardTitle><p className="panel-subtitle">Commit <span className="font-mono">{selectedRun.commit}</span> <span>·</span> {selectedRun.date}</p></div><div className="pipeline-risk-score"><span>RISK SCORE</span><strong>{selectedRun.riskScore.toFixed(2)}</strong></div></div></CardHeader><CardContent className="pipeline-stage-list">{selectedRun.stages.map((stage, index) => {
        const expanded = expandedStages.includes(stage.id);
        const isCurrent = index === currentStageIndex;
        return <div className={cn("pipeline-stage", `pipeline-stage-${stage.status.toLowerCase()}`, isCurrent && "pipeline-stage-current")} key={`${selectedRun.id}-${stage.id}`}><div className="stage-timeline"><span className="stage-timeline-dot">{stage.status === "Passed" ? <Check className="size-3" /> : stage.status === "Failed" ? <X className="size-3" /> : <span>{String(index + 1).padStart(2, "0")}</span>}</span>{index < selectedRun.stages.length - 1 && <span className="stage-timeline-line" />}</div><div className="stage-main"><button className="stage-summary" onClick={() => toggleStage(stage.id)}><div className="min-w-0 flex-1"><div className="flex flex-wrap items-center gap-2"><p className="text-xs font-semibold text-foreground">{stage.name}</p>{isCurrent && <span className="current-stage-tag">CURRENT</span>}</div><p className="mt-1 text-[10px] text-muted-foreground">{stage.detail}</p></div><span className="stage-duration">{stage.duration}</span><PipelineStatus status={stage.status} /><ChevronDown className={cn("size-3.5 text-muted-foreground transition-transform", expanded && "rotate-180")} /></button>{expanded && <div className="stage-log"><p className="stage-log-label">EXECUTION LOG</p>{stage.log.map((line, lineIndex) => <p key={`${stage.id}-${lineIndex}`}><span>{String(lineIndex + 1).padStart(2, "0")}</span>{line}</p>)}</div>}</div></div>;
      })}</CardContent></Card>}
    </div>
    <div className="inline-note"><Play className="size-4" /><span>“Simulate demo run” only adds a temporary sample run in this browser session; it does not invoke CI or scanners.</span></div>
  </div>;
}

function SettingsPage() {
  const [preferences, setPreferences] = useState({ securityDigest: true, compactTables: false, weeklySummary: true });
  const apiBase = import.meta.env["VITE_API_BASE_URL"] ?? "";
  const toggle = (key: keyof typeof preferences, value: boolean) => setPreferences((current) => ({ ...current, [key]: value }));
  return <div className="page-stack settings-layout">
    <Card className="panel-card settings-panel"><CardHeader className="settings-panel-header"><span className="settings-section-icon"><Layers3 className="size-4" /></span><div><CardTitle className="panel-title">Workspace</CardTitle><p className="panel-subtitle">General details for this SecureGate demonstration</p></div></CardHeader><CardContent className="settings-content"><SettingsRow label="Workspace name" detail="Shown in the dashboard navigation"><span className="settings-value">Acme Engineering</span></SettingsRow><SettingsRow label="Environment" detail="Sample data only; no live scans are running"><span className="environment-pill"><span />DEMO</span></SettingsRow><SettingsRow label="Risk formula" detail="Applied when both enrichment values are present"><span className="formula-value">CVSS × EPSS</span></SettingsRow></CardContent></Card>
    <Card className="panel-card settings-panel"><CardHeader className="settings-panel-header"><span className="settings-section-icon settings-section-icon-blue"><Code2 className="size-4" /></span><div><CardTitle className="panel-title">API integration</CardTitle><p className="panel-subtitle">Future FastAPI connection point</p></div><span className={cn("api-status-pill", apiBase ? "api-status-configured" : "api-status-unset")}><span />{apiBase ? "URL configured" : "Not connected"}</span></CardHeader><CardContent className="settings-content"><SettingsRow label="API base URL" detail="Read from the VITE_API_BASE_URL environment setting"><span className="api-url-value">{apiBase || "Not configured"}</span></SettingsRow><div className="api-endpoints"><p className="detail-label">Planned API endpoints</p><div>{["GET /api/dashboard/overview", "GET /api/findings", "GET /api/scanners", "GET /api/builds/compare", "GET /api/risk/analytics", "GET /api/sbom", "GET /api/policies", "GET /api/pipeline/runs", "POST /api/pipeline/trigger", "POST /api/policies/evaluate"].map((endpoint) => <code key={endpoint}>{endpoint}</code>)}</div></div><p className="settings-footnote"><CircleHelp className="size-3.5" />The dashboard is not calling these endpoints yet. Set the API base URL and connect response handling when the FastAPI service is ready.</p></CardContent></Card>
    <Card className="panel-card settings-panel"><CardHeader className="settings-panel-header"><span className="settings-section-icon settings-section-icon-violet"><Settings2 className="size-4" /></span><div><CardTitle className="panel-title">Preferences</CardTitle><p className="panel-subtitle">Local display preferences for this session</p></div></CardHeader><CardContent className="settings-content"><PreferenceRow label="Security digest" detail="Show the security digest preference in this session" checked={preferences.securityDigest} onCheckedChange={(checked) => toggle("securityDigest", checked)} /><PreferenceRow label="Compact tables" detail="Use a denser row layout for future table views" checked={preferences.compactTables} onCheckedChange={(checked) => toggle("compactTables", checked)} /><PreferenceRow label="Weekly summary" detail="Keep the weekly summary preference enabled" checked={preferences.weeklySummary} onCheckedChange={(checked) => toggle("weeklySummary", checked)} /><p className="settings-footnote"><CircleHelp className="size-3.5" />These demo preferences are not saved to an account or service.</p></CardContent></Card>
    <div className="settings-build-info"><span><SecureGateMark className="footer-mark" /> SecureGate DevSecOps Platform</span><span>FYP demonstration workspace · sample snapshot</span></div>
  </div>;
}

function SettingsRow({ label, detail, children }: { label: string; detail: string; children: React.ReactNode }) {
  return <div className="settings-row"><div><p className="text-xs font-semibold text-foreground">{label}</p><p className="mt-1 text-[11px] text-muted-foreground">{detail}</p></div><div className="settings-row-value">{children}</div></div>;
}

function PreferenceRow({ label, detail, checked, onCheckedChange }: { label: string; detail: string; checked: boolean; onCheckedChange: (value: boolean) => void }) {
  return <div className="settings-row"><div><p className="text-xs font-semibold text-foreground">{label}</p><p className="mt-1 text-[11px] text-muted-foreground">{detail}</p></div><Switch aria-label={label} checked={checked} onCheckedChange={onCheckedChange} /></div>;
}

export { SecureGateApp };